#![forbid(unsafe_code)]

use super::*;

pub(super) fn is_pure_copy_rhs(rhs: &str) -> bool {
    let t = rhs.trim();
    !t.is_empty() && !t.contains('(') && !t.contains('*') && !t.contains("++") && !t.contains("--")
}

pub(super) fn has_c_ident(haystack: &str, ident: &str) -> bool {
    let hb = haystack.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || hb.len() < ib.len() {
        return false;
    }
    let mut i = 0;
    while i + ib.len() <= hb.len() {
        if &hb[i..i + ib.len()] == ib {
            let before_ok = i == 0 || !(hb[i - 1].is_ascii_alphanumeric() || hb[i - 1] == b'_');
            let after_ok = i + ib.len() == hb.len()
                || !(hb[i + ib.len()].is_ascii_alphanumeric() || hb[i + ib.len()] == b'_');
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn simple_assign_lhs_rhs(
    ev: &Event,
    expressions: &[HirExpression],
) -> Option<(String, String)> {
    let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
        return None;
    };
    if let Some(ov) = &instruction.format_override {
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
                    if !lhs.is_empty()
                        && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !lhs.chars().next().is_some_and(|c| c.is_ascii_digit())
                    {
                        return Some((lhs.to_owned(), rhs.to_owned()));
                    }
                    return None;
                }
                _ => {}
            }
        }
        return None;
    }
    if matches!(instruction.op, zeus_ir::Op::Copy)
        && let (Some(dst_id), Some(&src_id)) = (instruction.result, instruction.operands.first())
    {
        let lhs = crate::hir::printer::render_expr(expressions, dst_id);
        let lhs_t = lhs.trim();
        if !lhs_t.is_empty()
            && lhs_t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !lhs_t.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            let rhs = crate::hir::printer::render_expr(expressions, src_id);
            return Some((lhs_t.to_owned(), rhs.trim().to_owned()));
        }
    }
    None
}

pub(super) fn eliminate_redundant_copies(events: &mut Vec<Event>, expressions: &[HirExpression]) {
    let mut keep = vec![true; events.len()];
    let mut prev_assign: Option<(usize, String, String)> = None;
    for (i, ev) in events.iter().enumerate() {
        let Some((lhs, rhs)) = simple_assign_lhs_rhs(ev, expressions) else {
            prev_assign = None;
            continue;
        };
        if lhs == rhs {
            keep[i] = false;
            continue;
        }
        if let Some((_, ref p_lhs, ref p_rhs)) = prev_assign
            && lhs == *p_lhs
            && rhs == *p_rhs
            && is_pure_copy_rhs(&rhs)
        {
            keep[i] = false;
            continue;
        }
        if let Some((prev_idx, ref p_lhs, ref p_rhs)) = prev_assign
            && lhs == *p_lhs
            && is_pure_copy_rhs(p_rhs)
            && !has_c_ident(&rhs, &lhs)
        {
            keep[prev_idx] = false;
        }
        prev_assign = Some((i, lhs, rhs));
    }
    let mut idx = 0;
    events.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

pub(super) fn forward_trampolines(events: &mut Vec<Event>, expressions: &[HirExpression]) -> bool {
    let eidx = EventIndex::build(events);
    let mut chains: BTreeMap<usize, (usize, Option<usize>)> = BTreeMap::new();
    for (index, ev) in events.iter().enumerate() {
        let Some(label) = ev.label() else {
            continue;
        };
        // Fast path: direct dead trampoline `L: goto T;`.
        if index > 0
            && events[index - 1].terminates()
            && let Some(target) = events.get(index + 1).and_then(Event::bare_goto)
            && target != label
        {
            chains.insert(label, (target, Some(index)));
            continue;
        }
        // Extended path: `L:` falls through across Close(None) of If/Switch/Case, Else (skipped),
        // or Close(Some(0)) of DoWhile(0) directly to another Label(T) or bare goto T.
        let mut walk = index + 1;
        let mut hops = 0usize;
        while walk < events.len() && hops < 16 {
            hops += 1;
            match &events[walk].kind {
                EventKind::Open(Region::DoWhile) => {
                    if let Some(next_w) = transparent_dowhile_zero_skip_end(
                        events,
                        expressions,
                        Some(&eidx.open_to_close),
                        walk,
                    ) {
                        walk = next_w;
                    } else {
                        break;
                    }
                }
                EventKind::Else => {
                    let Some(ec) = eidx.else_to_close[walk] else {
                        break;
                    };
                    if ec <= walk {
                        break;
                    }
                    walk = ec + 1;
                }
                EventKind::Close(None) => {
                    let Some(o) = eidx.close_to_open[walk] else {
                        break;
                    };
                    if matches!(
                        events[o].kind,
                        EventKind::Open(
                            Region::If { .. } | Region::Switch { .. } | Region::Case { .. }
                        )
                    ) {
                        walk += 1;
                    } else {
                        break;
                    }
                }
                EventKind::Close(Some(pt)) => {
                    if matching_open_is_dowhile(events, walk) && is_const_zero_pred(expressions, pt)
                    {
                        walk += 1;
                    } else {
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Label { block: dst }) => {
                    if *dst != label {
                        chains.insert(label, (*dst, None));
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(dst),
                }) => {
                    if *dst != label {
                        chains.insert(label, (*dst, None));
                    }
                    break;
                }
                _ => break,
            }
        }
    }
    let mut indices = BTreeSet::new();
    let mut forwarded = BTreeMap::new();
    for (&label, &(_, rm_idx)) in &chains {
        let mut seen = BTreeSet::new();
        let mut target = label;
        while let Some(&(next, _)) = chains.get(&target) {
            if !seen.insert(target) {
                break;
            }
            target = next;
        }
        if target != label && !chains.contains_key(&target) {
            forwarded.insert(label, target);
            if let Some(index) = rm_idx {
                indices.extend([index, index + 1]);
            }
        }
    }
    if forwarded.is_empty() {
        return false;
    }
    let mut rewritten = false;
    for event in events.iter_mut() {
        if let EventKind::Statement(
            StatementKind::Jump {
                jump: Jump::Block(target),
            }
            | StatementKind::ConditionalJump {
                jump: Jump::Block(target),
                ..
            },
        ) = &mut event.kind
            && let Some(&replacement) = forwarded.get(target)
        {
            *target = replacement;
            rewritten = true;
        }
    }
    let removed = remove(events, &indices);
    rewritten || removed
}

pub(super) fn forward_break_continue_labels(
    events: &mut [Event],
    expressions: &[HirExpression],
) -> bool {
    let n = events.len();
    if n < 3 {
        return false;
    }
    let eidx = EventIndex::build(events);
    let scopes = breakable_scopes_at(events);
    let mut label_break: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut label_cont: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let push_unique = |map: &mut BTreeMap<usize, Vec<usize>>, label: usize, open_idx: usize| {
        let entry = map.entry(label).or_default();
        if !entry.contains(&open_idx) {
            entry.push(open_idx);
        }
    };

    // 1) Forward scan from every breakable close (`Switch | While | For | DoWhile`)
    // through transparent fallthrough events to record labels reachable by `break;`.
    for open_idx in 0..n {
        if !matches!(
            events[open_idx].kind,
            EventKind::Open(
                Region::Switch { .. } | Region::While { .. } | Region::For { .. } | Region::DoWhile
            )
        ) {
            continue;
        }
        let Some(c) = eidx.open_to_close[open_idx] else {
            continue;
        };
        let mut k = c + 1;
        let mut hops = 0usize;
        while k < n && hops < 16 {
            hops += 1;
            match &events[k].kind {
                EventKind::Open(Region::DoWhile) => {
                    if let Some(next_k) = transparent_dowhile_zero_skip_end(
                        events,
                        expressions,
                        Some(&eidx.open_to_close),
                        k,
                    ) {
                        k = next_k;
                    } else {
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Label { block }) => {
                    push_unique(&mut label_break, *block, open_idx);
                    k += 1;
                }
                EventKind::Else => {
                    let Some(ec) = eidx.else_to_close[k] else {
                        break;
                    };
                    if ec <= k {
                        break;
                    }
                    k = ec + 1;
                }
                EventKind::Close(None)
                    if eidx.close_to_open[k].is_some_and(|o| {
                        matches!(
                            events[o].kind,
                            EventKind::Open(Region::If { .. } | Region::Switch { .. })
                        )
                    }) =>
                {
                    k += 1;
                }
                EventKind::Close(None)
                    if eidx.close_to_open[k].is_some_and(|o| {
                        matches!(events[o].kind, EventKind::Open(Region::Case { .. }))
                    }) && matches!(
                        events.get(k + 1).map(|e| &e.kind),
                        Some(EventKind::Close(None))
                    ) && eidx.close_to_open[k + 1].is_some_and(|o| {
                        matches!(events[o].kind, EventKind::Open(Region::Switch { .. }))
                    }) =>
                {
                    k += 2;
                }
                EventKind::Close(Some(pt))
                    if is_const_zero_pred(expressions, pt)
                        && eidx.close_to_open[k].is_some_and(|o| {
                            matches!(events[o].kind, EventKind::Open(Region::DoWhile))
                        }) =>
                {
                    k += 1;
                }
                _ => break,
            }
        }
    }

    // 2) Forward scan from every label across transparent closes/labels for `break`/`continue`.
    for li in 0..n {
        let Some(label) = events[li].label() else {
            continue;
        };
        let mut k = li + 1;
        let mut hops = 0usize;
        while k < n && hops < 16 {
            hops += 1;
            match &events[k].kind {
                EventKind::Open(Region::DoWhile) => {
                    if let Some(next_k) = transparent_dowhile_zero_skip_end(
                        events,
                        expressions,
                        Some(&eidx.open_to_close),
                        k,
                    ) {
                        k = next_k;
                    } else {
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Label { .. }) => {
                    k += 1;
                }
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }) => {
                    if let Some(b_open) = scopes[k].1 {
                        push_unique(&mut label_break, label, b_open);
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }) => {
                    if let Some(c_open) = scopes[k].0 {
                        push_unique(&mut label_cont, label, c_open);
                    }
                    break;
                }
                EventKind::Else => {
                    let Some(ec) = eidx.else_to_close[k] else {
                        break;
                    };
                    if ec <= k {
                        break;
                    }
                    k = ec + 1;
                }
                EventKind::Close(None) => {
                    let Some(open_idx) = eidx.close_to_open[k] else {
                        break;
                    };
                    match &events[open_idx].kind {
                        EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                            push_unique(&mut label_cont, label, open_idx);
                            break;
                        }
                        EventKind::Open(Region::Switch { .. }) => {
                            push_unique(&mut label_break, label, open_idx);
                            k += 1;
                        }
                        EventKind::Open(Region::If { .. }) => {
                            k += 1;
                        }
                        EventKind::Open(Region::Case { .. })
                            if matches!(
                                events.get(k + 1).map(|e| &e.kind),
                                Some(EventKind::Close(None))
                            ) && eidx.close_to_open[k + 1].is_some_and(|o| {
                                matches!(events[o].kind, EventKind::Open(Region::Switch { .. }))
                            }) =>
                        {
                            if let Some(sw_open) = eidx.close_to_open[k + 1] {
                                push_unique(&mut label_break, label, sw_open);
                            }
                            k += 2;
                        }
                        _ => break,
                    }
                }
                EventKind::Close(Some(pt))
                    if is_const_zero_pred(expressions, pt)
                        && let Some(open_idx) = eidx.close_to_open[k]
                        && matches!(events[open_idx].kind, EventKind::Open(Region::DoWhile)) =>
                {
                    push_unique(&mut label_break, label, open_idx);
                    push_unique(&mut label_cont, label, open_idx);
                    k += 1;
                }
                _ => break,
            }
        }
    }

    if label_break.is_empty() && label_cont.is_empty() {
        return false;
    }

    let mut changed = false;
    let is_dowhile: Vec<bool> = events
        .iter()
        .map(|ev| matches!(ev.kind, EventKind::Open(Region::DoWhile)))
        .collect();
    for (idx, ev) in events.iter_mut().enumerate() {
        let (b_scope, c_scope) = (scopes[idx].1, scopes[idx].0);
        let jump_slot = match &mut ev.kind {
            EventKind::Statement(StatementKind::Jump { jump }) => jump,
            EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => jump,
            _ => continue,
        };
        if let Jump::Block(target) = *jump_slot {
            if let Some(b_open) = b_scope
                && label_break
                    .get(&target)
                    .is_some_and(|v| v.contains(&b_open))
            {
                *jump_slot = Jump::Break;
                changed = true;
            } else if let Some(c_open) = c_scope
                && label_cont.get(&target).is_some_and(|v| v.contains(&c_open))
                && (b_scope != Some(c_open) || !is_dowhile[c_open])
            {
                *jump_slot = Jump::Continue;
                changed = true;
            }
        }
    }
    changed
}

pub(super) fn coalesce_adjacent_labels(events: &mut Vec<Event>) -> bool {
    let mut forward = BTreeMap::new();
    let mut remove_indices = BTreeSet::new();
    for i in 0..events.len().saturating_sub(1) {
        if let (Some(a), Some(b)) = (events[i].label(), events[i + 1].label())
            && a != b
        {
            forward.insert(a, b);
            remove_indices.insert(i);
        }
    }
    if forward.is_empty() {
        return false;
    }
    let mut resolved = BTreeMap::new();
    for &start in forward.keys() {
        let mut seen = BTreeSet::new();
        let mut cur = start;
        while let Some(&nx) = forward.get(&cur) {
            if !seen.insert(cur) {
                break;
            }
            cur = nx;
        }
        resolved.insert(start, cur);
    }
    for ev in events.iter_mut() {
        if let EventKind::Statement(
            StatementKind::Jump {
                jump: Jump::Block(target),
            }
            | StatementKind::ConditionalJump {
                jump: Jump::Block(target),
                ..
            },
        ) = &mut ev.kind
            && let Some(&rep) = resolved.get(target)
        {
            *target = rep;
        }
    }
    remove(events, &remove_indices)
}

pub(super) fn strip_empty_if_else(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let mut changed = false;
    let mut i = 0usize;
    while i + 1 < events.len() {
        let same_indent = events[i].indent == events[i + 1].indent;
        if same_indent
            && matches!(events[i].kind, EventKind::Else)
            && matches!(events[i + 1].kind, EventKind::Close(None))
        {
            events.remove(i);
            changed = true;
            i = i.saturating_sub(1);
            continue;
        }
        if same_indent
            && let EventKind::Open(Region::If { test }) = &events[i].kind
            && matches!(events[i + 1].kind, EventKind::Else)
        {
            let inv = invert(expressions, events[i].address, test.clone());
            events[i].kind = EventKind::Open(Region::If { test: inv });
            events.remove(i + 1);
            changed = true;
            i = i.saturating_sub(1);
            continue;
        }
        if same_indent
            && matches!(events[i].kind, EventKind::Open(Region::If { .. }))
            && matches!(events[i + 1].kind, EventKind::Close(None))
        {
            events.drain(i..=i + 1);
            changed = true;
            i = i.saturating_sub(1);
            continue;
        }
        i += 1;
    }
    changed
}

pub(super) fn is_stack_chk_call(expressions: &[HirExpression], ev: &Event) -> bool {
    let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
        return false;
    };
    if !matches!(instruction.op, Op::Call | Op::CallInd) {
        return false;
    }
    let txt = crate::hir::printer::render_instruction(expressions, instruction);
    txt.contains("__stack_chk_fail") || txt.contains("__security_check_cookie")
}

pub(super) fn is_flat_stack_chk_slice(expressions: &[HirExpression], slice: &[Event]) -> bool {
    if slice.is_empty() || slice.len() > 16 {
        return false;
    }
    let mut saw_chk = false;
    for ev in slice {
        if ev.label().is_some() {
            return false;
        }
        match &ev.kind {
            EventKind::Statement(StatementKind::Instruction { instruction }) => {
                if is_stack_chk_call(expressions, ev) {
                    saw_chk = true;
                } else if matches!(instruction.op, Op::Call | Op::CallInd | Op::Atomic(_)) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_chk
}

pub(super) fn strip_stack_chk_fail_epilogue(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    for i in 0..events.len() {
        let EventKind::Open(Region::If { .. }) = &events[i].kind else {
            continue;
        };
        let Some(close_idx) = eidx.open_to_close[i] else {
            continue;
        };
        if let Some(else_idx) = eidx.else_of_open[i] {
            if is_flat_stack_chk_slice(expressions, &events[else_idx + 1..close_idx])
                && !events[i + 1..else_idx]
                    .iter()
                    .any(|ev| ev.label().is_some())
            {
                events.drain(else_idx..=close_idx);
                for ev in &mut events[i + 1..else_idx] {
                    ev.indent = ev.indent.saturating_sub(1);
                }
                events.remove(i);
                return true;
            }
        } else if is_flat_stack_chk_slice(expressions, &events[i + 1..close_idx]) {
            events.drain(i..=close_idx);
            return true;
        }
    }
    false
}

pub(super) fn duplicate_resolving_prefixes(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    #[derive(Clone, Copy)]
    enum ScopeCtx {
        Loop {
            header_label: Option<usize>,
            tail_label: Option<usize>,
            close_idx: Option<usize>,
            is_while_or_for: bool,
        },
        Switch {
            close_idx: Option<usize>,
        },
        Other,
    }
    #[derive(Clone, Copy)]
    enum Resolution {
        Continue,
        Break,
        Fallthrough,
    }

    let eidx = EventIndex::build(events);
    let open_to_close = &eidx.open_to_close;
    type WhileScopeLabels = (Option<usize>, Option<usize>, bool);
    type PrefixSiteCtx = (Option<WhileScopeLabels>, Option<usize>);
    let mut scopes: Vec<ScopeCtx> = Vec::new();
    let mut site_ctx: Vec<PrefixSiteCtx> = Vec::with_capacity(events.len());
    for (idx, ev) in events.iter().enumerate() {
        let cur_while = scopes.iter().rev().find_map(|s| match s {
            ScopeCtx::Loop {
                header_label,
                tail_label,
                is_while_or_for,
                ..
            } => Some((*header_label, *tail_label, *is_while_or_for)),
            _ => None,
        });
        let cur_close = scopes.iter().rev().find_map(|s| match s {
            ScopeCtx::Loop { close_idx, .. } | ScopeCtx::Switch { close_idx } => *close_idx,
            ScopeCtx::Other => None,
        });
        site_ctx.push((cur_while, cur_close));
        match &ev.kind {
            EventKind::Open(region) => {
                let is_while_or_for = matches!(region, Region::While { .. } | Region::For { .. });
                let is_loop = matches!(
                    region,
                    Region::While { .. } | Region::For { .. } | Region::DoWhile
                );
                let is_switch = matches!(region, Region::Switch { .. });
                let close_idx = open_to_close[idx];
                if is_loop {
                    let header_label = if is_while_or_for && idx > 0 {
                        events[idx - 1].label()
                    } else {
                        None
                    };
                    let tail_label = if is_while_or_for {
                        close_idx.and_then(|c| c.checked_sub(1).and_then(|p| events[p].label()))
                    } else {
                        None
                    };
                    scopes.push(ScopeCtx::Loop {
                        header_label,
                        tail_label,
                        close_idx,
                        is_while_or_for,
                    });
                } else if is_switch {
                    scopes.push(ScopeCtx::Switch { close_idx });
                } else {
                    scopes.push(ScopeCtx::Other);
                }
            }
            EventKind::Close(_) => {
                scopes.pop();
            }
            _ => {}
        }
    }

    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        let Some(first_body) = events.get(start + 1) else {
            continue;
        };
        if !matches!(first_body.kind, EventKind::Statement(_)) || first_body.label().is_some() {
            continue;
        }
        let body_indent = first_body.indent;
        let mut prefix_info: Option<(usize, usize)> = None; // (body_end_excl, dst_label)
        for offset in 0..12 {
            let idx = start + 1 + offset;
            let Some(ev) = events.get(idx) else {
                break;
            };
            if let Some(lbl) = ev.label() {
                if offset >= 1 && lbl != label {
                    prefix_info = Some((idx, lbl));
                }
                break;
            }
            if ev.indent != body_indent || !matches!(ev.kind, EventKind::Statement(_)) {
                break;
            }
            if let Some(dst) = ev.bare_goto() {
                if offset >= 1 && dst != label {
                    prefix_info = Some((idx, dst));
                }
                break;
            }
            if ev.goto().is_some()
                || matches!(&ev.kind, EventKind::Statement(StatementKind::Jump { .. }))
                || matches!(
                    &ev.kind,
                    EventKind::Statement(StatementKind::Instruction { instruction })
                    if instruction.op == Op::Return
                )
            {
                break;
            }
        }
        let Some((body_end_excl, dst)) = prefix_info else {
            continue;
        };
        if body_end_excl <= start + 1 {
            continue;
        }
        let template: Vec<Event> = events[start + 1..body_end_excl].to_vec();
        let mut resolving: Vec<(usize, Resolution)> = Vec::new();
        if let Some(sites) = eidx.goto_sites.get(&label) {
            for &idx in sites {
                if (start..=body_end_excl).contains(&idx) {
                    continue;
                }
                let (cur_while, cur_close) = site_ctx[idx];
                let res = if let Some((h, tail, true)) = cur_while
                    && (h == Some(dst) || tail == Some(dst))
                {
                    Some(Resolution::Continue)
                } else if let Some(c) = cur_close
                    && if_fallthrough_reaches_label_or_goto(
                        events,
                        Some(expressions),
                        c + 1,
                        dst,
                        true,
                    )
                {
                    Some(Resolution::Break)
                } else if if_fallthrough_reaches_label_or_goto(
                    events,
                    Some(expressions),
                    idx + 1,
                    dst,
                    true,
                ) {
                    Some(Resolution::Fallthrough)
                } else {
                    None
                };
                if let Some(r) = res {
                    resolving.push((idx, r));
                }
            }
        }
        if resolving.is_empty() {
            continue;
        }
        if template.len() >= 7
            && count_events_casts(&template, expressions).saturating_mul(resolving.len()) > 8
        {
            continue;
        }
        for (site, res) in resolving.into_iter().rev() {
            let site_indent = events[site].indent;
            let site_addr = events[site].address;
            match &events[site].kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(_),
                }) => {
                    let mut rep: Vec<Event> = template
                        .iter()
                        .cloned()
                        .map(|mut ev| {
                            ev.indent = site_indent;
                            ev
                        })
                        .collect();
                    match res {
                        Resolution::Continue => rep.push(Event::new(
                            site_addr,
                            site_indent,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            }),
                        )),
                        Resolution::Break => rep.push(Event::new(
                            site_addr,
                            site_indent,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                        )),
                        Resolution::Fallthrough => {}
                    }
                    events.splice(site..=site, rep);
                }
                EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                    let test = test.clone();
                    let mut rep = Vec::with_capacity(template.len() + 3);
                    rep.push(Event::new(
                        site_addr,
                        site_indent,
                        EventKind::Open(Region::If { test }),
                    ));
                    for mut ev in template.iter().cloned() {
                        ev.indent = site_indent + 1;
                        rep.push(ev);
                    }
                    match res {
                        Resolution::Continue => rep.push(Event::new(
                            site_addr,
                            site_indent + 1,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            }),
                        )),
                        Resolution::Break => rep.push(Event::new(
                            site_addr,
                            site_indent + 1,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                        )),
                        Resolution::Fallthrough => {}
                    }
                    rep.push(Event::new(site_addr, site_indent, EventKind::Close(None)));
                    events.splice(site..=site, rep);
                }
                _ => {}
            }
        }
        return true;
    }
    false
}

pub(super) fn hoist_label_before_else(events: &mut Vec<Event>) -> bool {
    for i in 0..events.len().saturating_sub(1) {
        if events[i].label().is_none() || !matches!(events[i + 1].kind, EventKind::Else) {
            continue;
        }
        let mut depth = 0usize;
        let mut close_idx = None;
        for (j, ev) in events.iter().enumerate().skip(i + 2) {
            match ev.kind {
                EventKind::Open(_) => depth += 1,
                EventKind::Close(_) => {
                    if depth == 0 {
                        close_idx = Some(j);
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if let Some(c) = close_idx {
            let lbl_ev = events.remove(i);
            events.insert(c, lbl_ev);
            return true;
        }
    }
    false
}

pub(super) fn unlift_else_entry_label(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for if_open in 0..events.len() {
        if !matches!(events[if_open].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(else_idx) = eidx.else_of_open[if_open] else {
            continue;
        };
        let Some(if_close) = eidx.open_to_close[if_open] else {
            continue;
        };
        if else_idx + 1 >= if_close
            || !prev_event_terminates_ex(events, Some(expressions), else_idx)
        {
            continue;
        }
        let Some(lbl) = events[else_idx + 1].label() else {
            continue;
        };
        let has_outside_goto = eidx.goto_sites.get(&lbl).is_some_and(|sites| {
            sites
                .iter()
                .any(|&idx| !(else_idx + 1..if_close).contains(&idx))
        });
        if !has_outside_goto {
            continue;
        }
        let if_indent = events[if_open].indent;
        let else_addr = events[else_idx].address;
        for ev in &mut events[else_idx + 1..if_close] {
            if ev.label().is_none() {
                ev.indent = ev.indent.saturating_sub(1).max(if_indent);
            }
        }
        events.remove(if_close);
        events[else_idx] = Event::new(else_addr, if_indent, EventKind::Close(None));
        return true;
    }
    false
}

pub(super) fn uninvert_if_else_cross_goto(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for if_open in 0..events.len() {
        let EventKind::Open(Region::If { test }) = &events[if_open].kind else {
            continue;
        };
        let Some(else_idx) = eidx.else_of_open[if_open] else {
            continue;
        };
        let Some(if_close) = eidx.open_to_close[if_open] else {
            continue;
        };
        let if_indent = events[if_open].indent;
        // Case 1: `if (C) { L: THEN; } else { ELSE; goto L; }` -> `if (!C) { ELSE } [L:] THEN`
        if if_open + 1 < else_idx
            && else_idx + 1 < if_close - 1
            && let Some(lbl) = events[if_open + 1].label()
            && events[if_close - 1].bare_goto() == Some(lbl)
            && !eidx.has_external_entry(else_idx + 1..if_close, events)
        {
            let refs_to_l = eidx.goto_count(lbl);
            let inv_test = invert(expressions, events[if_open].address, test.clone());
            let mut replacement = Vec::with_capacity(if_close - if_open);
            replacement.push(Event::new(
                events[if_open].address,
                if_indent,
                EventKind::Open(Region::If { test: inv_test }),
            ));
            replacement.extend(events[else_idx + 1..if_close - 1].iter().cloned());
            replacement.push(Event::new(
                events[if_close].address,
                if_indent,
                EventKind::Close(None),
            ));
            let then_start = if refs_to_l == 1 {
                if_open + 2
            } else {
                if_open + 1
            };
            for ev in &events[then_start..else_idx] {
                let mut copy = ev.clone();
                if copy.label().is_none() {
                    copy.indent = copy.indent.saturating_sub(1).max(if_indent);
                }
                replacement.push(copy);
            }
            events.splice(if_open..=if_close, replacement);
            return true;
        }
        // Case 2: `if (C) { THEN; goto L; } else { L: ELSE; }` -> `if (C) { THEN } [L:] ELSE`
        if if_open + 1 < else_idx - 1
            && else_idx + 1 < if_close
            && let Some(lbl) = events[else_idx + 1].label()
            && events[else_idx - 1].bare_goto() == Some(lbl)
        {
            let refs_to_l = eidx.goto_count(lbl);
            let else_addr = events[else_idx].address;
            for ev in &mut events[else_idx + 1..if_close] {
                if ev.label().is_none() {
                    ev.indent = ev.indent.saturating_sub(1).max(if_indent);
                }
            }
            events.remove(if_close);
            if refs_to_l == 1 {
                events.remove(else_idx + 1);
            }
            events[else_idx] = Event::new(else_addr, if_indent, EventKind::Close(None));
            events.remove(else_idx - 1);
            return true;
        }
    }
    false
}

pub(super) fn inline_one_tail(events: &mut Vec<Event>) -> bool {
    let eidx = EventIndex::build(events);
    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        if eidx.goto_count(label) != 1 || start == 0 || !events[start - 1].terminates() {
            continue;
        }
        let end = events[start + 1..]
            .iter()
            .take(16)
            .take_while(|event| {
                matches!(event.kind, EventKind::Statement(_)) && event.label().is_none()
            })
            .position(Event::terminates)
            .map(|offset| start + 1 + offset);
        let Some(end) = end else {
            continue;
        };
        let caller = eidx
            .goto_sites
            .get(&label)
            .and_then(|sites| {
                sites
                    .iter()
                    .copied()
                    .find(|&index| !(start..=end).contains(&index))
            })
            .and_then(|index| {
                if let EventKind::Statement(StatementKind::ConditionalJump {
                    test,
                    jump: Jump::Block(target),
                }) = &events[index].kind
                    && *target == label
                {
                    Some((
                        index,
                        events[index].address,
                        events[index].indent,
                        test.clone(),
                    ))
                } else {
                    None
                }
            });
        let Some((caller, address, indent, test)) = caller else {
            continue;
        };
        let body: Vec<_> = events
            .drain(start..=end)
            .skip(1)
            .map(|mut event| {
                event.indent = indent + 1;
                event
            })
            .collect();
        let caller = if caller > start {
            caller - (end - start + 1)
        } else {
            caller
        };
        events.splice(
            caller..=caller,
            std::iter::once(Event::new(
                address,
                indent,
                EventKind::Open(Region::If { test }),
            ))
            .chain(body)
            .chain(std::iter::once(Event::new(
                address,
                indent,
                EventKind::Close(None),
            ))),
        );
        return true;
    }
    false
}

pub(super) fn collapse_single_jump_if_to_cond_jump(events: &mut Vec<Event>) -> bool {
    let mut changed = false;
    let mut i = 0usize;
    while i + 2 < events.len() {
        if let EventKind::Open(Region::If { test }) = &events[i].kind
            && let EventKind::Statement(StatementKind::Jump { jump }) = &events[i + 1].kind
            && matches!(jump, Jump::Block(_))
            && matches!(events[i + 2].kind, EventKind::Close(None))
        {
            let addr = events[i].address;
            let indent = events[i].indent;
            let test = test.clone();
            let jump = *jump;
            events.splice(
                i..=i + 2,
                [Event::new(
                    addr,
                    indent,
                    EventKind::Statement(StatementKind::ConditionalJump { test, jump }),
                )],
            );
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

pub(super) fn fold_consecutive_same_target_gotos(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let mut changed = false;
    let or_clauses = |pred: &Predicate| -> usize {
        match &pred.tree {
            Some(PredicateTree::Or(items)) => items.len(),
            _ => 1,
        }
    };
    let match_cond_jump = |evs: &[Event], idx: usize| -> Option<(usize, Predicate, Jump, usize)> {
        let ev = evs.get(idx)?;
        if let EventKind::Statement(StatementKind::ConditionalJump { test, jump }) = &ev.kind
            && matches!(jump, Jump::Block(_) | Jump::Break | Jump::Continue)
        {
            return Some((1, test.clone(), *jump, ev.indent));
        }
        if idx + 2 < evs.len()
            && let EventKind::Open(Region::If { test }) = &ev.kind
            && let EventKind::Statement(StatementKind::Jump { jump }) = &evs[idx + 1].kind
            && matches!(jump, Jump::Block(_) | Jump::Break | Jump::Continue)
            && matches!(evs[idx + 2].kind, EventKind::Close(None))
        {
            return Some((3, test.clone(), *jump, ev.indent));
        }
        None
    };
    let mut i = 0usize;
    while i + 1 < events.len() {
        if let Some((len1, t1, j1, ind1)) = match_cond_jump(events, i)
            && let Some((len2, t2, j2, ind2)) = match_cond_jump(events, i + len1)
            && ind1 == ind2
            && j1 == j2
            && or_clauses(&t1) + or_clauses(&t2) <= 6
        {
            let addr = events[i].address;
            let combined = crate::sailr::combine_or_predicates(expressions, addr, t1, t2);
            let repl = Event::new(
                addr,
                ind1,
                EventKind::Statement(StatementKind::ConditionalJump {
                    test: combined,
                    jump: j1,
                }),
            );
            events.splice(i..i + len1 + len2, [repl]);
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

#[cfg(test)]
pub(super) fn inline_single_use_blocks(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    inline_single_use_blocks_cached(events, expressions, &eidx)
}

pub(super) fn inline_single_use_blocks_cached(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
    eidx: &EventIndex,
) -> bool {
    let mut scopes_opt: Option<Vec<(Option<usize>, Option<usize>)>> = None;
    for &(start, label) in &eidx.labels_in_order {
        if eidx.goto_count(label) != 1 {
            continue;
        }
        let ft_mode = !prev_event_terminates_ex(events, Some(expressions), start);
        let Some(first_body) = events.get(start + 1) else {
            continue;
        };
        if !matches!(
            first_body.kind,
            EventKind::Statement(_) | EventKind::Open(_)
        ) || first_body.label().is_some()
        {
            continue;
        }
        let block_indent = first_body.indent;
        let mut depth = 0isize;
        let mut tail_end = None;
        let mut appended_term: Option<(Event, usize)> = None;
        let mut fallthrough_label: Option<usize> = None;
        for (offset, ev) in events[start + 1..].iter().enumerate().take(1200) {
            let is_close_dw = depth == 0
                && matches!(&ev.kind, EventKind::Close(Some(_)))
                && eidx.close_to_open[start + 1 + offset]
                    .is_some_and(|o| matches!(events[o].kind, EventKind::Open(Region::DoWhile)));
            if is_close_dw
                || (depth == 0 && matches!(ev.kind, EventKind::Close(None) | EventKind::Else))
            {
                if offset > 0 {
                    let mut walk_pos = start + 1 + offset;
                    let mut do_while_zero_open: Option<(usize, u64)> = None;
                    let mut sw_open: Option<(usize, u64)> = None;
                    loop {
                        match events.get(walk_pos).map(|e| &e.kind) {
                            Some(EventKind::Else) => {
                                let Some(c_idx) = eidx.else_to_close[walk_pos] else {
                                    break;
                                };
                                if c_idx <= walk_pos {
                                    break;
                                }
                                walk_pos = c_idx + 1;
                            }
                            Some(EventKind::Close(Some(pt))) => {
                                if let Some(o_idx) = eidx.close_to_open[walk_pos]
                                    && matches!(
                                        events[o_idx].kind,
                                        EventKind::Open(Region::DoWhile)
                                    )
                                {
                                    if is_const_zero_pred(expressions, pt) {
                                        do_while_zero_open
                                            .get_or_insert((o_idx, events[walk_pos].address));
                                        walk_pos += 1;
                                    } else {
                                        tail_end = Some(start + offset);
                                        appended_term = Some((
                                            Event::new(
                                                events[walk_pos].address,
                                                block_indent,
                                                EventKind::Statement(StatementKind::Jump {
                                                    jump: Jump::Continue,
                                                }),
                                            ),
                                            o_idx + 1,
                                        ));
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            Some(EventKind::Close(None)) => {
                                let Some(o_idx) = eidx.close_to_open[walk_pos] else {
                                    break;
                                };
                                match &events[o_idx].kind {
                                    EventKind::Open(Region::If { .. } | Region::Switch { .. }) => {
                                        walk_pos += 1;
                                    }
                                    EventKind::Open(Region::Case { .. }) => {
                                        let next_close = walk_pos + 1;
                                        if matches!(
                                            events.get(next_close).map(|e| &e.kind),
                                            Some(EventKind::Close(None))
                                        ) && let Some(sw) = eidx.close_to_open[next_close]
                                            && matches!(
                                                events[sw].kind,
                                                EventKind::Open(Region::Switch { .. })
                                            )
                                        {
                                            sw_open.get_or_insert((sw, events[next_close].address));
                                            walk_pos += 2;
                                        } else {
                                            break;
                                        }
                                    }
                                    EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                                        tail_end = Some(start + offset);
                                        appended_term = Some((
                                            Event::new(
                                                events[walk_pos].address,
                                                block_indent,
                                                EventKind::Statement(StatementKind::Jump {
                                                    jump: Jump::Continue,
                                                }),
                                            ),
                                            walk_pos,
                                        ));
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            _ => break,
                        }
                    }
                    if tail_end.is_none()
                        && let Some(term_ev) = events.get(walk_pos)
                    {
                        if let EventKind::Statement(StatementKind::Label { block: dst }) =
                            term_ev.kind
                        {
                            if dst != label {
                                tail_end = Some(start + offset);
                                fallthrough_label = Some(dst);
                            }
                        } else if let EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Block(dst),
                        }) = term_ev.kind
                        {
                            if dst != label {
                                tail_end = Some(start + offset);
                                fallthrough_label = Some(dst);
                            }
                        } else {
                            let is_term = is_noreturn_hir_call(expressions, term_ev)
                                || match &term_ev.kind {
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: Jump::Break | Jump::Continue,
                                    }) => true,
                                    EventKind::Statement(StatementKind::Instruction {
                                        instruction,
                                    }) => instruction.op == Op::Return,
                                    _ => false,
                                };
                            if is_term {
                                tail_end = Some(start + offset);
                                let mut copy = term_ev.clone();
                                copy.indent = block_indent;
                                appended_term = Some((copy, walk_pos));
                            }
                        }
                    }
                    if tail_end.is_none()
                        && let Some((dw_open, dw_addr)) = do_while_zero_open
                    {
                        tail_end = Some(start + offset);
                        appended_term = Some((
                            Event::new(
                                dw_addr,
                                block_indent,
                                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                            ),
                            dw_open + 1,
                        ));
                    } else if tail_end.is_none()
                        && let Some((sw_o, sw_addr)) = sw_open
                    {
                        tail_end = Some(start + offset);
                        appended_term = Some((
                            Event::new(
                                sw_addr,
                                block_indent,
                                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                            ),
                            sw_o + 1,
                        ));
                    }
                }
                break;
            }
            match &ev.kind {
                EventKind::Open(_) => depth += 1,
                EventKind::Close(_) if depth == 0 => break,
                EventKind::Close(_) => {
                    depth -= 1;
                    if depth == 0
                        && prev_event_terminates_ex(
                            events,
                            Some(expressions),
                            start + 1 + offset + 1,
                        )
                    {
                        tail_end = Some(start + 1 + offset);
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Label { block: dst }) if depth == 0 => {
                    if offset > 0 && *dst != label {
                        tail_end = Some(start + offset);
                        fallthrough_label = Some(*dst);
                    }
                    break;
                }
                _ if depth == 0 && (ev.terminates() || is_noreturn_hir_call(expressions, ev)) => {
                    tail_end = Some(start + 1 + offset);
                    break;
                }
                _ => {}
            }
        }
        // Single-use EOF-ending noreturn tail (including `while (1) assert(...);`).
        if tail_end.is_none()
            && start + 1 < events.len()
            && (is_noreturn_hir_call(expressions, &events[events.len() - 1])
                || (events.len() >= start + 4
                    && is_infinite_noreturn_loop_at(events, expressions, events.len() - 3)))
        {
            let mut eof_depth = 0isize;
            let mut ok_eof = true;
            for ev in &events[start + 1..] {
                if eof_depth == 0 && ev.label().is_some() {
                    ok_eof = false;
                    break;
                }
                match ev.kind {
                    EventKind::Open(_) => eof_depth += 1,
                    EventKind::Close(_) => {
                        eof_depth -= 1;
                        if eof_depth < 0 {
                            ok_eof = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if ok_eof && eof_depth == 0 && events.len() - (start + 1) <= 64 {
                tail_end = Some(events.len() - 1);
            }
        }
        let Some(end) = tail_end else {
            continue;
        };
        if ft_mode {
            let body = &events[start + 1..=end];
            let body_casts = count_events_casts(body, expressions);
            let max_ft = if body_casts == 0 { 32 } else { 24 };
            let block_jumps = body
                .iter()
                .filter(|ev| {
                    matches!(
                        ev.kind,
                        EventKind::Statement(
                            StatementKind::Jump {
                                jump: Jump::Block(_)
                            } | StatementKind::ConditionalJump {
                                jump: Jump::Block(_),
                                ..
                            }
                        )
                    )
                })
                .count();
            let allow_tiny_guard = end - start <= 6
                && body_casts == 0
                && block_jumps == 1
                && !body.iter().any(|ev| {
                    matches!(
                        ev.kind,
                        EventKind::Statement(
                            StatementKind::Jump {
                                jump: Jump::Block(t)
                            } | StatementKind::ConditionalJump {
                                jump: Jump::Block(t),
                                ..
                            }
                        ) if t == label
                    )
                });
            if end - start > max_ft
                || body_casts > 2
                || body.iter().any(|ev| ev.label().is_some())
                || (block_jumps > 0 && !allow_tiny_guard)
            {
                continue;
            }
        }
        if eidx.has_external_entry(start + 1..end + 1, events) {
            continue;
        }
        enum CallerSite {
            Bare {
                index: usize,
                indent: usize,
            },
            Cond {
                index: usize,
                address: u64,
                indent: usize,
                test: Predicate,
            },
        }
        let caller = eidx
            .goto_sites
            .get(&label)
            .and_then(|sites| {
                sites
                    .iter()
                    .copied()
                    .find(|&index| !(start..=end).contains(&index))
            })
            .and_then(|index| {
                let event = &events[index];
                match &event.kind {
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Block(target),
                    }) if *target == label => Some(CallerSite::Bare {
                        index,
                        indent: event.indent,
                    }),
                    EventKind::Statement(StatementKind::ConditionalJump {
                        test,
                        jump: Jump::Block(target),
                    }) if *target == label => Some(CallerSite::Cond {
                        index,
                        address: event.address,
                        indent: event.indent,
                        test: test.clone(),
                    }),
                    _ => None,
                }
            });
        let Some(caller_site) = caller else {
            continue;
        };
        let (caller, caller_indent, cond_info) = match caller_site {
            CallerSite::Bare { index, indent } => (index, indent, None),
            CallerSite::Cond {
                index,
                address,
                indent,
                test,
            } => {
                if end - start > if ft_mode { 96 } else { 600 } {
                    continue;
                }
                (index, indent, Some((address, test)))
            }
        };
        if ft_mode
            && fallthrough_label.is_some()
            && !(end - start <= 6
                && count_events_casts(&events[start + 1..=end], expressions) == 0
                && cond_info.is_none())
        {
            continue;
        }
        let mut append_fallthrough_goto: Option<usize> = None;
        if let Some(dst) = fallthrough_label {
            let falls_to_dst = if cond_info.is_none() {
                trace_if_fallthrough_merge(events, eidx, caller + 1)
                    .is_some_and(|p| events[p..].iter().map_while(Event::label).any(|l| l == dst))
                    || if_fallthrough_reaches_label_or_goto(
                        events,
                        Some(expressions),
                        caller + 1,
                        dst,
                        true,
                    )
            } else {
                !ft_mode
                    && if_fallthrough_reaches_label_or_goto(
                        events,
                        Some(expressions),
                        caller + 1,
                        dst,
                        true,
                    )
            };
            if !falls_to_dst {
                if !ft_mode
                    && cond_info.is_none()
                    && dst != label
                    && start > 0
                    && start - 1 != caller
                    && events[start - 1].bare_goto() == Some(dst)
                    && events.get(end + 1).and_then(Event::label) == Some(dst)
                {
                    append_fallthrough_goto = Some(dst);
                } else {
                    continue;
                }
            }
        }

        // Check unnested `continue`/`break` inside `[start + 1..=end]` using full scope stack.
        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut needs_loop = false;
        let mut needs_break = false;
        let mut break_only_at_end = true;
        for (rel_idx, ev) in events[start + 1..=end].iter().enumerate() {
            match &ev.kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    rel_scopes.push(CleanupScopeKind::Loop(rel_idx));
                }
                EventKind::Open(Region::Switch { .. }) => {
                    rel_scopes.push(CleanupScopeKind::Switch(rel_idx));
                }
                EventKind::Open(_) => rel_scopes.push(CleanupScopeKind::Other),
                EventKind::Close(_) => {
                    rel_scopes.pop();
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Continue,
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Continue,
                        ..
                    },
                ) if !rel_scopes
                    .iter()
                    .any(|s| matches!(s, CleanupScopeKind::Loop(_))) =>
                {
                    needs_loop = true;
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
                    needs_break = true;
                    if start + 1 + rel_idx != end
                        || !matches!(
                            ev.kind,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                        )
                    {
                        break_only_at_end = false;
                    }
                }
                _ => {}
            }
        }
        let mut resolved_final_break: Option<Event> = None;
        if needs_loop || needs_break {
            let scopes = scopes_opt.get_or_insert_with(|| breakable_scopes_at(events));
            if needs_loop
                && (scopes[start].0.is_none()
                    || !scopes[caller].0.is_some_and(|cl| {
                        cont_scopes_equiv(
                            events,
                            expressions,
                            eidx,
                            scopes,
                            cl,
                            scopes[start].0.unwrap(),
                        )
                    }))
            {
                continue;
            }
            if needs_break
                && (scopes[start].1.is_none()
                    || !scopes[caller].1.is_some_and(|cb| {
                        break_scopes_equiv(
                            events,
                            expressions,
                            eidx,
                            scopes,
                            cb,
                            scopes[start].1.unwrap(),
                        )
                    }))
            {
                if !ft_mode
                    && break_only_at_end
                    && let Some(brk_open) = scopes[start].1
                    && let Some(brk_close) = eidx.open_to_close[brk_open]
                    && let Some(nx) = events.get(brk_close + 1)
                {
                    if matches!(
                        nx.kind,
                        EventKind::Statement(StatementKind::Instruction {
                            instruction: Instruction { op: Op::Return, .. }
                        })
                    ) || is_noreturn_hir_call(expressions, nx)
                    {
                        let mut repl = nx.clone();
                        repl.indent = block_indent;
                        resolved_final_break = Some(repl);
                    } else if matches!(
                        nx.kind,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Continue
                        })
                    ) && let Some(nx_c) = scopes[brk_close + 1].0
                        && scopes[caller].0.is_some_and(|cl| {
                            cont_scopes_equiv(events, expressions, eidx, scopes, cl, nx_c)
                        })
                    {
                        resolved_final_break = Some(Event::new(
                            nx.address,
                            block_indent,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            }),
                        ));
                    } else if matches!(
                        nx.kind,
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                    ) && let Some(nx_b) = scopes[brk_close + 1].1
                        && scopes[caller].1.is_some_and(|cb| {
                            break_scopes_equiv(events, expressions, eidx, scopes, cb, nx_b)
                        })
                    {
                        resolved_final_break = Some(Event::new(
                            nx.address,
                            block_indent,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                        ));
                    } else if matches!(nx.kind, EventKind::Close(None))
                        && let Some(lo) = eidx.close_to_open[brk_close + 1]
                        && matches!(
                            events[lo].kind,
                            EventKind::Open(Region::While { .. } | Region::For { .. })
                        )
                        && scopes[caller].0.is_some_and(|cl| {
                            cont_scopes_equiv(events, expressions, eidx, scopes, cl, lo)
                        })
                    {
                        resolved_final_break = Some(Event::new(
                            nx.address,
                            block_indent,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            }),
                        ));
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            }
        }
        if let Some((ref term_ev, term_pos)) = appended_term {
            let scopes = scopes_opt.get_or_insert_with(|| breakable_scopes_at(events));
            match &term_ev.kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }) if scopes[term_pos].0.is_none()
                    || !scopes[caller].0.is_some_and(|cl| {
                        cont_scopes_equiv(
                            events,
                            expressions,
                            eidx,
                            scopes,
                            cl,
                            scopes[term_pos].0.unwrap(),
                        )
                    }) =>
                {
                    continue;
                }
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                    if scopes[term_pos].1.is_none()
                        || !scopes[caller].1.is_some_and(|cb| {
                            break_scopes_equiv(
                                events,
                                expressions,
                                eidx,
                                scopes,
                                cb,
                                scopes[term_pos].1.unwrap(),
                            )
                        }) =>
                {
                    continue;
                }
                _ => {}
            }
        }

        let target_body_indent = if cond_info.is_some() {
            caller_indent + 1
        } else {
            caller_indent
        };
        let indent_delta = target_body_indent as isize - block_indent as isize;
        let mut moved: Vec<Event> = Vec::with_capacity((end - start) + 3);
        if let Some((addr, ref test)) = cond_info {
            moved.push(Event::new(
                addr,
                caller_indent,
                EventKind::Open(Region::If { test: test.clone() }),
            ));
        }
        for (rel_off, ev) in events[start + 1..=end].iter().enumerate() {
            let mut copy = if start + 1 + rel_off == end
                && let Some(ref repl) = resolved_final_break
            {
                repl.clone()
            } else {
                ev.clone()
            };
            if copy.label().is_none() {
                copy.indent = (copy.indent as isize + indent_delta).max(1) as usize;
            }
            moved.push(copy);
        }
        if let Some((mut term_ev, _)) = appended_term {
            term_ev.indent = target_body_indent;
            moved.push(term_ev);
        } else if let Some(dst) = append_fallthrough_goto {
            moved.push(Event::new(
                events[end].address,
                target_body_indent,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(dst),
                }),
            ));
        }
        if let Some((addr, _)) = cond_info {
            moved.push(Event::new(addr, caller_indent, EventKind::Close(None)));
        }
        let adj_caller = if ft_mode {
            events.remove(start);
            if caller > start { caller - 1 } else { caller }
        } else {
            events.drain(start..=end);
            if caller > end {
                caller - (end - start + 1)
            } else {
                caller
            }
        };
        events.splice(adj_caller..=adj_caller, moved);
        return true;
    }
    false
}

pub(super) fn trace_if_fallthrough_merge(
    events: &[Event],
    eidx: &EventIndex,
    mut pos: usize,
) -> Option<usize> {
    while pos < events.len() {
        match &events[pos].kind {
            EventKind::Else => {
                pos = eidx.else_to_close[pos]? + 1;
            }
            EventKind::Close(None)
                if eidx.close_to_open[pos].is_some_and(|o| {
                    matches!(events[o].kind, EventKind::Open(Region::If { .. }))
                }) =>
            {
                pos += 1;
            }
            _ => break,
        }
    }
    Some(pos)
}

pub(super) fn duplicate_sibling_fallthrough_joins(events: &mut Vec<Event>) -> bool {
    let eidx = EventIndex::build(events);
    let is_if_close_or_else = |pos: usize| -> bool {
        match events.get(pos).map(|e| &e.kind) {
            Some(EventKind::Else) => true,
            Some(EventKind::Close(None)) => eidx.close_to_open[pos]
                .is_some_and(|o| matches!(events[o].kind, EventKind::Open(Region::If { .. }))),
            _ => false,
        }
    };

    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        let count = eidx.goto_count(label);
        if !(1..=3).contains(&count) {
            continue;
        }
        let mut end = None;
        for off in 1..=3 {
            let idx = start + off;
            let Some(ev) = events.get(idx) else {
                break;
            };
            let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
                break;
            };
            if instruction.op == Op::Return {
                break;
            }
            if is_if_close_or_else(idx + 1) {
                end = Some(idx);
                break;
            }
        }
        let Some(end) = end else {
            continue;
        };
        let tail_len = end - start;
        if !((tail_len == 1 && count <= 3) || ((2..=3).contains(&tail_len) && count <= 2)) {
            continue;
        }
        let Some(label_merge) = trace_if_fallthrough_merge(events, &eidx, end + 1) else {
            continue;
        };
        let sites: Vec<usize> = eidx
            .goto_sites
            .get(&label)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|idx| !(start..=end).contains(idx))
                    .collect()
            })
            .unwrap_or_default();
        if sites.len() != count {
            continue;
        }
        let all_match_merge = sites.iter().all(|&site| match &events[site].kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(t),
            }) if *t == label => {
                trace_if_fallthrough_merge(events, &eidx, site + 1) == Some(label_merge)
            }
            EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Block(t),
                ..
            }) if *t == label => {
                is_if_close_or_else(site + 1)
                    && trace_if_fallthrough_merge(events, &eidx, site + 1) == Some(label_merge)
            }
            _ => false,
        });
        if !all_match_merge {
            continue;
        }

        let tail_template: Vec<Event> = events[start + 1..=end].to_vec();
        let tail_indent = events[start + 1].indent;
        let drop_original = prev_event_terminates(events, start);
        let removed_count = if drop_original {
            events.drain(start..=end);
            tail_len + 1
        } else {
            events.remove(start);
            1
        };
        let mut adj_sites: Vec<usize> = sites
            .into_iter()
            .map(|idx| {
                if idx > start {
                    idx - removed_count
                } else {
                    idx
                }
            })
            .collect();
        adj_sites.sort_by_key(|&s| std::cmp::Reverse(s));
        for site in adj_sites {
            let site_indent = events[site].indent;
            let site_addr = events[site].address;
            match &events[site].kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(_),
                }) => {
                    let delta = site_indent as isize - tail_indent as isize;
                    let copied = tail_template.iter().cloned().map(|mut ev| {
                        if ev.label().is_none() {
                            ev.indent = (ev.indent as isize + delta).max(1) as usize;
                        }
                        ev
                    });
                    events.splice(site..=site, copied);
                }
                EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                    let test = test.clone();
                    let delta = (site_indent + 1) as isize - tail_indent as isize;
                    let copied = tail_template.iter().cloned().map(|mut ev| {
                        if ev.label().is_none() {
                            ev.indent = (ev.indent as isize + delta).max(1) as usize;
                        }
                        ev
                    });
                    let wrapped = std::iter::once(Event::new(
                        site_addr,
                        site_indent,
                        EventKind::Open(Region::If { test }),
                    ))
                    .chain(copied)
                    .chain(std::iter::once(Event::new(
                        site_addr,
                        site_indent,
                        EventKind::Close(None),
                    )));
                    events.splice(site..=site, wrapped);
                }
                _ => {}
            }
        }
        return true;
    }
    false
}

pub(super) fn expr_var_name(expressions: &[HirExpression], id: ExprId) -> Option<&str> {
    match &expressions.get(id)?.kind {
        ExpressionKind::Variable { name, .. } if !name.starts_with('&') => Some(name.as_str()),
        _ => None,
    }
}

pub(super) fn is_pure_hir_op(op: Op) -> bool {
    !op.has_side_effects()
        && !matches!(
            op,
            Op::Phi
                | Op::Load
                | Op::Call
                | Op::CallInd
                | Op::CallOther
                | Op::Unimplemented
                | Op::Opaque
                | Op::X86InvalidOpcode
                | Op::X86Breakpoint
        )
}

pub(super) fn insn_rhs_expr(
    expressions: &mut Vec<HirExpression>,
    address: u64,
    insn: &Instruction,
) -> Option<ExprId> {
    match insn.op {
        Op::Copy if insn.operands.len() == 1 => Some(insn.operands[0]),
        Op::Select if insn.operands.len() == 1 => Some(insn.operands[0]),
        _ if !insn.operands.is_empty() && is_pure_hir_op(insn.op) => {
            let ty = insn
                .result
                .and_then(|id| expressions.get(id))
                .map_or(TypeFact::Unknown, |e| e.ty.clone());
            let id = expressions.len();
            expressions.push(HirExpression {
                address,
                ty,
                kind: ExpressionKind::Operation {
                    op: insn.op,
                    operands: insn.operands.clone(),
                    note: insn.note.clone(),
                },
                format_override: None,
            });
            Some(id)
        }
        _ => None,
    }
}

pub(super) fn collapse_ternary_diamonds(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let mut i = 0;
    while i + 4 < events.len() {
        let matched = if let EventKind::Open(Region::If { test }) = &events[i].kind
            && let EventKind::Statement(StatementKind::Instruction {
                instruction: then_insn,
            }) = &events[i + 1].kind
            && matches!(events[i + 2].kind, EventKind::Else)
            && let EventKind::Statement(StatementKind::Instruction {
                instruction: else_insn,
            }) = &events[i + 3].kind
            && matches!(events[i + 4].kind, EventKind::Close(None))
            && then_insn.format_override.is_none()
            && else_insn.format_override.is_none()
            && is_pure_hir_op(then_insn.op)
            && is_pure_hir_op(else_insn.op)
            && let (Some(res_t), Some(res_e)) = (then_insn.result, else_insn.result)
            && let (Some(lhs_t), Some(lhs_e)) = (
                expr_var_name(expressions, res_t),
                expr_var_name(expressions, res_e),
            )
            && lhs_t == lhs_e
        {
            let then_addr = events[i + 1].address;
            let else_addr = events[i + 3].address;
            let then_clone = then_insn.clone();
            let else_clone = else_insn.clone();
            if let (Some(then_val), Some(else_val)) = (
                insn_rhs_expr(expressions, then_addr, &then_clone),
                insn_rhs_expr(expressions, else_addr, &else_clone),
            ) {
                let ty = expressions
                    .get(res_t)
                    .map_or(TypeFact::Unknown, |e| e.ty.clone());
                let ternary_id = expressions.len();
                expressions.push(HirExpression {
                    address: events[i].address,
                    ty,
                    kind: ExpressionKind::Ternary {
                        cond: test.expression,
                        then_val,
                        else_val,
                    },
                    format_override: None,
                });
                let mut merged = then_clone;
                merged.op = Op::Select;
                merged.note = None;
                merged.operands = vec![ternary_id];
                merged.format_override = None;
                Some(Event::new(
                    events[i].address,
                    events[i].indent,
                    EventKind::Statement(StatementKind::Instruction {
                        instruction: merged,
                    }),
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(replacement) = matched {
            events.splice(i..=i + 4, std::iter::once(replacement));
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn drop_else_after_terminating_then(events: &mut Vec<Event>) -> bool {
    let eidx = EventIndex::build(events);
    let mut to_remove = vec![false; events.len()];
    let mut changed = false;
    let mut i = 0usize;
    while i < events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            i += 1;
            continue;
        }
        let base_indent = events[i].indent;
        let Some(close_idx) = eidx.open_to_close[i] else {
            i += 1;
            continue;
        };
        let Some(else_idx) = eidx.else_of_open[i] else {
            i += 1;
            continue;
        };
        if else_idx <= i + 1
            || !prev_event_terminates(events, else_idx)
            || else_idx + 1 == close_idx
        {
            i += 1;
            continue;
        }
        // Only batch cleanly when there isn't a nested drop inside the same else range:
        // applying to `else_idx..close_idx` dedents everything inside, then we advance `i`
        // past `else_idx` so nested `if`s inside `else_idx + 1..close_idx` get processed in the
        // same pass without index corruption!
        events[else_idx] = Event::new(
            events[else_idx].address,
            base_indent,
            EventKind::Close(None),
        );
        for ev in &mut events[else_idx + 1..close_idx] {
            ev.indent = ev.indent.saturating_sub(1);
        }
        to_remove[close_idx] = true;
        changed = true;
        i += 1;
    }
    if changed {
        let mut idx = 0usize;
        events.retain(|_| {
            let keep = !to_remove[idx];
            idx += 1;
            keep
        });
    }
    changed
}

pub(super) fn strip_unreachable_after_terminators(events: &mut Vec<Event>) -> bool {
    let eidx = EventIndex::build(events);
    let mut keep = vec![true; events.len()];
    let mut i = 1usize;
    while i < events.len() {
        if events[i - 1].terminates() {
            let term_indent = events[i - 1].indent;
            if matches!(events[i].kind, EventKind::Open(_))
                && events[i].indent == term_indent
                && let Some(c) = eidx.open_to_close[i]
                && c >= i
                && !eidx.has_external_entry(i..c + 1, events)
            {
                for flag in &mut keep[i..=c] {
                    *flag = false;
                }
                i = c + 1;
                continue;
            }
        }
        i += 1;
    }
    let changed = keep.iter().any(|&k| !k);
    if changed {
        let mut idx = 0usize;
        events.retain(|_| {
            let k = keep[idx];
            idx += 1;
            k
        });
    }
    changed
}

pub(super) fn fold_assign_before_return(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let mut remove_mask = vec![false; events.len()];
    let mut changed = false;
    let mut i = 0;
    while i + 1 < events.len() {
        if events[i].indent == events[i + 1].indent
            && let EventKind::Statement(StatementKind::Instruction {
                instruction: assign,
            }) = &events[i].kind
            && let EventKind::Statement(StatementKind::Instruction { instruction: ret }) =
                &events[i + 1].kind
            && ret.op == Op::Return
            && ret.format_override.is_none()
            && assign.format_override.is_none()
            && is_pure_hir_op(assign.op)
            && ret.operands.len() == 1
            && let Some(assign_res) = assign.result
            && let (Some(lhs), Some(ret_var)) = (
                expr_var_name(expressions, assign_res),
                expr_var_name(expressions, ret.operands[0]),
            )
            && lhs == ret_var
        {
            let assign_addr = events[i].address;
            let assign_clone = assign.clone();
            let mut merged = ret.clone();
            if let Some(rhs_expr) = insn_rhs_expr(expressions, assign_addr, &assign_clone) {
                merged.operands = vec![rhs_expr];
                merged.format_override = None;
                events[i + 1].kind = EventKind::Statement(StatementKind::Instruction {
                    instruction: merged,
                });
                remove_mask[i] = true;
                changed = true;
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    if changed {
        let mut idx = 0usize;
        events.retain(|_| {
            let keep = !remove_mask[idx];
            idx += 1;
            keep
        });
    }
    changed
}

pub(super) fn duplicate_trivial_tails(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let mut goto_sites: HashMap<usize, Vec<usize>> = HashMap::new();
    for (idx, ev) in events.iter().enumerate() {
        if let Some(target) = ev.goto() {
            goto_sites.entry(target).or_default().push(idx);
        }
    }
    if goto_sites.is_empty() {
        return false;
    }
    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        let Some(raw_sites) = goto_sites.get(&label) else {
            continue;
        };
        let count = raw_sites.len();
        if count == 0 || count > 12 {
            continue;
        }
        let Some(first_body) = events.get(start + 1) else {
            continue;
        };
        let body_indent = first_body.indent;
        let mut tail_end = None;
        let mut is_noreturn_tail = false;
        if is_infinite_noreturn_loop_at(events, expressions, start + 1) {
            tail_end = Some(start + 3);
            is_noreturn_tail = true;
        } else {
            for (offset, ev) in events[start + 1..].iter().enumerate().take(10) {
                if ev.indent != body_indent
                    || matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. }))
                {
                    break;
                }
                if !matches!(ev.kind, EventKind::Statement(_)) || ev.goto().is_some() {
                    break;
                }
                if let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind
                    && instruction.op == Op::Return
                {
                    tail_end = Some(start + 1 + offset);
                    break;
                }
                if offset <= 1 && is_noreturn_hir_call(expressions, ev) {
                    tail_end = Some(start + 1 + offset);
                    is_noreturn_tail = true;
                    break;
                }
                if offset <= 3
                    && count <= 6
                    && matches!(
                        ev.kind,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Break | Jump::Continue
                        })
                    )
                {
                    let end_cand = start + 1 + offset;
                    let scopes = breakable_scopes_at(events);
                    let target_scope = scopes[end_cand];
                    let same_scope = raw_sites
                        .iter()
                        .all(|&s| !(start..=end_cand).contains(&s) && scopes[s] == target_scope);
                    if same_scope {
                        tail_end = Some(end_cand);
                    }
                    break;
                }
            }
        }
        // Also handle a single short flat `if (...) { ... } <return/noreturn>` tail (e.g. cleanup exit).
        if tail_end.is_none()
            && matches!(first_body.kind, EventKind::Open(Region::If { .. }))
            && count <= 4
        {
            let mut d = 0usize;
            let mut if_close = None;
            let mut ok = true;
            for (offset, ev) in events[start + 1..].iter().enumerate().take(6) {
                if ev.label().is_some() {
                    ok = false;
                    break;
                }
                match &ev.kind {
                    EventKind::Open(Region::If { .. }) if offset == 0 => d = 1,
                    EventKind::Open(_) => {
                        ok = false;
                        break;
                    }
                    EventKind::Close(None) if d == 1 => {
                        if_close = Some(start + 1 + offset);
                        break;
                    }
                    EventKind::Statement(StatementKind::Instruction { .. }) => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok
                && let Some(ic) = if_close
                && let Some(term_ev) = events.get(ic + 1)
                && term_ev.label().is_none()
                && !events[start + 1..=ic + 1]
                    .iter()
                    .any(|ev| ev.goto().is_some())
            {
                let is_ret = matches!(
                    &term_ev.kind,
                    EventKind::Statement(StatementKind::Instruction { instruction })
                        if instruction.op == Op::Return
                );
                let is_nr = is_noreturn_hir_call(expressions, term_ev);
                if is_ret || is_nr {
                    tail_end = Some(ic + 1);
                    is_noreturn_tail = is_nr;
                }
            }
        }
        let Some(end) = tail_end else {
            continue;
        };
        let tail_len = end - start;
        let max_count = if is_noreturn_tail {
            if tail_len == 1 { 8 } else { 5 }
        } else {
            6
        };
        if count > max_count {
            continue;
        }
        let tail_template: Vec<Event> = events[start + 1..=end].to_vec();
        let sites: Vec<usize> = raw_sites
            .iter()
            .copied()
            .filter(|&idx| !(start..=end).contains(&idx))
            .collect();
        if sites.is_empty() || sites.len() != count {
            continue;
        }
        let drop_original = start > 0
            && (events[start - 1].terminates()
                || (matches!(events[start - 1].kind, EventKind::Close(None))
                    && all_cases_terminate(events, start - 1)));
        if drop_original {
            events.drain(start..=end);
        } else {
            events.remove(start);
        }
        let removed_count = if drop_original { end - start + 1 } else { 1 };
        let mut adjusted_sites: Vec<usize> = sites
            .into_iter()
            .map(|idx| {
                if idx > start {
                    idx - removed_count
                } else {
                    idx
                }
            })
            .collect();
        adjusted_sites.sort_unstable();
        for site in adjusted_sites.into_iter().rev() {
            let site_indent = events[site].indent;
            let site_addr = events[site].address;
            let indent_delta = site_indent as isize - body_indent as isize;
            match &events[site].kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(_),
                }) => {
                    let expanded = tail_template.iter().cloned().map(|mut ev| {
                        ev.indent = (ev.indent as isize + indent_delta).max(1) as usize;
                        ev
                    });
                    events.splice(site..=site, expanded);
                }
                EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                    let test = test.clone();
                    let body = tail_template.iter().cloned().map(|mut ev| {
                        ev.indent = (ev.indent as isize + indent_delta + 1).max(1) as usize;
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
                _ => {}
            }
        }
        return true;
    }
    false
}

pub(super) fn structure_forward_gotos(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let eidx = EventIndex::build(events);

    for i in 0..events.len() {
        let base_indent = events[i].indent;
        let EventKind::Statement(StatementKind::ConditionalJump {
            test,
            jump: Jump::Block(label),
        }) = &events[i].kind
        else {
            continue;
        };
        let Some((lidx, wend)) =
            scan_forward_target_past_region_close(events, expressions, &eidx, i + 1, *label)
        else {
            continue;
        };
        let target_is_label = events[lidx].label() == Some(*label);
        if wend <= i + 1 {
            if target_is_label
                && lidx == i + 1
                && !matches!(
                    expressions.get(test.expression).map(|e| &e.kind),
                    Some(ExpressionKind::Call { .. })
                )
            {
                events.remove(i);
                return true;
            }
            continue;
        }
        let refs_to_l = eidx.goto_count(*label);
        if eidx.has_external_entry(i + 1..wend, events) {
            continue;
        }
        let inv_test = invert(expressions, events[i].address, test.clone());
        let addr = events[i].address;
        events[i] = Event::new(
            addr,
            base_indent,
            EventKind::Open(Region::If { test: inv_test }),
        );
        for ev in &mut events[i + 1..wend] {
            if ev.label().is_none() {
                ev.indent += 1;
            }
        }
        let close_addr = events[lidx].address;
        if target_is_label && wend == lidx && refs_to_l == 1 {
            events[lidx] = Event::new(close_addr, base_indent, EventKind::Close(None));
        } else {
            events.insert(
                wend,
                Event::new(close_addr, base_indent, EventKind::Close(None)),
            );
        }
        return true;
    }
    false
}

pub(super) fn scan_forward_target_past_region_close(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    start_after: usize,
    label: usize,
) -> Option<(usize, usize)> {
    let mut depth = 0i32;
    let mut label_idx = None;
    let mut wrap_end = None;
    let mut idx_scan = start_after;
    while idx_scan < events.len() {
        let ev = &events[idx_scan];
        let is_match = ev.label() == Some(label) || ev.bare_goto() == Some(label);
        if depth == 0 && is_match {
            label_idx = Some(idx_scan);
            wrap_end = Some(idx_scan);
            break;
        }
        if depth < 0 {
            match &ev.kind {
                EventKind::Close(None)
                    if eidx.close_to_open[idx_scan].is_some_and(|o| {
                        matches!(
                            events[o].kind,
                            EventKind::Open(Region::If { .. } | Region::Switch { .. })
                        )
                    }) =>
                {
                    idx_scan += 1;
                    continue;
                }
                EventKind::Close(None)
                    if eidx.close_to_open[idx_scan].is_some_and(|o| {
                        matches!(events[o].kind, EventKind::Open(Region::Case { .. }))
                    }) && matches!(
                        events.get(idx_scan + 1).map(|e| &e.kind),
                        Some(EventKind::Close(None))
                    ) && eidx.close_to_open[idx_scan + 1].is_some_and(|o| {
                        matches!(events[o].kind, EventKind::Open(Region::Switch { .. }))
                    }) =>
                {
                    idx_scan += 2;
                    continue;
                }
                EventKind::Close(Some(pt))
                    if eidx.close_to_open[idx_scan].is_some_and(|o| {
                        matches!(events[o].kind, EventKind::Open(Region::DoWhile))
                    }) && is_const_zero_pred(expressions, pt) =>
                {
                    idx_scan += 1;
                    continue;
                }
                EventKind::Open(Region::DoWhile) => {
                    if let Some(next_i) = transparent_dowhile_zero_skip_end(
                        events,
                        expressions,
                        Some(&eidx.open_to_close),
                        idx_scan,
                    ) {
                        idx_scan = next_i;
                        continue;
                    }
                    break;
                }
                EventKind::Else => {
                    let cidx = eidx.else_to_close[idx_scan]?;
                    idx_scan = cidx + 1;
                    continue;
                }
                _ if is_match => {
                    label_idx = Some(idx_scan);
                    break;
                }
                _ => break,
            }
        }
        match &ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Else if depth == 0 => {
                depth = -1;
                if wrap_end.is_none() {
                    wrap_end = Some(idx_scan);
                }
                let cidx = eidx.else_to_close[idx_scan]?;
                idx_scan = cidx + 1;
                continue;
            }
            EventKind::Close(_) => {
                depth -= 1;
                if depth < 0 {
                    let is_transparent = match &ev.kind {
                        EventKind::Close(None) => {
                            if eidx.close_to_open[idx_scan].is_some_and(|o| {
                                matches!(
                                    events[o].kind,
                                    EventKind::Open(Region::If { .. } | Region::Switch { .. })
                                )
                            }) {
                                Some(1usize)
                            } else if eidx.close_to_open[idx_scan].is_some_and(|o| {
                                matches!(events[o].kind, EventKind::Open(Region::Case { .. }))
                            }) && matches!(
                                events.get(idx_scan + 1).map(|e| &e.kind),
                                Some(EventKind::Close(None))
                            ) && eidx.close_to_open[idx_scan + 1].is_some_and(|o| {
                                matches!(events[o].kind, EventKind::Open(Region::Switch { .. }))
                            }) {
                                Some(2usize)
                            } else {
                                None
                            }
                        }
                        EventKind::Close(Some(pt))
                            if eidx.close_to_open[idx_scan].is_some_and(|o| {
                                matches!(events[o].kind, EventKind::Open(Region::DoWhile))
                            }) && is_const_zero_pred(expressions, pt) =>
                        {
                            Some(1usize)
                        }
                        _ => None,
                    };
                    let Some(step) = is_transparent else {
                        break;
                    };
                    if wrap_end.is_none() {
                        wrap_end = Some(idx_scan);
                    }
                    idx_scan += step;
                    continue;
                }
            }
            _ => {}
        }
        idx_scan += 1;
    }
    Some((label_idx?, wrap_end?))
}

pub(super) fn structure_if_end_forward_gotos(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    for open_idx in 0..events.len() {
        if !matches!(events[open_idx].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[open_idx] else {
            continue;
        };
        let base_indent = events[open_idx].indent;
        match eidx.else_of_open[open_idx] {
            None => {
                if close_idx < open_idx + 2 {
                    continue;
                }
                let Some(label) = events[close_idx - 1].bare_goto() else {
                    continue;
                };
                let Some((lidx, wend)) = scan_forward_target_past_region_close(
                    events,
                    expressions,
                    &eidx,
                    close_idx + 1,
                    label,
                ) else {
                    continue;
                };
                let target_is_label = events[lidx].label() == Some(label);
                if wend == close_idx + 1 {
                    events.remove(close_idx - 1);
                    return true;
                }
                if wend <= close_idx + 1
                    || wend - (close_idx + 1) > 300
                    || eidx.has_external_entry(close_idx + 1..wend, events)
                {
                    continue;
                }
                let refs_to_l = eidx.goto_count(label);
                let close_addr = events[lidx].address;
                let else_addr = events[close_idx].address;
                for ev in &mut events[close_idx + 1..wend] {
                    if ev.label().is_none() {
                        ev.indent += 1;
                    }
                }
                if target_is_label && wend == lidx && refs_to_l == 1 {
                    events[lidx] = Event::new(close_addr, base_indent, EventKind::Close(None));
                } else {
                    events.insert(
                        wend,
                        Event::new(close_addr, base_indent, EventKind::Close(None)),
                    );
                }
                events[close_idx] = Event::new(else_addr, base_indent, EventKind::Else);
                events.remove(close_idx - 1);
                return true;
            }
            Some(else_idx) => {
                // Case 4: BOTH `then` and `else` end in bare `goto label;` for the same `label`.
                if else_idx >= open_idx + 2
                    && close_idx >= else_idx + 2
                    && let Some(label) = events[else_idx - 1].bare_goto()
                    && events[close_idx - 1].bare_goto() == Some(label)
                {
                    if !if_fallthrough_reaches_label_or_goto(
                        events,
                        Some(expressions),
                        close_idx + 1,
                        label,
                        true,
                    ) {
                        events.insert(
                            close_idx + 1,
                            Event::new(
                                events[close_idx].address,
                                base_indent,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(label),
                                }),
                            ),
                        );
                    }
                    events.remove(close_idx - 1);
                    events.remove(else_idx - 1);
                    return true;
                }
                // Case 2: `then` arm ends in `goto label;`, and `else` arm falls through.
                if else_idx >= open_idx + 2
                    && close_idx >= else_idx + 2
                    && !prev_event_terminates(events, close_idx)
                    && let Some(label) = events[else_idx - 1].bare_goto()
                    && let Some((lidx, wend)) = scan_forward_target_past_region_close(
                        events,
                        expressions,
                        &eidx,
                        close_idx + 1,
                        label,
                    )
                {
                    let target_is_label = events[lidx].label() == Some(label);
                    if wend == close_idx + 1 {
                        events.remove(else_idx - 1);
                        return true;
                    }
                    if wend > close_idx + 1
                        && wend - (close_idx + 1) <= 300
                        && !eidx.has_external_entry(close_idx + 1..wend, events)
                    {
                        let refs_to_l = eidx.goto_count(label);
                        if target_is_label && wend == lidx && refs_to_l == 1 {
                            events.remove(lidx);
                        }
                        let mut moved: Vec<Event> = events.drain(close_idx + 1..wend).collect();
                        for ev in &mut moved {
                            if ev.label().is_none() {
                                ev.indent += 1;
                            }
                        }
                        events.splice(close_idx..close_idx, moved);
                        events.remove(else_idx - 1);
                        return true;
                    }
                }
                // Case 3: `else` arm ends in `goto label;`, and `then` arm falls through.
                if close_idx >= else_idx + 2
                    && else_idx >= open_idx + 2
                    && !prev_event_terminates(events, else_idx)
                    && let Some(label) = events[close_idx - 1].bare_goto()
                    && let Some((lidx, wend)) = scan_forward_target_past_region_close(
                        events,
                        expressions,
                        &eidx,
                        close_idx + 1,
                        label,
                    )
                {
                    let target_is_label = events[lidx].label() == Some(label);
                    if wend == close_idx + 1 {
                        events.remove(close_idx - 1);
                        return true;
                    }
                    if wend > close_idx + 1
                        && wend - (close_idx + 1) <= 300
                        && !eidx.has_external_entry(close_idx + 1..wend, events)
                    {
                        let refs_to_l = eidx.goto_count(label);
                        if target_is_label && wend == lidx && refs_to_l == 1 {
                            events.remove(lidx);
                        }
                        let mut moved: Vec<Event> = events.drain(close_idx + 1..wend).collect();
                        for ev in &mut moved {
                            if ev.label().is_none() {
                                ev.indent += 1;
                            }
                        }
                        events.remove(close_idx - 1);
                        events.splice(else_idx..else_idx, moved);
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(super) fn if_body_fallthrough_reaches_close(
    events: &[Event],
    eidx: &EventIndex,
    start: usize,
    close_idx: usize,
) -> bool {
    let mut pos = start;
    while pos < close_idx {
        match &events[pos].kind {
            EventKind::Else => {
                let Some(c) = eidx.else_to_close[pos] else {
                    return false;
                };
                if c <= pos || c >= close_idx {
                    return false;
                }
                pos = c + 1;
            }
            EventKind::Close(None) => {
                let Some(o) = eidx.close_to_open[pos] else {
                    return false;
                };
                if !matches!(events[o].kind, EventKind::Open(Region::If { .. })) {
                    return false;
                }
                pos += 1;
            }
            EventKind::Statement(StatementKind::Label { .. }) => {
                pos += 1;
            }
            _ => return false,
        }
    }
    pos == close_idx
}

pub(super) fn absorb_terminating_else_post_suffix(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    for open_idx in 0..events.len() {
        if !matches!(events[open_idx].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(else_idx) = eidx.else_of_open[open_idx] else {
            continue;
        };
        let Some(close_idx) = eidx.open_to_close[open_idx] else {
            continue;
        };
        if else_idx <= open_idx + 1 || close_idx <= else_idx + 1 {
            continue;
        }
        if prev_event_terminates(events, else_idx)
            || is_noreturn_hir_call(expressions, &events[else_idx - 1])
        {
            continue;
        }
        if !(prev_event_terminates(events, close_idx)
            || is_noreturn_hir_call(expressions, &events[close_idx - 1]))
        {
            continue;
        }
        let mut suffix_end = None;
        let then_len = else_idx - (open_idx + 1);
        let else_len = close_idx - (else_idx + 1);
        let max_scan = if then_len <= 6 && else_len >= 12 {
            13
        } else {
            7
        };
        let scan_end = (close_idx + max_scan).min(events.len());
        for (k, ev) in events.iter().enumerate().take(scan_end).skip(close_idx + 1) {
            if ev.label().is_some() {
                break;
            }
            match &ev.kind {
                EventKind::Statement(StatementKind::Instruction { .. })
                | EventKind::Statement(StatementKind::Jump { .. }) => {
                    if ev.terminates() || is_noreturn_hir_call(expressions, ev) {
                        suffix_end = Some(k);
                        break;
                    }
                }
                _ => break,
            }
        }
        let Some(end) = suffix_end else {
            continue;
        };
        let base_indent = events[open_idx].indent;
        let mut suffix: Vec<Event> = events.drain(close_idx + 1..=end).collect();
        for ev in &mut suffix {
            if ev.label().is_none() {
                ev.indent += 1;
            }
        }
        for ev in &mut events[else_idx + 1..close_idx] {
            if ev.label().is_none() {
                ev.indent = ev.indent.saturating_sub(1).max(1);
            }
        }
        events.remove(close_idx);
        let else_addr = events[else_idx].address;
        events[else_idx] = Event::new(else_addr, base_indent, EventKind::Close(None));
        events.splice(else_idx..else_idx, suffix);
        return true;
    }
    false
}

pub(super) fn uninvert_backward_if_label(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for if_open in 0..events.len() {
        let EventKind::Open(Region::If { test }) = &events[if_open].kind else {
            continue;
        };
        if eidx.else_of_open[if_open].is_some() {
            continue;
        }
        let Some(if_close) = eidx.open_to_close[if_open] else {
            continue;
        };
        if if_close <= if_open + 2 || !prev_event_terminates(events, if_close) {
            continue;
        }
        let Some(lbl) = events[if_open + 1].label() else {
            continue;
        };
        let mut pos = if_close + 1;
        let mut found: Option<(usize, bool)> = None;
        for _ in 0..64 {
            let Some(ev) = events.get(pos) else {
                break;
            };
            if matches!(ev.kind, EventKind::Close(_) | EventKind::Else) {
                break;
            }
            let next_pos = match &ev.kind {
                EventKind::Open(_) => {
                    let Some(c) = eidx.open_to_close[pos] else {
                        break;
                    };
                    c + 1
                }
                _ => pos + 1,
            };
            if next_pos == pos + 1 && events[pos].bare_goto() == Some(lbl) {
                found = Some((pos, true));
                break;
            }
            if prev_event_terminates(events, next_pos)
                && events[if_close + 1..next_pos]
                    .iter()
                    .any(|e| e.goto() == Some(lbl))
            {
                found = Some((next_pos - 1, false));
                break;
            }
            pos = next_pos;
        }
        let Some((tail_end, strip_last_goto)) = found else {
            continue;
        };
        if eidx.has_external_entry(if_close + 1..tail_end + 1, events) {
            continue;
        }
        let test = test.clone();
        let if_addr = events[if_open].address;
        let base_indent = events[if_open].indent;
        let close_addr = events[tail_end].address;
        let tail_slice_end = if strip_last_goto {
            tail_end
        } else {
            tail_end + 1
        };
        let tail_slice = &events[if_close + 1..tail_slice_end];
        let mut replacement =
            Vec::with_capacity((tail_slice.len() + 2) + (if_close - (if_open + 1)));
        if !tail_slice.is_empty() {
            let inv_test = invert(expressions, if_addr, test);
            replacement.push(Event::new(
                if_addr,
                base_indent,
                EventKind::Open(Region::If { test: inv_test }),
            ));
            for ev in tail_slice {
                let mut copy = ev.clone();
                if copy.label().is_none() {
                    copy.indent += 1;
                }
                replacement.push(copy);
            }
            replacement.push(Event::new(close_addr, base_indent, EventKind::Close(None)));
        }
        for ev in &events[if_open + 1..if_close] {
            let mut copy = ev.clone();
            if copy.label().is_none() {
                copy.indent = copy.indent.saturating_sub(1).max(1);
            }
            replacement.push(copy);
        }
        events.splice(if_open..=tail_end, replacement);
        return true;
    }
    false
}

pub(super) fn flatten_if_followed_by_term(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for if_open in 0..events.len() {
        let EventKind::Open(Region::If { test }) = &events[if_open].kind else {
            continue;
        };
        if eidx.else_of_open[if_open].is_some() {
            continue;
        }
        let Some(if_close) = eidx.open_to_close[if_open] else {
            continue;
        };
        if if_close <= if_open + 2 || !prev_event_terminates(events, if_close) {
            continue;
        }
        if !events[if_open + 1..if_close]
            .iter()
            .any(|e| e.goto().is_some())
        {
            continue;
        }
        if eidx.has_external_entry(if_open + 1..if_close, events) {
            continue;
        }
        let Some(term_ev) = events.get(if_close + 1) else {
            continue;
        };
        if !matches!(
            term_ev.kind,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Break | Jump::Continue,
            }) | EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: zeus_ir::Op::Return,
                    ..
                },
            })
        ) {
            continue;
        }
        if !matches!(
            events.get(if_close + 2).map(|e| &e.kind),
            None | Some(EventKind::Close(_) | EventKind::Else)
        ) {
            continue;
        }
        let if_addr = events[if_open].address;
        let if_indent = events[if_open].indent;
        let inv_test = invert(expressions, if_addr, test.clone());
        let mut term_copy = term_ev.clone();
        term_copy.indent = if_indent + 1;
        let close_addr = term_copy.address;
        let mut replacement = Vec::with_capacity(3 + (if_close - (if_open + 1)));
        replacement.push(Event::new(
            if_addr,
            if_indent,
            EventKind::Open(Region::If { test: inv_test }),
        ));
        replacement.push(term_copy);
        replacement.push(Event::new(close_addr, if_indent, EventKind::Close(None)));
        for ev in &events[if_open + 1..if_close] {
            let mut copy = ev.clone();
            if copy.label().is_none() {
                copy.indent = copy.indent.saturating_sub(1).max(if_indent);
            }
            replacement.push(copy);
        }
        events.splice(if_open..=if_close + 1, replacement);
        return true;
    }
    false
}

pub(super) fn structure_if_else_absorb(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for open_idx in 0..events.len() {
        if !matches!(events[open_idx].kind, EventKind::Open(Region::If { .. }))
            || eidx.else_of_open[open_idx].is_some()
        {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[open_idx] else {
            continue;
        };
        if close_idx <= open_idx + 1
            || close_idx - open_idx > 800
            || !prev_event_terminates_ex(events, Some(expressions), close_idx)
        {
            continue;
        }

        enum AbsorbForm {
            Bare,
            Cond(usize),
        }

        let mut is_loop_or_sw_stack: Vec<bool> = Vec::new();
        let mut ls_depth = 0usize;
        let mut candidates: Vec<(usize, usize, AbsorbForm)> = Vec::new();
        for pos in open_idx + 1..close_idx {
            match &events[pos].kind {
                EventKind::Open(
                    Region::While { .. }
                    | Region::For { .. }
                    | Region::DoWhile
                    | Region::Switch { .. },
                ) => {
                    is_loop_or_sw_stack.push(true);
                    ls_depth += 1;
                }
                EventKind::Open(_) => {
                    is_loop_or_sw_stack.push(false);
                }
                EventKind::Close(_) => {
                    if is_loop_or_sw_stack.pop() == Some(true) {
                        ls_depth -= 1;
                    }
                }
                _ if ls_depth == 0 => {
                    if let Some(target) = events[pos].bare_goto()
                        && (pos + 1 == close_idx
                            || (pos + 1 < close_idx
                                && if_body_fallthrough_reaches_close(
                                    events,
                                    &eidx,
                                    pos + 1,
                                    close_idx,
                                )))
                    {
                        candidates.push((pos, target, AbsorbForm::Bare));
                    } else if let EventKind::Statement(StatementKind::ConditionalJump {
                        jump: Jump::Block(target),
                        ..
                    }) = &events[pos].kind
                    {
                        let mut depth = 0i32;
                        let mut scan = pos + 1;
                        let mut inner_wend = None;
                        while scan <= close_idx {
                            if scan - pos > 80 {
                                break;
                            }
                            if scan == close_idx {
                                if depth == 0 && scan > pos + 1 {
                                    inner_wend = Some(scan);
                                }
                                break;
                            }
                            match &events[scan].kind {
                                EventKind::Open(_) => depth += 1,
                                EventKind::Else if depth == 0 => {
                                    if scan > pos + 1
                                        && if_body_fallthrough_reaches_close(
                                            events, &eidx, scan, close_idx,
                                        )
                                    {
                                        inner_wend = Some(scan);
                                    }
                                    break;
                                }
                                EventKind::Close(None) if depth == 0 => {
                                    let is_if_close = eidx.close_to_open[scan].is_some_and(|o| {
                                        matches!(events[o].kind, EventKind::Open(Region::If { .. }))
                                    });
                                    if is_if_close
                                        && scan > pos + 1
                                        && if_body_fallthrough_reaches_close(
                                            events, &eidx, scan, close_idx,
                                        )
                                    {
                                        inner_wend = Some(scan);
                                    }
                                    break;
                                }
                                EventKind::Close(_) => {
                                    depth -= 1;
                                    if depth < 0 {
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            scan += 1;
                        }
                        if let Some(iwend) = inner_wend
                            && !eidx.has_external_entry(pos + 1..iwend, events)
                        {
                            candidates.push((pos, *target, AbsorbForm::Cond(iwend)));
                        }
                    }
                }
                _ => {}
            }
        }

        for (g_idx, target, form) in candidates {
            let Some((lidx, wend)) = scan_forward_target_past_region_close(
                events,
                expressions,
                &eidx,
                close_idx + 1,
                target,
            ) else {
                continue;
            };
            let refs_to_l = eidx.goto_count(target);
            if wend <= close_idx + 1
                || wend - (close_idx + 1) > if refs_to_l == 1 { 480 } else { 240 }
                || eidx.has_external_entry(close_idx + 1..wend, events)
            {
                continue;
            }
            let base_indent = events[open_idx].indent;
            let close_addr = events[lidx].address;
            let else_addr = events[close_idx].address;
            for ev in &mut events[close_idx + 1..wend] {
                if ev.label().is_none() {
                    ev.indent += 1;
                }
            }
            if events[lidx].label() == Some(target) && wend == lidx && refs_to_l == 1 {
                events[lidx] = Event::new(close_addr, base_indent, EventKind::Close(None));
            } else {
                events.insert(
                    wend,
                    Event::new(close_addr, base_indent, EventKind::Close(None)),
                );
            }
            events[close_idx] = Event::new(else_addr, base_indent, EventKind::Else);

            match form {
                AbsorbForm::Bare => {
                    events.remove(g_idx);
                }
                AbsorbForm::Cond(inner_wend) => {
                    let g_indent = events[g_idx].indent;
                    let g_addr = events[g_idx].address;
                    let EventKind::Statement(StatementKind::ConditionalJump { test, .. }) =
                        &events[g_idx].kind
                    else {
                        unreachable!();
                    };
                    let inv_test = invert(expressions, g_addr, test.clone());
                    events[g_idx] = Event::new(
                        g_addr,
                        g_indent,
                        EventKind::Open(Region::If { test: inv_test }),
                    );
                    for ev in &mut events[g_idx + 1..inner_wend] {
                        if ev.label().is_none() {
                            ev.indent += 1;
                        }
                    }
                    let end_addr = events[inner_wend - 1].address;
                    events.insert(
                        inner_wend,
                        Event::new(end_addr, g_indent, EventKind::Close(None)),
                    );
                }
            }
            return true;
        }
    }
    false
}

/// Zero-duplication absorption of a trailing `goto L;` out of one arm of an `if`/`else`:
/// - `if (A) { T } else { E; goto L; } S; L:` => `if (A) { T; S; } else { E; }`
/// - `if (A) { T; goto L; } else { E } S; L:` => `if (A) { T; } else { E; S; }`
pub(super) fn absorb_if_else_branch_skip_goto(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    if eidx.goto_sites.is_empty() {
        return false;
    }
    for open_idx in 0..events.len() {
        if !matches!(events[open_idx].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[open_idx] else {
            continue;
        };
        let Some(else_idx) = find_top_level_else_hir(events, open_idx, close_idx) else {
            continue;
        };
        if else_idx <= open_idx + 1 || close_idx <= else_idx + 1 {
            continue;
        }
        // Pattern 1: else arm ends with bare `goto L;`, then arm falls through.
        let (g_idx, target, insert_before) = if let Some(lbl) = events[close_idx - 1].bare_goto()
            && !prev_event_terminates_ex(events, Some(expressions), else_idx)
        {
            (close_idx - 1, lbl, else_idx)
        } else if let Some(lbl) = events[else_idx - 1].bare_goto()
            && !prev_event_terminates_ex(events, Some(expressions), close_idx)
        {
            // Pattern 2: then arm ends with bare `goto L;`, else arm falls through.
            (else_idx - 1, lbl, close_idx)
        } else {
            continue;
        };
        let Some((lidx, wend)) = scan_forward_target_past_region_close(
            events,
            expressions,
            &eidx,
            close_idx + 1,
            target,
        ) else {
            continue;
        };
        if wend <= close_idx + 1
            || wend - (close_idx + 1) > 400
            || eidx.has_external_entry(close_idx + 1..wend, events)
        {
            continue;
        }
        let refs_to_l = eidx.goto_count(target);
        let drop_label = wend == lidx && events[lidx].label() == Some(target) && refs_to_l == 1;
        // Perform removals/drains strictly from highest index to lowest so indices stay valid.
        if drop_label {
            events.remove(lidx);
        }
        let mut suffix: Vec<Event> = events.drain(close_idx + 1..wend).collect();
        for ev in &mut suffix {
            if ev.label().is_none() {
                ev.indent += 1;
            }
        }
        if g_idx > insert_before {
            events.remove(g_idx);
            events.splice(insert_before..insert_before, suffix);
        } else {
            events.splice(insert_before..insert_before, suffix);
            events.remove(g_idx);
        }
        return true;
    }
    false
}

/// Guard-clause inversion:
/// `if (cond) { long_then; } else { short_else; <terminates>; }`
/// => `if (!cond) { short_else; <terminates>; } long_then;`
pub(super) fn invert_if_with_terminating_else(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    let mut i = 0usize;
    while i < events.len() {
        let EventKind::Open(Region::If { test }) = &events[i].kind else {
            i += 1;
            continue;
        };
        let Some(else_idx) = eidx.else_of_open[i] else {
            i += 1;
            continue;
        };
        let Some(close_idx) = eidx.open_to_close[i] else {
            i += 1;
            continue;
        };
        let then_len = else_idx - (i + 1);
        let else_len = close_idx - (else_idx + 1);
        if else_len == 0
            || else_len > 10
            || then_len < 6
            || then_len <= else_len
            || !prev_event_terminates_ex(events, Some(expressions), close_idx)
            || prev_event_terminates_ex(events, Some(expressions), else_idx)
            || eidx.has_external_entry(i + 1..close_idx, events)
        {
            i += 1;
            continue;
        }
        let if_addr = events[i].address;
        let base_indent = events[i].indent;
        let inv_test = invert(expressions, if_addr, test.clone());
        let mut else_body: Vec<Event> = events[else_idx + 1..close_idx].to_vec();
        let mut then_body: Vec<Event> = events[i + 1..else_idx].to_vec();
        for ev in &mut then_body {
            if ev.label().is_none() {
                ev.indent = ev.indent.saturating_sub(1).max(base_indent);
            }
        }
        let mut repl = Vec::with_capacity(2 + else_body.len() + then_body.len());
        repl.push(Event::new(
            if_addr,
            base_indent,
            EventKind::Open(Region::If { test: inv_test }),
        ));
        repl.append(&mut else_body);
        repl.push(Event::new(
            events[else_idx].address,
            base_indent,
            EventKind::Close(None),
        ));
        repl.append(&mut then_body);
        events.splice(i..=close_idx, repl);
        return true;
    }
    false
}

/// Tail-of-scope `else` flattening:
/// `if (cond) { short_then; } else { long_else; } <scope_exit>`
/// => `if (cond) { short_then; <exit_stmt>; } long_else;`
pub(super) fn flatten_tail_if_else_via_scope_exit(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    let scopes = breakable_scopes_at(events);
    for i in 0..events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(else_idx) = eidx.else_of_open[i] else {
            continue;
        };
        let Some(close_idx) = eidx.open_to_close[i] else {
            continue;
        };
        let then_len = else_idx - (i + 1);
        let else_len = close_idx - (else_idx + 1);
        if then_len == 0
            || then_len > 8
            || else_len < 10
            || else_len <= then_len
            || prev_event_terminates_ex(events, Some(expressions), else_idx)
            || eidx.has_external_entry(i + 1..close_idx, events)
        {
            continue;
        }
        let then_has_bad = events[i + 1..else_idx].iter().any(|ev| {
            ev.label().is_some()
                || matches!(
                    ev.kind,
                    EventKind::Open(
                        Region::While { .. }
                            | Region::For { .. }
                            | Region::DoWhile
                            | Region::Switch { .. }
                    )
                )
        });
        if then_has_bad {
            continue;
        }
        let (then_cont_scope, then_break_scope) = scopes[i + 1];
        let mut walk = close_idx + 1;
        let mut exit_ev: Option<Event> = None;
        for _ in 0..32 {
            let Some(ev) = events.get(walk) else {
                break;
            };
            match &ev.kind {
                EventKind::Open(Region::DoWhile) => {
                    if let Some(next_w) = transparent_dowhile_zero_skip_end(
                        events,
                        expressions,
                        Some(&eidx.open_to_close),
                        walk,
                    ) {
                        walk = next_w;
                    } else {
                        break;
                    }
                }
                EventKind::Else => {
                    let Some(ec) = eidx.else_to_close[walk] else {
                        break;
                    };
                    if ec <= walk {
                        break;
                    }
                    walk = ec + 1;
                }
                EventKind::Close(None) => {
                    let Some(o) = eidx.close_to_open[walk] else {
                        break;
                    };
                    match &events[o].kind {
                        EventKind::Open(Region::If { .. }) => {
                            walk += 1;
                        }
                        EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                            if then_cont_scope == Some(o) {
                                exit_ev = Some(Event::new(
                                    ev.address,
                                    events[i].indent + 1,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: Jump::Continue,
                                    }),
                                ));
                            }
                            break;
                        }
                        _ => break,
                    }
                }
                EventKind::Close(Some(pt)) => {
                    if let Some(o) = eidx.close_to_open[walk]
                        && matches!(events[o].kind, EventKind::Open(Region::DoWhile))
                        && is_const_zero_pred(expressions, pt)
                        && then_break_scope == Some(o)
                    {
                        exit_ev = Some(Event::new(
                            ev.address,
                            events[i].indent + 1,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                        ));
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }) => {
                    if then_break_scope == scopes[walk].1 && then_break_scope.is_some() {
                        exit_ev = Some(Event::new(
                            ev.address,
                            events[i].indent + 1,
                            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                        ));
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }) => {
                    if then_cont_scope == scopes[walk].0 && then_cont_scope.is_some() {
                        exit_ev = Some(Event::new(
                            ev.address,
                            events[i].indent + 1,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            }),
                        ));
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Instruction { instruction })
                    if instruction.op == Op::Return =>
                {
                    let mut copy = ev.clone();
                    copy.indent = events[i].indent + 1;
                    exit_ev = Some(copy);
                    break;
                }
                _ => break,
            }
        }
        let Some(exit_stmt) = exit_ev else {
            continue;
        };
        let base_indent = events[i].indent;
        for ev in &mut events[else_idx + 1..close_idx] {
            if ev.label().is_none() {
                ev.indent = ev.indent.saturating_sub(1).max(base_indent);
            }
        }
        events.remove(close_idx);
        events[else_idx] = Event::new(
            events[else_idx].address,
            base_indent,
            EventKind::Close(None),
        );
        events.insert(else_idx, exit_stmt);
        return true;
    }
    false
}

/// Deep nested `if (c_k) { short_k; } else { prefix_{k+1}; if ... }` flattening:
/// Rewrites chains of depth >= 3 (no unnested break/continue, zero trailing statements
/// after inner closes) into a single flat `do { ... } while (0);`.
pub(super) fn flatten_deep_else_chain_to_dowhile0(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    if events.len() > 48_000 {
        return false;
    }
    let eidx = EventIndex::build(events);
    for i in 0..events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(outer_close) = eidx.open_to_close[i] else {
            continue;
        };
        let mut stages: Vec<(Vec<Event>, usize, usize, usize)> = Vec::new();
        let mut cur_if = i;
        let mut deepest_body: Option<(usize, usize)> = None;
        let mut prefix_start = i;
        while let Some(el) = eidx.else_of_open[cur_if] {
            let Some(cl) = eidx.open_to_close[cur_if] else {
                break;
            };
            let then_len = el - (cur_if + 1);
            if then_len == 0
                || then_len > 6
                || prev_event_terminates(events, el)
                || events[cur_if + 1..el].iter().any(|ev| ev.label().is_some())
            {
                break;
            }
            let prefix = if prefix_start < cur_if {
                events[prefix_start..cur_if].to_vec()
            } else {
                Vec::new()
            };
            stages.push((prefix, cur_if, el, cl));
            let mut p = el + 1;
            let mut ok_prefix = true;
            while p < cl {
                if matches!(events[p].kind, EventKind::Open(Region::If { .. })) {
                    break;
                }
                if matches!(
                    events[p].kind,
                    EventKind::Open(_) | EventKind::Close(_) | EventKind::Else
                ) || events[p].label().is_some()
                {
                    ok_prefix = false;
                    break;
                }
                p += 1;
            }
            if ok_prefix
                && p < cl
                && matches!(events[p].kind, EventKind::Open(Region::If { .. }))
                && eidx.open_to_close[p] == Some(cl - 1)
                && eidx.else_of_open[p].is_some()
            {
                prefix_start = el + 1;
                cur_if = p;
                continue;
            }
            deepest_body = Some((el + 1, cl));
            break;
        }
        if stages.len() < 3 {
            continue;
        }
        let Some((deep_start, deep_end)) = deepest_body else {
            continue;
        };
        if eidx.has_external_entry(i + 1..outer_close, events) {
            continue;
        }
        let mut ls_stack: Vec<bool> = Vec::new();
        let mut ls_depth = 0usize;
        let mut has_outer_bc = false;
        for ev in &events[i + 1..outer_close] {
            match &ev.kind {
                EventKind::Open(
                    Region::While { .. }
                    | Region::For { .. }
                    | Region::DoWhile
                    | Region::Switch { .. },
                ) => {
                    ls_stack.push(true);
                    ls_depth += 1;
                }
                EventKind::Open(_) => ls_stack.push(false),
                EventKind::Close(_) => {
                    if ls_stack.pop() == Some(true) {
                        ls_depth -= 1;
                    }
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Break | Jump::Continue,
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Break | Jump::Continue,
                        ..
                    },
                ) if ls_depth == 0 => {
                    has_outer_bc = true;
                    break;
                }
                _ => {}
            }
        }
        if has_outer_bc {
            continue;
        }
        let base_indent = events[i].indent;
        let zero_expr = expressions.len();
        expressions.push(HirExpression {
            kind: ExpressionKind::Constant { value: 0 },
            ty: zeus_types::TypeFact::Bits(32),
            address: events[outer_close].address,
            format_override: None,
        });
        let zero_pred = Predicate {
            expression: zero_expr,
            comparison: None,
            tree: None,
        };
        let mut repl: Vec<Event> = Vec::new();
        repl.push(Event::new(
            events[i].address,
            base_indent,
            EventKind::Open(Region::DoWhile),
        ));
        let body_indent = base_indent + 1;
        for (prefix, if_o, el, _cl) in stages {
            for mut ev in prefix {
                if ev.label().is_none() {
                    ev.indent = body_indent;
                }
                repl.push(ev);
            }
            let if_indent = events[if_o].indent;
            let mut if_open_ev = events[if_o].clone();
            if_open_ev.indent = body_indent;
            repl.push(if_open_ev);
            for mut ev in events[if_o + 1..el].iter().cloned() {
                if ev.label().is_none() {
                    let rel = ev.indent.saturating_sub(if_indent);
                    ev.indent = body_indent + rel;
                }
                repl.push(ev);
            }
            repl.push(Event::new(
                events[el].address,
                body_indent + 1,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ));
            repl.push(Event::new(
                events[el].address,
                body_indent,
                EventKind::Close(None),
            ));
        }
        let deep_base_indent = events[deep_start].indent;
        for mut ev in events[deep_start..deep_end].iter().cloned() {
            if ev.label().is_none() {
                let delta = deep_base_indent.saturating_sub(body_indent);
                ev.indent = ev.indent.saturating_sub(delta).max(body_indent);
            }
            repl.push(ev);
        }
        repl.push(Event::new(
            events[outer_close].address,
            base_indent,
            EventKind::Close(Some(zero_pred)),
        ));
        events.splice(i..=outer_close, repl);
        return true;
    }
    false
}
