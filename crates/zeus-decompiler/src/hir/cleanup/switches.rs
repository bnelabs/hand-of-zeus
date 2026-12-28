#![forbid(unsafe_code)]

use super::*;

pub(super) fn hoist_switch_dominant_exit_goto(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
    allow_step_continue: bool,
) -> bool {
    let eidx = EventIndex::build(events);
    let label_pos = &eidx.label_pos;
    let open_to_close = &eidx.open_to_close;
    let mut scopes = allow_step_continue.then(|| breakable_scopes_at(events));

    for i in 0..events.len() {
        let EventKind::Open(Region::Switch { .. }) = &events[i].kind else {
            continue;
        };
        let Some(c) = open_to_close[i] else {
            continue;
        };
        if c <= i + 1 {
            continue;
        }
        let Some(last_non_close) = events[i + 1..c]
            .iter()
            .rev()
            .find(|ev| !matches!(ev.kind, EventKind::Close(_)))
        else {
            continue;
        };
        let last_non_close_terminates =
            last_non_close.terminates() || is_noreturn_hir_call(expressions, last_non_close);
        let last_case_close = c - 1;
        let last_is_case_close = matches!(events[last_case_close].kind, EventKind::Close(None))
            && eidx.close_to_open[last_case_close]
                .is_some_and(|co| matches!(events[co].kind, EventKind::Open(Region::Case { .. })));
        let last_case_terminates = prev_event_terminates(events, last_case_close)
            || (last_case_close > 0
                && is_noreturn_hir_call(expressions, &events[last_case_close - 1]));
        if !last_non_close_terminates && !(allow_step_continue && last_is_case_close) {
            continue;
        }

        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut has_default_case = false;
        let mut unnested_break_sites: Vec<usize> = Vec::new();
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

        // Late pass (preferred when enabled): hoist dominant exit goto when post-switch falls into
        // optional 0..=2-stmt cast-free step + continue, enclosing loop close, or cast-free return.
        #[allow(clippy::large_enum_variant)]
        enum PostSwitchKind {
            Continue {
                step_evs: Vec<Event>,
                post_consume: usize,
                loop_id: Option<usize>,
            },
            CastFreeReturn {
                ret_ev: Event,
                post_consume: usize,
            },
        }
        if let Some(ref scopes) = scopes
            && unnested_break_sites.len() <= 256
        {
            let resolve_direct_continue = |pos: usize, steps: usize| -> Option<PostSwitchKind> {
                let step_evs = events[c + 1..c + 1 + steps].to_vec();
                let mut cur = pos;
                let mut skipped_label = false;
                while matches!(
                    events.get(cur).map(|e| &e.kind),
                    Some(EventKind::Statement(StatementKind::Label { .. }))
                ) {
                    cur += 1;
                    skipped_label = true;
                }
                match events.get(cur).map(|e| &e.kind) {
                    Some(EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Continue,
                    })) => Some(PostSwitchKind::Continue {
                        step_evs,
                        post_consume: if skipped_label { steps } else { steps + 1 },
                        loop_id: scopes[cur].0,
                    }),
                    Some(EventKind::Close(None))
                        if eidx.close_to_open[cur].is_some_and(|lo| {
                            matches!(
                                events[lo].kind,
                                EventKind::Open(Region::While { .. } | Region::For { .. })
                            )
                        }) =>
                    {
                        Some(PostSwitchKind::Continue {
                            step_evs,
                            post_consume: steps,
                            loop_id: eidx.close_to_open[cur],
                        })
                    }
                    _ => None,
                }
            };
            let post_match = if let Some(found) = resolve_direct_continue(c + 1, 0) {
                Some(found)
            } else if events
                .get(c + 1)
                .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                && let Some(found) = resolve_direct_continue(c + 2, 1)
            {
                Some(found)
            } else if events
                .get(c + 1)
                .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                && events
                    .get(c + 2)
                    .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                && let Some(found) = resolve_direct_continue(c + 3, 2)
            {
                Some(found)
            } else if last_non_close_terminates
                && events.get(c + 1).is_some_and(|e| {
                    return_is_cast_free(e, expressions)
                        || (is_noreturn_hir_call(expressions, e)
                            && count_events_casts(std::slice::from_ref(e), expressions) == 0)
                })
            {
                Some(PostSwitchKind::CastFreeReturn {
                    ret_ev: events[c + 1].clone(),
                    post_consume: 1,
                })
            } else {
                let mut walk = c + 1;
                let mut walked_any = false;
                for _ in 0..16 {
                    match events.get(walk).map(|e| &e.kind) {
                        Some(EventKind::Open(Region::DoWhile)) => {
                            let Some(next_w) =
                                crate::hir::cleanup::transparent_dowhile_zero_skip_end(
                                    events,
                                    expressions,
                                    Some(open_to_close),
                                    walk,
                                )
                            else {
                                break;
                            };
                            walk = next_w;
                            walked_any = true;
                        }
                        Some(EventKind::Else) => {
                            let Some(ec) = eidx.else_to_close[walk] else {
                                break;
                            };
                            if ec <= walk {
                                break;
                            }
                            walk = ec + 1;
                            walked_any = true;
                        }
                        Some(EventKind::Close(None))
                            if eidx.close_to_open[walk].is_some_and(|o| {
                                matches!(events[o].kind, EventKind::Open(Region::If { .. }))
                            }) =>
                        {
                            walk += 1;
                            walked_any = true;
                        }
                        _ => break,
                    }
                }
                if walked_any {
                    let resolve_walked_continue = |pos: usize,
                                                   step_evs: Vec<Event>|
                     -> Option<PostSwitchKind> {
                        let mut cur = pos;
                        while matches!(
                            events.get(cur).map(|e| &e.kind),
                            Some(EventKind::Statement(StatementKind::Label { .. }))
                        ) {
                            cur += 1;
                        }
                        match events.get(cur).map(|e| &e.kind) {
                            Some(EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Continue,
                            })) => Some(PostSwitchKind::Continue {
                                step_evs,
                                post_consume: 0,
                                loop_id: scopes[cur].0,
                            }),
                            Some(EventKind::Close(None))
                                if eidx.close_to_open[cur].is_some_and(|lo| {
                                    matches!(
                                        events[lo].kind,
                                        EventKind::Open(Region::While { .. } | Region::For { .. })
                                    )
                                }) =>
                            {
                                Some(PostSwitchKind::Continue {
                                    step_evs,
                                    post_consume: 0,
                                    loop_id: eidx.close_to_open[cur],
                                })
                            }
                            _ => None,
                        }
                    };
                    if let Some(found) = resolve_walked_continue(walk, Vec::new()) {
                        Some(found)
                    } else if events
                        .get(walk)
                        .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                        && let Some(found) =
                            resolve_walked_continue(walk + 1, vec![events[walk].clone()])
                    {
                        Some(found)
                    } else if events
                        .get(walk)
                        .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                        && events
                            .get(walk + 1)
                            .is_some_and(|e| stmt_is_simple_cast_free(e, expressions))
                        && let Some(found) = resolve_walked_continue(
                            walk + 2,
                            vec![events[walk].clone(), events[walk + 1].clone()],
                        )
                    {
                        Some(found)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            match post_match {
                Some(PostSwitchKind::Continue {
                    step_evs,
                    post_consume,
                    loop_id: Some(loop_id),
                }) if (last_non_close_terminates
                    || (step_evs.is_empty() && last_is_case_close))
                    && match step_evs.len() {
                        0 => unnested_break_sites.len() <= 256,
                        1 if count_events_casts(&step_evs, expressions) == 0 => {
                            unnested_break_sites.len() <= 256
                        }
                        1 => unnested_break_sites.len() <= 80,
                        2 if count_events_casts(&step_evs, expressions) == 0 => {
                            unnested_break_sites.len() <= 48
                        }
                        _ => unnested_break_sites.len() <= 24,
                    }
                    && unnested_break_sites.iter().all(|&s| {
                        let kind_ok = matches!(
                            events[s].kind,
                            EventKind::Statement(
                                StatementKind::Jump { jump: Jump::Break }
                                    | StatementKind::ConditionalJump {
                                        jump: Jump::Break,
                                        ..
                                    }
                            )
                        );
                        kind_ok && scopes[s].0 == Some(loop_id)
                    }) =>
                {
                    let min_sites = if step_evs.is_empty() {
                        2
                    } else if step_evs.len() == 1 && unnested_break_sites.len() > 80 {
                        12
                    } else if step_evs.len() >= 2 && unnested_break_sites.len() > 24 {
                        6
                    } else {
                        4
                    };
                    if let Some((best_t, best_sites)) = target_sites
                        .iter()
                        .filter(|&(&t, v)| {
                            v.len() >= min_sites
                                && !if_fallthrough_reaches_label_or_goto(
                                    events,
                                    Some(expressions),
                                    c + 1,
                                    t,
                                    true,
                                )
                        })
                        .max_by_key(|&(&t, v)| {
                            (
                                v.len(),
                                label_pos.get(&t).is_some_and(|&p| p > c),
                                std::cmp::Reverse(t),
                            )
                        })
                        .map(|(&t, v)| (t, v.clone()))
                    {
                        let sw_addr = events[c].address;
                        let sw_indent = events[i].indent;
                        // 1) Rewrite `best_sites` -> `break;` (indices < c, same len).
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
                        // 2) Splice post-switch step + continue with hoisted `goto best_t;`.
                        events.splice(
                            c + 1..c + 1 + post_consume,
                            [Event::new(
                                sw_addr,
                                sw_indent,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(best_t),
                                }),
                            )],
                        );
                        // 3) If missing `default:`, add `default: [step_evs;] continue;` before `c`.
                        if !has_default_case {
                            let mut def_events = vec![Event::new(
                                sw_addr,
                                sw_indent + 1,
                                EventKind::Open(Region::Case {
                                    values: Vec::new(),
                                    target: sw_addr,
                                    is_default: true,
                                }),
                            )];
                            for mut st in step_evs.clone() {
                                st.indent = sw_indent + 2;
                                def_events.push(st);
                            }
                            def_events.push(Event::new(
                                sw_addr,
                                sw_indent + 2,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Continue,
                                }),
                            ));
                            def_events.push(Event::new(
                                sw_addr,
                                sw_indent + 1,
                                EventKind::Close(None),
                            ));
                            events.splice(c..c, def_events);
                        }
                        // 4) If last `case` fell through into `continue`, close it explicitly before `default`.
                        if !last_non_close_terminates && !last_case_terminates && last_is_case_close
                        {
                            events.insert(
                                last_case_close,
                                Event::new(
                                    events[last_case_close].address,
                                    sw_indent + 2,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: Jump::Continue,
                                    }),
                                ),
                            );
                        }
                        // 5) Rewrite existing `break;` sites (< last_case_close) in reverse order.
                        unnested_break_sites.sort_unstable();
                        for s in unnested_break_sites.into_iter().rev() {
                            if step_evs.is_empty() {
                                if let EventKind::Statement(
                                    StatementKind::Jump { jump }
                                    | StatementKind::ConditionalJump { jump, .. },
                                ) = &mut events[s].kind
                                {
                                    *jump = Jump::Continue;
                                }
                            } else {
                                let s_indent = events[s].indent;
                                let s_addr = events[s].address;
                                match &events[s].kind {
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: Jump::Break,
                                    }) => {
                                        let mut repl = Vec::with_capacity(step_evs.len() + 1);
                                        for mut st in step_evs.clone() {
                                            st.indent = s_indent;
                                            repl.push(st);
                                        }
                                        repl.push(Event::new(
                                            s_addr,
                                            s_indent,
                                            EventKind::Statement(StatementKind::Jump {
                                                jump: Jump::Continue,
                                            }),
                                        ));
                                        events.splice(s..=s, repl);
                                    }
                                    EventKind::Statement(StatementKind::ConditionalJump {
                                        test,
                                        jump: Jump::Break,
                                    }) => {
                                        let test = test.clone();
                                        let mut repl = Vec::with_capacity(step_evs.len() + 3);
                                        repl.push(Event::new(
                                            s_addr,
                                            s_indent,
                                            EventKind::Open(Region::If { test }),
                                        ));
                                        for mut st in step_evs.clone() {
                                            st.indent = s_indent + 1;
                                            repl.push(st);
                                        }
                                        repl.push(Event::new(
                                            s_addr,
                                            s_indent + 1,
                                            EventKind::Statement(StatementKind::Jump {
                                                jump: Jump::Continue,
                                            }),
                                        ));
                                        repl.push(Event::new(
                                            s_addr,
                                            s_indent,
                                            EventKind::Close(None),
                                        ));
                                        events.splice(s..=s, repl);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        return true;
                    }
                }
                Some(PostSwitchKind::CastFreeReturn {
                    ret_ev,
                    post_consume,
                }) if unnested_break_sites.len() <= 24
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
                    }) =>
                {
                    if let Some((best_t, best_sites)) = target_sites
                        .iter()
                        .filter(|&(&t, v)| {
                            v.len() >= 2
                                && label_pos.get(&t).is_none_or(|&p| p < i || p > c)
                                && !if_fallthrough_reaches_label_or_goto(
                                    events,
                                    Some(expressions),
                                    c + 1,
                                    t,
                                    true,
                                )
                        })
                        .max_by_key(|&(&t, v)| {
                            (
                                v.len(),
                                label_pos.get(&t).is_some_and(|&p| p > c),
                                std::cmp::Reverse(t),
                            )
                        })
                        .map(|(&t, v)| (t, v.clone()))
                    {
                        let sw_addr = events[c].address;
                        let sw_indent = events[i].indent;
                        events.splice(
                            c + 1..c + 1 + post_consume,
                            [Event::new(
                                sw_addr,
                                sw_indent,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(best_t),
                                }),
                            )],
                        );
                        if !has_default_case {
                            let mut def_ret = ret_ev.clone();
                            def_ret.indent = sw_indent + 2;
                            events.splice(
                                c..c,
                                [
                                    Event::new(
                                        sw_addr,
                                        sw_indent + 1,
                                        EventKind::Open(Region::Case {
                                            values: Vec::new(),
                                            target: sw_addr,
                                            is_default: true,
                                        }),
                                    ),
                                    def_ret,
                                    Event::new(sw_addr, sw_indent + 1, EventKind::Close(None)),
                                ],
                            );
                        }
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
                }
                _ => {}
            }
        }

        // Pass 3: late-phase no-default, <=12 bare-break switch ending with a terminator can absorb the immediate
        // post-switch block (`<= 16` events for 0 breaks, `<= 6` cast-free for <=2 breaks, or `<= 4` flat cast-free
        // falling through to `best_t` for 3..=12 breaks) into `default:` so interior jumps to `best_t` become `break;`.
        let small_bare_breaks = unnested_break_sites.len() <= 12
            && unnested_break_sites.iter().all(|&s| {
                matches!(
                    events[s].kind,
                    EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                )
            });
        if allow_step_continue
            && (!has_default_case || !unnested_break_sites.is_empty())
            && small_bare_breaks
            && last_non_close_terminates
        {
            let max_post = if unnested_break_sites.is_empty() && !has_default_case {
                48
            } else if unnested_break_sites.is_empty() {
                16
            } else if unnested_break_sites.len() <= 2 {
                6
            } else {
                4
            };
            let mut scan_d = 0usize;
            let mut post_end = c + 1;
            let mut valid_post = true;
            while post_end < events.len() && post_end - (c + 1) < max_post {
                let ev = &events[post_end];
                if scan_d == 0
                    && matches!(
                        ev.kind,
                        EventKind::Statement(StatementKind::Label { .. })
                            | EventKind::Else
                            | EventKind::Close(_)
                    )
                {
                    break;
                }
                match &ev.kind {
                    EventKind::Open(_) => scan_d += 1,
                    EventKind::Close(_) => {
                        let Some(nd) = scan_d.checked_sub(1) else {
                            valid_post = false;
                            break;
                        };
                        scan_d = nd;
                    }
                    _ => {}
                }
                post_end += 1;
                if scan_d == 0 && ev.terminates() {
                    break;
                }
            }
            if scan_d != 0 {
                valid_post = false;
            }
            if valid_post
                && post_end > c + 1
                && (unnested_break_sites.is_empty()
                    || (count_events_casts(&events[c + 1..post_end], expressions) == 0
                        && !events[c + 1..post_end]
                            .iter()
                            .any(|ev| ev.label().is_some())
                        && (unnested_break_sites.len() <= 2
                            || events[c + 1..post_end]
                                .iter()
                                .all(|ev| matches!(ev.kind, EventKind::Statement(_))))))
                && !eidx.has_external_entry(c + 1..post_end, events)
            {
                let mut p_scopes: Vec<CleanupScopeKind> = Vec::new();
                let mut has_unnested_brk = false;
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
                            has_unnested_brk = true;
                            break;
                        }
                        _ => {}
                    }
                }
                let post_terms = prev_event_terminates(events, post_end);
                if !has_unnested_brk
                    && let Some((best_t, best_sites, needs_post_goto)) = target_sites
                        .iter()
                        .filter_map(|(&t, v)| {
                            if label_pos.get(&t).is_some_and(|&p| p >= i && p <= c) {
                                return None;
                            }
                            let reaches = if_fallthrough_reaches_label_or_goto(
                                events,
                                Some(expressions),
                                post_end,
                                t,
                                true,
                            );
                            if unnested_break_sites.len() > 2 && (!reaches || post_terms) {
                                return None;
                            }
                            if !post_terms && !reaches {
                                return None;
                            }
                            let min_s = if unnested_break_sites.len() > 2 {
                                5
                            } else if !unnested_break_sites.is_empty() {
                                3
                            } else if reaches {
                                1
                            } else {
                                2
                            };
                            (v.len() >= min_s).then(|| (t, v.clone(), !reaches))
                        })
                        .max_by_key(|(t, v, needs_pg)| {
                            (
                                v.len(),
                                !*needs_pg,
                                label_pos.get(t).is_some_and(|&p| p > c),
                                std::cmp::Reverse(*t),
                            )
                        })
                {
                    let sw_addr = events[c].address;
                    let sw_indent = events[i].indent;
                    let raw_post_body: Vec<Event> = events.drain(c + 1..post_end).collect();
                    if needs_post_goto {
                        events.insert(
                            c + 1,
                            Event::new(
                                sw_addr,
                                sw_indent,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(best_t),
                                }),
                            ),
                        );
                    }
                    if !has_default_case {
                        let mut post_body = raw_post_body.clone();
                        for ev in &mut post_body {
                            if ev.label().is_none() {
                                ev.indent = ev.indent.saturating_add(2);
                            }
                        }
                        let mut def_events = Vec::with_capacity(post_body.len() + 3);
                        def_events.push(Event::new(
                            sw_addr,
                            sw_indent + 1,
                            EventKind::Open(Region::Case {
                                values: Vec::new(),
                                target: sw_addr,
                                is_default: true,
                            }),
                        ));
                        def_events.extend(post_body);
                        if !post_terms {
                            def_events.push(Event::new(
                                sw_addr,
                                sw_indent + 2,
                                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                            ));
                        }
                        def_events.push(Event::new(sw_addr, sw_indent + 1, EventKind::Close(None)));
                        events.splice(c..c, def_events);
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
                    unnested_break_sites.sort_unstable();
                    for s in unnested_break_sites.into_iter().rev() {
                        let s_indent = events[s].indent;
                        let s_addr = events[s].address;
                        let delta = s_indent as isize - sw_indent as isize;
                        let mut repl = raw_post_body.clone();
                        for ev in &mut repl {
                            if ev.label().is_none() {
                                ev.indent =
                                    (ev.indent as isize + delta).max(s_indent as isize) as usize;
                            }
                        }
                        if !post_terms {
                            repl.push(Event::new(
                                s_addr,
                                s_indent,
                                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                            ));
                        }
                        events.splice(s..=s, repl);
                    }
                    return true;
                }
            }
        }

        // Pass 2: post-switch bare `goto post_t;` reuse.
        if last_non_close_terminates
            && let Some(EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(post_t),
            })) = events.get(c + 1).map(|e| &e.kind)
        {
            let post_t = *post_t;
            let cost = unnested_break_sites.len() + usize::from(!has_default_case);
            if let Some((best_t, best_sites, reaches)) = target_sites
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
                    (v.len() + usize::from(reaches) > cost).then(|| (t, v.clone(), reaches))
                })
                .max_by_key(|(t, v, reaches)| {
                    (
                        v.len() + usize::from(*reaches) - cost,
                        v.len(),
                        label_pos.get(t).is_some_and(|&p| p > c),
                        std::cmp::Reverse(*t),
                    )
                })
            {
                let sw_addr = events[c].address;
                let sw_indent = events[i].indent;
                if reaches {
                    events.remove(c + 1);
                } else {
                    events[c + 1] = Event::new(
                        sw_addr,
                        sw_indent,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Block(best_t),
                        }),
                    );
                }
                if !has_default_case {
                    events.splice(
                        c..c,
                        [
                            Event::new(
                                sw_addr,
                                sw_indent + 1,
                                EventKind::Open(Region::Case {
                                    values: Vec::new(),
                                    target: sw_addr,
                                    is_default: true,
                                }),
                            ),
                            Event::new(
                                sw_addr,
                                sw_indent + 2,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(post_t),
                                }),
                            ),
                            Event::new(sw_addr, sw_indent + 1, EventKind::Close(None)),
                        ],
                    );
                }
                for s in unnested_break_sites {
                    match &mut events[s].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = Jump::Block(post_t);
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
                return true;
            }
        }

        let post_is_loop_continue = {
            let sc = scopes.get_or_insert_with(|| breakable_scopes_at(events));
            sc[i].0.is_some_and(|ol| {
                matches!(
                    events.get(ol).map(|e| &e.kind),
                    Some(EventKind::Open(Region::While { .. } | Region::For { .. }))
                ) && (matches!(
                    events.get(c + 1).map(|e| &e.kind),
                    Some(EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Continue
                    }))
                ) || (matches!(
                    events.get(c + 1).map(|e| &e.kind),
                    Some(EventKind::Close(None))
                ) && eidx.close_to_open[c + 1] == Some(ol)))
            })
        };
        let enclosing_loop_for_cont = post_is_loop_continue.then(|| {
            let sc = scopes.get_or_insert_with(|| breakable_scopes_at(events));
            sc[i].0.unwrap()
        });
        let all_breaks_match_cont = enclosing_loop_for_cont.is_some_and(|ol| {
            let sc = scopes.get_or_insert_with(|| breakable_scopes_at(events));
            unnested_break_sites.iter().all(|&s| sc[s].0 == Some(ol))
        });
        let allow_early_switch_hoist =
            last_non_close_terminates || (allow_step_continue && last_is_case_close);
        let need_default_goto = !has_default_case;
        let need_last_case_goto = !last_non_close_terminates;
        let need_after_lbl = !all_breaks_match_cont
            && (need_default_goto || need_last_case_goto || !unnested_break_sites.is_empty());
        let extra_gotos = if all_breaks_match_cont {
            1
        } else {
            unnested_break_sites.len()
                + usize::from(need_default_goto)
                + usize::from(need_last_case_goto)
                + 1
        };
        let min_sites = extra_gotos + 1;
        let post_is_closed_edge = has_default_case
            && last_case_terminates
            && unnested_break_sites.is_empty()
            && match events.get(c + 1).map(|e| &e.kind) {
                None
                | Some(
                    EventKind::Statement(StatementKind::Label { .. })
                    | EventKind::Statement(StatementKind::Jump { .. })
                    | EventKind::Close(_)
                    | EventKind::Else,
                ) => true,
                Some(EventKind::Statement(StatementKind::Instruction { instruction })) => {
                    instruction.op == Op::Return
                }
                _ => false,
            };
        if allow_early_switch_hoist
            && let Some((best_t, best_sites)) = target_sites
                .iter()
                .filter(|&(&t, v)| {
                    let eff_min = if post_is_closed_edge { 2 } else { min_sites };
                    v.len() >= eff_min
                        && label_pos.get(&t).is_none_or(|&p| p < i || p > c)
                        && !if_fallthrough_reaches_label_or_goto(
                            events,
                            Some(expressions),
                            c + 1,
                            t,
                            true,
                        )
                })
                .max_by_key(|&(&t, v)| {
                    (
                        v.len(),
                        label_pos.get(&t).is_some_and(|&p| p > c),
                        std::cmp::Reverse(t),
                    )
                })
                .map(|(&t, v)| (t, v.clone()))
        {
            let mut next_lbl = max_event_label(events) + 1;
            let after_lbl = if all_breaks_match_cont {
                for s in unnested_break_sites {
                    match &mut events[s].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = Jump::Continue;
                        }
                        _ => {}
                    }
                }
                None
            } else if need_after_lbl {
                let existing_after = events.get(c + 1).and_then(Event::label);
                let lbl = existing_after.unwrap_or_else(|| {
                    let l = next_lbl;
                    next_lbl += 1;
                    l
                });
                for s in unnested_break_sites {
                    match &mut events[s].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = Jump::Block(lbl);
                        }
                        _ => {}
                    }
                }
                Some((lbl, existing_after.is_some()))
            } else {
                None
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
            let sw_addr = events[c].address;
            let sw_indent = events[i].indent;
            // Insert after `c` first so index `c` itself does not shift before optional `default:` insert.
            if let Some((lbl, existed)) = after_lbl
                && !existed
            {
                events.insert(
                    c + 1,
                    Event::new(
                        sw_addr,
                        sw_indent,
                        EventKind::Statement(StatementKind::Label { block: lbl }),
                    ),
                );
            }
            events.insert(
                c + 1,
                Event::new(
                    sw_addr,
                    sw_indent,
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Block(best_t),
                    }),
                ),
            );
            let fall_jump = if all_breaks_match_cont {
                Some(Jump::Continue)
            } else {
                after_lbl.map(|(lbl, _)| Jump::Block(lbl))
            };
            if need_default_goto && let Some(fj) = fall_jump {
                events.splice(
                    c..c,
                    [
                        Event::new(
                            sw_addr,
                            sw_indent + 1,
                            EventKind::Open(Region::Case {
                                values: Vec::new(),
                                target: sw_addr,
                                is_default: true,
                            }),
                        ),
                        Event::new(
                            sw_addr,
                            sw_indent + 2,
                            EventKind::Statement(StatementKind::Jump { jump: fj }),
                        ),
                        Event::new(sw_addr, sw_indent + 1, EventKind::Close(None)),
                    ],
                );
            }
            if need_last_case_goto && let Some(fj) = fall_jump {
                events.insert(
                    last_case_close,
                    Event::new(
                        events[last_case_close].address,
                        sw_indent + 2,
                        EventKind::Statement(StatementKind::Jump { jump: fj }),
                    ),
                );
            }
            return true;
        }
    }
    false
}

pub(super) fn wrap_forward_cleanup_do_while_zero(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let eidx = EventIndex::build(events);
    if eidx.goto_sites.is_empty() {
        return false;
    }
    let scopes = breakable_scopes_at(events);
    // Persistent parent-linked stack arena so per-event recording is O(1) with zero Vec::clone().
    let mut stack_parent: Vec<Option<usize>> = Vec::new();
    let mut stack_entry: Vec<(usize, u8)> = Vec::new();
    let mut stack_depth: Vec<usize> = Vec::new();
    let mut cur_top: Option<usize> = None;
    let mut top_at: Vec<Option<usize>> = Vec::with_capacity(events.len());
    for (idx, ev) in events.iter().enumerate() {
        match ev.kind {
            EventKind::Open(_) => {
                top_at.push(cur_top);
                let depth = cur_top.map_or(1, |t| stack_depth[t] + 1);
                let node = stack_entry.len();
                stack_parent.push(cur_top);
                stack_entry.push((idx, 0));
                stack_depth.push(depth);
                cur_top = Some(node);
            }
            EventKind::Else => {
                if let Some(t) = cur_top {
                    let mut entry = stack_entry[t];
                    entry.1 = entry.1.saturating_add(1);
                    let node = stack_entry.len();
                    stack_parent.push(stack_parent[t]);
                    stack_entry.push(entry);
                    stack_depth.push(stack_depth[t]);
                    cur_top = Some(node);
                }
                top_at.push(cur_top);
            }
            EventKind::Close(_) => {
                cur_top = cur_top.and_then(|t| stack_parent[t]);
                top_at.push(cur_top);
            }
            _ => {
                top_at.push(cur_top);
            }
        }
    }
    let node_depth = |n: Option<usize>| n.map_or(0, |t| stack_depth[t]);
    let stack_starts_with = |mut child: Option<usize>, prefix: Option<usize>| -> bool {
        let p_depth = node_depth(prefix);
        let mut c_depth = node_depth(child);
        if c_depth < p_depth {
            return false;
        }
        while c_depth > p_depth {
            child = child.and_then(|t| stack_parent[t]);
            c_depth -= 1;
        }
        child == prefix
    };
    let entry_at_depth = |mut node: Option<usize>, target_depth: usize| -> Option<(usize, u8)> {
        let mut d = node_depth(node);
        if d <= target_depth {
            return None;
        }
        while d > target_depth + 1 {
            node = node.and_then(|t| stack_parent[t]);
            d -= 1;
        }
        node.map(|t| stack_entry[t])
    };

    type WrapCandidate = (
        usize,
        usize,
        usize,
        usize,
        Vec<usize>,
        Option<(usize, usize)>,
        Vec<usize>,
        Option<(usize, usize, bool)>,
        Vec<usize>,
    );
    let mut best: Option<WrapCandidate> = None;
    for lidx in 1..events.len() {
        let Some(label) = events[lidx].label() else {
            continue;
        };
        let Some(raw_sites) = eidx.goto_sites.get(&label) else {
            continue;
        };
        let l_top = top_at[lidx];
        let l_depth = node_depth(l_top);
        let l_loop = scopes[lidx].0;
        let l_break = scopes[lidx].1;
        let all_sites: Vec<usize> = raw_sites
            .iter()
            .copied()
            .filter(|&idx| {
                idx < lidx && scopes[idx].1 == l_break && stack_starts_with(top_at[idx], l_top)
            })
            .collect();
        if all_sites.is_empty() {
            continue;
        }
        let mut last_tried_start = None;
        for k in 0..all_sites.len() {
            let first_site = all_sites[k];
            let init_start = if node_depth(top_at[first_site]) == l_depth {
                first_site
            } else if let Some((open_idx, _)) = entry_at_depth(top_at[first_site], l_depth) {
                open_idx
            } else {
                continue;
            };
            if last_tried_start == Some(init_start) {
                continue;
            }
            last_tried_start = Some(init_start);
            let wrap_start = init_start;
            if wrap_start >= lidx
                || top_at[wrap_start] != l_top
                || matches!(
                    events[wrap_start].kind,
                    EventKind::Else | EventKind::Close(_)
                )
                || events[wrap_start].indent == 0
                || events[wrap_start..lidx]
                    .iter()
                    .filter(|ev| ev.label().is_none())
                    .any(|ev| ev.indent >= 38)
            {
                continue;
            }
            let covered_sites: Vec<usize> = all_sites
                .iter()
                .copied()
                .filter(|&s| s >= wrap_start)
                .collect();
            if covered_sites.is_empty() {
                continue;
            }
            let mut unnested_continues: Vec<usize> = Vec::new();
            let mut unnested_breaks: Vec<usize> = Vec::new();
            for (rel, ev) in events[wrap_start..lidx].iter().enumerate() {
                let abs = wrap_start + rel;
                match ev.kind {
                    EventKind::Statement(
                        StatementKind::Jump { jump: Jump::Break }
                        | StatementKind::ConditionalJump {
                            jump: Jump::Break, ..
                        },
                    ) if scopes[abs].1 == l_break => {
                        unnested_breaks.push(abs);
                    }
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: Jump::Continue,
                        }
                        | StatementKind::ConditionalJump {
                            jump: Jump::Continue,
                            ..
                        },
                    ) if scopes[abs].0 == l_loop => {
                        unnested_continues.push(abs);
                    }
                    _ => {}
                }
            }
            if covered_sites.len() == 1 {
                let single_nested_or_cond = node_depth(top_at[covered_sites[0]]) > l_depth
                    || matches!(
                        events[covered_sites[0]].kind,
                        EventKind::Statement(StatementKind::ConditionalJump { .. })
                    );
                if !(unnested_breaks.is_empty()
                    && unnested_continues.is_empty()
                    && lidx.saturating_sub(wrap_start) <= 2400
                    && single_nested_or_cond)
                {
                    continue;
                }
            } else if (!unnested_breaks.is_empty() || !unnested_continues.is_empty())
                && covered_sites.len() < unnested_breaks.len() + unnested_continues.len() + 1
            {
                continue;
            }
            let outer_break_target = if unnested_breaks.is_empty() {
                None
            } else if let Some(ob) = l_break
                && let Some(oc) = eidx.open_to_close[ob]
                && lidx < oc
            {
                Some((ob, oc))
            } else {
                continue;
            };
            let outer_cont_target = if unnested_continues.is_empty() {
                None
            } else if let Some(ol) = l_loop
                && let Some(olc) = eidx.open_to_close[ol]
                && lidx < olc
            {
                match &events[ol].kind {
                    EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                        Some((ol, olc, false))
                    }
                    EventKind::Open(Region::DoWhile)
                        if matches!(
                            &events[olc].kind,
                            EventKind::Close(Some(pt)) if is_const_zero_pred(expressions, pt)
                        ) =>
                    {
                        Some((ol, olc, true))
                    }
                    _ => continue,
                }
            } else {
                continue;
            };

            let net_gain = covered_sites
                .len()
                .saturating_sub(unnested_breaks.len() + unnested_continues.len());
            let cand_key = (
                net_gain,
                std::cmp::Reverse(lidx.saturating_sub(wrap_start)),
                std::cmp::Reverse(l_depth),
            );
            let replace = best.as_ref().is_none_or(|b| {
                cand_key
                    > (
                        b.0,
                        std::cmp::Reverse(b.3.saturating_sub(b.2)),
                        std::cmp::Reverse(b.1),
                    )
            });
            if replace {
                best = Some((
                    net_gain,
                    l_depth,
                    wrap_start,
                    lidx,
                    covered_sites,
                    outer_break_target,
                    unnested_breaks,
                    outer_cont_target,
                    unnested_continues,
                ));
            }
        }
    }

    let Some((
        _,
        _,
        wrap_start,
        lidx,
        sites,
        outer_break_target,
        unnested_breaks,
        outer_cont_target,
        unnested_continues,
    )) = best
    else {
        return false;
    };
    let mut next_lbl = max_event_label(events) + 1;
    let mut label_inserts: Vec<(usize, Event)> = Vec::new();
    if let Some((ob, oc)) = outer_break_target {
        let existing_lbl = events.get(oc + 1).and_then(Event::label);
        let after_lbl = existing_lbl.unwrap_or_else(|| {
            let l = next_lbl;
            next_lbl += 1;
            l
        });
        if existing_lbl.is_none() {
            label_inserts.push((
                oc + 1,
                Event::new(
                    events[oc].address,
                    events[ob].indent,
                    EventKind::Statement(StatementKind::Label { block: after_lbl }),
                ),
            ));
        }
        for b in unnested_breaks {
            match &mut events[b].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Block(after_lbl);
                }
                _ => {}
            }
        }
    }
    if let Some((ol, olc, is_dw_zero)) = outer_cont_target {
        let ins_pos = if is_dw_zero { olc + 1 } else { olc };
        let existing_cont = if is_dw_zero {
            events.get(ins_pos).and_then(Event::label).or_else(|| {
                label_inserts
                    .iter()
                    .find_map(|&(p, ref ev)| (p == ins_pos).then(|| ev.label()).flatten())
            })
        } else {
            events
                .get(olc.saturating_sub(1))
                .filter(|_| olc.saturating_sub(1) != lidx)
                .and_then(Event::label)
        };
        let cont_lbl = existing_cont.unwrap_or_else(|| {
            let l = next_lbl;
            next_lbl += 1;
            l
        });
        if existing_cont.is_none() {
            let lbl_indent = if is_dw_zero {
                events[ol].indent
            } else {
                events[ol].indent + 1
            };
            label_inserts.push((
                ins_pos,
                Event::new(
                    events[olc].address,
                    lbl_indent,
                    EventKind::Statement(StatementKind::Label { block: cont_lbl }),
                ),
            ));
        }
        for c in unnested_continues {
            match &mut events[c].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Block(cont_lbl);
                }
                _ => {}
            }
        }
    }
    // Insert highest index first so lower insertion indices (`lidx`, `wrap_start`) remain invariant.
    label_inserts.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (pos, ev) in label_inserts {
        events.insert(pos, ev);
    }
    let wrap_indent = events[wrap_start].indent;
    for s in sites {
        match &mut events[s].kind {
            EventKind::Statement(StatementKind::Jump { jump })
            | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                *jump = Jump::Break;
            }
            _ => {}
        }
    }
    for ev in &mut events[wrap_start..lidx] {
        if ev.label().is_none() {
            ev.indent += 1;
        }
    }
    let start_addr = events[wrap_start].address;
    let end_addr = events[lidx].address;
    let zero_id = expressions.len();
    expressions.push(HirExpression {
        address: end_addr,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 0 },
        format_override: None,
    });
    let zero_pred = Predicate {
        expression: zero_id,
        comparison: None,
        tree: None,
    };
    events.insert(
        lidx,
        Event::new(end_addr, wrap_indent, EventKind::Close(Some(zero_pred))),
    );
    events.insert(
        wrap_start,
        Event::new(start_addr, wrap_indent, EventKind::Open(Region::DoWhile)),
    );
    true
}

#[cfg(test)]
pub(super) fn wrap_same_target_subrange_do_while_zero(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let eidx = EventIndex::build(events);
    wrap_same_target_subrange_do_while_zero_cached(events, expressions, &eidx)
}

pub(super) fn wrap_same_target_subrange_do_while_zero_cached(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    eidx: &EventIndex,
) -> bool {
    if eidx.goto_sites.is_empty() {
        return false;
    }
    let mut scopes_opt: Option<Vec<(Option<usize>, Option<usize>)>> = None;
    let mut parent_ranges: Vec<(usize, usize, usize)> = Vec::new();
    if !events.is_empty() {
        parent_ranges.push((0, events.len(), 1));
    }
    for (o, ev) in events.iter().enumerate() {
        let EventKind::Open(region) = &ev.kind else {
            continue;
        };
        let Some(c) = eidx.open_to_close[o] else {
            continue;
        };
        if c <= o + 1 {
            continue;
        }
        let inner_indent = ev.indent + 1;
        if matches!(region, Region::If { .. })
            && let Some(el) = eidx.else_of_open[o]
        {
            parent_ranges.push((o + 1, el, inner_indent));
            parent_ranges.push((el + 1, c, inner_indent));
        } else {
            parent_ranges.push((o + 1, c, inner_indent));
        }
    }

    struct ItemInfo {
        s: usize,
        e: usize,
        is_barrier: bool,
        gotos: Vec<(usize, usize)>,
        breaks: Vec<usize>,
        conts: Vec<usize>,
    }

    struct SubrangeWrapCand {
        gain: usize,
        span_len: usize,
        span_start: usize,
        span_end: usize,
        base_indent: usize,
        target: usize,
        sites: Vec<usize>,
        ends_term: bool,
        ft_reaches: bool,
        outer_break: Option<(usize, usize, Vec<usize>)>,
        outer_cont: Option<(usize, usize, bool, Vec<usize>)>,
    }

    let mut best: Option<SubrangeWrapCand> = None;

    for (body_start, body_end, base_indent) in parent_ranges {
        if body_end <= body_start + 1 {
            continue;
        }
        let mut items: Vec<ItemInfo> = Vec::new();
        let mut pos = body_start;
        while pos < body_end {
            let (s, e) = match &events[pos].kind {
                EventKind::Open(_) => {
                    if let Some(c) = eidx.open_to_close[pos]
                        && c < body_end
                    {
                        (pos, c + 1)
                    } else {
                        (pos, pos + 1)
                    }
                }
                _ => (pos, pos + 1),
            };
            let is_barrier = matches!(
                events[s].kind,
                EventKind::Open(Region::Case { .. }) | EventKind::Close(_) | EventKind::Else
            );
            let mut item_gotos: Vec<(usize, usize)> = Vec::new();
            let mut item_breaks: Vec<usize> = Vec::new();
            let mut item_conts: Vec<usize> = Vec::new();
            if !is_barrier {
                let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
                for (rel, ev) in events[s..e].iter().enumerate() {
                    let abs = s + rel;
                    match &ev.kind {
                        EventKind::Open(
                            Region::While { .. } | Region::For { .. } | Region::DoWhile,
                        ) => {
                            rel_scopes.push(CleanupScopeKind::Loop(abs));
                        }
                        EventKind::Open(Region::Switch { .. }) => {
                            rel_scopes.push(CleanupScopeKind::Switch(abs));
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
                        ) if !rel_scopes.iter().any(|sc| {
                            matches!(sc, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                        }) =>
                        {
                            item_breaks.push(abs);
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
                            .any(|sc| matches!(sc, CleanupScopeKind::Loop(_))) =>
                        {
                            item_conts.push(abs);
                        }
                        EventKind::Statement(
                            StatementKind::Jump {
                                jump: Jump::Block(t),
                            }
                            | StatementKind::ConditionalJump {
                                jump: Jump::Block(t),
                                ..
                            },
                        ) if !rel_scopes.iter().any(|sc| {
                            matches!(sc, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                        }) =>
                        {
                            item_gotos.push((abs, *t));
                        }
                        _ => {}
                    }
                }
            }
            items.push(ItemInfo {
                s,
                e,
                is_barrier,
                gotos: item_gotos,
                breaks: item_breaks,
                conts: item_conts,
            });
            pos = e;
        }

        let mut seg_idx = 0usize;
        while seg_idx < items.len() {
            while seg_idx < items.len() && items[seg_idx].is_barrier {
                seg_idx += 1;
            }
            let seg_first = seg_idx;
            while seg_idx < items.len() && !items[seg_idx].is_barrier {
                seg_idx += 1;
            }
            if seg_idx <= seg_first {
                continue;
            }
            let seg = &items[seg_first..seg_idx];
            let mut by_target: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
            for (item_i, item) in seg.iter().enumerate() {
                for &(site, tgt) in &item.gotos {
                    let is_ext_item = eidx
                        .label_pos
                        .get(&tgt)
                        .is_none_or(|&p| p < item.s || p >= item.e);
                    if is_ext_item {
                        by_target.entry(tgt).or_default().push((item_i, site));
                    }
                }
            }
            for (tgt, raw_list) in by_target {
                let p_tgt = eidx.label_pos.get(&tgt).copied();
                let list: Vec<(usize, usize)> = if let Some(p) = p_tgt
                    && raw_list.iter().any(|&(k, _)| seg[k].e <= p)
                    && raw_list.iter().any(|&(k, _)| seg[k].s >= p)
                {
                    raw_list
                        .into_iter()
                        .filter(|&(k, _)| seg[k].e <= p)
                        .collect()
                } else {
                    raw_list
                };
                if list.len() < 2 {
                    continue;
                }
                let n_sites = list.len();
                for a in 0..n_sites.saturating_sub(1) {
                    let b_max = if n_sites > 48 {
                        (a + 48).min(n_sites - 1)
                    } else {
                        n_sites - 1
                    };
                    let mut b_indices: Vec<usize> = ((a + 1)..=b_max).collect();
                    if b_max < n_sites - 1 {
                        b_indices.push(n_sites - 1);
                    }
                    for b in b_indices {
                        let first_k = list[a].0;
                        let last_k = list[b].0;
                        let span_start = seg[first_k].s;
                        let span_end = seg[last_k].e;
                        let mut ext_k: Option<usize> = None;
                        let mut direct_tgt_end: Option<usize> = None;
                        if !prev_event_terminates(events, span_end) {
                            for (k_ext, it) in seg.iter().enumerate().skip(last_k + 1) {
                                if events[it.s].label() == Some(tgt) {
                                    direct_tgt_end = Some(it.s);
                                    break;
                                }
                                if !it.breaks.is_empty()
                                    || !it.conts.is_empty()
                                    || p_tgt.is_some_and(|p| p >= span_start && p < it.e)
                                {
                                    break;
                                }
                                if prev_event_terminates(events, it.e)
                                    || (it.e > 0
                                        && is_noreturn_hir_call(expressions, &events[it.e - 1]))
                                {
                                    ext_k = Some(k_ext);
                                    break;
                                }
                            }
                        }
                        let (end_item_k, try_end) = if let Some(t_pos) = direct_tgt_end {
                            (last_k, t_pos)
                        } else if let Some(k_ext) = ext_k {
                            (k_ext, seg[k_ext].e)
                        } else {
                            (last_k, span_end)
                        };
                        let is_full_dw0 = span_start == body_start
                            && try_end == body_end
                            && body_start > 0
                            && matches!(
                                events[body_start - 1].kind,
                                EventKind::Open(Region::DoWhile)
                            );
                        if p_tgt.is_some_and(|p| p >= span_start && p < try_end)
                            || events[span_start..try_end]
                                .iter()
                                .filter(|ev| ev.label().is_none())
                                .any(|ev| ev.indent >= 38)
                        {
                            continue;
                        }
                        let mut wrap_sites: Vec<usize> = Vec::new();
                        let mut unnested_breaks: Vec<usize> = Vec::new();
                        let mut unnested_conts: Vec<usize> = Vec::new();
                        for it in &seg[first_k..=end_item_k] {
                            for &(site, site_tgt) in &it.gotos {
                                if site_tgt == tgt {
                                    wrap_sites.push(site);
                                }
                            }
                            unnested_breaks.extend_from_slice(&it.breaks);
                            unnested_conts.extend_from_slice(&it.conts);
                        }
                        if wrap_sites.len() < 2 {
                            continue;
                        }
                        let outer_break = if unnested_breaks.is_empty() {
                            None
                        } else {
                            let scopes =
                                scopes_opt.get_or_insert_with(|| breakable_scopes_at(events));
                            if let Some(ob) = scopes[span_start].1
                                && let Some(oc) = eidx.open_to_close[ob]
                                && try_end <= oc
                            {
                                Some((ob, oc, unnested_breaks))
                            } else {
                                continue;
                            }
                        };
                        let outer_cont = if unnested_conts.is_empty() {
                            None
                        } else {
                            let scopes =
                                scopes_opt.get_or_insert_with(|| breakable_scopes_at(events));
                            if let Some(ol) = scopes[span_start].0
                                && let Some(olc) = eidx.open_to_close[ol]
                                && try_end <= olc
                            {
                                match &events[ol].kind {
                                    EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                                        Some((ol, olc, false, unnested_conts))
                                    }
                                    EventKind::Open(Region::DoWhile)
                                        if matches!(
                                            &events[olc].kind,
                                            EventKind::Close(Some(pt))
                                                if is_const_zero_pred(expressions, pt)
                                        ) =>
                                    {
                                        Some((ol, olc, true, unnested_conts))
                                    }
                                    _ => continue,
                                }
                            } else {
                                continue;
                            }
                        };
                        let ends_term =
                            prev_event_terminates_ex(events, Some(expressions), try_end)
                                || (try_end > 0
                                    && is_noreturn_hir_call(expressions, &events[try_end - 1]));
                        let ft_reaches = if_fallthrough_reaches_label_or_goto(
                            events,
                            Some(expressions),
                            try_end,
                            tgt,
                            true,
                        );
                        let bc_gotos = outer_break.as_ref().map_or(0, |b| b.2.len())
                            + outer_cont.as_ref().map_or(0, |c| c.3.len());
                        let new_gotos = usize::from(!ends_term && !ft_reaches)
                            + usize::from(!ft_reaches)
                            + bc_gotos;
                        if wrap_sites.len() <= new_gotos {
                            continue;
                        }
                        let gain = wrap_sites.len() - new_gotos;
                        if is_full_dw0 && (ft_reaches || wrap_sites.len() < 2 || gain < 1) {
                            continue;
                        }
                        let span_len = try_end - span_start;
                        let replace = best.as_ref().is_none_or(|prev_b| {
                            (gain, wrap_sites.len(), std::cmp::Reverse(span_len))
                                > (
                                    prev_b.gain,
                                    prev_b.sites.len(),
                                    std::cmp::Reverse(prev_b.span_len),
                                )
                        });
                        if replace {
                            best = Some(SubrangeWrapCand {
                                gain,
                                span_len,
                                span_start,
                                span_end: try_end,
                                base_indent,
                                target: tgt,
                                sites: wrap_sites,
                                ends_term,
                                ft_reaches,
                                outer_break,
                                outer_cont,
                            });
                        }
                    }
                }
            }
        }
    }

    let Some(cand) = best else {
        return false;
    };
    let open_addr = events[cand.span_start].address;
    let close_addr = events[cand.span_end - 1].address;
    let mut next_lbl = max_event_label(events) + 1;
    let mut label_inserts: Vec<(usize, Event)> = Vec::new();
    if let Some((ob, oc, breaks)) = cand.outer_break {
        let existing = events.get(oc + 1).and_then(Event::label);
        let after_lbl = existing.unwrap_or_else(|| {
            let l = next_lbl;
            next_lbl += 1;
            l
        });
        if existing.is_none() {
            label_inserts.push((
                oc + 1,
                Event::new(
                    events[oc].address,
                    events[ob].indent,
                    EventKind::Statement(StatementKind::Label { block: after_lbl }),
                ),
            ));
        }
        for b in breaks {
            match &mut events[b].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Block(after_lbl);
                }
                _ => {}
            }
        }
    }
    if let Some((ol, olc, is_dw_zero, conts)) = cand.outer_cont {
        let ins_pos = if is_dw_zero { olc + 1 } else { olc };
        let existing = if is_dw_zero {
            events.get(ins_pos).and_then(Event::label).or_else(|| {
                label_inserts
                    .iter()
                    .find_map(|&(p, ref ev)| (p == ins_pos).then(|| ev.label()).flatten())
            })
        } else {
            events
                .get(olc.saturating_sub(1))
                .filter(|_| olc.saturating_sub(1) != cand.span_end)
                .and_then(Event::label)
        };
        let cont_lbl = existing.unwrap_or_else(|| {
            let l = next_lbl;
            next_lbl += 1;
            l
        });
        if existing.is_none() {
            let lbl_indent = if is_dw_zero {
                events[ol].indent
            } else {
                events[ol].indent + 1
            };
            label_inserts.push((
                ins_pos,
                Event::new(
                    events[olc].address,
                    lbl_indent,
                    EventKind::Statement(StatementKind::Label { block: cont_lbl }),
                ),
            ));
        }
        for c in conts {
            match &mut events[c].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Block(cont_lbl);
                }
                _ => {}
            }
        }
    }
    for site in cand.sites {
        match &mut events[site].kind {
            EventKind::Statement(StatementKind::Jump { jump })
            | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                *jump = Jump::Break;
            }
            _ => {}
        }
    }
    for ev in &mut events[cand.span_start..cand.span_end] {
        if ev.label().is_none() {
            ev.indent += 1;
        }
    }
    let zero_id = expressions.len();
    expressions.push(HirExpression {
        address: close_addr,
        ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 0 },
        format_override: None,
    });
    let zero_pred = Predicate {
        expression: zero_id,
        comparison: None,
        tree: None,
    };
    let mut suffix: Vec<Event> = Vec::with_capacity(4);
    if !cand.ends_term && !cand.ft_reaches {
        let existing_after = events.get(cand.span_end).and_then(Event::label);
        let after_lbl = existing_after.unwrap_or(next_lbl);
        suffix.push(Event::new(
            close_addr,
            cand.base_indent + 1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(after_lbl),
            }),
        ));
        suffix.push(Event::new(
            close_addr,
            cand.base_indent,
            EventKind::Close(Some(zero_pred)),
        ));
        suffix.push(Event::new(
            close_addr,
            cand.base_indent,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(cand.target),
            }),
        ));
        if existing_after.is_none() {
            suffix.push(Event::new(
                close_addr,
                cand.base_indent,
                EventKind::Statement(StatementKind::Label { block: after_lbl }),
            ));
        }
    } else {
        suffix.push(Event::new(
            close_addr,
            cand.base_indent,
            EventKind::Close(Some(zero_pred)),
        ));
        if !cand.ft_reaches {
            suffix.push(Event::new(
                close_addr,
                cand.base_indent,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(cand.target),
                }),
            ));
        }
    }
    label_inserts.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (pos, ev) in label_inserts {
        events.insert(pos, ev);
    }
    events.splice(cand.span_end..cand.span_end, suffix);
    events.insert(
        cand.span_start,
        Event::new(
            open_addr,
            cand.base_indent,
            EventKind::Open(Region::DoWhile),
        ),
    );
    true
}

pub(super) fn all_cases_terminate(events: &[Event], switch_close_idx: usize) -> bool {
    let close_indent = events[switch_close_idx].indent;
    let mut open_idx = None;
    let mut depth = 0usize;
    for k in (0..=switch_close_idx).rev() {
        match events[k].kind {
            EventKind::Close(_) => depth += 1,
            EventKind::Open(Region::Switch { .. })
                if depth == 1 && events[k].indent == close_indent =>
            {
                open_idx = Some(k);
                break;
            }
            EventKind::Open(_) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    let Some(open_idx) = open_idx else {
        return false;
    };
    let mut k = open_idx + 1;
    let mut saw_case = false;
    while k < switch_close_idx {
        if let EventKind::Open(Region::Case { .. }) = &events[k].kind
            && events[k].indent == close_indent + 1
            && let Some(case_close) = find_matching_close(events, k)
        {
            saw_case = true;
            if case_close <= k + 1 || !events[case_close - 1].terminates() {
                return false;
            }
            k = case_close + 1;
            continue;
        }
        k += 1;
    }
    saw_case
}

pub(super) fn wrap_switch_second_exit_in_do_while_zero(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let eidx = EventIndex::build(events);
    for i in 0..events.len() {
        let EventKind::Open(Region::Switch { .. }) = &events[i].kind else {
            continue;
        };
        let Some(c) = eidx.open_to_close[i] else {
            continue;
        };
        if c + 1 >= events.len() || c <= i + 1 {
            continue;
        }
        // Only wrap when the switch is immediately followed by a safe non-break/non-continue terminator.
        let post_ev = &events[c + 1];
        let post_t = match &post_ev.kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(t),
            }) => Some(*t),
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction { op: Op::Return, .. },
            }) => None,
            _ if is_noreturn_hir_call(expressions, post_ev) => None,
            _ => continue,
        };
        if eidx.has_external_entry(i + 1..c + 2, events) {
            continue;
        }
        if events[i..=c + 1]
            .iter()
            .filter(|ev| ev.label().is_none())
            .any(|ev| ev.indent >= 38)
        {
            continue;
        }

        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut has_unnested_continue = false;
        let mut target_sites: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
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
                    has_unnested_continue = true;
                    break;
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
        if has_unnested_continue {
            continue;
        }

        let Some((best2, sites, reaches_best2)) = target_sites
            .into_iter()
            .filter_map(|(t, v)| {
                if Some(t) == post_t
                    || eidx
                        .label_pos
                        .get(&t)
                        .is_some_and(|&p| p >= i && p <= c + 1)
                {
                    return None;
                }
                let reaches =
                    if_fallthrough_reaches_label_or_goto(events, Some(expressions), c + 2, t, true);
                let min_sites = if reaches { 1 } else { 2 };
                (v.len() >= min_sites).then_some((t, v, reaches))
            })
            .max_by_key(|(t, v, reaches)| {
                (
                    v.len() + usize::from(*reaches),
                    eidx.label_pos.get(t).is_some_and(|&p| p > c + 1),
                    std::cmp::Reverse(*t),
                )
            })
        else {
            continue;
        };

        let wrap_indent = events[i].indent;
        let open_addr = events[i].address;
        let close_addr = events[c + 1].address;
        for s in sites {
            match &mut events[s].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Continue;
                }
                _ => {}
            }
        }
        for ev in &mut events[i..=c + 1] {
            if ev.label().is_none() {
                ev.indent += 1;
            }
        }
        let zero_id = expressions.len();
        expressions.push(HirExpression {
            address: close_addr,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        });
        let zero_pred = Predicate {
            expression: zero_id,
            comparison: None,
            tree: None,
        };
        if !reaches_best2 {
            events.insert(
                c + 2,
                Event::new(
                    close_addr,
                    wrap_indent,
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Block(best2),
                    }),
                ),
            );
        }
        events.insert(
            c + 2,
            Event::new(close_addr, wrap_indent, EventKind::Close(Some(zero_pred))),
        );
        events.insert(
            i,
            Event::new(open_addr, wrap_indent, EventKind::Open(Region::DoWhile)),
        );
        return true;
    }
    false
}
