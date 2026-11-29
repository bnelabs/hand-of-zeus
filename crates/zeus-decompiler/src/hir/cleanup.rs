use super::{Event, EventKind, Jump, Predicate, Region, StatementKind};
use std::collections::{BTreeMap, BTreeSet};
use zeus_ir::Op;

impl Event {
    fn label(&self) -> Option<usize> {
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

pub(crate) fn cleanup_control_flow(
    events: &mut Vec<Event>,
    mut invert: impl FnMut(u64, Predicate) -> Predicate,
) {
    for _ in 0..32 {
        let mut changed = forward_trampolines(events);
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
                events[index + 1..]
                    .iter()
                    .map_while(Event::label)
                    .any(|label| label == target)
                    .then_some(index)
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
                let test = invert(first.address, test.clone());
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
        changed |= inline_one_tail(events);
        changed |= collapse_ternary_diamonds(events);
        changed |= drop_else_after_terminating_then(events);
        if !changed {
            break;
        }
    }
    lift_for_loops(events);
    let needed: BTreeSet<_> = events.iter().filter_map(Event::goto).collect();
    events.retain(|event| event.label().is_none_or(|label| needed.contains(&label)));
    let mut empty_arms = BTreeSet::new();
    for i in 1..events.len() {
        if matches!(events[i].kind, EventKind::Else)
            && events[i].indent == events[i - 1].indent
            && let EventKind::Open(Region::If { test }) = &events[i - 1].kind
        {
            let test = invert(events[i - 1].address, test.clone());
            events[i - 1].kind = EventKind::Open(Region::If { test });
            empty_arms.insert(i);
        }
    }
    remove(events, &empty_arms);
}

fn remove(events: &mut Vec<Event>, indices: &BTreeSet<usize>) -> bool {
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

fn forward_trampolines(events: &mut Vec<Event>) -> bool {
    let chains: BTreeMap<_, _> = events
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let label = pair[0].label()?;
            let target = pair[1].bare_goto()?;
            (label != target && index > 0 && events[index - 1].terminates())
                .then_some((label, (target, index)))
        })
        .collect();
    let mut indices = BTreeSet::new();
    let mut forwarded = BTreeMap::new();
    for (&label, &(_, index)) in &chains {
        let mut seen = BTreeSet::new();
        let mut target = label;
        while let Some(&(next, _)) = chains.get(&target) {
            if !seen.insert(target) {
                break;
            }
            target = next;
        }
        if !chains.contains_key(&target) {
            forwarded.insert(label, target);
            indices.extend([index, index + 1]);
        }
    }
    if forwarded.is_empty() {
        return false;
    }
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
        }
    }
    remove(events, &indices)
}

fn inline_one_tail(events: &mut Vec<Event>) -> bool {
    let mut refs = BTreeMap::new();
    for target in events.iter().filter_map(Event::goto) {
        *refs.entry(target).or_insert(0) += 1;
    }
    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        if refs.get(&label) != Some(&1) || start == 0 || !events[start - 1].terminates() {
            continue;
        }
        let end = events[start + 1..]
            .iter()
            .take(4)
            .take_while(|event| {
                matches!(event.kind, EventKind::Statement(_)) && event.label().is_none()
            })
            .position(Event::terminates)
            .map(|offset| start + 1 + offset);
        let Some(end) = end else {
            continue;
        };
        let caller = events.iter().enumerate().find_map(|(index, event)| {
            if let EventKind::Statement(StatementKind::ConditionalJump {
                test,
                jump: Jump::Block(target),
            }) = &event.kind
                && *target == label
                && !(start..=end).contains(&index)
            {
                Some((index, event.address, event.indent, test.clone()))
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

fn split_simple_assign(text: &str) -> Option<(&str, &str)> {
    let trimmed = text.trim().strip_suffix(';')?;
    let (lhs, rhs) = trimmed.split_once(" = ")?;
    let lhs = lhs.trim();
    if lhs.is_empty() || !lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((lhs, rhs.trim()))
}

fn is_pure_hir_op(op: Op) -> bool {
    !op.has_side_effects()
        && !matches!(
            op,
            Op::Call
                | Op::CallInd
                | Op::CallOther
                | Op::Unimplemented
                | Op::X86InvalidOpcode
                | Op::X86Breakpoint
        )
}

fn collapse_ternary_diamonds(events: &mut Vec<Event>) -> bool {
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
            && is_pure_hir_op(then_insn.op)
            && is_pure_hir_op(else_insn.op)
            && let Some((lhs_t, rhs_t)) = split_simple_assign(&then_insn.text)
            && let Some((lhs_e, rhs_e)) = split_simple_assign(&else_insn.text)
            && lhs_t == lhs_e
        {
            let mut merged = then_insn.clone();
            merged.op = Op::Select;
            merged.text = format!("{lhs_t} = ({}) ? ({rhs_t}) : ({rhs_e});", test.text);
            Some(Event::new(
                events[i].address,
                events[i].indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: merged,
                }),
            ))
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

fn find_matching_close(events: &[Event], open_idx: usize) -> Option<usize> {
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

fn drop_else_after_terminating_then(events: &mut Vec<Event>) -> bool {
    for i in 0..events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let base_indent = events[i].indent;
        let Some(close_idx) = find_matching_close(events, i) else {
            continue;
        };
        // Find top-level Else belonging to this If
        let mut depth = 0usize;
        let mut else_idx = None;
        for (k, ev) in events.iter().enumerate().take(close_idx).skip(i + 1) {
            match ev.kind {
                EventKind::Open(_) => depth += 1,
                EventKind::Close(_) => depth = depth.saturating_sub(1),
                EventKind::Else if depth == 0 => {
                    else_idx = Some(k);
                    break;
                }
                _ => {}
            }
        }
        let Some(else_idx) = else_idx else {
            continue;
        };
        if else_idx <= i + 1 || !events[else_idx - 1].terminates() {
            continue;
        }
        if else_idx + 1 == close_idx {
            // Empty else arm handled later, skip
            continue;
        }
        events[else_idx] = Event::new(
            events[else_idx].address,
            base_indent,
            EventKind::Close(None),
        );
        for ev in &mut events[else_idx + 1..close_idx] {
            ev.indent = ev.indent.saturating_sub(1);
        }
        events.remove(close_idx);
        return true;
    }
    false
}

fn text_mentions_ident(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    let ibytes = ident.as_bytes();
    if ibytes.is_empty() || bytes.len() < ibytes.len() {
        return false;
    }
    for (idx, win) in bytes.windows(ibytes.len()).enumerate() {
        if win == ibytes {
            let left_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let right_idx = idx + ibytes.len();
            let right_ok = right_idx == bytes.len()
                || !(bytes[right_idx].is_ascii_alphanumeric() || bytes[right_idx] == b'_');
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn lift_for_loops(events: &mut Vec<Event>) {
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
        let (init_lhs, init_str) =
            if let EventKind::Statement(StatementKind::Instruction { instruction }) =
                &events[i].kind
                && is_pure_hir_op(instruction.op)
                && let Some((lhs, rhs)) = split_simple_assign(&instruction.text)
            {
                (lhs.to_owned(), format!("{lhs} = {rhs}"))
            } else {
                i += 1;
                continue;
            };
        let test = match &events[i + 1].kind {
            EventKind::Open(Region::While { test })
                if text_mentions_ident(&test.text, &init_lhs) =>
            {
                test.clone()
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let step_idx = close_idx - 1;
        let step_str = if events[step_idx].indent == events[i + 1].indent + 1
            && let EventKind::Statement(StatementKind::Instruction { instruction }) =
                &events[step_idx].kind
            && is_pure_hir_op(instruction.op)
            && let Some((lhs, rhs)) = split_simple_assign(&instruction.text)
            && lhs == init_lhs
            && text_mentions_ident(rhs, &init_lhs)
            && (rhs.contains('+') || rhs.contains('-'))
        {
            format!("{lhs} = {rhs}")
        } else {
            i += 1;
            continue;
        };
        // Ensure `init_lhs` is not modified elsewhere in the body and no `continue;` skips `step`.
        let body_mutates_or_continues = events[i + 2..step_idx].iter().any(|ev| match &ev.kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            })
            | EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Continue,
                ..
            }) => true,
            EventKind::Statement(StatementKind::Instruction { instruction }) => {
                split_simple_assign(&instruction.text).is_some_and(|(lhs, _)| lhs == init_lhs)
            }
            _ => false,
        });
        if body_mutates_or_continues {
            i += 1;
            continue;
        }
        events[i + 1].kind = EventKind::Open(Region::For {
            init: init_str,
            test,
            step: step_str,
        });
        events.remove(step_idx);
        events.remove(i);
        // Advance past the newly formed For header; do not increment twice
    }
}
