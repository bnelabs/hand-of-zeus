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
        if !changed {
            break;
        }
    }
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
