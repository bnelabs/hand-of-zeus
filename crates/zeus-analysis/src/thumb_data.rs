#![forbid(unsafe_code)]

use crate::{Function, analysis::has_thumb_code, demand, thumb_table};
use std::{collections::BTreeSet, ops::Range};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::{Architecture, Layout};

fn literal(row: &Instruction) -> Option<Range<u64>> {
    let start = row.data_target?;
    let mnemonic = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let width = match mnemonic {
        "ldr" => 4,
        "ldrb" | "ldrsb" => 1,
        "ldrh" | "ldrsh" => 2,
        "ldrd" => 8,
        "vldr" if row.operands.starts_with('s') => 4,
        "vldr" if row.operands.starts_with('d') => 8,
        _ => return None,
    };
    Some(start..start.checked_add(width)?)
}

/// A fully referenced trailing pool can appear reachable when the decoder
/// assumes a return from a stripped call. Check that no branch or bounded
/// switch enters the pool and that none of its claims originate inside it.
fn after_terminal_call(
    rows: &[Instruction],
    literals: &[(Range<u64>, u64)],
    targets: &BTreeSet<u64>,
    end: u64,
) -> Option<u64> {
    let mut start = end;
    for (range, _) in literals.iter().rev() {
        if range.end < start {
            break;
        }
        start = start.min(range.start);
    }
    if end - start < 8
        || targets.range(start..end).next().is_some()
        || literals
            .iter()
            .any(|(range, source)| range.start >= start && *source >= start)
    {
        return None;
    }
    let mut previous = rows[..rows.partition_point(|row| row.address < start)]
        .iter()
        .rev();
    let mut prior = previous.next()?;
    let mut next = start;
    if prior.mnemonic == "nop" && prior.address + u64::from(prior.size) == start {
        next = prior.address;
        prior = previous.next()?;
    }
    (prior.flow == Flow::Call
        && prior.target.is_some()
        && prior.address + u64::from(prior.size) == next)
        .then_some(start)
}

/// Keep the linear listing where code has no coverage proof. Exclude referenced
/// literal and jump-table bytes only when there is no independent code entry.
pub(crate) fn exclude_inline_data(
    layout: &Layout,
    payload: &[u8],
    noreturn: &BTreeSet<u64>,
    functions: &[Function],
    instructions: &mut Vec<Instruction>,
) {
    if !has_thumb_code(layout) {
        return;
    }
    let mut data = Vec::new();
    for function in functions {
        let bounds = function.start..function.end;
        let within = |range: &Range<u64>| bounds.contains(&range.start) && range.end <= bounds.end;
        let first = instructions.partition_point(|row| row.address < bounds.start);
        let last = instructions.partition_point(|row| row.address < bounds.end);
        if layout.architecture_at(function.start) != Architecture::Thumb
            || !instructions[first..last].iter().any(|row| {
                thumb_table::is_dispatch(row) || literal(row).is_some_and(|r| within(&r))
            })
        {
            continue;
        }
        let (rooted, coverage) =
            demand::decode_body(layout, payload, function, noreturn, demand::FUNCTION_BUDGET);
        if coverage.capped {
            continue;
        }
        let avoids_code = |range: &Range<u64>| {
            rooted[..rooted.partition_point(|row| row.address < range.end)]
                .last()
                .is_none_or(|row| row.address + u64::from(row.size) <= range.start)
        };
        let mut targets: BTreeSet<_> = rooted.iter().filter_map(|row| row.target).collect();
        let tables: Vec<_> = rooted
            .iter()
            .enumerate()
            .filter(|(_, row)| thumb_table::is_dispatch(row))
            .filter_map(|(index, jump)| {
                let history: Vec<_> = rooted[index.saturating_sub(thumb_table::LOOKBACK)..index]
                    .iter()
                    .collect();
                (!thumb_table::enters_after_compare(&rooted, &history, jump))
                    .then(|| thumb_table::table(layout, payload, &history, jump))
                    .flatten()
            })
            .collect();
        targets.extend(tables.iter().flat_map(|(_, slots)| slots.iter().copied()));
        let mut literals: Vec<_> = rooted
            .iter()
            .filter_map(|row| literal(row).map(|range| (range, row.address)))
            .filter(|(range, _)| within(range))
            .collect();
        literals.sort_unstable_by_key(|(range, _)| (range.start, range.end));
        let trailing = after_terminal_call(&rooted, &literals, &targets, bounds.end);
        data.extend(
            literals
                .into_iter()
                .map(|(range, _)| range)
                .chain(tables.into_iter().map(|(range, _)| range))
                .filter(|range| {
                    within(range)
                        && (avoids_code(range)
                            || trailing.is_some_and(|start| start <= range.start))
                        && targets.range(range.clone()).next().is_none()
                }),
        );
    }
    data.sort_unstable_by_key(|range| (range.start, range.end));
    let mut claims = data.into_iter().peekable();
    instructions.retain(|row| {
        while claims.peek().is_some_and(|range| range.end <= row.address) {
            claims.next();
        }
        claims
            .peek()
            .is_none_or(|range| range.start >= row.address + u64::from(row.size))
    });
}

#[cfg(test)]
mod tests {
    use crate::Analysis;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    #[test]
    fn literal_bytes_drop_out_of_the_listing_unless_also_reached_as_code() {
        // LDR r0, [pc, #4]; BX lr; NOP; NOP; MOVS r0,#0; BX lr; BX lr.
        let mut image = [
            1, 0x48, 0x70, 0x47, 0, 0xbf, 0, 0xbf, 0, 0x20, 0x70, 0x47, 0x70, 0x47,
        ];
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..image.len();
        layout.function_starts = vec![0x1000, 0x100c];
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: image.len() as u64,
            offset: 0,
            file_size: image.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let rows = |image| {
            let analysis = Analysis::with_layout(Arc::from(image), layout.clone(), &mut |_| {});
            assert_eq!(analysis.incoming(0x1008)[0].from, 0x1000);
            analysis
                .instructions
                .iter()
                .map(|row| row.address)
                .collect::<Vec<_>>()
        };
        assert_eq!(rows(image), [0x1000, 0x1002, 0x1004, 0x1006, 0x100c]);
        image[2..4].copy_from_slice(&[1, 0xe0]); // B 0x1008 makes the word executable as well.
        assert_eq!(
            rows(image),
            [0x1000, 0x1002, 0x1004, 0x1006, 0x1008, 0x100a, 0x100c]
        );
    }
}
