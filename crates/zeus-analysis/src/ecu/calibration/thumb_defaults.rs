#![forbid(unsafe_code)]

mod discovery;
mod trace;

use self::trace::{Call, Origin, Trace, Tracer};
use super::{Candidate, ImageData, MAX_AXIS_POINTS};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::Flow;
use zeus_core::arch::{Architecture, Endian};

const MIN_POINTS: usize = 3;
const MAX_ARRAY_CELLS: usize = MAX_AXIS_POINTS * MAX_AXIS_POINTS;

#[derive(Debug)]
struct Array {
    root: u64,
    site: u64,
    destination: u64,
    width: u16,
    source: Option<Origin>,
    points_per_row: usize,
    raw: Vec<u64>,
}

impl Array {
    fn rows(&self) -> usize {
        self.raw.len() / self.points_per_row
    }

    fn end(&self) -> u64 {
        self.destination + self.raw.len() as u64 * u64::from(self.width)
    }
}

#[derive(Default)]
struct Evidence {
    arrays: Vec<Array>,
    pointer_stores: BTreeSet<(u64, u64, u64)>,
    calls: Vec<Call>,
}

fn collect(root: u64, trace: Trace, evidence: &mut Evidence) {
    let mut start = 0;
    while let Some(first) = trace.writes.get(start) {
        if first.width == 4
            && let Some(pointer) = first.bits
        {
            evidence
                .pointer_stores
                .insert((root, first.address, pointer));
        }
        let mut end = start + 1;
        while end - start < MAX_ARRAY_CELLS
            && let Some(next) = trace.writes.get(end)
        {
            let previous = &trace.writes[end - 1];
            let source_contiguous = match (previous.source, next.source) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.datatype == b.datatype && a.address + a.datatype.width() as u64 == b.address
                }
                _ => false,
            };
            if previous.address + u64::from(previous.width) != next.address
                || previous.width != next.width
                || !source_contiguous
            {
                break;
            }
            if next.width == 4
                && let Some(pointer) = next.bits
            {
                evidence
                    .pointer_stores
                    .insert((root, next.address, pointer));
            }
            end += 1;
        }
        let size = end - start;
        if size >= MIN_POINTS
            && let Some(raw) = trace.writes[start..end]
                .iter()
                .map(|write| write.bits)
                .collect::<Option<Vec<_>>>()
        {
            let row_width = trace
                .latches
                .values()
                .filter_map(|steps| {
                    let left = steps.partition_point(|&i| i <= start);
                    let right = steps.partition_point(|&i| i <= end);
                    let in_range = &steps[left..right];
                    let count = in_range.first()?.checked_sub(start)?;
                    (in_range.len() >= MIN_POINTS
                        && (MIN_POINTS..=MAX_AXIS_POINTS).contains(&count)
                        && in_range.last() == Some(&end)
                        && in_range.windows(2).all(|pair| pair[1] - pair[0] == count))
                    .then_some(count)
                })
                .min()
                .unwrap_or(size);
            if row_width <= MAX_AXIS_POINTS && size / row_width <= MAX_AXIS_POINTS {
                evidence.arrays.push(Array {
                    root,
                    site: first.pc,
                    destination: first.address,
                    width: first.width,
                    source: first.source,
                    points_per_row: row_width,
                    raw,
                });
            }
        }
        start = end;
    }
}

pub(super) fn candidates(image: &ImageData<'_>) -> Vec<Candidate> {
    if image.analysis.layout.architecture != Architecture::Thumb
        || image.analysis.layout.endian != Endian::Little
    {
        return Vec::new();
    }
    let evidence = scan(image);
    discovery::join(image, evidence)
}

fn scan(image: &ImageData<'_>) -> Evidence {
    let analysis = image.analysis;
    let mut evidence = Evidence::default();
    let Some(mut tracer) = Tracer::new(analysis) else {
        return evidence;
    };
    let mut consumers = BTreeMap::new();
    for function in &analysis.functions {
        let rows = &analysis.instructions[analysis.instruction_range(function.start, function.end)];
        if !rows.iter().any(|row| {
            row.flow == Flow::Call
                || row.flow == Flow::Conditional
                || row.mnemonic.starts_with("stm")
                || row.mnemonic.starts_with("str")
                || row.mnemonic.starts_with("vstr")
        }) {
            continue;
        }
        let mut storage = rows
            .iter()
            .filter_map(|row| tracer.backing_pointer(row))
            .filter_map(|ptr| tracer.storage(ptr));
        match storage.next() {
            None => continue,
            Some(false) => {}
            Some(true) if storage.any(|writable| !writable) => {}
            Some(true) => {
                consumers.insert(function.start, rows);
                continue;
            }
        }
        let mut calls = Vec::new();
        tracer.root(
            rows,
            true,
            |trace| collect(function.start, trace, &mut evidence),
            |call| calls.push(call),
        );
        evidence.calls.extend(calls);
    }
    let destinations: BTreeSet<_> = evidence
        .arrays
        .iter()
        .map(|array| array.destination)
        .collect();
    for (entry, rows) in consumers {
        if rows
            .iter()
            .filter_map(|row| tracer.backing_pointer(row))
            .any(|ptr| {
                // The literal materializes a member address or a nearby struct base.
                destinations
                    .range(ptr..=ptr.saturating_add(256))
                    .next()
                    .is_some()
            })
        {
            let mut calls = Vec::new();
            tracer.root(
                rows,
                false,
                |trace| collect(entry, trace, &mut evidence),
                |call| calls.push(call),
            );
            evidence.calls.extend(calls);
        }
    }
    trace_registrations(&mut tracer, &mut evidence, analysis);
    evidence
}

fn trace_registrations(
    tracer: &mut Tracer<'_>,
    evidence: &mut Evidence,
    analysis: &crate::Analysis,
) {
    let grids: BTreeSet<_> = evidence
        .arrays
        .iter()
        .filter(|array| array.rows() > 1 && array.source.is_some())
        .map(|array| array.destination)
        .collect();
    let entries: BTreeSet<_> = analysis
        .instructions
        .iter()
        .filter_map(|row| row.target)
        .collect();
    let mut scanned = BTreeSet::new();
    for pass in 0..2 {
        let addresses = if pass == 0 {
            grids.clone()
        } else {
            evidence
                .pointer_stores
                .iter()
                .filter_map(|&(_, field, value)| grids.contains(&value).then_some(field))
                .flat_map(|field| [field, field.saturating_sub(4), field.saturating_sub(8)])
                .collect()
        };
        for (index, row) in analysis.instructions.iter().enumerate() {
            if !tracer
                .backing_pointer(row)
                .is_some_and(|pointer| addresses.contains(&pointer))
            {
                continue;
            }
            let nearby = &analysis.instructions;
            let mut begin = index;
            while begin > index.saturating_sub(24) && !entries.contains(&nearby[begin].address) {
                let prior = &nearby[begin - 1];
                if prior.flow != Flow::Linear
                    || prior.address + u64::from(prior.size) != nearby[begin].address
                {
                    break;
                }
                begin -= 1;
            }
            if !scanned.insert(begin) {
                continue;
            }
            let mut end = index + 1;
            while end < nearby.len().min(index + 48) && !entries.contains(&nearby[end].address) {
                let prior = &nearby[end - 1];
                if prior.flow != Flow::Linear
                    || prior.address + u64::from(prior.size) != nearby[end].address
                {
                    break;
                }
                end += 1;
            }
            let Some(function) = analysis.function(row.address) else {
                continue;
            };
            tracer.root(
                &nearby[begin..end],
                false,
                |trace| {
                    for write in trace.writes {
                        if write.width == 4
                            && let Some(bits) = write.bits
                        {
                            evidence
                                .pointer_stores
                                .insert((function.start, write.address, bits));
                        }
                    }
                },
                |_| {},
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::discover_calibration_maps;
    use crate::Analysis;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    #[test]
    fn interpolation_reads_distinguish_identical_copied_curves() {
        // Thumb unrolled copies install two identical curves in separate RAM
        // fields. Only one pair reaches floating-point interpolation.
        let assembled = "10 b5 0e 4c 0f 48 b0 e8 0e 10 84 e8 0e 10 0e 48 0b 4c b0 e8 0e 10 84 e8 0e 10
            0c 4c 0d 48 b0 e8 0e 10 84 e8 0e 10 0c 48 09 4c b0 e8 0e 10 84 e8 0e 10 02 48 02 49
            00 f0 11 f8 10 bd 00 40 00 00 60 40 00 00 00 30 00 00 20 30 00 00 20 40 00 00 40 40 00 00
            40 30 00 00 60 30 00 00 d0 ed 00 0a 90 ed 03 1a b4 ee 60 0a 30 ee 60 0a 31 ee 60 1a 80 ee
            01 0a d1 ed 00 0a 91 ed 03 1a 31 ee 60 1a e0 ee 01 0a b0 ee 60 0a 70 47";
        let mut bytes: Vec<u8> = assembled
            .split_whitespace()
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect();
        let text_size = bytes.len();
        for samples in [[-10.0_f32, 0.0, 10.0, 20.0], [1.0, 2.0, 3.0, 4.0]]
            .into_iter()
            .cycle()
            .take(4)
        {
            bytes.extend(samples.into_iter().flat_map(f32::to_le_bytes));
            bytes.extend([0; 16]);
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1000);
        layout.slice = 0..bytes.len();
        for (name, address, offset, size, file_size, executable, writable) in [
            (".text", 0x1000, 0, text_size, text_size, true, false),
            (".rodata", 0x3000, text_size, 128, 128, false, false),
            (".bss", 0x4000, bytes.len(), 128, 0, false, true),
        ] {
            layout.sections.push(Section {
                group: "Memory".into(),
                name: name.into(),
                address,
                offset,
                size: size as u64,
                file_size,
                executable,
                writable,
                data: None,
            });
        }
        let analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});
        let maps = discover_calibration_maps(&analysis, None, None).maps;
        let mut linked = maps.iter().filter(|map| map.linked_default.is_some());
        let curve = linked.next().expect("the consumed curve");
        assert!(linked.next().is_none());
        assert_eq!(
            (curve.x_axis_va, curve.values_va, curve.nx, curve.ny),
            (Some(0x3000), Some(0x3020), 4, 1)
        );
        assert_eq!(curve.x_axis_raw, [-10.0, 0.0, 10.0, 20.0]);
        assert_eq!(curve.z_preview, [1.0, 2.0, 3.0, 4.0]);
    }
}
