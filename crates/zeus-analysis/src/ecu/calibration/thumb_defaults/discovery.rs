#![forbid(unsafe_code)]

use super::{Array, Candidate, Evidence, ImageData, MIN_POINTS, Tracer, trace::Call};
use crate::ecu::calibration::{Axis, LinkedCalibrationDefault, axis_ok, floats_ok};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::Endian;
use zeus_firmware::automotive::A2lDataType;

pub(super) fn join(image: &ImageData<'_>, evidence: Evidence) -> Vec<Candidate> {
    let Some(mut tracer) = Tracer::new(image.analysis) else {
        return Vec::new();
    };
    let mut vectors = BTreeMap::<u64, Vec<&Array>>::new();
    for array in &evidence.arrays {
        if array.rows() == 1 {
            vectors.entry(array.destination).or_default().push(array);
        }
    }
    let mut maps = BTreeMap::<_, Candidate>::new();
    let mut attempts = BTreeSet::new();
    for &call in &evidence.calls {
        let Some(at_arguments) = call.args[0].and_then(|address| vectors.get(&address)) else {
            continue;
        };
        if !float_interpolation(image, call.target) {
            continue;
        }
        for &argument in at_arguments {
            let nearby =
                argument.destination.saturating_sub(128)..=argument.destination.saturating_add(128);
            for (_, group) in vectors.range(nearby) {
                for &other in group.iter().filter(|array| {
                    array.root == argument.root
                        && array.destination != argument.destination
                        && array.raw.len() == argument.raw.len()
                }) {
                    for (axis, values) in [(argument, other), (other, argument)] {
                        let Some(value_source) = values.source else {
                            continue;
                        };
                        let Some(member) = axis_member(image, axis, values.raw.len()) else {
                            continue;
                        };
                        if !attempts.insert((
                            call.target,
                            call.args,
                            axis.root,
                            member.address,
                            value_source.address,
                        )) {
                            continue;
                        }
                        let Some((rom_defaults, ram_defaults)) = floating_vector(image, values)
                            .filter(|(rom, _)| smooth_defaults(rom, [axis.raw.len(), 1]))
                        else {
                            continue;
                        };
                        if !proves_curve(
                            &mut tracer,
                            call,
                            axis,
                            values,
                            &member.points,
                            &ram_defaults,
                        ) {
                            continue;
                        }
                        let val_dt = match values.source.map(|s| s.datatype) {
                            Some(
                                dt @ (A2lDataType::U8
                                | A2lDataType::I8
                                | A2lDataType::U16
                                | A2lDataType::I16
                                | A2lDataType::I32),
                            ) => dt,
                            _ => A2lDataType::F32,
                        };
                        maps.entry(value_source.address).or_insert_with(|| {
                            candidate(
                                values,
                                val_dt,
                                rom_defaults,
                                [(axis, member)],
                                Some(call),
                                true,
                            )
                        });
                    }
                }
            }
        }
    }
    for map in grids(image, &evidence, &mut tracer) {
        maps.entry(map.address).or_insert(map);
    }
    maps.into_values().collect()
}

fn axis_member(image: &ImageData<'_>, array: &Array, count: usize) -> Option<Axis> {
    if array.rows() != 1 {
        return None;
    }
    let source = array.source;
    let address = source.map_or(array.destination, |origin| origin.address);
    let width = source.map_or(usize::from(array.width), |origin| origin.datatype.width());
    let bytes = array.raw.len().checked_mul(width)?;
    let scalar = bytes.checked_div(count)?;
    if scalar * count != bytes {
        return None;
    }
    let raw = source.is_none().then(|| raw_bytes(array));
    let types: &[A2lDataType] = match (scalar, source.map(|o| o.datatype)) {
        (_, Some(A2lDataType::F32)) if scalar == 4 => &[A2lDataType::F32],
        (1, Some(A2lDataType::I8)) => &[A2lDataType::I8],
        (1, _) => &[A2lDataType::U8, A2lDataType::I8],
        (2, _) => &[A2lDataType::U16, A2lDataType::I16],
        (4, _) => &[A2lDataType::F32, A2lDataType::U32, A2lDataType::I32],
        _ => return None,
    };
    types.iter().find_map(|&datatype| {
        let points = match &raw {
            Some(raw) => crate::ecu::calibration::words(raw, count, datatype, Endian::Little)?,
            None => image.points(address, count, datatype, Endian::Little)?,
        };
        axis_ok(&points, datatype).then_some(Axis {
            address: Some(address),
            count_address: None,
            count_datatype: None,
            datatype,
            endian: Endian::Little,
            points,
            reverse_index: false,
        })
    })
}

fn grids(image: &ImageData<'_>, evidence: &Evidence, tracer: &mut Tracer<'_>) -> Vec<Candidate> {
    let mut vectors = BTreeMap::<u64, Vec<&Array>>::new();
    for array in &evidence.arrays {
        if array.rows() == 1 {
            vectors.entry(array.destination).or_default().push(array);
        }
    }
    let mut result = Vec::new();
    let mut layouts = BTreeMap::<_, Option<(bool, Call)>>::new();
    for grid in evidence
        .arrays
        .iter()
        .filter(|array| array.rows() > 1 && array.source.is_some())
    {
        let source = grid.source.expect("linked grid");
        let dims = [grid.points_per_row, grid.rows()];
        let Some(values) = image
            .points(
                source.address,
                grid.raw.len(),
                source.datatype,
                Endian::Little,
            )
            .filter(|points| {
                (source.datatype != A2lDataType::F32 || floats_ok(points))
                    && smooth_defaults(points, dims)
            })
        else {
            continue;
        };
        let mut matches = Vec::new();
        let pairs = member_pairs(grid, &vectors, evidence);
        for ((a, b), adjacent) in pairs {
            for (&first, &second) in vectors[&a]
                .iter()
                .flat_map(|first| vectors[&b].iter().map(move |second| (first, second)))
            {
                let key = (
                    grid.destination,
                    first.destination,
                    second.destination,
                    dims,
                );
                let registration = layouts
                    .entry(key)
                    .or_insert_with(|| prove_grid(image, tracer, evidence, grid, first, second));
                let first_is_x = registration.map(|(order, _)| order);
                if first_is_x.is_none() && (!adjacent || dims[0] == dims[1]) {
                    continue;
                }
                for (first_is_column, (x, y)) in [(true, (first, second)), (false, (second, first))]
                {
                    if first_is_x.is_some_and(|order| order != first_is_column) {
                        continue;
                    }
                    let (Some(x_axis), Some(y_axis)) = (
                        axis_member(image, x, dims[0]),
                        axis_member(image, y, dims[1]),
                    ) else {
                        continue;
                    };
                    let rank = usize::from(x.root == grid.root)
                        + usize::from(y.root == grid.root)
                        + 4 * usize::from(first_is_x.is_some());
                    matches.push((
                        rank,
                        registration.map(|(_, call)| call),
                        [(x, x_axis), (y, y_axis)],
                    ));
                }
            }
        }
        matches.sort_by_key(|(rank, _, _)| std::cmp::Reverse(*rank));
        if let Some((_, call, axes)) = matches.into_iter().next() {
            result.push(candidate(grid, source.datatype, values, axes, call, true));
        }
    }
    result
}

fn member_pairs(
    grid: &Array,
    vectors: &BTreeMap<u64, Vec<&Array>>,
    evidence: &Evidence,
) -> BTreeMap<(u64, u64), bool> {
    let mut pairs = BTreeMap::new();
    for axis in vectors.get(&grid.end()).into_iter().flatten() {
        if vectors.contains_key(&axis.end()) {
            pairs.insert((axis.destination, axis.end()), true);
        }
    }
    let mut add = |pointers: &[u64]| {
        for (i, &a) in pointers
            .iter()
            .enumerate()
            .filter(|(_, ptr)| vectors.contains_key(ptr))
        {
            for &b in &pointers[i + 1..] {
                if a != b && vectors.contains_key(&b) {
                    pairs.entry((a.min(b), a.max(b))).or_insert(false);
                }
            }
        }
    };
    for call in &evidence.calls {
        if call.args.contains(&Some(grid.destination)) {
            add(&call.args.into_iter().flatten().collect::<Vec<_>>());
        }
    }
    for &(root, field, value) in &evidence.pointer_stores {
        if value == grid.destination {
            let pointers = evidence
                .pointer_stores
                .range((root, field.saturating_sub(8), 0)..=(root, field + 8, u64::MAX))
                .map(|&(_, _, value)| value)
                .collect::<Vec<_>>();
            add(&pointers);
        }
    }
    pairs
}

fn prove_grid(
    image: &ImageData<'_>,
    tracer: &mut Tracer<'_>,
    evidence: &Evidence,
    grid: &Array,
    first: &Array,
    second: &Array,
) -> Option<(bool, Call)> {
    for &call in &evidence.calls {
        if call.args.contains(&Some(grid.destination))
            && call.args.contains(&Some(first.destination))
            && call.args.contains(&Some(second.destination))
            && grid_interpolation(image, call.target)
            && let Some(order) = probe_grid(tracer, call, &[], grid, first, second)
        {
            return Some((order, call));
        }
    }
    // Optimized consumers can inline the grid arithmetic while calling the
    // axis-search routine twice with statically materialized member pointers.
    let pair_seen = |entry, a| {
        evidence
            .calls
            .iter()
            .any(|call| call.owner == entry && call.args.contains(&Some(a)))
    };
    let mut candidates: BTreeSet<_> = evidence
        .calls
        .iter()
        .filter(|call| call.args.contains(&Some(first.destination)))
        .map(|call| call.owner)
        .filter(|&entry| pair_seen(entry, second.destination))
        .collect();
    for function in &image.analysis.functions {
        if function.end - function.start > 768 || !grid_interpolation(image, function.start) {
            continue;
        }
        let refs = &image.analysis.instructions[image
            .analysis
            .instruction_range(function.start, function.end)];
        if [first.destination, second.destination]
            .into_iter()
            .all(|address| {
                refs.iter()
                    .any(|row| tracer.backing_pointer(row) == Some(address))
            })
        {
            candidates.insert(function.start);
        }
    }
    // Recover a scoped entry from a frame prologue when a retained but
    // unreferenced lookup materializes both axis pointers in its prefix.
    let instructions = &image.analysis.instructions;
    for (index, literal) in instructions
        .iter()
        .enumerate()
        .filter(|(_, row)| tracer.backing_pointer(row) == Some(first.destination))
    {
        let prologue = instructions[index.saturating_sub(16)..index]
            .iter()
            .rev()
            .take_while(|row| {
                !matches!(
                    row.flow,
                    zeus_arch::decode::Flow::Jump | zeus_arch::decode::Flow::Return
                )
            })
            .find(|row| row.mnemonic.starts_with("push") && row.operands.contains("lr"));
        let Some(entry) = prologue.map(|row| row.address) else {
            continue;
        };
        if instructions[index + 1..]
            .iter()
            .take_while(|row| row.address - literal.address <= 96)
            .any(|row| tracer.backing_pointer(row) == Some(second.destination))
        {
            candidates.insert(entry);
        }
    }
    for entry in candidates {
        if !grid_interpolation(image, entry) {
            continue;
        }
        let call = Call {
            owner: entry,
            pc: entry,
            target: entry,
            args: [None; 4],
        };
        if let Some(order) = probe_grid(tracer, call, &[], grid, first, second) {
            return Some((order, call));
        }
    }
    let stores = &evidence.pointer_stores;
    let find_field = |root, field, target| stores.contains(&(root, field, target));
    for &(root, field, value) in stores {
        if value != grid.destination {
            continue;
        }
        for group in [field.saturating_sub(8), field.saturating_sub(4), field] {
            let fields = [group, group + 4, group + 8];
            if !fields
                .iter()
                .any(|&field| find_field(root, field, first.destination))
                || !fields
                    .iter()
                    .any(|&field| find_field(root, field, second.destination))
            {
                continue;
            }
            for owner in [group.saturating_sub(8), group.saturating_sub(4), group] {
                let vtables = stores
                    .iter()
                    .filter_map(|&(_, address, table)| (address == owner).then_some(table));
                for table in vtables {
                    if tracer.storage(table) != Some(false) || table % 4 != 0 {
                        continue;
                    }
                    let memory = object_bytes(stores, root, owner);
                    let Some(slots) = image.read(table, 32) else {
                        continue;
                    };
                    for &code in slots.as_chunks::<4>().0 {
                        let address = u64::from(u32::from_le_bytes(code));
                        if address & 1 == 0 {
                            continue;
                        }
                        let call = Call {
                            owner: root,
                            pc: root,
                            target: address & !1,
                            args: [Some(owner), None, None, None],
                        };
                        if !grid_interpolation(image, call.target) {
                            continue;
                        }
                        if let Some(order) = probe_grid(tracer, call, &memory, grid, first, second)
                        {
                            return Some((order, call));
                        }
                    }
                }
            }
        }
    }
    None
}

fn object_bytes(stores: &BTreeSet<(u64, u64, u64)>, root: u64, start: u64) -> Vec<u8> {
    let mut object = Vec::with_capacity(48);
    for offset in (0..48).step_by(4) {
        let field = start + offset;
        let local = stores
            .range((root, field, 0)..=(root, field, u64::MAX))
            .map(|&(_, _, value)| value);
        let global = stores
            .iter()
            .filter_map(|&(_, address, value)| (address == field).then_some(value));
        // The probe measures indexing. Normalize unknown scalar scales so
        // incomplete constructor traces cannot hide an axis dependency.
        let word = unique(local)
            .or_else(|| unique(global))
            .map_or(1f32.to_bits(), |value| value as u32);
        object.extend(word.to_le_bytes());
    }
    object
}

fn unique(mut values: impl Iterator<Item = u64>) -> Option<u64> {
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

fn grid_interpolation(image: &ImageData<'_>, address: u64) -> bool {
    let analysis = image.analysis;
    let end = analysis
        .function(address)
        .filter(|f| f.start == address)
        .map_or(address.saturating_add(768), |f| {
            f.end.min(address.saturating_add(768))
        });
    let rows = &analysis.instructions[analysis.instruction_range(address, end)];
    rows.iter()
        .filter(|row| row.flow == zeus_arch::decode::Flow::Call)
        .count()
        >= 2
        && rows
            .iter()
            .filter(|row| row.mnemonic.starts_with("vmul") || row.mnemonic.starts_with("vfma"))
            .count()
            >= 2
}

fn probe_grid(
    tracer: &mut Tracer<'_>,
    call: Call,
    object: &[u8],
    grid: &Array,
    a: &Array,
    b: &Array,
) -> Option<bool> {
    let grid_bytes = raw_bytes(grid);
    let a_bytes = raw_bytes(a);
    let b_bytes = raw_bytes(b);
    let mut memory = vec![
        (grid.destination, grid_bytes.as_slice()),
        (a.destination, a_bytes.as_slice()),
        (b.destination, b_bytes.as_slice()),
    ];
    if !object.is_empty() {
        memory.push((call.args[0]?, object));
    }
    let observes = |probe: &super::trace::Probe, array: &Array| {
        probe
            .reads
            .iter()
            .any(|&address| (array.destination..array.end()).contains(&address))
    };
    let probe = |tracer: &mut Tracer<'_>, xy| {
        let probe = tracer.probe_lookup(call, xy, &memory)?;
        if ![grid, a, b]
            .into_iter()
            .all(|array| observes(&probe, array))
        {
            return None;
        }
        let min_grid = probe
            .reads
            .iter()
            .copied()
            .filter(|&address| (grid.destination..grid.end()).contains(&address))
            .min()?;
        let a_loads: BTreeSet<_> = probe
            .reads
            .iter()
            .copied()
            .filter(|&address| (a.destination..a.end()).contains(&address))
            .collect();
        let b_loads: BTreeSet<_> = probe
            .reads
            .iter()
            .copied()
            .filter(|&address| (b.destination..b.end()).contains(&address))
            .collect();
        Some((
            (min_grid - grid.destination) as usize / usize::from(grid.width),
            a_loads,
            b_loads,
        ))
    };
    let low = probe(tracer, [-100_000.0; 2])?;
    let mut observed = [None; 2];
    for argument in 0..2 {
        for value in [1.0, 10.0, 100.0, 1_000.0, 10_000.0, 100_000.0] {
            let mut input = [-100_000.0; 2];
            input[argument] = value;
            let Some(current) = probe(tracer, input) else {
                continue;
            };
            if current.0 <= low.0 {
                continue;
            }
            let columns = grid.points_per_row;
            let dimension = match (
                current.0 / columns == low.0 / columns,
                current.0 % columns == low.0 % columns,
            ) {
                (true, false) => 0,
                (false, true) => 1,
                _ => continue,
            };
            let first = match (current.1 != low.1, current.2 != low.2) {
                (true, false) => true,
                (false, true) => false,
                _ => continue,
            };
            if observed[dimension].is_some() {
                return None;
            }
            observed[dimension] = Some(first);
            break;
        }
    }
    let [Some(column), Some(row)] = observed else {
        return None;
    };
    (column != row).then_some(column)
}

fn proves_curve(
    tracer: &mut Tracer<'_>,
    call: Call,
    axis: &Array,
    values: &Array,
    points: &[f64],
    defaults: &[f64],
) -> bool {
    let axis_bytes = raw_bytes(axis);
    let value_bytes = raw_bytes(values);
    let range = [
        (axis.destination, axis_bytes.as_slice()),
        (values.destination, value_bytes.as_slice()),
    ];
    // At a knot the interpolated result must equal the corresponding
    // value. Merely reading both arrays also admits a reversed assignment
    // when the values themselves happen to be monotonic.
    let last = points.len() - 1;
    let mut sampled_values = Vec::with_capacity(5);
    for index in (0..last).step_by((last / 4).max(1)).chain([last]) {
        let Some(probe) = tracer.probe_lookup(call, [points[index] as f32, 0.0], &range) else {
            return false;
        };
        let both_read = [axis, values].into_iter().all(|array| {
            probe
                .reads
                .iter()
                .any(|&address| (array.destination..array.end()).contains(&address))
        });
        let want = defaults[index];
        let tolerance = f64::from(f32::EPSILON) * 8.0 * want.abs().max(1.0);
        if !both_read
            || !probe
                .result
                .is_some_and(|got| (f64::from(got) - want).abs() <= tolerance)
        {
            return false;
        }
        sampled_values.push(want);
    }
    sampled_values.windows(2).any(|pair| pair[0] != pair[1])
}

fn raw_bytes(array: &Array) -> Vec<u8> {
    array
        .raw
        .iter()
        .flat_map(|word| {
            word.to_le_bytes()
                .into_iter()
                .take(usize::from(array.width))
        })
        .collect()
}

fn floating_vector(image: &ImageData<'_>, array: &Array) -> Option<(Vec<f64>, Vec<f64>)> {
    let source = array.source?;
    if array.width != 4 {
        return None;
    }
    let rom_dt = match source.datatype {
        A2lDataType::U32 | A2lDataType::F32 => A2lDataType::F32,
        other @ (A2lDataType::U8
        | A2lDataType::I8
        | A2lDataType::U16
        | A2lDataType::I16
        | A2lDataType::I32) => other,
        _ => return None,
    };
    let rom = image.points(source.address, array.raw.len(), rom_dt, Endian::Little)?;
    if rom_dt == A2lDataType::F32 && !floats_ok(&rom) {
        return None;
    }
    let ram: Vec<f64> = array
        .raw
        .iter()
        .map(|&bits| f64::from(f32::from_bits(bits as u32)))
        .collect();
    if !floats_ok(&ram) {
        return None;
    }
    Some((rom, ram))
}

fn float_interpolation(image: &ImageData<'_>, address: u64) -> bool {
    let analysis = image.analysis;
    let Some(function) = analysis
        .function(address)
        .filter(|func| func.start == address && func.end - func.start <= 768)
    else {
        return false;
    };
    let rows = &analysis.instructions[analysis.instruction_range(function.start, function.end)];
    let tests = |rows: &[zeus_arch::decode::Instruction]| {
        rows.iter().any(|row| row.mnemonic.starts_with("vcmp"))
            && rows.iter().any(|row| row.mnemonic.starts_with("vdiv"))
    };
    (rows
        .iter()
        .any(|row| row.mnemonic.starts_with("vfma") || row.mnemonic.starts_with("vmul")))
        && (tests(rows)
            || rows.iter().any(|row| {
                if row.flow != zeus_arch::decode::Flow::Call {
                    return false;
                }
                row.target
                    .and_then(|address| {
                        analysis
                            .function(address)
                            .filter(|func| func.start == address && func.end - func.start <= 768)
                    })
                    .is_some_and(|child| {
                        tests(
                            &analysis.instructions
                                [analysis.instruction_range(child.start, child.end)],
                        )
                    })
            }))
}

fn candidate<const N: usize>(
    grid: &Array,
    datatype: A2lDataType,
    values: Vec<f64>,
    members: [(&Array, Axis); N],
    call: Option<Call>,
    axis_order_verified: bool,
) -> Candidate {
    let address = grid.source.expect("linked value array").address;
    let record_size = values.len() * datatype.width();
    let mut runtime_axis_vas = [None; 3];
    let mut generated_axes = [false; 3];
    let mut byte_size = record_size;
    let mut xrefs = BTreeSet::from([grid.site]);
    let axes = members
        .into_iter()
        .enumerate()
        .map(|(index, (array, axis))| {
            runtime_axis_vas[index] = Some(array.destination);
            generated_axes[index] = array.source.is_none();
            if !generated_axes[index] {
                byte_size += axis.points.len() * axis.datatype.width();
            }
            xrefs.insert(array.site);
            axis
        })
        .collect();
    if let Some(call) = call {
        xrefs.insert(call.pc);
    }
    Candidate {
        address,
        axes,
        values_va: address,
        datatype,
        endian: Endian::Little,
        values,
        byte_size,
        record_size,
        separate: true,
        column_major: false,
        helper: call.map(|call| call.target),
        xrefs,
        linked_default: Some(LinkedCalibrationDefault {
            runtime_values_va: grid.destination,
            runtime_axis_vas,
            generated_axes,
            axis_order_verified,
        }),
        header_padding_bytes: 0,
    }
}

fn smooth_defaults(values: &[f64], [nx, ny]: [usize; 2]) -> bool {
    if nx < MIN_POINTS || values.len() != nx * ny || !values.iter().all(|value| value.is_finite()) {
        return false;
    }
    let mut varies = false;
    // Local steps and flat plateaus are common in real calibration. Reject
    // repeated changes in gradient direction along either indexing axis.
    for (dimension, stride) in [(nx, 1), (ny, nx)]
        .into_iter()
        .filter(|&(dimension, _)| dimension >= MIN_POINTS)
    {
        let mut samples = 0;
        let mut reversals = 0;
        for (index, &value) in values.iter().enumerate() {
            let point = index / stride % dimension;
            if point + 1 < dimension {
                let step = values[index + stride] - value;
                varies |= step != 0.0;
                if point + 2 < dimension {
                    let next_step = values[index + 2 * stride] - values[index + stride];
                    samples += 1;
                    reversals += usize::from(step * next_step < 0.0);
                }
            }
        }
        if reversals * 3 > samples {
            return false;
        }
    }
    varies
}
