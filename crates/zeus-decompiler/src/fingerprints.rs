//! Exact and padding-independent signatures for self-contained native bodies.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate, split_operands};
use zeus_core::sha256_hex;
use zeus_types::{FingerprintedPrototype, NormalizedFingerprint, TypeLibrary};

const BODY_LIMIT: usize = 2_048;

#[derive(Clone, Debug, Serialize)]
pub struct MatchedPrototype {
    pub digest: String,
    pub source_symbol: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub normalized: bool,
}

pub fn add_prototype_fingerprints(
    analysis: &Analysis,
    library: &mut TypeLibrary,
) -> Result<usize, String> {
    let prefixes = analysis
        .functions
        .iter()
        .filter(|function| library.get_function(&function.name).is_some())
        .filter_map(|function| prefix(analysis, function))
        .collect();
    let raw = unique_bodies(analysis, &prefixes, false);
    let shape_prefixes = raw
        .values()
        .filter(|(function, _)| library.get_function(&function.name).is_some())
        .filter_map(|(function, _)| normalized_prefix(analysis, function))
        .collect();
    let shapes: BTreeMap<_, _> = unique_bodies(analysis, &shape_prefixes, true)
        .into_iter()
        .map(|(digest, (function, prefix))| {
            (function.start, NormalizedFingerprint { prefix, digest })
        })
        .collect();
    let mut candidates = TypeLibrary::default();
    for (digest, (function, prefix)) in raw {
        let Some(signature) = library.get_function(&function.name) else {
            continue;
        };
        candidates.fingerprints.insert(
            digest,
            FingerprintedPrototype {
                prefix,
                source_symbol: function.name.clone(),
                signature: signature.clone(),
                normalized: shapes.get(&function.start).cloned(),
            },
        );
    }
    zeus_types::pack::merge(library, candidates)
}

pub(crate) fn resolve<'a>(
    analysis: &Analysis,
    library: &'a TypeLibrary,
) -> BTreeMap<u64, (String, &'a FingerprintedPrototype)> {
    let prefixes = library
        .fingerprints
        .values()
        .map(|entry| entry.prefix)
        .collect();
    let mut matches: BTreeMap<_, _> = unique_bodies(analysis, &prefixes, false)
        .into_iter()
        .filter_map(|(digest, (function, prefix))| {
            let prototype = library.fingerprints.get(&digest)?;
            (prototype.prefix == prefix).then_some((function.start, (digest, prototype)))
        })
        .collect();
    let mut shapes = BTreeMap::new();
    for proto in library.fingerprints.values() {
        if let Some(shape) = &proto.normalized {
            shapes
                .entry(shape.digest.as_str())
                .and_modify(|slot| *slot = None)
                .or_insert(Some(proto));
        }
    }
    let shape_prefixes = shapes
        .values()
        .flatten()
        .filter_map(|proto| proto.normalized.as_ref())
        .map(|shape| shape.prefix)
        .collect();
    for (digest, (function, prefix)) in unique_bodies(analysis, &shape_prefixes, true) {
        if let Some(Some(prototype)) = shapes.get(digest.as_str())
            && prototype
                .normalized
                .as_ref()
                .is_some_and(|shape| shape.prefix == prefix)
        {
            matches
                .entry(function.start)
                .or_insert((digest, *prototype));
        }
    }
    matches
}

fn prefix(analysis: &Analysis, function: &Function) -> Option<[u8; 12]> {
    if function.end.saturating_sub(function.start) < 12 {
        return None;
    }
    analysis.bytes_at(function.start, 12).try_into().ok()
}

fn unique_bodies<'a>(
    analysis: &'a Analysis,
    prefixes: &BTreeSet<[u8; 12]>,
    normalized: bool,
) -> BTreeMap<String, (&'a Function, [u8; 12])> {
    let mut by_digest = BTreeMap::new();
    if prefixes.is_empty() {
        return by_digest;
    }
    let mut ambiguous = BTreeSet::new();
    for function in &analysis.functions {
        let prefix = if normalized {
            normalized_prefix(analysis, function)
        } else {
            prefix(analysis, function)
        };
        let Some(prefix) = prefix.filter(|prefix| prefixes.contains(prefix)) else {
            continue;
        };
        let Some(digest) = fingerprint(analysis, function, normalized) else {
            continue;
        };
        if ambiguous.contains(&digest) {
            continue;
        }
        match by_digest.entry(digest) {
            Entry::Occupied(entry) => {
                ambiguous.insert(entry.key().clone());
                entry.remove();
            }
            Entry::Vacant(entry) => {
                entry.insert((function, prefix));
            }
        }
    }
    by_digest
}

fn fingerprint(analysis: &Analysis, function: &Function, normalized: bool) -> Option<String> {
    let body = analysis.function_body(function, BODY_LIMIT).ok()?;
    let blocks = body.graph.native_blocks(&body.instructions);
    let mut reachable = BTreeSet::new();
    let mut pending = vec![0];
    while let Some(block) = pending.pop() {
        if reachable.insert(block) {
            pending.extend(&blocks[block].2);
        }
    }
    let starts: BTreeSet<_> = reachable
        .iter()
        .flat_map(|&block| blocks[block].1.iter().map(|row| row.address))
        .collect();
    let mut bytes = format!(
        "hoz-type-body-{}/{:?}/{:?}/{}/{}\0",
        if normalized { 2 } else { 1 },
        analysis.layout.architecture,
        analysis.layout.endian,
        analysis.layout.bits,
        analysis.layout.format,
    )
    .into_bytes();
    let mut meaningful: Vec<_> = if normalized {
        reachable
            .iter()
            .flat_map(|&block| blocks[block].1)
            .filter(|row| !padding(row))
            .collect()
    } else {
        Vec::new()
    };
    meaningful.sort_unstable_by_key(|row| row.address);
    let ordinal = |address| meaningful.partition_point(|row| row.address < address);
    let mut returned = false;
    let mut code_len = 0;
    for block in reachable {
        let (_, rows, successors) = &blocks[block];
        if successors.is_empty() && rows.last()?.flow != Flow::Return {
            return None;
        }
        for row in *rows {
            if normalized && padding(row) {
                continue;
            }
            if row.data_target.is_some()
                || (normalized && row.flow == Flow::Call)
                || matches!(row.mnemonic.as_str(), "adr" | "adrp" | "auipc")
                || row
                    .operands
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|token| matches!(token, "pc" | "eip" | "rip"))
                || (matches!(row.flow, Flow::Call | Flow::Jump | Flow::Conditional)
                    && row.target.is_none_or(|target| !starts.contains(&target)))
                || (row.flow == Flow::Conditional
                    && !starts.contains(&row.address.saturating_add(u64::from(row.size))))
                || (row.flow == Flow::Linear
                    && split_operands(&row.operands)
                        .iter()
                        .filter_map(|operand| immediate(operand))
                        .any(|address| analysis.layout.section(address).is_some()))
            {
                return None;
            }
            let code = analysis.bytes_at(row.address, usize::from(row.size));
            if code.len() != usize::from(row.size) {
                return None;
            }
            if normalized {
                bytes.extend_from_slice(row.mnemonic.as_bytes());
                bytes.push(0);
                match row.flow {
                    Flow::Jump | Flow::Conditional => {
                        let target = ordinal(row.target?);
                        if target == meaningful.len() {
                            return None;
                        }
                        bytes.extend_from_slice(&(target as u64).to_le_bytes());
                        if row.flow == Flow::Conditional {
                            let next = ordinal(row.address.checked_add(u64::from(row.size))?);
                            bytes.extend_from_slice(&(next as u64).to_le_bytes());
                        }
                    }
                    _ => bytes.extend_from_slice(row.operands.as_bytes()),
                }
                bytes.push(0);
            } else {
                bytes.extend_from_slice(&(row.address - function.start).to_le_bytes());
                bytes.push(row.size);
                bytes.extend_from_slice(code);
            }
            returned |= row.flow == Flow::Return;
            code_len += code.len();
        }
    }
    (returned && code_len >= 12).then(|| sha256_hex(&bytes))
}

fn padding(row: &Instruction) -> bool {
    row.flow == Flow::Linear && matches!(row.mnemonic.as_str(), "nop" | "endbr32" | "endbr64")
}

fn normalized_prefix(analysis: &Analysis, function: &Function) -> Option<[u8; 12]> {
    let mut decoder = Decoder::new(analysis.layout.architecture, analysis.layout.endian).ok()?;
    let bytes = analysis.bytes_at(
        function.start,
        function.end.saturating_sub(function.start).min(64) as usize,
    );
    let mut offset = 0;
    while offset < bytes.len() {
        let row = decoder.decode_one(&bytes[offset..], function.start + offset as u64)?;
        if !padding(&row) {
            let operands = if matches!(row.flow, Flow::Conditional | Flow::Jump) {
                ""
            } else {
                &row.operands
            };
            let hint = format!("{}\0{operands}", row.mnemonic);
            return sha256_hex(hint.as_bytes()).as_bytes()[..12].try_into().ok();
        }
        offset += usize::from(row.size);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn identical_bodies_are_ambiguous_even_when_only_one_has_a_prototype() {
        let body = [
            0xb8, 0x78, 0x56, 0x34, 0x12, 0x05, 0xc1, 0xb2, 0xa3, 0x94, 0xc1, 0xc0, 3, 0xc3,
        ];
        let mut image = vec![0x90; 0x40 + body.len()];
        image[..11].copy_from_slice(&[0xe8, 0x1b, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0xc3]);
        image[0x20..0x20 + body.len()].copy_from_slice(&body);
        image[0x40..].copy_from_slice(&body);
        let analysis = Analysis::analyze(
            Arc::from(image),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let first = analysis.function(0x4020).unwrap();
        let second = analysis.function(0x4040).unwrap();
        assert_eq!(first.start, 0x4020);
        assert_eq!(second.start, 0x4040);
        let digest = fingerprint(&analysis, first, false).unwrap();
        assert_eq!(
            fingerprint(&analysis, second, false).as_deref(),
            Some(digest.as_str())
        );
        let mut types = TypeLibrary::default();
        types
            .load_c_header(&format!("int {}(void);", first.name))
            .unwrap();
        assert_eq!(
            add_prototype_fingerprints(&analysis, &mut types).unwrap(),
            0
        );
    }
}
