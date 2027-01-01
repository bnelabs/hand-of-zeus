//! Source-mapped exceptional edges for native handler scopes.

pub(crate) mod cleanup;
pub(crate) mod cpp;

use crate::hir::Region;
use std::{collections::BTreeMap, ops::Range};
use zeus_analysis::analysis::{ExceptionMechanism, ExceptionSite};
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_ir::{DomTree, Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};

const WIN64_CLOBBERED_BY_CALL: &[(&str, u16)] = &[
    ("rcx", 8),
    ("rdx", 8),
    ("r8", 8),
    ("r9", 8),
    ("r10", 8),
    ("r11", 8),
    ("x86_flags", 2),
    ("xmm0", 16),
    ("xmm1", 16),
    ("xmm2", 16),
    ("xmm3", 16),
    ("xmm4", 16),
    ("xmm5", 16),
];

pub(crate) fn frame_transfers(
    scopes: &[CatchScope<'_>],
    native: &[zeus_ir::frame::NativeBlock<'_>],
) -> Vec<(u64, u64)> {
    scopes
        .iter()
        .filter(|scope| {
            matches!(
                scope.handlers[0].mechanism,
                ExceptionMechanism::WindowsExcept { .. }
            )
        })
        .flat_map(|scope| {
            native
                .iter()
                .flat_map(|(_, rows, _)| *rows)
                .filter(|row| row.flow == Flow::Call && scope.protects(row.address))
                .flat_map(|row| {
                    scope
                        .handlers
                        .iter()
                        .map(move |site| (row.address, site.landing_pad))
                })
        })
        .collect()
}

pub(crate) struct CatchScope<'a> {
    /// Inner to outer, in the order in which Windows examines the table.
    pub(crate) handlers: Vec<&'a ExceptionSite>,
    pub(crate) span: Range<u64>,
    fragments: Vec<Range<u64>>,
}

impl CatchScope<'_> {
    pub(crate) fn fragment(&self, address: u64) -> Option<&Range<u64>> {
        let index = self.fragments.partition_point(|range| range.end <= address);
        self.fragments
            .get(index)
            .filter(|range| range.contains(&address))
    }

    fn protects(&self, address: u64) -> bool {
        self.fragment(address).is_some()
    }
}

pub(crate) fn catch_scopes(sites: &[ExceptionSite]) -> Vec<CatchScope<'_>> {
    let itanium_sites: Vec<&ExceptionSite> = sites
        .iter()
        .filter(|s| s.mechanism == ExceptionMechanism::Itanium && s.landing_pad != 0)
        .collect();
    if !itanium_sites.is_empty()
        && sites
            .iter()
            .all(|s| s.mechanism == ExceptionMechanism::Itanium)
    {
        if let [site] = itanium_sites.as_slice() {
            return vec![CatchScope {
                handlers: vec![site],
                span: site.range.clone(),
                fragments: vec![site.range.clone()],
            }];
        }
        // Group disjoint Itanium call sites that share a landing pad into scopes.
        let mut by_pad: BTreeMap<u64, Vec<&ExceptionSite>> = BTreeMap::new();
        for site in itanium_sites {
            by_pad.entry(site.landing_pad).or_default().push(site);
        }
        let mut scopes = Vec::new();
        for (_, mut group) in by_pad {
            group.sort_by_key(|s| (s.range.start, s.range.end));
            let mut fragments: Vec<Range<u64>> = Vec::new();
            for s in &group {
                if let Some(prev) = fragments.last_mut()
                    && prev.end >= s.range.start
                {
                    prev.end = prev.end.max(s.range.end);
                } else {
                    fragments.push(s.range.clone());
                }
            }
            let span = fragments[0].start..fragments.iter().map(|r| r.end).max().unwrap();
            scopes.push(CatchScope {
                handlers: vec![group[0]],
                span,
                fragments,
            });
        }
        scopes.sort_by_key(|s| s.span.start);
        return scopes;
    }

    // Clang emits the same parent catch again at a state change, for example
    // when control leaves an inner __try for its normal cleanup.
    let mut handlers = BTreeMap::new();
    for (order, site) in sites.iter().enumerate() {
        let ExceptionMechanism::WindowsExcept {
            personality,
            filter,
        } = site.mechanism
        else {
            continue;
        };
        handlers
            .entry((site.landing_pad, site.table, personality, filter))
            .or_insert_with(|| (order, site, Vec::new()))
            .2
            .push(site.range.clone());
    }
    let mut landing_owners = BTreeMap::new();
    let mut scopes: Vec<_> = handlers.into_values().collect();
    for (_, site, fragments) in &mut scopes {
        *landing_owners.entry(site.landing_pad).or_insert(0usize) += 1;
        fragments.sort_by_key(|range| range.start);
    }
    let envelopes = |fragments: &[Range<u64>]| {
        fragments[0].start..fragments.iter().map(|range| range.end).max().unwrap()
    };
    scopes.sort_by_key(|(order, _, ranges)| (ranges[0].start, *order));
    let mut earlier_end = 0;
    let mut disjoint = Vec::new();
    for group in scopes.chunk_by(|left, right| left.2[0].start == right.2[0].start) {
        let (_, first, fragments) = &group[0];
        let span = envelopes(fragments);
        let group_end = group
            .iter()
            .map(|(_, _, ranges)| envelopes(ranges).end)
            .max()
            .unwrap();
        let conflict = earlier_end > span.start;
        earlier_end = earlier_end.max(group_end);
        if conflict
            || group
                .iter()
                .any(|(_, site, _)| landing_owners[&site.landing_pad] != 1)
            || (group.len() > 1
                && (group.len() > 8
                    || fragments.len() != 1
                    || group
                        .iter()
                        .any(|(_, site, ranges)| site.table != first.table || ranges != fragments)
                    || group[..group.len() - 1].iter().any(|(_, site, _)| {
                        matches!(
                            site.mechanism,
                            ExceptionMechanism::WindowsExcept { filter: None, .. }
                        )
                    })))
        {
            continue;
        }
        let mut merged: Vec<Range<u64>> = Vec::new();
        for range in fragments {
            if let Some(previous) = merged.last_mut()
                && previous.end >= range.start
            {
                previous.end = previous.end.max(range.end);
            } else {
                merged.push(range.clone());
            }
        }
        disjoint.push(CatchScope {
            handlers: group.iter().map(|(_, site, _)| *site).collect(),
            span,
            fragments: merged,
        });
    }
    // A later-starting overlapping handler also prevents structuring the earlier one.
    disjoint.retain(|scope| {
        let next = scopes.partition_point(|(_, _, ranges)| ranges[0].start <= scope.span.start);
        scopes
            .get(next)
            .is_none_or(|(_, _, ranges)| scope.span.end <= ranges[0].start)
    });
    disjoint
}

#[derive(Clone, Copy)]
pub(crate) struct CatchEdge {
    pub(crate) scope: usize,
    pub(crate) transfer: usize,
}

pub(crate) fn regions(site: &ExceptionSite, exclusive_end: u64) -> Option<(Region, Region)> {
    let landing_pad = site.landing_pad;
    match site.mechanism {
        ExceptionMechanism::Itanium => {
            if cleanup_only(site) {
                return Some((
                    Region::Try { exclusive_end },
                    Region::ItaniumCleanup { landing_pad },
                ));
            }
            if let ([filter], [catch]) = (site.filters.as_slice(), site.catches.as_slice()) {
                if *filter != catch.filter
                    || (catch.reference.is_some() && catch.type_name.is_none())
                {
                    return None;
                }
                return Some((
                    Region::Try { exclusive_end },
                    Region::Catch {
                        type_name: catch.type_name.clone(),
                        landing_pad,
                    },
                ));
            }
            // Multi-catch or mixed catch/cleanup landing pad dispatched by exception_selector.
            if !site.catches.is_empty() {
                let type_name = if site.catches.len() == 1 {
                    site.catches[0].type_name.clone()
                } else {
                    None
                };
                return Some((
                    Region::Try { exclusive_end },
                    Region::Catch {
                        type_name,
                        landing_pad,
                    },
                ));
            }
            None
        }
        ExceptionMechanism::WindowsExcept { filter, .. } => Some((
            Region::WindowsTry { exclusive_end },
            Region::WindowsExcept {
                filter,
                landing_pad,
            },
        )),
        _ => None,
    }
}

fn cleanup_only(site: &ExceptionSite) -> bool {
    site.catches.is_empty() && site.filters.iter().all(|&filter| filter == 0)
}

/// Associate protected calls with a scope and a shared exceptional transfer.
pub(crate) fn add_catch_edges(
    code: &mut ZirFunction,
    scopes: &[CatchScope<'_>],
) -> BTreeMap<u64, CatchEdge> {
    let mut edges = BTreeMap::new();
    if scopes.is_empty() {
        return edges;
    }
    let normal = DomTree::compute(code);
    for (scope, site) in scopes.iter().enumerate() {
        if let Some((calls, transfer)) = attach_scope(code, site, &normal) {
            edges.extend(
                calls
                    .into_iter()
                    .map(|address| (address, CatchEdge { scope, transfer })),
            );
        }
    }
    edges
}

fn attach_scope(
    code: &mut ZirFunction,
    scope: &CatchScope<'_>,
    normal: &DomTree,
) -> Option<(Vec<u64>, usize)> {
    let site = scope.handlers[0];
    regions(site, scope.span.end)?;
    let windows = match (code.architecture, site.mechanism) {
        (Architecture::Arm64, ExceptionMechanism::Itanium) => false,
        (Architecture::X86_64, ExceptionMechanism::Itanium) => false,
        (Architecture::X86_64, ExceptionMechanism::WindowsExcept { .. }) => true,
        _ => return None,
    };
    let mut landings = Vec::new();
    for handler in &scope.handlers {
        let landing = code
            .blocks
            .iter()
            .position(|block| block.start_address == handler.landing_pad)?;
        if normal.idom.get(landing).is_none_or(Option::is_some)
            || !code.blocks[landing].predecessors.is_empty()
        {
            return None;
        }
        landings.push((handler.landing_pad, landing));
    }
    let calls: Vec<_> = code
        .blocks
        .iter()
        .flat_map(|block| {
            block.insns.iter().enumerate().filter_map(|(index, insn)| {
                (scope.protects(insn.address) && matches!(insn.op, Op::Call | Op::CallInd))
                    .then_some((block.id, index, insn.address))
            })
        })
        .collect();
    if calls.is_empty() || calls.len() > 128 || (landings.len() > 1 && calls.len() != 1) {
        return None;
    }
    if windows
        && code
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .any(|insn| {
                scope.protects(insn.address)
                    && (matches!(insn.op, Op::Unimplemented | Op::Opaque)
                        || (matches!(insn.op, Op::Load | Op::Store)
                            && insn
                                .inputs
                                .first()
                                .is_none_or(|pointer| pointer.space != Space::Stack)))
            })
    {
        // An instruction-level fault would need its own precise exceptional edge.
        return None;
    }
    if calls.iter().any(|&(block, index, address)| {
        let row = &code.blocks[block];
        row.insns
            .get(index + 1)
            .map_or(row.successors.len() != 1, |next| next.address <= address)
    }) {
        return None;
    }

    let transfer = code.blocks.len();
    for &(address, landing) in &landings {
        let id = code.blocks.len();
        let binding = |reg, bytes, note: &str| ZirInsn {
            address,
            op: Op::Clobber,
            output: Some(VarNode::reg(reg, bytes)),
            inputs: vec![],
            note: Some(note.into()),
        };
        let insns = if windows {
            std::iter::once(binding("rax", 8, "exception_code()"))
                .chain(
                    WIN64_CLOBBERED_BY_CALL
                        .iter()
                        .map(|&(reg, bytes)| binding(reg, bytes, "undefined_on_unwind()")),
                )
                .collect()
        } else {
            let (object, selector) = if code.architecture == Architecture::X86_64 {
                ("rax", "rdx")
            } else {
                ("x0", "x1")
            };
            vec![
                binding(object, 8, "exception_object"),
                binding(selector, 8, "exception_selector"),
            ]
        };
        code.blocks.push(ZirBlock {
            id,
            start_address: address,
            insns,
            predecessors: Vec::with_capacity(calls.len()),
            successors: vec![landing],
        });
        code.blocks[landing].predecessors.push(id);
    }
    for &(block, index, _) in calls.iter().rev() {
        let row = &mut code.blocks[block];
        if row.insns.len() > index + 1 {
            split_after(code, block, index + 1);
        }
        for id in transfer..transfer + landings.len() {
            code.blocks[block].successors.push(id);
            code.blocks[id].predecessors.push(block);
        }
    }
    // A later split within the same original block moves its exceptional edge
    // into the tail. The recorded predecessor list follows that move.
    Some((
        calls.into_iter().map(|(_, _, address)| address).collect(),
        transfer,
    ))
}

fn split_after(code: &mut ZirFunction, block: usize, index: usize) {
    let continuation = code.blocks.len();
    let rest = code.blocks[block].insns.split_off(index);
    let successors = std::mem::replace(&mut code.blocks[block].successors, vec![continuation]);
    for &next in &successors {
        for pred in &mut code.blocks[next].predecessors {
            if *pred == block {
                *pred = continuation;
            }
        }
    }
    code.blocks.push(ZirBlock {
        id: continuation,
        start_address: rest[0].address,
        insns: rest,
        predecessors: vec![block],
        successors,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_formats::binary::ExceptionCatch;

    #[test]
    fn itanium_multi_catch_scopes_and_regions_supported() {
        let sites = vec![ExceptionSite {
            range: 0x246f..0x2474,
            landing_pad: 0x249a,
            table: 0x33dc,
            filters: vec![1, 2, 3],
            catches: vec![
                ExceptionCatch {
                    filter: 1,
                    reference: Some(0x5060),
                    indirect: true,
                    type_name: Some("CustomErrA".into()),
                },
                ExceptionCatch {
                    filter: 2,
                    reference: Some(0x5068),
                    indirect: true,
                    type_name: Some("CustomErrB".into()),
                },
            ],
            mechanism: ExceptionMechanism::Itanium,
        }];
        let scopes = catch_scopes(&sites);
        assert_eq!(scopes.len(), 1);
        let regs = regions(scopes[0].handlers[0], scopes[0].span.end).expect("regions");
        assert!(matches!(
            regs.0,
            Region::Try {
                exclusive_end: 0x2474
            }
        ));
        assert!(matches!(
            regs.1,
            Region::Catch {
                type_name: None,
                landing_pad: 0x249a,
            }
        ));
    }
}
