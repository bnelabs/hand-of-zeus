use super::{
    MemoryAccess, MemoryEffect, MemoryPartition, MemorySsa, MemoryVersion, PartDef,
    frame_intervals_overlap, global_intervals_overlap, is_frame_slot_escaped_with_ranges,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReachingStore {
    pub address: u64,
    pub lifted_instruction: usize,
    pub version: MemoryVersion,
}

/// Partitioned memory alias definitions mapping disjoint `FrameComponent`, `GlobalComponent`,
/// and `HeapBucket` version streams to reaching stores.
pub struct MemoryDefinitions<'a> {
    blocks_by_id: Vec<Option<&'a super::MemoryBlock>>,
    part_defs: &'a [PartDef],
    address_bits: u8,
    escaped_ranges: &'a [(i64, i64)],
    open_neg_escape_min: Option<i64>,
    frame_fully_escaped: bool,
}

impl MemorySsa {
    pub fn definitions(&self) -> MemoryDefinitions<'_> {
        let max_id = self.blocks.iter().map(|b| b.id).max().unwrap_or(0);
        let mut blocks_by_id = vec![None; max_id + 1];
        for block in &self.blocks {
            blocks_by_id[block.id] = Some(block);
        }
        MemoryDefinitions {
            blocks_by_id,
            part_defs: &self.part_defs,
            address_bits: self.address_bits,
            escaped_ranges: &self.escaped_ranges,
            open_neg_escape_min: self.open_neg_escape_min,
            frame_fully_escaped: self.frame_fully_escaped,
        }
    }
}

impl MemoryDefinitions<'_> {
    fn is_non_escaping_frame_slot(&self, offset: i64, size: u16) -> bool {
        !is_frame_slot_escaped_with_ranges(
            self.frame_fully_escaped,
            self.escaped_ranges,
            self.open_neg_escape_min,
            offset,
            size,
        )
    }

    /// Identify the same exact-width store on every path in the partitioned memory graph.
    pub fn reaching_store(&self, load: &MemoryAccess) -> Option<ReachingStore> {
        self.reaching_store_with_block(load).map(|(_, store)| store)
    }

    /// Partitioned Memory SSA alias proof returning `(store_block_id, ReachingStore)`.
    /// Walks only the partitioned definition chain for `load`'s memory region: non-escaping
    /// negative frame slots never traverse calls, heap/indirect writes, atomics, or globals;
    /// same-base `PointerBase` offsets survive disjoint writes; partial overlaps end the proof.
    pub fn reaching_store_with_block(&self, load: &MemoryAccess) -> Option<(usize, ReachingStore)> {
        const MAX_VISITED_VERSIONS: usize = 4096;

        if self.address_bits == 0 {
            return None;
        }
        if !matches!(load.effect, MemoryEffect::Load { .. }) {
            return None;
        }
        if matches!(load.partition, MemoryPartition::HeapIndirect) {
            return None;
        }
        if load.part_input == 0 {
            return None;
        }
        let non_escaped_local = match load.partition {
            MemoryPartition::FrameSlot { offset, size } => {
                self.is_non_escaping_frame_slot(offset, size)
            }
            MemoryPartition::GlobalRegion { .. }
            | MemoryPartition::PointerBase { .. }
            | MemoryPartition::HeapIndirect => false,
        };

        let mut pending = vec![load.part_input];
        let mut visited = vec![false; self.part_defs.len()];
        let mut remaining = MAX_VISITED_VERSIONS;
        let mut found: Option<(usize, ReachingStore)> = None;

        while let Some(version) = pending.pop() {
            let seen = visited.get_mut(version)?;
            if std::mem::replace(seen, true) {
                continue;
            }
            remaining = remaining.checked_sub(1)?;
            match self.part_defs.get(version)? {
                PartDef::Entry => return None,
                PartDef::Phi(inputs) => {
                    pending.extend(inputs.iter().copied());
                }
                PartDef::Access {
                    block_id,
                    access_idx,
                    prev,
                } => {
                    let block = (*self.blocks_by_id.get(*block_id)?)?;
                    let access = block.accesses.get(*access_idx)?;
                    match access.effect {
                        MemoryEffect::Unlifted => return None,
                        MemoryEffect::Call { .. } => {
                            if non_escaped_local {
                                pending.push(*prev);
                                continue;
                            }
                            return None;
                        }
                        MemoryEffect::Atomic { .. } => {
                            if non_escaped_local
                                && !matches!(
                                    (load.partition, access.partition),
                                    (
                                        MemoryPartition::FrameSlot {
                                            offset: lo,
                                            size: ls
                                        },
                                        MemoryPartition::FrameSlot {
                                            offset: so,
                                            size: ss
                                        }
                                    ) if frame_intervals_overlap(lo, ls, so, ss)
                                )
                            {
                                pending.push(*prev);
                                continue;
                            }
                            return None;
                        }
                        MemoryEffect::Load { .. } => {
                            pending.push(*prev);
                        }
                        MemoryEffect::Store { .. } => match (load.partition, access.partition) {
                            (
                                MemoryPartition::FrameSlot {
                                    offset: lo,
                                    size: ls,
                                },
                                MemoryPartition::FrameSlot {
                                    offset: so,
                                    size: ss,
                                },
                            ) => {
                                if !frame_intervals_overlap(lo, ls, so, ss) {
                                    pending.push(*prev);
                                    continue;
                                }
                                if lo != so || ls != ss {
                                    return None;
                                }
                                let candidate = (
                                    *block_id,
                                    ReachingStore {
                                        address: access.address,
                                        lifted_instruction: access.lifted_instruction,
                                        version,
                                    },
                                );
                                if found.is_some_and(|prev_found| prev_found != candidate) {
                                    return None;
                                }
                                found = Some(candidate);
                            }
                            (
                                MemoryPartition::FrameSlot { .. },
                                MemoryPartition::GlobalRegion { .. },
                            )
                            | (
                                MemoryPartition::GlobalRegion { .. },
                                MemoryPartition::FrameSlot { .. },
                            ) => {
                                pending.push(*prev);
                            }
                            (
                                MemoryPartition::FrameSlot { .. },
                                MemoryPartition::HeapIndirect | MemoryPartition::PointerBase { .. },
                            ) => {
                                if non_escaped_local {
                                    pending.push(*prev);
                                    continue;
                                }
                                return None;
                            }
                            (
                                MemoryPartition::GlobalRegion {
                                    address: la,
                                    size: ls,
                                },
                                MemoryPartition::GlobalRegion {
                                    address: sa,
                                    size: ss,
                                },
                            ) => {
                                if !global_intervals_overlap(la, ls, sa, ss) {
                                    pending.push(*prev);
                                    continue;
                                }
                                if la != sa || ls != ss {
                                    return None;
                                }
                                let candidate = (
                                    *block_id,
                                    ReachingStore {
                                        address: access.address,
                                        lifted_instruction: access.lifted_instruction,
                                        version,
                                    },
                                );
                                if found.is_some_and(|prev_found| prev_found != candidate) {
                                    return None;
                                }
                                found = Some(candidate);
                            }
                            (
                                MemoryPartition::PointerBase {
                                    base_space: lbs,
                                    base_offset: lbo,
                                    base_version: lbv,
                                    offset: lo,
                                    size: ls,
                                },
                                MemoryPartition::PointerBase {
                                    base_space: sbs,
                                    base_offset: sbo,
                                    base_version: sbv,
                                    offset: so,
                                    size: ss,
                                },
                            ) => {
                                if (lbs, lbo, lbv) != (sbs, sbo, sbv) {
                                    // Different pointer bases might alias unless proven distinct.
                                    return None;
                                }
                                if !frame_intervals_overlap(lo, ls, so, ss) {
                                    pending.push(*prev);
                                    continue;
                                }
                                if lo != so || ls != ss {
                                    return None;
                                }
                                let candidate = (
                                    *block_id,
                                    ReachingStore {
                                        address: access.address,
                                        lifted_instruction: access.lifted_instruction,
                                        version,
                                    },
                                );
                                if found.is_some_and(|prev_found| prev_found != candidate) {
                                    return None;
                                }
                                found = Some(candidate);
                            }
                            (
                                MemoryPartition::PointerBase { .. },
                                MemoryPartition::FrameSlot {
                                    offset: so,
                                    size: ss,
                                },
                            ) => {
                                if so < 0 && self.is_non_escaping_frame_slot(so, ss) {
                                    pending.push(*prev);
                                    continue;
                                }
                                return None;
                            }
                            _ => return None,
                        },
                    }
                }
            }
        }
        found
    }
}
