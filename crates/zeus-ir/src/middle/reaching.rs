use super::{MemoryAccess, MemoryEffect, MemoryLocation, MemoryPhiInput, MemorySsa, MemoryVersion};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReachingStore {
    pub address: u64,
    pub lifted_instruction: usize,
    pub version: MemoryVersion,
}

/// The source of each memory version. Constructed when a caller requests alias evidence.
pub struct MemoryDefinitions<'a> {
    versions: Vec<Definition<'a>>,
    address_bits: u8,
}

enum Definition<'a> {
    Entry,
    Phi(&'a [MemoryPhiInput]),
    Effect(&'a MemoryAccess),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Base {
    Frame,
    Absolute,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ByteRange {
    base: Base,
    start: u128,
    end: u128,
}

impl ByteRange {
    fn new(location: MemoryLocation, bytes: Option<u16>, address_bits: u8) -> Option<Self> {
        let (base, offset) = match location {
            MemoryLocation::LiftedFrame { offset } => (Base::Frame, offset as u64),
            MemoryLocation::Absolute { address } => (Base::Absolute, address),
            MemoryLocation::Indirect => return None,
        };
        let limit = 1u128 << address_bits;
        // Adding the entry SP to both offsets preserves overlap modulo the pointer width.
        let start = u128::from(offset) % limit;
        let end = start + u128::from(bytes?);
        (start < end && end <= limit).then_some(Self { base, start, end })
    }

    fn disjoint(self, other: Self) -> bool {
        self.base == other.base && (self.end <= other.start || other.end <= self.start)
    }
}

impl MemorySsa {
    pub fn definitions(&self) -> MemoryDefinitions<'_> {
        let mut versions = vec![Definition::Entry];
        for block in &self.blocks {
            if !block.phi_inputs.is_empty() {
                debug_assert_eq!(block.entry, versions.len());
                versions.push(Definition::Phi(&block.phi_inputs));
            }
            for access in &block.accesses {
                if let Some(output) = access.output {
                    debug_assert_eq!(output, versions.len());
                    versions.push(Definition::Effect(access));
                }
            }
        }
        MemoryDefinitions {
            versions,
            address_bits: self.address_bits,
        }
    }
}

impl MemoryDefinitions<'_> {
    /// Identify the same exact-width store on every path in the lifted memory graph.
    /// Partial overlaps, indirect stores, calls and unknown effects end the proof.
    pub fn reaching_store(&self, load: &MemoryAccess) -> Option<ReachingStore> {
        const MAX_VISITED_VERSIONS: usize = 4096;

        if self.address_bits == 0 {
            return None;
        }
        let MemoryEffect::Load {
            location,
            lifted_bytes,
        } = load.effect
        else {
            return None;
        };
        let wanted = ByteRange::new(location, lifted_bytes, self.address_bits)?;
        let mut pending = vec![load.input];
        let mut visited = vec![false; self.versions.len()];
        let mut remaining = MAX_VISITED_VERSIONS;
        let mut found = None;

        while let Some(version) = pending.pop() {
            let seen = visited.get_mut(version)?;
            if std::mem::replace(seen, true) {
                continue;
            }
            remaining = remaining.checked_sub(1)?;
            match self.versions.get(version)? {
                Definition::Entry => return None,
                Definition::Phi(inputs) => {
                    pending.extend(inputs.iter().map(|input| input.version));
                }
                Definition::Effect(access) => {
                    let MemoryEffect::Store {
                        location,
                        lifted_bytes,
                    } = access.effect
                    else {
                        return None;
                    };
                    let written = ByteRange::new(location, lifted_bytes, self.address_bits)?;
                    if wanted.disjoint(written) {
                        pending.push(access.input);
                        continue;
                    }
                    let store = ReachingStore {
                        address: access.address,
                        lifted_instruction: access.lifted_instruction,
                        version,
                    };
                    if wanted != written || found.is_some_and(|previous| previous != store) {
                        return None;
                    }
                    found = Some(store);
                }
            }
        }
        found
    }
}
