use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A single non-destructive byte patch anchored at an original file offset.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Patch {
    pub id: u64,
    pub file_offset: usize,
    pub address: Option<u64>,
    pub original: Vec<u8>,
    pub replacement: Vec<u8>,
    pub description: String,
    pub enabled: bool,
}

impl Patch {
    pub fn len(&self) -> usize {
        self.replacement.len()
    }

    pub fn is_empty(&self) -> bool {
        self.replacement.is_empty()
    }
}

/// Copy-on-write patch layer applied atop immutable original binary bytes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchLayer {
    next_id: u64,
    patches: Vec<Patch>,
}

impl PatchLayer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn patches(&self) -> &[Patch] {
        &self.patches
    }

    pub fn active_count(&self) -> usize {
        self.patches.iter().filter(|patch| patch.enabled).count()
    }

    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }

    /// Record a same-length byte patch against the provided original bytes.
    pub fn record(
        &mut self,
        source: &[u8],
        file_offset: usize,
        address: Option<u64>,
        replacement: Vec<u8>,
        description: impl Into<String>,
    ) -> Result<u64, String> {
        if replacement.is_empty() {
            return Err("A patch must modify at least one byte.".into());
        }
        let end = file_offset
            .checked_add(replacement.len())
            .filter(|&end| end <= source.len())
            .ok_or("Patch range exceeds the file bounds.")?;
        let original = source[file_offset..end].to_vec();
        self.next_id += 1;
        let id = self.next_id;
        self.patches.push(Patch {
            id,
            file_offset,
            address,
            original,
            replacement,
            description: description.into(),
            enabled: true,
        });
        Ok(id)
    }

    pub fn insert_existing(&mut self, patch: Patch) {
        self.next_id = self.next_id.max(patch.id);
        if let Some(slot) = self.patches.iter_mut().find(|item| item.id == patch.id) {
            *slot = patch;
        } else {
            self.patches.push(patch);
        }
    }

    pub fn set_enabled(&mut self, id: u64, enabled: bool) -> bool {
        if let Some(patch) = self.patches.iter_mut().find(|patch| patch.id == id) {
            patch.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<Patch> {
        let index = self.patches.iter().position(|patch| patch.id == id)?;
        Some(self.patches.remove(index))
    }

    /// Return the effective byte map (file_offset -> patched byte) for all active patches.
    pub fn overlay_bytes(&self) -> BTreeMap<usize, u8> {
        let mut bytes = BTreeMap::new();
        for patch in self.patches.iter().filter(|patch| patch.enabled) {
            for (index, &byte) in patch.replacement.iter().enumerate() {
                bytes.insert(patch.file_offset + index, byte);
            }
        }
        bytes
    }

    /// File-offset ranges currently modified by active patches.
    pub fn active_ranges(&self) -> Vec<std::ops::Range<usize>> {
        self.patches
            .iter()
            .filter(|patch| patch.enabled && !patch.replacement.is_empty())
            .map(|patch| patch.file_offset..patch.file_offset + patch.replacement.len())
            .collect()
    }

    /// Return whether a specific file offset is covered by any enabled patch.
    pub fn is_offset_patched(&self, file_offset: usize) -> bool {
        self.patches.iter().any(|patch| {
            patch.enabled
                && file_offset >= patch.file_offset
                && file_offset < patch.file_offset.saturating_add(patch.replacement.len())
        })
    }

    /// Read a range of bytes with active patches overlaid without copying the whole binary.
    pub fn read_range(&self, source: &[u8], file_offset: usize, length: usize) -> Option<Vec<u8>> {
        let end = file_offset.checked_add(length)?;
        let mut out = source.get(file_offset..end)?.to_vec();
        for patch in self.patches.iter().filter(|patch| patch.enabled) {
            let patch_start = patch.file_offset;
            let patch_end = patch_start.saturating_add(patch.replacement.len());
            let overlap_start = file_offset.max(patch_start);
            let overlap_end = end.min(patch_end);
            if overlap_start < overlap_end {
                let dst = overlap_start - file_offset;
                let src = overlap_start - patch_start;
                let count = overlap_end - overlap_start;
                out[dst..dst + count].copy_from_slice(&patch.replacement[src..src + count]);
            }
        }
        Some(out)
    }

    /// Export a complete patched copy of the source binary.
    pub fn apply_to(&self, source: &[u8]) -> Vec<u8> {
        let mut out = source.to_vec();
        self.apply_in_place(&mut out);
        out
    }

    pub fn apply_in_place(&self, bytes: &mut [u8]) {
        for patch in self.patches.iter().filter(|patch| patch.enabled) {
            let end = patch.file_offset.saturating_add(patch.replacement.len());
            if let Some(dest) = bytes.get_mut(patch.file_offset..end) {
                dest.copy_from_slice(&patch.replacement);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_layer_overlays_toggles_and_exports() {
        let original = vec![0x90, 0x01, 0x02, 0x03, 0x04, 0x05];
        let mut layer = PatchLayer::new();
        let p1 = layer
            .record(&original, 1, Some(0x1001), vec![0xAA, 0xBB], "first")
            .unwrap();
        let p2 = layer
            .record(&original, 2, Some(0x1002), vec![0xCC, 0xDD], "second")
            .unwrap();

        assert_eq!(
            layer.read_range(&original, 0, 6).unwrap(),
            vec![0x90, 0xAA, 0xCC, 0xDD, 0x04, 0x05]
        );
        assert!(layer.set_enabled(p2, false));
        assert_eq!(
            layer.apply_to(&original),
            vec![0x90, 0xAA, 0xBB, 0x03, 0x04, 0x05]
        );
        assert_eq!(layer.active_count(), 1);
        assert_eq!(layer.remove(p1).unwrap().original, vec![0x01, 0x02]);
        assert_eq!(layer.apply_to(&original), original);
    }
}
