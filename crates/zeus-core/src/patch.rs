#![forbid(unsafe_code)]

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

#[derive(Clone, Debug, Eq, PartialEq)]
struct PatchInterval {
    start: usize,
    end: usize,
    patch_idx: usize,
    prefix_max_end: usize,
}

#[derive(Deserialize)]
struct PatchLayerWire {
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    patches: Vec<Patch>,
}

/// Copy-on-write patch layer applied atop immutable original binary bytes with `O(log P)`
/// binary-searched interval lookup.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(from = "PatchLayerWire")]
pub struct PatchLayer {
    next_id: u64,
    patches: Vec<Patch>,
    #[serde(skip)]
    intervals: Vec<PatchInterval>,
}

impl PartialEq for PatchLayer {
    fn eq(&self, other: &Self) -> bool {
        self.next_id == other.next_id && self.patches == other.patches
    }
}

impl Eq for PatchLayer {}

impl From<PatchLayerWire> for PatchLayer {
    fn from(wire: PatchLayerWire) -> Self {
        let mut layer = Self {
            next_id: wire.next_id,
            patches: wire.patches,
            intervals: Vec::new(),
        };
        layer.rebuild_index();
        layer
    }
}

impl PatchLayer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn patches(&self) -> &[Patch] {
        &self.patches
    }

    pub fn active_count(&self) -> usize {
        self.intervals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }

    fn rebuild_index(&mut self) {
        self.intervals.clear();
        for (idx, p) in self.patches.iter().enumerate() {
            if p.enabled && !p.replacement.is_empty() {
                let end = p.file_offset.saturating_add(p.replacement.len());
                self.intervals.push(PatchInterval {
                    start: p.file_offset,
                    end,
                    patch_idx: idx,
                    prefix_max_end: end,
                });
            }
        }
        self.intervals
            .sort_unstable_by_key(|iv| (iv.start, iv.patch_idx));
        let mut max_end = 0usize;
        for iv in &mut self.intervals {
            max_end = max_end.max(iv.end);
            iv.prefix_max_end = max_end;
        }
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
        self.rebuild_index();
        Ok(id)
    }

    pub fn insert_existing(&mut self, patch: Patch) {
        self.next_id = self.next_id.max(patch.id);
        if let Some(slot) = self.patches.iter_mut().find(|item| item.id == patch.id) {
            *slot = patch;
        } else {
            self.patches.push(patch);
        }
        self.rebuild_index();
    }

    pub fn set_enabled(&mut self, id: u64, enabled: bool) -> bool {
        if let Some(patch) = self.patches.iter_mut().find(|patch| patch.id == id) {
            patch.enabled = enabled;
            self.rebuild_index();
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<Patch> {
        let index = self.patches.iter().position(|patch| patch.id == id)?;
        let removed = self.patches.remove(index);
        self.rebuild_index();
        Some(removed)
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

    /// Binary-searched `O(log P)` check for whether `file_offset` is covered by any enabled patch.
    pub fn is_offset_patched(&self, file_offset: usize) -> bool {
        let upper = self.intervals.partition_point(|iv| iv.start <= file_offset);
        let lower = self.intervals[..upper].partition_point(|iv| iv.prefix_max_end <= file_offset);
        self.intervals[lower..upper]
            .iter()
            .any(|iv| iv.end > file_offset)
    }

    /// Read a range of bytes with active patches overlaid in `O(log P + K log K)` time
    /// without scanning inactive or non-overlapping intervals or copying the whole binary.
    pub fn read_range(&self, source: &[u8], file_offset: usize, length: usize) -> Option<Vec<u8>> {
        let end = file_offset.checked_add(length)?;
        let mut out = source.get(file_offset..end)?.to_vec();
        if length == 0 || self.intervals.is_empty() {
            return Some(out);
        }
        let upper = self.intervals.partition_point(|iv| iv.start < end);
        let lower = self.intervals[..upper].partition_point(|iv| iv.prefix_max_end <= file_offset);
        if lower >= upper {
            return Some(out);
        }

        let mut hits: Vec<usize> = self.intervals[lower..upper]
            .iter()
            .filter(|iv| iv.end > file_offset)
            .map(|iv| iv.patch_idx)
            .collect();
        // Preserve chronological patch order so later patches override earlier overlapping ones cleanly.
        if hits.len() > 1 {
            hits.sort_unstable();
        }
        for p_idx in hits {
            let patch = &self.patches[p_idx];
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
        assert!(layer.is_offset_patched(1));
        assert!(layer.is_offset_patched(3));
        assert!(!layer.is_offset_patched(4));
        assert!(layer.set_enabled(p2, false));
        assert_eq!(
            layer.apply_to(&original),
            vec![0x90, 0xAA, 0xBB, 0x03, 0x04, 0x05]
        );
        assert_eq!(layer.active_count(), 1);
        assert_eq!(layer.remove(p1).unwrap().original, vec![0x01, 0x02]);
        assert_eq!(layer.apply_to(&original), original);
    }

    #[test]
    fn patch_layer_ten_thousand_patches_ologp_and_serde_roundtrip() {
        let original = vec![0x42u8; 64 * 1024];
        let mut layer = PatchLayer::new();
        for i in 0..10_000usize {
            let off = i * 6;
            layer
                .record(&original, off, None, vec![(i & 0xFF) as u8, 0xEE], "p")
                .unwrap();
        }
        // Add an overlapping later patch inside patch 500
        layer
            .record(&original, 500 * 6 + 1, None, vec![0x77, 0x88], "overlap")
            .unwrap();

        let json = serde_json::to_string(&layer).unwrap();
        let decoded: PatchLayer = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.active_count(), 10_001);
        assert!(decoded.is_offset_patched(500 * 6));
        assert!(decoded.is_offset_patched(500 * 6 + 2));
        assert!(!decoded.is_offset_patched(500 * 6 + 4));

        let slice = decoded.read_range(&original, 500 * 6, 6).unwrap();
        assert_eq!(
            slice,
            vec![(500 & 0xFF) as u8, 0x77, 0x88, 0x42, 0x42, 0x42]
        );
    }
}
