#![forbid(unsafe_code)]
//! 4 KiB Paged Memory Engine with direct-mapped TLB and O(dirty-pages) CoW snapshots.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::Arc;

pub const PAGE_SHIFT: u32 = 12;
pub const PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = 0xFFF;
const TLB_SLOTS: usize = 64;
const TLB_MASK: usize = TLB_SLOTS - 1;
const TLB_EMPTY: u64 = u64::MAX;

#[derive(Clone, Debug)]
pub struct MemPage {
    pub data: Box<[u8; PAGE_SIZE]>,
    pub present: Box<[u64; 64]>,
    pub written: Box<[u64; 64]>,
    pub present_count: u16,
    pub written_count: u16,
}

impl Default for MemPage {
    fn default() -> Self {
        Self {
            data: Box::new([0u8; PAGE_SIZE]),
            present: Box::new([0u64; 64]),
            written: Box::new([0u64; 64]),
            present_count: 0,
            written_count: 0,
        }
    }
}

impl MemPage {
    #[inline]
    pub fn is_present(&self, off: usize) -> bool {
        (self.present[off >> 6] & (1u64 << (off & 63))) != 0
    }

    #[inline]
    pub fn is_written(&self, off: usize) -> bool {
        (self.written[off >> 6] & (1u64 << (off & 63))) != 0
    }

    #[inline]
    pub fn is_all_present(&self, off: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let end = off + len;
        debug_assert!(end <= PAGE_SIZE);
        if self.present_count == PAGE_SIZE as u16 {
            return true;
        }
        let w = off >> 6;
        let b = off & 63;
        if b + len <= 64 {
            let mask = if len == 64 {
                u64::MAX
            } else {
                ((1u64 << len) - 1) << b
            };
            return (self.present[w] & mask) == mask;
        }
        if len <= 64 {
            let lo_bits = 64 - b;
            let lo_mask = ((1u64 << lo_bits) - 1) << b;
            let hi_bits = len - lo_bits;
            let hi_mask = if hi_bits == 64 {
                u64::MAX
            } else {
                (1u64 << hi_bits) - 1
            };
            return (self.present[w] & lo_mask) == lo_mask
                && (self.present[w + 1] & hi_mask) == hi_mask;
        }
        let mut cur = off;
        while cur < end {
            let cw = cur >> 6;
            let cb = cur & 63;
            let take = (end - cur).min(64 - cb);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << cb
            };
            if (self.present[cw] & mask) != mask {
                return false;
            }
            cur += take;
        }
        true
    }

    #[inline]
    pub fn is_any_present(&self, off: usize, len: usize) -> bool {
        if len == 0 || self.present_count == 0 {
            return false;
        }
        let end = off + len;
        debug_assert!(end <= PAGE_SIZE);
        let mut cur = off;
        while cur < end {
            let w = cur >> 6;
            let b = cur & 63;
            let take = (end - cur).min(64 - b);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << b
            };
            if (self.present[w] & mask) != 0 {
                return true;
            }
            cur += take;
        }
        false
    }

    #[inline]
    fn set_bits_range(bitmap: &mut [u64; 64], count: &mut u16, off: usize, len: usize) -> usize {
        let mut added = 0usize;
        let mut cur = off;
        let end = off + len;
        while cur < end {
            let w = cur >> 6;
            let b = cur & 63;
            let take = (end - cur).min(64 - b);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << b
            };
            let prev = bitmap[w];
            let newly = (!prev) & mask;
            if newly != 0 {
                bitmap[w] = prev | mask;
                added += newly.count_ones() as usize;
            }
            cur += take;
        }
        *count = (*count as usize + added) as u16;
        added
    }

    pub fn write_chunk(&mut self, off: usize, bytes: &[u8], mark_written: bool) -> usize {
        self.data[off..off + bytes.len()].copy_from_slice(bytes);
        let added =
            Self::set_bits_range(&mut self.present, &mut self.present_count, off, bytes.len());
        if mark_written {
            Self::set_bits_range(&mut self.written, &mut self.written_count, off, bytes.len());
        }
        added
    }

    pub fn merge_from(&mut self, overlay: &MemPage) -> usize {
        let mut added = 0usize;
        for w in 0..64 {
            let pmask = overlay.present[w];
            if pmask == 0 {
                continue;
            }
            let base = w * 64;
            let mut bits = pmask;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                self.data[base + bit] = overlay.data[base + bit];
                bits &= bits - 1;
            }
            let newly = (!self.present[w]) & pmask;
            if newly != 0 {
                self.present[w] |= pmask;
                added += newly.count_ones() as usize;
            }
            let wmask = overlay.written[w];
            if wmask != 0 {
                let w_new = (!self.written[w]) & wmask;
                if w_new != 0 {
                    self.written[w] |= wmask;
                    self.written_count += w_new.count_ones() as u16;
                }
            }
        }
        self.present_count = (self.present_count as usize + added) as u16;
        added
    }
}

/// Snapshot enabling O(dirty pages) rollback without copying untouched 4 KiB pages.
#[derive(Clone, Debug)]
pub struct DirtyPageSnapshot {
    saved_pages: Vec<Arc<MemPage>>,
    saved_index: HashMap<u64, usize>,
    total_present_bytes: usize,
    epoch: u64,
}

#[derive(Clone, Debug)]
pub struct PagedMemory {
    pages: Vec<Arc<MemPage>>,
    page_index: HashMap<u64, usize>,
    tlb: [(u64, u32); TLB_SLOTS],
    dirty_pages: Vec<u64>,
    dirty_set: HashSet<u64>,
    total_present_bytes: usize,
    epoch: u64,
}

impl Default for PagedMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl PagedMemory {
    pub fn new() -> Self {
        Self {
            pages: Vec::new(),
            page_index: HashMap::new(),
            tlb: [(TLB_EMPTY, u32::MAX); TLB_SLOTS],
            dirty_pages: Vec::new(),
            dirty_set: HashSet::new(),
            total_present_bytes: 0,
            epoch: 0,
        }
    }

    #[inline]
    fn find_page(&self, page_num: u64) -> Option<usize> {
        let (tag, idx) = self.tlb[(page_num as usize) & TLB_MASK];
        if tag == page_num && (idx as usize) < self.pages.len() {
            return Some(idx as usize);
        }
        self.page_index.get(&page_num).copied()
    }

    #[inline]
    fn get_or_alloc_page_mut(&mut self, page_num: u64) -> &mut MemPage {
        let slot = (page_num as usize) & TLB_MASK;
        let (tag, idx) = self.tlb[slot];
        let page_idx = if tag == page_num && (idx as usize) < self.pages.len() {
            idx as usize
        } else if let Some(&existing) = self.page_index.get(&page_num) {
            self.tlb[slot] = (page_num, existing as u32);
            existing
        } else {
            let new_idx = self.pages.len();
            self.pages.push(Arc::new(MemPage::default()));
            self.page_index.insert(page_num, new_idx);
            self.tlb[slot] = (page_num, new_idx as u32);
            new_idx
        };
        if self.dirty_set.insert(page_num) {
            self.dirty_pages.push(page_num);
        }
        Arc::make_mut(&mut self.pages[page_idx])
    }

    pub fn write_slice(&mut self, addr: u64, bytes: &[u8], mark_written: bool) {
        if bytes.is_empty() {
            return;
        }
        let mut off_in_buf = 0usize;
        while off_in_buf < bytes.len() {
            let cur_addr = addr.wrapping_add(off_in_buf as u64);
            let page_num = cur_addr >> PAGE_SHIFT;
            let page_off = (cur_addr & PAGE_MASK) as usize;
            let take = (bytes.len() - off_in_buf).min(PAGE_SIZE - page_off);
            let page = self.get_or_alloc_page_mut(page_num);
            let added = page.write_chunk(
                page_off,
                &bytes[off_in_buf..off_in_buf + take],
                mark_written,
            );
            self.total_present_bytes += added;
            off_in_buf += take;
        }
    }

    #[inline]
    pub fn insert(&mut self, addr: u64, val: u8) {
        let b = [val];
        self.write_slice(addr, &b, false);
    }

    #[inline]
    pub fn insert_written(&mut self, addr: u64, val: u8) {
        let b = [val];
        self.write_slice(addr, &b, true);
    }

    /// Reads `addr..addr+dst.len()` if EVERY byte in the range is present in this `PagedMemory`.
    pub fn try_read_slice(&self, addr: u64, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return true;
        }
        if self.pages.is_empty() {
            return false;
        }
        let mut off_in_buf = 0usize;
        while off_in_buf < dst.len() {
            let cur_addr = addr.wrapping_add(off_in_buf as u64);
            let page_num = cur_addr >> PAGE_SHIFT;
            let page_off = (cur_addr & PAGE_MASK) as usize;
            let take = (dst.len() - off_in_buf).min(PAGE_SIZE - page_off);
            let Some(idx) = self.find_page(page_num) else {
                return false;
            };
            let page = &self.pages[idx];
            if !page.is_all_present(page_off, take) {
                return false;
            }
            dst[off_in_buf..off_in_buf + take]
                .copy_from_slice(&page.data[page_off..page_off + take]);
            off_in_buf += take;
        }
        true
    }

    pub fn overlaps_any_present(&self, addr: u64, len: usize) -> bool {
        if len == 0 || self.pages.is_empty() {
            return false;
        }
        let mut off_in_buf = 0usize;
        while off_in_buf < len {
            let cur_addr = addr.wrapping_add(off_in_buf as u64);
            let page_num = cur_addr >> PAGE_SHIFT;
            let page_off = (cur_addr & PAGE_MASK) as usize;
            let take = (len - off_in_buf).min(PAGE_SIZE - page_off);
            if let Some(idx) = self.find_page(page_num)
                && self.pages[idx].is_any_present(page_off, take)
            {
                return true;
            }
            off_in_buf += take;
        }
        false
    }

    #[inline]
    pub fn get(&self, addr: u64) -> Option<u8> {
        let idx = self.find_page(addr >> PAGE_SHIFT)?;
        let off = (addr & PAGE_MASK) as usize;
        let page = &self.pages[idx];
        page.is_present(off).then(|| page.data[off])
    }

    #[inline]
    pub fn contains_key(&self, addr: u64) -> bool {
        let Some(idx) = self.find_page(addr >> PAGE_SHIFT) else {
            return false;
        };
        self.pages[idx].is_present((addr & PAGE_MASK) as usize)
    }

    #[inline]
    pub fn is_written(&self, addr: u64) -> bool {
        let Some(idx) = self.find_page(addr >> PAGE_SHIFT) else {
            return false;
        };
        self.pages[idx].is_written((addr & PAGE_MASK) as usize)
    }

    pub fn clear(&mut self) {
        self.pages.clear();
        self.page_index.clear();
        self.tlb = [(TLB_EMPTY, u32::MAX); TLB_SLOTS];
        self.dirty_pages.clear();
        self.dirty_set.clear();
        self.total_present_bytes = 0;
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn clear_written(&mut self) {
        for p in &mut self.pages {
            if p.written_count > 0 {
                let pm = Arc::make_mut(p);
                pm.written.fill(0);
                pm.written_count = 0;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.total_present_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.total_present_bytes == 0
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn dirty_page_count(&self) -> usize {
        self.dirty_pages.len()
    }

    pub fn keys(&self) -> Vec<u64> {
        let mut pnums: Vec<(u64, usize)> = self.page_index.iter().map(|(&p, &i)| (p, i)).collect();
        pnums.sort_unstable_by_key(|&(p, _)| p);
        let mut out = Vec::with_capacity(self.total_present_bytes);
        for (pnum, idx) in pnums {
            let page = &self.pages[idx];
            if page.present_count == 0 {
                continue;
            }
            let base = pnum << PAGE_SHIFT;
            for w in 0..64 {
                let mut mask = page.present[w];
                let wbase = base.wrapping_add((w * 64) as u64);
                while mask != 0 {
                    let bit = mask.trailing_zeros() as u64;
                    out.push(wbase.wrapping_add(bit));
                    mask &= mask - 1;
                }
            }
        }
        out
    }

    pub fn written_addrs_in_range(&self, range: RangeInclusive<u64>) -> Vec<(u64, u8)> {
        if self.pages.is_empty() || range.end() < range.start() {
            return Vec::new();
        }
        let start_page = *range.start() >> PAGE_SHIFT;
        let end_page = *range.end() >> PAGE_SHIFT;
        let mut pnums: Vec<(u64, usize)> = self
            .page_index
            .iter()
            .filter_map(|(&p, &i)| (p >= start_page && p <= end_page).then_some((p, i)))
            .collect();
        pnums.sort_unstable_by_key(|&(p, _)| p);
        let mut out = Vec::new();
        for (pnum, idx) in pnums {
            let page = &self.pages[idx];
            if page.written_count == 0 {
                continue;
            }
            let base = pnum << PAGE_SHIFT;
            for w in 0..64 {
                let mut mask = page.written[w];
                let wbase = (w * 64) as u64;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as u64;
                    let off = wbase + bit;
                    let addr = base.wrapping_add(off);
                    if range.contains(&addr) {
                        out.push((addr, page.data[off as usize]));
                    }
                    mask &= mask - 1;
                }
            }
        }
        out
    }

    pub fn written_ranges_excluding(&self, excluded: RangeInclusive<u64>) -> Vec<(u64, Vec<u8>)> {
        let mut pnums: Vec<(u64, usize)> = self.page_index.iter().map(|(&p, &i)| (p, i)).collect();
        pnums.sort_unstable_by_key(|&(p, _)| p);
        let mut ranges: Vec<(u64, Vec<u8>)> = Vec::new();
        for (pnum, idx) in pnums {
            let page = &self.pages[idx];
            if page.written_count == 0 {
                continue;
            }
            let base = pnum << PAGE_SHIFT;
            for w in 0..64 {
                let mut mask = page.written[w];
                let wbase = w * 64;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let off = wbase + bit;
                    let addr = base.wrapping_add(off as u64);
                    mask &= mask - 1;
                    if excluded.contains(&addr) {
                        continue;
                    }
                    let byte = page.data[off];
                    if let Some((start, buf)) = ranges.last_mut()
                        && start.wrapping_add(buf.len() as u64) == addr
                    {
                        buf.push(byte);
                    } else {
                        ranges.push((addr, vec![byte]));
                    }
                }
            }
        }
        ranges
    }

    pub fn to_btree(&self) -> BTreeMap<u64, u8> {
        let mut map = BTreeMap::new();
        for (&pnum, &idx) in &self.page_index {
            let page = &self.pages[idx];
            if page.present_count == 0 {
                continue;
            }
            let base = pnum << PAGE_SHIFT;
            for w in 0..64 {
                let mut mask = page.present[w];
                let wbase = w * 64;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let off = wbase + bit;
                    map.insert(base.wrapping_add(off as u64), page.data[off]);
                    mask &= mask - 1;
                }
            }
        }
        map
    }

    pub fn from_btree(map: &BTreeMap<u64, u8>) -> Self {
        let mut pm = Self::new();
        for (&addr, &b) in map {
            pm.insert(addr, b);
        }
        pm
    }

    /// Merge `self` on top of an optional CoW base, sharing untouched pages via `Arc::clone`.
    pub fn merge_into_frozen(&self, base: Option<&PagedMemory>) -> PagedMemory {
        let mut out = match base {
            Some(b) => PagedMemory {
                pages: b.pages.clone(),
                page_index: b.page_index.clone(),
                tlb: [(TLB_EMPTY, u32::MAX); TLB_SLOTS],
                dirty_pages: Vec::new(),
                dirty_set: HashSet::new(),
                total_present_bytes: b.total_present_bytes,
                epoch: 0,
            },
            None => PagedMemory::new(),
        };
        for (&pnum, &src_idx) in &self.page_index {
            let src_page = &self.pages[src_idx];
            if src_page.present_count == 0 {
                continue;
            }
            if let Some(&dst_idx) = out.page_index.get(&pnum) {
                let dst_page = Arc::make_mut(&mut out.pages[dst_idx]);
                let added = dst_page.merge_from(src_page);
                out.total_present_bytes += added;
            } else {
                let dst_idx = out.pages.len();
                out.pages.push(Arc::clone(src_page));
                out.page_index.insert(pnum, dst_idx);
                out.total_present_bytes += usize::from(src_page.present_count);
            }
        }
        out
    }

    /// Capture an O(page_count) Arc-shared snapshot and reset the dirty-page log.
    pub fn snapshot_dirty(&mut self) -> DirtyPageSnapshot {
        self.dirty_pages.clear();
        self.dirty_set.clear();
        self.epoch = self.epoch.wrapping_add(1);
        DirtyPageSnapshot {
            saved_pages: self.pages.clone(),
            saved_index: self.page_index.clone(),
            total_present_bytes: self.total_present_bytes,
            epoch: self.epoch,
        }
    }

    /// Restore memory to `snap` in O(dirty_pages) time when same-epoch, or O(page_count) Arc-restore across clears/intermediate snapshots.
    pub fn restore_dirty(&mut self, snap: &DirtyPageSnapshot) {
        if self.epoch != snap.epoch || self.pages.len() < snap.saved_pages.len() {
            self.pages = snap.saved_pages.clone();
            self.page_index = snap.saved_index.clone();
            self.tlb = [(TLB_EMPTY, u32::MAX); TLB_SLOTS];
            self.dirty_pages.clear();
            self.dirty_set.clear();
            self.total_present_bytes = snap.total_present_bytes;
            self.epoch = snap.epoch;
            return;
        }
        for pnum in self.dirty_pages.drain(..) {
            self.tlb[(pnum as usize) & TLB_MASK] = (TLB_EMPTY, u32::MAX);
            if let Some(&orig_idx) = snap.saved_index.get(&pnum) {
                self.pages[orig_idx] = Arc::clone(&snap.saved_pages[orig_idx]);
            } else {
                self.page_index.remove(&pnum);
            }
        }
        self.dirty_set.clear();
        self.pages.truncate(snap.saved_pages.len());
        self.page_index
            .retain(|_, idx| *idx < snap.saved_pages.len());
        self.total_present_bytes = snap.total_present_bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_page_reads_writes_and_partial_presence() {
        let mut mem = PagedMemory::new();
        let val = 0x1122_3344_5566_7788u64;
        mem.write_slice(0x0FFD, &val.to_le_bytes(), true);
        let mut buf = [0u8; 8];
        assert!(mem.try_read_slice(0x0FFD, &mut buf));
        assert_eq!(u64::from_le_bytes(buf), val);
        assert_eq!(mem.page_count(), 2);
        assert!(mem.is_written(0x0FFD));
        assert!(mem.is_written(0x1004));
        assert!(!mem.is_written(0x1005));

        // Partial gap returns false from try_read_slice
        let mut gap = [0u8; 4];
        assert!(!mem.try_read_slice(0x1003, &mut gap));
    }

    #[test]
    fn dirty_snapshot_rolls_back_only_touched_pages() {
        let mut mem = PagedMemory::new();
        for p in 0..8u64 {
            mem.write_slice(p * 4096 + 16, &[0xAAu8; 8], true);
        }
        let snap = mem.snapshot_dirty();
        // Touch page 2 + new page 20
        mem.write_slice(2 * 4096 + 16, &[0x55u8; 8], true);
        mem.write_slice(20 * 4096 + 8, &[0x99u8; 4], true);
        assert_eq!(mem.dirty_page_count(), 2);
        assert_eq!(mem.page_count(), 9);

        mem.restore_dirty(&snap);
        assert_eq!(mem.page_count(), 8);
        assert_eq!(mem.dirty_page_count(), 0);
        let mut check = [0u8; 8];
        assert!(mem.try_read_slice(2 * 4096 + 16, &mut check));
        assert_eq!(check, [0xAAu8; 8]);
        assert!(!mem.contains_key(20 * 4096 + 8));
    }

    #[test]
    fn dirty_snapshot_survives_clear_and_intermediate_snapshots() {
        let mut mem = PagedMemory::new();
        for p in 0..6u64 {
            mem.write_slice(p * 4096 + 16, &[0xABu8; 8], true);
        }
        let snap1 = mem.snapshot_dirty();
        mem.clear();
        for p in 0..8u64 {
            mem.write_slice((p + 100) * 4096 + 32, &[0xCDu8; 8], true);
        }
        let _snap2 = mem.snapshot_dirty();
        mem.restore_dirty(&snap1);
        assert_eq!(mem.page_count(), 6);
        let mut buf = [0u8; 8];
        assert!(mem.try_read_slice(16, &mut buf));
        assert_eq!(buf, [0xABu8; 8]);
        assert!(!mem.try_read_slice(107 * 4096 + 32, &mut buf));
    }
}
