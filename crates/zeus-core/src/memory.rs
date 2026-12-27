use crate::{
    ByteSource,
    arch::{Endian, Layout, Section},
    mapping::{MemoryBank, set_tricore_ovc},
    patch::PatchLayer,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Permissions {
    pub const RX: Self = Self {
        read: true,
        write: false,
        execute: true,
    };
    pub const RW: Self = Self {
        read: true,
        write: true,
        execute: false,
    };
    pub const RO: Self = Self {
        read: true,
        write: false,
        execute: false,
    };

    pub fn from_section(section: &Section) -> Self {
        Self {
            read: true,
            write: section.writable,
            execute: section.executable,
        }
    }

    pub fn rwx_string(self) -> String {
        format!(
            "{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.execute { 'x' } else { '-' },
        )
    }
}

#[derive(Clone, Debug)]
pub enum Backing {
    /// Mapped directly to a file range inside the original binary bytes.
    File {
        file_offset: usize,
        file_size: usize,
    },
    /// Mapped to a file range inside an external mounted image's `ByteSource`.
    External {
        source: ByteSource,
        file_offset: usize,
        file_size: usize,
    },
    /// Zero-filled (BSS) or synthetic overlay buffer.
    Overlay(Arc<[u8]>),
    /// Uninitialized zero-filled memory.
    Zero,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub image_id: u32,
    pub name: String,
    pub group: String,
    pub base: u64,
    pub size: u64,
    pub permissions: Permissions,
    pub backing: Backing,
}

impl Segment {
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address - self.base < self.size
    }

    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }
}

/// Unified virtual + file address space backed by immutable binary bytes and a CoW PatchLayer.
#[derive(Clone, Debug)]
pub struct AddressSpace {
    bytes: ByteSource,
    segments: Vec<Segment>,
    patches: PatchLayer,
    banks: Vec<MemoryBank>,
    active_banks: BTreeMap<(u64, u64), u16>,
    slice_start: usize,
    word_size: u8,
}

impl AddressSpace {
    pub fn from_layout(bytes: Arc<[u8]>, layout: &Layout) -> Self {
        Self::from_source(bytes.into(), layout)
    }

    pub fn from_source(bytes: ByteSource, layout: &Layout) -> Self {
        let segments = Self::segments_for_layout(0, None, layout);
        let mut active_banks = BTreeMap::new();
        for bank in &layout.banks {
            if bank.active && !bank.redirects_tricore_data() {
                active_banks.insert((bank.virtual_base, bank.size), bank.id);
            }
        }
        Self {
            bytes,
            segments,
            patches: PatchLayer::new(),
            banks: layout.banks.clone(),
            active_banks,
            slice_start: layout.slice.start,
            word_size: layout.address_unit_bytes().max(1),
        }
    }

    fn segments_for_layout(
        image_id: u32,
        external: Option<&ByteSource>,
        layout: &Layout,
    ) -> Vec<Segment> {
        layout
            .sections
            .iter()
            .map(|section| {
                let backing = if let Some(data) = &section.data {
                    Backing::Overlay(Arc::clone(data))
                } else if section.file_size > 0 {
                    let file_offset = layout.slice.start.saturating_add(section.offset);
                    if let Some(source) = external {
                        Backing::External {
                            source: source.clone(),
                            file_offset,
                            file_size: section.file_size,
                        }
                    } else {
                        Backing::File {
                            file_offset,
                            file_size: section.file_size,
                        }
                    }
                } else {
                    Backing::Zero
                };
                Segment {
                    image_id,
                    name: section.name.clone(),
                    group: section.group.clone(),
                    base: section.address,
                    size: section.size,
                    permissions: Permissions::from_section(section),
                    backing,
                }
            })
            .collect()
    }

    pub fn word_size(&self) -> u8 {
        self.word_size
    }

    /// Mount an additional image's sections into this unified address space.
    pub fn mount_layout(&mut self, image_id: u32, source: ByteSource, layout: &Layout) {
        self.unmount_image(image_id);
        let segments = Self::segments_for_layout(image_id, Some(&source), layout);
        self.segments.extend(segments);
    }

    /// Remove all segments belonging to `image_id`.
    pub fn unmount_image(&mut self, image_id: u32) {
        self.segments.retain(|seg| seg.image_id != image_id);
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn raw_bytes(&self) -> &ByteSource {
        &self.bytes
    }

    pub fn patches(&self) -> &PatchLayer {
        &self.patches
    }

    pub fn patches_mut(&mut self) -> &mut PatchLayer {
        &mut self.patches
    }

    pub fn add_overlay(&mut self, segment: Segment) {
        self.segments.push(segment);
    }

    pub fn banks(&self) -> &[MemoryBank] {
        &self.banks
    }

    pub fn add_bank(&mut self, bank: MemoryBank) {
        if bank.active && !bank.redirects_tricore_data() {
            for existing in &mut self.banks {
                if existing.virtual_base == bank.virtual_base && existing.size == bank.size {
                    existing.active = false;
                }
            }
            self.active_banks
                .insert((bank.virtual_base, bank.size), bank.id);
        }
        self.banks.push(bank);
    }

    pub fn switch_bank(&mut self, virtual_base: u64, bank_id: u16) -> Result<(), String> {
        if self.banks.iter().any(|bank| {
            bank.virtual_base == virtual_base && bank.id == bank_id && bank.redirects_tricore_data()
        }) {
            return self.set_tricore_ovc(bank_id, true);
        }
        let target = self
            .banks
            .iter()
            .find(|bank| bank.virtual_base == virtual_base && bank.id == bank_id)
            .map(|bank| (bank.virtual_base, bank.size))
            .ok_or_else(|| {
                format!("No memory bank {bank_id} mapped at virtual base 0x{virtual_base:X}.")
            })?;
        for bank in &mut self.banks {
            if !bank.redirects_tricore_data()
                && bank.virtual_base == target.0
                && bank.size == target.1
            {
                bank.active = bank.id == bank_id;
            }
        }
        self.active_banks.insert(target, bank_id);
        Ok(())
    }

    pub fn active_bank_at(&self, address: u64) -> Option<&MemoryBank> {
        self.ovc_bank_at(address)
            .or_else(|| self.active_code_bank_at(address))
    }

    pub fn active_code_bank_at(&self, address: u64) -> Option<&MemoryBank> {
        self.banks.iter().rev().find(|bank| {
            !bank.redirects_tricore_data()
                && bank.contains_virtual(address)
                && self.active_banks.get(&(bank.virtual_base, bank.size)) == Some(&bank.id)
        })
    }

    pub fn set_tricore_ovc(&mut self, block: u16, enabled: bool) -> Result<(), String> {
        set_tricore_ovc(&mut self.banks, block, enabled)
    }

    fn ovc_bank_at(&self, address: u64) -> Option<&MemoryBank> {
        self.banks.iter().find(|bank| {
            bank.active && bank.redirects_tricore_data() && bank.contains_virtual(address)
        })
    }

    pub fn tricore_data_address(&self, address: u64) -> u64 {
        self.ovc_bank_at(address)
            .and_then(|bank| bank.virtual_to_linear(address))
            .unwrap_or(address)
    }

    fn read_bank_slice(&self, bank: &MemoryBank, delta: usize, length: usize) -> Option<Vec<u8>> {
        let available =
            usize::try_from(bank.size.saturating_sub(delta as u64)).unwrap_or(usize::MAX);
        if length > available {
            return None;
        }
        let mut out = vec![0u8; length];
        let file_avail = bank.file_size.saturating_sub(delta).min(length);
        if file_avail > 0 {
            let start = self
                .slice_start
                .checked_add(bank.file_offset)?
                .checked_add(delta)?;
            let patched = self.patches.read_range(&self.bytes, start, file_avail)?;
            out[..file_avail].copy_from_slice(&patched);
        }
        Some(out)
    }

    pub fn read_bank(&self, bank_id: u16, virtual_address: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        let bank = self
            .banks
            .iter()
            .find(|bank| bank.id == bank_id && bank.contains_virtual(virtual_address))?;
        let delta = usize::try_from(virtual_address - bank.virtual_base).ok()?;
        self.read_bank_slice(bank, delta, length)
    }

    pub fn segment_at(&self, address: u64) -> Option<&Segment> {
        self.segments
            .iter()
            .rev()
            .find(|segment| segment.contains(address))
    }

    pub fn file_offset(&self, address: u64) -> Option<usize> {
        let unit = usize::from(self.word_size.max(1));
        if let Some(bank) = self.active_bank_at(address) {
            let delta = usize::try_from(address - bank.virtual_base)
                .ok()?
                .checked_mul(unit)?;
            if delta < bank.file_size {
                return self
                    .slice_start
                    .checked_add(bank.file_offset)?
                    .checked_add(delta);
            }
            return None;
        }
        let segment = self.segment_at(address)?;
        let delta = usize::try_from(address - segment.base)
            .ok()?
            .checked_mul(unit)?;
        match &segment.backing {
            Backing::File {
                file_offset,
                file_size,
            } if delta < *file_size => file_offset.checked_add(delta),
            Backing::External {
                file_offset,
                file_size,
                ..
            } if delta < *file_size && segment.image_id == 0 => file_offset.checked_add(delta),
            _ => None,
        }
    }

    pub fn address_at(&self, file_offset: usize) -> Option<u64> {
        let unit = usize::from(self.word_size.max(1));
        for bank in &self.banks {
            if self.active_banks.get(&(bank.virtual_base, bank.size)) == Some(&bank.id) {
                let start = self.slice_start.saturating_add(bank.file_offset);
                if file_offset >= start && file_offset - start < bank.file_size {
                    return Some(bank.virtual_base + ((file_offset - start) / unit) as u64);
                }
            }
        }
        for segment in &self.segments {
            if let Backing::File {
                file_offset: start,
                file_size,
            } = segment.backing
                && file_offset >= start
                && file_offset - start < file_size
            {
                return Some(segment.base + ((file_offset - start) / unit) as u64);
            }
        }
        None
    }

    /// Read bytes from virtual memory, applying active memory banks and CoW patches.
    pub fn read_virtual(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        let unit = usize::from(self.word_size.max(1));
        if unit > 1 {
            return self.read_virtual_without_ovc(address, length);
        }
        if length == 1 {
            return match self.ovc_bank_at(address) {
                Some(bank) => self.read_bank_slice(bank, (address - bank.virtual_base) as usize, 1),
                None => self.read_virtual_without_ovc(address, 1),
            };
        }
        let end = address.checked_add(length as u64)?;
        let mut cursor = address;
        let mut data = Vec::new();
        while cursor < end {
            let (chunk, boundary) = if let Some(bank) = self.ovc_bank_at(cursor) {
                let boundary = end.min(bank.virtual_base.saturating_add(bank.size));
                let offset = (cursor - bank.virtual_base) as usize;
                (
                    self.read_bank_slice(bank, offset, (boundary - cursor) as usize)?,
                    boundary,
                )
            } else {
                let mapped_end =
                    self.active_code_bank_at(cursor)
                        .map(|bank| bank.virtual_base.saturating_add(bank.size))
                        .or_else(|| {
                            self.banks.iter().find_map(|bank| {
                                (!bank.redirects_tricore_data() && bank.contains_linear(cursor))
                                    .then(|| {
                                        bank.linear_base
                                            .unwrap_or_default()
                                            .saturating_add(bank.size)
                                    })
                            })
                        })
                        .or_else(|| self.segment_at(cursor).map(Segment::end))?;
                let boundary = self
                    .banks
                    .iter()
                    .filter(|b| b.active && b.redirects_tricore_data() && b.virtual_base > cursor)
                    .map(|b| b.virtual_base)
                    .fold(end.min(mapped_end), u64::min);
                (
                    self.read_virtual_without_ovc(cursor, (boundary - cursor) as usize)?,
                    boundary,
                )
            };
            if cursor == address && boundary == end {
                return Some(chunk);
            }
            data.extend(chunk);
            cursor = boundary;
        }
        Some(data)
    }

    /// Fetch the original code view, including executable banks and patches.
    pub fn read_virtual_without_ovc(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        let unit = usize::from(self.word_size.max(1));
        if let Some(bank) = self.active_code_bank_at(address) {
            let delta = usize::try_from(address - bank.virtual_base)
                .ok()?
                .checked_mul(unit)?;
            return self.read_bank_slice(bank, delta, length);
        }
        if let Some(bank) = self
            .banks
            .iter()
            .find(|bank| !bank.redirects_tricore_data() && bank.contains_linear(address))
        {
            let linear_base = bank.linear_base?;
            let delta = usize::try_from(address - linear_base)
                .ok()?
                .checked_mul(unit)?;
            return self.read_bank_slice(bank, delta, length);
        }
        let segment = self.segment_at(address)?;
        let delta = usize::try_from(address - segment.base)
            .ok()?
            .checked_mul(unit)?;
        let total_bytes = segment.size.saturating_mul(unit as u64);
        let available =
            usize::try_from(total_bytes.saturating_sub(delta as u64)).unwrap_or(usize::MAX);
        if length > available {
            return None;
        }
        match &segment.backing {
            Backing::File {
                file_offset,
                file_size,
            } => {
                let mut out = vec![0u8; length];
                let file_avail = file_size.saturating_sub(delta).min(length);
                if file_avail > 0 {
                    let start = file_offset.checked_add(delta)?;
                    let patched = self.patches.read_range(&self.bytes, start, file_avail)?;
                    out[..file_avail].copy_from_slice(&patched);
                }
                Some(out)
            }
            Backing::External {
                source,
                file_offset,
                file_size,
            } => {
                let mut out = vec![0u8; length];
                let file_avail = file_size.saturating_sub(delta).min(length);
                if file_avail > 0 {
                    let start = file_offset.checked_add(delta)?;
                    let slice = source.get(start..start.checked_add(file_avail)?)?;
                    out[..file_avail].copy_from_slice(slice);
                }
                Some(out)
            }
            Backing::Overlay(data) => {
                let mut out = vec![0u8; length];
                let copy = data.len().saturating_sub(delta).min(length);
                if copy > 0 {
                    out[..copy].copy_from_slice(&data[delta..delta + copy]);
                }
                Some(out)
            }
            Backing::Zero => Some(vec![0u8; length]),
        }
    }

    pub fn read_u16(&self, address: u64, endian: Endian) -> Option<u16> {
        let bytes = self.read_virtual(address, 2)?;
        let raw: [u8; 2] = bytes.try_into().ok()?;
        Some(match endian {
            Endian::Little => u16::from_le_bytes(raw),
            Endian::Big => u16::from_be_bytes(raw),
        })
    }

    pub fn read_u32(&self, address: u64, endian: Endian) -> Option<u32> {
        let bytes = self.read_virtual(address, 4)?;
        let raw: [u8; 4] = bytes.try_into().ok()?;
        Some(match endian {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        })
    }

    pub fn read_u64(&self, address: u64, endian: Endian) -> Option<u64> {
        let bytes = self.read_virtual(address, 8)?;
        let raw: [u8; 8] = bytes.try_into().ok()?;
        Some(match endian {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        })
    }

    pub fn patch_virtual(
        &mut self,
        address: u64,
        replacement: Vec<u8>,
        description: impl Into<String>,
    ) -> Result<u64, String> {
        let offset = self
            .file_offset(address)
            .ok_or("Address is not backed by original file bytes.")?;
        self.patches
            .record(&self.bytes, offset, Some(address), replacement, description)
    }

    pub fn export_patched_binary(&self) -> Vec<u8> {
        self.patches.apply_to(&self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Architecture;
    use crate::mapping::BankController;

    #[test]
    fn address_space_reads_file_bss_patches_and_overlays() {
        let raw = Arc::from([0x10u8, 0x20, 0x30, 0x40].as_slice());
        let mut layout = Layout::new("Test", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..4;
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: 0x4000,
            size: 8,
            offset: 0,
            file_size: 4,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Overlay".into(),
            name: ".decompressed".into(),
            address: 0x8000,
            size: 4,
            offset: 0,
            file_size: 0,
            executable: true,
            writable: false,
            data: Some(Arc::from([0xCA, 0xFE, 0xBA, 0xBE].as_slice())),
        });
        let mut space = AddressSpace::from_layout(raw, &layout);
        assert_eq!(
            space.read_virtual(0x4000, 6).unwrap(),
            vec![0x10, 0x20, 0x30, 0x40, 0x00, 0x00]
        );
        assert_eq!(space.read_u32(0x8000, Endian::Big).unwrap(), 0xCAFE_BABE);
        assert_eq!(space.read_u32(0x8000, Endian::Little).unwrap(), 0xBEBA_FECA);
        space
            .patch_virtual(0x4001, vec![0x90, 0x90], "nop")
            .unwrap();
        assert_eq!(
            space.read_virtual(0x4000, 4).unwrap(),
            vec![0x10, 0x90, 0x90, 0x40]
        );
        assert_eq!(space.address_at(2), Some(0x4002));

        space.add_overlay(Segment {
            image_id: 0,
            name: "mmio".into(),
            group: "Overlay".into(),
            base: 0xE000_0000,
            size: 4,
            permissions: Permissions::RW,
            backing: Backing::Overlay(Arc::from([0xDE, 0xAD, 0xBE, 0xEF].as_slice())),
        });
        assert_eq!(
            space.read_virtual(0xE000_0000, 4).unwrap(),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );
    }

    #[test]
    fn address_space_switches_memory_banks_and_reads_linear_addresses() {
        let rom = Arc::from([0x11u8, 0x12, 0x13, 0x14, 0x21, 0x22, 0x23, 0x24].as_slice());
        let mut layout = Layout::new("GB", Architecture::Sm83, Endian::Little, 16);
        layout.slice = 0..8;
        layout.banks.push(MemoryBank {
            id: 1,
            name: "ROM1".into(),
            group: "ROMX".into(),
            virtual_base: 0x4000,
            size: 4,
            file_offset: 0,
            file_size: 4,
            executable: true,
            writable: false,
            active: true,
            overlay: false,
            linear_base: Some(0x1_0000),
            controller: BankController::GbMbc1,
        });
        layout.banks.push(MemoryBank {
            id: 2,
            name: "ROM2".into(),
            group: "ROMX".into(),
            virtual_base: 0x4000,
            size: 4,
            file_offset: 4,
            file_size: 4,
            executable: true,
            writable: false,
            active: false,
            overlay: false,
            linear_base: Some(0x2_0000),
            controller: BankController::GbMbc1,
        });
        let mut space = AddressSpace::from_layout(rom, &layout);
        assert_eq!(
            space.read_virtual(0x4000, 4).unwrap(),
            vec![0x11, 0x12, 0x13, 0x14]
        );
        assert_eq!(
            space.read_virtual(0x2_0000, 4).unwrap(),
            vec![0x21, 0x22, 0x23, 0x24]
        );
        assert_eq!(space.read_bank(2, 0x4000, 2).unwrap(), vec![0x21, 0x22]);

        space.switch_bank(0x4000, 2).unwrap();
        assert_eq!(
            space.read_virtual(0x4000, 4).unwrap(),
            vec![0x21, 0x22, 0x23, 0x24]
        );
        assert_eq!(space.active_bank_at(0x4002).unwrap().id, 2);
    }

    #[test]
    fn address_space_scales_word_addressed_c28x_offsets() {
        let raw = Arc::from([0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66].as_slice());
        let mut layout = Layout::new("TI COFF2", Architecture::TiC28x, Endian::Little, 32);
        layout.slice = 0..6;
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: 0x8000,
            size: 3, // 3 16-bit words
            offset: 0,
            file_size: 6,
            executable: true,
            writable: true,
            data: None,
        });
        let mut space = AddressSpace::from_layout(raw, &layout);
        assert_eq!(space.word_size(), 2);
        assert_eq!(space.read_u16(0x8000, Endian::Little), Some(0x2211));
        assert_eq!(space.read_u16(0x8001, Endian::Little), Some(0x4433));
        assert_eq!(space.read_u32(0x8001, Endian::Little), Some(0x6655_4433));
        assert_eq!(space.file_offset(0x8002), Some(4));
        assert_eq!(space.address_at(4), Some(0x8002));
        space
            .patch_virtual(0x8001, vec![0xAA, 0xBB], "patch word")
            .unwrap();
        assert_eq!(space.read_u16(0x8001, Endian::Little), Some(0xBBAA));
    }
}
