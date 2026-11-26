use crate::{
    ByteSource,
    arch::{Layout, Section},
    patch::PatchLayer,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Backing {
    /// Mapped directly to a file range inside the original binary bytes.
    File {
        file_offset: usize,
        file_size: usize,
    },
    /// Zero-filled (BSS) or synthetic overlay buffer.
    Overlay(Arc<[u8]>),
    /// Uninitialized zero-filled memory.
    Zero,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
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
}

impl AddressSpace {
    pub fn from_layout(bytes: Arc<[u8]>, layout: &Layout) -> Self {
        Self::from_source(bytes.into(), layout)
    }

    pub fn from_source(bytes: ByteSource, layout: &Layout) -> Self {
        let segments = layout
            .sections
            .iter()
            .map(|section| {
                let backing = if section.file_size > 0 {
                    Backing::File {
                        file_offset: layout.slice.start.saturating_add(section.offset),
                        file_size: section.file_size,
                    }
                } else {
                    Backing::Zero
                };
                Segment {
                    name: section.name.clone(),
                    group: section.group.clone(),
                    base: section.address,
                    size: section.size,
                    permissions: Permissions::from_section(section),
                    backing,
                }
            })
            .collect();
        Self {
            bytes,
            segments,
            patches: PatchLayer::new(),
        }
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

    pub fn segment_at(&self, address: u64) -> Option<&Segment> {
        self.segments
            .iter()
            .rev()
            .find(|segment| segment.contains(address))
    }

    pub fn file_offset(&self, address: u64) -> Option<usize> {
        let segment = self.segment_at(address)?;
        let delta = usize::try_from(address - segment.base).ok()?;
        match &segment.backing {
            Backing::File {
                file_offset,
                file_size,
            } if delta < *file_size => file_offset.checked_add(delta),
            _ => None,
        }
    }

    pub fn address_at(&self, file_offset: usize) -> Option<u64> {
        for segment in &self.segments {
            if let Backing::File {
                file_offset: start,
                file_size,
            } = segment.backing
                && file_offset >= start
                && file_offset - start < file_size
            {
                return Some(segment.base + (file_offset - start) as u64);
            }
        }
        None
    }

    /// Read bytes from virtual memory, applying any active CoW patches on file-backed segments.
    pub fn read_virtual(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        let segment = self.segment_at(address)?;
        let delta = usize::try_from(address - segment.base).ok()?;
        let available = usize::try_from(segment.size.saturating_sub(address - segment.base))
            .unwrap_or(usize::MAX);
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
    use crate::arch::{Architecture, Endian};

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
        });
        let mut space = AddressSpace::from_layout(raw, &layout);
        assert_eq!(
            space.read_virtual(0x4000, 6).unwrap(),
            vec![0x10, 0x20, 0x30, 0x40, 0x00, 0x00]
        );
        space
            .patch_virtual(0x4001, vec![0x90, 0x90], "nop")
            .unwrap();
        assert_eq!(
            space.read_virtual(0x4000, 4).unwrap(),
            vec![0x10, 0x90, 0x90, 0x40]
        );
        assert_eq!(space.address_at(2), Some(0x4002));

        space.add_overlay(Segment {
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
}
