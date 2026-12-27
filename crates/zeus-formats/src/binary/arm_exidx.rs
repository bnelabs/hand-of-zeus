#![forbid(unsafe_code)]

use super::Reader;
use zeus_core::arch::Layout;

fn prel31(place: u64, word: u32) -> Option<u64> {
    if word >> 31 != 0 {
        return None;
    }
    place.checked_add_signed(i64::from((word << 1) as i32 >> 1))
}

/// Recover entry addresses from a linked Arm EHABI index. Identical unwind entries can be
/// coalesced by the linker, so neither a missing row nor the next row defines a function's size.
pub(super) fn starts(layout: &Layout, data: &[u8], table: &[u8], base: u64) -> Vec<u64> {
    let (rows, trailing) = table.as_chunks::<8>();
    if !base.is_multiple_of(4) || !trailing.is_empty() || rows.len() > 500_000 {
        return Vec::new();
    }
    let mut starts = Vec::new();
    let mut previous = None;
    for (index, row) in rows.iter().enumerate() {
        let row = Reader {
            data: row,
            endian: layout.endian,
        };
        let place = base + (index as u64) * 8;
        let (Some(raw_start), Some(descriptor)) = (row.u32(0), row.u32(4)) else {
            return Vec::new();
        };
        let Some(start) = prel31(place, raw_start).map(|address| address & !1) else {
            return Vec::new();
        };
        if previous.is_some_and(|last| last >= start) {
            return Vec::new();
        }
        previous = Some(start);
        // Only the compact model's personality 0 fits in the inline index word. Other models
        // reference an aligned, file-backed exception table record in read-only memory.
        let valid_descriptor = match descriptor {
            0 => false,
            1 => true,
            inline if inline >> 31 != 0 => inline >> 24 == 0x80,
            offset => prel31(place + 4, offset).is_some_and(|address| {
                address.is_multiple_of(4)
                    && layout.section(address).is_some_and(|section| {
                        !section.writable
                            && section.bytes(data).len() as u64 >= address - section.address + 4
                    })
            }),
        };
        // The linker can append a CANTUNWIND sentinel at the end of the mapped code.
        if valid_descriptor
            && layout.section(start).is_some_and(|section| {
                section.executable
                    && section.bytes(data).len() as u64 >= start - section.address + 2
            })
        {
            starts.push(start);
        }
    }
    starts
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian, Section};

    #[test]
    fn signed_entries_skip_unbacked_code_and_bad_descriptors_without_claiming_extents() {
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Big, 32);
        for (address, offset, file_size, executable) in
            [(0x2000, 0, 0x20, true), (0x2800, 0x20, 4, false)]
        {
            layout.sections.push(Section {
                group: String::new(),
                name: String::new(),
                address,
                size: file_size as u64 + 8,
                offset,
                file_size,
                executable,
                writable: false,
                data: None,
            });
        }
        let data = [0; 0x24];
        let base = 0x4000_u32;
        let rel = |target: u32, place| target.wrapping_sub(place) & 0x7fff_ffff;
        let rows = [
            (rel(0x2001, base), 0x80b0_b0b0),
            (rel(0x2008, base + 8), rel(0x2800, base + 12)),
            (rel(0x200c, base + 16), 0x81b0_b0b0),
            (rel(0x2018, base + 24), 1),
            (rel(0x2020, base + 32), 1),
        ];
        let mut table: Vec<u8> = rows
            .into_iter()
            .flat_map(|(start, unwind)| [start.to_be_bytes(), unwind.to_be_bytes()].concat())
            .collect();
        assert_eq!(
            starts(&layout, &data, &table, base.into()),
            [0x2000, 0x2008, 0x2018]
        );
        assert!(starts(&layout, &data, &table[..table.len() - 1], base.into()).is_empty());
        table[8..12].copy_from_slice(&rel(0x2000, base + 8).to_be_bytes());
        assert!(starts(&layout, &data, &table, base.into()).is_empty());
    }
}
