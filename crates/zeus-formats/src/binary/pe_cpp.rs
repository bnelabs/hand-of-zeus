//! Win64 C++ exception metadata. A try-map entry describes states, so the
//! instruction ranges come from the IP-to-state map of the runtime function.

use super::{
    ExceptionCatch, ExceptionMechanism, ExceptionSite, Reader,
    pe_unwind::{executable, record},
};
use crate::demangle;
use std::{collections::BTreeMap, ops::Range};
use zeus_core::arch::Layout;

const MAX_ENTRIES: usize = 16384;
const MAX_SITES: usize = 32768;
const MAX_STATE_WORK: usize = 1_048_576;

pub(super) fn exception_sites(
    image: &[u8],
    layout: &Layout,
    function: Range<u64>,
    personality: u64,
    version: u8,
    table: u64,
) -> Option<Vec<ExceptionSite>> {
    let image = Image {
        bytes: image,
        layout,
        base: layout.image_base?,
    };
    let info = record(image.bytes, image.layout, table)?;
    let metadata = read_metadata(&image, info, version, function.start)?;
    let ranges = state_ranges(&metadata.ip_states, function, metadata.unwind.len())?;
    let context = SiteContext {
        table,
        personality,
        version,
    };
    recover_sites(metadata, ranges, context)
}

fn read_metadata(image: &Image<'_>, info: Reader<'_>, version: u8, start: u64) -> Option<Metadata> {
    match version {
        3 => read_fh3(image, info),
        4 => read_fh4(image, info, start),
        _ => None,
    }
}

/// A registered Win64 C++ personality evaluated at a specific control PC.
pub struct WindowsCppFrame {
    pub version: u8,
    pub state: i32,
    pub synchronous: bool,
    pub noexcept: bool,
    metadata: Metadata,
}

impl WindowsCppFrame {
    pub fn handlers(&self) -> impl Iterator<Item = (u32, u32, u32, &WindowsCppHandler)> {
        self.metadata
            .active_tries(self.version, self.state)
            .flat_map(|(_, block)| {
                block
                    .handlers
                    .iter()
                    .map(|handler| (block.low, block.high, block.catch_high, handler))
            })
    }

    /// Actions are returned in execution order, following the encoded state links.
    pub fn cleanups(&self, initial: i32, limit: i32) -> impl Iterator<Item = &WindowsCppCleanup> {
        let entry = move |state: i32| {
            let index = usize::try_from(state).ok()?;
            (state > limit).then_some(())?;
            self.metadata.unwind.get(index)
        };
        std::iter::successors(entry(initial), move |step| entry(step.next))
            .filter_map(|step| step.cleanup.as_ref())
    }
}

pub(super) fn active_frame(
    image: &[u8],
    layout: &Layout,
    function: Range<u64>,
    control_pc: u64,
    version: u8,
    table: u64,
) -> Option<WindowsCppFrame> {
    let image = Image {
        bytes: image,
        layout,
        base: layout.image_base?,
    };
    let metadata = read_metadata(
        &image,
        record(image.bytes, layout, table)?,
        version,
        function.start,
    )?;
    let ranges = state_ranges(&metadata.ip_states, function, metadata.unwind.len())?;
    let state = ranges
        .iter()
        .find_map(|(range, state)| range.contains(&control_pc).then_some(*state as i32));
    Some(WindowsCppFrame {
        version,
        state: state.unwrap_or(-1),
        synchronous: metadata.synchronous,
        noexcept: metadata.noexcept,
        metadata,
    })
}

/// The object, its cleanup and its legal C++ conversions come from ThrowInfo.
pub struct WindowsCppThrowInfo {
    pub qualifiers: u32,
    pub destructor: Option<u64>,
    pub types: Vec<WindowsCppCatchableType>,
}

pub struct WindowsCppCatchableType {
    pub attributes: u32,
    pub descriptor: ExceptionCatch,
    pub member_displacement: i32,
    pub vbptr_displacement: i32,
    pub vbtable_displacement: i32,
    pub size: u32,
    pub copy_constructor: Option<u64>,
}

pub fn throw_info(file: &[u8], layout: &Layout, address: u64) -> Option<WindowsCppThrowInfo> {
    if layout.format != "PE" || layout.architecture != zeus_core::arch::Architecture::X86_64 {
        return None;
    }
    let image = Image {
        bytes: file.get(layout.slice.clone())?,
        layout,
        base: layout.image_base?,
    };
    let info = record(image.bytes, layout, address)?;
    let qualifiers = info.u32(0)?;
    // WinRT and custom compatibility callbacks require additional CRT state.
    if qualifiers & !7 != 0 || info.u32(8)? != 0 {
        return None;
    }
    let destructor = image.optional_code(info.u32(4)?)?;
    let array = image.table(info.u32(12)?)?;
    let count = usize::try_from(array.u32(0)?).ok()?;
    if !(1..=1024).contains(&count) {
        return None;
    }
    let mut types = Vec::with_capacity(count);
    for index in 0..count {
        let row = image.table(array.u32(4 + index * 4)?)?;
        let reference = row.u32(4)?;
        if reference == 0 {
            return None;
        }
        types.push(WindowsCppCatchableType {
            attributes: row.u32(0)?,
            descriptor: image.catch_type(reference, index)?,
            member_displacement: row.u32(8)? as i32,
            vbptr_displacement: row.u32(12)? as i32,
            vbtable_displacement: row.u32(16)? as i32,
            size: row.u32(20)?,
            copy_constructor: image.optional_code(row.u32(24)?)?,
        });
    }
    Some(WindowsCppThrowInfo {
        qualifiers,
        destructor,
        types,
    })
}

struct Image<'a> {
    bytes: &'a [u8],
    layout: &'a Layout,
    base: u64,
}

impl<'a> Image<'a> {
    fn address(&self, rva: u32) -> Option<u64> {
        (rva != 0).then_some(())?;
        self.base.checked_add(u64::from(rva))
    }

    fn code(&self, rva: u32) -> Option<u64> {
        let address = self.address(rva)?;
        executable(self.layout, address).then_some(address)
    }

    fn optional_code(&self, rva: u32) -> Option<Option<u64>> {
        if rva == 0 {
            Some(None)
        } else {
            self.code(rva).map(Some)
        }
    }

    fn table(&self, rva: u32) -> Option<Reader<'a>> {
        record(self.bytes, self.layout, self.address(rva)?)
    }

    fn rows<const N: usize>(
        &self,
        rva: u32,
        count: usize,
    ) -> Option<impl Iterator<Item = Reader<'a>>> {
        let bytes = if count == 0 {
            &[][..]
        } else {
            self.table(rva)?.bytes(0, count.checked_mul(N)?)?
        };
        Some(bytes.as_chunks::<N>().0.iter().map(|row| Reader {
            data: row,
            endian: zeus_core::arch::Endian::Little,
        }))
    }

    fn catch_type(&self, rva: u32, position: usize) -> Option<ExceptionCatch> {
        let (reference, type_name) = if rva == 0 {
            (None, None)
        } else {
            // The image-relative value addresses a TypeDescriptor, whose
            // two x64 pointer fields precede the decorated type name.
            let name_bytes = self.table(rva)?.data.get(16..)?;
            let name_len = name_bytes.iter().take(4096).position(|b| *b == 0)?;
            let decorated = std::str::from_utf8(&name_bytes[..name_len]).ok()?;
            let raw = decorated.strip_prefix('.')?.trim();
            if raw.is_empty() {
                return None;
            }
            let decoded = demangle::msvc_descriptor_name(raw);
            (Some(self.address(rva)?), decoded)
        };
        Some(ExceptionCatch {
            filter: i64::try_from(position).ok()? + 1,
            reference,
            indirect: false,
            type_name,
        })
    }
}

#[derive(Clone)]
pub struct WindowsCppHandler {
    pub address: u64,
    pub descriptor: ExceptionCatch,
    pub adjectives: u32,
    pub object_offset: Option<i32>,
    pub continuations: [Option<u64>; 2],
}

struct TryBlock {
    low: u32,
    high: u32,
    catch_high: u32,
    handlers: Vec<WindowsCppHandler>,
}

pub struct WindowsCppCleanup {
    pub address: u64,
    pub object_offset: Option<u32>,
    pub indirect_object: bool,
}

struct Unwind {
    next: i32,
    cleanup: Option<WindowsCppCleanup>,
}

struct Metadata {
    ip_states: Vec<(u64, i32)>,
    tries: Vec<TryBlock>,
    unwind: Vec<Unwind>,
    synchronous: bool,
    noexcept: bool,
}

impl Metadata {
    fn active_tries(&self, version: u8, state: i32) -> impl Iterator<Item = (usize, &TryBlock)> {
        // FH3 shares the IP map with its catch funclets. While inside a catch,
        // the owning frame has a separate search for scopes enclosing it.
        let state = state as u32;
        let enclosing = (version == 3)
            .then(|| {
                self.tries
                    .iter()
                    .rev()
                    .find(|block| block.high < state && state <= block.catch_high)
            })
            .flatten();
        self.tries.iter().enumerate().filter(move |(_, block)| {
            (block.low..=block.high).contains(&state)
                && enclosing
                    .is_none_or(|catch| block.low > catch.high && block.high <= catch.catch_high)
        })
    }
}

fn count(value: u32) -> Option<usize> {
    let n = usize::try_from(value).ok()?;
    (n <= MAX_ENTRIES).then_some(n)
}

fn valid_try(low: u32, high: u32, catch_high: u32, states: usize) -> bool {
    low <= high && high <= catch_high && (catch_high as usize) < states
}

fn read_fh3(image: &Image<'_>, info: Reader<'_>) -> Option<Metadata> {
    // Win64 FuncInfo: magic, unwind count/RVA, try count/RVA, IP count/RVA.
    // The top three magic bits can carry profiling flags.
    let magic = info.u32(0)? & 0x1fff_ffff;
    if !matches!(magic, 0x1993_0520..=0x1993_0522) {
        return None;
    }
    let flags = if magic == 0x1993_0522 {
        info.u32(36)?
    } else {
        0
    };
    let mut unwind = Vec::new();
    for (state, row) in image
        .rows::<8>(info.u32(8)?, count(info.u32(4)?)?)?
        .enumerate()
    {
        let next = row.u32(0)? as i32;
        if next < -1 || next >= state as i32 {
            return None;
        }
        let rva = row.u32(4)?;
        let cleanup = if rva == 0 {
            None
        } else {
            Some(WindowsCppCleanup {
                address: image.code(rva)?,
                object_offset: None,
                indirect_object: false,
            })
        };
        unwind.push(Unwind { next, cleanup });
    }
    let mut tries = Vec::new();
    let mut remaining_handlers = MAX_ENTRIES;
    for row in image.rows::<20>(info.u32(16)?, count(info.u32(12)?)?)? {
        let (low, high, catch_high) = (row.u32(0)?, row.u32(4)?, row.u32(8)?);
        if !valid_try(low, high, catch_high, unwind.len()) {
            return None;
        }
        let n = count(row.u32(12)?)?;
        remaining_handlers = remaining_handlers.checked_sub(n)?;
        let mut handlers = Vec::with_capacity(n);
        for (position, handler) in image.rows::<20>(row.u32(16)?, n)?.enumerate() {
            let offset = handler.u32(8)? as i32;
            handlers.push(WindowsCppHandler {
                address: image.code(handler.u32(12)?)?,
                descriptor: image.catch_type(handler.u32(4)?, position)?,
                adjectives: handler.u32(0)?,
                object_offset: (offset != 0).then_some(offset),
                continuations: [None; 2],
            });
        }
        tries.push(TryBlock {
            low,
            high,
            catch_high,
            handlers,
        });
    }
    let ip_states = image
        .rows::<8>(info.u32(24)?, count(info.u32(20)?)?)?
        .map(|row| Some((image.address(row.u32(0)?)?, row.u32(4)? as i32)))
        .collect::<Option<_>>()?;
    Some(Metadata {
        unwind,
        tries,
        ip_states,
        synchronous: flags & 1 != 0,
        noexcept: flags & 4 != 0,
    })
}

struct Compact<'a> {
    reader: Reader<'a>,
    offset: usize,
}

impl<'a> Compact<'a> {
    fn new(reader: Reader<'a>) -> Self {
        Self { reader, offset: 0 }
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.reader.data.get(self.offset)?;
        self.offset += 1;
        Some(byte)
    }

    fn rva(&mut self) -> Option<u32> {
        let value = self.reader.u32(self.offset)?;
        self.offset += 4;
        Some(value)
    }

    fn unsigned(&mut self) -> Option<u32> {
        let first = *self.reader.data.get(self.offset)?;
        let prefix = (first & 15).trailing_ones() as usize;
        // EH4 integers carry length in the low bits. The five-byte form
        // places all 32 value bits immediately after its marker byte.
        if prefix == 4 {
            self.offset += 1;
            return self.rva();
        }
        let bytes = self.reader.bytes(self.offset, prefix + 1)?;
        self.offset += bytes.len();
        let mut word = [0; 4];
        word[..bytes.len()].copy_from_slice(bytes);
        Some(u32::from_le_bytes(word) >> (prefix + 1))
    }

    fn count(&mut self) -> Option<usize> {
        count(self.unsigned()?)
    }
}

fn read_fh4(image: &Image<'_>, info: Reader<'_>, start: u64) -> Option<Metadata> {
    let mut info = Compact::new(info);
    let header = info.byte()?;
    if header & 0x80 != 0 {
        return None;
    }
    if header & 4 != 0 {
        info.unsigned()?; // Optional profile flags.
    }
    let unwind = if header & 8 != 0 {
        read_fh4_unwind(image, info.rva()?)?
    } else {
        Vec::new()
    };
    let tries = if header & 16 != 0 {
        read_fh4_tries(image, info.rva()?, start, unwind.len())?
    } else {
        Vec::new()
    };
    let mut ip_rva = info.rva()?;
    if header & 1 != 0 {
        info.unsigned()?; // Catch funclet establisher-frame offset.
    }
    let separated = header & 2 != 0;
    if separated {
        // The personality is inherited through the chain. Its IP deltas
        // still use the runtime segment containing the control PC.
        let mut segments = Compact::new(image.table(ip_rva)?);
        let mut selected = None;
        for _ in 0..segments.count()? {
            let segment = image.address(segments.rva()?)?;
            let rva = segments.rva()?;
            if segment == start && selected.replace(rva).is_some() {
                return None;
            }
        }
        ip_rva = selected.unwrap_or(0);
    }
    let mut ip_states = Vec::new();
    if ip_rva != 0 {
        let mut map = Compact::new(image.table(ip_rva)?);
        let mut address = start;
        for _ in 0..map.count()? {
            address = address.checked_add(u64::from(map.unsigned()?))?;
            let state = i32::try_from(map.unsigned()?).ok()?.checked_sub(1)?;
            ip_states.push((address, state));
        }
    } else if !separated
        && (!tries.is_empty() || unwind.iter().any(|entry| entry.cleanup.is_some()))
    {
        return None;
    }
    Some(Metadata {
        unwind,
        tries,
        ip_states,
        synchronous: header & 0x20 != 0,
        noexcept: header & 0x40 != 0,
    })
}

fn read_fh4_unwind(image: &Image<'_>, rva: u32) -> Option<Vec<Unwind>> {
    let mut table = Compact::new(image.table(rva)?);
    let n = table.count()?;
    let root_offset = table.offset.checked_sub(1)?;
    let mut offsets = Vec::with_capacity(n);
    let mut unwind = Vec::with_capacity(n);
    for _ in 0..n {
        let offset = table.offset;
        let entry = table.unsigned()?;
        let target = offset.checked_sub(usize::try_from(entry >> 2).ok()?)?;
        let next = if target == root_offset {
            -1
        } else {
            i32::try_from(offsets.binary_search(&target).ok()?).ok()?
        };
        let kind = entry & 3;
        let cleanup = if kind != 0 {
            Some(WindowsCppCleanup {
                address: image.code(table.rva()?)?,
                object_offset: if kind == 1 || kind == 2 {
                    Some(table.unsigned()?)
                } else {
                    None
                },
                indirect_object: kind == 2,
            })
        } else {
            None
        };
        offsets.push(offset);
        unwind.push(Unwind { next, cleanup });
    }
    Some(unwind)
}

fn read_fh4_tries(image: &Image<'_>, rva: u32, start: u64, states: usize) -> Option<Vec<TryBlock>> {
    let mut table = Compact::new(image.table(rva)?);
    let n = table.count()?;
    let mut tries = Vec::with_capacity(n);
    let mut remaining_handlers = MAX_ENTRIES;
    for _ in 0..n {
        let (low, high, catch_high) = (table.unsigned()?, table.unsigned()?, table.unsigned()?);
        if !valid_try(low, high, catch_high, states) {
            return None;
        }
        let mut row = Compact::new(image.table(table.rva()?)?);
        let num_handlers = row.count()?;
        remaining_handlers = remaining_handlers.checked_sub(num_handlers)?;
        let mut handlers = Vec::with_capacity(num_handlers);
        for position in 0..num_handlers {
            let header = row.byte()?;
            let target_count = usize::from((header >> 4) & 3);
            if header & 0xc0 != 0 || target_count > 2 {
                return None;
            }
            let adjectives = if header & 1 != 0 { row.unsigned()? } else { 0 };
            let descriptor =
                image.catch_type(if header & 2 != 0 { row.rva()? } else { 0 }, position)?;
            let object_offset = if header & 4 != 0 {
                Some(row.unsigned()? as i32)
            } else {
                None
            };
            let address = image.code(row.rva()?)?;
            let mut continuations = [None; 2];
            for target in &mut continuations[..target_count] {
                let destination = if header & 8 != 0 {
                    image.code(row.rva()?)?
                } else {
                    let address = start.checked_add(u64::from(row.unsigned()?))?;
                    executable(image.layout, address).then_some(address)?
                };
                *target = Some(destination);
            }
            handlers.push(WindowsCppHandler {
                address,
                descriptor,
                adjectives,
                object_offset,
                continuations,
            });
        }
        tries.push(TryBlock {
            low,
            high,
            catch_high,
            handlers,
        });
    }
    Some(tries)
}

fn state_ranges(
    ip_states: &[(u64, i32)],
    function: Range<u64>,
    states: usize,
) -> Option<Vec<(Range<u64>, u32)>> {
    let mut ranges = Vec::new();
    for (index, &(address, state)) in ip_states.iter().enumerate() {
        let next = ip_states
            .get(index + 1)
            .map_or(function.end.max(address), |(ip, _)| *ip);
        if address > next || state < -1 || state >= states as i32 {
            return None;
        }
        let active = address.max(function.start)..next.min(function.end);
        if state >= 0 && !active.is_empty() {
            ranges.push((active, state as u32));
        }
    }
    Some(ranges)
}

#[derive(Clone, Copy)]
struct SiteContext {
    table: u64,
    personality: u64,
    version: u8,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum SiteKey {
    Catch(usize, usize),
    Cleanup(u32),
}

fn recover_sites(
    metadata: Metadata,
    ranges: Vec<(Range<u64>, u32)>,
    context: SiteContext,
) -> Option<Vec<ExceptionSite>> {
    let mut remaining = MAX_STATE_WORK.checked_sub(
        ranges
            .len()
            .checked_mul(metadata.tries.len())?
            .checked_mul(2)?,
    )?;
    let mut result = Vec::new();
    let mut latest = BTreeMap::new();
    for (range, state) in ranges {
        for (try_index, block) in metadata.active_tries(context.version, state as i32) {
            remaining = remaining.checked_sub(block.handlers.len())?;
            for (handler_index, handler) in block.handlers.iter().enumerate() {
                add_site(
                    &mut result,
                    &mut latest,
                    SiteKey::Catch(try_index, handler_index),
                    &range,
                    || ExceptionSite {
                        range: range.clone(),
                        landing_pad: handler.address,
                        table: context.table,
                        filters: Vec::new(),
                        catches: vec![handler.descriptor.clone()],
                        mechanism: ExceptionMechanism::WindowsCppCatch {
                            personality: context.personality,
                            version: context.version,
                            try_low: block.low,
                            try_high: block.high,
                            catch_high: block.catch_high,
                            adjectives: handler.adjectives,
                            object_offset: handler.object_offset,
                            continuations: handler.continuations,
                        },
                    },
                )?;
            }
        }
        // A cleanup may be reached from multiple later states in the same
        // unwind chain. Only report it where the IP map proves that path.
        let mut current = state as i32;
        while current >= 0 {
            remaining = remaining.checked_sub(1)?;
            let unwind = metadata.unwind.get(current as usize)?;
            if let Some(cleanup) = &unwind.cleanup {
                add_site(
                    &mut result,
                    &mut latest,
                    SiteKey::Cleanup(current as u32),
                    &range,
                    || ExceptionSite {
                        range: range.clone(),
                        landing_pad: cleanup.address,
                        table: context.table,
                        filters: Vec::new(),
                        catches: Vec::new(),
                        mechanism: ExceptionMechanism::WindowsCppCleanup {
                            personality: context.personality,
                            version: context.version,
                            state: current as u32,
                            next_state: unwind.next,
                            object_offset: cleanup.object_offset,
                            indirect_object: cleanup.indirect_object,
                        },
                    },
                )?;
            }
            current = unwind.next;
        }
    }
    Some(result)
}

fn add_site(
    result: &mut Vec<ExceptionSite>,
    latest: &mut BTreeMap<SiteKey, usize>,
    key: SiteKey,
    range: &Range<u64>,
    site: impl FnOnce() -> ExceptionSite,
) -> Option<()> {
    if let Some(previous) = latest.get(&key).and_then(|&index| result.get_mut(index))
        && previous.range.end == range.start
    {
        previous.range.end = range.end;
    } else {
        if result.len() == MAX_SITES {
            return None;
        }
        latest.insert(key, result.len());
        result.push(site());
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Endian;

    #[test]
    fn reads_every_compact_integer_width_and_rejects_truncation() {
        let encodings: [(&[u8], u32); 5] = [
            (&[0xfe], 0x7f),
            (&[0xfd, 0xff], 0x3fff),
            (&[0xfb, 0xff, 0xff], 0x1f_ffff),
            (&[0xf7, 0xff, 0xff, 0xff], 0x0fff_ffff),
            (&[0x0f, 0xff, 0xff, 0xff, 0xff], u32::MAX),
        ];
        for (data, value) in encodings {
            let mut complete = Compact::new(Reader {
                data,
                endian: Endian::Little,
            });
            assert_eq!(complete.unsigned(), Some(value));
            assert_eq!(complete.unsigned(), None);
            let mut incomplete = Compact::new(Reader {
                data: &data[..data.len() - 1],
                endian: Endian::Little,
            });
            assert_eq!(incomplete.unsigned(), None);
        }
    }

    #[test]
    fn projects_shared_state_maps_to_the_queried_runtime_segment() {
        let states = [
            (0x1000, -1),
            (0x1010, 0),
            (0x1010, 1),
            (0x1018, 2),
            (0x1020, -1),
            (0x1040, 0),
        ];
        assert_eq!(
            state_ranges(&states, 0x1014..0x101c, 3),
            Some(vec![(0x1014..0x1018, 1), (0x1018..0x101c, 2)]),
        );
        assert_eq!(state_ranges(&states, 0x1000..0x1020, 2), None);
    }
}
