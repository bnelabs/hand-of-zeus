#![forbid(unsafe_code)]

use super::CanFrame;
use flate2::{Decompress, FlushDecompress, Status};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    ops::Bound::{Excluded, Unbounded},
    path::Path,
};

const MAX_BLOCK_OUTPUT: usize = 16 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_VALUE_BYTES: usize = 16 * 1024;
const MAX_BLOCKS: usize = 32_768;
const MAX_GROUPS: usize = 4096;
const MAX_CHANNELS: usize = 8192;
const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;
const MAX_AUXILIARY_EVENTS: usize = 65_536;
const MAX_CAN_FRAMES: usize = 262_144;
const MAX_VLSD_RECORDS: usize = 1_048_576;
const MAX_RECORDS: usize = 10_000_000;
const UNFINALIZED_CYCLE_COUNTS: u16 = 0x01;
const UNFINALIZED_DT_LENGTH: u16 = 0x04;
const CG_VARIABLE_LENGTH: u16 = 0x01;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Mdf4Report {
    pub version: u16,
    pub unfinalized_standard_flags: u16,
    pub unfinalized_custom_flags: u16,
    pub groups: Vec<Mdf4ChannelGroup>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mdf4Source {
    pub name: String,
    pub path: String,
    pub source_type: u8,
    pub bus_type: u8,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mdf4ChannelGroup {
    pub group: usize,
    pub data_group: usize,
    pub acquisition_name: String,
    pub source: Option<Mdf4Source>,
    pub record_id: u64,
    pub record_id_size: u8,
    pub cycle_count: u64,
    pub data_bytes: u32,
    pub invalidation_bytes: u32,
    pub flags: u16,
    pub channel_count: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mdf4ChannelSummary {
    pub group: usize,
    pub channel: usize,
    pub parent: Option<usize>,
    pub name: String,
    pub unit: String,
    pub source: Option<Mdf4Source>,
    pub channel_type: u8,
    pub sync_type: u8,
    pub data_type: u8,
    pub byte_offset: u32,
    pub bit_offset: u8,
    pub bit_count: u32,
    pub flags: u32,
    pub invalidation_bit: Option<u32>,
    pub conversion_type: u8,
    pub composite: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Mdf4Value {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Mdf4Value {
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(value) => Some(*value),
            Self::Signed(value) => u64::try_from(*value).ok(),
            Self::Float(value)
                if *value >= 0.0 && *value < u64::MAX as f64 && value.fract() == 0.0 =>
            {
                Some(*value as u64)
            }
            _ => None,
        }
    }

    fn as_number(&self) -> Option<f64> {
        match self {
            Self::Unsigned(value) => Some(*value as f64),
            Self::Signed(value) => Some(*value as f64),
            Self::Float(value) => value.is_finite().then_some(*value),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mdf4Sample {
    pub index: usize,
    pub timestamp_s: Option<f64>,
    pub valid: bool,
    pub raw: Option<Mdf4Value>,
    pub value: Option<Mdf4Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mdf4SampleWindow {
    pub group: usize,
    pub channel: usize,
    pub offset: usize,
    pub total: usize,
    pub next_offset: Option<usize>,
    pub items: Vec<Mdf4Sample>,
}

enum BlockSource<'a> {
    Slice(&'a [u8]),
    File { file: RefCell<File>, len: usize },
}

impl<'a> BlockSource<'a> {
    fn len(&self) -> usize {
        match self {
            Self::Slice(bytes) => bytes.len(),
            Self::File { len, .. } => *len,
        }
    }

    fn read_range(&self, offset: usize, len: usize) -> Result<Cow<'a, [u8]>, String> {
        let end = offset
            .checked_add(len)
            .ok_or("MDF4 read offset overflow.")?;
        if end > self.len() {
            return Err("Truncated MDF4 block or stream.".into());
        }
        match self {
            Self::Slice(bytes) => Ok(Cow::Borrowed(&bytes[offset..end])),
            Self::File { file, .. } => {
                let mut f = file.borrow_mut();
                f.seek(SeekFrom::Start(offset as u64))
                    .map_err(|e| format!("MDF4 seek error: {e}"))?;
                let mut buf = vec![0u8; len];
                f.read_exact(&mut buf)
                    .map_err(|e| format!("MDF4 read error: {e}"))?;
                Ok(Cow::Owned(buf))
            }
        }
    }
}

struct BlockHeader {
    kind: [u8; 4],
    links: Vec<u8>,
    data_offset: usize,
    data_len: usize,
}

impl BlockHeader {
    fn read(source: &BlockSource<'_>, offset: usize) -> Result<Self, String> {
        if offset < 64 || !offset.is_multiple_of(8) {
            return Err(format!("Invalid MDF4 block address 0x{offset:x}."));
        }
        let hdr = source.read_range(offset, 24).map_err(|_| {
            format!("MDF4 block address 0x{offset:x} is outside or truncated in the file.")
        })?;
        let length = usize_from(u64_at(&hdr, 8)?)?;
        let link_bytes = usize_from(u64_at(&hdr, 16)?)?
            .checked_mul(8)
            .ok_or("MDF4 link count overflow.")?;
        let body_len = length.checked_sub(24).ok_or("Short MDF4 block header.")?;
        let data_len = body_len
            .checked_sub(link_bytes)
            .ok_or("Truncated MDF4 link table.")?;
        if offset
            .checked_add(length)
            .is_none_or(|end| end > source.len())
        {
            return Err("Truncated MDF4 block.".into());
        }
        let links = if link_bytes == 0 {
            Vec::new()
        } else {
            source.read_range(offset + 24, link_bytes)?.into_owned()
        };
        Ok(Self {
            kind: hdr[..4].try_into().unwrap(),
            links,
            data_offset: offset + 24 + link_bytes,
            data_len,
        })
    }

    fn require(&self, kind: &[u8; 4], links: usize, data: usize) -> Result<(), String> {
        if &self.kind != kind || self.links.len() / 8 < links || self.data_len < data {
            return Err(format!(
                "Invalid or truncated MDF4 {} block (found {}).",
                String::from_utf8_lossy(kind),
                String::from_utf8_lossy(&self.kind)
            ));
        }
        Ok(())
    }

    fn link(&self, index: usize) -> Result<usize, String> {
        usize_from(u64_at(&self.links, index * 8)?)
    }

    fn data<'a>(&self, source: &BlockSource<'a>) -> Result<Cow<'a, [u8]>, String> {
        source.read_range(self.data_offset, self.data_len)
    }

    fn recover_dt_tail(
        mut self,
        source: &BlockSource<'_>,
        offset: usize,
        linked: Option<&BTreeSet<usize>>,
    ) -> Result<Self, String> {
        if let Some(linked) = linked
            && &self.kind == b"##DT"
            && self.links.is_empty()
        {
            let next = linked
                .range((Excluded(offset), Unbounded))
                .next()
                .copied()
                .unwrap_or(source.len());
            let recovered_len = next
                .checked_sub(offset + 24)
                .ok_or("Invalid MDF4 unfinalized DT boundary.")?;
            if next == source.len()
                || self.data_len == 0
                || recovered_len < self.data_len
                || recovered_len - self.data_len >= 8
            {
                self.data_len = recovered_len;
            }
        }
        Ok(self)
    }
}

fn usize_from(value: u64) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| "MDF4 size or address overflow.".into())
}

fn array_at<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], String> {
    bytes
        .get(start..)
        .and_then(|tail| tail.first_chunk::<N>().copied())
        .ok_or_else(|| "Truncated MDF4 field or record.".into())
}

fn u16_at(bytes: &[u8], start: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(array_at(bytes, start)?))
}

fn u32_at(bytes: &[u8], start: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(array_at(bytes, start)?))
}

fn u64_at(bytes: &[u8], start: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(array_at(bytes, start)?))
}

fn mark(seen: &mut BTreeSet<usize>, offset: usize) -> Result<(), String> {
    if !seen.insert(offset) {
        return Err(format!(
            "Cycle or repeated structural link at MDF4 address 0x{offset:x}."
        ));
    }
    if seen.len() > MAX_BLOCKS {
        return Err("MDF4 block traversal limit exceeded.".into());
    }
    Ok(())
}

fn linked_block_offsets(source: &BlockSource<'_>) -> Result<BTreeSet<usize>, String> {
    // Links provide actual block boundaries without looking for signatures inside samples.
    let mut seen = BTreeSet::from([64]);
    let mut pending = vec![64];
    while let Some(offset) = pending.pop() {
        for link in BlockHeader::read(source, offset)?.links.as_chunks::<8>().0 {
            let address = usize_from(u64::from_le_bytes(*link))?;
            if address != 0 && seen.insert(address) {
                if seen.len() > MAX_BLOCKS {
                    return Err("MDF4 linked block limit exceeded.".into());
                }
                pending.push(address);
            }
        }
    }
    Ok(seen)
}

#[derive(Clone, Copy)]
enum ChunkData {
    Raw {
        offset: usize,
        size: usize,
    },
    Deflate {
        offset: usize,
        compressed_len: usize,
        columns: usize,
    },
}

#[derive(Clone, Copy)]
struct Chunk {
    data: ChunkData,
    start: usize,
    size: usize,
}

impl Chunk {
    fn open(
        source: &BlockSource<'_>,
        block: &BlockHeader,
        kind: &[u8; 4],
        start: usize,
    ) -> Result<Self, String> {
        if &block.kind == kind {
            return Ok(Self {
                data: ChunkData::Raw {
                    offset: block.data_offset,
                    size: block.data_len,
                },
                start,
                size: block.data_len,
            });
        }
        block.require(b"##DZ", 0, 24)?;
        let dz_hdr = source.read_range(block.data_offset, 24)?;
        if dz_hdr[..2] != kind[2..] {
            return Err("MDF4 compressed block has the wrong original data type.".into());
        }
        let size = usize_from(u64_at(&dz_hdr, 8)?)?;
        if size > MAX_BLOCK_OUTPUT {
            return Err("MDF4 compressed block exceeds the 16 MiB decompression limit.".into());
        }
        let columns = match dz_hdr[2] {
            0 => 0,
            1 => {
                let columns = u32_at(&dz_hdr, 4)? as usize;
                if columns == 0 {
                    return Err("MDF4 transposed data block declares zero columns.".into());
                }
                columns
            }
            kind => return Err(format!("Unsupported MDF4 compression type {kind}.")),
        };
        let compressed_len = usize_from(u64_at(&dz_hdr, 16)?)?;
        if 24usize
            .checked_add(compressed_len)
            .is_none_or(|n| n > block.data_len)
        {
            return Err("Truncated MDF4 compressed block.".into());
        }
        Ok(Self {
            data: ChunkData::Deflate {
                offset: block.data_offset + 24,
                compressed_len,
                columns,
            },
            start,
            size,
        })
    }

    fn read<'a>(self, source: &BlockSource<'a>) -> Result<Cow<'a, [u8]>, String> {
        let (offset, compressed_len, columns) = match self.data {
            ChunkData::Raw { offset, size } => return source.read_range(offset, size),
            ChunkData::Deflate {
                offset,
                compressed_len,
                columns,
            } => (offset, compressed_len, columns),
        };
        let compressed = source.read_range(offset, compressed_len)?;
        Self::inflate_and_untranspose(&compressed, self.size, columns).map(Cow::Owned)
    }

    fn inflate_and_untranspose(
        compressed: &[u8],
        size: usize,
        columns: usize,
    ) -> Result<Vec<u8>, String> {
        // An extra output byte distinguishes a false length declaration from a valid stream.
        let mut inflated = vec![0; size + 1];
        let mut decoder = Decompress::new(true);
        let status = decoder
            .decompress(compressed, &mut inflated, FlushDecompress::Finish)
            .map_err(|error| format!("Invalid MDF4 DEFLATE stream. {error}"))?;
        if status != Status::StreamEnd
            || decoder.total_out() != size as u64
            || decoder.total_in() != compressed.len() as u64
        {
            return Err("Truncated MDF4 DEFLATE stream or incorrect declared length.".into());
        }
        inflated.truncate(size);
        if columns == 0 || columns >= size {
            return Ok(inflated);
        }
        let rows = size / columns;
        let mut output = vec![0; size];
        for (column, values) in inflated[..rows * columns].chunks_exact(rows).enumerate() {
            for (row, value) in values.iter().enumerate() {
                output[row * columns + column] = *value;
            }
        }
        output[rows * columns..].copy_from_slice(&inflated[rows * columns..]);
        Ok(output)
    }
}

#[derive(Default)]
struct DataList {
    chunks: Vec<Chunk>,
    size: usize,
}

impl DataList {
    fn open(
        source: &BlockSource<'_>,
        offset: usize,
        kind: &[u8; 4],
        recover_last_dt: Option<&BTreeSet<usize>>,
    ) -> Result<Self, String> {
        let mut list = Self::default();
        if offset == 0 {
            return Ok(list);
        }
        let first = BlockHeader::read(source, offset)?;
        let mut next = match &first.kind {
            b"##HL" => {
                first.require(b"##HL", 1, 8)?;
                first.link(0)?
            }
            b"##DL" => offset,
            _ => {
                let block = first.recover_dt_tail(source, offset, recover_last_dt)?;
                list.push(Chunk::open(source, &block, kind, 0)?)?;
                return Ok(list);
            }
        };
        let mut seen = BTreeSet::new();
        let mut equal_size = None;
        while next != 0 {
            mark(&mut seen, next)?;
            let block = BlockHeader::read(source, next)?;
            block.require(b"##DL", 1, 8)?;
            next = block.link(0)?;
            let dl_data = block.data(source)?;
            let equal = dl_data[0] & 1 != 0;
            let count = u32_at(&dl_data, 4)? as usize;
            if count > MAX_BLOCKS || count + 1 > block.links.len() / 8 {
                return Err("Invalid MDF4 data-list count.".into());
            }
            let chunk_size = equal
                .then(|| u64_at(&dl_data, 8).and_then(usize_from))
                .transpose()?;
            if equal_size.is_some_and(|previous| previous != chunk_size) {
                return Err("MDF4 data-list length convention changes within a chain.".into());
            }
            equal_size = Some(chunk_size);
            for i in 0..count {
                let address = block.link(i + 1)?;
                let last = next == 0 && i + 1 == count;
                let data = BlockHeader::read(source, address)?.recover_dt_tail(
                    source,
                    address,
                    if last { recover_last_dt } else { None },
                )?;
                let chunk = Chunk::open(source, &data, kind, list.size)?;
                if let Some(size) = chunk_size {
                    if chunk.size > size || (!last && chunk.size != size) {
                        return Err("MDF4 data-list chunk disagrees with equal length.".into());
                    }
                } else if usize_from(u64_at(&dl_data, 8 + i * 8)?)? != list.size {
                    return Err("MDF4 data-list offset does not match its logical stream.".into());
                }
                list.push(chunk)?;
            }
        }
        Ok(list)
    }

    fn push(&mut self, chunk: Chunk) -> Result<(), String> {
        if self.chunks.len() == MAX_BLOCKS {
            return Err("MDF4 data-list chunk limit exceeded.".into());
        }
        self.size = self
            .size
            .checked_add(chunk.size)
            .ok_or("MDF4 stream size overflow.")?;
        self.chunks.push(chunk);
        Ok(())
    }

    fn cursor<'list, 'src, 'a>(
        &'list self,
        source: &'src BlockSource<'a>,
    ) -> DataCursor<'list, 'src, 'a> {
        DataCursor {
            source,
            list: self,
            cache: None,
        }
    }
}

struct DataCursor<'list, 'src, 'a> {
    source: &'src BlockSource<'a>,
    list: &'list DataList,
    cache: Option<(usize, Cow<'a, [u8]>)>,
}

enum SignalData {
    Separate(DataList),
    Interleaved(usize),
}

#[derive(Default)]
struct VlsdIndex {
    // Offsets in a CN record count the length prefix and sample bytes, excluding record IDs.
    offsets: Vec<(usize, usize)>,
    size: usize,
}

struct SignalCursor<'list, 'src, 'a> {
    data: DataCursor<'list, 'src, 'a>,
    interleaved: Option<&'list VlsdIndex>,
}

impl SignalData {
    fn cursor<'s, 'a>(
        &'s self,
        source: &'s BlockSource<'a>,
        dg: &'s DataGroup,
        indexes: &'s BTreeMap<usize, VlsdIndex>,
    ) -> SignalCursor<'s, 's, 'a> {
        match self {
            Self::Separate(list) => SignalCursor {
                data: list.cursor(source),
                interleaved: None,
            },
            Self::Interleaved(group) => SignalCursor {
                data: dg.list.cursor(source),
                interleaved: Some(&indexes[group]),
            },
        }
    }
}

impl SignalCursor<'_, '_, '_> {
    fn value(&mut self, offset: usize, data_type: u8) -> Result<Option<Mdf4Value>, String> {
        let position = if let Some(index) = self.interleaved {
            let entry = index
                .offsets
                .binary_search_by_key(&offset, |record| record.0)
                .map_err(|_| "MDF4 variable-length offset does not identify a group record.")?;
            index.offsets[entry].1
        } else {
            offset
        };
        let mut length = [0; 4];
        self.data.read(position, &mut length)?;
        let length = u32::from_le_bytes(length) as usize;
        if length > MAX_VALUE_BYTES {
            return Err("MDF4 variable-length sample exceeds 16 KiB.".into());
        }
        let mut bytes = vec![0; length];
        self.data.read(position + 4, &mut bytes)?;
        Ok(Channel::byte_value(&bytes, data_type))
    }
}

impl DataCursor<'_, '_, '_> {
    fn read(&mut self, mut position: usize, mut out: &mut [u8]) -> Result<(), String> {
        if position
            .checked_add(out.len())
            .is_none_or(|end| end > self.list.size)
        {
            return Err("Truncated MDF4 logical data stream.".into());
        }
        while !out.is_empty() {
            let i = self
                .list
                .chunks
                .partition_point(|chunk| chunk.start + chunk.size <= position);
            if self.cache.as_ref().is_none_or(|(cached, _)| *cached != i) {
                self.cache = None;
                self.cache = Some((i, self.list.chunks[i].read(self.source)?));
            }
            let chunk = self.cache.as_ref().unwrap().1.as_ref();
            let tail = &chunk[position - self.list.chunks[i].start..];
            let count = out.len().min(tail.len());
            out[..count].copy_from_slice(&tail[..count]);
            position += count;
            out = &mut out[count..];
        }
        Ok(())
    }
}

#[derive(Default)]
struct Metadata {
    bytes: usize,
}

impl Metadata {
    fn text(&mut self, source: &BlockSource<'_>, offset: usize) -> Result<String, String> {
        if offset == 0 {
            return Ok(String::new());
        }
        let block = BlockHeader::read(source, offset)?;
        if !matches!(&block.kind, b"##TX" | b"##MD") || block.data_len > MAX_VALUE_BYTES {
            return Err("Invalid or oversized MDF4 text block.".into());
        }
        self.bytes += block.data_len.saturating_mul(2);
        if self.bytes > MAX_METADATA_BYTES {
            return Err("MDF4 metadata exceeds the aggregate text limit.".into());
        }
        let bytes_owned = block.data(source)?;
        let bytes = bytes_owned.as_ref();
        let (encoding, bytes) = if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
            (8, bytes)
        } else if let Some(bytes) = bytes.strip_prefix(&[0xfe, 0xff]) {
            (9, bytes)
        } else if bytes.first().is_some_and(|head| *head != 0) && bytes.get(1) == Some(&0) {
            // A one-letter UTF-8 value is also followed by a terminator.
            (
                if bytes.get(2).is_some_and(|next| *next != 0) && bytes.get(3) == Some(&0) {
                    8
                } else {
                    7
                },
                bytes,
            )
        } else {
            (7, bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
        };
        let text = if encoding == 7 {
            let bytes = until_null(bytes);
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .unwrap_or_else(|_| latin1(bytes))
        } else {
            decode_text(bytes, encoding)
        };
        if &block.kind == b"##MD"
            && let Ok(xml) = roxmltree::Document::parse(&text)
            && let Some(value) = xml.descendants().find(|node| node.has_tag_name("TX"))
        {
            return Ok(value.text().unwrap_or_default().to_owned());
        }
        Ok(text)
    }

    fn source(
        &mut self,
        source: &BlockSource<'_>,
        offset: usize,
    ) -> Result<Option<Mdf4Source>, String> {
        if offset == 0 {
            return Ok(None);
        }
        let block = BlockHeader::read(source, offset)?;
        block.require(b"##SI", 3, 8)?;
        let data = block.data(source)?;
        Ok(Some(Mdf4Source {
            name: self.text(source, block.link(0)?)?,
            path: self.text(source, block.link(1)?)?,
            source_type: data[0],
            bus_type: data[1],
        }))
    }
}

fn until_null(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or_default()
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

fn decode_text(bytes: &[u8], kind: u8) -> String {
    match kind {
        6 => latin1(until_null(bytes)),
        7 => String::from_utf8_lossy(until_null(bytes)).into_owned(),
        _ => String::from_utf16_lossy(
            &bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&bytes| {
                    if kind == 8 {
                        u16::from_le_bytes(bytes)
                    } else {
                        u16::from_be_bytes(bytes)
                    }
                })
                .take_while(|word| *word != 0)
                .collect::<Vec<_>>(),
        ),
    }
}

#[derive(Default)]
struct Conversion {
    kind: u8,
    values: Vec<f64>,
    text: Vec<String>,
}

impl Conversion {
    fn open(
        source: &BlockSource<'_>,
        offset: usize,
        metadata: &mut Metadata,
    ) -> Result<(Self, String), String> {
        if offset == 0 {
            return Ok((Self::default(), String::new()));
        }
        let cc = BlockHeader::read(source, offset)?;
        cc.require(b"##CC", 4, 24)?;
        let cc_data = cc.data(source)?;
        let kind = cc_data[0];
        let unit = metadata.text(source, cc.link(1)?)?;
        let refs = u16_at(&cc_data, 4)? as usize;
        let count = u16_at(&cc_data, 6)? as usize;
        let shape_ok = match kind {
            0 => refs == 0 && count == 0,
            1 => refs == 0 && count == 2,
            2 => refs == 0 && count == 6,
            4 | 5 => refs == 0 && count > 0 && count.is_multiple_of(2),
            6 => refs == 0 && count > 0 && count % 3 == 1,
            7 => refs == count + 1,
            8 => count.is_multiple_of(2) && refs == count / 2 + 1,
            _ => {
                return Ok((
                    Self {
                        kind,
                        ..Self::default()
                    },
                    unit,
                ));
            }
        };
        if !shape_ok || cc.links.len() / 8 < 4 + refs || cc_data.len() < 24 + count * 8 {
            return Err("MDF4 conversion parameter count does not match its type.".into());
        }
        metadata.bytes += count * 8 + refs * std::mem::size_of::<String>();
        if metadata.bytes > MAX_METADATA_BYTES {
            return Err("MDF4 conversion tables exceed the aggregate metadata limit.".into());
        }
        let values: Vec<_> = cc_data[24..24 + count * 8]
            .as_chunks::<8>()
            .0
            .iter()
            .copied()
            .map(f64::from_le_bytes)
            .collect();
        if matches!(kind, 4 | 5) && !values.windows(4).step_by(2).all(|pair| pair[0] < pair[2]) {
            return Err("MDF4 conversion table keys must be strictly increasing.".into());
        }
        let mut text = Vec::with_capacity(refs);
        for index in 0..refs {
            text.push(metadata.text(source, cc.link(4 + index)?)?);
        }
        Ok((Self { kind, values, text }, unit))
    }

    fn apply(&self, raw: &Mdf4Value) -> Option<Mdf4Value> {
        if self.kind == 0 {
            return Some(raw.clone());
        }
        let x = raw.as_number()?;
        let p = &self.values;
        let integer = matches!(raw, Mdf4Value::Unsigned(_) | Mdf4Value::Signed(_));
        let in_range = |lower, upper| x >= lower && (x < upper || (integer && x == upper));
        let y = match self.kind {
            1 => p[0] + p[1] * x,
            2 => ((p[0] * x + p[1]) * x + p[2]) / ((p[3] * x + p[4]) * x + p[5]),
            4 | 5 => {
                let count = p.len() / 2;
                let upper = (0..count).find(|&index| x <= p[2 * index]).unwrap_or(count);
                if upper == 0 {
                    p[1]
                } else if upper == count {
                    p[p.len() - 1]
                } else {
                    let i = 2 * (upper - 1);
                    let factor = (x - p[i]) / (p[i + 2] - p[i]);
                    if self.kind == 4 {
                        p[i + 1] + factor * (p[i + 3] - p[i + 1])
                    } else if factor <= 0.5 {
                        p[i + 1]
                    } else {
                        p[i + 3]
                    }
                }
            }
            6 => p
                .as_chunks::<3>()
                .0
                .iter()
                .find(|entry| in_range(entry[0], entry[1]))
                .map_or(p[p.len() - 1], |entry| entry[2]),
            7 | 8 => {
                let index = if self.kind == 7 {
                    p.iter().position(|value| x == *value)
                } else {
                    p.as_chunks::<2>()
                        .0
                        .iter()
                        .position(|range| in_range(range[0], range[1]))
                }
                .unwrap_or(self.text.len() - 1);
                return Some(Mdf4Value::Text(self.text[index].clone()));
            }
            _ => return None,
        };
        y.is_finite().then_some(Mdf4Value::Float(y))
    }
}

struct Channel {
    summary: Mdf4ChannelSummary,
    conversion: Conversion,
    signal_link: usize,
}

impl Channel {
    fn read(
        source: &BlockSource<'_>,
        cg: &Mdf4ChannelGroup,
        metadata: &mut Metadata,
        seen: &mut BTreeSet<usize>,
        first: usize,
        channels: &mut Vec<Self>,
        budget: &mut usize,
    ) -> Result<(), String> {
        let mut stack = vec![(first, None)];
        while let Some((offset, parent)) = stack.pop() {
            if offset == 0 {
                continue;
            }
            mark(seen, offset)?;
            *budget += 1;
            if *budget > MAX_CHANNELS {
                return Err("MDF4 channel limit exceeded.".into());
            }
            let cn = BlockHeader::read(source, offset)?;
            cn.require(b"##CN", 8, 72)?;
            let data = cn.data(source)?;
            let composition = cn.link(1)?;
            let flags = u32_at(&data, 12)?;
            let invalidation_bit = (flags & 2 != 0).then(|| u32_at(&data, 16)).transpose()?;
            if flags & 1 == 0
                && invalidation_bit.is_some_and(|bit| bit / 8 >= cg.invalidation_bytes)
            {
                return Err("MDF4 channel invalidation bit is outside the record.".into());
            }
            let (conversion, conversion_unit) = Conversion::open(source, cn.link(4)?, metadata)?;
            let unit = metadata.text(source, cn.link(6)?)?;
            let channel = channels.len();
            channels.push(Self {
                summary: Mdf4ChannelSummary {
                    group: cg.group,
                    channel,
                    parent,
                    name: metadata.text(source, cn.link(2)?)?,
                    unit: if unit.is_empty() {
                        conversion_unit
                    } else {
                        unit
                    },
                    source: metadata.source(source, cn.link(3)?)?,
                    channel_type: data[0],
                    sync_type: data[1],
                    data_type: data[2],
                    bit_offset: data[3],
                    byte_offset: u32_at(&data, 4)?,
                    bit_count: u32_at(&data, 8)?,
                    flags,
                    invalidation_bit,
                    conversion_type: conversion.kind,
                    composite: composition != 0,
                },
                conversion,
                signal_link: cn.link(5)?,
            });
            stack.push((cn.link(0)?, parent));
            if composition != 0 {
                match &BlockHeader::read(source, composition)?.kind {
                    b"##CN" => stack.push((composition, Some(channel))),
                    b"##CA" => {}
                    _ => return Err("Invalid MDF4 channel composition link.".into()),
                }
            }
        }
        Ok(())
    }

    fn is_valid(&self, invalidation: &[u8]) -> bool {
        self.summary.flags & 1 == 0
            && self
                .summary
                .invalidation_bit
                .is_none_or(|bit| invalidation[bit as usize / 8] & (1 << (bit % 8)) == 0)
    }

    fn record_bytes<'a>(&self, record: &'a [u8]) -> Result<&'a [u8], String> {
        let start = self.summary.byte_offset as usize;
        let size =
            (self.summary.bit_count as usize + usize::from(self.summary.bit_offset)).div_ceil(8);
        record
            .get(start..)
            .and_then(|bytes| bytes.get(..size))
            .ok_or_else(|| {
                format!(
                    "MDF4 channel '{}' extends outside its record.",
                    self.summary.name
                )
            })
    }

    fn raw(
        &self,
        record: &[u8],
        index: usize,
        signal: Option<&mut SignalCursor<'_, '_, '_>>,
    ) -> Result<Option<Mdf4Value>, String> {
        let cn = &self.summary;
        if matches!(cn.channel_type, 3 | 6) {
            return Ok(Some(Mdf4Value::Unsigned(index as u64)));
        }
        if cn.composite || !matches!(cn.channel_type, 0..=2) {
            return Ok(None);
        }
        let data = self.record_bytes(record)?;
        if cn.channel_type == 1 {
            let offset = usize_from(self.integer(data, false)?)?;
            let Some(signal) = signal else {
                return Err(
                    "MDF4 variable-length channel has no supported signal-data stream.".into(),
                );
            };
            return signal.value(offset, cn.data_type);
        }
        let value = match cn.data_type {
            0 | 1 => Some(Mdf4Value::Unsigned(self.integer(data, cn.data_type == 1)?)),
            2 | 3 => {
                let value = self.integer(data, cn.data_type == 3)?;
                let shift = 64 - cn.bit_count;
                Some(Mdf4Value::Signed(((value << shift) as i64) >> shift))
            }
            4 | 5 => {
                let bits = self.integer(data, cn.data_type == 5)?;
                let value = match cn.bit_count {
                    32 => f64::from(f32::from_bits(bits as u32)),
                    64 => f64::from_bits(bits),
                    _ => return Err("MDF4 floating-point channel must be 32 or 64 bits.".into()),
                };
                Some(Mdf4Value::Float(value))
            }
            _ if cn.bit_offset == 0
                && cn.bit_count.is_multiple_of(8)
                && data.len() <= MAX_VALUE_BYTES =>
            {
                Self::byte_value(data, cn.data_type)
            }
            _ => None,
        };
        Ok(value)
    }

    fn integer(&self, bytes: &[u8], big: bool) -> Result<u64, String> {
        let cn = &self.summary;
        if !(1..=64).contains(&cn.bit_count) || cn.bit_offset > 7 {
            return Err(format!("Invalid MDF4 numeric layout for '{}'.", cn.name));
        }
        let mut value = 0u128;
        for (index, byte) in bytes.iter().enumerate() {
            let lane = if big { bytes.len() - 1 - index } else { index };
            value |= u128::from(*byte) << (lane * 8);
        }
        let mask = (1u128 << cn.bit_count) - 1;
        Ok(((value >> cn.bit_offset) & mask) as u64)
    }

    fn byte_value(bytes: &[u8], kind: u8) -> Option<Mdf4Value> {
        match kind {
            6..=9 => Some(Mdf4Value::Text(decode_text(bytes, kind))),
            10..=12 => Some(Mdf4Value::Bytes(bytes.to_vec())),
            _ => None,
        }
    }
}

struct Group {
    address: usize,
    summary: Mdf4ChannelGroup,
    channels: Vec<Channel>,
}

impl Group {
    fn time_channel(&self) -> Option<&Channel> {
        self.channels
            .iter()
            .find(|cn| matches!(cn.summary.channel_type, 2 | 3) && cn.summary.sync_type == 1)
    }

    fn time(&self, record: &[u8], validity: &[u8], index: usize) -> Result<Option<f64>, String> {
        let Some(channel) = self.time_channel().filter(|cn| cn.is_valid(validity)) else {
            return Ok(None);
        };
        Ok(channel
            .raw(record, index, None)?
            .and_then(|raw| channel.conversion.apply(&raw))
            .and_then(|value| value.as_number()))
    }

    fn field(&self, prefix: &str, name: &str) -> Option<&Channel> {
        self.channels.iter().find(|cn| {
            (cn.summary.name == name && self.summary.acquisition_name == prefix)
                || cn
                    .summary
                    .name
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_prefix('.'))
                    == Some(name)
                || (cn.summary.name == name
                    && cn
                        .summary
                        .parent
                        .is_some_and(|i| self.channels[i].summary.name == prefix))
        })
    }

    fn fields<'p>(&self, prefixes: &[&'p str]) -> Option<(&'p str, &Channel, &Channel)> {
        prefixes.iter().copied().find_map(|prefix| {
            Some((
                prefix,
                self.field(prefix, "ID")?,
                self.field(prefix, "DataBytes")?,
            ))
        })
    }
}

struct DataGroup {
    id_bytes: usize,
    groups: BTreeMap<u64, usize>,
    list: DataList,
}

enum Record<'a> {
    Fixed { data: &'a [u8], flags: &'a [u8] },
    Variable { position: usize, length: usize },
}

pub struct Mdf4File<'a> {
    source: BlockSource<'a>,
    version: u16,
    standard_flags: u16,
    custom_flags: u16,
    groups: Vec<Group>,
    data_groups: Vec<DataGroup>,
}

impl<'a> Mdf4File<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Self, String> {
        if !is_mdf(bytes) || bytes.len() < 64 {
            return Err("Not an ASAM MDF4 file.".into());
        }
        Self::open_source(BlockSource::Slice(bytes))
    }

    pub fn open_file(path: &Path) -> Result<Mdf4File<'static>, String> {
        let meta = path
            .metadata()
            .map_err(|e| format!("Cannot read MDF4 metadata: {e}"))?;
        if !meta.is_file() {
            return Err("Select a regular MDF4 file.".into());
        }
        let len = usize::try_from(meta.len()).map_err(|_| "MDF4 file exceeds addressable size.")?;
        if len < 64 {
            return Err("Not an ASAM MDF4 file.".into());
        }
        let mut f = File::open(path).map_err(|e| format!("Cannot open MDF4 file: {e}"))?;
        let mut id_block = [0u8; 64];
        f.read_exact(&mut id_block)
            .map_err(|e| format!("Cannot read MDF4 header: {e}"))?;
        if !is_mdf(&id_block) {
            return Err("Not an ASAM MDF4 file.".into());
        }
        Mdf4File::open_source(BlockSource::File {
            file: RefCell::new(f),
            len,
        })
    }

    fn open_source(source: BlockSource<'a>) -> Result<Self, String> {
        let id_block = source.read_range(0, 64)?;
        let version = u16_at(&id_block, 28)?;
        if !(400..500).contains(&version) {
            return Err("Unsupported ASAM MDF identification version.".into());
        }
        let mut file = Self {
            source,
            version,
            standard_flags: u16_at(&id_block, 60)?,
            custom_flags: u16_at(&id_block, 62)?,
            groups: Vec::new(),
            data_groups: Vec::new(),
        };
        let header = BlockHeader::read(&file.source, 64)?;
        header.require(b"##HD", 6, 32)?;
        let linked = (file.standard_flags & UNFINALIZED_DT_LENGTH != 0)
            .then(|| linked_block_offsets(&file.source))
            .transpose()?;
        let mut next = header.link(0)?;
        let mut seen = BTreeSet::new();
        let mut metadata = Metadata::default();
        let mut channel_count = 0;
        let mut data_chunks = 0;
        while next != 0 {
            mark(&mut seen, next)?;
            let dg = BlockHeader::read(&file.source, next)?;
            dg.require(b"##DG", 4, 8)?;
            let dg_data = dg.data(&file.source)?;
            next = dg.link(0)?;
            let id_bytes = usize::from(dg_data[0]);
            if !matches!(id_bytes, 0 | 1 | 2 | 4 | 8) {
                return Err("Invalid MDF4 record ID size.".into());
            }
            let mut group = dg.link(1)?;
            let mut ids = BTreeMap::new();
            while group != 0 {
                mark(&mut seen, group)?;
                if file.groups.len() == MAX_GROUPS {
                    return Err("MDF4 channel-group limit exceeded.".into());
                }
                let address = group;
                let cg = BlockHeader::read(&file.source, address)?;
                cg.require(b"##CG", 6, 32)?;
                let cg_data = cg.data(&file.source)?;
                group = cg.link(0)?;
                let mut summary = Mdf4ChannelGroup {
                    group: file.groups.len(),
                    data_group: file.data_groups.len(),
                    acquisition_name: metadata.text(&file.source, cg.link(2)?)?,
                    source: metadata.source(&file.source, cg.link(3)?)?,
                    record_id: u64_at(&cg_data, 0)?,
                    record_id_size: id_bytes as u8,
                    cycle_count: u64_at(&cg_data, 8)?,
                    flags: u16_at(&cg_data, 16)?,
                    data_bytes: u32_at(&cg_data, 24)?,
                    invalidation_bytes: u32_at(&cg_data, 28)?,
                    channel_count: 0,
                };
                if (id_bytes == 0 && !ids.is_empty())
                    || (id_bytes != 0
                        && id_bytes != 8
                        && summary.record_id >= (1 << (id_bytes * 8)))
                    || ids.insert(summary.record_id, summary.group).is_some()
                {
                    return Err("Ambiguous or unrepresentable MDF4 record ID.".into());
                }
                let mut channels = Vec::new();
                Channel::read(
                    &file.source,
                    &summary,
                    &mut metadata,
                    &mut seen,
                    cg.link(1)?,
                    &mut channels,
                    &mut channel_count,
                )?;
                summary.channel_count = channels.len();
                file.groups.push(Group {
                    address,
                    summary,
                    channels,
                });
            }
            let list = DataList::open(&file.source, dg.link(2)?, b"##DT", linked.as_ref())?;
            data_chunks += list.chunks.len();
            if data_chunks > MAX_BLOCKS {
                return Err("MDF4 aggregate data chunk limit exceeded.".into());
            }
            file.data_groups.push(DataGroup {
                id_bytes,
                groups: ids,
                list,
            });
        }
        Ok(file)
    }

    pub fn report(&self) -> Mdf4Report {
        Mdf4Report {
            version: self.version,
            unfinalized_standard_flags: self.standard_flags,
            unfinalized_custom_flags: self.custom_flags,
            groups: self.groups.iter().map(|cg| cg.summary.clone()).collect(),
        }
    }

    pub fn channels(&self) -> impl Iterator<Item = &Mdf4ChannelSummary> {
        self.groups
            .iter()
            .flat_map(|group| group.channels.iter().map(|cn| &cn.summary))
    }

    pub fn samples(
        &self,
        group: usize,
        channel: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Mdf4SampleWindow, String> {
        if !(1..=64).contains(&limit) {
            return Err("MDF4 sample limit must satisfy 1 <= limit <= 64.".into());
        }
        let cg = self
            .groups
            .get(group)
            .ok_or("MDF4 group index does not exist.")?;
        let cn = cg
            .channels
            .get(channel)
            .ok_or("MDF4 channel index does not exist in this group.")?;
        let dg = &self.data_groups[cg.summary.data_group];
        let signal = self.signal_data(dg, cn)?;
        let indexes = self.index_vlsd(dg, signal.iter())?;
        let mut signal = signal
            .as_ref()
            .map(|source| source.cursor(&self.source, dg, &indexes));
        let mut items = Vec::with_capacity(limit);
        let mut total = 0;
        self.visit(dg, |group_index, index, record| {
            if group_index != group {
                return Ok(());
            }
            let Record::Fixed { data, flags } = record else {
                return Ok(());
            };
            total = index + 1;
            if index >= offset && items.len() < limit {
                let valid = cn.is_valid(flags);
                let raw = if valid {
                    cn.raw(data, index, signal.as_mut())?
                } else {
                    None
                };
                items.push(Mdf4Sample {
                    index,
                    timestamp_s: cg.time(data, flags, index)?,
                    valid,
                    value: raw.as_ref().and_then(|raw| cn.conversion.apply(raw)),
                    raw,
                });
            }
            Ok(())
        })?;
        let next_offset = offset.saturating_add(items.len());
        Ok(Mdf4SampleWindow {
            group,
            channel,
            offset,
            total,
            next_offset: (next_offset < total).then_some(next_offset),
            items,
        })
    }

    fn signal_data(&self, dg: &DataGroup, channel: &Channel) -> Result<Option<SignalData>, String> {
        if channel.summary.channel_type != 1 {
            return Ok(None);
        }
        let address = channel.signal_link;
        if let Some(group) = dg.groups.values().copied().find(|&index| {
            let group = &self.groups[index];
            group.address == address && group.summary.flags & CG_VARIABLE_LENGTH != 0
        }) {
            return Ok(Some(SignalData::Interleaved(group)));
        }
        DataList::open(&self.source, address, b"##SD", None)
            .map(SignalData::Separate)
            .map(Some)
    }

    fn index_vlsd<'s>(
        &self,
        dg: &DataGroup,
        sources: impl Iterator<Item = &'s SignalData>,
    ) -> Result<BTreeMap<usize, VlsdIndex>, String> {
        let mut indexes: BTreeMap<_, _> = sources
            .filter_map(|source| match source {
                SignalData::Interleaved(group) => Some((*group, VlsdIndex::default())),
                SignalData::Separate(_) => None,
            })
            .collect();
        if !indexes.is_empty() {
            let mut count = 0;
            self.visit(dg, |group, _, record| {
                if let Record::Variable { position, length } = record
                    && let Some(index) = indexes.get_mut(&group)
                {
                    if count == MAX_VLSD_RECORDS {
                        return Err("MDF4 interleaved variable-length index limit exceeded.".into());
                    }
                    count += 1;
                    index.offsets.push((index.size, position));
                    index.size += 4 + length;
                }
                Ok(())
            })?;
        }
        Ok(indexes)
    }

    fn visit(
        &self,
        dg: &DataGroup,
        mut visit: impl FnMut(usize, usize, Record<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut input = dg.list.cursor(&self.source);
        let mut position = 0;
        let mut counts = BTreeMap::<usize, usize>::new();
        let mut record = Vec::new();
        for _ in 0..MAX_RECORDS {
            if position == dg.list.size {
                if self.standard_flags & UNFINALIZED_CYCLE_COUNTS == 0 {
                    for group in dg.groups.values() {
                        if counts.get(group).copied().unwrap_or(0) as u64
                            != self.groups[*group].summary.cycle_count
                        {
                            return Err(
                                "MDF4 record count does not match the channel-group cycle count."
                                    .into(),
                            );
                        }
                    }
                }
                return Ok(());
            }
            let summary = if dg.id_bytes == 0 {
                let group = dg
                    .groups
                    .values()
                    .next()
                    .ok_or("MDF4 data group has no record layout.")?;
                &self.groups[*group].summary
            } else {
                let mut id = [0; 8];
                input.read(position, &mut id[..dg.id_bytes])?;
                position += dg.id_bytes;
                let group = dg
                    .groups
                    .get(&u64::from_le_bytes(id))
                    .ok_or("MDF4 record ID has no channel group.")?;
                &self.groups[*group].summary
            };
            let index = counts.entry(summary.group).or_default();
            if summary.flags & CG_VARIABLE_LENGTH != 0 {
                let mut len = [0; 4];
                input.read(position, &mut len)?;
                let length = u32::from_le_bytes(len) as usize;
                let end = position
                    .checked_add(4 + length)
                    .filter(|&end| end <= dg.list.size)
                    .ok_or("Truncated MDF4 variable-length group record.")?;
                visit(summary.group, *index, Record::Variable { position, length })?;
                position = end;
            } else {
                let data_bytes = summary.data_bytes as usize;
                let size = data_bytes + summary.invalidation_bytes as usize;
                if size > MAX_RECORD_BYTES || (size == 0 && dg.id_bytes == 0) {
                    return Err("Invalid MDF4 fixed record size.".into());
                }
                record.resize(size, 0);
                input.read(position, &mut record)?;
                position += size;
                let (data, flags) = record.split_at(data_bytes);
                visit(summary.group, *index, Record::Fixed { data, flags })?;
            }
            *index += 1;
        }
        Err("MDF4 record scan limit exceeded.".into())
    }

    // Bus events use named members of the ASAM bus-logging structures and never
    // assume byte offsets, record length, or data ordering.
    pub(crate) fn visit_bus_events(
        &self,
        mut on_event: impl FnMut(Mdf4BusEvent) -> Result<(), String>,
    ) -> Result<usize, String> {
        let mut count = 0usize;
        for dg in &self.data_groups {
            let mut layouts = BTreeMap::new();
            let mut signal_chunks = 0;
            for group in dg.groups.values().map(|&group| &self.groups[group]) {
                if let Some(layout) = BusLayout::from_group(group) {
                    let signal = self.signal_data(dg, layout.payload)?;
                    if let Some(SignalData::Separate(list)) = &signal {
                        signal_chunks += list.chunks.len();
                    }
                    if signal_chunks > MAX_BLOCKS {
                        return Err("MDF4 aggregate signal-data chunk limit exceeded.".into());
                    }
                    layouts.insert(group.summary.group, (layout, signal));
                }
            }
            let indexes = self.index_vlsd(
                dg,
                layouts.values().filter_map(|(_, signal)| signal.as_ref()),
            )?;
            let mut active = None;
            self.visit(dg, |group, index, record| {
                if let Record::Fixed { data, flags } = record
                    && let Some((layout, signal)) = layouts.get(&group)
                {
                    if active.as_ref().is_none_or(|(current, _)| *current != group) {
                        active = Some((
                            group,
                            signal
                                .as_ref()
                                .map(|source| source.cursor(&self.source, dg, &indexes)),
                        ));
                    }
                    let reader = active.as_mut().and_then(|(_, reader)| reader.as_mut());
                    if let Some(event) =
                        layout.read(&self.groups[group], index, data, flags, reader)?
                    {
                        count += 1;
                        on_event(event)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(count)
    }

    pub(crate) fn bus_events(&self) -> Result<Mdf4BusEvents, String> {
        let mut result = Mdf4BusEvents::default();
        self.visit_bus_events(|event| result.push(event))?;
        result
            .can
            .sort_by(|a, b| a.timestamp_s.total_cmp(&b.timestamp_s));
        result
            .other
            .sort_by(|a, b| a.timestamp_s.total_cmp(&b.timestamp_s));
        Ok(result)
    }
}

pub(crate) fn is_mdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MDF     ") || bytes.starts_with(b"UnFinMF ")
}

#[derive(Default)]
pub(crate) struct Mdf4BusEvents {
    pub can: Vec<CanFrame>,
    pub other: Vec<Mdf4BusEvent>,
    other_bytes: usize,
}

impl Mdf4BusEvents {
    fn push(&mut self, event: Mdf4BusEvent) -> Result<(), String> {
        if event.kind == BusKind::Can {
            if self.can.len() == MAX_CAN_FRAMES {
                return Err("MDF4 capture exceeds the CAN frame count limit.".into());
            }
            let extended = event.extended.unwrap_or(event.id > 0x7ff);
            self.can.push(CanFrame {
                timestamp_s: event.timestamp_s,
                channel: event.channel,
                id: event.id,
                extended,
                fd: event.fd || event.data.len() > 8,
                is_tx: event.is_tx,
                data: event.data,
                message_name: None,
                decoded_signals: Vec::new(),
            });
        } else {
            if self.other.len() == MAX_AUXILIARY_EVENTS {
                return Err("MDF4 capture exceeds the LIN and Ethernet event count limit.".into());
            }
            self.other_bytes += event.data.len();
            if self.other_bytes > 8 * 1024 * 1024 {
                return Err("MDF4 LIN and Ethernet events exceed the payload budget.".into());
            }
            self.other.push(event);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum BusKind {
    Can,
    CanXl,
    FlexRay,
    Lin,
    Ethernet,
}

pub(crate) struct Mdf4BusEvent {
    pub kind: BusKind,
    pub timestamp_s: f64,
    pub channel: u8,
    pub id: u32,
    pub extended: Option<bool>,
    pub fd: bool,
    pub is_tx: bool,
    pub checksum: Option<u8>,
    pub checksum_model: Option<u8>,
    pub pid: Option<u8>,
    pub ether_type: Option<u16>,
    pub sdt: Option<u8>,
    pub sec: bool,
    pub vcid: Option<u8>,
    pub af: Option<u32>,
    pub cycle: Option<u8>,
    pub header_crc: Option<u16>,
    pub flexray_flags: Option<u8>,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy)]
struct BusLayout<'a> {
    kind: BusKind,
    id: Option<&'a Channel>,
    payload: &'a Channel,
    channel: Option<&'a Channel>,
    length: Option<&'a Channel>,
    dlc: Option<&'a Channel>,
    flags: Option<&'a Channel>,
    fd: Option<&'a Channel>,
    direction: Option<&'a Channel>,
    checksum: Option<&'a Channel>,
    checksum_model: Option<&'a Channel>,
    pid: Option<&'a Channel>,
    ether_type: Option<&'a Channel>,
    sdt: Option<&'a Channel>,
    sec: Option<&'a Channel>,
    vcid: Option<&'a Channel>,
    af: Option<&'a Channel>,
    cycle: Option<&'a Channel>,
    header_crc: Option<&'a Channel>,
    sync: Option<&'a Channel>,
    startup: Option<&'a Channel>,
    null_frame: Option<&'a Channel>,
    payload_preamble: Option<&'a Channel>,
}

impl<'a> BusLayout<'a> {
    fn from_group(group: &'a Group) -> Option<Self> {
        let bus_type = group.summary.source.as_ref().map(|source| source.bus_type);
        let (kind, prefix, id, payload) = if let Some((prefix, id, payload)) =
            group.fields(&["CAN_DataFrame"])
            && matches!(bus_type, None | Some(0 | 2))
        {
            (BusKind::Can, prefix, Some(id), payload)
        } else if let Some((prefix, id, payload)) = group
            .fields(&["CAN_XL_DataFrame", "CANXL_DataFrame"])
            .or_else(|| {
                ["CAN_XL_DataFrame", "CANXL_DataFrame"]
                    .into_iter()
                    .find_map(|prefix| {
                        Some((
                            prefix,
                            group.field(prefix, "PriorityID")?,
                            group.field(prefix, "DataBytes")?,
                        ))
                    })
            })
            && matches!(bus_type, None | Some(0 | 2))
        {
            (BusKind::CanXl, prefix, Some(id), payload)
        } else if let Some((prefix, id, payload)) =
            group.fields(&["FLX_Frame", "FlexRay_Frame"]).or_else(|| {
                ["FLX_Frame", "FlexRay_Frame"]
                    .into_iter()
                    .find_map(|prefix| {
                        Some((
                            prefix,
                            group.field(prefix, "SlotID")?,
                            group.field(prefix, "DataBytes")?,
                        ))
                    })
            })
            && matches!(bus_type, None | Some(0 | 4))
        {
            (BusKind::FlexRay, prefix, Some(id), payload)
        } else if let Some((prefix, id, payload)) = group.fields(&["LIN_Frame"])
            && matches!(bus_type, None | Some(0 | 3))
        {
            (BusKind::Lin, prefix, Some(id), payload)
        } else {
            let prefix = ["ETH_Frame", "Ethernet_Frame", "Ethernet_DataFrame"]
                .into_iter()
                .find(|prefix| group.field(prefix, "DataBytes").is_some())?;
            if !matches!(bus_type, None | Some(0 | 7)) {
                return None;
            }
            (
                BusKind::Ethernet,
                prefix,
                None,
                group.field(prefix, "DataBytes")?,
            )
        };
        Some(Self {
            kind,
            id,
            payload,
            channel: group
                .field(prefix, "BusChannel")
                .or_else(|| group.field(prefix, "ChannelMask"))
                .or_else(|| group.field(prefix, "Channel")),
            length: group
                .field(prefix, "DataLength")
                .or_else(|| group.field(prefix, "PayloadLength")),
            dlc: group.field(prefix, "DLC"),
            flags: group
                .field(prefix, "IDE")
                .or_else(|| group.field(prefix, "Flags")),
            fd: group.field(prefix, "EDL"),
            direction: group.field(prefix, "Dir"),
            checksum: group
                .field(prefix, "Checksum")
                .or_else(|| group.field(prefix, "CRC")),
            checksum_model: group.field(prefix, "ChecksumModel"),
            pid: group.field(prefix, "PID"),
            ether_type: group.field(prefix, "EtherType"),
            sdt: group.field(prefix, "SDT"),
            sec: group.field(prefix, "SEC"),
            vcid: group.field(prefix, "VCID"),
            af: group.field(prefix, "AF"),
            cycle: group.field(prefix, "Cycle"),
            header_crc: group.field(prefix, "HeaderCRC"),
            sync: group
                .field(prefix, "Sync")
                .or_else(|| group.field(prefix, "SFI")),
            startup: group
                .field(prefix, "Startup")
                .or_else(|| group.field(prefix, "SuFI")),
            null_frame: group
                .field(prefix, "NullFrame")
                .or_else(|| group.field(prefix, "NFI")),
            payload_preamble: group
                .field(prefix, "PayloadPreamble")
                .or_else(|| group.field(prefix, "PPI")),
        })
    }

    fn read(
        &self,
        group: &Group,
        index: usize,
        data: &[u8],
        flags: &[u8],
        reader: Option<&mut SignalCursor<'_, '_, '_>>,
    ) -> Result<Option<Mdf4BusEvent>, String> {
        if !self.payload.is_valid(flags) || self.id.is_some_and(|cn| !cn.is_valid(flags)) {
            return Ok(None);
        }
        let field = |cn: Option<&Channel>| -> Result<Option<u64>, String> {
            cn.filter(|cn| cn.is_valid(flags))
                .map(|cn| {
                    let value = cn.raw(data, index, None)?;
                    let value = if cn.summary.channel_type == 6 {
                        value.and_then(|raw| cn.conversion.apply(&raw))
                    } else {
                        value
                    };
                    Ok(value.and_then(|value| value.as_u64()))
                })
                .transpose()
                .map(Option::flatten)
        };
        let Some(Mdf4Value::Bytes(mut payload)) = self.payload.raw(data, index, reader)? else {
            return Err("MDF4 bus payload is not stored as a byte array.".into());
        };
        let raw_id = field(self.id)?.unwrap_or_default() as u32;
        let fd = field(self.fd)?.is_some_and(|value| value != 0);
        let dlc = field(self.dlc)?.map(|dlc| dlc as usize);
        let length = field(self.length)?.map(|len| len as usize).or_else(|| {
            dlc.map(|dlc| {
                if self.kind == BusKind::Can && fd && (8..16).contains(&dlc) {
                    [8, 12, 16, 20, 24, 32, 48, 64][dlc - 8]
                } else {
                    dlc
                }
            })
        });
        let max = match self.kind {
            BusKind::Can => 64,
            BusKind::CanXl => 2048,
            BusKind::FlexRay => 254,
            BusKind::Lin => 8,
            BusKind::Ethernet => MAX_VALUE_BYTES,
        };
        payload.truncate(length.unwrap_or(max).min(max));
        let mut fr_flags = field(self.flags)?
            .and_then(|v| (self.kind == BusKind::FlexRay).then_some(v as u8))
            .unwrap_or(0);
        if self.kind == BusKind::FlexRay {
            if field(self.payload_preamble)?.is_some_and(|v| v != 0) {
                fr_flags |= 0x01;
            }
            if field(self.null_frame)?.is_some_and(|v| v != 0) {
                fr_flags |= 0x02;
            }
            if field(self.sync)?.is_some_and(|v| v != 0) {
                fr_flags |= 0x04;
            }
            if field(self.startup)?.is_some_and(|v| v != 0) {
                fr_flags |= 0x08;
            }
        }
        Ok(Some(Mdf4BusEvent {
            kind: self.kind,
            timestamp_s: group.time(data, flags, index)?.unwrap_or_default(),
            channel: field(self.channel)?.unwrap_or(1) as u8,
            id: if self.kind == BusKind::Can {
                raw_id & 0x1fff_ffff
            } else {
                raw_id
            },
            extended: field(self.flags)?
                .map(|value| value != 0)
                .or((raw_id & 0x8000_0000 != 0).then_some(true)),
            fd,
            is_tx: field(self.direction)?.is_some_and(|value| value != 0),
            checksum: field(self.checksum)?.and_then(|value| u8::try_from(value).ok()),
            checksum_model: field(self.checksum_model)?.and_then(|value| u8::try_from(value).ok()),
            pid: field(self.pid)?.and_then(|value| u8::try_from(value).ok()),
            ether_type: field(self.ether_type)?.and_then(|value| u16::try_from(value).ok()),
            sdt: field(self.sdt)?.and_then(|v| u8::try_from(v).ok()),
            sec: field(self.sec)?.is_some_and(|v| v != 0),
            vcid: field(self.vcid)?.and_then(|v| u8::try_from(v).ok()),
            af: field(self.af)?.and_then(|v| u32::try_from(v).ok()),
            cycle: field(self.cycle)?.and_then(|v| u8::try_from(v).ok()),
            header_crc: field(self.header_crc)?.and_then(|v| u16::try_from(v).ok()),
            flexray_flags: (self.kind == BusKind::FlexRay).then_some(fr_flags),
            data: payload,
        }))
    }
}

// The old, headerless HoZ record interchange has an all-zero identification
// tail and a data block at offset 64. A real MDF4 file always uses ##HD.
pub(crate) fn legacy_can_frames(bytes: &[u8]) -> Result<Option<Vec<CanFrame>>, String> {
    if !bytes.starts_with(b"MDF     ")
        || !bytes
            .get(8..64)
            .is_some_and(|header| header.iter().all(|byte| *byte == 0))
    {
        return Ok(None);
    }
    let source = BlockSource::Slice(bytes);
    let block = BlockHeader::read(&source, 64)?;
    let payload = Chunk::open(&source, &block, b"##DT", 0)?.read(&source)?;
    if payload.is_empty()
        || !payload.len().is_multiple_of(22)
        || payload.len() / 22 > MAX_AUXILIARY_EVENTS
    {
        return Err("Invalid legacy HoZ MDF4 record layout.".into());
    }
    let mut frames = Vec::new();
    for record in payload.as_chunks::<22>().0 {
        let id = u32_at(record, 8)?;
        let len = usize::from(record[13]).min(8);
        frames.push(CanFrame {
            timestamp_s: f64::from_bits(u64_at(record, 0)?),
            channel: record[12],
            id: id & 0x1fff_ffff,
            extended: id & 0x8000_0000 != 0,
            fd: false,
            is_tx: false,
            data: record[14..14 + len].to_vec(),
            message_name: None,
            decoded_signals: Vec::new(),
        });
    }
    Ok(Some(frames))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    #[test]
    fn reassembles_transposed_data_and_checks_deflate_integrity() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&[1, 4, 2, 5, 3, 6, 7, 8]).unwrap();
        let zipped = encoder.finish().unwrap();
        assert_eq!(
            Chunk::inflate_and_untranspose(&zipped, 8, 3).unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(Chunk::inflate_and_untranspose(&zipped, 7, 3).is_err());
        assert!(Chunk::inflate_and_untranspose(&zipped[..zipped.len() - 1], 8, 3).is_err());
    }
}
