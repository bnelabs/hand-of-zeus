#![forbid(unsafe_code)]

// Android update_engine payload major version 2 and its protobuf wire metadata.
use super::{bsdiff, hex, read_at, regular_file, xz};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
};
use zeus_core::sha256_reader;

const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_OPERATIONS: usize = 65_536;
const MAX_EXTENTS: usize = 131_072;

pub struct OtaPayload {
    file: File,
    length: u64,
    data_start: u64,
    data_end: u64,
    metadata_signature_present: bool,
    payload_signature_present: bool,
    block_size: u32,
    minor_version: u32,
    partitions: Vec<Partition>,
}

#[derive(Serialize)]
pub struct OtaReport {
    pub payload_size: u64,
    pub major_version: u8,
    pub minor_version: u32,
    pub block_size: u32,
    pub data_offset: u64,
    pub metadata_signature_present: bool,
    pub payload_signature_present: bool,
    pub signature_verified: bool,
    pub partitions: Vec<OtaPartition>,
}

#[derive(Serialize)]
pub struct OtaPartition {
    pub name: String,
    pub source_sha256: Option<String>,
    pub target_sha256: Option<String>,
    pub target_size: Option<u64>,
    pub operations: BTreeMap<&'static str, usize>,
    pub unsupported_operation_codes: Vec<u64>,
}

#[derive(Serialize)]
pub struct OtaReconstruction {
    pub partition: String,
    pub payload_sha256: String,
    pub source_sha256: Option<String>,
    pub output_sha256: String,
    pub output_size: u64,
}

#[derive(Serialize)]
pub struct OtaExtent {
    pub operation: usize,
    pub opcode: u64,
    pub kind: &'static str,
    pub space: &'static str,
    pub offset: u64,
    pub length: u64,
}

#[derive(Default)]
struct Partition {
    name: String,
    old: Option<PartitionInfo>,
    new: Option<PartitionInfo>,
    operations: Vec<Operation>,
}

struct PartitionInfo {
    size: u64,
    hash: String,
}

#[derive(Default)]
struct Operation {
    kind: Option<u64>,
    data_offset: u64,
    data_length: u64,
    data_hash: Option<String>,
    source: Vec<Range<u64>>,
    source_length: Option<u64>,
    source_hash: Option<String>,
    destination: Vec<Range<u64>>,
    destination_length: Option<u64>,
}

fn operation_name(code: u64) -> &'static str {
    match code {
        0 => "replace",
        1 => "replace_bz",
        2 => "move",
        3 => "bsdiff",
        4 => "source_copy",
        5 => "source_bsdiff",
        6 => "zero",
        7 => "discard",
        8 => "replace_xz",
        9 => "puffdiff",
        10 => "brotli_bsdiff",
        11 => "zucchini",
        12 => "lz4diff_bsdiff",
        13 => "lz4diff_puffdiff",
        _ => "unknown",
    }
}

fn supported(code: u64) -> bool {
    matches!(code, 0 | 1 | 4 | 5 | 6 | 8)
}

#[derive(Clone, Copy)]
enum Wire<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Fixed,
}

impl<'a> Wire<'a> {
    fn integer(self) -> Result<u64, String> {
        match self {
            Self::Integer(value) => Ok(value),
            _ => Err("Expected Android OTA integer field.".into()),
        }
    }

    fn bytes(self) -> Result<&'a [u8], String> {
        match self {
            Self::Bytes(value) => Ok(value),
            _ => Err("Expected Android OTA byte field.".into()),
        }
    }
}

struct WireReader<'a>(&'a [u8]);

impl<'a> WireReader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let (head, tail) = self
            .0
            .split_at_checked(size)
            .ok_or("Truncated OTA protobuf field.")?;
        self.0 = tail;
        Ok(head)
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut number = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            if shift == 63 && byte > 1 {
                break;
            }
            number |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(number);
            }
        }
        Err("OTA protobuf integer exceeds 64 bits.".into())
    }

    fn next(&mut self) -> Result<Option<(u64, Wire<'a>)>, String> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let number = tag >> 3;
        if !(1..=0x1fff_ffff).contains(&number) {
            return Err("Invalid OTA protobuf field number.".into());
        }
        let value = match tag & 7 {
            0 => Wire::Integer(self.varint()?),
            2 => {
                let length = usize::try_from(self.varint()?)
                    .map_err(|_| "OTA protobuf field size overflow.")?;
                Wire::Bytes(self.take(length)?)
            }
            wire @ (1 | 5) => {
                self.take(if wire == 1 { 8 } else { 4 })?;
                Wire::Fixed
            }
            _ => return Err("Unsupported OTA protobuf wire type.".into()),
        };
        Ok(Some((number, value)))
    }
}

fn digest(value: Wire<'_>) -> Result<Option<String>, String> {
    match value.bytes()? {
        [] => Ok(None),
        bytes if bytes.len() == 32 => Ok(Some(hex(bytes))),
        _ => Err("Android OTA SHA-256 field has the wrong length.".into()),
    }
}

fn partition_info(bytes: &[u8]) -> Result<PartitionInfo, String> {
    let mut reader = WireReader(bytes);
    let mut size = None;
    let mut hash = None;
    while let Some((field, value)) = reader.next()? {
        match field {
            1 => size = Some(value.integer()?),
            2 => hash = digest(value)?,
            _ => {}
        }
    }
    Ok(PartitionInfo {
        size: size.ok_or("Missing OTA partition size.")?,
        hash: hash.ok_or("Missing OTA partition SHA-256.")?,
    })
}

fn extent(bytes: &[u8], block_size: u64) -> Result<Range<u64>, String> {
    let mut reader = WireReader(bytes);
    let mut start = None;
    let mut count = 0;
    while let Some((field, value)) = reader.next()? {
        match field {
            1 => start = Some(value.integer()?),
            2 => count = value.integer()?,
            _ => {}
        }
    }
    let start = start
        .and_then(|start| start.checked_mul(block_size))
        .ok_or("Invalid OTA extent start.")?;
    let end = count
        .checked_mul(block_size)
        .and_then(|size| start.checked_add(size))
        .filter(|&end| end > start)
        .ok_or("Invalid OTA extent length.")?;
    Ok(start..end)
}

fn read_operation(
    bytes: &[u8],
    block_size: u64,
    extent_count: &mut usize,
) -> Result<Operation, String> {
    let mut reader = WireReader(bytes);
    let mut op = Operation::default();
    while let Some((field, value)) = reader.next()? {
        match field {
            1 => op.kind = Some(value.integer()?),
            2 => op.data_offset = value.integer()?,
            3 => op.data_length = value.integer()?,
            4 | 6 => {
                *extent_count += 1;
                if *extent_count > MAX_EXTENTS {
                    return Err("Android OTA metadata exceeds the extent budget.".into());
                }
                let range = extent(value.bytes()?, block_size)?;
                if field == 4 {
                    op.source.push(range);
                } else {
                    op.destination.push(range);
                }
            }
            5 => op.source_length = Some(value.integer()?),
            7 => op.destination_length = Some(value.integer()?),
            8 => op.data_hash = digest(value)?,
            9 => op.source_hash = digest(value)?,
            _ => {}
        }
    }
    if op.kind.is_none() || op.destination.is_empty() {
        return Err("Android OTA operation lacks a type or output extent.".into());
    }
    Ok(op)
}

fn read_partition(
    bytes: &[u8],
    block_size: u64,
    operation_count: &mut usize,
    extent_count: &mut usize,
) -> Result<Partition, String> {
    let mut partition = Partition::default();
    let mut reader = WireReader(bytes);
    while let Some((field, value)) = reader.next()? {
        match field {
            1 => {
                let name = std::str::from_utf8(value.bytes()?)
                    .map_err(|_| "OTA partition name is not UTF-8.")?;
                if name.is_empty()
                    || name.len() > 128
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    return Err("Invalid Android OTA partition name.".into());
                }
                partition.name = name.to_owned();
            }
            6 => partition.old = Some(partition_info(value.bytes()?)?),
            7 => partition.new = Some(partition_info(value.bytes()?)?),
            8 => {
                *operation_count += 1;
                if *operation_count > MAX_OPERATIONS {
                    return Err("Android OTA metadata exceeds the operation budget.".into());
                }
                partition.operations.push(read_operation(
                    value.bytes()?,
                    block_size,
                    extent_count,
                )?);
            }
            _ => {}
        }
    }
    if partition.name.is_empty() {
        return Err("Missing Android OTA partition name.".into());
    }
    Ok(partition)
}

impl OtaPayload {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = regular_file(path)?;
        let length = file.metadata().map_err(|e| e.to_string())?.len();
        let header = read_at::<24>(&mut file, 0).map_err(|e| e.to_string())?;
        if &header[..4] != b"CrAU" || u64::from_be_bytes(header[4..12].try_into().unwrap()) != 2 {
            return Err("Expected an Android CrAU version 2 update payload.".into());
        }
        let manifest_len = u64::from_be_bytes(header[12..20].try_into().unwrap());
        let metadata_signature_len =
            u64::from(u32::from_be_bytes(header[20..24].try_into().unwrap()));
        let data_start = manifest_len
            .checked_add(24)
            .and_then(|end| end.checked_add(metadata_signature_len))
            .filter(|&end| end <= length && manifest_len > 0 && manifest_len <= MAX_MANIFEST)
            .ok_or("Invalid Android OTA manifest or metadata signature size.")?;
        let mut manifest = vec![0; manifest_len as usize];
        file.read_exact(&mut manifest).map_err(|e| e.to_string())?;
        let mut reader = WireReader(&manifest);
        let mut block_size = 4096;
        let mut minor_version = 0;
        let mut signature_offset = None;
        let mut signature_size = None;
        while let Some((field, value)) = reader.next()? {
            match field {
                3 => {
                    block_size =
                        u32::try_from(value.integer()?).map_err(|_| "Invalid OTA block size.")?
                }
                4 => signature_offset = Some(value.integer()?),
                5 => signature_size = Some(value.integer()?),
                12 => {
                    minor_version =
                        u32::try_from(value.integer()?).map_err(|_| "Invalid OTA minor version.")?
                }
                _ => {}
            }
        }
        if !block_size.is_power_of_two() || !(512..=65536).contains(&block_size) {
            return Err("Invalid OTA block size.".into());
        }
        let data_end = match (signature_offset, signature_size) {
            (Some(offset), Some(size)) => data_start
                .checked_add(offset)
                .filter(|end| end.checked_add(size) == Some(length))
                .ok_or("Android OTA payload signature is out of bounds.")?,
            (None, None) => length,
            _ => return Err("Incomplete Android OTA payload signature range.".into()),
        };

        let mut names = BTreeSet::new();
        let mut partitions = Vec::new();
        let mut reader = WireReader(&manifest);
        let (mut operation_count, mut extent_count) = (0, 0);
        while let Some((field, value)) = reader.next()? {
            if field != 13 {
                continue;
            }
            if partitions.len() >= 1024 {
                return Err("Android OTA metadata exceeds the partition budget.".into());
            }
            let partition = read_partition(
                value.bytes()?,
                u64::from(block_size),
                &mut operation_count,
                &mut extent_count,
            )?;
            if !names.insert(partition.name.clone()) {
                return Err(format!("Duplicate OTA partition {}.", partition.name));
            }
            if partition.operations.iter().any(|op| {
                op.data_offset
                    .checked_add(op.data_length)
                    .is_none_or(|end| end > data_end - data_start)
            }) {
                return Err(format!(
                    "Android OTA data range lies outside the payload for {}.",
                    partition.name
                ));
            }
            partitions.push(partition);
        }
        if partitions.is_empty() {
            return Err("Android OTA manifest has no partitions.".into());
        }
        Ok(Self {
            file,
            length,
            data_start,
            data_end,
            metadata_signature_present: metadata_signature_len != 0,
            payload_signature_present: signature_size.is_some_and(|size| size > 0),
            block_size,
            minor_version,
            partitions,
        })
    }

    pub fn report(&self) -> OtaReport {
        let partitions = self
            .partitions
            .iter()
            .map(|partition| {
                let mut operations = BTreeMap::new();
                let mut unsupported = BTreeSet::new();
                for op in &partition.operations {
                    let code = op.kind.expect("validated operation");
                    *operations.entry(operation_name(code)).or_insert(0) += 1;
                    if !supported(code) {
                        unsupported.insert(code);
                    }
                }
                OtaPartition {
                    name: partition.name.clone(),
                    source_sha256: partition.old.as_ref().map(|p| p.hash.clone()),
                    target_sha256: partition.new.as_ref().map(|p| p.hash.clone()),
                    target_size: partition.new.as_ref().map(|p| p.size),
                    operations,
                    unsupported_operation_codes: unsupported.into_iter().collect(),
                }
            })
            .collect();
        OtaReport {
            payload_size: self.length,
            major_version: 2,
            minor_version: self.minor_version,
            block_size: self.block_size,
            data_offset: self.data_start,
            metadata_signature_present: self.metadata_signature_present,
            payload_signature_present: self.payload_signature_present,
            signature_verified: false,
            partitions,
        }
    }

    pub fn extents(&self, name: &str) -> Result<Vec<OtaExtent>, String> {
        let partition = self
            .partitions
            .iter()
            .find(|part| part.name == name)
            .ok_or("Unknown OTA partition.")?;
        let mut rows = Vec::new();
        for (operation, op) in partition.operations.iter().enumerate() {
            let opcode = op.kind.expect("validated operation");
            let row = |space, offset, length| OtaExtent {
                operation,
                opcode,
                kind: operation_name(opcode),
                space,
                offset,
                length,
            };
            if op.data_length != 0 {
                rows.push(row(
                    "payload",
                    self.data_start + op.data_offset,
                    op.data_length,
                ));
            }
            for (space, extents) in [("base", &op.source), ("output", &op.destination)] {
                rows.extend(
                    extents
                        .iter()
                        .map(|range| row(space, range.start, range.end - range.start)),
                );
            }
        }
        Ok(rows)
    }

    pub fn reconstruct(
        &mut self,
        name: &str,
        base: Option<&Path>,
        output: &Path,
    ) -> Result<OtaReconstruction, String> {
        let partition = self
            .partitions
            .iter()
            .find(|part| part.name == name)
            .ok_or("Unknown OTA partition.")?;
        let target = partition
            .new
            .as_ref()
            .ok_or("Missing OTA target size and SHA-256.")?;
        validate_coverage(partition, target.size)?;
        let mut base = match (&partition.old, base) {
            (Some(expected), Some(path)) => {
                let mut file = regular_file(path)?;
                if file.metadata().map_err(|e| e.to_string())?.len() != expected.size
                    || file_digest(&mut file).map_err(|e| e.to_string())? != expected.hash
                {
                    return Err("OTA base partition size or SHA-256 mismatch.".into());
                }
                Some(file)
            }
            (Some(_), None) => {
                return Err("This OTA partition requires its exact base image.".into());
            }
            (None, Some(_)) => return Err("This OTA partition declares no base image.".into()),
            (None, None) => None,
        };
        let directory = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(directory).map_err(|e| e.to_string())?;
        staged
            .as_file()
            .set_len(target.size)
            .map_err(|e| e.to_string())?;
        for op in &partition.operations {
            apply(
                op,
                &mut self.file,
                self.data_start,
                self.data_end,
                base.as_mut(),
                staged.as_file_mut(),
            )
            .map_err(|e| {
                format!(
                    "{} OTA operation failed for {name}. {e}",
                    operation_name(op.kind.unwrap())
                )
            })?;
        }
        let actual = file_digest(staged.as_file_mut()).map_err(|e| e.to_string())?;
        if actual != target.hash {
            return Err("Reconstructed OTA partition SHA-256 mismatch.".into());
        }
        let payload_sha256 = file_digest(&mut self.file).map_err(|e| e.to_string())?;
        staged
            .persist_noclobber(output)
            .map_err(|e| e.to_string())?;
        Ok(OtaReconstruction {
            partition: name.to_owned(),
            payload_sha256,
            source_sha256: partition.old.as_ref().map(|p| p.hash.clone()),
            output_sha256: actual,
            output_size: target.size,
        })
    }
}

fn file_digest(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    sha256_reader(file)
}

fn total(extents: &[Range<u64>]) -> Result<u64, String> {
    extents.iter().try_fold(0u64, |total, range| {
        total
            .checked_add(range.end - range.start)
            .ok_or("OTA extent size overflow.".into())
    })
}

fn validate_coverage(partition: &Partition, size: u64) -> Result<(), String> {
    let mut ranges = Vec::new();
    for op in &partition.operations {
        let kind = op.kind.expect("validated operation");
        if !supported(kind) {
            return Err(format!(
                "Unsupported OTA operation {} ({kind}).",
                operation_name(kind)
            ));
        }
        let length = total(&op.destination)?;
        if op
            .destination_length
            .is_some_and(|declared| declared != length)
        {
            return Err("OTA operation destination length disagrees with its extents.".into());
        }
        if matches!(kind, 4 | 5) {
            let old = partition
                .old
                .as_ref()
                .ok_or("OTA operation has no declared base.")?;
            let source_length = total(&op.source)?;
            if op.source.is_empty()
                || (kind == 4 && source_length != length)
                || op
                    .source_length
                    .is_some_and(|declared| declared != source_length)
                || op.source.iter().any(|range| range.end > old.size)
            {
                return Err("Invalid OTA source extents.".into());
            }
            if kind == 5
                && [source_length, op.data_length, length]
                    .into_iter()
                    .any(|length| length > bsdiff::MAX_OPERATION_BYTES)
            {
                return Err("SOURCE_BSDIFF exceeds the per-operation size budget.".into());
            }
        } else if !op.source.is_empty() {
            return Err("Unexpected source extents for OTA operation.".into());
        }
        if (kind == 0 && op.data_length != length)
            || (matches!(kind, 1 | 5 | 8) && op.data_length == 0)
            || (matches!(kind, 4 | 6) && (op.data_length != 0 || op.data_hash.is_some()))
        {
            return Err("Inconsistent OTA operation data range.".into());
        }
        ranges.extend(op.destination.iter().cloned());
    }
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut pos = 0;
    for range in ranges {
        if range.start != pos || range.end > size {
            return Err("OTA destination extents overlap or leave uncovered bytes.".into());
        }
        pos = range.end;
    }
    if pos != size || size == 0 {
        return Err("OTA destination extents do not cover the declared partition.".into());
    }
    Ok(())
}

struct ExtentReader<'a> {
    file: &'a mut File,
    extents: &'a [Range<u64>],
    index: usize,
    offset: u64,
}

impl Read for ExtentReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(range) = self.extents.get(self.index) else {
            return Ok(0);
        };
        let pos = range.start + self.offset;
        self.file.seek(SeekFrom::Start(pos))?;
        let n = (buffer.len() as u64).min(range.end - pos) as usize;
        self.file.read_exact(&mut buffer[..n])?;
        self.offset += n as u64;
        if pos + n as u64 == range.end {
            self.index += 1;
            self.offset = 0;
        }
        Ok(n)
    }
}

struct ExtentWriter<'a> {
    file: &'a mut File,
    extents: &'a [Range<u64>],
    index: usize,
    offset: u64,
}

impl Write for ExtentWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let range = self
            .extents
            .get(self.index)
            .ok_or_else(|| io::Error::other("OTA operation expanded beyond its extents."))?;
        let pos = range.start + self.offset;
        let n = (bytes.len() as u64).min(range.end - pos) as usize;
        self.file.seek(SeekFrom::Start(pos))?;
        self.file.write_all(&bytes[..n])?;
        self.offset += n as u64;
        if pos + n as u64 == range.end {
            self.index += 1;
            self.offset = 0;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn apply(
    op: &Operation,
    payload: &mut File,
    data_start: u64,
    data_end: u64,
    base: Option<&mut File>,
    output: &mut File,
) -> Result<(), String> {
    let mut writer = ExtentWriter {
        file: output,
        extents: &op.destination,
        index: 0,
        offset: 0,
    };
    let kind = op.kind.expect("validated OTA operation");
    match kind {
        0 | 1 | 8 => {
            let start = verified_blob_start(op, payload, data_start, data_end)?;
            if kind == 8 {
                xz::check_replacement(
                    &mut (&mut *payload).take(op.data_length),
                    total(&op.destination)?,
                )?;
                payload
                    .seek(SeekFrom::Start(start))
                    .map_err(|e| e.to_string())?;
            }
            let mut data = payload.take(op.data_length);
            match kind {
                0 => {
                    io::copy(&mut data, &mut writer).map_err(|e| e.to_string())?;
                }
                1 => {
                    io::copy(&mut bzip2_rs::DecoderReader::new(&mut data), &mut writer)
                        .map_err(|e| e.to_string())?;
                }
                8 => {
                    let mut stream = BufReader::new(&mut data);
                    lzma_rs::xz_decompress(&mut stream, &mut writer).map_err(|e| e.to_string())?;
                    if !stream.fill_buf().map_err(|e| e.to_string())?.is_empty() {
                        return Err("Trailing bytes in the XZ OTA operation.".into());
                    }
                }
                _ => unreachable!(),
            }
            if data.limit() != 0 {
                return Err("OTA operation input is incomplete.".into());
            }
        }
        4 | 5 => {
            let base = base.ok_or("OTA operation requires a base image.")?;
            let mut source = ExtentReader {
                file: base,
                extents: &op.source,
                index: 0,
                offset: 0,
            };
            if let Some(hash) = &op.source_hash {
                let actual = sha256_reader(&mut source).map_err(|e| e.to_string())?;
                if &actual != hash {
                    return Err("OTA source extent SHA-256 mismatch.".into());
                }
                source.index = 0;
                source.offset = 0;
            }
            if kind == 4 {
                io::copy(&mut source, &mut writer).map_err(|e| e.to_string())?;
            } else {
                let source_length = total(&op.source)? as usize;
                let mut original = vec![0; source_length];
                source
                    .read_exact(&mut original)
                    .map_err(|e| e.to_string())?;
                verified_blob_start(op, payload, data_start, data_end)?;
                let mut patch = vec![0; op.data_length as usize];
                payload.read_exact(&mut patch).map_err(|e| e.to_string())?;
                bsdiff::apply(&patch, &original, &mut writer, total(&op.destination)?)?;
            }
        }
        6 => {
            // The new temporary file has been extended with zeros. Coverage
            // validation guarantees that no other operation writes these bytes.
            return Ok(());
        }
        _ => return Err("Unsupported OTA operation.".into()),
    }
    if writer.index != op.destination.len() {
        return Err("OTA operation ended before writing all destination extents.".into());
    }
    Ok(())
}

fn verified_blob_start(
    op: &Operation,
    payload: &mut File,
    data_start: u64,
    data_end: u64,
) -> Result<u64, String> {
    let start = data_start
        .checked_add(op.data_offset)
        .filter(|start| {
            start
                .checked_add(op.data_length)
                .is_some_and(|end| end <= data_end)
        })
        .ok_or("OTA operation data is out of bounds.")?;
    payload
        .seek(SeekFrom::Start(start))
        .map_err(|e| e.to_string())?;
    if let Some(hash) = &op.data_hash {
        let actual =
            sha256_reader((&mut *payload).take(op.data_length)).map_err(|e| e.to_string())?;
        if &actual != hash {
            return Err("OTA operation blob SHA-256 mismatch.".into());
        }
        payload
            .seek(SeekFrom::Start(start))
            .map_err(|e| e.to_string())?;
    }
    Ok(start)
}
