#![forbid(unsafe_code)]

// Android sparse images and liblp logical partition metadata.
use super::{hex, read_at, regular_file};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};
use zeus_core::{sha256_hex, sha256_reader};

const SECTOR: u64 = 512;
const RESERVED: u64 = 4096;
const GEOMETRY_SIZE: u64 = 4096;
const GEOMETRY_MAGIC: u32 = 0x616c4467;
const HEADER_MAGIC: u32 = 0x414c5030;
const SPARSE_MAGIC: u32 = 0xed26ff3a;

pub struct SuperImage {
    disk: Disk,
    pub report: SuperReport,
}

#[derive(Serialize)]
pub struct SuperReport {
    pub metadata_slot: u32,
    pub slot_count: u32,
    pub metadata_copy: &'static str,
    pub metadata_offset: u64,
    pub logical_block_size: u32,
    pub sparse: bool,
    pub logical_image_size: u64,
    pub partitions: Vec<LogicalPartition>,
}

#[derive(Clone, Serialize)]
pub struct LogicalPartition {
    pub name: String,
    pub metadata_name: String,
    pub attributes: u32,
    pub group: String,
    pub logical_size: u64,
    pub extents: Vec<LogicalExtent>,
}

#[derive(Clone, Serialize)]
pub struct LogicalExtent {
    pub logical_offset: u64,
    pub size: u64,
    pub source_offset: Option<u64>,
}

#[derive(Serialize)]
pub struct SuperExtraction {
    pub partition: String,
    pub metadata_slot: u32,
    pub source_sha256: String,
    pub output_sha256: String,
    pub output_size: u64,
}

struct Disk {
    file: File,
    length: u64,
    chunks: Option<Vec<SparseChunk>>,
}

struct SparseChunk {
    start: u64,
    end: u64,
    backing: SparseBacking,
}

enum SparseBacking {
    Raw(u64),
    Fill([u8; 4]),
    Hole,
}

impl Disk {
    fn open(path: &Path) -> Result<Self, String> {
        let mut file = regular_file(path)?;
        let length = file.metadata().map_err(|e| e.to_string())?.len();
        let magic = read_at::<4>(&mut file, 0).map_err(|e| e.to_string())?;
        if u32::from_le_bytes(magic) != SPARSE_MAGIC {
            return Ok(Self {
                file,
                length,
                chunks: None,
            });
        }
        let header = read_at::<28>(&mut file, 0).map_err(|e| e.to_string())?;
        let major = le16(&header, 4);
        let header_len = u64::from(le16(&header, 8));
        let chunk_header_len = u64::from(le16(&header, 10));
        let block_size = u64::from(le32(&header, 12));
        let expected_length = u64::from(le32(&header, 16))
            .checked_mul(block_size)
            .ok_or("Android sparse length overflow.")?;
        let count = le32(&header, 20);
        if major != 1
            || header_len < 28
            || chunk_header_len < 12
            || header_len > length
            || block_size == 0
            || !block_size.is_multiple_of(4)
            || count > 262_144
        {
            return Err("Invalid Android sparse image header.".into());
        }
        let mut physical = header_len;
        let mut logical: u64 = 0;
        let mut chunks = Vec::new();
        let mut checks = Vec::new();
        for _ in 0..count {
            let h = read_at::<12>(&mut file, physical).map_err(|e| e.to_string())?;
            let kind = le16(&h, 0);
            let blocks = u64::from(le32(&h, 4));
            let entire_chunk = u64::from(le32(&h, 8));
            let chunk_data = physical
                .checked_add(chunk_header_len)
                .ok_or("Sparse chunk offset overflow.")?;
            let next = physical
                .checked_add(entire_chunk)
                .filter(|&end| end <= length && end >= chunk_data)
                .ok_or("Invalid Android sparse chunk length.")?;
            let size = blocks
                .checked_mul(block_size)
                .ok_or("Sparse chunk size overflow.")?;
            let end = logical
                .checked_add(size)
                .filter(|&end| end <= expected_length)
                .ok_or("Android sparse chunk exceeds declared image length.")?;
            let payload = next - chunk_data;
            let backing = match (kind, payload, size) {
                (0xcac1, payload, size) if payload == size && size != 0 => {
                    SparseBacking::Raw(chunk_data)
                }
                (0xcac2, 4, size) if size != 0 => {
                    SparseBacking::Fill(read_at(&mut file, chunk_data).map_err(|e| e.to_string())?)
                }
                (0xcac3, 0, size) if size != 0 => SparseBacking::Hole,
                (0xcac4, 4, 0) => {
                    let checksum = u32::from_le_bytes(
                        read_at(&mut file, chunk_data).map_err(|e| e.to_string())?,
                    );
                    checks.push((logical, checksum));
                    physical = next;
                    continue;
                }
                _ => return Err("Invalid or unsupported Android sparse chunk.".into()),
            };
            chunks.push(SparseChunk {
                start: logical,
                end,
                backing,
            });
            logical = end;
            physical = next;
        }
        if logical != expected_length || physical != length {
            return Err("Android sparse image length disagrees with its chunks.".into());
        }
        let checksum = le32(&header, 24);
        if checksum != 0 {
            checks.push((logical, checksum));
        }
        if !checks.is_empty() {
            verify_sparse_crc(&mut file, &chunks, &checks)?;
        }
        Ok(Self {
            file,
            length: logical,
            chunks: Some(chunks),
        })
    }

    fn read(&mut self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let end = at
            .checked_add(buffer.len() as u64)
            .filter(|&end| end <= self.length)
            .ok_or_else(|| io::Error::other("Android image read exceeds logical image."))?;
        let Some(chunks) = &self.chunks else {
            self.file.seek(SeekFrom::Start(at))?;
            return self.file.read_exact(buffer);
        };
        let mut position = at;
        let mut consumed = 0;
        let start = chunks.partition_point(|chunk| chunk.end <= at);
        for chunk in chunks[start..].iter().take_while(|chunk| chunk.start < end) {
            let length = (end.min(chunk.end) - position) as usize;
            let output = &mut buffer[consumed..consumed + length];
            match chunk.backing {
                SparseBacking::Raw(offset) => {
                    self.file
                        .seek(SeekFrom::Start(offset + position - chunk.start))?;
                    self.file.read_exact(output)?;
                }
                SparseBacking::Fill(fill) => {
                    for (index, byte) in output.iter_mut().enumerate() {
                        *byte = fill[((position - chunk.start) as usize + index) & 3];
                    }
                }
                SparseBacking::Hole => {
                    return Err(io::Error::other(
                        "Selected extent intersects unspecified Android sparse blocks.",
                    ));
                }
            }
            position += length as u64;
            consumed += length;
        }
        if consumed != buffer.len() {
            return Err(io::Error::other(
                "Sparse chunks do not cover the selected extent.",
            ));
        }
        Ok(())
    }
}

fn verify_sparse_crc(
    file: &mut File,
    chunks: &[SparseChunk],
    checks: &[(u64, u32)],
) -> Result<(), String> {
    let mut crc = crc32fast::Hasher::new();
    let mut checks = checks.iter().peekable();
    let mut position = 0;
    let mut bytes = [0; 32 * 1024];
    let verify = |actual: u32, expected: u32| {
        if expected != actual {
            Err("Android sparse image CRC-32 mismatch.".to_owned())
        } else {
            Ok(())
        }
    };
    for chunk in chunks {
        while let Some(&(_, expected)) = checks.next_if(|&&(at, _)| at == position) {
            verify(crc.clone().finalize(), expected)?;
        }
        let mut remaining = chunk.end - chunk.start;
        match chunk.backing {
            SparseBacking::Raw(offset) => {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| e.to_string())?;
                while remaining != 0 {
                    let n = remaining.min(bytes.len() as u64) as usize;
                    file.read_exact(&mut bytes[..n])
                        .map_err(|e| e.to_string())?;
                    crc.update(&bytes[..n]);
                    remaining -= n as u64;
                }
            }
            SparseBacking::Fill(fill) => append_crc_pattern(&mut crc, fill, remaining),
            // The sparse checksum convention contributes zeros for holes.
            SparseBacking::Hole => append_crc_pattern(&mut crc, [0; 4], remaining),
        }
        position = chunk.end;
    }
    let actual = crc.finalize();
    for &(at, expected) in checks {
        if at != position {
            return Err("Invalid Android sparse CRC checkpoint.".into());
        }
        verify(actual, expected)?;
    }
    Ok(())
}

fn append_crc_pattern(out: &mut crc32fast::Hasher, pattern: [u8; 4], bytes: u64) {
    let mut remaining = bytes / 4;
    let mut unit = crc32fast::Hasher::new();
    unit.update(&pattern);
    while remaining != 0 {
        if remaining & 1 != 0 {
            out.combine(&unit);
        }
        remaining >>= 1;
        if remaining != 0 {
            unit.combine(&unit.clone());
        }
    }
    out.update(&pattern[..(bytes % 4) as usize]);
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Geometry {
    max_metadata: u64,
    slots: u32,
    block: u32,
}

fn read_geometry(disk: &mut Disk, offset: u64) -> Result<Geometry, String> {
    let mut data = [0; 52];
    disk.read(offset, &mut data).map_err(|e| e.to_string())?;
    if le32(&data, 0) != GEOMETRY_MAGIC || le32(&data, 4) != data.len() as u32 {
        return Err("Invalid liblp geometry header.".into());
    }
    check_digest(&mut data, 8, "geometry")?;
    let geometry = Geometry {
        max_metadata: u64::from(le32(&data, 40)),
        slots: le32(&data, 44),
        block: le32(&data, 48),
    };
    if !(1..=26).contains(&geometry.slots)
        || !(SECTOR..=16 * 1024 * 1024).contains(&geometry.max_metadata)
        || !geometry.max_metadata.is_multiple_of(SECTOR)
        || geometry.block < SECTOR as u32
        || !geometry.block.is_power_of_two()
    {
        return Err("Invalid liblp geometry dimensions.".into());
    }
    Ok(geometry)
}

fn check_digest(data: &mut [u8], offset: usize, name: &str) -> Result<(), String> {
    let expected = hex(&data[offset..offset + 32]);
    data[offset..offset + 32].fill(0);
    if sha256_hex(data) != expected {
        return Err(format!("liblp {name} SHA-256 mismatch."));
    }
    Ok(())
}

impl SuperImage {
    pub fn open(path: &Path, slot: Option<u32>) -> Result<Self, String> {
        let mut disk = Disk::open(path)?;
        let primary = read_geometry(&mut disk, RESERVED);
        let backup = read_geometry(&mut disk, RESERVED + GEOMETRY_SIZE);
        let geometry = match (primary, backup) {
            (Ok(a), Ok(b)) if a != b => {
                return Err("Primary and backup liblp geometry disagree.".into());
            }
            (Ok(geometry), _) | (_, Ok(geometry)) => geometry,
            (Err(primary), Err(backup)) => {
                return Err(format!("No valid liblp geometry. {primary} {backup}"));
            }
        };
        let slot = match slot {
            Some(slot) if slot < geometry.slots => slot,
            Some(_) => return Err("Requested liblp metadata slot does not exist.".into()),
            None if geometry.slots == 1 => 0,
            None => return Err("Select the liblp metadata slot explicitly.".into()),
        };
        let metadata_begin = RESERVED + 2 * GEOMETRY_SIZE;
        let primary = metadata_begin + geometry.max_metadata * u64::from(slot);
        let backup = primary + geometry.max_metadata * u64::from(geometry.slots);
        let data_start = metadata_begin + 2 * geometry.max_metadata * u64::from(geometry.slots);
        let (metadata_offset, metadata_copy, partitions) = match metadata(
            &mut disk, geometry, slot, primary, data_start,
        ) {
            Ok(partitions) => (primary, "primary", partitions),
            Err(primary_error) => match metadata(&mut disk, geometry, slot, backup, data_start) {
                Ok(partitions) => (backup, "backup", partitions),
                Err(backup_error) => {
                    return Err(format!(
                        "No valid liblp metadata for the selected slot. {primary_error} {backup_error}"
                    ));
                }
            },
        };
        let report = SuperReport {
            metadata_slot: slot,
            slot_count: geometry.slots,
            metadata_copy,
            metadata_offset,
            logical_block_size: geometry.block,
            sparse: disk.chunks.is_some(),
            logical_image_size: disk.length,
            partitions,
        };
        Ok(Self { disk, report })
    }

    pub fn extract(&mut self, name: &str, output: &Path) -> Result<SuperExtraction, String> {
        let part = self
            .report
            .partitions
            .iter()
            .find(|part| part.name == name)
            .ok_or("Unknown logical partition.")?;
        if part.attributes & 8 != 0 {
            return Err("Selected logical partition is disabled.".into());
        }
        let directory = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(directory).map_err(|e| e.to_string())?;
        for extent in &part.extents {
            staged
                .as_file_mut()
                .seek(SeekFrom::Start(extent.logical_offset))
                .map_err(|e| e.to_string())?;
            if let Some(offset) = extent.source_offset {
                let mut reader = DiskRange {
                    disk: &mut self.disk,
                    at: offset,
                    remaining: extent.size,
                };
                io::copy(&mut reader, staged.as_file_mut()).map_err(|e| e.to_string())?;
            }
        }
        let file = staged.as_file_mut();
        file.set_len(part.logical_size).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let output_hash = sha256_reader(file).map_err(|e| e.to_string())?;
        self.disk
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let source_hash = sha256_reader(&mut self.disk.file).map_err(|e| e.to_string())?;
        staged
            .persist_noclobber(output)
            .map_err(|e| e.to_string())?;
        Ok(SuperExtraction {
            partition: name.to_owned(),
            metadata_slot: self.report.metadata_slot,
            source_sha256: source_hash,
            output_sha256: output_hash,
            output_size: part.logical_size,
        })
    }

    /// Read a logical partition directly into memory up to `max_bytes`.
    pub fn read_partition_bytes(
        &mut self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let part = self
            .report
            .partitions
            .iter()
            .find(|part| part.name == name)
            .ok_or_else(|| format!("Unknown logical partition '{name}'."))?
            .clone();
        if part.attributes & 8 != 0 {
            return Err("Selected logical partition is disabled.".into());
        }
        let total = usize::try_from(part.logical_size)
            .map_err(|_| "Logical partition size exceeds addressable memory.".to_string())?;
        if total > max_bytes {
            return Err(format!(
                "Logical partition '{name}' ({total} bytes) exceeds safety limit ({max_bytes} bytes)."
            ));
        }
        let mut out = vec![0u8; total];
        for extent in &part.extents {
            let start = usize::try_from(extent.logical_offset)
                .map_err(|_| "Logical extent offset overflow.".to_string())?;
            let len = usize::try_from(extent.size)
                .map_err(|_| "Logical extent size overflow.".to_string())?;
            let end = start
                .checked_add(len)
                .filter(|&e| e <= out.len())
                .ok_or("Logical extent exceeds partition size.")?;
            if let Some(offset) = extent.source_offset {
                let mut reader = DiskRange {
                    disk: &mut self.disk,
                    at: offset,
                    remaining: extent.size,
                };
                io::Read::read_exact(&mut reader, &mut out[start..end])
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(out)
    }
}

struct DiskRange<'a> {
    disk: &'a mut Disk,
    at: u64,
    remaining: u64,
}

impl Read for DiskRange<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = (buffer.len() as u64).min(self.remaining) as usize;
        if length == 0 {
            return Ok(0);
        }
        self.disk.read(self.at, &mut buffer[..length])?;
        self.at += length as u64;
        self.remaining -= length as u64;
        Ok(length)
    }
}

fn metadata(
    disk: &mut Disk,
    geometry: Geometry,
    slot: u32,
    at: u64,
    data_start: u64,
) -> Result<Vec<LogicalPartition>, String> {
    let mut core_header = [0; 128];
    disk.read(at, &mut core_header).map_err(|e| e.to_string())?;
    let minor = le16(&core_header, 6);
    let header_size = u64::from(le32(&core_header, 8));
    let tables_size = u64::from(le32(&core_header, 44));
    let expected_header = if minor >= 2 { 256 } else { 128 };
    if le32(&core_header, 0) != HEADER_MAGIC
        || le16(&core_header, 4) != 10
        || minor > 2
        || header_size != expected_header
        || header_size + tables_size > geometry.max_metadata
    {
        return Err("Unsupported or invalid liblp metadata header.".into());
    }
    let mut header = vec![0; header_size as usize];
    disk.read(at, &mut header).map_err(|e| e.to_string())?;
    check_digest(&mut header, 12, "metadata header")?;
    let mut tables = vec![0; tables_size as usize];
    disk.read(at + header_size, &mut tables)
        .map_err(|e| e.to_string())?;
    if sha256_hex(&tables) != hex(&header[48..80]) {
        return Err("liblp metadata tables SHA-256 mismatch.".into());
    }
    let partitions = table(&header, &tables, 80, 52)?;
    let extents = table(&header, &tables, 92, 24)?;
    let groups = table(&header, &tables, 104, 48)?;
    let devices = table(&header, &tables, 116, 64)?;
    if devices.len() != 1 {
        return Err("Selected liblp metadata requires split block-device inputs.".into());
    }
    let device = devices.first().unwrap();
    let first_sector = le64(device, 0)
        .checked_mul(SECTOR)
        .ok_or("Invalid liblp first logical sector.")?;
    let device_size = le64(device, 16);
    if first_sector < data_start || device_size > disk.length || first_sector > device_size {
        return Err("liblp data region falls outside the supplied image.".into());
    }
    let mut names = BTreeSet::new();
    let mut backing = Vec::new();
    let mut owners = BTreeSet::new();
    let mut out = Vec::new();
    for row in partitions {
        let metadata_name = name(&row[..36])?;
        let attrs = le32(row, 36);
        let name = if attrs & 2 != 0 {
            format!(
                "{}_{suffix}",
                metadata_name,
                suffix = char::from(b'a' + slot as u8)
            )
        } else {
            metadata_name.clone()
        };
        if !names.insert(name.clone()) {
            return Err("Duplicate liblp partition name.".into());
        }
        let first = le32(row, 40) as usize;
        let count = le32(row, 44) as usize;
        let group = groups
            .get(le32(row, 48) as usize)
            .ok_or("Invalid liblp group index.")?;
        let group_name = self::name(&group[..36])?;
        let last = first
            .checked_add(count)
            .ok_or("liblp extent range overflow.")?;
        let rows = extents
            .get(first..last)
            .ok_or("liblp partition extent range is outside its table.")?;
        let mut logical = 0u64;
        let mut mapped = Vec::new();
        for (index, extent) in rows.iter().enumerate() {
            if !owners.insert(first + index) {
                return Err("liblp extent row belongs to multiple partitions.".into());
            }
            let size = le64(extent, 0)
                .checked_mul(SECTOR)
                .filter(|&size| size != 0)
                .ok_or("Invalid liblp extent size.")?;
            let source = le32(extent, 20);
            let value = le64(extent, 12);
            let source_offset = match le32(extent, 8) {
                0 if source == 0 => {
                    let offset = value
                        .checked_mul(SECTOR)
                        .filter(|&offset| offset >= first_sector)
                        .ok_or("liblp extent is before the data region.")?;
                    let end = offset
                        .checked_add(size)
                        .filter(|&end| end <= device_size)
                        .ok_or("liblp extent exceeds the block device.")?;
                    backing.push((offset, end));
                    Some(offset)
                }
                1 if source == 0 && value == 0 => None,
                _ => return Err("Unsupported liblp extent target or block-device index.".into()),
            };
            mapped.push(LogicalExtent {
                logical_offset: logical,
                size,
                source_offset,
            });
            logical = logical
                .checked_add(size)
                .ok_or("liblp logical partition size overflow.")?;
        }
        out.push(LogicalPartition {
            name,
            metadata_name,
            attributes: attrs,
            group: group_name,
            logical_size: logical,
            extents: mapped,
        });
    }
    backing.sort_unstable();
    if backing.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("liblp physical extents overlap within the selected slot.".into());
    }
    Ok(out)
}

fn table<'a>(
    header: &[u8],
    bytes: &'a [u8],
    at: usize,
    stride: usize,
) -> Result<Vec<&'a [u8]>, String> {
    let offset = le32(header, at) as usize;
    let count = le32(header, at + 4) as usize;
    let entry_size = le32(header, at + 8) as usize;
    if entry_size != stride || count > 131_072 {
        return Err("Invalid liblp metadata table dimensions.".into());
    }
    let end = count
        .checked_mul(stride)
        .and_then(|size| offset.checked_add(size))
        .ok_or("liblp table size overflow.")?;
    Ok(bytes
        .get(offset..end)
        .ok_or("liblp metadata table exceeds its input.")?
        .chunks_exact(stride)
        .collect())
}

fn name(bytes: &[u8]) -> Result<String, String> {
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    let data = &bytes[..end];
    if data.is_empty()
        || bytes[end..].iter().any(|&b| b != 0)
        || !data.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err("Invalid liblp name.".into());
    }
    Ok(String::from_utf8(data.to_vec()).expect("ASCII liblp name"))
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
