pub mod android_images;
pub mod automotive;
pub mod decompress;
pub mod embedded_meta;
pub mod erofs;
pub mod extract;
pub mod forensics;
pub mod fs;
pub mod iot;
pub mod iot_proto;
pub mod lzo;
pub mod qnx;
pub mod telecom;

pub use decompress::{Compression, decompress};
pub use embedded_meta::{
    SvdAccess, SvdField, SvdMap, SvdRegister, decompile_dtb_to_dts, parse_cmsis_svd,
};
pub use erofs::{ErofsEntry, ErofsReport, ErofsSuperblock, parse_erofs};
pub use extract::{ExtractionNode, ExtractionTree, extract_recursive};
pub use forensics::{ByteClass, HilbertMap, TriageFinding, chi_square, hilbert_map, triage_bytes};
pub use fs::{
    FsEntry, PartitionEntry, UbifsInfo, parse_android_bootimg, parse_android_sparse,
    parse_cpio_newc, parse_cramfs, parse_erofs_entries, parse_ext, parse_fat, parse_jffs2,
    parse_partitions, parse_qnx_ifs_entries, parse_qnx6fs_entries, parse_romfs, parse_squashfs,
    parse_tar, parse_ubifs_info, parse_uefi_ffs,
};
pub use iot::{UbifsExtractResult, parse_ubifs_detailed};
pub use qnx::{
    Qnx6FsReport, Qnx6SuperblockInfo, QnxFsEntry, QnxIfsReport, QnxImageHeader, QnxStartupHeader,
    parse_qnx_ifs, parse_qnx6fs,
};

use flate2::bufread::GzDecoder;
use memchr::memmem;
use std::{
    io::{self, Read, Write},
    ops::Range,
    path::Path,
    sync::Arc,
};
use zeus_core::arch::{Layout, RawOptions, Section};
pub use zeus_core::mapping::Mapping;
use zeus_formats::binary::{self, Embedded};

const MAX_REGIONS: usize = 512;
const MAX_HEADER_CHECKS: usize = 65_536;
const MAX_EXPANDED_BYTES: u64 = 256 * 1024 * 1024;
const LEGACY_HEADER_SIZE: usize = 64;

pub trait MappingExt {
    fn layout(self, bytes: &[u8], slice: Option<usize>) -> Result<Layout, String>;
}

impl MappingExt for Mapping {
    fn layout(self, bytes: &[u8], slice: Option<usize>) -> Result<Layout, String> {
        let (offset, length, raw) = match self {
            Self::Image => {
                // ESP-IDF bootable images (0xE9 magic) are fully understood by
                // the IoT engine; surface the same segment mapping to the
                // default inspector instead of an empty "Firmware image"
                // placeholder (issue #11). parse_esp32_image validates the
                // header strictly, so non-ESP blobs fall through unchanged.
                if let Ok(layout) = crate::iot::esp32::esp32_auto_image_to_layout(bytes) {
                    return Ok(layout);
                }
                return Ok(Layout::firmware_image(bytes.len()));
            }
            Self::Native { offset, length } => (offset, length, None),
            Self::Raw {
                offset,
                length,
                options,
                ..
            } => (offset, length, Some(options)),
        };
        let end = offset
            .checked_add(length)
            .filter(|&end| length > 0 && end <= bytes.len())
            .ok_or("Enter a nonempty range inside the firmware image.")?;
        let mut layout = binary::parse(&bytes[offset..end], slice, raw)?;
        if let Self::Raw {
            options,
            code_start,
            entry,
            ..
        } = self
        {
            if code_start > entry || entry >= length {
                return Err("The entry point must be inside the mapped code range.".into());
            }
            layout.entry = Some(options.base + entry as u64);
            if code_start != 0 {
                let code = &mut layout.sections[0];
                code.address += code_start as u64;
                code.size -= code_start as u64;
                code.offset = code_start;
                code.file_size -= code_start;
                code.name = "Code bytes".into();
                layout.sections.insert(
                    0,
                    Section {
                        group: "Image".into(),
                        name: "Vectors and data".into(),
                        address: options.base,
                        size: code_start as u64,
                        offset: 0,
                        file_size: code_start,
                        executable: false,
                        writable: false,
                        data: None,
                    },
                );
            }
        }
        layout.slice.start += offset;
        layout.slice.end += offset;
        for item in &mut layout.slices {
            item.range.start += offset;
            item.range.end += offset;
        }
        Ok(layout)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CortexM {
    pub base: u64,
    pub stack: u32,
    pub reset: usize,
    pub code_start: usize,
    pub handlers: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    UBoot,
    Uefi,
    SquashFs,
    DeviceTree,
    Gzip,
    Compressed(&'static str),
    Filesystem(&'static str),
    Executable(Embedded),
    CortexM(CortexM),
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::UBoot => "U-Boot image",
            Self::Uefi => "UEFI firmware volume",
            Self::SquashFs => "SquashFS filesystem",
            Self::DeviceTree => "Flattened device tree",
            Self::Gzip => "gzip stream",
            Self::Compressed(name) => name,
            Self::Filesystem(name) => name,
            Self::Executable(format) => format.label(),
            Self::CortexM(_) => "Cortex-M vector table",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::UBoot => "uimg",
            Self::Uefi => "fv",
            Self::SquashFs => "squashfs",
            Self::DeviceTree => "dtb",
            Self::Gzip | Self::Compressed(_) => "bin",
            Self::Filesystem(_) => "fs",
            Self::Executable(format) => format.extension(),
            Self::CortexM(_) => "bin",
        }
    }

    pub fn evidence(self) -> &'static str {
        match self {
            Self::Gzip | Self::Compressed(_) => "Header match",
            Self::CortexM(_) => "Suggested mapping",
            _ => "Sized region",
        }
    }
}

pub struct Region {
    pub offset: usize,
    pub length: Option<usize>,
    pub kind: Kind,
    pub detail: String,
}

impl Region {
    fn sized(offset: usize, length: usize, kind: Kind, detail: String) -> Self {
        Self {
            offset,
            length: Some(length),
            kind,
            detail,
        }
    }

    pub fn range(&self) -> Option<Range<usize>> {
        Some(self.offset..self.offset + self.length?)
    }

    pub fn sized_range(&self) -> Option<Range<usize>> {
        if matches!(self.kind, Kind::CortexM(_)) {
            return None;
        }
        self.range()
    }

    pub fn code_mapping(&self) -> Option<Mapping> {
        let range = self.range()?;
        match self.kind {
            Kind::Executable(_) => Some(Mapping::Native {
                offset: range.start,
                length: range.len(),
            }),
            Kind::CortexM(hint) => Some(Mapping::Raw {
                offset: range.start,
                length: range.len(),
                options: RawOptions {
                    architecture: binary::Architecture::Thumb,
                    base: hint.base,
                    endian: None,
                },
                code_start: hint.code_start,
                entry: hint.reset,
            }),
            _ => None,
        }
    }
}

pub struct Report {
    pub regions: Vec<Region>,
    pub scanned_bytes: usize,
    pub sized_bytes: usize,
    pub entropy_window: usize,
    pub entropy: Vec<f32>,
    pub limited: bool,
}

impl Report {
    pub fn scan(bytes: &[u8]) -> Self {
        let mut regions = Vec::new();
        let mut limited = false;
        type Probe = fn(&[u8], usize) -> Option<Region>;
        let probes: [(&[u8], Probe); 20] = [
            (b"\x27\x05\x19\x56", uboot),
            (b"_FVH", uefi),
            (b"hsqs", squashfs),
            (b"\xd0\x0d\xfe\xed", device_tree),
            (b"\x1f\x8b\x08", gzip),
            (b"\xfd\x37\x7a\x58\x5a\x00", xz_stream),
            (b"\x28\xb5\x2f\xfd", zstd_stream),
            (b"BZh", bzip2_stream),
            (b"\x04\x22\x4d\x18", lz4_stream),
            (b"070701", cpio_newc_region),
            (b"-rom1fs-", romfs_region),
            (b"ANDROID!", android_boot_region),
            (b"\x3a\xff\x26\xed", android_sparse_region),
            (b"\x45\x3d\xcd\x28", cramfs_region),
            (b"\x85\x19\x01\xe0", jffs2_region),
            (b"UBI#", ubi_region),
            (b"\xeb\x7e\xff\x00", qnx_ifs_region),
            (b"imagefs\0", qnx_imagefs_region),
            (b"\x22\x11\x19\x68", qnx6fs_region),
            (b"\xe2\xe1\xf5\xe0", erofs_region),
        ];
        for (signature, probe) in probes {
            limited |= collect_matches(bytes, signature, &mut regions, probe);
        }
        for (signature, format) in Embedded::SIGNATURES {
            limited |= collect_matches(bytes, signature, &mut regions, |bytes, offset| {
                let length = binary::embedded_extent(&bytes[offset..], format)?;
                Some(Region::sized(
                    offset,
                    length,
                    Kind::Executable(format),
                    "File range calculated from the executable’s headers and file-backed data."
                        .into(),
                ))
            });
        }
        let mut hints: Vec<_> = regions
            .iter()
            .filter(|region| matches!(region.kind, Kind::UBoot) && bytes[region.offset + 31] == 0)
            .filter_map(|region| {
                cortex_m(
                    bytes,
                    region.offset + LEGACY_HEADER_SIZE..region.range()?.end,
                )
            })
            .collect();
        if let Some(hint) = cortex_m(bytes, 0..bytes.len()) {
            hints.push(hint);
        }
        regions.extend(hints);
        regions.sort_by_key(|region| (region.offset, region.length));
        limited |= regions.len() > MAX_REGIONS;
        regions.truncate(MAX_REGIONS);

        let mut last_end = 0;
        let mut sized_bytes = 0;
        for range in regions.iter().filter_map(Region::sized_range) {
            sized_bytes += range.end.saturating_sub(range.start.max(last_end));
            last_end = last_end.max(range.end);
        }
        let entropy_window = bytes.len().div_ceil(1024).max(512).next_power_of_two();
        let entropy = bytes.chunks(entropy_window).map(shannon_entropy).collect();
        Self {
            regions,
            scanned_bytes: bytes.len(),
            sized_bytes,
            entropy_window,
            entropy,
            limited,
        }
    }

    pub fn region_at(&self, offset: usize) -> Option<usize> {
        self.regions
            .iter()
            .enumerate()
            .filter(|(_, region)| {
                region.offset == offset
                    || region
                        .sized_range()
                        .is_some_and(|range| range.contains(&offset))
            })
            .min_by_key(|(_, region)| (region.offset != offset, region.length.unwrap_or(0)))
            .map(|(index, _)| index)
    }

    pub fn gzip_source(&self, start: usize) -> Range<usize> {
        let end = self
            .regions
            .iter()
            .filter_map(Region::sized_range)
            .filter(|range| range.start < start && range.contains(&start))
            .map(|range| range.end)
            .min()
            .unwrap_or(self.scanned_bytes);
        start..end
    }
}

fn collect_matches(
    bytes: &[u8],
    signature: &[u8],
    regions: &mut Vec<Region>,
    probe: impl Fn(&[u8], usize) -> Option<Region>,
) -> bool {
    let mut count = 0;
    for (index, offset) in memmem::find_iter(bytes, signature).enumerate() {
        if index == MAX_HEADER_CHECKS || count == MAX_REGIONS {
            return true;
        }
        if let Some(region) = probe(bytes, offset) {
            regions.push(region);
            count += 1;
        }
    }
    false
}

fn be32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn uboot(bytes: &[u8], offset: usize) -> Option<Region> {
    let mut header: [u8; LEGACY_HEADER_SIZE] = bytes
        .get(offset..offset + LEGACY_HEADER_SIZE)?
        .try_into()
        .ok()?;
    let expected = be32(&header, 4)?;
    header[4..8].fill(0);
    let length = (be32(&header, 12)? as usize).checked_add(LEGACY_HEADER_SIZE)?;
    if length == LEGACY_HEADER_SIZE
        || crc32fast::hash(&header) != expected
        || length > bytes.len() - offset
    {
        return None;
    }
    let name: String = header[32..]
        .iter()
        .copied()
        .take_while(|&byte| byte != 0)
        .map(|byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                char::from(byte)
            } else {
                '�'
            }
        })
        .collect();
    let details = format!(
        "Header checksum matches. Load address 0x{:08X}, entry 0x{:08X}.",
        be32(&header, 16)?,
        be32(&header, 20)?,
    );
    Some(Region::sized(
        offset,
        length,
        Kind::UBoot,
        if name.is_empty() {
            details
        } else {
            format!("{name}\n{details}")
        },
    ))
}

fn uefi(bytes: &[u8], signature: usize) -> Option<Region> {
    let offset = signature.checked_sub(40)?;
    let remaining = &bytes[offset..];
    let length = usize::try_from(le64(remaining, 32)?).ok()?;
    let header_size = usize::from(le16(remaining, 48)?);
    if !(64..=4096).contains(&header_size)
        || header_size % 2 != 0
        || length < header_size
        || length > remaining.len()
        || remaining[55] != 2
    {
        return None;
    }
    let checksum = remaining[..header_size]
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0_u16, |sum, pair| {
            sum.wrapping_add(u16::from_le_bytes(*pair))
        });
    if checksum != 0 {
        return None;
    }
    let mut block_bytes = 0_u64;
    for record in remaining[56..header_size].as_chunks::<8>().0 {
        let count = u64::from(le32(record, 0)?);
        let size = u64::from(le32(record, 4)?);
        if (count, size) == (0, 0) {
            return (block_bytes == length as u64).then(|| {
                Region::sized(
                    offset,
                    length,
                    Kind::Uefi,
                    "Volume header checksum and block map match.".into(),
                )
            });
        }
        if count == 0 || size == 0 {
            return None;
        }
        block_bytes = block_bytes.checked_add(count * size)?;
    }
    None
}

fn squashfs(bytes: &[u8], offset: usize) -> Option<Region> {
    let header = bytes.get(offset..offset + 96)?;
    let length = usize::try_from(le64(header, 40)?).ok()?;
    let log = le16(header, 22)?;
    if le16(header, 28)? != 4
        || le16(header, 30)? != 0
        || !(12..=20).contains(&log)
        || le32(header, 12)? != 1_u32 << log
        || !(96..=bytes.len() - offset).contains(&length)
        || !(96..length as u64).contains(&le64(header, 64)?)
        || !(96..length as u64).contains(&le64(header, 72)?)
        || le32(header, 4)? == 0
    {
        return None;
    }
    let compression = match le16(header, 20)? {
        1 => "zlib",
        2 => "LZMA",
        3 => "LZO",
        4 => "XZ",
        5 => "LZ4",
        6 => "Zstandard",
        _ => return None,
    };
    Some(Region::sized(
        offset,
        length,
        Kind::SquashFs,
        format!(
            "Version 4.0, {} inodes, {compression} compression.",
            le32(header, 4)?
        ),
    ))
}

fn device_tree(bytes: &[u8], offset: usize) -> Option<Region> {
    let remaining = bytes.get(offset..)?;
    let length = be32(remaining, 4)? as usize;
    let structure = be32(remaining, 8)? as usize;
    let strings = be32(remaining, 12)? as usize;
    let reservations = be32(remaining, 16)? as usize;
    let version = be32(remaining, 20)?;
    let structure_length = be32(remaining, 36)? as usize;
    let strings_length = be32(remaining, 32)? as usize;
    if version < 17
        || be32(remaining, 24)? > 17
        || length > remaining.len()
        || reservations < 40
        || !reservations.is_multiple_of(8)
        || reservations.checked_add(16)? > structure
        || !structure.is_multiple_of(4)
        || structure_length < 12
        || structure.checked_add(structure_length)? > strings
        || strings.checked_add(strings_length)? > length
        || be32(remaining, structure)? != 1
    {
        return None;
    }
    Some(Region::sized(
        offset,
        length,
        Kind::DeviceTree,
        format!(
            "Version {version} hardware description. The structure and string tables fit in its declared range."
        ),
    ))
}

fn gzip(bytes: &[u8], offset: usize) -> Option<Region> {
    let header = bytes.get(offset..offset + 18)?;
    (header[3] & 0xe0 == 0).then(|| Region {
        offset,
        length: None,
        kind: Kind::Gzip,
        detail: "Expand the first member to verify its checksum and save its decompressed bytes."
            .into(),
    })
}

fn cortex_m(bytes: &[u8], range: Range<usize>) -> Option<Region> {
    let image = bytes.get(range.clone())?;
    let vectors = image.get(..64)?;
    let stack = le32(vectors, 0)?;
    let reset = le32(vectors, 4)?;
    if !(0x2000_0000..=0x4000_0000).contains(&stack) || !stack.is_multiple_of(8) || reset & 1 == 0 {
        return None;
    }
    let base: u64 = [0x0800_0000, 0x1000_0000, 0x6000_0000, 0]
        .into_iter()
        .find(|&base| {
            u64::from(reset & !1)
                .checked_sub(base)
                .is_some_and(|offset| (64..image.len() as u64).contains(&offset))
        })?;
    let reset = (u64::from(reset & !1) - base) as usize;
    let mut code_start = reset;
    let mut handlers = 1;
    for vector in vectors[8..].as_chunks::<4>().0 {
        let address = le32(vector, 0)?;
        if matches!(address, 0 | u32::MAX) {
            continue;
        }
        let offset = usize::try_from(u64::from(address & !1).checked_sub(base)?).ok()?;
        if address & 1 == 0 || !(64..image.len()).contains(&offset) {
            return None;
        }
        handlers += 1;
        code_start = code_start.min(offset);
    }
    if handlers < 3 {
        return None;
    }
    Some(Region::sized(
        range.start,
        range.len(),
        Kind::CortexM(CortexM {
            base,
            stack,
            reset,
            code_start,
            handlers,
        }),
        "The initial stack pointer and in-range Thumb handlers suggest a Cortex-M image.".into(),
    ))
}

fn xz_stream(bytes: &[u8], offset: usize) -> Option<Region> {
    if bytes.len() - offset < 12 {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Compressed("XZ stream"),
        detail: "Validated XZ magic header; use recursive extraction to unpack.".into(),
    })
}

fn zstd_stream(bytes: &[u8], offset: usize) -> Option<Region> {
    if bytes.len() - offset < 8 {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Compressed("Zstandard stream"),
        detail: "Zstandard frame header; use recursive extraction to unpack.".into(),
    })
}

fn bzip2_stream(bytes: &[u8], offset: usize) -> Option<Region> {
    let block = *bytes.get(offset + 3)?;
    if !(b'1'..=b'9').contains(&block)
        || bytes.get(offset + 4..offset + 10) != Some(b"\x31\x41\x59\x26\x53\x59")
    {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Compressed("BZip2 stream"),
        detail: format!(
            "BZip2 block size level {} with validated Pi sync magic.",
            char::from(block)
        ),
    })
}

fn lz4_stream(bytes: &[u8], offset: usize) -> Option<Region> {
    if bytes.len() - offset < 7 {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Compressed("LZ4 frame"),
        detail: "LZ4 frame header; use recursive extraction to unpack.".into(),
    })
}

fn cpio_newc_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let hdr = bytes.get(offset..offset + 110)?;
    if !hdr[6..110].iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Beyond the all-hex header, require a self-consistent entry: positive
    // file size and name size, and a printable name at offset 110. Scattered
    // magic inside compressed or random data almost never satisfies these.
    let field = |range: std::ops::Range<usize>| -> Option<u32> {
        u32::from_str_radix(std::str::from_utf8(hdr.get(range)?).ok()?, 16).ok()
    };
    let file_size = field(54..62)?;
    let name_size = field(94..102)?;
    if !(1..1024).contains(&name_size) {
        return None;
    }
    let name_off = offset + 110 + usize::try_from(file_size).ok()?.saturating_add(4) / 4 * 4;
    let name_end = name_off.checked_add(usize::try_from(name_size).ok()?)?;
    let name = bytes.get(name_off..name_end.min(bytes.len()))?;
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Filesystem("CPIO newc archive"),
        detail: "Validated SVR4 newc CPIO header (initramfs / firmware rootfs).".into(),
    })
}

fn romfs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let full_size = be32(bytes, offset + 8)? as usize;
    if full_size < 32 || full_size > bytes.len() - offset {
        return None;
    }
    Some(Region::sized(
        offset,
        full_size,
        Kind::Filesystem("RomFS filesystem"),
        format!("RomFS image ({full_size} bytes)."),
    ))
}

fn android_boot_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let kernel_size = le32(bytes, offset + 8)? as usize;
    let page_size = le32(bytes, offset + 36)? as usize;
    if kernel_size == 0 || !page_size.is_power_of_two() || !(2048..=65536).contains(&page_size) {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Filesystem("Android boot image"),
        detail: format!("Android boot header (kernel {kernel_size} bytes, page size {page_size})."),
    })
}

fn android_sparse_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let major = le16(bytes, offset + 4)?;
    let hdr_sz = le16(bytes, offset + 8)?;
    let blk_sz = le32(bytes, offset + 12)?;
    if major != 1 || hdr_sz < 28 || blk_sz == 0 || !blk_sz.is_multiple_of(512) {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Filesystem("Android sparse image"),
        detail: format!("Android sparse v{major} image (block size {blk_sz} bytes)."),
    })
}

fn cramfs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    if bytes.get(offset + 16..offset + 32) != Some(b"Compressed ROMFS") {
        return None;
    }
    let size = le32(bytes, offset + 4)? as usize;
    let length = (size >= 76 && size <= bytes.len() - offset).then_some(size);
    Some(Region {
        offset,
        length,
        kind: Kind::Filesystem("CramFS filesystem"),
        detail: "CramFS Compressed ROMFS superblock.".into(),
    })
}

fn jffs2_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let totlen = le32(bytes, offset + 4)? as usize;
    if totlen < 40 || totlen > bytes.len() - offset {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Filesystem("JFFS2 filesystem"),
        detail: "JFFS2 flash filesystem node header.".into(),
    })
}

fn ubi_region(bytes: &[u8], offset: usize) -> Option<Region> {
    if bytes.len() - offset < 24 || bytes[offset + 4] != 1 {
        return None;
    }
    Some(Region {
        offset,
        length: None,
        kind: Kind::Filesystem("UBI / UBIFS volume"),
        detail: "UBI erase-counter (EC) header.".into(),
    })
}

fn qnx_ifs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let hdr = bytes.get(offset..offset + 0x34)?;
    let stored = le32(hdr, 36)? as usize;
    let startup_sz = le32(hdr, 32)? as usize;
    if startup_sz < 0x34 || startup_sz > bytes.len() - offset {
        return None;
    }
    let length = (stored > startup_sz && stored <= bytes.len() - offset).then_some(stored);
    Some(Region {
        offset,
        length,
        kind: Kind::Filesystem("QNX IFS image"),
        detail: "QNX Neutrino Image File System (startup_header).".into(),
    })
}

fn qnx_imagefs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    let hdr = bytes.get(offset..offset + 0x34)?;
    let img_sz = le32(hdr, 12)? as usize;
    if img_sz < 0x38 || img_sz > bytes.len() - offset {
        return None;
    }
    Some(Region::sized(
        offset,
        img_sz,
        Kind::Filesystem("QNX IFS image"),
        format!("QNX Neutrino uncompressed imagefs ({img_sz} bytes)."),
    ))
}

fn qnx6fs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    if offset < 0x2000 && offset != 0 {
        return None;
    }
    let start = offset.saturating_sub(0x2000);
    let sb = bytes.get(offset..offset + 512)?;
    let block_size = le32(sb, 0x30)?;
    if !block_size.is_power_of_two() || !(512..=65536).contains(&block_size) {
        return None;
    }
    Some(Region {
        offset: start,
        length: None,
        kind: Kind::Filesystem("QNX6FS filesystem"),
        detail: format!("QNX6 Power-Safe filesystem superblock (block size {block_size})."),
    })
}

fn erofs_region(bytes: &[u8], offset: usize) -> Option<Region> {
    if offset < 1024 {
        return None;
    }
    let start = offset - 1024;
    let sb = bytes.get(offset..offset + 128)?;
    let blkszbits = sb[12];
    if !(9..=16).contains(&blkszbits) {
        return None;
    }
    let block_size = 1usize << blkszbits;
    let blocks = le32(sb, 36)? as usize;
    let total = blocks.checked_mul(block_size)?;
    let length = (total > 1024 && total <= bytes.len() - start).then_some(total);
    Some(Region {
        offset: start,
        length,
        kind: Kind::Filesystem("EROFS filesystem"),
        detail: format!("Android/Linux EROFS filesystem (block size {block_size})."),
    })
}

pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let total = bytes.len() as f32;
    counts
        .into_iter()
        .filter(|&count| count != 0)
        .map(|count| {
            let probability = count as f32 / total;
            -probability * probability.log2()
        })
        .sum()
}

pub fn export(path: &Path, bytes: &[u8], expand: bool) -> Result<u64, String> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .map_err(|error| format!("Could not create the export. {error}"))?;
    let size = if expand {
        let mut gzip = GzDecoder::new(bytes).take(MAX_EXPANDED_BYTES + 1);
        let size = io::copy(&mut gzip, file.as_file_mut())
            .map_err(|error| format!("The gzip member could not be expanded. {error}"))?;
        if size > MAX_EXPANDED_BYTES {
            return Err("The expanded gzip member exceeds 256 MiB.".into());
        }
        size
    } else {
        file.write_all(bytes)
            .map_err(|error| format!("Could not write the export. {error}"))?;
        bytes.len() as u64
    };
    file.as_file()
        .sync_all()
        .map_err(|error| format!("Could not finish the export. {error}"))?;
    file.persist_noclobber(path)
        .map_err(|error| format!("Could not save the export. {error}"))?;
    Ok(size)
}

pub fn sample(executable: &[u8]) -> Result<Arc<[u8]>, String> {
    let mut image = vec![0xff; 0x1_0000];
    let payload = 0x2000;
    let payload_end = payload + 0x4000;
    image[payload..payload_end].fill(0);
    for (index, value) in [0x20004000_u32, 0x08000081, 0x08000091, 0x08000091]
        .into_iter()
        .enumerate()
    {
        image[payload + index * 4..payload + index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    image[payload + 0x80..payload + 0x86].copy_from_slice(&[0x01, 0x20, 0x02, 0x30, 0x70, 0x47]);
    image[payload + 0x90..payload + 0x92].copy_from_slice(&[0xfe, 0xe7]);
    let metadata =
        b"Zeus firmware sample\0Environmental sensor controller\0Sample interval 500 ms\0";
    image[payload + 0x100..payload + 0x100 + metadata.len()].copy_from_slice(metadata);

    let data_crc = crc32fast::hash(&image[payload..payload_end]);
    let header = &mut image[payload - LEGACY_HEADER_SIZE..payload];
    header.fill(0);
    header[..4].copy_from_slice(b"\x27\x05\x19\x56");
    header[12..16].copy_from_slice(&0x4000_u32.to_be_bytes());
    header[16..20].copy_from_slice(&0x08000000_u32.to_be_bytes());
    header[20..24].copy_from_slice(&0x08000081_u32.to_be_bytes());
    header[24..28].copy_from_slice(&data_crc.to_be_bytes());
    header[28..31].copy_from_slice(&[5, 2, 5]);
    header[32..49].copy_from_slice(b"Sensor controller");
    let crc = crc32fast::hash(header);
    header[4..8].copy_from_slice(&crc.to_be_bytes());

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(metadata)
        .map_err(|error| error.to_string())?;
    let compressed = gzip.finish().map_err(|error| error.to_string())?;
    image[0x8000..0x8000 + compressed.len()].copy_from_slice(&compressed);
    image.extend_from_slice(executable);
    Ok(image.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_volume_filesystem_and_device_tree_header_ranges() {
        fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
            bytes[offset..offset + value.len()].copy_from_slice(value);
        }

        let mut image = [0_u8; 1024];
        let volume = &mut image[..512];
        put(volume, 32, &512_u64.to_le_bytes());
        put(volume, 40, b"_FVH");
        put(volume, 48, &72_u16.to_le_bytes());
        volume[55] = 2;
        put(volume, 56, &1_u32.to_le_bytes());
        put(volume, 60, &512_u32.to_le_bytes());
        let checksum = volume[..72]
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0_u16, |sum, pair| {
                sum.wrapping_sub(u16::from_le_bytes(*pair))
            });
        put(volume, 50, &checksum.to_le_bytes());

        let filesystem = &mut image[512..768];
        put(filesystem, 0, b"hsqs");
        put(filesystem, 4, &1_u32.to_le_bytes());
        put(filesystem, 12, &4096_u32.to_le_bytes());
        put(filesystem, 20, &1_u16.to_le_bytes());
        put(filesystem, 22, &12_u16.to_le_bytes());
        put(filesystem, 28, &4_u16.to_le_bytes());
        put(filesystem, 40, &256_u64.to_le_bytes());
        put(filesystem, 64, &100_u64.to_le_bytes());
        put(filesystem, 72, &120_u64.to_le_bytes());

        let tree = &mut image[768..840];
        for (offset, value) in [
            (0, 0xd00d_feed_u32),
            (4, 72),
            (8, 56),
            (12, 72),
            (16, 40),
            (20, 17),
            (24, 16),
            (36, 16),
            (56, 1),
            (64, 2),
            (68, 9),
        ] {
            put(tree, offset, &value.to_be_bytes());
        }

        let report = Report::scan(&image);
        assert_eq!(report.regions.len(), 3);
        assert!(matches!(report.regions[0].kind, Kind::Uefi));
        assert!(matches!(report.regions[1].kind, Kind::SquashFs));
        assert!(matches!(report.regions[2].kind, Kind::DeviceTree));
        assert_eq!(report.sized_bytes, 840);

        image[50] ^= 1;
        put(&mut image, 512 + 64, &512_u64.to_le_bytes());
        put(&mut image, 768 + 12, &1024_u32.to_be_bytes());
        assert!(Report::scan(&image).regions.is_empty());
    }

    #[test]
    fn detects_regions_and_ignores_a_damaged_boot_header() {
        let bytes = sample(include_bytes!("../../../demo/signal-survey")).unwrap();
        let report = Report::scan(&bytes);
        assert_eq!(report.regions.len(), 4);
        assert_eq!(report.regions[0].sized_range(), Some(0x1fc0..0x6000));
        let Kind::CortexM(hint) = report.regions[1].kind else {
            panic!("Expected a Cortex-M mapping hint")
        };
        assert_eq!(hint.base, 0x0800_0000);
        assert_eq!(hint.reset, 0x80);
        assert_eq!(report.regions[2].offset, 0x8000);
        assert!(report.regions[2].sized_range().is_none());
        assert_eq!(report.regions[3].sized_range(), Some(0x10000..bytes.len()));
        assert_eq!(report.sized_bytes, bytes.len() - 0x10000 + 0x4040);
        assert_eq!(report.entropy[0], 0.0);
        assert!(
            report
                .entropy
                .iter()
                .all(|value| (0.0..=8.000_01).contains(value))
        );

        let mut damaged = bytes.to_vec();
        damaged[0x1fc4] ^= 1;
        let report = Report::scan(&damaged);
        assert_eq!(report.regions.len(), 2);
    }

    #[test]
    fn exports_exact_bytes_and_validates_gzip_before_publishing() {
        let bytes = sample(&[]).unwrap();
        let report = Report::scan(&bytes);
        let temp = tempfile::tempdir().unwrap();
        let region = report.regions[0].sized_range().unwrap();
        let output = temp.path().join("region.uimg");
        export(&output, &bytes[region.clone()], false).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), bytes[region]);
        assert!(export(&output, b"different bytes", false).is_err());

        let compressed = &bytes[report.gzip_source(0x8000)];
        let expanded = temp.path().join("metadata.bin");
        let metadata =
            b"Zeus firmware sample\0Environmental sensor controller\0Sample interval 500 ms\0";
        assert_eq!(
            export(&expanded, compressed, true).unwrap(),
            metadata.len() as u64
        );
        assert_eq!(std::fs::read(&expanded).unwrap(), metadata);

        let mut malformed = compressed.to_vec();
        malformed[11] ^= 0xff;
        let rejected = temp.path().join("rejected.bin");
        assert!(export(&rejected, &malformed, true).is_err());
        assert!(!rejected.exists());
    }
}
