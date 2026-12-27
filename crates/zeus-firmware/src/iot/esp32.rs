#![forbid(unsafe_code)]

//! Pure-Rust ESP32 / ESP32-S2 / ESP32-S3 / ESP32-C2 / ESP32-C3 / ESP32-C6 / ESP32-H2
//! firmware parser: `esp_image_header_t`, `esp_app_desc_t`, partition tables,
//! Non-Volatile Storage (NVS) key-value inspection, OTA partition diffing, and
//! HoZ `Layout` mapping for Xtensa LX6/LX7 and RISC-V RV32IMC disassembly.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::arch::{Architecture, Endian, Layout, Section};
use zeus_core::sha256_hex;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32Segment {
    pub index: usize,
    pub load_addr: u32,
    pub size: u32,
    pub file_offset: usize,
    pub executable: bool,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32AppDesc {
    pub version: String,
    pub project_name: String,
    pub compile_time: String,
    pub compile_date: String,
    pub idf_ver: String,
    pub app_elf_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32ImageInfo {
    pub offset: usize,
    pub chip_id: u16,
    pub chip_name: String,
    pub architecture: String,
    pub spi_mode: u8,
    pub spi_speed_mhz: String,
    pub flash_size: String,
    pub entry_addr: u32,
    pub segment_count: u8,
    pub hash_appended: bool,
    pub checksum_valid: bool,
    pub sha256_valid: Option<bool>,
    pub total_size: usize,
    pub segments: Vec<Esp32Segment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_desc: Option<Esp32AppDesc>,
    /// ZIP member path when the image was found inside an archive during
    /// descent; `None` when discovered in a raw image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32PartitionEntry {
    pub name: String,
    pub part_type: u8,
    pub part_type_name: String,
    pub subtype: u8,
    pub subtype_name: String,
    pub offset: u32,
    pub size: u32,
    pub flags: u32,
    /// `true` when `offset + size` lies within the analysed image. A genuine table may
    /// describe a larger flash than the file present (e.g. an app-only OTA image), in
    /// which case the entry is kept but flagged so callers can distinguish declared
    /// layout from data actually present in the image.
    #[serde(default)]
    pub fits_in_file: bool,
    /// ZIP member path when the entry was found inside an archive during
    /// descent; `None` when discovered in a raw image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32NvsEntry {
    pub namespace: String,
    pub namespace_id: u8,
    pub key: String,
    pub item_type: String,
    pub value: String,
    pub page_seq: u32,
    /// ZIP member path when the entry was found inside an archive during
    /// descent; `None` when discovered in a raw image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32OtaSegmentDiff {
    pub load_addr: u32,
    pub status: String,
    pub size_a: Option<u32>,
    pub size_b: Option<u32>,
    pub sha256_a: Option<String>,
    pub sha256_b: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Esp32OtaDiff {
    pub chip_a: String,
    pub chip_b: String,
    pub app_desc_a: Option<Esp32AppDesc>,
    pub app_desc_b: Option<Esp32AppDesc>,
    pub changed_segments: usize,
    pub unchanged_segments: usize,
    pub segments: Vec<Esp32OtaSegmentDiff>,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn ascii_z(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_owned()
}

fn hex_slice(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &byte in b {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

pub fn chip_name_and_arch(chip_id: u16) -> (&'static str, Architecture) {
    match chip_id {
        0x0000 => ("ESP32 (Xtensa LX6)", Architecture::Xtensa),
        0x0002 => ("ESP32-S2 (Xtensa LX7)", Architecture::Xtensa),
        0x0005 => ("ESP32-C3 (RISC-V RV32IMC)", Architecture::RiscV32),
        0x0009 => ("ESP32-S3 (Xtensa LX7)", Architecture::Xtensa),
        0x000C => ("ESP32-C2 (RISC-V)", Architecture::RiscV32),
        0x000D => ("ESP32-C6 (RISC-V)", Architecture::RiscV32),
        0x0010 => ("ESP32-H2 (RISC-V)", Architecture::RiscV32),
        0x0012 => ("ESP32-P4 (RISC-V)", Architecture::RiscV32),
        _ => ("ESP32-Unknown", Architecture::Xtensa),
    }
}

pub fn is_esp_drom_addr(chip_id: u16, addr: u32) -> bool {
    match chip_id {
        0x0000 | 0x0002 => (0x3F00_0000..0x3F80_0000).contains(&addr),
        0x0005 | 0x0009 | 0x000C | 0x000D | 0x0010 | 0x0012 => {
            (0x3C00_0000..0x3E00_0000).contains(&addr)
        }
        _ => {
            (0x3C00_0000..0x3E00_0000).contains(&addr) || (0x3F00_0000..0x3F80_0000).contains(&addr)
        }
    }
}

pub fn segment_region_name(chip_id: u16, addr: u32, executable: bool) -> &'static str {
    if executable {
        let is_irom = if matches!(chip_id, 0x0005 | 0x0009 | 0x000C | 0x000D | 0x0010 | 0x0012) {
            addr >= 0x4200_0000
        } else {
            addr >= 0x400D_0000
        };
        if is_irom {
            "irom"
        } else if (0x400C_0000..0x400C_2000).contains(&addr)
            || (0x5000_0000..0x5001_0000).contains(&addr)
            || (0x600F_E000..0x6010_0000).contains(&addr)
        {
            "rtc"
        } else {
            "iram"
        }
    } else if is_esp_drom_addr(chip_id, addr) {
        "drom"
    } else if (0x5000_0000..0x5001_0000).contains(&addr)
        || (0x600F_E000..0x6010_0000).contains(&addr)
    {
        "rtc"
    } else if (0x3F80_0000..0x4000_0000).contains(&addr) {
        "dram"
    } else {
        "seg"
    }
}

fn is_esp_exec_addr(chip_id: u16, addr: u32) -> bool {
    match chip_id {
        // ESP32 / S2: IRAM 0x4007_0000..0x400C_2000, IROM 0x400D_0000..0x4080_0000
        0x0000 | 0x0002 => {
            (0x4007_0000..0x400C_2000).contains(&addr) || (0x400D_0000..0x40C0_0000).contains(&addr)
        }
        // ESP32-S3 / C3 / C2 / C6 / H2: IRAM 0x4037_0000..0x4040_0000, IROM 0x4200_0000..0x4400_0000
        0x0005 | 0x0009 | 0x000C | 0x000D | 0x0010 | 0x0012 => {
            (0x4037_0000..0x4040_0000).contains(&addr) || (0x4200_0000..0x4400_0000).contains(&addr)
        }
        _ => (0x4000_0000..0x4400_0000).contains(&addr),
    }
}

/// Parse an ESP32/S2/S3/C3/C6 `esp_image_header_t` starting at `offset` (0x0, 0x1000, or app partition offset).
pub fn parse_esp32_image(bytes: &[u8], offset: usize) -> Result<Esp32ImageInfo, String> {
    let rem = bytes
        .get(offset..)
        .ok_or("ESP32 image offset out of bounds.")?;
    if rem.len() < 24 || rem[0] != 0xE9 {
        return Err("Not an ESP32 image (missing 0xE9 magic).".into());
    }
    let segment_count = rem[1];
    if segment_count == 0 || segment_count > 16 {
        return Err(format!("Implausible ESP32 segment count {segment_count}."));
    }
    let spi_mode = rem[2];
    let spi_speed_nibble = rem[3] & 0x0F;
    let flash_size_nibble = (rem[3] >> 4) & 0x0F;
    let entry_addr = le32(rem, 4).unwrap_or(0);
    let chip_id = le16(rem, 12).unwrap_or(0);
    let hash_appended = rem[23] == 1;

    let spi_speed_mhz = match spi_speed_nibble {
        0 => "40 MHz",
        1 => "26.7 MHz",
        2 => "20 MHz",
        0x0F => "80 MHz",
        _ => "unknown",
    }
    .to_string();
    let flash_size = match flash_size_nibble {
        0 => "1 MB",
        1 => "2 MB",
        2 => "4 MB",
        3 => "8 MB",
        4 => "16 MB",
        5 => "32 MB",
        6 => "64 MB",
        7 => "128 MB",
        _ => "unknown",
    }
    .to_string();

    let (chip_name, arch) = chip_name_and_arch(chip_id);
    let mut cursor = 24usize;
    let mut xor_sum: u8 = 0xEF;
    let mut segments = Vec::with_capacity(usize::from(segment_count));

    for idx in 0..usize::from(segment_count) {
        let sh = rem
            .get(cursor..cursor + 8)
            .ok_or("Truncated ESP32 segment header.")?;
        let load_addr = le32(sh, 0).unwrap_or(0);
        let size = le32(sh, 4).unwrap_or(0);
        cursor += 8;
        let seg_end = cursor
            .checked_add(size as usize)
            .filter(|&e| e <= rem.len())
            .ok_or("ESP32 segment payload extends past image bounds.")?;
        let seg_bytes = &rem[cursor..seg_end];
        for &b in seg_bytes {
            xor_sum ^= b;
        }
        let executable = is_esp_exec_addr(chip_id, load_addr)
            || (entry_addr >= load_addr && entry_addr < load_addr.saturating_add(size));
        segments.push(Esp32Segment {
            index: idx,
            load_addr,
            size,
            file_offset: offset + cursor,
            executable,
            sha256: sha256_hex(seg_bytes),
        });
        cursor = seg_end;
    }

    // Pad to 16-byte alignment, last byte in that 16-byte block is XOR checksum
    let padded_end = ((cursor + 16) & !15).min(rem.len());
    if padded_end == 0 || padded_end <= cursor {
        return Err("Missing ESP32 checksum byte.".into());
    }
    let checksum_byte = rem[padded_end - 1];
    let checksum_valid = xor_sum == checksum_byte;

    let (total_size, sha256_valid) = if hash_appended && padded_end + 32 <= rem.len() {
        let computed = sha256_hex(&rem[..padded_end]);
        let expected = hex_slice(&rem[padded_end..padded_end + 32]);
        (padded_end + 32, Some(computed == expected))
    } else {
        (padded_end, None)
    };

    // Parse esp_app_desc_t if magic 0xABCD5432 sits at start of DROM segment (first 256 bytes of a segment)
    let mut app_desc = None;
    for seg in &segments {
        let seg_off = seg.file_offset;
        if let Some(d) = bytes.get(seg_off..seg_off + 256)
            && le32(d, 0) == Some(0xABCD_5432)
        {
            app_desc = Some(Esp32AppDesc {
                version: ascii_z(&d[16..48]),
                project_name: ascii_z(&d[48..80]),
                compile_time: ascii_z(&d[80..96]),
                compile_date: ascii_z(&d[96..112]),
                idf_ver: ascii_z(&d[112..144]),
                app_elf_sha256: hex_slice(&d[144..176]),
            });
            break;
        }
    }

    Ok(Esp32ImageInfo {
        member: None,
        offset,
        chip_id,
        chip_name: chip_name.into(),
        architecture: arch.label().into(),
        spi_mode,
        spi_speed_mhz,
        flash_size,
        entry_addr,
        segment_count,
        hash_appended,
        checksum_valid,
        sha256_valid,
        total_size,
        segments,
        app_desc,
    })
}

/// Build an executable `zeus_core::arch::Layout` directly from an ESP32/S3/C3 app `.bin` image
/// (mapping IROM/IRAM/DROM segments at their exact virtual addresses).
pub fn esp32_image_to_layout(bytes: &[u8], offset: usize) -> Result<Layout, String> {
    let info = parse_esp32_image(bytes, offset)?;
    let (_, arch) = chip_name_and_arch(info.chip_id);
    let mut layout = Layout::new("ESP32 Firmware", arch, Endian::Little, 32);
    layout.subtype = Some(info.chip_name.clone());
    layout.entry = Some(u64::from(info.entry_addr));
    layout.slice = 0..bytes.len();
    for seg in &info.segments {
        if seg.load_addr == 0 || seg.size == 0 {
            continue;
        }
        let region = segment_region_name(info.chip_id, seg.load_addr, seg.executable);
        let is_drom = !seg.executable && is_esp_drom_addr(info.chip_id, seg.load_addr);
        let kind_name = match region {
            "irom" => format!(".irom{}.text", seg.index),
            "iram" => format!(".iram{}.text", seg.index),
            "drom" => format!(".drom{}.rodata", seg.index),
            "rtc" if seg.executable => format!(".rtc{}.text", seg.index),
            "rtc" => format!(".rtc{}.data", seg.index),
            "dram" => format!(".dram{}.data", seg.index),
            _ => format!(".seg{}.data", seg.index),
        };
        layout.sections.push(Section {
            group: "ESP32".into(),
            name: kind_name,
            address: u64::from(seg.load_addr),
            size: u64::from(seg.size),
            offset: seg.file_offset,
            file_size: seg.size as usize,
            executable: seg.executable,
            writable: !seg.executable && !is_drom,
            data: None,
        });
    }
    if layout.sections.is_empty() {
        return Err("ESP32 image contains no non-zero loadable segments.".into());
    }
    for rom in zeus_formats::esp_rom::rom_symbols_for_chip(info.chip_id) {
        layout.symbols.push(zeus_core::arch::Symbol {
            name: rom.name.to_owned(),
            address: Some(u64::from(rom.va)),
            size: 0,
            kind: zeus_core::arch::SymbolKind::Import,
        });
    }
    Ok(layout)
}

/// Select the best executable ESP32 image offset inside a flash dump.
///
/// Standalone application images (and small images) return `0`. When offset `0` holds only a
/// tiny second-stage bootloader (`< 64 KiB`) inside a larger (`>= 256 KiB`) combined flash dump
/// and a valid ESP-IDF partition table (`0xAA 0x50`) points to an application partition (`factory`
/// preferred over `ota_*`) containing a valid `0xE9` image, return that application offset.
pub fn esp32_best_image_offset(bytes: &[u8]) -> usize {
    let Ok(boot) = parse_esp32_image(bytes, 0) else {
        return 0;
    };
    if bytes.len() < 256 * 1024 || boot.total_size >= 64 * 1024 {
        return 0;
    }
    let Some((table_off, parts)) = parse_esp32_partition_table_with_offset(bytes) else {
        return 0;
    };
    // ESP32/S2 combined flash dumps often omit the leading 0x1000 ROM-bootloader gap,
    // shifting the canonical 0x8000 partition table to file offset 0x7000 and apps by -0x1000.
    let flash_bias = if table_off < 0x8000 && (0x8000 - table_off).is_multiple_of(0x1000) {
        0x8000 - table_off
    } else {
        0
    };
    let mut apps: Vec<&Esp32PartitionEntry> =
        parts.iter().filter(|p| p.part_type == 0x00).collect();
    apps.sort_by_key(|p| {
        let prio = if p.subtype == 0x00 {
            0u8
        } else if (0x10..=0x1F).contains(&p.subtype) {
            1u8 + (p.subtype - 0x10)
        } else {
            32u8
        };
        (prio, p.offset)
    });
    let mut best: Option<(u8, usize, usize)> = None;
    for app in apps {
        let prio = if app.subtype == 0x00 {
            0u8
        } else if (0x10..=0x1F).contains(&app.subtype) {
            1u8 + (app.subtype - 0x10)
        } else {
            32u8
        };
        let raw_off = app.offset as usize;
        let candidates = [raw_off.checked_sub(flash_bias), Some(raw_off)];
        let mut prev_tried: Option<usize> = None;
        for cand in candidates.into_iter().flatten() {
            if prev_tried == Some(cand) || cand == 0 || cand >= bytes.len() {
                continue;
            }
            prev_tried = Some(cand);
            if let Ok(info) = parse_esp32_image(bytes, cand)
                && info.total_size > boot.total_size
                && (info.checksum_valid || !info.segments.is_empty())
            {
                let rank_ok = match best {
                    None => true,
                    Some((bp, bs, _)) => prio < bp || (prio == bp && info.total_size > bs),
                };
                if rank_ok {
                    best = Some((prio, info.total_size, cand));
                }
            }
        }
    }
    best.map_or(0, |(_, _, off)| off)
}

/// Build an executable `Layout` from an ESP32 standalone app or combined flash dump,
/// auto-selecting the application partition when offset `0` is a small bootloader prefix.
pub fn esp32_auto_image_to_layout(bytes: &[u8]) -> Result<Layout, String> {
    let best_off = esp32_best_image_offset(bytes);
    esp32_image_to_layout(bytes, best_off)
}

/// Truncated 16-bit MD5 checksum over the first 30 bytes of a partition table entry,
/// as stored (little-endian) in bytes 30..32 by the ESP-IDF partition-table generator.
fn partition_entry_md5(e: &[u8]) -> u16 {
    use md5::{Digest, Md5};
    let mut ctx = Md5::new();
    ctx.update(&e[..30]);
    let sum = ctx.finalize();
    u16::from_le_bytes([sum[0], sum[1]])
}

/// True when a 32-byte ESP-IDF partition entry is structurally sound:
/// magic, non-zero 4 KiB-aligned offset/size, printable name, and a matching
/// truncated-MD5 checksum. The MD5 is the format's own integrity field and is what
/// separates a genuine table from random `AA 50` byte collisions in data.
fn valid_partition_entry(e: &[u8]) -> bool {
    if e.len() < 32 || e[0] != 0xAA || e[1] != 0x50 {
        return false;
    }
    let offset = le32(e, 4).unwrap_or(0);
    let size = le32(e, 8).unwrap_or(0);
    if offset == 0 || size == 0 || !size.is_multiple_of(4096) {
        return false;
    }
    // ESP-IDF only defines application (0x00) and data (0x01) partition types.
    if !matches!(e[2], 0x00 | 0x01) {
        return false;
    }
    if !e[12..28]
        .iter()
        .all(|&c| c == 0 || (0x20..0x7F).contains(&c))
    {
        return false;
    }
    if let Some(stored) = le16(e, 30) {
        if stored != partition_entry_md5(e) {
            return false;
        }
    } else {
        return false;
    }
    true
}

/// True for the all-`0xFF` (erased flash) or all-`0x00` table terminator entry.
fn partition_entry_is_terminator(e: &[u8]) -> bool {
    e.len() >= 32 && (e.iter().all(|&b| b == 0xFF) || e.iter().all(|&b| b == 0x00))
}

fn partition_entry_at(bytes: &[u8], cursor: usize) -> Option<Esp32PartitionEntry> {
    let e = bytes.get(cursor..cursor + 32)?;
    let part_type = e[2];
    let subtype = e[3];
    let offset = le32(e, 4).unwrap_or(0);
    let size = le32(e, 8).unwrap_or(0);
    let name = ascii_z(&e[12..28]);
    let flags = le32(e, 28).unwrap_or(0);
    let part_type_name = match part_type {
        0x00 => "app",
        0x01 => "data",
        _ => "custom",
    }
    .to_string();
    let subtype_name = match (part_type, subtype) {
        (0x00, 0x00) => "factory".into(),
        (0x00, s @ 0x10..=0x1F) => format!("ota_{}", s - 0x10),
        (0x00, 0x20) => "test".into(),
        (0x01, 0x00) => "ota".into(),
        (0x01, 0x01) => "phy".into(),
        (0x01, 0x02) => "nvs".into(),
        (0x01, 0x03) => "coredump".into(),
        (0x01, 0x04) => "nvs_keys".into(),
        (0x01, 0x81) => "fat".into(),
        (0x01, 0x82) => "spiffs".into(),
        (0x01, 0x83) => "littlefs".into(),
        _ => format!("0x{subtype:02x}"),
    };
    Some(Esp32PartitionEntry {
        member: None,
        name,
        part_type,
        part_type_name,
        subtype,
        subtype_name,
        offset,
        size,
        flags,
        fits_in_file: (u64::from(offset) + u64::from(size))
            <= u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    })
}

/// Walk consecutive partition entries starting at `start`, validating each one.
/// Returns the accepted entries; stops at a terminator entry, an invalid entry, or
/// the 95-entry ESP-IDF maximum.
fn walk_partition_entries(bytes: &[u8], start: usize) -> Vec<Esp32PartitionEntry> {
    let mut out = Vec::new();
    let mut cursor = start;
    while cursor + 32 <= bytes.len() && out.len() < 95 {
        let e = &bytes[cursor..cursor + 32];
        if partition_entry_is_terminator(e) {
            break;
        }
        let Some(entry) = partition_entry_at(bytes, cursor) else {
            break;
        };
        if !valid_partition_entry(e) {
            break;
        }
        out.push(entry);
        cursor += 32;
    }
    out
}

/// True for a genuine ESP-IDF partition-table entry (`AA 50`, valid type, aligned non-zero
/// offset/size, printable null-padded name, and only documented flag bits).
fn valid_espidf_partition_entry(e: &[u8]) -> bool {
    if e.len() < 32 || e[0] != 0xAA || e[1] != 0x50 {
        return false;
    }
    let offset = le32(e, 4).unwrap_or(0);
    let size = le32(e, 8).unwrap_or(0);
    let flags = le32(e, 28).unwrap_or(u32::MAX);
    if offset < 0x1000 || !offset.is_multiple_of(4096) || size == 0 || !size.is_multiple_of(4096) {
        return false;
    }
    if !matches!(e[2], 0x00 | 0x01) {
        return false;
    }
    if (flags & !0x03) != 0 {
        return false;
    }
    let name_bytes = &e[12..28];
    let Some(first_nul) = name_bytes.iter().position(|&c| c == 0) else {
        return name_bytes.iter().all(|&c| (0x20..0x7F).contains(&c));
    };
    first_nul > 0
        && name_bytes[..first_nul]
            .iter()
            .all(|&c| (0x20..0x7F).contains(&c))
        && name_bytes[first_nul..].iter().all(|&c| c == 0)
}

/// True when `e` is the ESP-IDF 32-byte MD5 integrity record (`EB EB` + 14×`FF` + MD5)
/// matching `preceding` partition entries.
fn is_espidf_md5_entry(e: &[u8], preceding: &[u8]) -> bool {
    use md5::{Digest, Md5};
    if e.len() < 32 || e[0] != 0xEB || e[1] != 0xEB || !e[2..16].iter().all(|&b| b == 0xFF) {
        return false;
    }
    let sum = Md5::digest(preceding);
    sum.as_slice() == &e[16..32]
}

/// Walk a standard ESP-IDF partition table (ending with an `EB EB` MD5 block or terminator).
fn walk_espidf_partition_entries(bytes: &[u8], start: usize) -> Option<Vec<Esp32PartitionEntry>> {
    let mut out = Vec::new();
    let mut cursor = start;
    let mut saw_md5 = false;
    let mut saw_term = false;
    while cursor + 32 <= bytes.len() && out.len() < 95 {
        let e = &bytes[cursor..cursor + 32];
        if e[0] == 0xEB && e[1] == 0xEB {
            if !out.is_empty() && is_espidf_md5_entry(e, &bytes[start..cursor]) {
                saw_md5 = true;
                break;
            }
            return None;
        }
        if partition_entry_is_terminator(e) {
            saw_term = true;
            break;
        }
        if !valid_espidf_partition_entry(e) {
            return None;
        }
        let entry = partition_entry_at(bytes, cursor)?;
        out.push(entry);
        cursor += 32;
    }
    if (saw_md5 && !out.is_empty()) || (saw_term && out.len() >= 2) {
        Some(out)
    } else {
        None
    }
}

/// Parse an ESP32 partition table and return `(file_offset, entries)` when found.
///
/// Checks canonical table offsets `[0x8000, 0x7000, 0x9000]` first, supporting both real
/// ESP-IDF tables (trailing `0xEB 0xEB` full-MD5 block) and legacy per-entry truncated-MD5
/// tables, before falling back to scanning the full image.
pub fn parse_esp32_partition_table_with_offset(
    bytes: &[u8],
) -> Option<(usize, Vec<Esp32PartitionEntry>)> {
    let mut term_at_8000 = false;
    for &off in &[0x8000usize, 0x7000, 0x9000] {
        if bytes.len() >= off + 32 {
            let e = &bytes[off..off + 32];
            if valid_partition_entry(e) {
                let run = walk_partition_entries(bytes, off);
                if !run.is_empty() {
                    return Some((off, run));
                }
            }
            if valid_espidf_partition_entry(e)
                && let Some(run) = walk_espidf_partition_entries(bytes, off)
            {
                return Some((off, run));
            }
            if off == 0x8000 && partition_entry_is_terminator(e) {
                term_at_8000 = true;
            }
        }
    }
    if term_at_8000 {
        return None;
    }
    let mut off = 0usize;
    while off + 32 <= bytes.len() {
        if bytes[off] == 0xAA && bytes[off + 1] == 0x50 {
            if valid_espidf_partition_entry(&bytes[off..off + 32])
                && let Some(run) = walk_espidf_partition_entries(bytes, off)
                && off + run.len() * 32 + 32 <= bytes.len()
                && bytes[off + run.len() * 32] == 0xEB
                && bytes[off + run.len() * 32 + 1] == 0xEB
            {
                return Some((off, run));
            }
            let run = walk_partition_entries(bytes, off);
            let strongly_evidenced = run.len() >= 2
                || (run.len() == 1
                    && off + 64 <= bytes.len()
                    && partition_entry_is_terminator(&bytes[off + 32..off + 64]));
            if strongly_evidenced {
                return Some((off, run));
            }
            off += 16;
        } else {
            off += 1;
        }
    }
    None
}

/// Parse an ESP32 partition table (`0xAA 0x50` 32-byte entries, commonly at flash offset `0x8000`
/// or `0x7000` in bootloader-at-0 combined flash dumps).
pub fn parse_esp32_partition_table(bytes: &[u8]) -> Vec<Esp32PartitionEntry> {
    parse_esp32_partition_table_with_offset(bytes).map_or_else(Vec::new, |(_, v)| v)
}

/// Parse an ESP32 Non-Volatile Storage (NVS) partition (`4096`-byte pages).
pub fn parse_esp32_nvs(bytes: &[u8]) -> Vec<Esp32NvsEntry> {
    const PAGE_SIZE: usize = 4096;
    const ENTRY_SIZE: usize = 32;
    const ENTRIES_PER_PAGE: usize = 126;

    let mut namespaces: BTreeMap<u8, String> = BTreeMap::new();
    let mut raw_items: Vec<(u8, String, u8, String, u32)> = Vec::new();

    for page in bytes.as_chunks::<PAGE_SIZE>().0 {
        let state = le32(page, 0).unwrap_or(u32::MAX);
        // Active (0xFFFFFFFE) or Full (0xFFFFFFFC) or Freeing (0xFFFFFFF8)
        if !matches!(state, 0xFFFF_FFFE | 0xFFFF_FFFC | 0xFFFF_FFF8) {
            continue;
        }
        let seq_no = le32(page, 4).unwrap_or(0);
        let bitmap = &page[32..64];
        let mut idx = 0usize;
        while idx < ENTRIES_PER_PAGE {
            let state_bits = (bitmap[idx / 4] >> ((idx % 4) * 2)) & 0x03;
            // 0b10 = Written
            if state_bits != 0x02 {
                idx += 1;
                continue;
            }
            let e_off = 64 + idx * ENTRY_SIZE;
            let e = &page[e_off..e_off + ENTRY_SIZE];
            let ns = e[0];
            let item_type = e[1];
            let span = usize::from(e[2].max(1));
            let key = ascii_z(&e[8..24]);

            let val_str = match item_type {
                0x01 => format!("{}", e[24]),
                0x11 => format!("{}", e[24] as i8),
                0x02 => format!("{}", le16(e, 24).unwrap_or(0)),
                0x12 => format!("{}", le16(e, 24).unwrap_or(0) as i16),
                0x04 => format!("{}", le32(e, 24).unwrap_or(0)),
                0x14 => format!("{}", le32(e, 24).unwrap_or(0) as i32),
                0x08 => format!("{}", le64(e, 24).unwrap_or(0)),
                0x18 => format!("{}", le64(e, 24).unwrap_or(0) as i64),
                0x21 | 0x41 | 0x42 => {
                    let data_len = usize::from(le16(e, 24).unwrap_or(0));
                    let data_start = 64 + (idx + 1) * ENTRY_SIZE;
                    let data_end = (data_start + data_len).min(PAGE_SIZE);
                    if data_start <= data_end {
                        let slice = &page[data_start..data_end];
                        if item_type == 0x21 {
                            ascii_z(slice)
                        } else {
                            hex_slice(&slice[..slice.len().min(64)])
                        }
                    } else {
                        String::new()
                    }
                }
                _ => format!("0x{}", hex_slice(&e[24..32])),
            };

            if ns == 0 && item_type == 0x01 && !key.is_empty() {
                namespaces.insert(e[24], key);
            } else if !key.is_empty() && item_type != 0x48 {
                raw_items.push((ns, key, item_type, val_str, seq_no));
            }
            idx += span;
        }
    }

    let type_label = |t: u8| -> &'static str {
        match t {
            0x01 => "U8",
            0x11 => "I8",
            0x02 => "U16",
            0x12 => "I16",
            0x04 => "U32",
            0x14 => "I32",
            0x08 => "U64",
            0x18 => "I64",
            0x21 => "STR",
            0x41 => "BLOB",
            0x42 => "BLOB_DATA",
            _ => "RAW",
        }
    };

    raw_items
        .into_iter()
        .map(|(ns, key, itype, value, page_seq)| Esp32NvsEntry {
            member: None,
            namespace: namespaces
                .get(&ns)
                .cloned()
                .unwrap_or_else(|| format!("ns_{ns}")),
            namespace_id: ns,
            key,
            item_type: type_label(itype).into(),
            value,
            page_seq,
        })
        .collect()
}

/// Diff two ESP32 app images (`image_a` vs `image_b`), or two OTA slots inside a single flash dump.
pub fn diff_esp32_ota_partitions(image_a: &[u8], image_b: &[u8]) -> Result<Esp32OtaDiff, String> {
    let info_a = parse_esp32_image(image_a, 0)?;
    let info_b = parse_esp32_image(image_b, 0)?;
    let mut map_a: BTreeMap<u32, &Esp32Segment> = BTreeMap::new();
    let mut map_b: BTreeMap<u32, &Esp32Segment> = BTreeMap::new();
    for s in &info_a.segments {
        map_a.insert(s.load_addr, s);
    }
    for s in &info_b.segments {
        map_b.insert(s.load_addr, s);
    }
    let mut addrs: Vec<u32> = map_a.keys().chain(map_b.keys()).copied().collect();
    addrs.sort_unstable();
    addrs.dedup();

    let mut segments = Vec::new();
    let mut changed = 0usize;
    let mut unchanged = 0usize;
    for addr in addrs {
        match (map_a.get(&addr), map_b.get(&addr)) {
            (Some(a), Some(b)) => {
                let same = a.sha256 == b.sha256 && a.size == b.size;
                if same {
                    unchanged += 1;
                } else {
                    changed += 1;
                }
                segments.push(Esp32OtaSegmentDiff {
                    load_addr: addr,
                    status: if same { "unchanged" } else { "modified" }.into(),
                    size_a: Some(a.size),
                    size_b: Some(b.size),
                    sha256_a: Some(a.sha256.clone()),
                    sha256_b: Some(b.sha256.clone()),
                });
            }
            (Some(a), None) => {
                changed += 1;
                segments.push(Esp32OtaSegmentDiff {
                    load_addr: addr,
                    status: "removed".into(),
                    size_a: Some(a.size),
                    size_b: None,
                    sha256_a: Some(a.sha256.clone()),
                    sha256_b: None,
                });
            }
            (None, Some(b)) => {
                changed += 1;
                segments.push(Esp32OtaSegmentDiff {
                    load_addr: addr,
                    status: "added".into(),
                    size_a: None,
                    size_b: Some(b.size),
                    sha256_a: None,
                    sha256_b: Some(b.sha256.clone()),
                });
            }
            (None, None) => {}
        }
    }

    Ok(Esp32OtaDiff {
        chip_a: info_a.chip_name,
        chip_b: info_b.chip_name,
        app_desc_a: info_a.app_desc,
        app_desc_b: info_b.app_desc,
        changed_segments: changed,
        unchanged_segments: unchanged,
        segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0] = 0xAA;
        e[1] = 0x50;
        e[2] = ptype;
        e[3] = subtype;
        e[4..8].copy_from_slice(&offset.to_le_bytes());
        e[8..12].copy_from_slice(&size.to_le_bytes());
        e[12..12 + name.len()].copy_from_slice(name.as_bytes());
        let md5 = partition_entry_md5(&e);
        e[30..32].copy_from_slice(&md5.to_le_bytes());
        e
    }

    fn image_with(entries: &[[u8; 32]], table_off: usize, total: usize) -> Vec<u8> {
        let mut img = vec![0xABu8; total];
        for (i, e) in entries.iter().enumerate() {
            img[table_off + i * 32..][..32].copy_from_slice(e);
        }
        img
    }

    #[test]
    fn canonical_table_at_0x8000_is_parsed() {
        let nvs = entry("nvs", 0x01, 0x02, 0x9000, 0x6000);
        let app = entry("factory", 0x00, 0x00, 0x10000, 0x100000);
        let img = image_with(&[nvs, app], 0x8000, 0x200_000);
        let parts = parse_esp32_partition_table(&img);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, "nvs");
        assert_eq!(parts[0].subtype_name, "nvs");
        assert_eq!(parts[1].name, "factory");
        assert!(parts.iter().all(|p| p.fits_in_file));
    }

    #[test]
    fn entry_beyond_image_is_kept_but_flagged() {
        let small = entry("nvs", 0x01, 0x02, 0x9000, 0x6000);
        let big = entry("factory", 0x00, 0x00, 0x10000, 0x1F0000); // ends past EOF
        let img = image_with(&[small, big], 0x8000, 0x1A0_000);
        let parts = parse_esp32_partition_table(&img);
        assert_eq!(parts.len(), 2);
        assert!(parts[0].fits_in_file);
        assert!(!parts[1].fits_in_file);
    }

    #[test]
    fn corrupted_md5_stops_the_walk() {
        let a = entry("nvs", 0x01, 0x02, 0x9000, 0x6000);
        let mut b = entry("phy_init", 0x01, 0x01, 0xF000, 0x1000);
        b[30] ^= 0xFF; // corrupt stored checksum
        let c = entry("factory", 0x00, 0x00, 0x10000, 0x100000);
        let img = image_with(&[a, b, c], 0x8000, 0x200_000);
        let parts = parse_esp32_partition_table(&img);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "nvs");
    }

    #[test]
    fn random_magic_collisions_in_data_are_rejected() {
        // 0xAB filler contains no AA 50; sprinkle structurally-plausible but
        // checksum-invalid entries after the (empty) canonical location.
        let mut bogus = entry("nvs", 0x01, 0x02, 0x9000, 0x6000);
        bogus[30] ^= 0x01; // MD5 no longer matches
        let mut img = vec![0xABu8; 0x200_000];
        img[0x50000..0x50020].copy_from_slice(&bogus);
        img[0x50020..0x50040].copy_from_slice(&bogus);
        let parts = parse_esp32_partition_table(&img);
        assert!(parts.is_empty(), "{parts:?}");
    }

    #[test]
    fn scan_finds_single_valid_entry_before_terminator() {
        // No table at 0x8000; a merged-dump-style table deeper in the file with an
        // 0xFF terminator must still be found.
        let mut img = vec![0xCDu8; 0x200_000];
        let a = entry("otadata", 0x01, 0x00, 0xD000, 0x2000);
        img[0x90000..0x90020].copy_from_slice(&a);
        img[0x90020..0x90040].copy_from_slice(&[0xFFu8; 32]);
        let parts = parse_esp32_partition_table(&img);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "otadata");
    }

    #[test]
    fn terminator_entry_stops_multi_entry_table() {
        let a = entry("nvs", 0x01, 0x02, 0x9000, 0x6000);
        let mut img = vec![0x00u8; 0x200_000];
        img[0x8000..0x8020].copy_from_slice(&a);
        img[0x8020..0x8040].copy_from_slice(&[0xFFu8; 32]);
        let parts = parse_esp32_partition_table(&img);
        assert_eq!(parts.len(), 1);
    }

    fn make_synthetic_esp32_image(chip_id: u16, load_addr: u32, entry_addr: u32) -> Vec<u8> {
        let mut img = vec![0u8; 24];
        img[0] = 0xE9; // ESP_IMAGE_HEADER_MAGIC
        img[1] = 1; // segment_count
        img[2] = 0x02; // DIO
        img[3] = 0x20; // 40 MHz, 4 MB
        img[4..8].copy_from_slice(&entry_addr.to_le_bytes());
        img[12..14].copy_from_slice(&chip_id.to_le_bytes());
        img[23] = 0; // no appended SHA-256

        // 16-byte executable segment payload: entry a1, 32; movi.n a10, 0; retw.n; pad
        let seg = [
            0x36u8, 0x41, 0x00, 0x0C, 0x0A, 0x1D, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        img.extend_from_slice(&load_addr.to_le_bytes());
        img.extend_from_slice(&(seg.len() as u32).to_le_bytes());
        img.extend_from_slice(&seg);

        let mut xor_sum = 0xEFu8;
        for &b in &seg {
            xor_sum ^= b;
        }
        let padded_end = (img.len() + 16) & !15;
        img.resize(padded_end, 0);
        img[padded_end - 1] = xor_sum;
        img
    }

    #[test]
    fn esp32_image_to_layout_seeds_chip_specific_rom_symbols() {
        let has_sym = |layout: &Layout, va: u64, name: &str| {
            layout.symbols.iter().any(|s| {
                s.kind == zeus_core::arch::SymbolKind::Import
                    && s.address == Some(va)
                    && s.name == name
            })
        };

        let esp32 = make_synthetic_esp32_image(0x0000, 0x4008_0000, 0x4008_0000);
        let l0 = esp32_image_to_layout(&esp32, 0).expect("esp32 layout");
        assert!(has_sym(&l0, 0x4000_C44C, "memset"));
        assert!(has_sym(&l0, 0x4000_81D4, "rtc_get_reset_reason"));
        assert!(!has_sym(&l0, 0x4000_11E8, "memset"));

        let esp32s2 = make_synthetic_esp32_image(0x0002, 0x4008_0000, 0x4008_0000);
        let l2 = esp32_image_to_layout(&esp32s2, 0).expect("esp32s2 layout");
        assert!(has_sym(&l2, 0x4001_AD3C, "memset"));
        assert!(!has_sym(&l2, 0x4000_C44C, "memset"));
        assert!(!has_sym(&l2, 0x4000_11E8, "memset"));

        let esp32s3 = make_synthetic_esp32_image(0x0009, 0x4037_4000, 0x4037_4000);
        let l9 = esp32_image_to_layout(&esp32s3, 0).expect("esp32s3 layout");
        assert!(has_sym(&l9, 0x4000_11E8, "memset"));
        assert!(has_sym(&l9, 0x4000_057C, "rtc_get_reset_reason"));
        assert!(!has_sym(&l9, 0x4000_C44C, "memset"));

        let esp32c3 = make_synthetic_esp32_image(0x0005, 0x4038_0000, 0x4038_0000);
        let l5 = esp32_image_to_layout(&esp32c3, 0).expect("esp32c3 layout");
        assert!(has_sym(&l5, 0x4000_0354, "memset"));
        assert!(has_sym(&l5, 0x4000_0050, "ets_delay_us"));
        assert!(has_sym(&l5, 0x4000_0018, "rtc_get_reset_reason"));
        assert!(!has_sym(&l5, 0x4000_04A8, "memset"));
        assert!(!has_sym(&l5, 0x4000_11E8, "memset"));

        let esp32c6 = make_synthetic_esp32_image(0x000D, 0x4080_0000, 0x4080_0000);
        let l13 = esp32_image_to_layout(&esp32c6, 0).expect("esp32c6 layout");
        assert!(has_sym(&l13, 0x4000_04A8, "memset"));
        assert!(has_sym(&l13, 0x4000_0040, "ets_delay_us"));
        assert!(!has_sym(&l13, 0x4000_0354, "memset"));
        assert!(!has_sym(&l13, 0x4000_04A0, "memset"));

        let esp32h2 = make_synthetic_esp32_image(0x0010, 0x4080_0000, 0x4080_0000);
        let l16 = esp32_image_to_layout(&esp32h2, 0).expect("esp32h2 layout");
        assert!(has_sym(&l16, 0x4000_04A0, "memset"));
        assert!(has_sym(&l16, 0x4000_0040, "ets_delay_us"));
        assert!(!has_sym(&l16, 0x4000_0354, "memset"));
        assert!(!has_sym(&l16, 0x4000_04A8, "memset"));

        let esp32c2 = make_synthetic_esp32_image(0x000C, 0x4038_0000, 0x4038_0000);
        let l12 = esp32_image_to_layout(&esp32c2, 0).expect("esp32c2 layout");
        assert!(l12.symbols.is_empty());
    }

    fn espidf_entry(name: &str, ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0] = 0xAA;
        e[1] = 0x50;
        e[2] = ptype;
        e[3] = subtype;
        e[4..8].copy_from_slice(&offset.to_le_bytes());
        e[8..12].copy_from_slice(&size.to_le_bytes());
        e[12..12 + name.len()].copy_from_slice(name.as_bytes());
        e
    }

    fn espidf_md5_block(entries: &[[u8; 32]]) -> [u8; 32] {
        use md5::{Digest, Md5};
        let mut ctx = Md5::new();
        for e in entries {
            ctx.update(e);
        }
        let sum = ctx.finalize();
        let mut blk = [0xFFu8; 32];
        blk[0] = 0xEB;
        blk[1] = 0xEB;
        blk[16..32].copy_from_slice(&sum);
        blk
    }

    fn make_sized_esp32_image(
        chip_id: u16,
        load_addr: u32,
        entry_addr: u32,
        seg_len: usize,
    ) -> Vec<u8> {
        let mut img = vec![0u8; 24];
        img[0] = 0xE9;
        img[1] = 1;
        img[2] = 0x02;
        img[3] = 0x20;
        img[4..8].copy_from_slice(&entry_addr.to_le_bytes());
        img[12..14].copy_from_slice(&chip_id.to_le_bytes());
        let seg = vec![0x00u8; seg_len];
        img.extend_from_slice(&load_addr.to_le_bytes());
        img.extend_from_slice(&(seg.len() as u32).to_le_bytes());
        img.extend_from_slice(&seg);
        let padded_end = (img.len() + 16) & !15;
        img.resize(padded_end, 0);
        img[padded_end - 1] = 0xEF;
        img
    }

    #[test]
    fn espidf_md5_table_at_0x7000_auto_selects_factory_app() {
        let mut dump = vec![0xFFu8; 0x60_000];
        let boot = make_sized_esp32_image(0x0000, 0x4008_05CC, 0x4008_05CC, 0x4000);
        dump[..boot.len()].copy_from_slice(&boot);

        let ents = [
            espidf_entry("nvs", 0x01, 0x02, 0x9000, 0x6000),
            espidf_entry("factory", 0x00, 0x00, 0x10000, 0x40000),
        ];
        let md5blk = espidf_md5_block(&ents);
        dump[0x7000..0x7020].copy_from_slice(&ents[0]);
        dump[0x7020..0x7040].copy_from_slice(&ents[1]);
        dump[0x7040..0x7060].copy_from_slice(&md5blk);

        // App sits at file offset 0xF000 (flash 0x10000 - 0x1000 bias)
        let app = make_sized_esp32_image(0x0000, 0x400D_0020, 0x4008_1528, 0x1_8000);
        dump[0xF000..0xF000 + app.len()].copy_from_slice(&app);

        let (off, parsed) =
            parse_esp32_partition_table_with_offset(&dump).expect("parse 0x7000 table");
        assert_eq!(off, 0x7000);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].name, "factory");
        assert_eq!(esp32_best_image_offset(&dump), 0xF000);

        let layout = esp32_auto_image_to_layout(&dump).expect("auto layout");
        assert_eq!(layout.entry, Some(0x4008_1528));

        // Corrupting the 0xEB 0xEB MD5 block rejects the table
        let mut bad = dump.clone();
        bad[0x7050] ^= 0xFF;
        assert!(parse_esp32_partition_table_with_offset(&bad).is_none());

        // Standalone large app image at offset 0 stays at 0
        let standalone = make_sized_esp32_image(0x0000, 0x400D_0020, 0x4008_2222, 0x4_0000);
        assert_eq!(esp32_best_image_offset(&standalone), 0);
    }
}
