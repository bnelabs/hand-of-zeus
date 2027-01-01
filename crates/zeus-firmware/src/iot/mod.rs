#![forbid(unsafe_code)]

//! Pure-Rust IoT firmware container, filesystem, and ESP32 inspection & streaming extraction.

pub mod carve;
pub mod containers;
pub mod esp32;
pub mod filesystems;
pub mod littlefs;
pub mod xz_bcj;
pub mod zip;

pub use containers::{
    IotContainerHeader, IotSegment, parse_bcm_tag, parse_cfe, parse_cfe_nvram, parse_dlink_dlob,
    parse_dlink_shrs, parse_fit_fdt, parse_netgear_chk, parse_seama, parse_tplink_safeloader,
    parse_tplink_v1_v2, parse_trx, parse_uimage_legacy, scan_iot_containers,
};
pub use esp32::{
    Esp32AppDesc, Esp32ImageInfo, Esp32NvsEntry, Esp32OtaDiff, Esp32OtaSegmentDiff,
    Esp32PartitionEntry, Esp32Segment, chip_name_and_arch, diff_esp32_ota_partitions,
    esp32_auto_image_to_layout, esp32_best_image_offset, esp32_image_to_layout, parse_esp32_image,
    parse_esp32_nvs, parse_esp32_partition_table, parse_esp32_partition_table_with_offset,
};
pub use filesystems::{
    UbifsExtractResult, UnpackedFileMeta, parse_initramfs, parse_ubifs, parse_ubifs_detailed,
    parse_yaffs2, sanitize_rel_path, stream_squashfs_to_dir, write_entries_to_dir,
};
pub use littlefs::{LittleFsInfo, find_littlefs_volumes, read_littlefs_entries};
pub use zip::{ZipArchive, ZipMember, extract_member, parse_zip};

use crate::{Kind, Report, fs};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::fs as std_fs;
use std::path::Path;
use zeus_core::sha256_hex;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IotFilesystemHit {
    pub kind: String,
    pub offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    pub detail: String,
}

/// A member of a ZIP archive detected during inspection, with the outcome of
/// a bounded decompression attempt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IotZipMemberInfo {
    pub name: String,
    pub compression: String,
    /// Offset of the member's local file header inside the archive.
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// `Some(true/false)` when the member could be decompressed and its
    /// stored CRC-32 checked; `None` when not decompressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc32_valid: Option<bool>,
    pub encrypted: bool,
    pub is_dir: bool,
    /// Parsed JSON manifest (e.g. Meshtastic `.mt.json`) when the member is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IotFirmwareReport {
    pub total_bytes: usize,
    pub sha256: String,
    pub containers: Vec<IotContainerHeader>,
    pub filesystems: Vec<IotFilesystemHit>,
    pub esp32_images: Vec<Esp32ImageInfo>,
    pub esp32_partitions: Vec<Esp32PartitionEntry>,
    pub esp32_nvs_entries: Vec<Esp32NvsEntry>,
    /// Members of a ZIP archive, when the input is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zip_members: Vec<IotZipMemberInfo>,
    /// MBR/GPT partition table of disk images (SD cards, eMMC dumps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<fs::PartitionEntry>,
    pub avg_entropy: f32,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IotUnpackReport {
    pub out_dir: String,
    pub total_input_bytes: usize,
    pub containers_found: usize,
    pub filesystems_unpacked: Vec<String>,
    pub extracted_files: usize,
    pub extracted_dirs: usize,
    pub extracted_symlinks: usize,
    pub total_extracted_bytes: usize,
    /// Filesystem candidates that were detected but not unpacked, with the
    /// reason (e.g. "budget exhausted", "no entries").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_filesystems: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rejected_symlinks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub sample_files: Vec<UnpackedFileMeta>,
}

/// Maximum number of ZIP members decompressed and descended into per archive;
/// all members are still listed in the report.
const ZIP_DESCENT_MEMBERS: usize = 96;

/// Per-member decompression budget while descending into a ZIP archive.
const ZIP_MEMBER_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Findings merged into the report from a ZIP archive's members.
#[derive(Default)]
struct ZipDescent {
    from_central_directory: bool,
    members: Vec<IotZipMemberInfo>,
    containers: Vec<IotContainerHeader>,
    filesystems: Vec<IotFilesystemHit>,
    esp32_images: Vec<Esp32ImageInfo>,
    esp32_partitions: Vec<Esp32PartitionEntry>,
    esp32_nvs: Vec<Esp32NvsEntry>,
}

/// Detect and descend into a ZIP archive (OTA bundles): enumerate members,
/// decompress each within budget, verify CRC-32, capture JSON manifests, and
/// merge nested container/filesystem/ESP32 findings into the report. Nested
/// archives are followed up to two levels deep. Returns `None` when the input
/// is not (or does not yield any) ZIP member.
fn zip_descent(bytes: &[u8], path_prefix: &str, depth: usize) -> Option<ZipDescent> {
    let archive = parse_zip(bytes)?;
    if archive.members.is_empty() {
        return None;
    }
    let mut descent = ZipDescent {
        from_central_directory: archive.from_central_directory,
        ..ZipDescent::default()
    };
    for member in archive.members.iter().take(ZIP_DESCENT_MEMBERS) {
        let label = if path_prefix.is_empty() {
            member.name.clone()
        } else {
            format!("{path_prefix}/{}", member.name)
        };
        let mut info = IotZipMemberInfo {
            name: label.clone(),
            compression: member.compression.clone(),
            offset: member.local_header_offset,
            compressed_size: member.compressed_size,
            uncompressed_size: member.uncompressed_size,
            crc32_valid: None,
            encrypted: member.encrypted,
            is_dir: member.is_dir,
            manifest: None,
        };
        if let Some(data) = extract_member(bytes, member, ZIP_MEMBER_MAX_BYTES) {
            info.crc32_valid = Some(crc32fast::hash(&data) == member.crc32);
            let lower = member.name.to_ascii_lowercase();
            if lower.ends_with(".json")
                && data.len() <= 1024 * 1024
                && let Ok(text) = std::str::from_utf8(&data)
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
            {
                info.manifest = Some(value);
            }
            if depth < 2 && (lower.ends_with(".zip") || data.starts_with(b"PK\x03\x04")) {
                if let Some(inner) = zip_descent(&data, &label, depth + 1) {
                    descent.members.extend(inner.members);
                    descent.containers.extend(inner.containers);
                    descent.filesystems.extend(inner.filesystems);
                    descent.esp32_images.extend(inner.esp32_images);
                    descent.esp32_partitions.extend(inner.esp32_partitions);
                    descent.esp32_nvs.extend(inner.esp32_nvs);
                }
            } else {
                descent.containers.extend(scan_iot_containers(&data));
                let (mut images, mut partitions, mut nvs) = esp32_scan(&data, Some(&label));
                descent.esp32_images.append(&mut images);
                descent.esp32_partitions.append(&mut partitions);
                descent.esp32_nvs.append(&mut nvs);
                for vol in find_littlefs_volumes(&data) {
                    descent.filesystems.push(IotFilesystemHit {
                        kind: "LittleFS filesystem".into(),
                        offset: vol.offset,
                        size: Some(vol.volume_size()),
                        detail: format!(
                            "LittleFS v{} (block {} bytes x {} blocks, name_max {}) inside ZIP member {label}.",
                            vol.version >> 16,
                            vol.block_size,
                            vol.block_count,
                            vol.name_max
                        ),
                    });
                }
                if let Some(off) = memmem::find(&data, &[0x31, 0x18, 0x10, 0x06]) {
                    descent.filesystems.push(IotFilesystemHit {
                        kind: "UBIFS filesystem".into(),
                        offset: off,
                        size: None,
                        detail: format!(
                            "UBIFS flash node magic (0x06101831) inside ZIP member {label}."
                        ),
                    });
                }
                for sig in [b"hsqs".as_slice(), b"sqsh"] {
                    if let Some(off) = memmem::find(&data, sig) {
                        descent.filesystems.push(IotFilesystemHit {
                            kind: "SquashFS filesystem".into(),
                            offset: off,
                            size: None,
                            detail: format!("SquashFS magic inside ZIP member {label}."),
                        });
                        break;
                    }
                }
            }
        }
        descent.members.push(info);
    }
    Some(descent)
}

/// Validate an EXT2/3/4 superblock sitting at `sb_off` (magic checked by the
/// caller). Returns a detail string for verified superblocks, or `None` when
/// the fields are not self-consistent (magic collisions in file data).
fn validate_ext_superblock(bytes: &[u8], sb_off: usize) -> Option<String> {
    let sb = bytes.get(sb_off..sb_off + 256)?;
    let le32 =
        |o: usize| -> Option<u32> { Some(u32::from_le_bytes(sb.get(o..o + 4)?.try_into().ok()?)) };
    let log_block_size = le32(24)?;
    if log_block_size > 6 {
        return None;
    }
    let inodes_count = le32(0)?;
    let inodes_per_group = le32(40)?;
    let blocks_per_group = le32(4)?;
    let block_size = 1024usize << log_block_size;
    if inodes_count == 0
        || inodes_per_group == 0
        || inodes_per_group > inodes_count.saturating_mul(1024).max(1)
        || blocks_per_group == 0
        || (block_size * usize::try_from(blocks_per_group).unwrap_or(usize::MAX)) > (1usize << 38)
    {
        return None;
    }
    let volume = &sb[120..136];
    let volume_end = volume.iter().position(|&b| b == 0).unwrap_or(16);
    let volume_name = &volume[..volume_end];
    if volume.iter().any(|&b| b != 0 && !(0x20..0x7F).contains(&b)) {
        return None;
    }
    let name = if volume_name.is_empty() {
        String::from("(unnamed)")
    } else {
        String::from_utf8_lossy(volume_name).to_string()
    };
    Some(format!(
        "EXT superblock verified: {inodes_count} inodes, {block_size}-byte blocks, volume \"{name}\"."
    ))
}

/// Scan for EXT superblock candidates at 512-byte-aligned offsets (capped),
/// returning `(offset, detail)` for each: verified superblocks first are
/// labelled "verified", magic-only collisions are labelled "unverified".
fn ext_candidates(bytes: &[u8]) -> Vec<(usize, String)> {
    let mut verified = Vec::new();
    let mut unverified = Vec::new();
    for off in (0..bytes.len().saturating_sub(2048)).step_by(512) {
        if bytes.get(off + 1024 + 56..off + 1024 + 58) != Some(&[0x53, 0xEF]) {
            continue;
        }
        if let Some(detail) = validate_ext_superblock(bytes, off + 1024) {
            if verified.len() < 8 {
                verified.push((off, detail));
            }
        } else if unverified.len() < 4 {
            unverified.push((
                off,
                "EXT superblock magic (0xEF53) detected but fields are inconsistent (likely a magic collision inside file data)."
                    .to_string(),
            ));
        }
    }
    verified.extend(unverified);
    verified
}

/// Raw-image filesystem detection (SquashFS/filesystem/UEFI regions, UBIFS,
/// EXT superblock, LittleFS volumes).
fn raw_filesystem_hits(bytes: &[u8], report: &Report) -> Vec<IotFilesystemHit> {
    let mut filesystems = Vec::new();
    for reg in &report.regions {
        match reg.kind {
            Kind::SquashFs | Kind::Filesystem(_) | Kind::Uefi => {
                filesystems.push(IotFilesystemHit {
                    kind: reg.kind.label().into(),
                    offset: reg.offset,
                    size: reg.length,
                    detail: reg.detail.clone(),
                });
            }
            _ => {}
        }
    }
    if memmem::find(bytes, &[0x31, 0x18, 0x10, 0x06]).is_some()
        && !filesystems.iter().any(|f| f.kind.contains("UBI"))
    {
        filesystems.push(IotFilesystemHit {
            kind: "UBIFS filesystem".into(),
            offset: memmem::find(bytes, &[0x31, 0x18, 0x10, 0x06]).unwrap_or(0),
            size: None,
            detail: "UBIFS flash node magic (0x06101831) detected.".into(),
        });
    }
    for (off, detail) in ext_candidates(bytes) {
        filesystems.push(IotFilesystemHit {
            kind: "EXT2/3/4 filesystem".into(),
            offset: off,
            size: None,
            detail,
        });
    }
    for vol in find_littlefs_volumes(bytes) {
        filesystems.push(IotFilesystemHit {
            kind: "LittleFS filesystem".into(),
            offset: vol.offset,
            size: Some(vol.volume_size()),
            detail: format!(
                "LittleFS v{} (block {} bytes x {} blocks, name_max {}).",
                vol.version >> 16,
                vol.block_size,
                vol.block_count,
                vol.name_max
            ),
        });
    }
    filesystems
}

/// Scan a raw (or decompressed ZIP member) image for ESP32 app images,
/// partition tables and NVS data. Findings are labelled with `member` when
/// they came from inside a ZIP member, so merged reports keep provenance.
fn esp32_scan(
    bytes: &[u8],
    member: Option<&str>,
) -> (
    Vec<Esp32ImageInfo>,
    Vec<Esp32PartitionEntry>,
    Vec<Esp32NvsEntry>,
) {
    let label = member.map(str::to_owned);
    let mut esp32_images = Vec::new();
    for probe_off in [0usize, 0x1000, 0x10000] {
        if bytes.get(probe_off) == Some(&0xE9)
            && let Ok(mut info) = parse_esp32_image(bytes, probe_off)
            && !esp32_images
                .iter()
                .any(|i: &Esp32ImageInfo| i.offset == info.offset)
        {
            info.member = label.clone();
            esp32_images.push(info);
        }
    }
    let mut esp32_partitions = parse_esp32_partition_table(bytes);
    for part in &mut esp32_partitions {
        part.member = label.clone();
    }
    for part in &esp32_partitions {
        if part.part_type == 0x00
            && (part.offset as usize) < bytes.len()
            && !esp32_images
                .iter()
                .any(|i| i.offset == part.offset as usize)
            && let Ok(mut info) = parse_esp32_image(bytes, part.offset as usize)
        {
            info.member = label.clone();
            esp32_images.push(info);
        }
    }
    let mut esp32_nvs_entries = Vec::new();
    for part in &esp32_partitions {
        if part.part_type == 0x01 && part.subtype == 0x02 {
            let start = part.offset as usize;
            let end = start.saturating_add(part.size as usize).min(bytes.len());
            if start < end {
                esp32_nvs_entries.extend(parse_esp32_nvs(&bytes[start..end]));
            }
        }
    }
    if esp32_nvs_entries.is_empty() && bytes.len() >= 4096 && bytes.len() <= 512 * 1024 {
        esp32_nvs_entries = parse_esp32_nvs(bytes);
    }
    for entry in &mut esp32_nvs_entries {
        entry.member = label.clone();
    }
    (esp32_images, esp32_partitions, esp32_nvs_entries)
}

/// Inspect an IoT firmware image (ZIP archives incl. members, containers,
/// filesystems, ESP32 headers/partitions/NVS, entropy).
pub fn inspect_iot_firmware(bytes: &[u8]) -> IotFirmwareReport {
    let report = Report::scan(bytes);
    let mut zip_members = Vec::new();
    let (containers, filesystems, esp32_images, esp32_partitions, esp32_nvs_entries) =
        if let Some(descent) = zip_descent(bytes, "", 0)
            && descent.from_central_directory
        {
            zip_members = descent.members;
            (
                descent.containers,
                descent.filesystems,
                descent.esp32_images,
                descent.esp32_partitions,
                descent.esp32_nvs,
            )
        } else {
            // LFH-fallback archives (or non-zips): keep the raw scan; a disk
            // image may embed complete archive headers inside its data.
            if zip_members.is_empty()
                && let Some(descent) = zip_descent(bytes, "", 0)
            {
                zip_members = descent.members;
            }
            // Not a ZIP: scan the raw image. A valid ZIP suppresses the raw
            // ESP32/container scans so compressed bytes cannot yield phantom
            // partition entries.
            let (esp32_images, esp32_partitions, esp32_nvs_entries) = esp32_scan(bytes, None);
            (
                scan_iot_containers(bytes),
                raw_filesystem_hits(bytes, &report),
                esp32_images,
                esp32_partitions,
                esp32_nvs_entries,
            )
        };
    let partitions = fs::parse_partitions(bytes);

    let avg_entropy = if report.entropy.is_empty() {
        0.0
    } else {
        report.entropy.iter().sum::<f32>() / report.entropy.len() as f32
    };

    IotFirmwareReport {
        total_bytes: bytes.len(),
        sha256: sha256_hex(bytes),
        containers,
        filesystems,
        esp32_images,
        esp32_partitions,
        esp32_nvs_entries,
        zip_members,
        partitions,
        avg_entropy,
    }
}

/// Stream-unpack containers and embedded filesystems (`SquashFS`, `UBIFS`, `YAFFS2`, `RomFS`, `ext2/4`,
/// `CramFS`, `JFFS2`, `CPIO/initramfs`) directly to `out_dir` while staying well below `< 120 MiB` Peak RSS.
pub fn unpack_iot_firmware(
    bytes: &[u8],
    out_dir: &Path,
    max_files: usize,
    max_bytes: usize,
) -> Result<IotUnpackReport, String> {
    std_fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all: {e}"))?;
    let containers = scan_iot_containers(bytes);
    let mut filesystems_unpacked = Vec::new();
    let mut all_metas = Vec::new();
    let mut total_extracted_bytes = 0usize;
    let mut skipped_filesystems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // 0. ZIP archives (OTA bundles): write decompressed members to zip/
    if let Some(archive) = parse_zip(bytes)
        && !archive.members.is_empty()
    {
        let mut entries = Vec::new();
        for member in archive.members.iter().take(max_files) {
            let Some(data) = extract_member(
                bytes,
                member,
                max_bytes.saturating_sub(total_extracted_bytes),
            ) else {
                continue;
            };
            total_extracted_bytes += data.len();
            entries.push(fs::FsEntry {
                path: member.name.clone(),
                is_dir: member.is_dir,
                symlink: None,
                size: data.len(),
                data,
            });
        }
        if !entries.is_empty()
            && let Ok(metas) = filesystems::write_entries_to_dir_with_warnings(
                &entries,
                &out_dir.join("zip"),
                &mut warnings,
            )
        {
            all_metas.extend(metas);
            filesystems_unpacked.push(format!("ZIP ({} members)", entries.len()));
        }
    }

    // 0b. Disk images (MBR/GPT): unpack FAT and EXT partitions in place
    let partitions = fs::parse_partitions(bytes);
    for part in &partitions {
        let Ok(start) = usize::try_from(part.start_offset) else {
            continue;
        };
        let end = start
            .saturating_add(usize::try_from(part.size_bytes).unwrap_or(usize::MAX))
            .min(bytes.len());
        let Some(slice) = bytes.get(start..end).filter(|s| s.len() > 2048) else {
            continue;
        };
        let budget_files = max_files.saturating_sub(all_metas.len());
        let budget_bytes = max_bytes.saturating_sub(total_extracted_bytes);
        if budget_files == 0 || budget_bytes == 0 {
            skipped_filesystems.push(format!("{}@{start} ({})", part.name, part.kind));
            continue;
        }
        let (label, result) = match fs::parse_fat(slice, budget_files, budget_bytes) {
            Ok(entries) if !entries.is_empty() => {
                (format!("FAT {}@0x{start:x}", part.name), Ok(entries))
            }
            Ok(_) => (
                format!("FAT {}@0x{start:x}", part.name),
                Err("FAT volume yielded no entries".into()),
            ),
            Err(e) => match fs::parse_ext(slice, budget_files, budget_bytes) {
                Ok(entries) if !entries.is_empty() => {
                    (format!("EXT {}@0x{start:x}", part.name), Ok(entries))
                }
                Ok(_) => (
                    format!("EXT {}@0x{start:x}", part.name),
                    Err("EXT superblock yielded no entries".into()),
                ),
                Err(e2) => (
                    format!("{}@0x{start:x}", part.name),
                    Err(format!("{}; {e2}", e.split(':').next().unwrap_or(&e))),
                ),
            },
        };
        let Ok(entries) = result else {
            continue;
        };
        let sub_dir = out_dir.join(label.split('@').next().unwrap_or("fs").to_lowercase());
        match filesystems::write_entries_to_dir_with_warnings(&entries, &sub_dir, &mut warnings) {
            Ok(metas) => {
                total_extracted_bytes += metas.iter().map(|m| m.size).sum::<usize>();
                all_metas.extend(metas);
                filesystems_unpacked.push(label);
            }
            Err(e) => skipped_filesystems.push(format!("write failed: {e}")),
        }
    }

    // 1. Stream SquashFS regions directly to disk (handles OpenWrt TRX/uImage/TP-Link/Netgear/raw)
    let mut sqsh_offsets: Vec<usize> = memmem::find_iter(bytes, b"hsqs")
        .chain(memmem::find_iter(bytes, b"sqsh"))
        .take(8)
        .collect();
    sqsh_offsets.sort_unstable();
    sqsh_offsets.dedup();
    for (idx, off) in sqsh_offsets.into_iter().enumerate() {
        let sub_dir = if idx == 0 {
            out_dir.join("rootfs")
        } else {
            out_dir.join(format!("rootfs_{idx}"))
        };
        if let Ok(metas) = filesystems::stream_squashfs_to_dir_with_warnings(
            &bytes[off..],
            &sub_dir,
            max_files.saturating_sub(all_metas.len()),
            max_bytes.saturating_sub(total_extracted_bytes),
            &mut warnings,
        ) && !metas.is_empty()
        {
            total_extracted_bytes += metas.iter().map(|m| m.size).sum::<usize>();
            all_metas.extend(metas);
            filesystems_unpacked.push(format!("SquashFS@0x{off:x}"));
        }
    }

    // 1b. LittleFS volumes (Meshtastic/ESP32 config storage, Tasmota rules, ...)
    for (idx, vol) in find_littlefs_volumes(bytes).into_iter().take(4).enumerate() {
        let sub_dir = if idx == 0 {
            out_dir.join("littlefs")
        } else {
            out_dir.join(format!("littlefs_{idx}"))
        };
        if let Ok(entries) = read_littlefs_entries(bytes, &vol, max_files, max_bytes)
            && !entries.is_empty()
            && let Ok(metas) =
                filesystems::write_entries_to_dir_with_warnings(&entries, &sub_dir, &mut warnings)
        {
            total_extracted_bytes += metas.iter().map(|m| m.size).sum::<usize>();
            all_metas.extend(metas);
            filesystems_unpacked.push(format!("LittleFS@0x{:x}", vol.offset));
        }
    }

    // 2. Write container segments (kernel, dtb, uImage payloads, etc.) if small enough within budget
    for (idx, c) in containers.iter().enumerate() {
        for seg in &c.segments {
            if let Some(slice) = bytes.get(seg.offset..seg.offset.saturating_add(seg.size))
                && total_extracted_bytes.saturating_add(slice.len()) <= max_bytes
            {
                let safe_name = seg
                    .name
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
                            ch
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>();
                let seg_dir = out_dir.join("segments");
                let _ = std_fs::create_dir_all(&seg_dir);
                let stem = format!(
                    "{}_{}_{}_0x{:x}",
                    idx,
                    c.format.replace([' ', '/'], "_"),
                    safe_name,
                    seg.offset
                );
                let seg_path = seg_dir.join(format!("{stem}.bin"));
                if std_fs::write(&seg_path, slice).is_ok() {
                    total_extracted_bytes += slice.len();
                    all_metas.push(UnpackedFileMeta {
                        path: format!("/segments/{stem}.bin"),
                        is_dir: false,
                        symlink: None,
                        size: slice.len(),
                        mode: 0o644,
                    });
                }
                let budget = max_bytes
                    .saturating_sub(total_extracted_bytes)
                    .min(64 * 1024 * 1024);
                if budget >= 64 && all_metas.len() < max_files {
                    let decomp = match seg.compression.as_deref() {
                        Some("gzip") => crate::decompress::decompress(
                            crate::decompress::Compression::Gzip,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("lzma") => crate::decompress::decompress(
                            crate::decompress::Compression::Lzma,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("bzip2") => crate::decompress::decompress(
                            crate::decompress::Compression::Bzip2,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("xz") => crate::decompress::decompress(
                            crate::decompress::Compression::Xz,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("zstd") => crate::decompress::decompress(
                            crate::decompress::Compression::Zstd,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("lz4") => crate::decompress::decompress(
                            crate::decompress::Compression::Lz4Frame,
                            slice,
                            budget,
                        )
                        .ok()
                        .map(|d| (".uncompressed", d)),
                        Some("lzo") => crate::lzo::decompress_lzo1x(slice, 0, budget)
                            .ok()
                            .map(|d| (".uncompressed", d)),
                        Some("none") if c.format == "uImage" => {
                            carve::find_embedded_uimage_lzma(slice, budget)
                                .map(|(_, d)| (".lzma.uncompressed", d))
                        }
                        _ => None,
                    };
                    if let Some((suffix, data)) = decomp
                        && !data.is_empty()
                        && total_extracted_bytes.saturating_add(data.len()) <= max_bytes
                    {
                        let fname = format!("{stem}{suffix}");
                        if std_fs::write(seg_dir.join(&fname), &data).is_ok() {
                            total_extracted_bytes += data.len();
                            all_metas.push(UnpackedFileMeta {
                                path: format!("/segments/{fname}"),
                                is_dir: false,
                                symlink: None,
                                size: data.len(),
                                mode: 0o644,
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. Fallback / additional filesystems (UBIFS, EXT, RomFS, CramFS, JFFS2, YAFFS2, initramfs)
    if filesystems_unpacked.is_empty() {
        let mut try_write = |label: &str, entries: Vec<fs::FsEntry>| {
            if !entries.is_empty()
                && let Ok(metas) = filesystems::write_entries_to_dir_with_warnings(
                    &entries,
                    &out_dir.join("rootfs"),
                    &mut warnings,
                )
            {
                total_extracted_bytes += metas.iter().map(|m| m.size).sum::<usize>();
                all_metas.extend(metas);
                filesystems_unpacked.push(label.to_string());
            }
        };

        if let Ok(entries) = parse_ubifs(bytes, max_files, max_bytes) {
            try_write("UBIFS", entries);
        } else if let Some(ext_off) =
            (0..bytes.len().saturating_sub(2048))
                .step_by(512)
                .find(|&o| {
                    bytes.get(o + 1024 + 56..o + 1024 + 58) == Some(&[0x53, 0xEF])
                        && validate_ext_superblock(bytes, o + 1024).is_some()
                })
            && let Ok(entries) = fs::parse_ext(&bytes[ext_off..], max_files, max_bytes)
        {
            try_write(&format!("EXT@0x{ext_off:x}"), entries);
        } else if let Some(rom_off) = memmem::find(bytes, b"-rom1fs-")
            && let Ok(entries) = fs::parse_romfs(&bytes[rom_off..], max_files, max_bytes)
        {
            try_write(&format!("RomFS@0x{rom_off:x}"), entries);
        } else if let Ok(entries) = parse_initramfs(bytes, max_files, max_bytes) {
            try_write("CPIO/initramfs", entries);
        } else if let Ok(entries) = parse_yaffs2(bytes, max_files, max_bytes) {
            try_write("YAFFS2", entries);
        } else if let Some(cram_off) =
            memmem::find(bytes, b"Compressed ROMFS").and_then(|o| o.checked_sub(16))
            && let Ok(entries) = fs::parse_cramfs(&bytes[cram_off..], max_files, max_bytes)
        {
            try_write(&format!("CramFS@0x{cram_off:x}"), entries);
        } else if let Some(jffs_off) = memmem::find(bytes, &[0x85, 0x19, 0x01, 0xE0])
            && let Ok(entries) = fs::parse_jffs2(&bytes[jffs_off..], max_files, max_bytes)
        {
            try_write(&format!("JFFS2@0x{jffs_off:x}"), entries);
        }
    }

    // 4. Validated raw stream carving for monolithic ESP32 / RTOS images when no
    //    filesystem or archive yielded files.
    if filesystems_unpacked.is_empty() {
        let (esp32_images, _, _) = esp32_scan(bytes, None);
        let regions: Vec<(usize, usize)> = if !esp32_images.is_empty() {
            esp32_images
                .iter()
                .flat_map(|img| img.segments.iter())
                .filter(|seg| !seg.executable && seg.size > 0)
                .filter_map(|seg| {
                    let start = seg.file_offset.min(bytes.len());
                    let end = start.saturating_add(seg.size as usize).min(bytes.len());
                    (start < end).then_some((start, end))
                })
                .collect()
        } else {
            vec![(0, bytes.len().min(64 * 1024 * 1024))]
        };
        let budget_files = max_files.saturating_sub(all_metas.len());
        let budget_bytes = max_bytes.saturating_sub(total_extracted_bytes);
        let carved = carve::carve_validated_streams(bytes, &regions, budget_files, budget_bytes);
        if !carved.is_empty() {
            let carved_dir = out_dir.join("carved");
            if std_fs::create_dir_all(&carved_dir).is_ok() {
                let mut carved_count = 0usize;
                for asset in carved {
                    let filename = match &asset.suggested_name {
                        Some(stem) => format!("carved_0x{:06x}_{stem}.{}", asset.offset, asset.ext),
                        None => format!("carved_0x{:06x}.{}", asset.offset, asset.ext),
                    };
                    let path = carved_dir.join(&filename);
                    if std_fs::write(&path, &asset.data).is_ok() {
                        carved_count += 1;
                        total_extracted_bytes += asset.data.len();
                        all_metas.push(UnpackedFileMeta {
                            path: format!("/carved/{filename}"),
                            is_dir: false,
                            symlink: None,
                            size: asset.data.len(),
                            mode: 0o644,
                        });
                    }
                }
                if carved_count > 0 {
                    filesystems_unpacked.push(format!("CarvedAssets ({carved_count} files)"));
                }
            }
        }

        // 4b. Monolithic ESP-IDF app images: export each parsed segment + manifest.json
        for (img_idx, img) in esp32_images.iter().enumerate() {
            let esp_dir = out_dir.join(format!("esp32_image_{img_idx}"));
            if std_fs::create_dir_all(&esp_dir).is_err() {
                skipped_filesystems.push(format!("ESP-IDF image {img_idx}: mkdir failed"));
                continue;
            }
            let mut seg_manifest = Vec::new();
            let mut written_segs = 0usize;
            for seg in &img.segments {
                let Some(slice) = bytes
                    .get(seg.file_offset..seg.file_offset.saturating_add(seg.size as usize))
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if all_metas.len() >= max_files
                    || total_extracted_bytes.saturating_add(slice.len()) > max_bytes
                {
                    skipped_filesystems.push(format!(
                        "ESP-IDF image {img_idx} seg{}: budget exceeded",
                        seg.index
                    ));
                    break;
                }
                let region = esp32::segment_region_name(img.chip_id, seg.load_addr, seg.executable);
                let filename = format!("seg{}_{}_0x{:08x}.bin", seg.index, region, seg.load_addr);
                let seg_path = esp_dir.join(&filename);
                if std_fs::write(&seg_path, slice).is_ok() {
                    total_extracted_bytes += slice.len();
                    written_segs += 1;
                    all_metas.push(UnpackedFileMeta {
                        path: format!("/esp32_image_{img_idx}/{filename}"),
                        is_dir: false,
                        symlink: None,
                        size: slice.len(),
                        mode: 0o644,
                    });
                    seg_manifest.push(serde_json::json!({
                        "index": seg.index,
                        "filename": filename,
                        "region": region,
                        "load_addr": format!("0x{:08x}", seg.load_addr),
                        "file_offset": seg.file_offset,
                        "size": seg.size,
                        "executable": seg.executable,
                        "sha256": seg.sha256,
                    }));
                }
            }
            if written_segs > 0 {
                let manifest = serde_json::json!({
                    "chip_name": img.chip_name,
                    "chip_id": img.chip_id,
                    "architecture": img.architecture,
                    "entry_addr": format!("0x{:08x}", img.entry_addr),
                    "idf_ver": img.app_desc.as_ref().map(|d| d.idf_ver.as_str()),
                    "project_name": img.app_desc.as_ref().map(|d| d.project_name.as_str()),
                    "version": img.app_desc.as_ref().map(|d| d.version.as_str()),
                    "flash_size": img.flash_size,
                    "checksum_valid": img.checksum_valid,
                    "sha256_valid": img.sha256_valid,
                    "segments": seg_manifest,
                });
                let mut wrote_manifest = false;
                if let Ok(mbytes) = serde_json::to_vec_pretty(&manifest)
                    && all_metas.len() < max_files
                    && total_extracted_bytes.saturating_add(mbytes.len()) <= max_bytes
                    && std_fs::write(esp_dir.join("manifest.json"), &mbytes).is_ok()
                {
                    total_extracted_bytes += mbytes.len();
                    all_metas.push(UnpackedFileMeta {
                        path: format!("/esp32_image_{img_idx}/manifest.json"),
                        is_dir: false,
                        symlink: None,
                        size: mbytes.len(),
                        mode: 0o644,
                    });
                    wrote_manifest = true;
                }
                let label = if wrote_manifest {
                    format!("ESP-IDF ({written_segs} segments + manifest)")
                } else {
                    format!("ESP-IDF ({written_segs} segments)")
                };
                filesystems_unpacked.push(label);
            }
        }
    }

    let extracted_dirs = all_metas.iter().filter(|m| m.is_dir).count();
    let extracted_symlinks = all_metas.iter().filter(|m| m.symlink.is_some()).count();
    let extracted_files = all_metas
        .iter()
        .filter(|m| !m.is_dir && m.symlink.is_none())
        .count();
    let rejected_symlinks = warnings
        .iter()
        .filter(|w| w.starts_with("Rejected unsafe symlink "))
        .count();
    let sample_files = all_metas.into_iter().take(64).collect();

    Ok(IotUnpackReport {
        out_dir: out_dir.display().to_string(),
        total_input_bytes: bytes.len(),
        containers_found: containers.len(),
        filesystems_unpacked,
        extracted_files,
        extracted_dirs,
        extracted_symlinks,
        total_extracted_bytes,
        skipped_filesystems,
        rejected_symlinks,
        warnings,
        sample_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression as FlateLevel, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn parses_trx_uimage_fit_tplink_netgear_dlink_seama_and_cfe() {
        // 1. TRX v1
        let mut trx = vec![0u8; 64];
        trx[..4].copy_from_slice(b"HDR0");
        trx[4..8].copy_from_slice(&64u32.to_le_bytes());
        trx[12..16].copy_from_slice(&(1u32 << 16).to_le_bytes());
        trx[16..20].copy_from_slice(&28u32.to_le_bytes());
        trx[20..24].copy_from_slice(&44u32.to_le_bytes());
        let crc = crc32fast::hash(&trx[12..]);
        trx[8..12].copy_from_slice(&crc.to_le_bytes());
        let h = parse_trx(&trx, 0).expect("trx");
        assert_eq!(h.checksum_valid, Some(true));
        assert_eq!(h.segments.len(), 2);

        // 2. Netgear CHK
        let mut chk = vec![0u8; 64 + 16 + 16];
        chk[..4].copy_from_slice(b"*#$^");
        chk[4..8].copy_from_slice(&64u32.to_be_bytes());
        chk[16..20].copy_from_slice(&16u32.to_be_bytes());
        chk[20..24].copy_from_slice(&16u32.to_be_bytes());
        chk[40..48].copy_from_slice(b"U12H2400");
        let h = parse_netgear_chk(&chk, 0).expect("netgear chk");
        assert_eq!(
            h.metadata.get("board_id").map(String::as_str),
            Some("U12H2400")
        );
        assert_eq!(h.segments.len(), 2);

        // 3. TP-Link SafeLoader
        let sl = b"fwup-ptn os-image base 0x00100 size 0x00020\nfwup-ptn file-system base 0x00120 size 0x00040\n";
        let mut sl_buf = sl.to_vec();
        sl_buf.resize(0x160, 0);
        let h = parse_tplink_safeloader(&sl_buf, 0).expect("safeloader");
        assert_eq!(h.segments.len(), 2);

        // 4. SEAMA
        let mut seama = vec![0u8; 32 + 12 + 8];
        seama[..4].copy_from_slice(&0x5EA3_A417_u32.to_be_bytes());
        seama[6..8].copy_from_slice(&12u16.to_be_bytes());
        seama[8..12].copy_from_slice(&8u32.to_be_bytes());
        seama[32..44].copy_from_slice(b"type=rootfs\0");
        let h = parse_seama(&seama, 0).expect("seama");
        assert_eq!(h.metadata.get("type").map(String::as_str), Some("rootfs"));

        // 5. CFE + FLSH NVRAM
        let mut nv = b"FLSH".to_vec();
        nv.extend_from_slice(&40u32.to_le_bytes());
        nv.resize(20, 0);
        nv.extend_from_slice(b"boardtype=0x0646\0\0\0\0");
        let h = parse_cfe_nvram(&nv, 0).expect("cfe nvram");
        assert_eq!(
            h.metadata.get("boardtype").map(String::as_str),
            Some("0x0646")
        );
    }

    #[test]
    fn parses_ubifs_yaffs2_initramfs_and_esp32_nvs_ota() {
        // 1. Compressed gzipped CPIO initramfs
        let mut cpio = Vec::new();
        let name = b"etc/config\0";
        let data = b"config system\n";
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1,
            0o100644,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            name.len(),
            0
        );
        cpio.extend_from_slice(hdr.as_bytes());
        cpio.extend_from_slice(name);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }
        cpio.extend_from_slice(data);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }
        let trailer = b"TRAILER!!!\0";
        let thdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            trailer.len(),
            0
        );
        cpio.extend_from_slice(thdr.as_bytes());
        cpio.extend_from_slice(trailer);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }
        let mut gz = GzEncoder::new(Vec::new(), FlateLevel::default());
        gz.write_all(&cpio).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let entries = parse_initramfs(&gz_bytes, 64, 1024 * 1024).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "etc/config");
        assert_eq!(entries[0].data, data);

        // 2. ESP32 image + NVS + OTA diff
        let make_esp = |chip_id: u16, code: &[u8]| -> Vec<u8> {
            let mut img = vec![0u8; 24];
            img[0] = 0xE9;
            img[1] = 1;
            img[4..8].copy_from_slice(&0x400D_0010_u32.to_le_bytes());
            img[12..14].copy_from_slice(&chip_id.to_le_bytes());
            img[23] = 0;
            img.extend_from_slice(&0x400D_0000_u32.to_le_bytes());
            img.extend_from_slice(&(code.len() as u32).to_le_bytes());
            img.extend_from_slice(code);
            let mut xor = 0xEFu8;
            for &b in code {
                xor ^= b;
            }
            let padded = (img.len() + 16) & !15;
            img.resize(padded, 0);
            img[padded - 1] = xor;
            img
        };
        let a = make_esp(0x0000, &[0x36, 0x41, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00]);
        let b = make_esp(0x0005, &[0x13, 0x01, 0x01, 0xff, 0x67, 0x80, 0x00, 0x00]);
        let info_a = parse_esp32_image(&a, 0).unwrap();
        assert!(info_a.checksum_valid);
        assert_eq!(info_a.chip_id, 0x0000);
        let diff = diff_esp32_ota_partitions(&a, &b).unwrap();
        assert_eq!(diff.changed_segments, 1);

        // 3. ESP32 NVS page
        let mut page = vec![0xFFu8; 4096];
        page[0..4].copy_from_slice(&0xFFFF_FFFE_u32.to_le_bytes()); // active
        page[4..8].copy_from_slice(&1u32.to_le_bytes());
        // Entry 0 (ns=0, U8=0x01, span=1, key="wifi", val=1), Entry 1 (ns=1, STR=0x21, span=2, key="ssid", len=5)
        page[32] = 0b11_11_10_10; // idx 0, 1 written; idx 2 data
        page[32] = 0b11_10_10_10; // idx 0, 1, 2 written
        let e0 = &mut page[64..96];
        e0[0] = 0;
        e0[1] = 0x01;
        e0[2] = 1;
        e0[8..12].copy_from_slice(b"wifi");
        e0[12..24].fill(0);
        e0[24] = 1;
        let e1 = &mut page[96..128];
        e1[0] = 1;
        e1[1] = 0x21;
        e1[2] = 2;
        e1[8..12].copy_from_slice(b"ssid");
        e1[12..24].fill(0);
        e1[24..26].copy_from_slice(&5u16.to_le_bytes());
        page[128..133].copy_from_slice(b"HoZAP");
        let nvs = parse_esp32_nvs(&page);
        assert_eq!(nvs.len(), 1);
        assert_eq!(nvs[0].namespace, "wifi");
        assert_eq!(nvs[0].key, "ssid");
        assert_eq!(nvs[0].value, "HoZAP");
    }

    #[test]
    fn detects_mbr_partitions_and_validates_ext_superblocks() {
        // MBR with two entries (FAT32 LBA + Linux) and a 0x55AA signature.
        let mut img = vec![0u8; 512];
        img[446 + 4] = 0x0C;
        img[446 + 8..446 + 12].copy_from_slice(&16384u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1024u32.to_le_bytes());
        img[446 + 16 + 4] = 0x83;
        img[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&20480u32.to_le_bytes());
        img[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&2048u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;
        // A genuine ext4 superblock inside the Linux partition.
        let part_off = 20480 * 512;
        let mut part = vec![0u8; 4096];
        let sb = &mut part[1024..1280];
        sb[0..4].copy_from_slice(&156800u32.to_le_bytes()); // inodes_count
        sb[4..8].copy_from_slice(&32768u32.to_le_bytes()); // blocks_per_group
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // log block size (4096)
        sb[40..44].copy_from_slice(&8192u32.to_le_bytes()); // inodes_per_group
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[120..126].copy_from_slice(b"rootfs");
        img.resize(part_off, 0);
        img.extend_from_slice(&part);
        // A magic-only collision inside the FAT partition's file data.
        let junk = 16384 * 512 + 100 * 512;
        img[junk + 1024 + 56] = 0x53;
        img[junk + 1024 + 57] = 0xEF;

        let report = inspect_iot_firmware(&img);
        assert_eq!(report.partitions.len(), 2);
        assert_eq!(report.partitions[0].start_offset, 16384 * 512);
        assert_eq!(report.partitions[1].start_offset, part_off as u64);
        let verified: Vec<_> = report
            .filesystems
            .iter()
            .filter(|f| f.detail.contains("verified"))
            .collect();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].offset, part_off);
        assert!(verified[0].detail.contains("rootfs"));
        assert_eq!(
            report
                .filesystems
                .iter()
                .filter(|f| f.detail.contains("inconsistent"))
                .count(),
            1
        );
    }

    fn make_uimage(ih_comp: u8, name: &str, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        hdr[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        hdr[16..20].copy_from_slice(&0x8000_1000u32.to_be_bytes());
        hdr[20..24].copy_from_slice(&0x8000_1000u32.to_be_bytes());
        hdr[24..28].copy_from_slice(&crc32fast::hash(payload).to_be_bytes());
        hdr[28] = 5; // linux
        hdr[29] = 5; // mips
        hdr[30] = 2; // kernel
        hdr[31] = ih_comp;
        let nb = name.as_bytes();
        let copy_len = nb.len().min(31);
        hdr[32..32 + copy_len].copy_from_slice(&nb[..copy_len]);
        let hcrc = crc32fast::hash(&hdr);
        hdr[4..8].copy_from_slice(&hcrc.to_be_bytes());
        let mut out = Vec::with_capacity(64 + payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        out
    }

    /// Minimal literal-only LZMA-alone encoder with OpenWrt MIPS properties
    /// `props = 0x6d` (`lc = 1, lp = 2, pb = 2`) for unit tests.
    fn encode_lzma_props_6d(input: &[u8]) -> Vec<u8> {
        struct Rc {
            out: Vec<u8>,
            range: u32,
            low: u64,
            cache: u8,
            cachesz: u32,
        }
        impl Rc {
            fn write_low(&mut self) {
                if self.low < 0xFF00_0000 || self.low > 0xFFFF_FFFF {
                    let mut tmp = self.cache;
                    loop {
                        self.out.push(tmp.wrapping_add((self.low >> 32) as u8));
                        tmp = 0xFF;
                        self.cachesz -= 1;
                        if self.cachesz == 0 {
                            break;
                        }
                    }
                    self.cache = (self.low >> 24) as u8;
                }
                self.cachesz += 1;
                self.low = (self.low << 8) & 0xFFFF_FFFF;
            }
            fn encode_bit(&mut self, prob: &mut u16, bit: bool) {
                let bound = (self.range >> 11) * u32::from(*prob);
                if bit {
                    *prob -= *prob >> 5;
                    self.low += u64::from(bound);
                    self.range -= bound;
                } else {
                    *prob += (0x800u16 - *prob) >> 5;
                    self.range = bound;
                }
                while self.range < 0x0100_0000 {
                    self.range <<= 8;
                    self.write_low();
                }
            }
            fn finish(&mut self) {
                for _ in 0..5 {
                    self.write_low();
                }
            }
        }
        let mut out = Vec::with_capacity(13 + input.len());
        out.push(0x6d); // lc=1, lp=2, pb=2
        out.extend_from_slice(&0x0080_0000u32.to_le_bytes()); // 8 MiB dict
        out.extend_from_slice(&(input.len() as u64).to_le_bytes());
        let mut rc = Rc {
            out,
            range: 0xFFFF_FFFF,
            low: 0,
            cache: 0,
            cachesz: 1,
        };
        let mut is_match = [0x400u16; 4];
        let mut lit_probs = [[0x400u16; 0x300]; 8]; // 1 << (lc + lp) = 8
        let mut prev = 0u8;
        for (pos, &byte) in input.iter().enumerate() {
            rc.encode_bit(&mut is_match[pos & 3], false);
            let lit_state = ((pos & 3) << 1) | usize::from(prev >> 7);
            let probs = &mut lit_probs[lit_state];
            let mut sym = 1usize;
            for i in 0..8 {
                let bit = ((byte >> (7 - i)) & 1) != 0;
                rc.encode_bit(&mut probs[sym], bit);
                sym = (sym << 1) | usize::from(bit);
            }
            prev = byte;
        }
        rc.finish();
        rc.out
    }

    #[test]
    fn unpack_uimage_header_compressed_gzip_and_lzma() {
        let payload = b"Hand of Zeus uImage kernel payload! ".repeat(256);

        let mut gz = GzEncoder::new(Vec::new(), FlateLevel::default());
        gz.write_all(&payload).unwrap();
        let gz_img = make_uimage(1, "kernel-gz", &gz.finish().unwrap());
        let gz_dir = tempfile::tempdir().unwrap();
        let _ = unpack_iot_firmware(&gz_img, gz_dir.path(), 64, 16 * 1024 * 1024).unwrap();
        let gz_uncomp = std_fs::read_dir(gz_dir.path().join("segments"))
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().ends_with(".uncompressed"))
            .expect("gzip .uncompressed missing");
        assert_eq!(std_fs::read(gz_uncomp.path()).unwrap(), payload);

        let mut lzma_bytes = Vec::new();
        lzma_rs::lzma_compress(&mut std::io::Cursor::new(&payload), &mut lzma_bytes).unwrap();
        let lzma_img = make_uimage(3, "kernel-lzma", &lzma_bytes);
        let lzma_dir = tempfile::tempdir().unwrap();
        let _ = unpack_iot_firmware(&lzma_img, lzma_dir.path(), 64, 16 * 1024 * 1024).unwrap();
        let lzma_uncomp = std_fs::read_dir(lzma_dir.path().join("segments"))
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().ends_with(".uncompressed"))
            .expect("lzma .uncompressed missing");
        assert_eq!(std_fs::read(lzma_uncomp.path()).unwrap(), payload);
    }

    #[test]
    fn unpack_uimage_embedded_openwrt_lzma_props_6d() {
        let mut kernel = Vec::with_capacity(8192);
        kernel.extend_from_slice(b"Linux version 5.15.167 (openwrt-test)\n");
        while kernel.len() < 8192 {
            let i = kernel.len();
            kernel.push(((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8);
        }
        let mut payload = vec![0x24u8; 512]; // synthetic MIPS loader stub
        payload.extend_from_slice(&encode_lzma_props_6d(&kernel));
        let img = make_uimage(0, "MIPS OpenWrt Test", &payload);

        let hdr = parse_uimage_legacy(&img, 0).expect("parse uImage");
        assert_eq!(
            hdr.metadata.get("compression").map(String::as_str),
            Some("none")
        );
        assert_eq!(
            hdr.metadata.get("embedded_compression").map(String::as_str),
            Some("lzma")
        );
        assert_eq!(
            hdr.metadata.get("embedded_lzma_offset").map(String::as_str),
            Some("0x240")
        );

        let dir = tempfile::tempdir().unwrap();
        let _ = unpack_iot_firmware(&img, dir.path(), 64, 16 * 1024 * 1024).unwrap();
        let out_file = std_fs::read_dir(dir.path().join("segments"))
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(".lzma.uncompressed")
            })
            .expect(".lzma.uncompressed missing");
        assert_eq!(std_fs::read(out_file.path()).unwrap(), kernel);
    }

    #[test]
    fn unpack_uimage_uncompressed_negative_control() {
        let zeros = vec![0u8; 16384];
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let noise: Vec<u8> = (0..16384)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 33) as u8
            })
            .collect();
        for (name, data) in [("zero-blob", &zeros), ("noise-blob", &noise)] {
            let img = make_uimage(0, name, data);
            let hdr = parse_uimage_legacy(&img, 0).expect("parse uImage");
            assert!(
                !hdr.metadata.contains_key("embedded_compression"),
                "{name} unexpectedly flagged embedded_compression"
            );
            let dir = tempfile::tempdir().unwrap();
            let _ = unpack_iot_firmware(&img, dir.path(), 64, 16 * 1024 * 1024).unwrap();
            let bad = std_fs::read_dir(dir.path().join("segments"))
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().contains("uncompressed"));
            assert!(!bad, "{name} produced bogus uncompressed artifact");
        }
    }

    #[test]
    fn unpack_esp32_image_exports_segments_and_manifest() {
        let mut img = vec![0u8; 24];
        img[0] = 0xE9; // magic
        img[1] = 2; // 2 segments
        img[2] = 0x02; // DIO
        img[3] = 0x2F; // 4MB, 80MHz
        img[4..8].copy_from_slice(&0x4037_689Cu32.to_le_bytes()); // entry
        img[12..14].copy_from_slice(&0x0009u16.to_le_bytes()); // ESP32-S3
        img[23] = 0; // no hash appended

        let mut xor_sum: u8 = 0xEF;
        let drom_data = b"Hello MQTT\0\0\0\0\0\0";
        let irom_data = [0x36u8, 0x61, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00];
        for (la, payload) in [
            (0x3C15_0020u32, &drom_data[..]),
            (0x4200_0020u32, &irom_data[..]),
        ] {
            img.extend_from_slice(&la.to_le_bytes());
            img.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            for &b in payload {
                xor_sum ^= b;
            }
            img.extend_from_slice(payload);
        }
        let padded_end = (img.len() + 16) & !15;
        img.resize(padded_end, 0);
        img[padded_end - 1] = xor_sum;

        let dir = tempfile::tempdir().unwrap();
        let report = unpack_iot_firmware(&img, dir.path(), 64, 16 * 1024 * 1024).unwrap();
        assert_eq!(report.extracted_files, 3, "2 segments + manifest.json");
        assert!(
            report
                .filesystems_unpacked
                .iter()
                .any(|s| s.contains("ESP-IDF (2 segments + manifest)")),
            "{:?}",
            report.filesystems_unpacked
        );
        let esp_dir = dir.path().join("esp32_image_0");
        assert!(esp_dir.join("seg0_drom_0x3c150020.bin").exists());
        assert!(esp_dir.join("seg1_irom_0x42000020.bin").exists());
        let manifest: serde_json::Value =
            serde_json::from_slice(&std_fs::read(esp_dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["chip_id"], 9);
        assert_eq!(manifest["entry_addr"], "0x4037689c");
        assert_eq!(manifest["segments"].as_array().unwrap().len(), 2);
        assert_eq!(manifest["checksum_valid"], true);
    }
}
