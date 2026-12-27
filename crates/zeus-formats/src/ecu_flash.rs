#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeus_core::{
    ByteSource, ByteSourceBuilder,
    arch::{Architecture, Endian, Layout, RawOptions, Section, Symbol, SymbolKind},
    mapping::{BankController, MemoryBank, set_tricore_ovc},
};

pub mod boot_headers;
pub mod containers;

pub use boot_headers::{
    AurixUcbInfo, BootSecurityIssue, BootSecurityReport, NxpBootHeaderInfo, Rh850OpbtInfo,
    scan_aurix_ucbs, scan_boot_security_headers, scan_nxp_boot_headers, scan_rh850_opbt,
};
pub use containers::{
    FlashBlockInspection, FlashInspectionReport, OemBlockHeaderInfo, additive_checksum_16,
    additive_checksum_32, decompress_automotive_lz77, decompress_automotive_rle,
    inspect_flash_container, inspect_layout_flash, looks_like_bmw_flash, looks_like_frf,
    looks_like_gbf, looks_like_oem_block_header, parse_bmw_flash, parse_frf, parse_gbf,
    parse_oem_block_container, scan_embedded_oem_block_headers, shannon_entropy,
};

pub(crate) const MAX_CONTAINER_EXPANDED: usize = 64 * 1024 * 1024;
pub const ASSEMBLED_FLASH_FORMAT: &str = "ECU flash assembly";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashPartition {
    pub name: String,
    pub path: PathBuf,
    /// When present, treat the file as raw bytes at this address.
    pub base: Option<u64>,
    pub executable: Option<bool>,
    pub writable: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashCore {
    pub name: String,
    pub architecture: Architecture,
    pub endian: Option<Endian>,
    /// Size of each cached/uncached PFlash address window on TriCore.
    pub pflash_size: Option<u64>,
    pub entry: Option<u64>,
    #[serde(default)]
    pub entries: BTreeMap<String, u64>,
    pub partitions: Vec<FlashPartition>,
    #[serde(default)]
    pub ovc: Vec<OvcRegisters>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OvcRegisters {
    pub block: u8,
    pub rabr: u32,
    pub otar: u32,
    pub omask: u32,
    /// Optional dumped memory window for the selected OMEM (e.g. device-specific EMEM).
    pub memory_base: Option<u64>,
    pub uncached_memory_base: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashDiagnosticKind {
    Gap,
    Overlap,
    EncryptedBlock,
    HighEntropyBlock,
    CompressedBlock,
    ChecksumMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlashDiagnostic {
    pub core: String,
    pub kind: FlashDiagnosticKind,
    pub start: u64,
    /// Exclusive.
    pub end: u64,
    pub previous_partition: String,
    pub next_partition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub struct AssembledFlash {
    pub bytes: ByteSource,
    pub layout: Layout,
    pub diagnostics: Vec<FlashDiagnostic>,
    pub sources: Vec<FlashSource>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlashSource {
    pub core: String,
    pub partition: String,
    pub path: PathBuf,
    pub format: String,
    pub sha256: String,
    pub size: usize,
    pub extents: Vec<FlashSourceExtent>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlashSourceExtent {
    pub address: u64,
    pub packed_offset: usize,
    pub file_offset: Option<usize>,
    pub size: usize,
}

fn tricore_flash_alias(address: u64, pflash_size: u64) -> Option<u64> {
    [0x8000_0000, 0xA000_0000]
        .into_iter()
        .any(|base| (base..base + pflash_size).contains(&address))
        .then_some(address ^ 0x2000_0000)
}

fn flash_diagnostics(
    core: &FlashCore,
    sections: &[Section],
    pflash_size: u64,
) -> Vec<FlashDiagnostic> {
    let mut ranges: Vec<_> = sections
        .iter()
        .map(|s| {
            let start = if tricore_flash_alias(s.address, pflash_size).is_some() {
                s.address & !0x2000_0000
            } else {
                s.address
            };
            (start, start + s.size, s.group.as_str())
        })
        .collect();
    ranges.sort_unstable();
    let mut diagnostics = Vec::new();
    let Some(&(first_start, first_end, first_partition)) = ranges.first() else {
        return diagnostics;
    };
    let mut covered = (first_start, first_end, first_partition);
    for (start, end, partition) in ranges.into_iter().skip(1) {
        let (previous_start, previous_end, previous_partition) = covered;
        if start != previous_end {
            let (kind, lo, hi) = if start < previous_end {
                (
                    FlashDiagnosticKind::Overlap,
                    start.max(previous_start),
                    end.min(previous_end),
                )
            } else {
                (FlashDiagnosticKind::Gap, previous_end, start)
            };
            diagnostics.push(FlashDiagnostic {
                core: core.name.clone(),
                kind,
                start: lo,
                end: hi,
                previous_partition: previous_partition.to_owned(),
                next_partition: partition.to_owned(),
                detail: None,
            });
        }
        if end > previous_end {
            covered = (start, end, partition);
        }
    }
    diagnostics
}

fn flash_partition_layout(
    data: &[u8],
    part: &FlashPartition,
    architecture: Architecture,
    endian: Endian,
) -> Result<Layout, String> {
    if data.is_empty() {
        return Err("The partition is empty.".into());
    }
    if let Some(base) = part.base {
        let mut layout = Layout::new("Raw binary", architecture, endian, architecture.bits());
        layout.slice = 0..data.len();
        layout.entry = Some(base);
        layout.sections.push(Section {
            group: part.name.clone(),
            name: "raw".into(),
            address: base,
            size: data.len() as u64,
            offset: 0,
            file_size: data.len(),
            executable: true,
            writable: false,
            data: None,
        });
        return Ok(layout);
    }
    let layout = crate::binary::parse(data, None, None)?;
    match layout.format {
        "ELF" => {
            let compatible = layout.architecture == architecture
                || (layout.architecture == Architecture::Arm
                    && architecture == Architecture::Thumb)
                || (layout.architecture == Architecture::PowerPc32
                    && architecture == Architecture::PowerPcVle);
            if !compatible || layout.endian != endian {
                return Err(format!(
                    "ELF CPU or endianness ({:?}, {:?}) conflicts with the core ({architecture:?}, {endian:?}).",
                    layout.architecture, layout.endian
                ));
            }
        }
        "Ford/Volvo VBF" | "VAG SGO" | "VAG FRF" | "BMW Flash" | "GM/Stellantis GBF"
        | "OEM Block Flash" | "ASAM ODX-F" | "Intel HEX" | "Motorola S-Record" | "UF2" => {}
        _ => return Err(format!("Unsupported ECU flash format: {}.", layout.format)),
    }
    Ok(layout)
}

/// Pack file-backed extents while keeping their native addresses and sparse gaps.
pub fn assemble_flash_core(core: &FlashCore, directory: &Path) -> Result<AssembledFlash, String> {
    let architecture = core.architecture;
    let endian = core.endian.unwrap_or_else(|| architecture.default_endian());
    // TC3xx PFlash occupies up to 16 MiB. Other derivatives can supply their map.
    let pflash_size = if architecture == Architecture::TriCore {
        core.pflash_size.unwrap_or(16 * 1024 * 1024)
    } else {
        0
    };
    if pflash_size > 0x1000_0000 {
        return Err("TriCore PFlash exceeds its address segment.".into());
    }
    let mut layout = Layout::new(
        ASSEMBLED_FLASH_FORMAT,
        architecture,
        endian,
        architecture.bits(),
    );
    let mut bytes = ByteSourceBuilder::default();
    let mut sources = Vec::new();
    let mut partition_names = std::collections::BTreeSet::new();
    let mut default_entry = None;
    for part in &core.partitions {
        if part.name.trim().is_empty() || !partition_names.insert(&part.name) {
            return Err(format!(
                "Empty or duplicate partition name on {}.",
                core.name
            ));
        }
        let path = directory.join(&part.path);
        let partition = ByteSource::open_partition(&path)
            .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
        let input = flash_partition_layout(&partition, part, architecture, endian)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut source = FlashSource {
            core: core.name.clone(),
            partition: part.name.clone(),
            path: part.path.clone(),
            format: input.format.to_owned(),
            sha256: partition.sha256().map_err(|e| e.to_string())?,
            size: partition.len(),
            extents: Vec::new(),
        };
        let payload = &partition[input.slice.clone()];
        let first_section = layout.sections.len();
        for sec in input
            .sections
            .iter()
            .filter(|s| s.size > 0 && s.group != "TriCore Mirror")
        {
            let last = sec
                .address
                .checked_add(sec.size - 1)
                .filter(|&last| {
                    last < u64::MAX && (layout.bits > 32 || last <= u64::from(u32::MAX))
                })
                .ok_or_else(|| format!("Partition {} exceeds the address space.", part.name))?;
            if pflash_size != 0
                && [0x8000_0000, 0xA000_0000]
                    .into_iter()
                    .flat_map(|base| [base, base + pflash_size])
                    .any(|boundary| sec.address < boundary && boundary <= last)
            {
                return Err(format!(
                    "Partition {} crosses a TriCore PFlash window boundary.",
                    part.name
                ));
            }
            let data = sec.bytes(payload);
            if data.len() != sec.backed_size() || data.len() as u64 > sec.size {
                return Err(format!("Invalid byte extent in partition {}.", part.name));
            }
            let offset = bytes.len();
            let file_offset =
                (sec.data.is_none() && !data.is_empty()).then(|| input.slice.start + sec.offset);
            if let Some(file_offset) = file_offset {
                const COPY_BYTES: usize = 2 * 1024 * 1024;
                for start in (0..data.len()).step_by(COPY_BYTES) {
                    let window = partition
                        .read_window(file_offset + start, (data.len() - start).min(COPY_BYTES))
                        .map_err(|e| e.to_string())?;
                    bytes.append(&window).map_err(|e| e.to_string())?;
                }
            } else {
                bytes.append(data).map_err(|e| e.to_string())?;
            }
            source.extents.push(FlashSourceExtent {
                address: sec.address,
                packed_offset: offset,
                size: data.len(),
                file_offset,
            });
            layout.sections.push(Section {
                group: part.name.clone(),
                name: sec.name.clone(),
                address: sec.address,
                size: sec.size,
                offset,
                file_size: data.len(),
                executable: part.executable.unwrap_or(sec.executable),
                writable: part.writable.unwrap_or(sec.writable),
                data: None,
            });
        }
        let sections = &layout.sections[first_section..];
        if sections.is_empty() {
            return Err(format!(
                "Partition {} contains no loadable extents.",
                part.name
            ));
        }
        let is_code = |a| {
            sections
                .iter()
                .any(|s| s.executable && s.contains_file_address(a))
        };
        default_entry = default_entry.or(input
            .entry
            .map(|a| align_code(architecture, a))
            .filter(|&a| is_code(a)));
        layout
            .function_starts
            .extend(input.function_starts.into_iter().filter(|&a| is_code(a)));
        layout.symbols.extend(input.symbols.into_iter().filter(|s| {
            s.address
                .is_some_and(|a| sections.iter().any(|sec| sec.contains(a)))
        }));
        if input.architecture == architecture && part.executable != Some(false) {
            layout.mode_spans.extend(input.mode_spans);
        }
        sources.push(source);
    }
    if layout.sections.is_empty() {
        return Err(format!("Core {} has no flash partitions.", core.name));
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.mode_spans.sort_by_key(|span| span.start);
    let diagnostics = flash_diagnostics(core, &layout.sections, pflash_size);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.slice = 0..bytes.len();
    if diagnostics
        .iter()
        .any(|d| d.kind == FlashDiagnosticKind::Overlap)
    {
        return Ok(AssembledFlash {
            bytes: bytes.finish().map_err(|e| e.to_string())?,
            layout,
            diagnostics,
            sources,
        });
    }

    mirror_tricore_flash(&mut layout, pflash_size, false);
    layout.entry = if let Some(entry) = core.entry {
        Some(flash_code_entry(&layout, entry)?)
    } else {
        default_entry.or_else(|| {
            layout
                .sections
                .iter()
                .find(|s| s.executable && s.file_size > 0)
                .map(|s| s.address)
        })
    };
    layout.function_starts.extend(layout.entry);
    for (name, &address) in &core.entries {
        let address = flash_code_entry(&layout, address)?;
        layout.function_starts.push(address);
        layout.symbols.push(Symbol {
            name: name.clone(),
            address: Some(address),
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
    install_ovc_banks(&mut layout, &core.ovc)?;
    Ok(AssembledFlash {
        bytes: bytes.finish().map_err(|e| e.to_string())?,
        layout,
        diagnostics,
        sources,
    })
}

fn align_code(architecture: Architecture, address: u64) -> u64 {
    if architecture == Architecture::Thumb {
        address & !1
    } else {
        address
    }
}

fn flash_code_entry(layout: &Layout, entry: u64) -> Result<u64, String> {
    let address = align_code(layout.architecture, entry);
    if !layout
        .section(address)
        .is_some_and(|s| s.executable && s.contains_file_address(address))
    {
        return Err(format!("Entry 0x{entry:X} is outside executable flash."));
    }
    Ok(address)
}

fn install_ovc_banks(layout: &mut Layout, registers: &[OvcRegisters]) -> Result<(), String> {
    if !registers.is_empty() && layout.architecture != Architecture::TriCore {
        return Err("TC3xx OVC requires a TriCore core.".into());
    }
    for regs in registers {
        let block = u16::from(regs.block);
        if block >= 32 || layout.banks.iter().any(|b| b.id == block) {
            return Err(format!("Invalid or duplicate TC3xx OVC block {block}."));
        }
        // TC3xx UM part 1 §5.3.9.7: mask[16:5] is writable; [27:17] reads as ones.
        let mask = 0x0FFE_0000 | (regs.omask & 0x0001_FFE0);
        let size = u64::from((!mask & 0x0FFF_FFFF) + 1);
        if !size.is_power_of_two() {
            return Err(format!("Noncontiguous TC3xx OMASK for block {block}."));
        }
        let target = 0x8000_0000 | u64::from(regs.otar & mask);
        let offset = u64::from(regs.rabr & mask & 0x003F_FFE0);
        let omem = (regs.rabr >> 24) & 0xF;
        let (default_cached, default_uncached) = match omem {
            0..=5 => {
                let base = (7 - u64::from(omem)) << 28;
                (Some(base), Some(base))
            }
            8 => (Some(0x9000_0000), Some(0xB000_0000)),
            9 => (None, None),
            10 => (Some(0x8100_0000), Some(0xA100_0000)),
            _ => return Err(format!("Reserved TC3xx OMEM {omem} for block {block}.")),
        };
        let cached = regs
            .memory_base
            .or(default_cached)
            .ok_or_else(|| format!("Supply memory_base for OMEM {omem} in block {block}."))?;
        let uncached = regs
            .uncached_memory_base
            .or(regs.memory_base)
            .or(default_uncached)
            .unwrap_or(cached);
        if [cached, uncached]
            .into_iter()
            .any(|base| base & 0x003F_FFFF != 0 || base > u64::from(u32::MAX))
        {
            return Err(format!(
                "OVC memory bases must be 4 MiB aligned for block {block}."
            ));
        }
        for (virtual_base, source_base, alternate_base) in [
            (target, cached, uncached),
            (target | 0x2000_0000, uncached, cached),
        ] {
            let (source, section) = [source_base, alternate_base]
                .into_iter()
                .find_map(|base| {
                    let source = base + offset;
                    let section = layout.section(source)?;
                    (section.contains_file_address(source + size - 1)).then_some((source, section))
                })
                .ok_or_else(|| format!("Missing captured overlay bytes for OVC block {block}."))?;
            let file_offset = section.offset + (source - section.address) as usize;
            layout.banks.push(MemoryBank {
                id: block,
                name: format!("OVC block {block}"),
                group: "TC3xx OVC".into(),
                virtual_base,
                size,
                file_offset,
                file_size: size as usize,
                executable: false,
                writable: section.writable,
                active: false,
                overlay: true,
                linear_base: Some(source),
                controller: BankController::TriCoreOvc,
            });
        }
        set_tricore_ovc(&mut layout.banks, block, regs.rabr & 0x8000_0000 != 0)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VbfMetadata {
    pub version: String,
    pub sw_part_number: Option<String>,
    pub sw_part_type: Option<String>,
    pub data_format_identifier: u8,
    pub ecu_address: Option<u32>,
    pub call_address: Option<u64>,
    pub erase_ranges: Vec<(u64, u64)>,
    pub block_count: usize,
    pub crc16_valid_blocks: usize,
    pub file_checksum_expected: Option<u32>,
    pub file_checksum_actual: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TriCoreBmhdInfo {
    pub offset: usize,
    pub address: u64,
    pub variant: String,
    pub stad: u64,
    pub bmi: u16,
    pub bmhd_id: u16,
    pub crc_bmhd: u32,
    pub crc_bmhd_n: u32,
    pub crc_complement_valid: bool,
    pub crc32_valid: bool,
    pub debug_lock_state: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlashContainerInfo {
    pub container_kind: String,
    pub vbf: Option<VbfMetadata>,
    pub bmhd: Vec<TriCoreBmhdInfo>,
    pub segment_count: usize,
}

pub(crate) fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub(crate) fn decode_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim().trim_end_matches([',', ';', '}']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Pure-Rust LZSS decoder commonly used in automotive flash payloads (4 KiB ring buffer).
pub fn decompress_automotive_lzss(input: &[u8], expected_len: Option<usize>) -> Vec<u8> {
    const N: usize = 4096;
    const F: usize = 18;
    const THRESHOLD: usize = 2;
    let mut ring = [0u8; N];
    let mut r = N - F;
    let mut out = Vec::with_capacity(
        expected_len
            .unwrap_or(input.len() * 2)
            .min(MAX_CONTAINER_EXPANDED),
    );
    let mut idx = 0usize;
    let mut flags = 0u32;
    while idx < input.len() && out.len() < MAX_CONTAINER_EXPANDED {
        if let Some(limit) = expected_len
            && out.len() >= limit
        {
            break;
        }
        flags >>= 1;
        if flags & 0x100 == 0 {
            flags = u32::from(input[idx]) | 0xFF00;
            idx += 1;
            if idx >= input.len() {
                break;
            }
        }
        if flags & 1 != 0 {
            let b = input[idx];
            idx += 1;
            out.push(b);
            ring[r] = b;
            r = (r + 1) & (N - 1);
        } else {
            if idx + 1 >= input.len() {
                break;
            }
            let lo = usize::from(input[idx]);
            let hi = usize::from(input[idx + 1]);
            idx += 2;
            let pos = lo | ((hi & 0xF0) << 4);
            let len = (hi & 0x0F) + THRESHOLD + 1;
            for k in 0..len {
                if let Some(limit) = expected_len
                    && out.len() >= limit
                {
                    break;
                }
                let b = ring[(pos + k) & (N - 1)];
                out.push(b);
                ring[r] = b;
                r = (r + 1) & (N - 1);
            }
        }
    }
    out
}

pub(crate) fn decompress_zlib_or_deflate(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut z = flate2::read::ZlibDecoder::new(input).take((MAX_CONTAINER_EXPANDED + 1) as u64);
    if z.read_to_end(&mut out).is_ok() && !out.is_empty() {
        if out.len() > MAX_CONTAINER_EXPANDED {
            return Err("Decompressed flash block exceeds 64 MiB limit.".into());
        }
        return Ok(out);
    }
    out.clear();
    let mut d = flate2::read::DeflateDecoder::new(input).take((MAX_CONTAINER_EXPANDED + 1) as u64);
    d.read_to_end(&mut out)
        .map_err(|e| format!("Flash block decompression failed: {e}"))?;
    if out.len() > MAX_CONTAINER_EXPANDED {
        return Err("Decompressed flash block exceeds 64 MiB limit.".into());
    }
    Ok(out)
}

pub fn looks_like_vbf(data: &[u8]) -> bool {
    let mut i = 0usize;
    while i < data.len().min(128) && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    data.get(i..)
        .is_some_and(|rest| rest.starts_with(b"vbf_version"))
}

pub fn looks_like_sgo(data: &[u8]) -> bool {
    data.starts_with(b"SGML Obj") || data.starts_with(b"SGO\0") || data.starts_with(b"SGO1")
}

pub fn looks_like_odx_flash(data: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&data[..data.len().min(1024)]);
    head.contains("<ODX") && (head.contains("<FLASH") || head.contains("FLASHDATA"))
}

fn read_vbf_fields(data: &[u8]) -> Result<(Vec<String>, usize), String> {
    let mut bytes = data.iter().copied().take(64 * 1024).enumerate().peekable();
    let mut fields = Vec::new();
    let mut field = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    while let Some((pos, byte)) = bytes.next() {
        match byte {
            b'"' => in_string = !in_string,
            b'\\' if in_string => {
                let Some((_, escaped)) = bytes.next() else {
                    break;
                };
                field.extend([byte, escaped]);
                continue;
            }
            _ if in_string => {}
            b'/' if bytes.peek().is_some_and(|&(_, next)| next == b'/') => {
                for (_, next) in bytes.by_ref() {
                    if next == b'\n' {
                        break;
                    }
                }
                field.push(b' ');
                continue;
            }
            b'/' if bytes.peek().is_some_and(|&(_, next)| next == b'*') => {
                bytes.next();
                while let Some((_, next)) = bytes.next() {
                    if next == b'*' && bytes.next_if(|&(_, tail)| tail == b'/').is_some() {
                        break;
                    }
                }
                field.push(b' ');
                continue;
            }
            b'{' if depth == 0 => {
                if field.trim_ascii() != b"header" {
                    break;
                }
                field.clear();
                depth = 1;
                continue;
            }
            b'{' => depth += 1,
            b'}' if depth > 1 => depth -= 1,
            b';' if depth <= 1 => {
                fields.push(vbf_field(std::mem::take(&mut field))?);
                continue;
            }
            b'}' if depth == 1 => {
                fields.push(vbf_field(field)?);
                return Ok((fields, pos + 1));
            }
            _ => {}
        }
        field.push(byte);
    }
    Err("Malformed VBF ASCII header.".into())
}

fn vbf_field(field: Vec<u8>) -> Result<String, String> {
    String::from_utf8(field).map_err(|_| "VBF header contains non-UTF-8 characters.".into())
}

fn parse_vbf_header(fields: &[String]) -> Result<VbfMetadata, String> {
    let mut version = String::new();
    let mut sw_part_number = None;
    let mut sw_part_type = None;
    let mut data_format_identifier = 0u8;
    let mut ecu_address = None;
    let mut call_address = None;
    let mut erase_ranges = Vec::new();
    let mut file_checksum_expected = None;
    let mut file_sha256 = None;

    for field in fields {
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match name.trim() {
            "vbf_version" => version = value.to_owned(),
            "sw_part_number" => sw_part_number = Some(value.trim_matches('"').to_owned()),
            "sw_part_type" => sw_part_type = Some(value.to_owned()),
            "data_format_identifier" => {
                if let Some(v) = decode_hex_u64(value) {
                    data_format_identifier = v as u8;
                }
            }
            "ecu_address" => ecu_address = decode_hex_u64(value).map(|v| v as u32),
            "call" | "call_address" => call_address = decode_hex_u64(value),
            "file_checksum" => {
                let checksum = decode_hex_u64(value)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("Invalid VBF file_checksum. Expected a 32-bit value.")?;
                if file_checksum_expected.replace(checksum).is_some() {
                    return Err("VBF header contains multiple file_checksum fields.".into());
                }
            }
            "file_sha256" | "sha256" => {
                let cleaned = value.trim_matches('"').trim().to_ascii_lowercase();
                if !cleaned.is_empty() {
                    file_sha256 = Some(cleaned);
                }
            }
            "erase" => {
                for (range, _) in value.split('{').filter_map(|row| row.split_once('}')) {
                    if let Some((a, b)) = range.split_once(',')
                        && let (Some(start), Some(len)) = (decode_hex_u64(a), decode_hex_u64(b))
                    {
                        erase_ranges.push((start, len));
                    }
                }
            }
            _ => {}
        }
    }

    Ok(VbfMetadata {
        version,
        sw_part_number,
        sw_part_type,
        data_format_identifier,
        ecu_address,
        call_address,
        erase_ranges,
        block_count: 0,
        crc16_valid_blocks: 0,
        file_checksum_expected,
        file_checksum_actual: 0,
        file_sha256,
    })
}

pub(crate) fn infer_ecu_arch(
    addresses: &[u64],
    raw_override: Option<RawOptions>,
) -> (Architecture, Endian) {
    if let Some(opts) = raw_override {
        return (opts.architecture, opts.resolved_endian());
    }
    if addresses.iter().any(|&a| {
        (0x8000_0000..=0x8FFF_FFFF).contains(&a) || (0xA000_0000..=0xAFFF_FFFF).contains(&a)
    }) {
        return (Architecture::TriCore, Endian::Little);
    }
    if addresses
        .iter()
        .any(|&a| (0x0000_0000..=0x01FF_FFFF).contains(&a))
    {
        return (Architecture::PowerPcVle, Endian::Big);
    }
    (Architecture::Arm, Endian::Little)
}

/// Inspect a VBF and return checksum observations, including failed checks.
pub fn parse_vbf_with_meta(
    data: &[u8],
    raw_override: Option<RawOptions>,
) -> Result<(Layout, VbfMetadata), String> {
    parse_vbf_impl(data, raw_override, false)
}

fn parse_vbf_impl(
    data: &[u8],
    raw_override: Option<RawOptions>,
    verify_checksums: bool,
) -> Result<(Layout, VbfMetadata), String> {
    if !looks_like_vbf(data) {
        return Err("Not a Ford/Volvo VBF file.".into());
    }
    let (fields, header_end) = read_vbf_fields(data)?;
    let mut meta = parse_vbf_header(&fields)?;
    let body = &data[header_end..];
    let trimmed = body.trim_ascii_start();
    let after_line = body
        .strip_prefix(b"\r\n")
        .or_else(|| body.strip_prefix(b"\n"));
    // The first byte of the binary address can itself look like whitespace.
    // Prefer an earlier boundary only when its block and file checks agree.
    let parsed = [Some(body), after_line]
        .into_iter()
        .flatten()
        .filter(|candidate| candidate.len() > trimmed.len())
        .find_map(|candidate| parse_vbf_body(candidate, &meta, true).ok())
        .map_or_else(|| parse_vbf_body(trimmed, &meta, verify_checksums), Ok)?;
    meta.block_count = parsed.blocks.len();
    meta.crc16_valid_blocks = parsed.crc16_valid_blocks;
    meta.file_checksum_actual = parsed.file_checksum_actual;

    let addrs: Vec<u64> = parsed.blocks.iter().map(|(a, _)| *a).collect();
    let (arch, endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("Ford/Volvo VBF", arch, endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;

    for (idx, (addr, bytes)) in parsed.blocks.into_iter().enumerate() {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "VBF".into(),
            name: format!("vbf_block_{idx}"),
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = meta
        .call_address
        .filter(|&a| layout.section(a).is_some())
        .or(layout.image_base);
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    attach_tricore_flash_mirror(&mut layout);
    Ok((layout, meta))
}

struct VbfBody {
    blocks: Vec<(u64, Vec<u8>)>,
    crc16_valid_blocks: usize,
    file_checksum_actual: u32,
}

fn parse_vbf_body(
    data: &[u8],
    meta: &VbfMetadata,
    verify_checksums: bool,
) -> Result<VbfBody, String> {
    if data.is_empty() {
        return Err("VBF file contains no binary data blocks.".into());
    }
    let mut pos = 0;
    let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut crc16_valid_blocks = 0;
    let mut legacy_file_crc = crc32fast::Hasher::new();

    while pos + 10 <= data.len() {
        let Ok(addr_bytes) = <[u8; 4]>::try_from(&data[pos..pos + 4]) else {
            return Err("Truncated VBF block address.".into());
        };
        let Ok(len_bytes) = <[u8; 4]>::try_from(&data[pos + 4..pos + 8]) else {
            return Err("Truncated VBF block length.".into());
        };
        let addr = u64::from(u32::from_be_bytes(addr_bytes));
        let len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| "VBF block length overflow.".to_string())?;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(len) else {
            return Err("VBF block length overflow.".into());
        };
        if payload_end > data.len() - 2 {
            return Err("Truncated VBF binary block.".into());
        }
        let raw_payload = &data[payload_start..payload_end];
        let Ok(crc_bytes) = <[u8; 2]>::try_from(&data[payload_end..payload_end + 2]) else {
            return Err("Truncated VBF block CRC16.".into());
        };
        let expected_crc16 = u16::from_be_bytes(crc_bytes);
        let decoded = match meta.data_format_identifier {
            0x00 => raw_payload.to_vec(),
            0x10 | 0x20 => decompress_zlib_or_deflate(raw_payload)
                .unwrap_or_else(|_| decompress_automotive_lzss(raw_payload, None)),
            0x11 => decompress_automotive_lzss(raw_payload, None),
            0x30 => decompress_automotive_rle(raw_payload, None),
            0x31 => decompress_automotive_lz77(raw_payload, None),
            dfi => {
                let comp = dfi >> 4;
                match comp {
                    1 | 2 => decompress_zlib_or_deflate(raw_payload)
                        .unwrap_or_else(|_| decompress_automotive_lzss(raw_payload, None)),
                    3 => decompress_automotive_rle(raw_payload, None),
                    4 => decompress_automotive_lz77(raw_payload, None),
                    _ => raw_payload.to_vec(),
                }
            }
        };
        let actual_crc16 = crc16_ccitt(raw_payload);
        let checksum_ok = actual_crc16 == expected_crc16
            || (meta.data_format_identifier != 0 && crc16_ccitt(&decoded) == expected_crc16);
        if checksum_ok {
            crc16_valid_blocks += 1;
        } else if verify_checksums {
            return Err(format!(
                "VBF block CRC-16 mismatch at 0x{addr:08X} (block {}, expected 0x{expected_crc16:04X}).",
                blocks.len() + 1,
            ));
        }
        legacy_file_crc.update(&data[pos..payload_end]);
        blocks.push((addr, decoded));
        pos = payload_end + 2;
    }

    if blocks.is_empty() {
        return Err("No valid binary blocks found in VBF container.".into());
    }
    if verify_checksums && pos != data.len() {
        return Err("Unexpected trailing bytes after the last VBF block.".into());
    }
    let body_crc = crc32fast::hash(&data[..pos]);
    let legacy_crc = legacy_file_crc.finalize();
    // Older HoZ generators omitted the block CRC-16 words from file_checksum.
    // The block checks still guard those inputs independently.
    let file_checksum_actual = if meta.file_checksum_expected == Some(legacy_crc) {
        legacy_crc
    } else {
        body_crc
    };
    if verify_checksums
        && let Some(expected) = meta.file_checksum_expected
        && expected != file_checksum_actual
    {
        return Err(format!(
            "VBF file_checksum CRC-32 mismatch (expected 0x{expected:08X}, computed 0x{body_crc:08X})."
        ));
    }

    Ok(VbfBody {
        blocks,
        crc16_valid_blocks,
        file_checksum_actual,
    })
}

pub fn parse_vbf(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    parse_vbf_impl(data, raw_override, true).map(|(layout, _)| layout)
}

/// Parse VAG `.sgo` / `.frf`-unwrapped binary flash container or `.odx-f` XML flash container.
pub fn parse_sgo(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    if !looks_like_sgo(data) {
        return Err("Not a VAG SGO container.".into());
    }
    // Header layout: magic (8 bytes "SGML Obj" or 4 bytes "SGO\0"/"SGO1"),
    // version/flags, segment_count (u32 BE/LE), followed by segment descriptors:
    // (target_addr: u32, raw_len: u32, comp_len: u32, payload_off: u32, compression: u8, xor_key: u8, reserved: u16)
    let (hdr_off, endian) = if data.starts_with(b"SGML Obj") {
        (8usize, Endian::Big)
    } else {
        (4usize, Endian::Little)
    };
    if data.len() < hdr_off + 8 {
        return Err("Truncated SGO header.".into());
    }
    let read_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(match endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    };
    let seg_count = read_u32(hdr_off + 4).unwrap_or(0) as usize;
    if seg_count == 0 || seg_count > 128 {
        return Err("Invalid SGO segment count.".into());
    }
    let table_start = hdr_off + 8;
    let table_end = table_start + seg_count * 20;
    if data.len() < table_end {
        return Err("Truncated SGO segment table.".into());
    }
    let mut blocks = Vec::with_capacity(seg_count);
    for i in 0..seg_count {
        let off = table_start + i * 20;
        let addr = u64::from(read_u32(off).ok_or("Truncated SGO segment address.")?);
        let raw_len = read_u32(off + 4).ok_or("Truncated SGO raw length.")? as usize;
        let comp_len = read_u32(off + 8).ok_or("Truncated SGO compressed length.")? as usize;
        let payload_off = read_u32(off + 12).ok_or("Truncated SGO payload offset.")? as usize;
        let comp_type = data[off + 16];
        let xor_key = data[off + 17];
        let xor_mask_hi = data[off + 18];
        let xor_mask_lo = data[off + 19];
        let payload_end = payload_off
            .checked_add(comp_len)
            .filter(|&e| e <= data.len())
            .ok_or("SGO segment payload out of bounds.")?;
        let mut raw = data[payload_off..payload_end].to_vec();
        if (comp_type & 0x80) != 0 && (xor_key != 0 || xor_mask_hi != 0 || xor_mask_lo != 0) {
            let key4 = [xor_key, xor_mask_hi, xor_mask_lo, xor_key ^ 0x5A];
            for (idx, b) in raw.iter_mut().enumerate() {
                *b ^= key4[idx & 3];
            }
        } else if xor_key != 0 {
            for b in &mut raw {
                *b ^= xor_key;
            }
        }
        let decoded = match comp_type & 0x0F {
            0 => raw,
            1 => decompress_zlib_or_deflate(&raw)?,
            2 => decompress_automotive_lzss(&raw, Some(raw_len)),
            3 => decompress_automotive_lz77(&raw, Some(raw_len)),
            4 => decompress_automotive_rle(&raw, Some(raw_len)),
            _ => raw,
        };
        blocks.push((addr, decoded));
    }
    let addrs: Vec<u64> = blocks.iter().map(|(a, _)| *a).collect();
    let (arch, arch_endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("VAG SGO", arch, arch_endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;
    for (idx, (addr, bytes)) in blocks.into_iter().enumerate() {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "SGO".into(),
            name: format!("sgo_seg_{idx}"),
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = layout.image_base;
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

fn iter_xml_elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel_start) = xml[pos..].find(&open_prefix) {
        let start = pos + rel_start;
        let after_tag = start + open_prefix.len();
        let Some(next_ch) = xml.as_bytes().get(after_tag).copied() else {
            break;
        };
        if !matches!(next_ch, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            pos = after_tag;
            continue;
        }
        let Some(open_end_rel) = xml[after_tag..].find('>') else {
            break;
        };
        let body_start = after_tag + open_end_rel + 1;
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        out.push(&xml[body_start..body_start + close_rel]);
        pos = body_start + close_rel + close_tag.len();
    }
    out
}

fn first_xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    iter_xml_elements(xml, tag)
        .into_iter()
        .map(str::trim)
        .find(|s| !s.is_empty())
}

/// Parse ASAM `.odx-f` XML flash container (`<FLASHDATA>` / `<DATABLOCK>`).
pub fn parse_odx_flash(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    let text = std::str::from_utf8(data).map_err(|_| "ODX-F is not UTF-8 XML.")?;
    if !text.contains("<ODX") {
        return Err("Invalid ODX-F XML: missing <ODX root element.".into());
    }
    let mut blocks: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut fallback_addr = 0x8000_0000u64;

    for block_xml in iter_xml_elements(text, "DATABLOCK") {
        let name = first_xml_text(block_xml, "SHORT-NAME")
            .unwrap_or("")
            .to_owned();
        let addr = first_xml_text(block_xml, "START-ADDRESS")
            .or_else(|| first_xml_text(block_xml, "LOGICAL-BLOCK-INDEX"))
            .and_then(decode_hex_u64);
        if let Some(hex) = first_xml_text(block_xml, "DATA")
            && let Some(bytes) = decode_hex_bytes(hex)
        {
            let seg_addr = addr.unwrap_or(fallback_addr);
            fallback_addr = seg_addr.saturating_add(bytes.len() as u64);
            let seg_name = if name.is_empty() {
                format!("odxf_{}", blocks.len())
            } else {
                name
            };
            blocks.push((seg_addr, seg_name, bytes));
        }
    }
    if blocks.is_empty() {
        for fd_xml in iter_xml_elements(text, "FLASHDATA") {
            let name = first_xml_text(fd_xml, "SHORT-NAME")
                .unwrap_or("")
                .to_owned();
            let addr = first_xml_text(fd_xml, "START-ADDRESS").and_then(decode_hex_u64);
            if let Some(hex) = first_xml_text(fd_xml, "DATA")
                && let Some(bytes) = decode_hex_bytes(hex)
            {
                let seg_addr = addr.unwrap_or(fallback_addr);
                fallback_addr = seg_addr.saturating_add(bytes.len() as u64);
                let seg_name = if name.is_empty() {
                    format!("odxf_{}", blocks.len())
                } else {
                    name
                };
                blocks.push((seg_addr, seg_name, bytes));
            }
        }
    }
    if blocks.is_empty() {
        return Err("No <DATABLOCK> or <FLASHDATA> hex payloads found in ODX-F.".into());
    }
    let addrs: Vec<u64> = blocks.iter().map(|(a, _, _)| *a).collect();
    let (arch, endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("ASAM ODX-F", arch, endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;
    for (addr, name, bytes) in blocks {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "ODX-F".into(),
            name,
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = layout.image_base;
    attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

/// Scan AURIX TriCore PFlash/UCB bytes for Boot Mode Headers (`BMHD` magic `0xB359`) and `UCB_DBG` lock state.
pub fn parse_tricore_bmhd(bytes: &[u8], base_addr: u64) -> Vec<TriCoreBmhdInfo> {
    let mut out = Vec::new();
    let candidate_offsets = [
        0x0000usize,
        0x0020,
        0x1000,
        0x1200,
        0x1400,
        0x1600,
        0x20000,
        0x1FFE0,
    ];
    let mut visited = Vec::new();
    for off in candidate_offsets {
        if off + 32 <= bytes.len() {
            visited.push(off);
        }
    }
    // Also scan every 32-byte aligned offset in the first 4 KiB for relocated BMHD headers.
    for off in (0..bytes.len().min(4096)).step_by(32) {
        if off + 32 <= bytes.len() && !visited.contains(&off) {
            visited.push(off);
        }
    }

    for off in visited {
        let Some(slice) = off.checked_add(32).and_then(|end| bytes.get(off..end)) else {
            continue;
        };
        let w0_lo = u16::from_le_bytes([slice[0], slice[1]]);
        let w0_hi = u16::from_le_bytes([slice[2], slice[3]]);
        let le32_at = |s: &[u8], i: usize| -> Option<u32> {
            let b: [u8; 4] = s.get(i..i + 4)?.try_into().ok()?;
            Some(u32::from_le_bytes(b))
        };
        // TC3xx BMHD: [0..2]=bmi, [2..4]=bmhdid (0xB359), [4..8]=stad, [8..12]=crcbmhd, [12..16]=crcbmhd_n
        // TC2xx BMHD: [0..4]=stadabm, [4..6]=bmi, [6..8]=bmhdid (0xB359), [8..12]=chkstart, [12..16]=chkend, [16..20]=crcrange, [20..24]=crcrange_n, [24..28]=crcbmhd, [28..32]=crcbmhd_n
        if w0_hi == 0xB359 {
            let (Some(raw_stad), Some(crc_bmhd), Some(crc_bmhd_n), Some(dbg_marker)) = (
                le32_at(slice, 4),
                le32_at(slice, 8),
                le32_at(slice, 12),
                le32_at(slice, 16),
            ) else {
                continue;
            };
            let bmi = w0_lo;
            let stad = u64::from(raw_stad);
            let crc_complement_valid = (crc_bmhd ^ crc_bmhd_n) == 0xFFFF_FFFF;
            let crc32_valid = crc32fast::hash(&slice[0..8]) == crc_bmhd;
            let debug_lock_state = match dbg_marker {
                0x57B5_327F => "CONFIRMED_LOCKED".into(),
                0x4321_1234 => "CONFIRMED_UNLOCKED".into(),
                _ => "UNCONFIRMED".into(),
            };
            out.push(TriCoreBmhdInfo {
                offset: off,
                address: base_addr.wrapping_add(off as u64),
                variant: "AURIX_TC3xx".into(),
                stad,
                bmi,
                bmhd_id: w0_hi,
                crc_bmhd,
                crc_bmhd_n,
                crc_complement_valid,
                crc32_valid,
                debug_lock_state,
            });
        } else if u16::from_le_bytes([slice[6], slice[7]]) == 0xB359 {
            let (Some(raw_stad), Some(crc_bmhd), Some(crc_bmhd_n)) =
                (le32_at(slice, 0), le32_at(slice, 24), le32_at(slice, 28))
            else {
                continue;
            };
            let stad = u64::from(raw_stad);
            let bmi = u16::from_le_bytes([slice[4], slice[5]]);
            let bmhd_id = 0xB359;
            let crc_complement_valid = (crc_bmhd ^ crc_bmhd_n) == 0xFFFF_FFFF;
            let crc32_valid = crc32fast::hash(&slice[0..24]) == crc_bmhd;
            out.push(TriCoreBmhdInfo {
                offset: off,
                address: base_addr.wrapping_add(off as u64),
                variant: "AURIX_TC2xx".into(),
                stad,
                bmi,
                bmhd_id,
                crc_bmhd,
                crc_bmhd_n,
                crc_complement_valid,
                crc32_valid,
                debug_lock_state: "TC2xx_BMHD".into(),
            });
        }
    }
    out
}

/// Mirror Infineon AURIX TriCore cached (`0x8000_0000`) <-> uncached (`0xA000_0000`) PFlash windows
/// so pointer literals and SDA accesses targeting either window resolve to the exact same bytes.
pub fn attach_tricore_flash_mirror(layout: &mut Layout) {
    mirror_tricore_flash(layout, 0x1000_0000, true);
}

fn mirror_tricore_flash(layout: &mut Layout, pflash_size: u64, add_alias_banks: bool) {
    if layout.architecture != Architecture::TriCore || pflash_size == 0 {
        return;
    }
    let existing = layout.sections.clone();
    let mut mirrored_sections = Vec::new();
    let mut next_bank_id = layout
        .banks
        .iter()
        .map(|b| b.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);

    for sec in &existing {
        let Some(alias) = tricore_flash_alias(sec.address, pflash_size) else {
            continue;
        };
        if existing.iter().any(|other| other.contains(alias))
            || mirrored_sections
                .iter()
                .any(|other: &Section| other.contains(alias))
        {
            continue;
        }
        let mut mirror = sec.clone();
        mirror.group = "TriCore Mirror".into();
        mirror.name = format!("{}_mirror", sec.name);
        mirror.address = alias;
        mirror.writable = false;
        mirrored_sections.push(mirror);

        if add_alias_banks && sec.data.is_none() {
            layout.banks.push(MemoryBank {
                id: next_bank_id,
                name: format!("{} alias", sec.name),
                group: "TriCore Mirror".into(),
                virtual_base: sec.address,
                size: sec.size,
                file_offset: sec.offset,
                file_size: sec.file_size,
                executable: sec.executable,
                writable: false,
                active: false,
                overlay: true,
                linear_base: Some(alias),
                controller: BankController::TriCoreOvc,
            });
            next_bank_id = next_bank_id.saturating_add(1);
        }
    }
    if !mirrored_sections.is_empty() {
        layout.sections.extend(mirrored_sections);
        layout.sections.sort_by_key(|s| s.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_vbf(call_addr: u32, block_addr: u32, payload: &[u8], dfi: u8) -> Vec<u8> {
        let encoded_payload = match dfi {
            0x10 => {
                use flate2::write::ZlibEncoder;
                use std::io::Write;
                let mut enc = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(payload).unwrap();
                enc.finish().unwrap()
            }
            _ => payload.to_vec(),
        };
        let mut bin = Vec::new();
        bin.extend_from_slice(&block_addr.to_be_bytes());
        bin.extend_from_slice(&(encoded_payload.len() as u32).to_be_bytes());
        bin.extend_from_slice(&encoded_payload);
        let crc16 = crc16_ccitt(&encoded_payload);
        let file_crc32 = crc32fast::hash(&bin);
        bin.extend_from_slice(&crc16.to_be_bytes());

        let hdr = format!(
            "vbf_version = 2.4;\nheader {{\n    sw_part_number = \"TEST-ECU-001\";\n    sw_part_type = EXE;\n    data_format_identifier = 0x{dfi:02X};\n    ecu_address = 0x7E0;\n    call = 0x{call_addr:08X};\n    file_checksum = 0x{file_crc32:08X};\n}}\n"
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(&bin);
        out
    }

    #[test]
    fn vbf_parses_tricore_mirrors_cached_and_uncached_flash() {
        // TriCore: mov d2, #7; ret
        let code = [0x82u8, 0x72, 0x00, 0x90];
        let vbf = build_test_vbf(0x8000_0000, 0x8000_0000, &code, 0x10);
        let (layout, meta) = parse_vbf_with_meta(&vbf, None).expect("parse vbf");
        assert_eq!(layout.architecture, Architecture::TriCore);
        assert_eq!(layout.entry, Some(0x8000_0000));
        assert_eq!(meta.block_count, 1);
        assert_eq!(meta.crc16_valid_blocks, 1);
        assert_eq!(meta.file_checksum_expected, Some(meta.file_checksum_actual));
        assert!(layout.section(0x8000_0000).is_some());
        assert!(layout.section(0xA000_0000).is_some());
    }

    #[test]
    fn bmhd_scanner_detects_valid_tc3xx_header_and_lock_state() {
        let mut flash = vec![0xFFu8; 0x100];
        flash[0..2].copy_from_slice(&0x000Bu16.to_le_bytes());
        flash[2..4].copy_from_slice(&0xB359u16.to_le_bytes());
        flash[4..8].copy_from_slice(&0x8000_1000u32.to_le_bytes());
        let crc = crc32fast::hash(&flash[0..8]);
        flash[8..12].copy_from_slice(&crc.to_le_bytes());
        flash[12..16].copy_from_slice(&(!crc).to_le_bytes());
        flash[16..20].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());
        let found = parse_tricore_bmhd(&flash, 0x8000_0000);
        assert_eq!(found.len(), 1);
        assert!(found[0].crc32_valid);
        assert!(found[0].crc_complement_valid);
        assert_eq!(found[0].stad, 0x8000_1000);
        assert_eq!(found[0].debug_lock_state, "CONFIRMED_LOCKED");
    }
}
