//! Pure-Rust Apple `dyld_shared_cache` parser, split-subcache mapper,
//! Slide Info v1–v5 & ARM64E PAC pointer decoder, `.symbols` reader,
//! exports-trie walker, and stub-island resolver.
//!
//! Zero `unsafe` code: all decoding operates strictly on bounded slices.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::arch::{Architecture, DscPacMeta, Endian};

pub const DSC_MAGIC_PREFIX: &[u8] = b"dyld_v1";

pub fn is_dsc_magic(head: &[u8]) -> bool {
    head.len() >= 16 && head.starts_with(DSC_MAGIC_PREFIX)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PacKey {
    IA,
    IB,
    DA,
    DB,
}

impl PacKey {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IA => "IA",
            Self::IB => "IB",
            Self::DA => "DA",
            Self::DB => "DB",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecodedDscPointer {
    pub raw: u64,
    pub target_va: u64,
    pub is_auth: bool,
    pub key: Option<PacKey>,
    pub diversity: u16,
    pub addr_div: bool,
    pub high8: u8,
    pub next_stride_units: u16,
    pub slide_version: u32,
}

impl DecodedDscPointer {
    pub fn to_pac_meta(&self) -> Option<DscPacMeta> {
        self.is_auth.then(|| DscPacMeta {
            target_va: self.target_va,
            key: self.key.map_or("IA", PacKey::as_str).to_owned(),
            diversity: self.diversity,
            addr_div: self.addr_div,
            slide_version: self.slide_version,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscHeader {
    pub magic: String,
    pub architecture: Architecture,
    pub subtype: Option<String>,
    pub endian: Endian,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub mapping_with_slide_offset: u32,
    pub mapping_with_slide_count: u32,
    pub images_offset: u32,
    pub images_count: u32,
    pub dyld_base_address: u64,
    pub local_symbols_offset: u64,
    pub local_symbols_size: u64,
    pub branch_pools_offset: u32,
    pub branch_pools_count: u32,
    pub uuid: [u8; 16],
    pub shared_region_start: u64,
    pub shared_region_size: u64,
    pub subcache_array_offset: u32,
    pub subcache_array_count: u32,
    pub symbol_file_uuid: [u8; 16],
    pub objc_opts_offset: u64,
    pub objc_opts_size: u64,
    pub subcache_entry_size: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscMapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub slide_info_offset: u64,
    pub slide_info_size: u64,
    pub flags: u64,
    pub max_prot: u32,
    pub init_prot: u32,
}

impl DscMapping {
    pub fn contains_va(&self, va: u64) -> bool {
        va >= self.address && va - self.address < self.size
    }

    pub fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        if !self.contains_va(va) {
            return None;
        }
        let delta = va - self.address;
        usize::try_from(self.file_offset.checked_add(delta)?).ok()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscSubcacheEntry {
    pub uuid: [u8; 16],
    pub vm_offset: u64,
    pub suffix: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscImageEntry {
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    pub path: String,
    pub basename: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DscLocalSymbol {
    pub name: String,
    pub address: u64,
    pub is_exec_hint: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DscExportSymbol {
    pub name: String,
    pub address: Option<u64>,
    pub reexport_library_ordinal: Option<u64>,
    pub reexport_name: Option<String>,
    pub resolver: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DscStubTarget {
    pub stub_va: u64,
    pub got_slot_va: Option<u64>,
    pub target_va: u64,
    pub pac: Option<DecodedDscPointer>,
    pub pattern: &'static str,
    pub objc_selector: Option<String>,
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le_i32(b: &[u8], off: usize) -> Option<i32> {
    le_u32(b, off).map(|v| v as i32)
}

fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn cstr_from(b: &[u8], off: usize, max_len: usize) -> Option<String> {
    let tail = b.get(off..)?;
    let bounded = &tail[..tail.len().min(max_len)];
    let end = memchr::memchr(0, bounded).unwrap_or(bounded.len());
    Some(String::from_utf8_lossy(&bounded[..end]).into_owned())
}

pub fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0],
        u[1],
        u[2],
        u[3],
        u[4],
        u[5],
        u[6],
        u[7],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    )
}

pub fn parse_dsc_header(bytes: &[u8]) -> Result<DscHeader, String> {
    if bytes.len() < 0x100 || !is_dsc_magic(bytes) {
        return Err("Not a valid dyld_shared_cache header.".into());
    }
    let magic_raw = cstr_from(bytes, 0, 16).unwrap_or_default();
    let arch_tag = magic_raw.strip_prefix("dyld_v1").unwrap_or("").trim();
    let (architecture, subtype) = match arch_tag {
        "arm64e" => (Architecture::Arm64, Some("arm64e (PAC)".to_owned())),
        "arm64" => (Architecture::Arm64, None),
        "arm64_32" => (Architecture::Arm64, Some("arm64_32".to_owned())),
        "x86_64h" => (Architecture::X86_64, Some("x86_64h".to_owned())),
        "x86_64" => (Architecture::X86_64, None),
        "armv7" | "armv7k" | "armv7s" => (Architecture::Arm, Some(arch_tag.to_owned())),
        other => {
            return Err(format!(
                "Unsupported dyld_shared_cache architecture '{other}'."
            ));
        }
    };

    let mapping_offset = le_u32(bytes, 0x10).ok_or("Truncated DSC mappingOffset.")?;
    let mapping_count = le_u32(bytes, 0x14).ok_or("Truncated DSC mappingCount.")?;
    let images_offset_old = le_u32(bytes, 0x18).unwrap_or(0);
    let images_count_old = le_u32(bytes, 0x1c).unwrap_or(0);
    let dyld_base_address = le_u64(bytes, 0x20).unwrap_or(0);

    let local_symbols_offset = le_u64(bytes, 0x30).unwrap_or(0);
    let local_symbols_size = le_u64(bytes, 0x38).unwrap_or(0);
    let branch_pools_offset = le_u32(bytes, 0x48).unwrap_or(0);
    let branch_pools_count = le_u32(bytes, 0x4c).unwrap_or(0);

    let mut uuid = [0u8; 16];
    if let Some(slice) = bytes.get(0x58..0x68) {
        uuid.copy_from_slice(slice);
    }

    let shared_region_start = if mapping_offset >= 0xf0 {
        le_u64(bytes, 0xe0).unwrap_or(0)
    } else {
        0
    };
    let shared_region_size = if mapping_offset >= 0xf0 {
        le_u64(bytes, 0xe8).unwrap_or(0)
    } else {
        0
    };

    let (mapping_with_slide_offset, mapping_with_slide_count) = if mapping_offset >= 0x140 {
        (
            le_u32(bytes, 0x138).unwrap_or(0),
            le_u32(bytes, 0x13c).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let (subcache_array_offset, subcache_array_count) = if mapping_offset >= 0x190 {
        (
            le_u32(bytes, 0x188).unwrap_or(0),
            le_u32(bytes, 0x18c).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let mut symbol_file_uuid = [0u8; 16];
    if mapping_offset >= 0x1a0
        && let Some(slice) = bytes.get(0x190..0x1a0)
    {
        symbol_file_uuid.copy_from_slice(slice);
    }

    let (images_offset, images_count) = if mapping_offset >= 0x1c8 {
        let off = le_u32(bytes, 0x1c0).unwrap_or(0);
        let cnt = le_u32(bytes, 0x1c4).unwrap_or(0);
        if off != 0 && cnt != 0 {
            (off, cnt)
        } else {
            (images_offset_old, images_count_old)
        }
    } else {
        (images_offset_old, images_count_old)
    };

    let (objc_opts_offset, objc_opts_size) = if mapping_offset >= 0x1e0 {
        (
            le_u64(bytes, 0x1d0).unwrap_or(0),
            le_u64(bytes, 0x1d8).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    // Detect subcache entry size: v2 (56 bytes with fileSuffix) vs v1 (24 bytes).
    let subcache_entry_size = if subcache_array_count > 0 && subcache_array_offset != 0 {
        // If mapping_offset >= 0x200 or entry[24] is '.' (ASCII suffix), it's v2 (56 bytes).
        let off = subcache_array_offset as usize;
        let looks_v2 = bytes
            .get(off + 24..off + 56)
            .is_some_and(|suf| suf[0] == b'.' && suf.contains(&0));
        if looks_v2 || mapping_offset >= 0x200 {
            56
        } else {
            24
        }
    } else {
        56
    };

    Ok(DscHeader {
        magic: magic_raw,
        architecture,
        subtype,
        endian: Endian::Little,
        mapping_offset,
        mapping_count,
        mapping_with_slide_offset,
        mapping_with_slide_count,
        images_offset,
        images_count,
        dyld_base_address,
        local_symbols_offset,
        local_symbols_size,
        branch_pools_offset,
        branch_pools_count,
        uuid,
        shared_region_start,
        shared_region_size,
        subcache_array_offset,
        subcache_array_count,
        symbol_file_uuid,
        objc_opts_offset,
        objc_opts_size,
        subcache_entry_size,
    })
}

pub fn parse_dsc_mappings(bytes: &[u8], header: &DscHeader) -> Vec<DscMapping> {
    let mut out = Vec::new();
    if header.mapping_with_slide_offset != 0 && header.mapping_with_slide_count != 0 {
        let base = header.mapping_with_slide_offset as usize;
        let count = (header.mapping_with_slide_count as usize).min(256);
        for i in 0..count {
            let Some(off) = i.checked_mul(56).and_then(|d| base.checked_add(d)) else {
                break;
            };
            let (
                Some(address),
                Some(size),
                Some(file_offset),
                Some(slide_info_offset),
                Some(slide_info_size),
                Some(flags),
                Some(max_prot),
                Some(init_prot),
            ) = (
                le_u64(bytes, off),
                le_u64(bytes, off + 8),
                le_u64(bytes, off + 16),
                le_u64(bytes, off + 24),
                le_u64(bytes, off + 32),
                le_u64(bytes, off + 40),
                le_u32(bytes, off + 48),
                le_u32(bytes, off + 52),
            )
            else {
                break;
            };
            out.push(DscMapping {
                address,
                size,
                file_offset,
                slide_info_offset,
                slide_info_size,
                flags,
                max_prot,
                init_prot,
            });
        }
        return out;
    }
    let base = header.mapping_offset as usize;
    let count = (header.mapping_count as usize).min(256);
    for i in 0..count {
        let Some(off) = i.checked_mul(32).and_then(|d| base.checked_add(d)) else {
            break;
        };
        let (Some(address), Some(size), Some(file_offset), Some(max_prot), Some(init_prot)) = (
            le_u64(bytes, off),
            le_u64(bytes, off + 8),
            le_u64(bytes, off + 16),
            le_u32(bytes, off + 24),
            le_u32(bytes, off + 28),
        ) else {
            break;
        };
        out.push(DscMapping {
            address,
            size,
            file_offset,
            slide_info_offset: 0,
            slide_info_size: 0,
            flags: 0,
            max_prot,
            init_prot,
        });
    }
    out
}

pub fn parse_dsc_subcaches(bytes: &[u8], header: &DscHeader) -> Vec<DscSubcacheEntry> {
    let mut out = Vec::new();
    if header.subcache_array_offset == 0 || header.subcache_array_count == 0 {
        return out;
    }
    let base = header.subcache_array_offset as usize;
    let stride = header.subcache_entry_size;
    let count = (header.subcache_array_count as usize).min(1024);
    let Some(table_len) = count.checked_mul(stride) else {
        return out;
    };
    let _ = table_len;
    for i in 0..count {
        let Some(off) = i.checked_mul(stride).and_then(|d| base.checked_add(d)) else {
            break;
        };
        let Some(entry) = off.checked_add(stride).and_then(|e| bytes.get(off..e)) else {
            break;
        };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&entry[0..16]);
        let vm_offset = le_u64(entry, 16).unwrap_or(0);
        let suffix = if stride >= 56 {
            cstr_from(entry, 24, 32).unwrap_or_else(|| format!(".{:02}", i + 1))
        } else {
            format!(".{}", i + 1)
        };
        out.push(DscSubcacheEntry {
            uuid,
            vm_offset,
            suffix,
        });
    }
    out
}

pub fn parse_dsc_images(bytes: &[u8], header: &DscHeader) -> Vec<DscImageEntry> {
    let mut out = Vec::new();
    if header.images_offset == 0 || header.images_count == 0 {
        return out;
    }
    let base = header.images_offset as usize;
    let count = (header.images_count as usize).min(65_536);
    out.reserve(count);
    for i in 0..count {
        let Some(off) = i.checked_mul(32).and_then(|d| base.checked_add(d)) else {
            break;
        };
        let (Some(address), Some(mod_time), Some(inode), Some(path_off_u32)) = (
            le_u64(bytes, off),
            le_u64(bytes, off + 8),
            le_u64(bytes, off + 16),
            le_u32(bytes, off + 24),
        ) else {
            break;
        };
        let path_off = path_off_u32 as usize;
        let path = cstr_from(bytes, path_off, 1024).unwrap_or_default();
        let basename = path.rsplit('/').next().unwrap_or(&path).to_owned();
        out.push(DscImageEntry {
            address,
            mod_time,
            inode,
            path,
            basename,
        });
    }
    out
}

pub fn parse_branch_pools(bytes: &[u8], header: &DscHeader) -> Vec<u64> {
    let mut pools = Vec::new();
    if header.branch_pools_offset == 0 || header.branch_pools_count == 0 {
        return pools;
    }
    let base = header.branch_pools_offset as usize;
    let count = (header.branch_pools_count as usize).min(4096);
    for i in 0..count {
        let Some(addr) = le_u64(bytes, base + i * 8) else {
            break;
        };
        if addr != 0 {
            pools.push(addr);
        }
    }
    pools
}

/// Decode an ARM64E Slide Info v3 pointer.
pub fn decode_slide_pointer_v3(raw: u64, auth_value_add: u64) -> DecodedDscPointer {
    let auth = (raw >> 63) & 1 != 0;
    let next = ((raw >> 51) & 0x7FF) as u16;
    if auth {
        let offset_from_shared_cache_base = raw & 0xFFFF_FFFF;
        let diversity = ((raw >> 32) & 0xFFFF) as u16;
        let addr_div = (raw >> 48) & 1 != 0;
        let key_bits = (raw >> 49) & 0x3;
        let key = match key_bits {
            0 => PacKey::IA,
            1 => PacKey::IB,
            2 => PacKey::DA,
            _ => PacKey::DB,
        };
        DecodedDscPointer {
            raw,
            target_va: auth_value_add.wrapping_add(offset_from_shared_cache_base),
            is_auth: true,
            key: Some(key),
            diversity,
            addr_div,
            high8: 0,
            next_stride_units: next,
            slide_version: 3,
        }
    } else {
        // Plain v3 pointer: low 51 bits encode runtime address directly (or low 43 bits + high8).
        let pointer_val = raw & ((1u64 << 43) - 1);
        let high8 = ((raw >> 43) & 0xFF) as u8;
        DecodedDscPointer {
            raw,
            target_va: pointer_val | (u64::from(high8) << 56),
            is_auth: false,
            key: None,
            diversity: 0,
            addr_div: false,
            high8,
            next_stride_units: next,
            slide_version: 3,
        }
    }
}

/// Decode an ARM64E Slide Info v5 pointer (verified against live macOS dyld_shared_cache_arm64e).
pub fn decode_slide_pointer_v5(raw: u64, value_add: u64) -> DecodedDscPointer {
    let auth = (raw >> 63) & 1 != 0;
    let next = ((raw >> 52) & 0x7FF) as u16;
    let runtime_offset = raw & ((1u64 << 34) - 1);
    let target_va = value_add.wrapping_add(runtime_offset);
    if auth {
        let diversity = ((raw >> 34) & 0xFFFF) as u16;
        let addr_div = (raw >> 50) & 1 != 0;
        let key = if (raw >> 51) & 1 != 0 {
            PacKey::DA
        } else {
            PacKey::IA
        };
        DecodedDscPointer {
            raw,
            target_va,
            is_auth: true,
            key: Some(key),
            diversity,
            addr_div,
            high8: 0,
            next_stride_units: next,
            slide_version: 5,
        }
    } else {
        let high8 = ((raw >> 34) & 0xFF) as u8;
        DecodedDscPointer {
            raw,
            target_va,
            is_auth: false,
            key: None,
            diversity: 0,
            addr_div: false,
            high8,
            next_stride_units: next,
            slide_version: 5,
        }
    }
}

/// Rebase all Slide v1 bitmap-marked pointers within `[seg_va, seg_va + seg_buf.len())` by
/// adding `slide_delta` to each `pointer_size`-byte (4 or 8) slot and return `(slot_va, rebased_va)` pairs.
pub fn apply_slide_v1_with_delta(
    mapping: &DscMapping,
    slide_bytes: &[u8],
    seg_va: u64,
    seg_buf: &mut [u8],
    slide_delta: i64,
    pointer_size: usize,
) -> Result<Vec<(u64, u64)>, String> {
    if slide_bytes.len() < 24 {
        return Err("Truncated Slide v1 header.".into());
    }
    if pointer_size != 4 && pointer_size != 8 {
        return Err(format!("Unsupported Slide v1 pointer_size {pointer_size}."));
    }
    if seg_buf.is_empty() || !mapping.contains_va(seg_va) {
        return Ok(Vec::new());
    }
    let version = le_u32(slide_bytes, 0).ok_or("Truncated slide info header.")?;
    if version != 1 {
        return Err(format!("Expected Slide v1, got v{version}."));
    }
    let toc_off = le_u32(slide_bytes, 4).ok_or("Truncated Slide v1 header.")? as usize;
    let toc_cnt = le_u32(slide_bytes, 8).ok_or("Truncated Slide v1 header.")? as usize;
    let entries_off = le_u32(slide_bytes, 12).ok_or("Truncated Slide v1 header.")? as usize;
    let entries_cnt = le_u32(slide_bytes, 16).ok_or("Truncated Slide v1 header.")? as usize;
    let entries_sz = le_u32(slide_bytes, 20).ok_or("Truncated Slide v1 header.")? as usize;
    if entries_sz == 0 || entries_sz > 512 {
        return Err("Invalid Slide v1 entry size.".into());
    }

    let page_size = 4096u64;
    let seg_end = seg_va.saturating_add(seg_buf.len() as u64);
    let first_page = ((seg_va - mapping.address) / page_size) as usize;
    let last_page = ((seg_end.saturating_sub(1) - mapping.address) / page_size) as usize;
    let mut rebased_slots = Vec::new();

    for p in first_page..=last_page.min(toc_cnt.saturating_sub(1)) {
        let Some(entry_idx) = le_u16(slide_bytes, toc_off + p * 2).map(usize::from) else {
            break;
        };
        if entry_idx >= entries_cnt {
            continue;
        }
        let Some(entry_start) = entries_off.checked_add(entry_idx.saturating_mul(entries_sz))
        else {
            continue;
        };
        let Some(entry_end) = entry_start.checked_add(entries_sz) else {
            continue;
        };
        let Some(bitmap) = slide_bytes.get(entry_start..entry_end) else {
            continue;
        };
        let page_va = mapping.address + (p as u64) * page_size;
        for (byte_idx, &mask) in bitmap.iter().enumerate() {
            if mask == 0 {
                continue;
            }
            for bit in 0..8usize {
                if mask & (1 << bit) == 0 {
                    continue;
                }
                let slot_va = page_va + ((byte_idx * 8 + bit) * 4) as u64;
                if slot_va < seg_va {
                    continue;
                }
                let eff_ptr_bytes = if slot_va + pointer_size as u64 <= seg_end {
                    pointer_size
                } else if pointer_size == 8 && slot_va + 4 <= seg_end {
                    4
                } else {
                    continue;
                };
                let local = (slot_va - seg_va) as usize;
                let rebased = if eff_ptr_bytes == 8 {
                    let raw = le_u64(seg_buf, local).unwrap_or(0);
                    let updated = if raw != 0 {
                        raw.wrapping_add_signed(slide_delta)
                    } else {
                        0
                    };
                    seg_buf[local..local + 8].copy_from_slice(&updated.to_le_bytes());
                    updated
                } else {
                    let raw = le_u32(seg_buf, local).unwrap_or(0);
                    let updated = if raw != 0 {
                        raw.wrapping_add(slide_delta as i32 as u32)
                    } else {
                        0
                    };
                    seg_buf[local..local + 4].copy_from_slice(&updated.to_le_bytes());
                    u64::from(updated)
                };
                rebased_slots.push((slot_va, rebased));
            }
        }
    }
    Ok(rebased_slots)
}

/// Rebase a segment slice `[seg_va, seg_va + seg_buf.len())` belonging to `mapping`
/// using Slide Info v1–v5 metadata plus an optional runtime ASLR `slide_delta`.
pub fn apply_slide_to_segment_with_delta(
    mapping: &DscMapping,
    slide_bytes: &[u8],
    seg_va: u64,
    seg_buf: &mut [u8],
    slide_delta: i64,
    pac_out: &mut BTreeMap<u64, DscPacMeta>,
) -> Result<usize, String> {
    if slide_bytes.len() < 4 || seg_buf.is_empty() || !mapping.contains_va(seg_va) {
        return Ok(0);
    }
    let version = le_u32(slide_bytes, 0).ok_or("Truncated slide info header.")?;
    if version == 1 {
        let ptr_sz = if mapping.address > u64::from(u32::MAX) {
            8
        } else {
            4
        };
        let slots =
            apply_slide_v1_with_delta(mapping, slide_bytes, seg_va, seg_buf, slide_delta, ptr_sz)?;
        return Ok(slots.len());
    }
    apply_slide_to_segment(mapping, slide_bytes, seg_va, seg_buf, pac_out)
}

/// Rebase a segment slice `[seg_va, seg_va + seg_buf.len())` belonging to `mapping`
/// using the mapping's Slide Info v1–v5 metadata, recording decoded PAC pointers.
pub fn apply_slide_to_segment(
    mapping: &DscMapping,
    slide_bytes: &[u8],
    seg_va: u64,
    seg_buf: &mut [u8],
    pac_out: &mut BTreeMap<u64, DscPacMeta>,
) -> Result<usize, String> {
    if slide_bytes.len() < 4 || seg_buf.is_empty() {
        return Ok(0);
    }
    if !mapping.contains_va(seg_va) {
        return Ok(0);
    }
    let version = le_u32(slide_bytes, 0).ok_or("Truncated slide info header.")?;
    let seg_end = seg_va.saturating_add(seg_buf.len() as u64);
    let mut fixed = 0usize;

    match version {
        1 => {
            let ptr_sz = if mapping.address > u64::from(u32::MAX) {
                8
            } else {
                4
            };
            let slots =
                apply_slide_v1_with_delta(mapping, slide_bytes, seg_va, seg_buf, 0, ptr_sz)?;
            fixed = slots.len();
        }
        2 | 4 => {
            if slide_bytes.len() < 40 {
                return Err(format!("Truncated Slide v{version} header."));
            }
            let page_size =
                u64::from(le_u32(slide_bytes, 4).ok_or("Truncated Slide v2 header.")?).max(4096);
            let ps_off = le_u32(slide_bytes, 8).ok_or("Truncated Slide v2 header.")? as usize;
            let ps_cnt = le_u32(slide_bytes, 12).ok_or("Truncated Slide v2 header.")? as usize;
            let pe_off = le_u32(slide_bytes, 16).ok_or("Truncated Slide v2 header.")? as usize;
            let pe_cnt = le_u32(slide_bytes, 20).ok_or("Truncated Slide v2 header.")? as usize;
            let delta_mask = le_u64(slide_bytes, 24).ok_or("Truncated Slide v2 header.")?;
            let value_add = le_u64(slide_bytes, 32).ok_or("Truncated Slide v2 header.")?;
            let delta_shift = delta_mask.trailing_zeros();
            let slot_bytes = if version == 4 { 4usize } else { 8usize };

            let first_page = ((seg_va - mapping.address) / page_size) as usize;
            let last_page = ((seg_end.saturating_sub(1) - mapping.address) / page_size) as usize;
            for p in first_page..=last_page.min(ps_cnt.saturating_sub(1)) {
                let Some(start) = le_u16(slide_bytes, ps_off + p * 2) else {
                    break;
                };
                if start == 0xFFFF {
                    continue;
                }
                let page_va = mapping.address + (p as u64) * page_size;
                let mut chain_starts = Vec::new();
                if start & 0x8000 != 0 {
                    let mut idx = usize::from(start & 0x3FFF);
                    while idx < pe_cnt {
                        let Some(extra) = le_u16(slide_bytes, pe_off + idx * 2) else {
                            break;
                        };
                        chain_starts.push(usize::from(extra & 0x3FFF) * 4);
                        if extra & 0x8000 != 0 {
                            break;
                        }
                        idx += 1;
                    }
                } else {
                    chain_starts.push(usize::from(start) * 4);
                }
                for mut off in chain_starts {
                    for _ in 0..page_size {
                        let slot_va = page_va + off as u64;
                        if slot_va < seg_va || slot_va + slot_bytes as u64 > seg_end {
                            // Need delta to advance even if before seg_va!
                            if off + slot_bytes > page_size as usize {
                                break;
                            }
                            // Only slots within seg_buf can be read/updated here.
                            if slot_va + slot_bytes as u64 > seg_end {
                                break;
                            }
                            break;
                        }
                        let local = (slot_va - seg_va) as usize;
                        let raw = if slot_bytes == 4 {
                            u64::from(le_u32(seg_buf, local).unwrap_or(0))
                        } else {
                            le_u64(seg_buf, local).unwrap_or(0)
                        };
                        let delta = if delta_shift < 64 {
                            (((raw & delta_mask) >> delta_shift) * 4) as usize
                        } else {
                            0
                        };
                        let mut val = raw & !delta_mask;
                        if val != 0 {
                            val = val.wrapping_add(value_add);
                        }
                        if slot_bytes == 4 {
                            seg_buf[local..local + 4].copy_from_slice(&(val as u32).to_le_bytes());
                        } else {
                            seg_buf[local..local + 8].copy_from_slice(&val.to_le_bytes());
                        }
                        fixed += 1;
                        if delta == 0 {
                            break;
                        }
                        off += delta;
                    }
                }
            }
        }
        3 | 5 => {
            if slide_bytes.len() < 24 {
                return Err(format!("Truncated Slide v{version} header."));
            }
            let page_size =
                u64::from(le_u32(slide_bytes, 4).ok_or("Truncated Slide v3 header.")?).max(4096);
            let ps_cnt = le_u32(slide_bytes, 8).ok_or("Truncated Slide v3 header.")? as usize;
            let value_add = le_u64(slide_bytes, 16).ok_or("Truncated Slide v3 header.")?;
            let ps_off = 24usize;
            let first_page = ((seg_va - mapping.address) / page_size) as usize;
            let last_page = ((seg_end.saturating_sub(1) - mapping.address) / page_size) as usize;
            for p in first_page..=last_page.min(ps_cnt.saturating_sub(1)) {
                let Some(start) = le_u16(slide_bytes, ps_off + p * 2) else {
                    break;
                };
                if start == 0xFFFF {
                    continue;
                }
                let page_va = mapping.address + (p as u64) * page_size;
                let mut off = usize::from(start);
                for _ in 0..(page_size / 8 + 1) {
                    let slot_va = page_va + off as u64;
                    if slot_va + 8 > seg_end {
                        break;
                    }
                    if slot_va >= seg_va {
                        let local = (slot_va - seg_va) as usize;
                        let Some(raw) = le_u64(seg_buf, local) else {
                            break;
                        };
                        let decoded = if version == 3 {
                            decode_slide_pointer_v3(raw, value_add)
                        } else {
                            decode_slide_pointer_v5(raw, value_add)
                        };
                        seg_buf[local..local + 8].copy_from_slice(&decoded.target_va.to_le_bytes());
                        if let Some(pac) = decoded.to_pac_meta() {
                            pac_out.insert(slot_va, pac);
                        }
                        fixed += 1;
                        if decoded.next_stride_units == 0 {
                            break;
                        }
                        off += usize::from(decoded.next_stride_units) * 8;
                    } else {
                        // Before seg_va on shared page: stop if we can't walk, or caller passes full page.
                        break;
                    }
                }
            }
        }
        other => {
            return Err(format!(
                "Unsupported dyld_shared_cache slide version {other}."
            ));
        }
    }
    Ok(fixed)
}

/// Rebase a segment slice while providing access to the underlying mapping bytes
/// even for slots on a shared page that precede `seg_va` (so chains starting earlier on the page are followed!).
pub fn apply_slide_to_segment_with_mapping_bytes(
    mapping: &DscMapping,
    slide_bytes: &[u8],
    mapping_page_reader: impl Fn(u64, usize) -> Option<Vec<u8>>,
    seg_va: u64,
    seg_buf: &mut [u8],
    pac_out: &mut BTreeMap<u64, DscPacMeta>,
) -> Result<usize, String> {
    if slide_bytes.len() < 4 || seg_buf.is_empty() || !mapping.contains_va(seg_va) {
        return Ok(0);
    }
    let version = le_u32(slide_bytes, 0).ok_or("Truncated slide info header.")?;
    if !matches!(version, 2..=5) {
        return apply_slide_to_segment(mapping, slide_bytes, seg_va, seg_buf, pac_out);
    }
    let seg_end = seg_va.saturating_add(seg_buf.len() as u64);
    let page_size = u64::from(le_u32(slide_bytes, 4).unwrap_or(0x4000)).max(4096);
    let first_page = ((seg_va - mapping.address) / page_size) as usize;
    let last_page = ((seg_end.saturating_sub(1) - mapping.address) / page_size) as usize;
    let mut fixed = 0usize;

    match version {
        2 | 4 => {
            if slide_bytes.len() < 40 {
                return Err(format!("Truncated Slide v{version} header."));
            }
            let ps_off = le_u32(slide_bytes, 8).ok_or("Truncated Slide v2 header.")? as usize;
            let ps_cnt = le_u32(slide_bytes, 12).ok_or("Truncated Slide v2 header.")? as usize;
            let pe_off = le_u32(slide_bytes, 16).ok_or("Truncated Slide v2 header.")? as usize;
            let pe_cnt = le_u32(slide_bytes, 20).ok_or("Truncated Slide v2 header.")? as usize;
            let delta_mask = le_u64(slide_bytes, 24).ok_or("Truncated Slide v2 header.")?;
            let value_add = le_u64(slide_bytes, 32).ok_or("Truncated Slide v2 header.")?;
            let delta_shift = delta_mask.trailing_zeros();
            let slot_bytes = if version == 4 { 4usize } else { 8usize };

            for p in first_page..=last_page.min(ps_cnt.saturating_sub(1)) {
                let Some(start) = le_u16(slide_bytes, ps_off + p * 2) else {
                    break;
                };
                if start == 0xFFFF {
                    continue;
                }
                let page_va = mapping.address + (p as u64) * page_size;
                let mut page_cache: Option<Vec<u8>> = None;
                let mut chain_starts = Vec::new();
                if start & 0x8000 != 0 {
                    let mut idx = usize::from(start & 0x3FFF);
                    while idx < pe_cnt {
                        let Some(extra) = le_u16(slide_bytes, pe_off + idx * 2) else {
                            break;
                        };
                        chain_starts.push(usize::from(extra & 0x3FFF) * 4);
                        if extra & 0x8000 != 0 {
                            break;
                        }
                        idx += 1;
                    }
                } else {
                    chain_starts.push(usize::from(start) * 4);
                }
                for mut off in chain_starts {
                    for _ in 0..page_size {
                        let slot_va = page_va + off as u64;
                        if slot_va + slot_bytes as u64 > seg_end
                            || off + slot_bytes > page_size as usize
                        {
                            break;
                        }
                        let raw = if slot_va >= seg_va {
                            let local = (slot_va - seg_va) as usize;
                            if slot_bytes == 4 {
                                u64::from(le_u32(seg_buf, local).unwrap_or(0))
                            } else {
                                le_u64(seg_buf, local).unwrap_or(0)
                            }
                        } else {
                            if page_cache.is_none() {
                                page_cache = mapping_page_reader(page_va, page_size as usize);
                            }
                            let Some(pb) = page_cache.as_deref() else {
                                break;
                            };
                            if slot_bytes == 4 {
                                u64::from(le_u32(pb, off).unwrap_or(0))
                            } else {
                                le_u64(pb, off).unwrap_or(0)
                            }
                        };
                        let delta = if delta_shift < 64 {
                            (((raw & delta_mask) >> delta_shift) * 4) as usize
                        } else {
                            0
                        };
                        if slot_va >= seg_va {
                            let local = (slot_va - seg_va) as usize;
                            let mut val = raw & !delta_mask;
                            if val != 0 {
                                val = val.wrapping_add(value_add);
                            }
                            if slot_bytes == 4 {
                                seg_buf[local..local + 4]
                                    .copy_from_slice(&(val as u32).to_le_bytes());
                            } else {
                                seg_buf[local..local + 8].copy_from_slice(&val.to_le_bytes());
                            }
                            fixed += 1;
                        }
                        if delta == 0 {
                            break;
                        }
                        off += delta;
                    }
                }
            }
        }
        3 | 5 => {
            if slide_bytes.len() < 24 {
                return Err(format!("Truncated Slide v{version} header."));
            }
            let ps_cnt = le_u32(slide_bytes, 8).ok_or("Truncated Slide v3 header.")? as usize;
            let value_add = le_u64(slide_bytes, 16).ok_or("Truncated Slide v3 header.")?;
            let ps_off = 24usize;
            for p in first_page..=last_page.min(ps_cnt.saturating_sub(1)) {
                let Some(start) = le_u16(slide_bytes, ps_off + p * 2) else {
                    break;
                };
                if start == 0xFFFF {
                    continue;
                }
                let page_va = mapping.address + (p as u64) * page_size;
                let mut page_cache: Option<Vec<u8>> = None;
                let mut off = usize::from(start);
                for _ in 0..(page_size / 8 + 1) {
                    let slot_va = page_va + off as u64;
                    if slot_va + 8 > seg_end || off + 8 > page_size as usize {
                        break;
                    }
                    let raw = if slot_va >= seg_va {
                        let local = (slot_va - seg_va) as usize;
                        let Some(r) = le_u64(seg_buf, local) else {
                            break;
                        };
                        r
                    } else {
                        if page_cache.is_none() {
                            page_cache = mapping_page_reader(page_va, page_size as usize);
                        }
                        let Some(r) = page_cache.as_deref().and_then(|pb| le_u64(pb, off)) else {
                            break;
                        };
                        r
                    };
                    let decoded = if version == 3 {
                        decode_slide_pointer_v3(raw, value_add)
                    } else {
                        decode_slide_pointer_v5(raw, value_add)
                    };
                    if slot_va >= seg_va {
                        let local = (slot_va - seg_va) as usize;
                        seg_buf[local..local + 8].copy_from_slice(&decoded.target_va.to_le_bytes());
                        if let Some(pac) = decoded.to_pac_meta() {
                            pac_out.insert(slot_va, pac);
                        }
                        fixed += 1;
                    }
                    if decoded.next_stride_units == 0 {
                        break;
                    }
                    off += usize::from(decoded.next_stride_units) * 8;
                }
            }
        }
        _ => unreachable!(),
    }
    Ok(fixed)
}

/// Parse local symbols (`nlist_64`) from a DSC `.symbols` subcache or embedded `localSymbolsOffset` region.
/// `dylib_offset_in_cache` is `image.address - shared_region_start`.
pub fn parse_local_symbols(
    bytes: &[u8],
    local_symbols_offset: usize,
    dylib_offset_in_cache: u64,
) -> Vec<DscLocalSymbol> {
    parse_local_symbols_with_width(bytes, local_symbols_offset, dylib_offset_in_cache, false)
}

/// Same as [`parse_local_symbols`], allowing callers with split subcaches to force 64-bit entries.
pub fn parse_local_symbols_with_width(
    bytes: &[u8],
    local_symbols_offset: usize,
    dylib_offset_in_cache: u64,
    prefer_64: bool,
) -> Vec<DscLocalSymbol> {
    let mut out = Vec::new();
    let Some(hdr) = bytes.get(local_symbols_offset..local_symbols_offset + 32) else {
        return out;
    };
    let nlist_off = local_symbols_offset.saturating_add(le_u32(hdr, 0).unwrap_or(0) as usize);
    let nlist_cnt = le_u32(hdr, 4).unwrap_or(0) as usize;
    let str_off = local_symbols_offset.saturating_add(le_u32(hdr, 8).unwrap_or(0) as usize);
    let str_sz = le_u32(hdr, 12).unwrap_or(0) as usize;
    let ent_off = local_symbols_offset.saturating_add(le_u32(hdr, 16).unwrap_or(0) as usize);
    let ent_cnt = le_u32(hdr, 20).unwrap_or(0) as usize;

    let Some(strings) = bytes.get(str_off..str_off.saturating_add(str_sz)) else {
        return out;
    };

    let use_64 = ent_cnt > 0
        && bytes
            .get(ent_off..ent_off.saturating_add(ent_cnt.saturating_mul(16)))
            .is_some()
        && (prefer_64 || le_u32(bytes, ent_off + 4).unwrap_or(0) == 0);
    let stride = if use_64 { 16usize } else { 12usize };

    let mut matched_range = None;
    for i in 0..ent_cnt.min(65_536) {
        let Some(off) = i.checked_mul(stride).and_then(|d| ent_off.checked_add(d)) else {
            break;
        };
        let (dylib_off, start_idx, count) = if use_64 {
            let (Some(a), Some(b), Some(c)) = (
                le_u64(bytes, off),
                le_u32(bytes, off + 8),
                le_u32(bytes, off + 12),
            ) else {
                break;
            };
            (a, b as usize, c as usize)
        } else {
            let (Some(a), Some(b), Some(c)) = (
                le_u32(bytes, off),
                le_u32(bytes, off + 4),
                le_u32(bytes, off + 8),
            ) else {
                break;
            };
            (u64::from(a), b as usize, c as usize)
        };
        if dylib_off == dylib_offset_in_cache {
            matched_range = Some((start_idx, count));
            break;
        }
    }
    let Some((start_idx, count)) = matched_range else {
        return out;
    };

    for idx in start_idx..start_idx.saturating_add(count).min(nlist_cnt) {
        let Some(rec_off) = idx.checked_mul(16).and_then(|d| nlist_off.checked_add(d)) else {
            break;
        };
        let Some(rec) = rec_off.checked_add(16).and_then(|e| bytes.get(rec_off..e)) else {
            break;
        };
        let (Some(raw_strx), Some(n_value)) = (le_u32(rec, 0), le_u64(rec, 8)) else {
            break;
        };
        let n_strx = raw_strx as usize;
        let n_type = rec[4];
        if n_value == 0 || (n_type & 0xE0) != 0 {
            continue;
        }
        let name = cstr_from(strings, n_strx, 512).unwrap_or_default();
        if !name.is_empty() {
            out.push(DscLocalSymbol {
                name,
                address: n_value,
                is_exec_hint: (n_type & 0x0E) == 0x0E,
            });
        }
    }
    out
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let byte = data[*pos];
        *pos += 1;
        let low = u64::from(byte & 0x7F);
        if shift >= 64 {
            return None;
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Walk a Mach-O `LC_DYLD_EXPORTS_TRIE` buffer and yield exported symbols relative to `image_base`.
pub fn parse_macho_exports_trie(trie: &[u8], image_base: u64) -> Vec<DscExportSymbol> {
    const MAX_NODES: usize = 50_000;
    const MAX_PREFIX_LEN: usize = 4096;
    let mut out = Vec::new();
    if trie.is_empty() {
        return out;
    }
    let mut stack: Vec<(usize, String)> = vec![(0, String::new())];
    let mut seen_nodes = std::collections::HashSet::new();
    let mut visited = 0usize;
    while let Some((node_off, prefix)) = stack.pop() {
        if visited >= MAX_NODES || out.len() >= 100_000 {
            break;
        }
        if node_off >= trie.len() || prefix.len() > MAX_PREFIX_LEN || !seen_nodes.insert(node_off) {
            continue;
        }
        visited += 1;
        let mut pos = node_off;
        let Some(term_size) = read_uleb128(trie, &mut pos) else {
            continue;
        };
        let term_end = pos.saturating_add(term_size as usize).min(trie.len());
        if term_size > 0 && !prefix.is_empty() {
            let mut tpos = pos;
            if let Some(flags) = read_uleb128(trie, &mut tpos) {
                let kind = flags & 0x03;
                if flags & 0x08 != 0 {
                    // Re-export: library ordinal + optional import name
                    let ord = read_uleb128(trie, &mut tpos);
                    let re_name = if tpos < term_end {
                        cstr_from(trie, tpos, term_end - tpos).filter(|s| !s.is_empty())
                    } else {
                        None
                    };
                    out.push(DscExportSymbol {
                        name: prefix.clone(),
                        address: None,
                        reexport_library_ordinal: ord,
                        reexport_name: re_name,
                        resolver: None,
                    });
                } else if flags & 0x10 != 0 {
                    // Stub and resolver
                    let stub_off = read_uleb128(trie, &mut tpos).unwrap_or(0);
                    let resolver_off = read_uleb128(trie, &mut tpos).unwrap_or(0);
                    out.push(DscExportSymbol {
                        name: prefix.clone(),
                        address: Some(image_base.wrapping_add(stub_off)),
                        reexport_library_ordinal: None,
                        reexport_name: None,
                        resolver: Some(image_base.wrapping_add(resolver_off)),
                    });
                } else if kind != 2 {
                    let sym_off = read_uleb128(trie, &mut tpos).unwrap_or(0);
                    out.push(DscExportSymbol {
                        name: prefix.clone(),
                        address: Some(image_base.wrapping_add(sym_off)),
                        reexport_library_ordinal: None,
                        reexport_name: None,
                        resolver: None,
                    });
                }
            }
        }
        pos = term_end;
        let Some(&child_count) = trie.get(pos) else {
            continue;
        };
        pos += 1;
        let mut children = Vec::with_capacity(usize::from(child_count));
        for _ in 0..child_count {
            let edge = cstr_from(trie, pos, trie.len().saturating_sub(pos)).unwrap_or_default();
            let Some(next_pos) = pos.checked_add(edge.len() + 1) else {
                break;
            };
            pos = next_pos;
            let Some(child_off) = read_uleb128(trie, &mut pos) else {
                break;
            };
            let Ok(child_idx) = usize::try_from(child_off) else {
                continue;
            };
            if child_idx < trie.len()
                && !seen_nodes.contains(&child_idx)
                && prefix.len().saturating_add(edge.len()) <= MAX_PREFIX_LEN
            {
                children.push((child_idx, format!("{prefix}{edge}")));
            }
        }
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    out
}

/// Resolve an ARM64/ARM64E or x86_64 DSC stub / stub-island / branch-pool sequence at `stub_va`.
pub fn resolve_dsc_stub(
    arch: Architecture,
    stub_va: u64,
    read_va: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    decode_ptr: &dyn Fn(u64, u64) -> Option<DecodedDscPointer>,
) -> Option<DscStubTarget> {
    let code = read_va(stub_va, 24)?;
    match arch {
        Architecture::Arm64 => resolve_arm64_stub(stub_va, &code, read_va, decode_ptr),
        Architecture::X86_64 => resolve_x64_stub(stub_va, &code, read_va, decode_ptr),
        _ => None,
    }
}

fn decode_adrp_page(pc: u64, insn: u32) -> Option<(u8, u64)> {
    // ADRP: op(1)=1, immlo(2), 10000(5), immhi(19), rd(5)
    if (insn & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    let rd = (insn & 0x1F) as u8;
    let immlo = u64::from((insn >> 29) & 0x3);
    let immhi = u64::from((insn >> 5) & 0x7_FFFF);
    let raw_imm = (immhi << 2) | immlo;
    let signed_imm = if raw_imm & (1 << 20) != 0 {
        (raw_imm | !((1u64 << 21) - 1)) as i64
    } else {
        raw_imm as i64
    };
    let page = (pc & !0xFFF).wrapping_add_signed(signed_imm << 12);
    Some((rd, page))
}

fn decode_add_imm12(insn: u32) -> Option<(u8, u8, u64)> {
    // ADD (imm): sf(1)=1, op(1)=0, S(1)=0, 100010(6), sh(1), imm12(12), rn(5), rd(5)
    if (insn & 0xFF80_0000) != 0x9100_0000 {
        return None;
    }
    let rd = (insn & 0x1F) as u8;
    let rn = ((insn >> 5) & 0x1F) as u8;
    let imm12 = u64::from((insn >> 10) & 0xFFF);
    let sh = (insn >> 22) & 1;
    Some((rd, rn, imm12 << (sh * 12)))
}

fn decode_ldr_uoff64(insn: u32) -> Option<(u8, u8, u64)> {
    // LDR Xt, [Xn, #imm12*8]: size=11, 111, V=0, 01, opc=01, imm12(12), rn(5), rt(5) -> 0xF940_0000
    if (insn & 0xFFC0_0000) != 0xF940_0000 {
        return None;
    }
    let rt = (insn & 0x1F) as u8;
    let rn = ((insn >> 5) & 0x1F) as u8;
    let imm12 = u64::from((insn >> 10) & 0xFFF);
    Some((rt, rn, imm12 * 8))
}

fn decode_br_or_braa(insn: u32) -> Option<(u8, bool)> {
    // BR Xn: 0xD61F_0000 | (rn << 5)
    if (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
        return Some((((insn >> 5) & 0x1F) as u8, false));
    }
    // BRAAZ Xn: 0xD61F_081F | (rn << 5), BRABZ Xn: 0xD61F_0C1F | (rn << 5)
    if (insn & 0xFFFF_FBFF) == 0xD61F_081F {
        // Wait: rn is bits 5..9: mask 0xFFFF_FC1F -> 0xD61F_081F / 0xD61F_0C1F
    }
    if (insn & 0xFFFF_FC1F) == 0xD61F_081F || (insn & 0xFFFF_FC1F) == 0xD61F_0C1F {
        return Some((((insn >> 5) & 0x1F) as u8, true));
    }
    // BRAA Xn, Xm / BRAB Xn, Xm: 1101_0110_0001_1111_0000_1M_Rn_Rm -> 0xD71F_0800 | M<<10
    if (insn & 0xFFFF_F800) == 0xD71F_0800 {
        return Some((((insn >> 5) & 0x1F) as u8, true));
    }
    None
}

fn decode_b_imm26(pc: u64, insn: u32) -> Option<u64> {
    if (insn & 0xFC00_0000) != 0x1400_0000 {
        return None;
    }
    let imm26 = i64::from(((insn & 0x03FF_FFFF) << 6) as i32) >> 6;
    Some(pc.wrapping_add_signed(imm26 << 2))
}

fn resolve_arm64_stub(
    stub_va: u64,
    code: &[u8],
    read_va: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    decode_ptr: &dyn Fn(u64, u64) -> Option<DecodedDscPointer>,
) -> Option<DscStubTarget> {
    let w0 = le_u32(code, 0)?;
    if let Some(target) = decode_b_imm26(stub_va, w0) {
        return Some(DscStubTarget {
            stub_va,
            got_slot_va: None,
            target_va: target,
            pac: None,
            pattern: "arm64_branch_pool",
            objc_selector: None,
        });
    }
    let w1 = le_u32(code, 4)?;
    let w2 = le_u32(code, 8)?;
    let (rd0, page) = decode_adrp_page(stub_va, w0)?;

    // Pattern A: ADRP Xn, page; LDR Xn, [Xn, #off]; BRAAZ/BR Xn
    if let Some((rt1, rn1, off1)) = decode_ldr_uoff64(w1)
        && rn1 == rd0
        && let Some((br_rn, is_pac)) = decode_br_or_braa(w2)
        && br_rn == rt1
    {
        let slot_va = page.wrapping_add(off1);
        let raw_bytes = read_va(slot_va, 8)?;
        let raw = le_u64(&raw_bytes, 0)?;
        let pac = decode_ptr(slot_va, raw);
        let target_va = pac.as_ref().map_or(raw, |d| d.target_va);
        return Some(DscStubTarget {
            stub_va,
            got_slot_va: Some(slot_va),
            target_va,
            pac,
            pattern: if is_pac {
                "arm64e_adrp_ldr_braa"
            } else {
                "arm64_adrp_ldr_br"
            },
            objc_selector: None,
        });
    }

    // Pattern D: 32-byte standalone `__objc_stubs` (ADRP X1, page; LDR X1, [X1, #off]; ADRP X16, msg_page; LDR X16, [X16, #off]; BRAAZ/BR X16)
    if rd0 == 1
        && let Some((rt1, rn1, off1)) = decode_ldr_uoff64(w1)
        && rt1 == 1
        && rn1 == 1
        && let Some((rd2, msg_page)) = decode_adrp_page(stub_va + 8, w2)
        && let Some(w3) = le_u32(code, 12)
        && let Some((rt3, rn3, off3)) = decode_ldr_uoff64(w3)
        && rn3 == rd2
        && let Some(w4) = le_u32(code, 16)
        && let Some((br_rn, _)) = decode_br_or_braa(w4)
        && br_rn == rt3
    {
        let sel_slot = page.wrapping_add(off1);
        let sel_raw = le_u64(&read_va(sel_slot, 8)?, 0)?;
        let sel_va = decode_ptr(sel_slot, sel_raw).map_or(sel_raw, |d| d.target_va);
        let sel_bytes = read_va(sel_va, 256)?;
        let sel = cstr_from(&sel_bytes, 0, sel_bytes.len()).filter(|s| !s.is_empty());
        let msg_slot = msg_page.wrapping_add(off3);
        let msg_raw = le_u64(&read_va(msg_slot, 8)?, 0)?;
        let pac = decode_ptr(msg_slot, msg_raw);
        let target_va = pac.as_ref().map_or(msg_raw, |d| d.target_va);
        return Some(DscStubTarget {
            stub_va,
            got_slot_va: Some(msg_slot),
            target_va,
            pac,
            pattern: "arm64e_objc_stub",
            objc_selector: sel,
        });
    }

    // Pattern B / Pattern C: ADRP Xn, page; ADD Xn, Xn, #off; ...
    if let Some((rd1, rn1, off1)) = decode_add_imm12(w1)
        && rn1 == rd0
    {
        let target_addr = page.wrapping_add(off1);
        // Pattern C: Apple modern DSC ObjC stub island: ADRP X1, page; ADD X1, X1, #off; B _objc_msgSend_stub
        if rd0 == 1
            && rd1 == 1
            && let Some(branch_target) = decode_b_imm26(stub_va + 8, w2)
        {
            let sel_bytes = read_va(target_addr, 256).unwrap_or_default();
            let sel = cstr_from(&sel_bytes, 0, sel_bytes.len()).filter(|s| !s.is_empty());
            if sel.is_some() {
                return Some(DscStubTarget {
                    stub_va,
                    got_slot_va: None,
                    target_va: branch_target,
                    pac: None,
                    pattern: "arm64e_objc_stub_island",
                    objc_selector: sel,
                });
            }
        }
        if let Some((br_rn, is_pac)) = decode_br_or_braa(w2)
            && br_rn == rd1
        {
            return Some(DscStubTarget {
                stub_va,
                got_slot_va: None,
                target_va: target_addr,
                pac: None,
                pattern: if is_pac {
                    "arm64e_adrp_add_braa"
                } else {
                    "arm64_adrp_add_br"
                },
                objc_selector: None,
            });
        }
        if let Some(w3) = le_u32(code, 12)
            && let Some((rt2, rn2, off2)) = decode_ldr_uoff64(w2)
            && rn2 == rd1
            && let Some((br_rn, is_pac)) = decode_br_or_braa(w3)
            && br_rn == rt2
        {
            let slot_va = target_addr.wrapping_add(off2);
            let raw_bytes = read_va(slot_va, 8)?;
            let raw = le_u64(&raw_bytes, 0)?;
            let pac = decode_ptr(slot_va, raw);
            let target_va = pac.as_ref().map_or(raw, |d| d.target_va);
            return Some(DscStubTarget {
                stub_va,
                got_slot_va: Some(slot_va),
                target_va,
                pac,
                pattern: if is_pac {
                    "arm64e_adrp_add_ldr_braa"
                } else {
                    "arm64_adrp_add_ldr_br"
                },
                objc_selector: None,
            });
        }
    }

    None
}

fn resolve_x64_stub(
    stub_va: u64,
    code: &[u8],
    read_va: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    decode_ptr: &dyn Fn(u64, u64) -> Option<DecodedDscPointer>,
) -> Option<DscStubTarget> {
    // FF 25 <disp32> : jmp qword ptr [rip + disp32]
    if code.len() >= 6 && code[0] == 0xFF && code[1] == 0x25 {
        let disp = le_i32(code, 2)?;
        let slot_va = stub_va.wrapping_add(6).wrapping_add_signed(i64::from(disp));
        let raw_bytes = read_va(slot_va, 8)?;
        let raw = le_u64(&raw_bytes, 0)?;
        let pac = decode_ptr(slot_va, raw);
        let target_va = pac.as_ref().map_or(raw, |d| d.target_va);
        return Some(DscStubTarget {
            stub_va,
            got_slot_va: Some(slot_va),
            target_va,
            pac,
            pattern: "x86_64_jmp_rip",
            objc_selector: None,
        });
    }
    // E9 <disp32> : jmp rel32
    if code.len() >= 5 && code[0] == 0xE9 {
        let disp = le_i32(code, 1)?;
        let target_va = stub_va.wrapping_add(5).wrapping_add_signed(i64::from(disp));
        return Some(DscStubTarget {
            stub_va,
            got_slot_va: None,
            target_va,
            pac: None,
            pattern: "x86_64_jmp_rel32",
            objc_selector: None,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_five_dsc_slide_versions_and_pac() {
        let mapping = DscMapping {
            address: 0x1_8000_0000,
            size: 0x4000,
            file_offset: 0,
            slide_info_offset: 0,
            slide_info_size: 0,
            flags: 0,
            max_prot: 3,
            init_prot: 3,
        };

        // Slide v5: plain + PAC DA
        let v5_plain = (2u64 << 52) | 0x1234_u64;
        let dec_p = decode_slide_pointer_v5(v5_plain, 0x1_8000_0000);
        assert!(!dec_p.is_auth);
        assert_eq!(dec_p.target_va, 0x1_8000_1234);
        assert_eq!(dec_p.next_stride_units, 2);

        // auth=1 (bit63), key=DA (bit51), addr_div=1 (bit50), div=0xBEEF (bits34..49), next=0, off=0x2000
        let v5_auth = (1u64 << 63) | (1u64 << 51) | (1u64 << 50) | (0xBEEFu64 << 34) | 0x2000;
        let dec_a = decode_slide_pointer_v5(v5_auth, 0x1_8000_0000);
        assert!(dec_a.is_auth);
        assert_eq!(dec_a.key, Some(PacKey::DA));
        assert_eq!(dec_a.diversity, 0xBEEF);
        assert!(dec_a.addr_div);
        assert_eq!(dec_a.target_va, 0x1_8000_2000);

        let mut slide5 = Vec::new();
        slide5.extend_from_slice(&5u32.to_le_bytes());
        slide5.extend_from_slice(&0x4000u32.to_le_bytes());
        slide5.extend_from_slice(&1u32.to_le_bytes());
        slide5.extend_from_slice(&0u32.to_le_bytes());
        slide5.extend_from_slice(&0x1_8000_0000u64.to_le_bytes());
        slide5.extend_from_slice(&0u16.to_le_bytes()); // page 0 starts at offset 0

        let mut seg = vec![0u8; 32];
        seg[0..8].copy_from_slice(&v5_plain.to_le_bytes()); // next = 2 * 8 = 16
        seg[16..24].copy_from_slice(&v5_auth.to_le_bytes());
        let mut pacs = BTreeMap::new();
        let fixed =
            apply_slide_to_segment(&mapping, &slide5, 0x1_8000_0000, &mut seg, &mut pacs).unwrap();
        assert_eq!(fixed, 2);
        assert_eq!(le_u64(&seg, 0), Some(0x1_8000_1234));
        assert_eq!(le_u64(&seg, 16), Some(0x1_8000_2000));
        assert_eq!(pacs[&0x1_8000_0010].key, "DA");
        assert_eq!(pacs[&0x1_8000_0010].diversity, 0xBEEF);

        // Slide v3: plain + PAC IB
        let v3_auth = (1u64 << 63) | (1u64 << 51) | (1u64 << 49) | (0x1234u64 << 32) | 0x4560;
        let dec_v3 = decode_slide_pointer_v3(v3_auth, 0x1_8000_0000);
        assert!(dec_v3.is_auth);
        assert_eq!(dec_v3.key, Some(PacKey::IB));
        assert_eq!(dec_v3.diversity, 0x1234);
        assert_eq!(dec_v3.target_va, 0x1_8000_4560);

        // Slide v2
        let mut slide2 = Vec::new();
        slide2.extend_from_slice(&2u32.to_le_bytes());
        slide2.extend_from_slice(&0x4000u32.to_le_bytes());
        slide2.extend_from_slice(&40u32.to_le_bytes()); // page_starts_offset
        slide2.extend_from_slice(&1u32.to_le_bytes()); // page_starts_count
        slide2.extend_from_slice(&42u32.to_le_bytes());
        slide2.extend_from_slice(&0u32.to_le_bytes());
        let delta_mask = 0xFFFF_0000_0000_0000u64;
        slide2.extend_from_slice(&delta_mask.to_le_bytes());
        slide2.extend_from_slice(&0x1_8000_0000u64.to_le_bytes());
        slide2.extend_from_slice(&0u16.to_le_bytes()); // page 0 starts at 0

        let mut seg2 = vec![0u8; 16];
        let entry0 = (2u64 << 48) | 0x3333u64; // delta = 2 * 4 = 8
        let entry1 = 0x4444u64; // delta = 0
        seg2[0..8].copy_from_slice(&entry0.to_le_bytes());
        seg2[8..16].copy_from_slice(&entry1.to_le_bytes());
        let mut pacs2 = BTreeMap::new();
        assert_eq!(
            apply_slide_to_segment(&mapping, &slide2, 0x1_8000_0000, &mut seg2, &mut pacs2)
                .unwrap(),
            2
        );
        assert_eq!(le_u64(&seg2, 0), Some(0x1_8000_3333));
        assert_eq!(le_u64(&seg2, 8), Some(0x1_8000_4444));

        // Slide v4 (32-bit)
        let mut slide4 = slide2.clone();
        slide4[0..4].copy_from_slice(&4u32.to_le_bytes());
        let delta_mask4 = 0xC000_0000u64;
        slide4[24..32].copy_from_slice(&delta_mask4.to_le_bytes());
        let mut seg4 = vec![0u8; 8];
        seg4[0..4].copy_from_slice(&((1u32 << 30) | 0x555u32).to_le_bytes());
        seg4[4..8].copy_from_slice(&0x666u32.to_le_bytes());
        assert_eq!(
            apply_slide_to_segment(&mapping, &slide4, 0x1_8000_0000, &mut seg4, &mut pacs2)
                .unwrap(),
            2
        );
        assert_eq!(le_u32(&seg4, 0), Some(0x8000_0555));
        assert_eq!(le_u32(&seg4, 4), Some(0x8000_0666));

        // Slide v1 (bitmap with actual 32-bit and 64-bit pointer rebasing)
        let mut slide1 = vec![0u8; 24 + 2 + 128];
        slide1[0..4].copy_from_slice(&1u32.to_le_bytes());
        slide1[4..8].copy_from_slice(&24u32.to_le_bytes());
        slide1[8..12].copy_from_slice(&1u32.to_le_bytes());
        slide1[12..16].copy_from_slice(&26u32.to_le_bytes());
        slide1[16..20].copy_from_slice(&1u32.to_le_bytes());
        slide1[20..24].copy_from_slice(&128u32.to_le_bytes());
        slide1[24..26].copy_from_slice(&0u16.to_le_bytes());
        slide1[26] = 0b0000_0101; // slots 0 and 2 (offsets 0 and 8)
        let mut seg1 = vec![0u8; 16];
        seg1[0..8].copy_from_slice(&0x1_8000_0100_u64.to_le_bytes());
        seg1[8..16].copy_from_slice(&0x1_8000_0200_u64.to_le_bytes());
        assert_eq!(
            apply_slide_to_segment_with_delta(
                &mapping,
                &slide1,
                0x1_8000_0000,
                &mut seg1,
                0x1000,
                &mut pacs2
            )
            .unwrap(),
            2
        );
        assert_eq!(le_u64(&seg1, 0), Some(0x1_8000_1100));
        assert_eq!(le_u64(&seg1, 8), Some(0x1_8000_1200));
    }

    #[test]
    fn parses_local_symbols_exports_trie_and_arm64e_stub_island() {
        // Exports trie: single export "_foo" at +0x100
        let trie = vec![
            0x00, // root terminal size 0
            0x01, // 1 child
            b'_', b'f', b'o', b'o', 0x00, 0x08, // child at offset 8
            0x03, // terminal size 3
            0x00, // flags
            0x80, 0x01, // sym_off = 0x80 (128)
            0x00, // 0 children
        ];
        let exps = parse_macho_exports_trie(&trie, 0x1_8000_0000);
        assert_eq!(exps.len(), 1);
        assert_eq!(exps[0].name, "_foo");
        assert_eq!(exps[0].address, Some(0x1_8000_0080));

        // ARM64E stub: ADRP x17, +0x1000; ADD x17, x17, #0x10; LDR x16, [x17, #8]; BRAA x16, x17
        // At stub_va = 0x1_8000_0000:
        //   ADRP x17, 0x1_8000_1000 -> 0xB000_0011 (immlo=1 -> 0x2000_0000, wait: page diff=1 -> immlo=1, immhi=0 -> 0xB000_0011)
        //   ADD  x17, x17, #0x10    -> 0x9100_4231
        //   LDR  x16, [x17, #8]     -> 0xF940_0630
        //   BRAA x16, x17           -> 0xD71F_0A11
        let mut code = Vec::new();
        code.extend_from_slice(&0xB000_0011_u32.to_le_bytes());
        code.extend_from_slice(&0x9100_4231_u32.to_le_bytes());
        code.extend_from_slice(&0xF940_0630_u32.to_le_bytes());
        code.extend_from_slice(&0xD71F_0A11_u32.to_le_bytes());
        code.extend_from_slice(&0xD503_201F_u32.to_le_bytes());
        code.extend_from_slice(&0xD503_201F_u32.to_le_bytes());

        let slot_va = 0x1_8000_1018;
        let raw_pac = (1u64 << 63) | (0x1234u64 << 34) | 0x5550;
        let stub = resolve_dsc_stub(
            Architecture::Arm64,
            0x1_8000_0000,
            &|va, len| {
                if va == 0x1_8000_0000 && len <= code.len() {
                    Some(code[..len].to_vec())
                } else if va == slot_va && len == 8 {
                    Some(raw_pac.to_le_bytes().to_vec())
                } else {
                    None
                }
            },
            &|_va, raw| Some(decode_slide_pointer_v5(raw, 0x1_8000_0000)),
        )
        .unwrap();
        assert_eq!(stub.got_slot_va, Some(slot_va));
        assert_eq!(stub.target_va, 0x1_8000_5550);
        assert_eq!(stub.pattern, "arm64e_adrp_add_ldr_braa");
        assert!(stub.pac.unwrap().is_auth);

        // Local symbols (.symbols entry_64)
        let mut sym_blob = vec![0u8; 64];
        // Header: nlist_off=48, nlist_cnt=1, str_off=32, str_sz=16, ent_off=64... put ent at 24
        sym_blob.resize(80, 0);
        sym_blob[0..4].copy_from_slice(&64u32.to_le_bytes()); // nlist_off
        sym_blob[4..8].copy_from_slice(&1u32.to_le_bytes()); // nlist_cnt
        sym_blob[8..12].copy_from_slice(&48u32.to_le_bytes()); // str_off
        sym_blob[12..16].copy_from_slice(&16u32.to_le_bytes()); // str_sz
        sym_blob[16..20].copy_from_slice(&24u32.to_le_bytes()); // ent_off
        sym_blob[20..24].copy_from_slice(&1u32.to_le_bytes()); // ent_cnt
        // entry_64 at 24: dylibOffset=0x4000, nlistStart=0, nlistCount=1
        sym_blob[24..32].copy_from_slice(&0x4000u64.to_le_bytes());
        sym_blob[32..36].copy_from_slice(&0u32.to_le_bytes());
        sym_blob[36..40].copy_from_slice(&1u32.to_le_bytes());
        // string at 48
        sym_blob[48..59].copy_from_slice(b"_internal\0\0");
        // nlist_64 at 64: strx=0, type=0x0e, sect=1, desc=0, value=0x1_8000_4200
        sym_blob[64..68].copy_from_slice(&0u32.to_le_bytes());
        sym_blob[68] = 0x0E;
        sym_blob[72..80].copy_from_slice(&0x1_8000_4200u64.to_le_bytes());
        let locals = parse_local_symbols(&sym_blob, 0, 0x4000);
        assert_eq!(locals.len(), 1);
        assert_eq!(locals[0].name, "_internal");
        assert_eq!(locals[0].address, 0x1_8000_4200);

        // ARM64E ObjC stub island: ADRP X1, +0x1000; ADD X1, X1, #0x40; B +0x100
        let objc_stub_va = 0x1_8000_8000_u64;
        let sel_va = 0x1_8000_9040_u64;
        let mut objc_code = Vec::new();
        objc_code.extend_from_slice(&0xB000_0001_u32.to_le_bytes()); // ADRP X1, +0x1000 -> 0x1_8000_9000
        objc_code.extend_from_slice(&0x9101_0021_u32.to_le_bytes()); // ADD X1, X1, #0x40
        objc_code.extend_from_slice(&0x1400_0040_u32.to_le_bytes()); // B +0x100 -> 0x1_8000_8108
        objc_code.extend_from_slice(&[0u8; 12]);
        let objc_res = resolve_dsc_stub(
            Architecture::Arm64,
            objc_stub_va,
            &|va, len| {
                if va == objc_stub_va && len <= objc_code.len() {
                    Some(objc_code[..len].to_vec())
                } else if va == sel_va {
                    Some(b"initWithData:encoding:\0".to_vec())
                } else {
                    None
                }
            },
            &|_, _| None,
        )
        .unwrap();
        assert_eq!(objc_res.pattern, "arm64e_objc_stub_island");
        assert_eq!(
            objc_res.objc_selector.as_deref(),
            Some("initWithData:encoding:")
        );
        assert_eq!(objc_res.target_va, 0x1_8000_8108);
    }
}
