#![forbid(unsafe_code)]

//! Pure-Rust IoT firmware container & bootloader header parsers:
//! TRX, uImage (legacy + FIT/FDT), TP-Link (v1/v2/SafeLoader), Netgear CHK,
//! D-Link (SHRS/DLOB), Asus/SEAMA, and Broadcom CFE / NVRAM.

use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IotSegment {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IotContainerHeader {
    pub format: String,
    pub offset: usize,
    pub header_size: usize,
    pub total_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<IotSegment>,
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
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

/// Scan `bytes` for known IoT firmware headers and containers.
pub fn scan_iot_containers(bytes: &[u8]) -> Vec<IotContainerHeader> {
    let mut out = Vec::new();
    let max_hits = 64usize;

    for off in memmem::find_iter(bytes, b"HDR0").take(max_hits) {
        if let Some(hdr) = parse_trx(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"\x27\x05\x19\x56").take(max_hits) {
        if let Some(hdr) = parse_uimage_legacy(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"\xd0\x0d\xfe\xed").take(max_hits) {
        if let Some(hdr) = parse_fit_fdt(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"*#$^").take(max_hits) {
        if let Some(hdr) = parse_netgear_chk(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"SHRS").take(max_hits) {
        if let Some(hdr) = parse_dlink_shrs(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"DLOB").take(max_hits) {
        if let Some(hdr) = parse_dlink_dlob(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, &0x5EA3_A417_u32.to_be_bytes()).take(max_hits) {
        if let Some(hdr) = parse_seama(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, &0x5EA3_A417_u32.to_le_bytes()).take(max_hits) {
        if let Some(hdr) = parse_seama(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"fwup-ptn ").take(16) {
        // SafeLoader headers typically start with a 20-byte length+md5 prefix or directly at `off`
        let base = off
            .checked_sub(20)
            .filter(|&b| {
                be32(bytes, b)
                    .is_some_and(|sz| sz >= 64 && (sz as usize) <= bytes.len().saturating_sub(b))
            })
            .unwrap_or(off);
        if !out
            .iter()
            .any(|h| h.format == "TP-Link SafeLoader" && h.offset == base)
            && let Some(hdr) = parse_tplink_safeloader(bytes, base)
        {
            out.push(hdr);
        }
    }
    if let Some(hdr) = parse_tplink_v1_v2(bytes, 0) {
        out.push(hdr);
    }
    for off in memmem::find_iter(bytes, b"CFE1CFE1").take(8) {
        if let Some(hdr) = parse_cfe(bytes, off) {
            out.push(hdr);
        }
    }
    for off in memmem::find_iter(bytes, b"FLSH").take(8) {
        if let Some(hdr) = parse_cfe_nvram(bytes, off) {
            out.push(hdr);
        }
    }
    // Broadcom BCM963xx tag check at offset 0
    if let Some(hdr) = parse_bcm_tag(bytes, 0) {
        out.push(hdr);
    }

    out.sort_by_key(|h| (h.offset, h.total_size));
    out
}

/// Parse Broadcom / Linksys / Asus TRX container (`HDR0`, v1 28B or v2 32B).
pub fn parse_trx(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 28 || &rem[..4] != b"HDR0" {
        return None;
    }
    let len = le32(rem, 4)? as usize;
    let crc = le32(rem, 8)?;
    let flags_ver = le32(rem, 12)?;
    let version = (flags_ver >> 16) & 0xFFFF;
    let flags = flags_ver & 0xFFFF;
    if !(28..=rem.len()).contains(&len) || version > 2 {
        return None;
    }
    let hdr_size = if version == 2 && len >= 32 { 32 } else { 28 };
    let actual_crc = crc32fast::hash(&rem[12..len]);
    let checksum_valid = Some(actual_crc == crc);

    let mut offsets = Vec::new();
    let max_offs = if hdr_size == 32 { 4 } else { 3 };
    for i in 0..max_offs {
        let o = le32(rem, 16 + i * 4)? as usize;
        if o >= hdr_size && o < len {
            offsets.push(o);
        }
    }
    let mut segments = Vec::new();
    for (idx, &seg_off) in offsets.iter().enumerate() {
        let seg_end = offsets.get(idx + 1).copied().unwrap_or(len);
        if seg_end > seg_off {
            segments.push(IotSegment {
                name: format!("part{idx}"),
                offset: offset + seg_off,
                size: seg_end - seg_off,
                load_addr: None,
                entry_addr: None,
                compression: None,
            });
        }
    }
    if segments.is_empty() && len > hdr_size {
        segments.push(IotSegment {
            name: "payload".into(),
            offset: offset + hdr_size,
            size: len - hdr_size,
            load_addr: None,
            entry_addr: None,
            compression: None,
        });
    }

    let mut metadata = BTreeMap::new();
    metadata.insert("trx_version".into(), version.to_string());
    metadata.insert("trx_flags".into(), format!("0x{flags:04x}"));
    // Asus TRX tail check (often appends productid/version in last 64 bytes of image)
    if let Some(tail) = bytes.get(offset + len.saturating_sub(64)..offset + len) {
        let tail_text = String::from_utf8_lossy(tail);
        if tail_text.contains("RT-") || tail_text.contains("ASUS") || tail_text.contains("WL-") {
            metadata.insert(
                "asus_tail".into(),
                tail_text
                    .trim_matches(|c: char| !c.is_ascii_graphic())
                    .to_owned(),
            );
        }
    }

    Some(IotContainerHeader {
        format: "TRX".into(),
        offset,
        header_size: hdr_size,
        total_size: len,
        load_addr: None,
        entry_addr: None,
        checksum_valid,
        metadata,
        segments,
    })
}

fn uimage_comp_name(c: u8) -> &'static str {
    match c {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

fn uimage_arch_name(a: u8) -> &'static str {
    match a {
        2 => "arm",
        5 => "mips",
        6 => "mips64",
        7 => "ppc",
        22 => "arm64",
        26 => "riscv",
        _ => "other",
    }
}

/// Parse U-Boot legacy uImage (`0x27051956`, 64-byte header).
pub fn parse_uimage_legacy(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let hdr_bytes = bytes.get(offset..offset + 64)?;
    if be32(hdr_bytes, 0) != Some(0x2705_1956) {
        return None;
    }
    let mut zeroed = [0u8; 64];
    zeroed.copy_from_slice(hdr_bytes);
    let hcrc = be32(&zeroed, 4)?;
    zeroed[4..8].fill(0);
    if crc32fast::hash(&zeroed) != hcrc {
        return None;
    }
    let data_size = be32(hdr_bytes, 12)? as usize;
    let load_addr = u64::from(be32(hdr_bytes, 16)?);
    let entry_addr = u64::from(be32(hdr_bytes, 20)?);
    let dcrc = be32(hdr_bytes, 24)?;
    let ih_os = hdr_bytes[28];
    let ih_arch = hdr_bytes[29];
    let ih_type = hdr_bytes[30];
    let ih_comp = hdr_bytes[31];
    let name = ascii_z(&hdr_bytes[32..64]);
    let total_size = 64usize.checked_add(data_size)?;
    if offset.checked_add(total_size)? > bytes.len() || data_size == 0 {
        return None;
    }
    let payload = &bytes[offset + 64..offset + total_size];
    let data_ok = crc32fast::hash(payload) == dcrc;

    let mut metadata = BTreeMap::new();
    if !name.is_empty() {
        metadata.insert("name".into(), name.clone());
    }
    metadata.insert("arch".into(), uimage_arch_name(ih_arch).into());
    metadata.insert("os".into(), ih_os.to_string());
    metadata.insert("type".into(), ih_type.to_string());
    metadata.insert("compression".into(), uimage_comp_name(ih_comp).into());
    if ih_comp == 0
        && let Some(rel) = super::carve::probe_embedded_uimage_lzma(payload)
    {
        metadata.insert("embedded_compression".into(), "lzma".into());
        metadata.insert(
            "embedded_lzma_offset".into(),
            format!("0x{:x}", offset + 64 + rel),
        );
    }

    let mut segments = Vec::new();
    if ih_type == 4 && payload.len() >= 8 {
        // Multi-file image: array of BE u32 sizes terminated by 0
        let mut sizes = Vec::new();
        let mut cursor = 0usize;
        while cursor + 4 <= payload.len() && sizes.len() < 16 {
            let sz = be32(payload, cursor)? as usize;
            cursor += 4;
            if sz == 0 {
                break;
            }
            sizes.push(sz);
        }
        let mut seg_off = offset + 64 + cursor;
        for (i, sz) in sizes.into_iter().enumerate() {
            if seg_off.saturating_add(sz) <= offset + total_size {
                segments.push(IotSegment {
                    name: format!("multi_{i}"),
                    offset: seg_off,
                    size: sz,
                    load_addr: (i == 0).then_some(load_addr),
                    entry_addr: (i == 0).then_some(entry_addr),
                    compression: Some(uimage_comp_name(ih_comp).into()),
                });
                seg_off = (seg_off + sz + 3) & !3;
            }
        }
    } else {
        segments.push(IotSegment {
            name: if name.is_empty() {
                "payload".into()
            } else {
                name
            },
            offset: offset + 64,
            size: data_size,
            load_addr: Some(load_addr),
            entry_addr: Some(entry_addr),
            compression: Some(uimage_comp_name(ih_comp).into()),
        });
    }

    Some(IotContainerHeader {
        format: "uImage".into(),
        offset,
        header_size: 64,
        total_size,
        load_addr: Some(load_addr),
        entry_addr: Some(entry_addr),
        checksum_valid: Some(data_ok),
        metadata,
        segments,
    })
}

/// Parse U-Boot FIT (Flattened Image Tree / FDT `0xD00DFEED`) image metadata and sub-images.
pub fn parse_fit_fdt(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 40 || be32(rem, 0) != Some(0xD00D_FEED) {
        return None;
    }
    let total_size = be32(rem, 4)? as usize;
    let off_struct = be32(rem, 8)? as usize;
    let off_strings = be32(rem, 12)? as usize;
    let size_strings = be32(rem, 32)? as usize;
    let size_struct = be32(rem, 36)? as usize;
    if total_size < 40
        || total_size > rem.len()
        || off_struct.saturating_add(size_struct) > total_size
        || off_strings.saturating_add(size_strings) > total_size
    {
        return None;
    }
    let strings = &rem[off_strings..off_strings + size_strings];
    let mut cursor = off_struct;
    let end = off_struct + size_struct;
    let mut path_stack: Vec<String> = Vec::new();
    let mut metadata = BTreeMap::new();
    let mut segments = Vec::new();

    #[derive(Default)]
    struct FitImg {
        name: String,
        data_off: Option<usize>,
        data_size: Option<usize>,
        load: Option<u64>,
        entry: Option<u64>,
        compression: Option<String>,
        arch: Option<String>,
        data_pos: Option<usize>,
        data_len: Option<usize>,
    }
    let mut cur_img: Option<FitImg> = None;

    while cursor + 4 <= end {
        let token = be32(rem, cursor)?;
        cursor += 4;
        match token {
            1 => {
                // FDT_BEGIN_NODE
                let nul = rem[cursor..end].iter().position(|&b| b == 0)?;
                let name = String::from_utf8_lossy(&rem[cursor..cursor + nul]).into_owned();
                cursor = (cursor + nul + 1 + 3) & !3;
                path_stack.push(name.clone());
                if path_stack.len() == 3 && path_stack[1] == "images" {
                    cur_img = Some(FitImg {
                        name,
                        ..Default::default()
                    });
                }
            }
            2 => {
                // FDT_END_NODE
                if path_stack.len() == 3
                    && path_stack[1] == "images"
                    && let Some(img) = cur_img.take()
                {
                    let (seg_off, seg_sz) =
                        if let (Some(off), Some(sz)) = (img.data_off, img.data_size) {
                            (offset + off, sz)
                        } else if let (Some(pos), Some(len)) = (img.data_pos, img.data_len) {
                            // External data-position is relative to end of FDT total_size (aligned to 4)
                            let ext_base = offset + ((total_size + 3) & !3);
                            (ext_base + pos, len)
                        } else {
                            (offset, 0)
                        };
                    if let Some(a) = img.arch {
                        metadata.insert(format!("image.{}.arch", img.name), a);
                    }
                    if seg_sz > 0 {
                        segments.push(IotSegment {
                            name: img.name,
                            offset: seg_off,
                            size: seg_sz,
                            load_addr: img.load,
                            entry_addr: img.entry,
                            compression: img.compression,
                        });
                    }
                }
                path_stack.pop();
            }
            3 => {
                // FDT_PROP
                let len = be32(rem, cursor)? as usize;
                let nameoff = be32(rem, cursor + 4)? as usize;
                cursor += 8;
                let val_end = cursor.checked_add(len).filter(|&e| e <= end)?;
                let prop_name = strings
                    .get(nameoff..)
                    .and_then(|s| s.iter().position(|&b| b == 0).map(|n| &s[..n]))
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                let val = &rem[cursor..val_end];
                if path_stack.len() == 1 && prop_name == "description" {
                    metadata.insert("description".into(), ascii_z(val));
                }
                if let Some(img) = cur_img.as_mut()
                    && path_stack.len() == 3
                {
                    match prop_name.as_str() {
                        "data" => {
                            img.data_off = Some(cursor);
                            img.data_size = Some(len);
                        }
                        "data-position" if val.len() == 4 => {
                            img.data_pos = be32(val, 0).map(|v| v as usize);
                        }
                        "data-offset" if val.len() == 4 => {
                            img.data_pos = be32(val, 0).map(|v| v as usize);
                        }
                        "data-size" if val.len() == 4 => {
                            img.data_len = be32(val, 0).map(|v| v as usize);
                        }
                        "load" if val.len() == 4 => img.load = be32(val, 0).map(u64::from),
                        "load" if val.len() == 8 => img.load = be64(val, 0),
                        "entry" if val.len() == 4 => img.entry = be32(val, 0).map(u64::from),
                        "entry" if val.len() == 8 => img.entry = be64(val, 0),
                        "compression" => img.compression = Some(ascii_z(val)),
                        "arch" => img.arch = Some(ascii_z(val)),
                        _ => {}
                    }
                }
                cursor = (val_end + 3) & !3;
            }
            4 => {}
            9 => break,
            _ => return None,
        }
    }

    if segments.is_empty() && !metadata.contains_key("description") {
        return None;
    }
    let container_end = segments
        .iter()
        .map(|s| s.offset + s.size - offset)
        .max()
        .unwrap_or(total_size)
        .max(total_size)
        .min(rem.len());

    Some(IotContainerHeader {
        format: "uImage-FIT".into(),
        offset,
        header_size: total_size,
        total_size: container_end,
        load_addr: segments.first().and_then(|s| s.load_addr),
        entry_addr: segments.first().and_then(|s| s.entry_addr),
        checksum_valid: None,
        metadata,
        segments,
    })
}

/// Parse TP-Link v1 / v2 / v3 512-byte firmware header.
pub fn parse_tplink_v1_v2(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let hdr = bytes.get(offset..offset + 512)?;
    let ver_be = be32(hdr, 0)?;
    let ver_le = le32(hdr, 0)?;
    let version = if (1..=3).contains(&ver_be) {
        ver_be
    } else if (1..=3).contains(&ver_le) {
        ver_le
    } else {
        return None;
    };
    let vendor = ascii_z(&hdr[4..28]);
    let fw_ver = ascii_z(&hdr[28..64]);
    let hw_id = be32(hdr, 64)?;
    let hw_rev = be32(hdr, 68)?;
    let kernel_la = be32(hdr, 100)?;
    let kernel_ep = be32(hdr, 104)?;
    let fw_len = be32(hdr, 108)? as usize;
    let kernel_ofs = be32(hdr, 112)? as usize;
    let kernel_len = be32(hdr, 116)? as usize;
    let rootfs_ofs = be32(hdr, 120)? as usize;
    let rootfs_len = be32(hdr, 124)? as usize;

    // Strict structural check so arbitrary binaries starting with 1..3 don't false-match
    if fw_len < 512
        || fw_len > bytes.len() - offset
        || kernel_len == 0
        || kernel_ofs < 512
        || kernel_ofs.checked_add(kernel_len)? > fw_len
        || (rootfs_len > 0 && (rootfs_ofs < 512 || rootfs_ofs.checked_add(rootfs_len)? > fw_len))
        || hw_id == 0
    {
        return None;
    }

    let mut metadata = BTreeMap::new();
    metadata.insert("version".into(), format!("v{version}"));
    if !vendor.is_empty() {
        metadata.insert("vendor".into(), vendor);
    }
    if !fw_ver.is_empty() {
        metadata.insert("fw_version".into(), fw_ver);
    }
    metadata.insert("hw_id".into(), format!("0x{hw_id:08x}"));
    metadata.insert("hw_rev".into(), hw_rev.to_string());
    metadata.insert("md5".into(), hex_slice(&hdr[76..92]));

    let mut segments = vec![IotSegment {
        name: "kernel".into(),
        offset: offset + kernel_ofs,
        size: kernel_len,
        load_addr: Some(u64::from(kernel_la)),
        entry_addr: Some(u64::from(kernel_ep)),
        compression: None,
    }];
    if rootfs_len > 0 {
        segments.push(IotSegment {
            name: "rootfs".into(),
            offset: offset + rootfs_ofs,
            size: rootfs_len,
            load_addr: None,
            entry_addr: None,
            compression: None,
        });
    }

    Some(IotContainerHeader {
        format: if version == 1 {
            "TP-Link v1".into()
        } else {
            "TP-Link v2".into()
        },
        offset,
        header_size: 512,
        total_size: fw_len,
        load_addr: Some(u64::from(kernel_la)),
        entry_addr: Some(u64::from(kernel_ep)),
        checksum_valid: None,
        metadata,
        segments,
    })
}

/// Parse TP-Link SafeLoader partition table (`fwup-ptn <name> base 0x... size 0x...`).
pub fn parse_tplink_safeloader(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 64 {
        return None;
    }
    let has_len_prefix = be32(rem, 0).is_some_and(|sz| sz >= 64 && (sz as usize) <= rem.len())
        && rem.get(20..29) == Some(b"fwup-ptn ");
    let table_start = if has_len_prefix { 20 } else { 0 };
    let scan_end = rem.len().min(table_start + 4096);
    let text = String::from_utf8_lossy(&rem[table_start..scan_end]);
    let mut segments = Vec::new();
    let mut metadata = BTreeMap::new();
    let mut data_base = offset + table_start;

    for line in text.lines() {
        let trimmed = line.trim_matches('\0').trim();
        if let Some(rest) = trimmed.strip_prefix("fwup-ptn ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 5 && parts[1] == "base" && parts[3] == "size" {
                let name = parts[0].to_string();
                let base = usize::from_str_radix(parts[2].trim_start_matches("0x"), 16).ok()?;
                let size = usize::from_str_radix(parts[4].trim_start_matches("0x"), 16).ok()?;
                if base.checked_add(size).is_some_and(|end| end <= rem.len()) {
                    segments.push(IotSegment {
                        name,
                        offset: offset + base,
                        size,
                        load_addr: None,
                        entry_addr: None,
                        compression: None,
                    });
                }
            }
        } else if trimmed.starts_with("soft-version") || trimmed.starts_with("support-list") {
            metadata.insert(
                trimmed.split_whitespace().next().unwrap_or("meta").into(),
                trimmed.to_owned(),
            );
        }
    }
    if segments.is_empty() {
        return None;
    }
    if let Some(min_seg) = segments.iter().map(|s| s.offset).min() {
        data_base = min_seg;
    }
    let total_size = segments
        .iter()
        .map(|s| s.offset + s.size - offset)
        .max()
        .unwrap_or(0);
    if has_len_prefix {
        metadata.insert("md5_tag".into(), hex_slice(&rem[4..20]));
    }

    Some(IotContainerHeader {
        format: "TP-Link SafeLoader".into(),
        offset,
        header_size: data_base.saturating_sub(offset),
        total_size,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments,
    })
}

/// Parse Netgear CHK firmware header (`*#$^`, magic `0x2A23245E`).
pub fn parse_netgear_chk(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 40 || &rem[..4] != b"*#$^" {
        return None;
    }
    let header_len = be32(rem, 4)? as usize;
    if !(40..=512).contains(&header_len) || header_len > rem.len() {
        return None;
    }
    let kernel_len = be32(rem, 16)? as usize;
    let rootfs_len = be32(rem, 20)? as usize;
    let kernel_csum = be32(rem, 24)?;
    let rootfs_csum = be32(rem, 28)?;
    let image_csum = be32(rem, 32)?;
    let header_csum = be32(rem, 36)?;
    let board_id = ascii_z(&rem[40..header_len]);

    let total_size = header_len
        .checked_add(kernel_len)?
        .checked_add(rootfs_len)?;
    if total_size > rem.len() || (kernel_len == 0 && rootfs_len == 0) {
        return None;
    }

    let netgear_csum = |data: &[u8]| -> u32 {
        let mut sum: u32 = 0;
        let mut i = 0usize;
        while i + 2 <= data.len() {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
            i += 2;
        }
        if i < data.len() {
            sum = sum.wrapping_add(u32::from(data[i]) << 8);
        }
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
        (!sum) & 0xFFFF
    };

    let mut hdr_copy = rem[..header_len].to_vec();
    hdr_copy[36..40].fill(0);
    let hdr_ok = netgear_csum(&hdr_copy) == header_csum;

    let mut metadata = BTreeMap::new();
    if !board_id.is_empty() {
        metadata.insert("board_id".into(), board_id);
    }
    metadata.insert("kernel_checksum".into(), format!("0x{kernel_csum:08x}"));
    metadata.insert("rootfs_checksum".into(), format!("0x{rootfs_csum:08x}"));
    metadata.insert("image_checksum".into(), format!("0x{image_csum:08x}"));

    let mut segments = Vec::new();
    if kernel_len > 0 {
        segments.push(IotSegment {
            name: "kernel".into(),
            offset: offset + header_len,
            size: kernel_len,
            load_addr: None,
            entry_addr: None,
            compression: None,
        });
    }
    if rootfs_len > 0 {
        segments.push(IotSegment {
            name: "rootfs".into(),
            offset: offset + header_len + kernel_len,
            size: rootfs_len,
            load_addr: None,
            entry_addr: None,
            compression: None,
        });
    }

    Some(IotContainerHeader {
        format: "Netgear CHK".into(),
        offset,
        header_size: header_len,
        total_size,
        load_addr: None,
        entry_addr: None,
        checksum_valid: Some(hdr_ok),
        metadata,
        segments,
    })
}

/// Parse D-Link `SHRS` container metadata header.
pub fn parse_dlink_shrs(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 128 || &rem[..4] != b"SHRS" {
        return None;
    }
    let payload_len = be32(rem, 4)? as usize;
    let padded_len = be32(rem, 8)? as usize;
    let hdr_size = 0x6DCusize.min(rem.len());
    if payload_len == 0 || payload_len > rem.len() || padded_len < payload_len {
        return None;
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("iv".into(), hex_slice(&rem[12..28]));
    metadata.insert("padded_size".into(), padded_len.to_string());
    let total = (hdr_size + payload_len).min(rem.len());

    Some(IotContainerHeader {
        format: "D-Link SHRS".into(),
        offset,
        header_size: hdr_size,
        total_size: total,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments: vec![IotSegment {
            name: "shrs_payload".into(),
            offset: offset + hdr_size,
            size: total.saturating_sub(hdr_size),
            load_addr: None,
            entry_addr: None,
            compression: None,
        }],
    })
}

/// Parse D-Link `DLOB` container header (`DLOB` + metadata + signature).
pub fn parse_dlink_dlob(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 48 || &rem[..4] != b"DLOB" {
        return None;
    }
    let meta_size = be32(rem, 8)? as usize;
    let image_size = be32(rem, 12)? as usize;
    let hdr_size = 48usize.checked_add(meta_size)?;
    if hdr_size > rem.len() || hdr_size.checked_add(image_size)? > rem.len() || image_size == 0 {
        return None;
    }
    let mut metadata = BTreeMap::new();
    if meta_size > 0 {
        metadata.insert("dlob_meta".into(), ascii_z(&rem[48..hdr_size]));
    }
    Some(IotContainerHeader {
        format: "D-Link DLOB".into(),
        offset,
        header_size: hdr_size,
        total_size: hdr_size + image_size,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments: vec![IotSegment {
            name: "dlob_payload".into(),
            offset: offset + hdr_size,
            size: image_size,
            load_addr: None,
            entry_addr: None,
            compression: None,
        }],
    })
}

/// Parse SEAMA (`0x5EA3A417`) container used by D-Link / Asus / OpenWrt.
pub fn parse_seama(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 32 {
        return None;
    }
    let magic_be = be32(rem, 0)?;
    let is_be = magic_be == 0x5EA3_A417;
    if !is_be && le32(rem, 0)? != 0x5EA3_A417 {
        return None;
    }
    let read32 = |off: usize| {
        if is_be {
            be32(rem, off)
        } else {
            le32(rem, off)
        }
    };
    let read16 = |off: usize| {
        if is_be {
            be16(rem, off)
        } else {
            Some(u16::from_le_bytes(rem.get(off..off + 2)?.try_into().ok()?))
        }
    };
    let meta_size = usize::from(read16(6)?);
    let image_size = read32(8)? as usize;
    let hdr_size = 32usize.checked_add(meta_size)?;
    if hdr_size > rem.len() || hdr_size.checked_add(image_size)? > rem.len() {
        return None;
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("md5".into(), hex_slice(&rem[12..28]));
    if meta_size > 0 {
        for kv in rem[32..hdr_size].split(|&b| b == 0) {
            if let Some((k, v)) = String::from_utf8_lossy(kv).split_once('=') {
                metadata.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    let mut segments = Vec::new();
    if image_size > 0 {
        segments.push(IotSegment {
            name: "seama_image".into(),
            offset: offset + hdr_size,
            size: image_size,
            load_addr: None,
            entry_addr: None,
            compression: None,
        });
    }
    Some(IotContainerHeader {
        format: "SEAMA".into(),
        offset,
        header_size: hdr_size,
        total_size: hdr_size + image_size,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments,
    })
}

/// Parse Broadcom CFE bootloader signature (`CFE1CFE1`).
pub fn parse_cfe(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 16 || &rem[..8] != b"CFE1CFE1" {
        return None;
    }
    let mut metadata = BTreeMap::new();
    let board = ascii_z(&rem[8..rem.len().min(64)]);
    if !board.is_empty() {
        metadata.insert("cfe_board_hint".into(), board);
    }
    Some(IotContainerHeader {
        format: "Broadcom CFE".into(),
        offset,
        header_size: 16,
        total_size: rem.len().min(64),
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments: Vec::new(),
    })
}

/// Parse Broadcom CFE NVRAM `FLSH` header and key=value environment variables.
pub fn parse_cfe_nvram(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let rem = bytes.get(offset..)?;
    if rem.len() < 20 || &rem[..4] != b"FLSH" {
        return None;
    }
    let len = le32(rem, 4)? as usize;
    if !(20..=rem.len()).contains(&len) || len > 512 * 1024 {
        return None;
    }
    let mut metadata = BTreeMap::new();
    for entry in rem[20..len].split(|&b| b == 0).take(128) {
        if entry.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(entry);
        if let Some((k, v)) = s.split_once('=')
            && !k.is_empty()
        {
            metadata.insert(k.to_owned(), v.to_owned());
        }
    }
    Some(IotContainerHeader {
        format: "CFE NVRAM".into(),
        offset,
        header_size: 20,
        total_size: len,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments: Vec::new(),
    })
}

/// Parse Broadcom BCM963xx / WFI image tag (`tagVersion` `"6"` or `"7"` at offset 0).
pub fn parse_bcm_tag(bytes: &[u8], offset: usize) -> Option<IotContainerHeader> {
    let hdr = bytes.get(offset..offset + 256)?;
    let ver = ascii_z(&hdr[0..4]);
    if !matches!(ver.as_str(), "6" | "7" | "8") {
        return None;
    }
    let sig1 = ascii_z(&hdr[4..24]);
    let sig2 = ascii_z(&hdr[24..38]);
    let chip_id = ascii_z(&hdr[38..44]);
    let board_id = ascii_z(&hdr[44..60]);
    if !sig1.starts_with("Broadcom") && !sig2.starts_with("ver.") {
        return None;
    }
    let cfe_len: usize = ascii_z(&hdr[68..78]).parse().unwrap_or(0);
    let rootfs_len: usize = ascii_z(&hdr[88..98]).parse().unwrap_or(0);
    let kernel_len: usize = ascii_z(&hdr[108..118]).parse().unwrap_or(0);
    let total_image_len: usize = ascii_z(&hdr[118..128]).parse().unwrap_or(0);
    if total_image_len == 0 || 256 + total_image_len > bytes.len() - offset {
        return None;
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("tag_version".into(), ver);
    if !chip_id.is_empty() {
        metadata.insert("chip_id".into(), chip_id);
    }
    if !board_id.is_empty() {
        metadata.insert("board_id".into(), board_id);
    }
    let mut segments = Vec::new();
    let mut cursor = offset + 256;
    for (name, sz) in [
        ("cfe", cfe_len),
        ("rootfs", rootfs_len),
        ("kernel", kernel_len),
    ] {
        if sz > 0 && cursor + sz <= bytes.len() {
            segments.push(IotSegment {
                name: name.into(),
                offset: cursor,
                size: sz,
                load_addr: None,
                entry_addr: None,
                compression: None,
            });
            cursor += sz;
        }
    }
    Some(IotContainerHeader {
        format: "Broadcom BCM-Tag".into(),
        offset,
        header_size: 256,
        total_size: 256 + total_image_len,
        load_addr: None,
        entry_addr: None,
        checksum_valid: None,
        metadata,
        segments,
    })
}
