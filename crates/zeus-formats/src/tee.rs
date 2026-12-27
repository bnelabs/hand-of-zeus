#![forbid(unsafe_code)]

//! Pure-Rust streaming TrustZone & Secure Boot container loaders:
//! - `ARM TF-A FIP` (`0xAA640001`)
//! - `OP-TEE Signed .ta` (`SHDR` v1/v2/v3 + embedded ELF)
//! - `Qualcomm QSEE / TZ` (`ELF + MBN` hash/cert segments)
//! - `Android AVB vbmeta` (`AVB0` header + descriptors)
//! - `U-Boot FIT` (`FDT 0xD00DFEED` `/images` & `/configurations` signature inspection)
//! - `NXP HAB` (`IVT` + `CSF`)

use crate::baseband::inspect_baseband_bytes_with;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use zeus_core::ByteSource;

const FIP_TOC_MAGIC: u32 = 0xAA64_0001;
const OPTEE_SHDR_MAGIC: u32 = 0x4F54_5348; // "OTSH"
const FDT_MAGIC: u32 = 0xD00D_FEED;

#[inline]
fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn u32_be(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn u64_be(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o + 8)?;
    Some(u64::from_be_bytes(s.try_into().ok()?))
}

fn fmt_uuid_raw(u: &[u8]) -> String {
    if u.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([u[0], u[1], u[2], u[3]]);
    let d2 = u16::from_le_bytes([u[4], u[5]]);
    let d3 = u16::from_le_bytes([u[6], u[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

fn known_fip_uuid_name(raw_uuid: &[u8]) -> &'static str {
    // Match canonical TF-A UUID bytes (LE-encoded first 3 fields per RFC 4122 MS-style / FIP)
    match raw_uuid {
        b"\x87\x19\x35\x00\x3b\xc1\xa1\x42\x91\x80\xa8\xa1\x87\x0b\xd5\xee"
        | b"\x5f\xf9\xec\x0b\x4d\x22\x3e\x4d\xa5\x44\xc3\x9d\x81\xc7\x3f\x0a" => "TB_FW (BL2)",
        b"\x47\xd4\x08\x6d\x4c\xfe\x98\x46\x9b\x95\x29\x50\xcb\xbd\x5a\x00" => {
            "EL3_RUNTIME_FW (BL31)"
        }
        b"\x05\xd0\xe1\x89\x53\xdc\x13\x47\x8d\x2b\x50\x0a\x4b\x7a\x3e\x38" => {
            "SECURE_PAYLOAD (BL32 / OP-TEE)"
        }
        b"\xd6\xd0\xee\xa7\x46\xec\x14\x42\x86\x2f\x20\x9d\x85\x1f\xb8\x8d"
        | b"\xd6\xd0\xee\xa7\xfc\xea\xd5\x4b\x97\x82\x99\x34\xf2\x34\xb6\xe4" => "NT_FW (BL33)",
        b"\x97\x66\xfd\x3d\x89\xbe\xe8\x49\xae\x5d\x78\xa1\x40\x60\x82\x13" => "SCP_FW (SCP_BL2)",
        b"\xd5\xba\xe5\x11\xb6\x2d\x1b\x4b\x8c\x91\x6e\xbb\x7b\xc1\x63\x02" => "TRUSTED_KEY_CERT",
        b"\xdd\x6c\x87\x4c\x5f\x3e\x41\x49\x94\x05\x67\x4d\x8e\x34\x30\x11" => "SOC_FW_KEY_CERT",
        b"\x40\x2a\xd5\xa6\xc7\x72\x8c\x4d\x80\x58\x6b\x0a\xd7\x53\x84\x95" => {
            "TRUSTED_OS_FW_KEY_CERT"
        }
        b"\x2a\x72\x91\x28\x30\x14\x3d\x4a\x95\x68\x0f\x42\x0c\xa3\x59\x2e" => {
            "NON_TRUSTED_FW_KEY_CERT"
        }
        b"\x28\x6d\xeb\x99\x0e\x14\x50\x4e\xb4\x71\x6d\xd6\x0d\xd0\x43\x81" => "TB_FW_CONFIG",
        b"\x07\x90\x94\x9f\x83\x13\x4b\x4a\x8e\x5d\x14\x4b\xc2\x30\x9f\x7a" => "SOC_FW_CONFIG",
        b"\x14\x92\x15\x00\x3b\xc1\xa1\x42\x91\x80\xa8\xa1\x87\x0b\xd5\xee" => "TOS_FW_CONFIG",
        b"\x69\xd2\xf0\x97\x8a\x8b\x4b\x48\x93\x99\x11\x5b\xd1\x27\xb9\x03" => "NT_FW_CONFIG",
        b"\x08\xb8\xf1\xd9\xc9\x4c\x4d\x46\xb1\x47\xbd\xc7\x0a\x94\xb4\x19" => "HW_CONFIG",
        _ => "FIP_IMAGE",
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FipEntryInfo {
    pub uuid: String,
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub flags: u64,
    pub is_elf: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpteeShdrInfo {
    pub version: u8,
    pub img_type: u32,
    pub img_type_name: String,
    pub algo: u32,
    pub uuid: Option<String>,
    pub ta_version: Option<u32>,
    pub img_size: u32,
    pub hash_size: u16,
    pub sig_size: u16,
    pub elf_offset: usize,
    pub has_valid_elf: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AvbDescriptorInfo {
    pub tag: u64,
    pub kind: String,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AvbInfo {
    pub major_version: u32,
    pub minor_version: u32,
    pub algorithm_type: u32,
    pub rollback_index: u64,
    pub flags: u32,
    pub verification_disabled: bool,
    pub hashtree_disabled: bool,
    pub release_string: String,
    pub descriptors: Vec<AvbDescriptorInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FitImageInfo {
    pub name: String,
    pub has_hash: bool,
    pub has_signature: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FitConfigInfo {
    pub name: String,
    pub has_signature: bool,
    pub signed_algos: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FitInfo {
    pub default_config: Option<String>,
    pub images: Vec<FitImageInfo>,
    pub configs: Vec<FitConfigInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HabInfo {
    pub ivt_offset: usize,
    pub version: u8,
    pub entry_va: u32,
    pub dcd_va: u32,
    pub csf_va: u32,
    pub self_va: u32,
    pub csf_present: bool,
    pub csf_commands: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeInspectReport {
    pub target_name: String,
    pub file_size: usize,
    pub format: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fip_entries: Vec<FipEntryInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optee_ta: Option<OpteeShdrInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fit: Option<FitInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hab: Option<HabInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qsee_mbn_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_elf_range: Option<(usize, usize)>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let dig = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in dig {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

type FipParseResult = (Vec<FipEntryInfo>, Option<(usize, usize)>);

fn parse_fip(bytes: &[u8]) -> Option<FipParseResult> {
    if bytes.len() < 16 + 40 || u32_le(bytes, 0)? != FIP_TOC_MAGIC {
        return None;
    }
    let mut off = 16usize;
    let mut entries = Vec::new();
    let mut first_elf = None;
    while off + 40 <= bytes.len() && entries.len() < 64 {
        let uuid = &bytes[off..off + 16];
        if uuid.iter().all(|&b| b == 0) {
            break;
        }
        let img_off = u64_le(bytes, off + 16)?;
        let img_sz = u64_le(bytes, off + 24)?;
        let flags = u64_le(bytes, off + 32)?;
        let end = img_off.checked_add(img_sz);
        let is_elf = if let Some(e) = end
            && e as usize <= bytes.len()
            && img_sz >= 52
        {
            bytes[img_off as usize..].starts_with(b"\x7FELF")
        } else {
            false
        };
        if is_elf && first_elf.is_none() {
            first_elf = Some((img_off as usize, (img_off + img_sz) as usize));
        }
        entries.push(FipEntryInfo {
            uuid: fmt_uuid_raw(uuid),
            name: known_fip_uuid_name(uuid).to_string(),
            offset: img_off,
            size: img_sz,
            flags,
            is_elf,
        });
        off += 40;
    }
    if entries.is_empty() {
        return None;
    }
    Some((entries, first_elf))
}

fn parse_optee_ta(bytes: &[u8]) -> Option<OpteeShdrInfo> {
    if bytes.len() < 20 || u32_le(bytes, 0)? != OPTEE_SHDR_MAGIC {
        return None;
    }
    let img_type = u32_le(bytes, 4)?;
    let img_size = u32_le(bytes, 8)?;
    let algo = u32_le(bytes, 12)?;
    let hash_size = u16_le(bytes, 16)?;
    let sig_size = u16_le(bytes, 18)?;

    if img_type > 2 || usize::from(hash_size) > 256 || usize::from(sig_size) > 2048 {
        return None;
    }

    let mut cur = 20usize
        .checked_add(usize::from(hash_size))?
        .checked_add(usize::from(sig_size))?;
    let mut version = 1u8;
    let mut uuid = None;
    let mut ta_version = None;
    if img_type >= 1 {
        if bytes.len() < cur + 20 {
            return None;
        }
        version = if img_type == 2 { 3 } else { 2 };
        let u_bytes = &bytes[cur..cur + 16];
        let tv = u32_le(bytes, cur + 16)?;
        uuid = Some(format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u32_be(u_bytes, 0)?,
            u16::from_be_bytes([u_bytes[4], u_bytes[5]]),
            u16::from_be_bytes([u_bytes[6], u_bytes[7]]),
            u_bytes[8],
            u_bytes[9],
            u_bytes[10],
            u_bytes[11],
            u_bytes[12],
            u_bytes[13],
            u_bytes[14],
            u_bytes[15],
        ));
        ta_version = Some(tv);
        cur += 20;
    }
    if img_type == 2 && bytes.len() >= cur + 12 {
        // SHDR_ENCRYPTED_TA extends after shdr_bootstrap_ta (enc_algo[4]+flags[4]+iv_size[2]+tag_size[2] + IV + tag)
        let iv_sz = usize::from(u16_le(bytes, cur + 8).unwrap_or(0));
        let tag_sz = usize::from(u16_le(bytes, cur + 10).unwrap_or(0));
        cur = cur.saturating_add(12 + iv_sz + tag_sz);
    }

    let is_raw_elf = bytes
        .get(cur..)
        .is_some_and(|s| s.len() >= 52 && s.starts_with(b"\x7FELF"));
    let is_zlib_elf = bytes.get(cur..).is_some_and(|s| {
        s.len() >= 8
            && (s[0] & 0x0F) == 8
            && u16::from_be_bytes([s[0], s[1]]).is_multiple_of(31)
            && decompress_zlib_elf(s).is_some()
    });
    let has_valid_elf = is_raw_elf || is_zlib_elf;

    let img_type_name = match img_type {
        0 => "SHDR_TA (v1)",
        1 => "SHDR_BOOTSTRAP_TA (v2)",
        2 => "SHDR_ENCRYPTED_TA (v3)",
        _ => "SHDR_UNKNOWN",
    }
    .to_string();

    Some(OpteeShdrInfo {
        version,
        img_type,
        img_type_name,
        algo,
        uuid,
        ta_version,
        img_size,
        hash_size,
        sig_size,
        elf_offset: cur,
        has_valid_elf,
    })
}

fn decompress_zlib_elf(payload: &[u8]) -> Option<Vec<u8>> {
    use flate2::read::ZlibDecoder;
    use std::io::Read as _;
    const MAX_ELF: usize = 64 * 1024 * 1024;
    let mut dec = ZlibDecoder::new(payload).take((MAX_ELF + 1) as u64);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).ok()?;
    if out.len() > MAX_ELF || out.len() < 52 || !out.starts_with(b"\x7FELF") {
        return None;
    }
    Some(out)
}

/// Extract embedded ELF bytes from an OP-TEE `.ta` image (supports both raw ELF and zlib-compressed TAs).
pub fn extract_optee_elf(bytes: &[u8], info: &OpteeShdrInfo) -> Option<Vec<u8>> {
    let payload = bytes.get(info.elf_offset..)?;
    if payload.len() >= 52 && payload.starts_with(b"\x7FELF") {
        return Some(payload.to_vec());
    }
    if payload.len() >= 8
        && (payload[0] & 0x0F) == 8
        && u16::from_be_bytes([payload[0], payload[1]]).is_multiple_of(31)
    {
        return decompress_zlib_elf(payload);
    }
    None
}

fn parse_avb(bytes: &[u8]) -> Option<AvbInfo> {
    let hdr_bytes = if bytes.len() >= 256 && &bytes[0..4] == b"AVB0" {
        bytes
    } else if bytes.len() >= 64 && &bytes[bytes.len() - 64..bytes.len() - 60] == b"AVBf" {
        let ftr = &bytes[bytes.len() - 64..];
        let vb_off_20 = u64_be(ftr, 20).map(|v| v as usize);
        let vb_off_24 = u64_be(ftr, 24).map(|v| v as usize);
        let chosen = [vb_off_20, vb_off_24].into_iter().flatten().find(|&off| {
            bytes
                .get(off..off + 256)
                .is_some_and(|s| &s[0..4] == b"AVB0")
        })?;
        bytes.get(chosen..)?
    } else {
        return None;
    };
    let major = u32_be(hdr_bytes, 4)?;
    let minor = u32_be(hdr_bytes, 8)?;
    let auth_size = u64_be(hdr_bytes, 12)? as usize;
    let aux_size = u64_be(hdr_bytes, 20)? as usize;
    let alg = u32_be(hdr_bytes, 28)?;
    let desc_off = u64_be(hdr_bytes, 96)? as usize;
    let desc_size = u64_be(hdr_bytes, 104)? as usize;
    let rollback_index = u64_be(hdr_bytes, 112)?;
    let flags = u32_be(hdr_bytes, 120)?;
    let rel_end = hdr_bytes[128..176]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(48);
    let release_string = String::from_utf8_lossy(&hdr_bytes[128..128 + rel_end]).to_string();

    let mut descriptors = Vec::new();
    let aux_start = 256usize.checked_add(auth_size)?.checked_add(desc_off)?;
    let aux_end = aux_start.checked_add(desc_size)?.min(hdr_bytes.len());
    let _ = aux_size;
    let mut pos = aux_start;
    while pos + 16 <= aux_end && descriptors.len() < 64 {
        let tag = u64_be(hdr_bytes, pos)?;
        let nbf = u64_be(hdr_bytes, pos + 8)? as usize;
        if nbf == 0 || pos + 16 + nbf > aux_end {
            break;
        }
        let body = &hdr_bytes[pos + 16..pos + 16 + nbf];
        let (kind, summary) = match tag {
            0 => ("Property", format!("{} bytes", body.len())),
            1 => ("Hashtree", format!("{} bytes", body.len())),
            2 => ("Hash", format!("{} bytes", body.len())),
            3 => (
                "KernelCmdline",
                String::from_utf8_lossy(&body[8.min(body.len())..]).into_owned(),
            ),
            4 => (
                "ChainPartition",
                format!(
                    "rollback_slot={} bytes={}",
                    u32_be(body, 0).unwrap_or(0),
                    body.len()
                ),
            ),
            _ => ("UnknownDescriptor", format!("tag={tag}")),
        };
        descriptors.push(AvbDescriptorInfo {
            tag,
            kind: kind.to_string(),
            summary,
        });
        pos += 16 + nbf;
    }

    Some(AvbInfo {
        major_version: major,
        minor_version: minor,
        algorithm_type: alg,
        rollback_index,
        flags,
        hashtree_disabled: (flags & 1) != 0,
        verification_disabled: (flags & 2) != 0,
        release_string,
        descriptors,
    })
}

fn parse_fit(bytes: &[u8]) -> Option<FitInfo> {
    if bytes.len() < 40 || u32_be(bytes, 0)? != FDT_MAGIC {
        return None;
    }
    let off_struct = u32_be(bytes, 8)? as usize;
    let off_strings = u32_be(bytes, 12)? as usize;
    let size_strings = u32_be(bytes, 32)? as usize;
    let size_struct = u32_be(bytes, 36)? as usize;
    if off_struct + size_struct > bytes.len() || off_strings + size_strings > bytes.len() {
        return None;
    }
    let st = &bytes[off_struct..off_struct + size_struct];
    let strtab = &bytes[off_strings..off_strings + size_strings];

    let read_cstr = |buf: &[u8], o: usize| -> String {
        let s = &buf[o..];
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..end]).to_string()
    };

    let mut pos = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut default_config = None;
    let mut img_map: BTreeMap<String, FitImageInfo> = BTreeMap::new();
    let mut cfg_map: BTreeMap<String, FitConfigInfo> = BTreeMap::new();
    let mut cfg_sig_vals: BTreeMap<(String, String), bool> = BTreeMap::new();

    while pos + 4 <= st.len() {
        let tok = u32_be(st, pos)?;
        pos += 4;
        match tok {
            1 => {
                // FDT_BEGIN_NODE
                let name = read_cstr(st, pos);
                pos += (name.len() + 1).next_multiple_of(4);
                stack.push(name);
                if stack.len() == 3 && stack[1] == "images" {
                    img_map
                        .entry(stack[2].clone())
                        .or_insert_with(|| FitImageInfo {
                            name: stack[2].clone(),
                            has_hash: false,
                            has_signature: false,
                        });
                } else if stack.len() == 3 && stack[1] == "configurations" {
                    cfg_map
                        .entry(stack[2].clone())
                        .or_insert_with(|| FitConfigInfo {
                            name: stack[2].clone(),
                            has_signature: false,
                            signed_algos: Vec::new(),
                        });
                } else if stack.len() == 4 && stack[1] == "images" {
                    if stack[3].starts_with("hash")
                        && let Some(im) = img_map.get_mut(&stack[2])
                    {
                        im.has_hash = true;
                    }
                    if stack[3].starts_with("signature")
                        && let Some(im) = img_map.get_mut(&stack[2])
                    {
                        im.has_signature = true;
                    }
                } else if stack.len() == 4
                    && stack[1] == "configurations"
                    && stack[3].starts_with("signature")
                {
                    cfg_sig_vals
                        .entry((stack[2].clone(), stack[3].clone()))
                        .or_insert(false);
                }
            }
            2 => {
                // FDT_END_NODE
                stack.pop();
            }
            3 => {
                // FDT_PROP
                let len = u32_be(st, pos)? as usize;
                let nameoff = u32_be(st, pos + 4)? as usize;
                pos += 8;
                let val = st.get(pos..pos + len)?;
                pos += len.next_multiple_of(4);
                let pname = if nameoff < strtab.len() {
                    read_cstr(strtab, nameoff)
                } else {
                    String::new()
                };
                if stack.len() == 2 && stack[1] == "configurations" && pname == "default" {
                    default_config = Some(read_cstr(val, 0));
                } else if stack.len() == 4
                    && stack[1] == "configurations"
                    && stack[3].starts_with("signature")
                {
                    if pname == "algo"
                        && let Some(cm) = cfg_map.get_mut(&stack[2])
                    {
                        cm.signed_algos.push(read_cstr(val, 0));
                    } else if pname == "value" && !val.is_empty() {
                        cfg_sig_vals.insert((stack[2].clone(), stack[3].clone()), true);
                    }
                }
            }
            4 => {} // FDT_NOP
            9 => break,
            _ => break,
        }
    }
    for ((cfg_name, _sig_node), has_val) in cfg_sig_vals {
        if has_val && let Some(cm) = cfg_map.get_mut(&cfg_name) {
            cm.has_signature = true;
        }
    }

    if img_map.is_empty() && cfg_map.is_empty() {
        return None;
    }
    Some(FitInfo {
        default_config,
        images: img_map.into_values().collect(),
        configs: cfg_map.into_values().collect(),
    })
}

fn parse_hab(bytes: &[u8]) -> Option<HabInfo> {
    // Check offset 0 or 0x400 / 0x1000 for NXP IVT `[0xD1, 0x00, 0x20, 0x40..0x4F]`
    for off in [0usize, 0x400, 0x1000] {
        if let Some(hdr) = bytes.get(off..off + 32)
            && hdr[0] == 0xD1
            && hdr[1] == 0x00
            && hdr[2] == 0x20
            && (0x40..=0x4F).contains(&hdr[3])
        {
            let entry_va = u32_le(hdr, 4)?;
            let dcd_va = u32_le(hdr, 12)?;
            let self_va = u32_le(hdr, 20)?;
            let csf_va = u32_le(hdr, 24)?;
            let mut csf_cmds = Vec::new();
            let csf_present = csf_va != 0 && self_va != 0;
            if csf_present && let Some(rel) = csf_va.checked_sub(self_va) {
                let csf_off = off + rel as usize;
                if let Some(csf) = bytes.get(csf_off..)
                    && csf.len() >= 4
                    && csf[0] == 0xD4
                {
                    let csf_len = usize::from(u16::from_be_bytes([csf[1], csf[2]])).min(csf.len());
                    let mut p = 4usize;
                    while p + 4 <= csf_len {
                        let tag = csf[p];
                        let clen = usize::from(u16::from_be_bytes([csf[p + 1], csf[p + 2]]));
                        if clen < 4 || p + clen > csf_len {
                            break;
                        }
                        let name = match tag {
                            0xBE => "SET_ENGINE",
                            0xCA => "INSTALL_SRK",
                            0x8B => "INSTALL_CSFK",
                            0xD8 => "INSTALL_NOCAK",
                            0xB4 => "AUTHENTICATE_CSF",
                            0xB2 => "AUTHENTICATE_DATA",
                            0xC0 => "UNLOCK",
                            _ => "CSF_CMD",
                        };
                        csf_cmds.push(format!("{name}(0x{tag:02x})"));
                        p += clen;
                    }
                }
            }
            return Some(HabInfo {
                ivt_offset: off,
                version: hdr[3],
                entry_va,
                dcd_va,
                csf_va,
                self_va,
                csf_present,
                csf_commands: csf_cmds,
            });
        }
    }
    None
}

/// Inspect a TrustZone / Secure Boot container or ELF image from bytes.
pub fn inspect_tee_bytes(bytes: &[u8], name: &str) -> TeeInspectReport {
    let sha256 = sha256_hex(bytes);
    if let Some((fip_entries, first_elf)) = parse_fip(bytes) {
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: "ARM TF-A FIP".into(),
            sha256,
            fip_entries,
            optee_ta: None,
            avb: None,
            fit: None,
            hab: None,
            qsee_mbn_version: None,
            embedded_elf_range: first_elf,
        };
    }
    if let Some(optee) = parse_optee_ta(bytes) {
        let range = if optee.has_valid_elf {
            Some((optee.elf_offset, bytes.len()))
        } else {
            None
        };
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: format!("OP-TEE {}", optee.img_type_name),
            sha256,
            fip_entries: Vec::new(),
            optee_ta: Some(optee),
            avb: None,
            fit: None,
            hab: None,
            qsee_mbn_version: None,
            embedded_elf_range: range,
        };
    }
    if let Some(avb) = parse_avb(bytes) {
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: "Android AVB vbmeta".into(),
            sha256,
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: Some(avb),
            fit: None,
            hab: None,
            qsee_mbn_version: None,
            embedded_elf_range: None,
        };
    }
    if let Some(fit) = parse_fit(bytes) {
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: "U-Boot FIT".into(),
            sha256,
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: None,
            fit: Some(fit),
            hab: None,
            qsee_mbn_version: None,
            embedded_elf_range: None,
        };
    }
    if let Some(hab) = parse_hab(bytes) {
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: "NXP HAB".into(),
            sha256,
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: None,
            fit: None,
            hab: Some(hab),
            qsee_mbn_version: None,
            embedded_elf_range: None,
        };
    }
    if let Ok(bb) = inspect_baseband_bytes_with(bytes, name, None)
        && bb.mbn.is_some()
    {
        return TeeInspectReport {
            target_name: name.to_string(),
            file_size: bytes.len(),
            format: format!("Qualcomm QSEE/{}", bb.format),
            sha256,
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: None,
            fit: None,
            hab: None,
            qsee_mbn_version: bb.mbn.map(|m| m.version),
            embedded_elf_range: bytes.starts_with(b"\x7FELF").then_some((0, bytes.len())),
        };
    }
    TeeInspectReport {
        target_name: name.to_string(),
        file_size: bytes.len(),
        format: if bytes.starts_with(b"\x7FELF") {
            "Raw ELF TA/TEE".into()
        } else {
            "Unknown TEE/Boot Container".into()
        },
        sha256,
        fip_entries: Vec::new(),
        optee_ta: None,
        avb: None,
        fit: None,
        hab: None,
        qsee_mbn_version: None,
        embedded_elf_range: bytes.starts_with(b"\x7FELF").then_some((0, bytes.len())),
    }
}

/// Inspect a TrustZone / Secure Boot file on disk via streaming `ByteSource::open`.
pub fn inspect_tee_path(path: &Path) -> Result<TeeInspectReport, String> {
    let src = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tee.bin");
    Ok(inspect_tee_bytes(&src, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optee_shdr_v2_and_avb_vbmeta() {
        // OP-TEE SHDR v2 authentic layout: shdr(20B) + hash(32B) + sig(64B) + uuid(16B) + ta_version(4B) + ELF
        let mut ta = Vec::new();
        ta.extend_from_slice(&OPTEE_SHDR_MAGIC.to_le_bytes());
        ta.extend_from_slice(&1u32.to_le_bytes()); // SHDR_BOOTSTRAP_TA
        ta.extend_from_slice(&64u32.to_le_bytes());
        ta.extend_from_slice(&0x7000_4830u32.to_le_bytes());
        ta.extend_from_slice(&32u16.to_le_bytes());
        ta.extend_from_slice(&64u16.to_le_bytes());
        ta.extend_from_slice(&[0xAA; 32]);
        ta.extend_from_slice(&[0xBB; 64]);
        ta.extend_from_slice(&[0x11; 16]);
        ta.extend_from_slice(&1u32.to_le_bytes());
        ta.extend_from_slice(b"\x7FELF");
        ta.resize(ta.len() + 60, 0);

        let rep = inspect_tee_bytes(&ta, "test.ta");
        assert!(rep.format.contains("OP-TEE"));
        let sh = rep.optee_ta.expect("shdr");
        assert_eq!(sh.version, 2);
        assert!(sh.has_valid_elf);
        assert_eq!(sh.elf_offset, 20 + 32 + 64 + 20);
        assert!(extract_optee_elf(&ta, &sh).is_some());

        // AVB0 vbmeta with authentic field offsets (flags @ 120, release_string @ 128)
        let mut vb = vec![0u8; 256];
        vb[0..4].copy_from_slice(b"AVB0");
        vb[4..8].copy_from_slice(&1u32.to_be_bytes());
        vb[28..32].copy_from_slice(&0u32.to_be_bytes()); // NONE
        vb[120..124].copy_from_slice(&2u32.to_be_bytes()); // VERIFICATION_DISABLED
        vb[128..136].copy_from_slice(b"avbtool\0");
        let vb_rep = inspect_tee_bytes(&vb, "vbmeta.img");
        let avb = vb_rep.avb.expect("avb");
        assert!(avb.verification_disabled);
        assert_eq!(avb.algorithm_type, 0);
        assert_eq!(avb.release_string, "avbtool");
    }

    #[test]
    fn parses_tfa_fip_and_nxp_hab() {
        let mut fip = vec![0u8; 256];
        fip[0..4].copy_from_slice(&FIP_TOC_MAGIC.to_le_bytes());
        // BL31 UUID
        fip[16..32]
            .copy_from_slice(b"\x47\xd4\x08\x6d\x4c\xfe\x98\x46\x9b\x95\x29\x50\xcb\xbd\x5a\x00");
        fip[32..40].copy_from_slice(&128u64.to_le_bytes());
        fip[40..48].copy_from_slice(&64u64.to_le_bytes());
        fip[128..132].copy_from_slice(b"\x7FELF");
        let rep = inspect_tee_bytes(&fip, "fip.bin");
        assert_eq!(rep.format, "ARM TF-A FIP");
        assert_eq!(rep.fip_entries.len(), 1);
        assert!(rep.fip_entries[0].is_elf);

        let mut hab = vec![0u8; 64];
        hab[0..4].copy_from_slice(&[0xD1, 0x00, 0x20, 0x41]);
        hab[20..24].copy_from_slice(&0x0090_0000u32.to_le_bytes());
        hab[24..28].copy_from_slice(&0u32.to_le_bytes()); // missing CSF
        let hab_rep = inspect_tee_bytes(&hab, "imx_hab.bin");
        assert_eq!(hab_rep.format, "NXP HAB");
        assert!(!hab_rep.hab.expect("hab").csf_present);
    }

    #[test]
    fn extracts_zlib_compressed_optee_ta_elf() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write as _;

        let mut raw_elf = b"\x7FELF".to_vec();
        raw_elf.resize(128, 0x90);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw_elf).unwrap();
        let comp = enc.finish().unwrap();

        let mut ta = Vec::new();
        ta.extend_from_slice(&OPTEE_SHDR_MAGIC.to_le_bytes());
        ta.extend_from_slice(&1u32.to_le_bytes());
        ta.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        ta.extend_from_slice(&0x7000_4830u32.to_le_bytes());
        ta.extend_from_slice(&32u16.to_le_bytes());
        ta.extend_from_slice(&64u16.to_le_bytes());
        ta.extend_from_slice(&[0xAA; 32]);
        ta.extend_from_slice(&[0xBB; 64]);
        ta.extend_from_slice(&[0x22; 16]);
        ta.extend_from_slice(&1u32.to_le_bytes());
        ta.extend_from_slice(&comp);

        let rep = inspect_tee_bytes(&ta, "compressed.ta");
        let sh = rep.optee_ta.expect("optee shdr");
        assert!(sh.has_valid_elf);
        let extracted = extract_optee_elf(&ta, &sh).expect("decompressed elf");
        assert_eq!(extracted, raw_elf);
    }

    #[test]
    fn parses_avb_footer_wrapping_vbmeta() {
        let mut img = vec![0u8; 512];
        // Place valid AVB0 header at offset 128 and AVBf footer at last 64 bytes pointing to 128
        let vb_off = 128usize;
        img[vb_off..vb_off + 4].copy_from_slice(b"AVB0");
        img[vb_off + 4..vb_off + 8].copy_from_slice(&1u32.to_be_bytes());
        img[vb_off + 28..vb_off + 32].copy_from_slice(&1u32.to_be_bytes()); // SHA256_RSA2048
        img[vb_off + 120..vb_off + 124].copy_from_slice(&1u32.to_be_bytes()); // hashtree_disabled
        img[vb_off + 128..vb_off + 137].copy_from_slice(b"avb 1.3.0");

        let ftr_off = img.len() - 64;
        img[ftr_off..ftr_off + 4].copy_from_slice(b"AVBf");
        img[ftr_off + 4..ftr_off + 8].copy_from_slice(&1u32.to_be_bytes());
        img[ftr_off + 20..ftr_off + 28].copy_from_slice(&(vb_off as u64).to_be_bytes());
        img[ftr_off + 28..ftr_off + 36].copy_from_slice(&256u64.to_be_bytes());

        let rep = inspect_tee_bytes(&img, "boot_signed.img");
        assert_eq!(rep.format, "Android AVB vbmeta");
        let avb = rep.avb.expect("avb from footer");
        assert!(avb.hashtree_disabled);
        assert!(!avb.verification_disabled);
        assert_eq!(avb.release_string, "avb 1.3.0");
    }

    #[test]
    fn fit_signature_requires_non_empty_value_property() {
        fn build_fit(include_value: bool) -> Vec<u8> {
            let mut strtab = b"default\x00algo\x00".to_vec();
            let val_off = strtab.len() as u32;
            strtab.extend_from_slice(b"value\x00");
            let mut st = Vec::new();
            let push_node = |out: &mut Vec<u8>, name: &str| {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.extend_from_slice(name.as_bytes());
                out.push(0);
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
            };
            let push_prop = |out: &mut Vec<u8>, noff: u32, val: &[u8]| {
                out.extend_from_slice(&3u32.to_be_bytes());
                out.extend_from_slice(&(val.len() as u32).to_be_bytes());
                out.extend_from_slice(&noff.to_be_bytes());
                out.extend_from_slice(val);
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
            };
            let end_node = |out: &mut Vec<u8>| out.extend_from_slice(&2u32.to_be_bytes());

            push_node(&mut st, "");
            push_node(&mut st, "configurations");
            push_prop(&mut st, 0, b"conf-1\0");
            push_node(&mut st, "conf-1");
            push_node(&mut st, "signature-1");
            push_prop(&mut st, 8, b"sha256,rsa2048\0");
            if include_value {
                push_prop(&mut st, val_off, &[0x11; 16]);
            }
            end_node(&mut st);
            end_node(&mut st);
            end_node(&mut st);
            end_node(&mut st);
            st.extend_from_slice(&9u32.to_be_bytes());

            let total = 40 + st.len() + strtab.len();
            let mut fit = Vec::with_capacity(total);
            for w in [
                FDT_MAGIC,
                total as u32,
                40,
                (40 + st.len()) as u32,
                total as u32,
                17,
                16,
                0,
                strtab.len() as u32,
                st.len() as u32,
            ] {
                fit.extend_from_slice(&w.to_be_bytes());
            }
            fit.extend_from_slice(&st);
            fit.extend_from_slice(&strtab);
            fit
        }

        let template_fit = build_fit(false);
        let rep_bad = inspect_tee_bytes(&template_fit, "template.its.dtb");
        assert!(!rep_bad.fit.expect("fit").configs[0].has_signature);

        let signed_fit = build_fit(true);
        let rep_ok = inspect_tee_bytes(&signed_fit, "signed.itb");
        let cfg = &rep_ok.fit.expect("fit").configs[0];
        assert!(cfg.has_signature);
        assert_eq!(cfg.signed_algos, vec!["sha256,rsa2048"]);
    }

    #[test]
    fn recognizes_expanded_tfa_fip_config_and_cert_uuids() {
        let mut fip = vec![0u8; 256];
        fip[0..4].copy_from_slice(&FIP_TOC_MAGIC.to_le_bytes());
        fip[16..32]
            .copy_from_slice(b"\x07\x90\x94\x9f\x83\x13\x4b\x4a\x8e\x5d\x14\x4b\xc2\x30\x9f\x7a"); // SOC_FW_CONFIG
        fip[32..40].copy_from_slice(&128u64.to_le_bytes());
        fip[40..48].copy_from_slice(&32u64.to_le_bytes());
        fip[56..72]
            .copy_from_slice(b"\x08\xb8\xf1\xd9\xc9\x4c\x4d\x46\xb1\x47\xbd\xc7\x0a\x94\xb4\x19"); // HW_CONFIG
        fip[72..80].copy_from_slice(&160u64.to_le_bytes());
        fip[80..88].copy_from_slice(&32u64.to_le_bytes());
        let rep = inspect_tee_bytes(&fip, "fip_cfg.bin");
        assert_eq!(rep.fip_entries.len(), 2);
        assert_eq!(rep.fip_entries[0].name, "SOC_FW_CONFIG");
        assert_eq!(rep.fip_entries[1].name, "HW_CONFIG");
    }

    #[test]
    fn parses_nxp_hab_csf_commands_from_self_va_offset() {
        let mut hab = vec![0u8; 96];
        hab[0..4].copy_from_slice(&[0xD1, 0x00, 0x20, 0x43]);
        hab[20..24].copy_from_slice(&0x0090_0000u32.to_le_bytes()); // self_va
        hab[24..28].copy_from_slice(&0x0090_0040u32.to_le_bytes()); // csf_va = +0x40
        // CSF header at 0x40: tag=0xD4, len=12, version=0x43
        hab[0x40] = 0xD4;
        hab[0x41..0x43].copy_from_slice(&12u16.to_be_bytes());
        hab[0x43] = 0x43;
        hab[0x44] = 0xCA; // INSTALL_SRK
        hab[0x45..0x47].copy_from_slice(&4u16.to_be_bytes());
        hab[0x48] = 0xB2; // AUTHENTICATE_DATA
        hab[0x49..0x4B].copy_from_slice(&4u16.to_be_bytes());

        let rep = inspect_tee_bytes(&hab, "signed_hab.bin");
        let h = rep.hab.expect("hab");
        assert!(h.csf_present);
        assert_eq!(
            h.csf_commands,
            vec!["INSTALL_SRK(0xca)", "AUTHENTICATE_DATA(0xb2)"]
        );
    }
}
