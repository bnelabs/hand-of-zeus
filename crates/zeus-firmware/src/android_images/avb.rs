#![forbid(unsafe_code)]

use super::{hex, read_at, regular_file};
use serde::Serialize;
use std::{io::Read, path::Path};
use zeus_core::{avb_crypto::verify_metadata_signature, sha256_hex, sha256_reader, sha512_reader};

#[derive(Serialize)]
pub struct AvbReport {
    pub vbmeta_offset: u64,
    pub original_image_size: Option<u64>,
    pub required_libavb_major: u32,
    pub required_libavb_minor: u32,
    pub algorithm: u32,
    pub flags: u32,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub metadata_digest_valid: Option<bool>,
    pub signature_present: bool,
    pub signature_verified: bool,
    pub public_key_sha256: Option<String>,
    pub descriptors: Vec<AvbDescriptor>,
}

#[derive(Serialize)]
pub struct AvbDescriptor {
    pub tag: u64,
    pub file_offset: u64,
    pub size: u64,
    #[serde(flatten)]
    pub detail: AvbDetail,
}

#[derive(Serialize)]
pub struct AvbPartitionHash {
    pub partition: String,
    pub algorithm: String,
    pub image_size: u64,
    pub digest: String,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AvbDetail {
    Hash {
        partition: String,
        image_size: u64,
        algorithm: String,
        salt: String,
        digest: String,
        flags: u32,
    },
    Hashtree {
        partition: String,
        image_size: u64,
        tree_offset: u64,
        tree_size: u64,
        algorithm: String,
        root_digest: String,
        flags: u32,
    },
    Chain {
        partition: String,
        rollback_index_location: u32,
        public_key_sha256: String,
        flags: u32,
    },
    Other,
}

pub fn inspect_avb(path: &Path, trusted_key_sha256: Option<&str>) -> Result<AvbReport, String> {
    let mut file = regular_file(path)?;
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    let (at, end, original_image_size) =
        if &read_at::<4>(&mut file, 0).map_err(|e| e.to_string())? == b"AVB0" {
            (0, length, None)
        } else {
            let footer_at = length.checked_sub(64).ok_or("Missing AVB footer.")?;
            let footer = read_at::<64>(&mut file, footer_at).map_err(|e| e.to_string())?;
            if &footer[..4] != b"AVBf" || be32(&footer, 4) != 1 {
                return Err("Expected an AVB vbmeta image or version 1 footer.".into());
            }
            let original = be64(&footer, 12);
            let at = be64(&footer, 20);
            let end = at
                .checked_add(be64(&footer, 28))
                .filter(|&end| original <= at && end <= footer_at)
                .ok_or("AVB footer vbmeta range is invalid.")?;
            (at, end, Some(original))
        };
    let header = read_at::<256>(&mut file, at).map_err(|e| e.to_string())?;
    if &header[..4] != b"AVB0" || be32(&header, 4) != 1 {
        return Err("Invalid AVB vbmeta header.".into());
    }
    let auth_size = be64(&header, 12);
    let aux_size = be64(&header, 20);
    let auth_at = at + 256;
    let aux_at = auth_at
        .checked_add(auth_size)
        .ok_or("AVB authentication block overflow.")?;
    if aux_at
        .checked_add(aux_size)
        .is_none_or(|range_end| range_end > end)
        || auth_size > 16 * 1024 * 1024
        || aux_size > 16 * 1024 * 1024
        || !auth_size.is_multiple_of(64)
        || !aux_size.is_multiple_of(64)
    {
        return Err("Invalid AVB metadata block dimensions.".into());
    }
    let mut authentication = vec![0; auth_size as usize];
    file.read_exact(&mut authentication)
        .map_err(|e| e.to_string())?;
    let mut auxiliary = vec![0; aux_size as usize];
    file.read_exact(&mut auxiliary).map_err(|e| e.to_string())?;
    let hash = field(&authentication, be64(&header, 32), be64(&header, 40))?;
    let signature = field(&authentication, be64(&header, 48), be64(&header, 56))?;
    let key = field(&auxiliary, be64(&header, 64), be64(&header, 72))?;
    field(&auxiliary, be64(&header, 80), be64(&header, 88))?;
    let algorithm = be32(&header, 28);
    let metadata_digest_valid = match algorithm {
        0 if authentication.is_empty()
            && hash.is_empty()
            && signature.is_empty()
            && key.is_empty() =>
        {
            None
        }
        0 => {
            return Err(
                "Unsigned AVB metadata unexpectedly contains authentication fields.".into(),
            );
        }
        1..=6
            if hash.len() == if algorithm <= 3 { 32 } else { 64 }
                && !signature.is_empty()
                && !key.is_empty() =>
        {
            let digest_input = header.as_slice().chain(auxiliary.as_slice());
            let actual = if algorithm <= 3 {
                sha256_reader(digest_input)
            } else {
                sha512_reader(digest_input)
            }
            .map_err(|e| e.to_string())?;
            if actual != hex(hash) {
                return Err(if algorithm <= 3 {
                    "AVB metadata SHA-256 mismatch."
                } else {
                    "AVB metadata SHA-512 mismatch."
                }
                .into());
            }
            Some(true)
        }
        1..=6 => return Err("Invalid AVB authentication fields.".into()),
        _ => None,
    };
    let public_key_sha256 = (!key.is_empty()).then(|| sha256_hex(key));
    let signature_verified = if let Some(trusted) = trusted_key_sha256 {
        if trusted.len() != 64 || !trusted.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(
                "Supply a 64-digit hexadecimal SHA-256 of the trusted AVB public key.".into(),
            );
        }
        if !public_key_sha256
            .as_deref()
            .is_some_and(|hash| hash.eq_ignore_ascii_case(trusted))
        {
            return Err("AVB public key SHA-256 differs from the trusted key.".into());
        }
        if metadata_digest_valid != Some(true) {
            return Err("Trusted AVB verification requires a supported metadata digest.".into());
        }
        verify_metadata_signature(algorithm, key, signature, hash)?;
        true
    } else {
        false
    };
    let descriptors_start = be64(&header, 96);
    let descriptors = field(&auxiliary, descriptors_start, be64(&header, 104))?;
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor < descriptors.len() {
        if out.len() >= 65_536 {
            return Err("AVB metadata exceeds the descriptor budget.".into());
        }
        let prefix = descriptors
            .get(cursor..cursor + 16)
            .ok_or("Truncated AVB descriptor header.")?;
        let tag = be64(prefix, 0);
        let following = be64(prefix, 8);
        if !following.is_multiple_of(8) {
            return Err("AVB descriptor is not 8-byte aligned.".into());
        }
        let size = following
            .checked_add(16)
            .ok_or("AVB descriptor size overflow.")?;
        let row = field(descriptors, cursor as u64, size)?;
        out.push(AvbDescriptor {
            tag,
            file_offset: aux_at + descriptors_start + cursor as u64,
            size,
            detail: detail(tag, row)?,
        });
        cursor += row.len();
    }
    Ok(AvbReport {
        vbmeta_offset: at,
        original_image_size,
        required_libavb_major: be32(&header, 4),
        required_libavb_minor: be32(&header, 8),
        algorithm,
        flags: be32(&header, 120),
        rollback_index: be64(&header, 112),
        rollback_index_location: be32(&header, 124),
        metadata_digest_valid,
        signature_present: !signature.is_empty(),
        signature_verified,
        public_key_sha256,
        descriptors: out,
    })
}

impl AvbReport {
    pub fn verify_partition_hash(
        &self,
        name: &str,
        path: &Path,
    ) -> Result<AvbPartitionHash, String> {
        let mut descriptors =
            self.descriptors
                .iter()
                .filter_map(|descriptor| match &descriptor.detail {
                    AvbDetail::Hash {
                        partition,
                        image_size,
                        algorithm,
                        salt,
                        digest,
                        ..
                    } if partition == name => Some((*image_size, algorithm, salt, digest)),
                    _ => None,
                });
        let (image_size, algorithm, salt, expected) = descriptors
            .next()
            .ok_or("No AVB hash descriptor for the requested partition.")?;
        if descriptors.next().is_some() || expected.is_empty() {
            return Err("AVB partition requires a unique embedded hash digest.".into());
        }
        let file = regular_file(path)?;
        if file.metadata().map_err(|e| e.to_string())?.len() < image_size {
            return Err("Partition is shorter than its AVB hash coverage.".into());
        }
        let salt = salt
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let word = std::str::from_utf8(pair).expect("hex salt is ASCII");
                u8::from_str_radix(word, 16).expect("salt was serialized as hex")
            })
            .collect::<Vec<_>>();
        let input = salt.as_slice().chain(file.take(image_size));
        let actual = match algorithm.as_str() {
            "sha256" => sha256_reader(input),
            "sha512" => sha512_reader(input),
            _ => return Err("Unsupported AVB partition hash algorithm.".into()),
        }
        .map_err(|e| e.to_string())?;
        if &actual != expected {
            return Err("AVB partition digest mismatch.".into());
        }
        Ok(AvbPartitionHash {
            partition: name.to_owned(),
            algorithm: algorithm.clone(),
            image_size,
            digest: actual,
        })
    }
}

fn detail(tag: u64, row: &[u8]) -> Result<AvbDetail, String> {
    match tag {
        1 if row.len() >= 180 => {
            let n = u64::from(be32(row, 104));
            let salt = u64::from(be32(row, 108));
            let size = u64::from(be32(row, 112));
            field(row, 180 + n, salt)?;
            Ok(AvbDetail::Hashtree {
                partition: as_text(field(row, 180, n)?)?,
                image_size: be64(row, 20),
                tree_offset: be64(row, 28),
                tree_size: be64(row, 36),
                algorithm: c_string(&row[72..104])?,
                root_digest: hex(field(row, 180 + n + salt, size)?),
                flags: be32(row, 116),
            })
        }
        2 if row.len() >= 132 => {
            let n = u64::from(be32(row, 56));
            let salt = u64::from(be32(row, 60));
            let size = u64::from(be32(row, 64));
            Ok(AvbDetail::Hash {
                partition: as_text(field(row, 132, n)?)?,
                image_size: be64(row, 16),
                algorithm: c_string(&row[24..56])?,
                salt: hex(field(row, 132 + n, salt)?),
                digest: hex(field(row, 132 + n + salt, size)?),
                flags: be32(row, 68),
            })
        }
        4 if row.len() >= 92 => {
            let n = u64::from(be32(row, 20));
            let key = field(row, 92 + n, u64::from(be32(row, 24)))?;
            if key.is_empty() {
                return Err("AVB chain descriptor lacks a public key.".into());
            }
            Ok(AvbDetail::Chain {
                partition: as_text(field(row, 92, n)?)?,
                rollback_index_location: be32(row, 16),
                public_key_sha256: sha256_hex(key),
                flags: be32(row, 28),
            })
        }
        1 | 2 | 4 => Err("Truncated AVB descriptor.".into()),
        _ => Ok(AvbDetail::Other),
    }
}

fn as_text(bytes: &[u8]) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.is_empty() && !text.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or("Invalid AVB text field.".into())
}

fn c_string(bytes: &[u8]) -> Result<String, String> {
    as_text(
        &bytes[..bytes
            .iter()
            .position(|&byte| byte == 0)
            .ok_or("Unterminated AVB text field.")?],
    )
}

fn field(bytes: &[u8], at: u64, len: u64) -> Result<&[u8], String> {
    let end = at
        .checked_add(len)
        .filter(|&end| end <= bytes.len() as u64)
        .ok_or("AVB field lies outside its block.")?;
    Ok(&bytes[at as usize..end as usize])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}
