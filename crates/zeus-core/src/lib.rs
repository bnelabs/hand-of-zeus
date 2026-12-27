pub mod aes;
pub mod arch;
pub mod avb_crypto;
pub mod bundle;
pub mod collab;
pub use bundle::{is_bundle_dir, resolve_bundle_executable, resolve_input_path};
pub mod compute;
pub mod db;
pub use compute::HostComputeProfile;
pub mod evidence_chain;
pub mod mapping;
pub mod memory;
pub mod mmio;
pub mod patch;
pub mod project;
pub mod signal;
pub mod sync_crypto;
pub mod undo;
pub mod updater;
pub mod workspace;

mod byte_source;
pub use byte_source::{ByteSource, ByteSourceBuilder};

use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{fmt::Write, fs::File, io::Read, path::Path, sync::Arc};

pub const APP_NAME: &str = "Hand of Zeus (HoZ)";
pub const APP_MOTTO: &str = "Written in shadow; read in the light.";
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

pub fn read_bounded_file(path: &Path) -> Result<Arc<[u8]>, String> {
    let resolved = resolve_input_path(path)?;
    let metadata = std::fs::metadata(&resolved)
        .map_err(|error| format!("Could not read the file information. {error}"))?;
    if !metadata.is_file() {
        return Err("Select a regular file.".into());
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err("This file exceeds the 256 MiB input limit.".into());
    }
    let file =
        File::open(&resolved).map_err(|error| format!("Could not open the file. {error}"))?;
    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|error| format!("Could not read the file. {error}"))?;
    if data.len() > MAX_FILE_BYTES {
        return Err("This file exceeds the 256 MiB input limit.".into());
    }
    Ok(data.into())
}

pub fn file_title(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    digest_hex(&Sha256::digest(bytes))
}

pub fn sha256_reader(source: impl Read) -> std::io::Result<String> {
    hash_reader::<Sha256>(source)
}

pub fn sha512_reader(source: impl Read) -> std::io::Result<String> {
    hash_reader::<Sha512>(source)
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha384_bytes(bytes: &[u8]) -> [u8; 48] {
    Sha384::digest(bytes).into()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut block_key = [0u8; 128];
    if key.len() > 128 {
        let hashed = Sha384::digest(key);
        block_key[..48].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5Cu8; 128];
    for i in 0..128 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Sha384::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hash_reader<Hash: Digest>(source: impl Read) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader};
    let mut reader = BufReader::with_capacity(1024 * 1024, source);
    let mut digest = Hash::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        digest.update(chunk);
        let length = chunk.len();
        reader.consume(length);
    }
    Ok(digest_hex(&digest.finalize()))
}

fn digest_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_and_sha384_match_rfc4231_vectors() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(
            digest_hex(&hmac_sha256(key, data)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            digest_hex(&hmac_sha384(key, data)),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
    }
}
