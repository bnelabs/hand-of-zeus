pub mod arch;
pub mod avb_crypto;
pub mod collab;
pub mod db;
pub mod evidence_chain;
pub mod mapping;
pub mod memory;
pub mod patch;
pub mod project;
pub mod undo;
pub mod workspace;

mod byte_source;
pub use byte_source::{ByteSource, ByteSourceBuilder};

use sha2::{Digest, Sha256, Sha512};
use std::{fmt::Write, fs::File, io::Read, path::Path, sync::Arc};

pub const APP_NAME: &str = "Hand of Zeus (HoZ)";
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

pub fn read_bounded_file(path: &Path) -> Result<Arc<[u8]>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("Could not read the file information. {error}"))?;
    if !metadata.is_file() {
        return Err("Select a regular file.".into());
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err("This file exceeds the 256 MiB input limit.".into());
    }
    let file = File::open(path).map_err(|error| format!("Could not open the file. {error}"))?;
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
