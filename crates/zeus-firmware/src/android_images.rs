#![forbid(unsafe_code)]

mod avb;
mod bsdiff;
mod ota;
mod services;
mod super_image;
pub mod vab_cow;
mod xz;

pub use avb::{AvbReport, inspect_avb};
pub use ota::{OtaPayload, OtaReconstruction, OtaReport};
pub use services::{
    InitServiceDef, IviManifest, IviReport, VintfHalDef, inspect_ivi, parse_init_services_text,
    parse_vintf_hals_text,
};
pub use super_image::{SuperExtraction, SuperImage, SuperReport};
pub use vab_cow::{
    CowHeaderInfo, CowOpRecord, VabDeltaAuditReport, VabFileDelta, VabModifiedByteRange,
    parse_vab_cow, reconstruct_vab_partition,
};

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

pub(crate) fn regular_file(path: &Path) -> Result<File, String> {
    if !path.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Expected a regular image file.".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Expected a regular image file.".into());
    }
    Ok(file)
}

fn read_at<const N: usize>(reader: &mut (impl Read + Seek), offset: u64) -> io::Result<[u8; N]> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}
