//! Versioned local storage for explicitly declared types and function prototypes.

use crate::{CallingConvention, TypeLibrary, default_convention};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use zeus_core::arch::{Architecture, Endian, Layout};

pub const SCHEMA_VERSION: u32 = 3;
pub const ZTIL_MAGIC: &[u8; 4] = b"ZTIL";
pub const ZTIL_VERSION: u16 = 1;
const ZTIL_MAX_MANIFEST_BYTES: usize = 64 * 1024;
const ZTIL_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const MANIFEST: TableDefinition<(), &[u8]> = TableDefinition::new("type_pack_manifest");
const DEFINITIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("type_pack_definitions_v1");
const PROTOTYPES: TableDefinition<&str, &[u8]> = TableDefinition::new("type_pack_prototypes_v1");
const FINGERPRINTS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("type_pack_fingerprints_v2");
const CACHE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackTarget {
    pub architecture: Architecture,
    pub endian: Endian,
    pub bits: u8,
    pub format: String,
    pub convention: CallingConvention,
}

impl PackTarget {
    pub fn from_layout(layout: &Layout) -> Self {
        Self {
            architecture: layout.architecture,
            endian: layout.endian,
            bits: layout.bits,
            format: layout.format.into(),
            convention: default_convention(layout.architecture, layout.format),
        }
    }

    /// Match a pack target against an image target.
    /// Allows `format == "*"` or `convention == CallingConvention::Unknown` as wildcards
    /// when architecture, bit width, and endianness match.
    pub fn matches(&self, image: &PackTarget) -> bool {
        let arch_ok = self.architecture == image.architecture
            || (self.bits == 32
                && image.bits == 32
                && matches!(
                    (self.architecture, image.architecture),
                    (Architecture::Arm, Architecture::Thumb)
                        | (Architecture::Thumb, Architecture::Arm)
                ));
        arch_ok
            && self.endian == image.endian
            && self.bits == image.bits
            && (self.format == "*" || self.format.eq_ignore_ascii_case(&image.format))
            && (self.convention == CallingConvention::Unknown
                || self.convention == image.convention)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZtilManifest {
    pub schema_version: u32,
    pub name: String,
    pub target: PackTarget,
    pub type_count: usize,
    pub prototype_count: usize,
    pub fingerprint_count: usize,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    schema_version: u32,
    target: PackTarget,
}

fn error(message: impl std::fmt::Display) -> String {
    format!("Type pack error. {message}")
}

/// Write a new pack and publish it only after the transaction and file sync succeed.
pub fn save(path: &Path, target: PackTarget, library: &TypeLibrary) -> Result<(), String> {
    if path.exists() {
        return Err(error("The output already exists. Choose a new pack path."));
    }
    let folder = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(folder).map_err(error)?;
    {
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create(temp.path())
            .map_err(error)?;
        let write = db.begin_write().map_err(error)?;
        let manifest = serde_json::to_vec(&Manifest {
            schema_version: SCHEMA_VERSION,
            target,
        })
        .map_err(error)?;
        write
            .open_table(MANIFEST)
            .map_err(error)?
            .insert((), manifest.as_slice())
            .map_err(error)?;
        {
            let mut definitions = write.open_table(DEFINITIONS).map_err(error)?;
            for (name, ty) in &library.definitions {
                let encoded = serde_json::to_vec(ty).map_err(error)?;
                definitions
                    .insert(name.as_str(), encoded.as_slice())
                    .map_err(error)?;
            }
        }
        {
            let mut prototypes = write.open_table(PROTOTYPES).map_err(error)?;
            for (name, signature) in &library.functions {
                let encoded = serde_json::to_vec(signature).map_err(error)?;
                prototypes
                    .insert(name.as_str(), encoded.as_slice())
                    .map_err(error)?;
            }
        }
        {
            let mut fingerprints = write.open_table(FINGERPRINTS).map_err(error)?;
            for (digest, prototype) in &library.fingerprints {
                let encoded = serde_json::to_vec(prototype).map_err(error)?;
                fingerprints
                    .insert(digest.as_str(), encoded.as_slice())
                    .map_err(error)?;
            }
        }
        write.commit().map_err(error)?;
    }
    temp.as_file().sync_all().map_err(error)?;
    temp.persist_noclobber(path).map_err(error)?;
    Ok(())
}

/// Save a compact zlib-compressed `.ztil` type library pack with a fast-peekable manifest header.
/// Wire layout: `b"ZTIL"` (4B) | `version: u16 LE` | `flags: u16 LE` | `compression: u8` (`1`=zlib)
/// | `manifest_len: u32 LE` | `manifest_json` | `payload_len: u32 LE` | `compressed_payload`.
pub fn save_ztil(
    path: &Path,
    name: &str,
    target: PackTarget,
    library: &TypeLibrary,
    overwrite: bool,
) -> Result<(), String> {
    if !overwrite && path.exists() {
        return Err(error("The output already exists. Choose a new pack path."));
    }
    let folder = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(folder).map_err(error)?;
    let manifest = ZtilManifest {
        schema_version: SCHEMA_VERSION,
        name: name.to_owned(),
        target,
        type_count: library.definitions.len(),
        prototype_count: library.functions.len(),
        fingerprint_count: library.fingerprints.len(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(error)?;
    if manifest_bytes.len() > ZTIL_MAX_MANIFEST_BYTES {
        return Err(error("Manifest exceeds 64 KiB limit."));
    }
    let payload_raw = serde_json::to_vec(library).map_err(error)?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&payload_raw).map_err(error)?;
    let payload_comp = encoder.finish().map_err(error)?;
    let manifest_len =
        u32::try_from(manifest_bytes.len()).map_err(|_| error("Manifest too large."))?;
    let payload_len = u32::try_from(payload_comp.len()).map_err(|_| error("Payload too large."))?;

    let mut temp = tempfile::NamedTempFile::new_in(folder).map_err(error)?;
    temp.write_all(ZTIL_MAGIC).map_err(error)?;
    temp.write_all(&ZTIL_VERSION.to_le_bytes()).map_err(error)?;
    temp.write_all(&0u16.to_le_bytes()).map_err(error)?;
    temp.write_all(&[1u8]).map_err(error)?;
    temp.write_all(&manifest_len.to_le_bytes()).map_err(error)?;
    temp.write_all(&manifest_bytes).map_err(error)?;
    temp.write_all(&payload_len.to_le_bytes()).map_err(error)?;
    temp.write_all(&payload_comp).map_err(error)?;
    temp.as_file().sync_all().map_err(error)?;
    if overwrite {
        temp.persist(path).map_err(|e| error(e.error))?;
    } else {
        temp.persist_noclobber(path).map_err(|e| error(e.error))?;
    }
    Ok(())
}

/// Fast header-only target peek for `.ztil` (zero decompression) or legacy `redb` packs.
pub fn peek_target(path: &Path) -> Option<PackTarget> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hdr = [0u8; 13];
    if file.read_exact(&mut hdr).is_ok() && &hdr[0..4] == ZTIL_MAGIC {
        let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
        if ver != ZTIL_VERSION {
            return None;
        }
        let manifest_len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
        if manifest_len == 0 || manifest_len > ZTIL_MAX_MANIFEST_BYTES {
            return None;
        }
        let mut manifest_buf = vec![0u8; manifest_len];
        file.read_exact(&mut manifest_buf).ok()?;
        let manifest: ZtilManifest = serde_json::from_slice(&manifest_buf).ok()?;
        return Some(manifest.target);
    }
    drop(file);
    let db = Database::builder()
        .set_cache_size(1024 * 1024)
        .open_read_only(path)
        .ok()?;
    let read = db.begin_read().ok()?;
    let table = read.open_table(MANIFEST).ok()?;
    let value = table.get(()).ok()??;
    let manifest: Manifest = serde_json::from_slice(value.value()).ok()?;
    Some(manifest.target)
}

/// Fast header-only manifest peek for `.ztil` packs.
pub fn peek_ztil_manifest(path: &Path) -> Option<ZtilManifest> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hdr = [0u8; 13];
    file.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != ZTIL_MAGIC {
        return None;
    }
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    if ver != ZTIL_VERSION {
        return None;
    }
    let manifest_len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
    if manifest_len == 0 || manifest_len > ZTIL_MAX_MANIFEST_BYTES {
        return None;
    }
    let mut manifest_buf = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_buf).ok()?;
    serde_json::from_slice(&manifest_buf).ok()
}

fn open_ztil_with_revision(path: &Path, target: &PackTarget) -> Result<(u32, TypeLibrary), String> {
    let mut file = std::fs::File::open(path).map_err(error)?;
    let mut hdr = [0u8; 13];
    file.read_exact(&mut hdr).map_err(error)?;
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    if ver != ZTIL_VERSION {
        return Err(error(format!("Unsupported .ztil version {ver}.")));
    }
    let compression = hdr[8];
    let manifest_len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
    if manifest_len == 0 || manifest_len > ZTIL_MAX_MANIFEST_BYTES {
        return Err(error("Invalid .ztil manifest length."));
    }
    let mut manifest_buf = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_buf).map_err(error)?;
    let manifest: ZtilManifest = serde_json::from_slice(&manifest_buf).map_err(error)?;
    if !(1..=SCHEMA_VERSION).contains(&manifest.schema_version) {
        return Err(error(format!(
            "Unsupported schema revision {}. Supported revisions are 1 through {}.",
            manifest.schema_version, SCHEMA_VERSION
        )));
    }
    if !manifest.target.matches(target) {
        return Err(error(format!(
            "The pack targets {:?}. The current image targets {:?}.",
            manifest.target, target
        )));
    }
    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf).map_err(error)?;
    let payload_len = u32::from_le_bytes(len_buf) as usize;
    if payload_len > ZTIL_MAX_PAYLOAD_BYTES {
        return Err(error("Invalid .ztil payload length."));
    }
    let mut payload_buf = vec![0u8; payload_len];
    file.read_exact(&mut payload_buf).map_err(error)?;
    let raw = match compression {
        0 => payload_buf,
        1 => {
            let mut decoder = ZlibDecoder::new(payload_buf.as_slice());
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take(ZTIL_MAX_PAYLOAD_BYTES as u64 + 1)
                .read_to_end(&mut out)
                .map_err(error)?;
            if out.len() > ZTIL_MAX_PAYLOAD_BYTES {
                return Err(error("Decompressed .ztil payload exceeds limit."));
            }
            out
        }
        other => return Err(error(format!("Unsupported .ztil compression {other}."))),
    };
    let library: TypeLibrary = serde_json::from_slice(&raw).map_err(error)?;
    Ok((manifest.schema_version, library))
}

pub fn open(path: &Path, target: &PackTarget) -> Result<TypeLibrary, String> {
    open_with_revision(path, target).map(|(_, library)| library)
}

pub fn open_with_revision(path: &Path, target: &PackTarget) -> Result<(u32, TypeLibrary), String> {
    if let Ok(mut f) = std::fs::File::open(path) {
        let mut magic = [0u8; 4];
        if f.read_exact(&mut magic).is_ok() && &magic == ZTIL_MAGIC {
            return open_ztil_with_revision(path, target);
        }
    }
    let db = Database::builder()
        .set_cache_size(CACHE_BYTES)
        .open_read_only(path)
        .map_err(error)?;
    let read = db.begin_read().map_err(error)?;
    let table = read.open_table(MANIFEST).map_err(error)?;
    let value = table
        .get(())
        .map_err(error)?
        .ok_or_else(|| error("Missing manifest."))?;
    let manifest: Manifest = serde_json::from_slice(value.value()).map_err(error)?;
    if !(1..=SCHEMA_VERSION).contains(&manifest.schema_version) {
        return Err(error(format!(
            "Unsupported schema revision {}. Supported revisions are 1 through {}.",
            manifest.schema_version, SCHEMA_VERSION,
        )));
    }
    if manifest.target != *target {
        return Err(error(format!(
            "The pack targets {:?}. The current image targets {:?}.",
            manifest.target, target
        )));
    }
    let mut library = TypeLibrary::default();
    for row in read
        .open_table(DEFINITIONS)
        .map_err(error)?
        .iter()
        .map_err(error)?
    {
        let (name, value) = row.map_err(error)?;
        library.definitions.insert(
            name.value().to_owned(),
            serde_json::from_slice(value.value()).map_err(error)?,
        );
    }
    for row in read
        .open_table(PROTOTYPES)
        .map_err(error)?
        .iter()
        .map_err(error)?
    {
        let (name, value) = row.map_err(error)?;
        library.functions.insert(
            name.value().to_owned(),
            serde_json::from_slice(value.value()).map_err(error)?,
        );
    }
    if manifest.schema_version >= 2 {
        for row in read
            .open_table(FINGERPRINTS)
            .map_err(error)?
            .iter()
            .map_err(error)?
        {
            let (key, value) = row.map_err(error)?;
            let digest = key.value();
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(error("Invalid function fingerprint digest."));
            }
            let prototype: crate::FingerprintedPrototype =
                serde_json::from_slice(value.value()).map_err(error)?;
            if prototype.normalized.as_ref().is_some_and(|entry| {
                entry.digest.len() != 64
                    || !entry.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            }) {
                return Err(error("Invalid normalized function fingerprint digest."));
            }
            library.fingerprints.insert(digest.to_owned(), prototype);
        }
    }
    Ok((manifest.schema_version, library))
}

/// Repeatedly loading the same declarations is harmless. A conflicting entry aborts the merge.
pub fn merge(library: &mut TypeLibrary, incoming: TypeLibrary) -> Result<usize, String> {
    for (name, ty) in &incoming.definitions {
        if library
            .definitions
            .get(name)
            .is_some_and(|current| current != ty)
        {
            return Err(error(format!(
                "Type {name:?} has a different definition in this session."
            )));
        }
    }
    for (name, signature) in &incoming.functions {
        if library
            .functions
            .get(name)
            .is_some_and(|current| current != signature)
        {
            return Err(error(format!(
                "Function {name:?} has a different prototype in this session."
            )));
        }
    }
    for (digest, prototype) in &incoming.fingerprints {
        if library.fingerprints.get(digest).is_some_and(|current| {
            current.prefix != prototype.prefix
                || current.signature != prototype.signature
                || current
                    .normalized
                    .as_ref()
                    .zip(prototype.normalized.as_ref())
                    .is_some_and(|(current, incoming)| current != incoming)
        }) {
            return Err(error(format!(
                "Function fingerprint {digest} has a different prototype."
            )));
        }
    }
    let count = library.definitions.len() + library.functions.len() + library.fingerprints.len();
    library.definitions.extend(incoming.definitions);
    library.functions.extend(incoming.functions);
    for (digest, prototype) in incoming.fingerprints {
        if let Some(existing) = library.fingerprints.get_mut(&digest) {
            if existing.normalized.is_none() {
                existing.normalized = prototype.normalized;
            }
        } else {
            library.fingerprints.insert(digest, prototype);
        }
    }
    Ok(library.definitions.len() + library.functions.len() + library.fingerprints.len() - count)
}

/// Merge overlapping auto-discovered packs without aborting on duplicate declarations.
/// Existing definitions/prototypes in `library` take precedence.
pub fn merge_permissive(library: &mut TypeLibrary, incoming: TypeLibrary) -> usize {
    let before = library.definitions.len() + library.functions.len() + library.fingerprints.len();
    for (name, ty) in incoming.definitions {
        library.definitions.entry(name).or_insert(ty);
    }
    for (name, sig) in incoming.functions {
        library.functions.entry(name).or_insert(sig);
    }
    for (digest, proto) in incoming.fingerprints {
        library.fingerprints.entry(digest).or_insert(proto);
    }
    let after = library.definitions.len() + library.functions.len() + library.fingerprints.len();
    after.saturating_sub(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> PackTarget {
        PackTarget::from_layout(&Layout::new(
            "Mach-O",
            Architecture::Arm64,
            Endian::Little,
            64,
        ))
    }

    #[test]
    fn reopens_a_pack_and_rejects_an_unrecognized_revision() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("decls.zeustypes");
        let mut library = TypeLibrary::default();
        library
            .load_c_header(
                "struct Parcel { uint32_t count; }; uint32_t read_count(struct Parcel *p);",
            )
            .unwrap();
        library.fingerprints.insert(
            "a".repeat(64),
            crate::FingerprintedPrototype {
                prefix: [0x35; 12],
                source_symbol: "_read_count".into(),
                signature: library.functions["read_count"].clone(),
                normalized: None,
            },
        );
        let target = target();
        save(&path, target.clone(), &library).unwrap();
        assert!(save(&path, target.clone(), &library).is_err());
        let loaded = open(&path, &target).unwrap();
        assert_eq!(loaded.definitions, library.definitions);
        assert_eq!(loaded.functions, library.functions);
        assert_eq!(loaded.fingerprints, library.fingerprints);

        let other = PackTarget {
            endian: Endian::Big,
            ..target.clone()
        };
        assert!(
            open(&path, &other)
                .unwrap_err()
                .contains("current image targets")
        );
        {
            let db = Database::open(&path).unwrap();
            let write = db.begin_write().unwrap();
            let manifest = serde_json::to_vec(&Manifest {
                schema_version: 1,
                target: target.clone(),
            })
            .unwrap();
            write
                .open_table(MANIFEST)
                .unwrap()
                .insert((), manifest.as_slice())
                .unwrap();
            write.delete_table(FINGERPRINTS).unwrap();
            write.commit().unwrap();
        }
        let (revision, legacy) = open_with_revision(&path, &target).unwrap();
        assert_eq!(revision, 1);
        assert_eq!(legacy.functions, library.functions);
        assert!(legacy.fingerprints.is_empty());
        {
            let db = Database::open(&path).unwrap();
            let write = db.begin_write().unwrap();
            let manifest = serde_json::to_vec(&Manifest {
                schema_version: SCHEMA_VERSION + 1,
                target: target.clone(),
            })
            .unwrap();
            write
                .open_table(MANIFEST)
                .unwrap()
                .insert((), manifest.as_slice())
                .unwrap();
            write.commit().unwrap();
        }
        assert!(
            open(&path, &target)
                .unwrap_err()
                .contains("Unsupported schema revision")
        );
    }

    #[test]
    fn merge_leaves_the_library_intact_if_a_prototype_conflicts() {
        let mut local = TypeLibrary::default();
        local
            .load_c_header("uint32_t read_count(void *p);")
            .unwrap();
        let mut incoming = TypeLibrary::default();
        incoming
            .load_c_header("struct Parcel { uint32_t count; }; uint64_t read_count(void *p);")
            .unwrap();
        assert!(merge(&mut local, incoming).is_err());
        assert!(local.definitions.is_empty());
        let same = local.clone();
        assert_eq!(merge(&mut local, same).unwrap(), 0);
    }

    #[test]
    fn ztil_round_trip_peek_target_and_permissive_merge() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("posix.ztil");
        let mut lib = TypeLibrary::default();
        lib.load_c_header("struct timespec { int64_t tv_sec; int64_t tv_nsec; }; int nanosleep(const struct timespec *req, struct timespec *rem);").unwrap();
        let tgt = PackTarget {
            architecture: Architecture::X86_64,
            endian: Endian::Little,
            bits: 64,
            format: "*".into(),
            convention: CallingConvention::Unknown,
        };
        save_ztil(&path, "posix-x86_64", tgt.clone(), &lib, true).unwrap();
        let peeked = peek_target(&path).expect("peek target");
        assert_eq!(peeked, tgt);
        let elf_tgt = PackTarget::from_layout(&Layout::new(
            "ELF",
            Architecture::X86_64,
            Endian::Little,
            64,
        ));
        let arm_tgt =
            PackTarget::from_layout(&Layout::new("ELF", Architecture::Arm64, Endian::Little, 64));
        assert!(peeked.matches(&elf_tgt));
        assert!(!peeked.matches(&arm_tgt));
        let (rev, loaded) = open_with_revision(&path, &elf_tgt).unwrap();
        assert_eq!(rev, SCHEMA_VERSION);
        assert_eq!(loaded.definitions, lib.definitions);
        assert_eq!(loaded.functions, lib.functions);

        let mut dst = TypeLibrary::default();
        dst.load_c_header("int nanosleep(void *a);").unwrap();
        let added = merge_permissive(&mut dst, loaded);
        assert_eq!(added, 1); // timespec added, conflicting nanosleep skipped cleanly
        assert!(dst.definitions.contains_key("timespec"));
    }
}
