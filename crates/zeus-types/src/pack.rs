//! Versioned local storage for explicitly declared types and function prototypes.

use crate::{CallingConvention, TypeLibrary, default_convention};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeus_core::arch::{Architecture, Endian, Layout};

pub const SCHEMA_VERSION: u32 = 3;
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

pub fn open(path: &Path, target: &PackTarget) -> Result<TypeLibrary, String> {
    open_with_revision(path, target).map(|(_, library)| library)
}

pub fn open_with_revision(path: &Path, target: &PackTarget) -> Result<(u32, TypeLibrary), String> {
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
}
