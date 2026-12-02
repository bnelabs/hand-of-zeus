use crate::{
    arch::RawOptions,
    mapping::{Mapping, MemoryBank},
    patch::{Patch, PatchLayer},
    project::{Annotation, Project, Sample},
};
use redb::{
    Builder, ConcurrencyMode, Database, Durability, ReadableDatabase, ReadableTable,
    TableDefinition,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const SCHEMA_VERSION: u32 = 2;

fn default_mapping_revision() -> u64 {
    1
}

const META: TableDefinition<&str, &str> = TableDefinition::new("meta");
const ANNOTATIONS: TableDefinition<u64, &str> = TableDefinition::new("annotations");
const PATCHES: TableDefinition<u64, &str> = TableDefinition::new("patches");
const TYPES: TableDefinition<&str, &str> = TableDefinition::new("types");
const KV: TableDefinition<&str, &str> = TableDefinition::new("kv");
const ZSLA_CACHE: TableDefinition<&str, &[u8]> = TableDefinition::new("zsla_cache");
const ECU_FLASH: TableDefinition<u32, &[u8]> = TableDefinition::new("ecu_flash_v1");
const CODE_BODIES: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("code_bodies");

mod dsc_index;
mod index;
mod ttd_store;
pub use dsc_index::{
    DSC_INDEX_SCHEMA_VERSION, DscCrossIndex, DscCrossIndexWriter, DscEdgeDir, DscEdgeKind,
    DscEdgeRow, DscIndexEdge, DscIndexMeta, DscIndexedImage, DscProtocolQueryResult,
    DscSelectorEntry, DscSelectorQueryResult, DscSelectorRole, DscSelectorRow, DscSymbolMatch,
    DscSymbolQueryResult, DscSymbolRole, DscSymbolRow,
};
pub use index::{IndexCounts, IndexEntry, IndexKind, IndexMetadata, IndexReference, ProjectIndex};
pub use ttd_store::{
    DEFAULT_TTD_CHECKPOINT_INTERVAL, DEFAULT_TTD_CHUNK_SIZE, StreamingCheckpoint, StreamingMemRead,
    StreamingMemWrite, StreamingMemWriteIndexHit, StreamingTtdMeta, StreamingTtdStep,
    StreamingTtdStore, StreamingTtdWriter, TTD_STORE_SCHEMA_VERSION,
};

fn project_builder() -> Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(16 * 1024 * 1024);
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    builder.set_concurrency_mode(ConcurrencyMode::SingleWriter);
    builder
}

/// A session-local store for derived code bodies keyed by virtual bounds.
pub struct CodeIndex {
    db: Database,
    #[cfg(not(unix))]
    _file: tempfile::NamedTempFile,
}

impl CodeIndex {
    pub fn temporary() -> Result<Self, String> {
        let file = tempfile::NamedTempFile::new().map_err(|error| error.to_string())?;
        let db = Database::builder()
            .set_cache_size(8 * 1024 * 1024)
            .create(file.path())
            .map_err(|error| error.to_string())?;
        #[cfg(unix)]
        file.close().map_err(|error| error.to_string())?;
        let index = Self {
            db,
            #[cfg(not(unix))]
            _file: file,
        };
        let write = index.db.begin_write().map_err(|error| error.to_string())?;
        write
            .open_table(CODE_BODIES)
            .map_err(|error| error.to_string())?;
        write.commit().map_err(|error| error.to_string())?;
        Ok(index)
    }

    pub fn read_body(&self, start: u64, limit: u64) -> Result<Option<Vec<u8>>, String> {
        let read = self.db.begin_read().map_err(|error| error.to_string())?;
        let table = read
            .open_table(CODE_BODIES)
            .map_err(|error| error.to_string())?;
        Ok(table
            .get((start, limit))
            .map_err(|error| error.to_string())?
            .map(|body| body.value().to_vec()))
    }

    pub fn write_body(&self, start: u64, limit: u64, body: &[u8]) -> Result<(), String> {
        let mut write = self.db.begin_write().map_err(|error| error.to_string())?;
        write
            .set_durability(Durability::None)
            .map_err(|error| error.to_string())?;
        write
            .open_table(CODE_BODIES)
            .map_err(|error| error.to_string())?
            .insert((start, limit), body)
            .map_err(|error| error.to_string())?;
        write.commit().map_err(|error| error.to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectMeta {
    pub schema_version: u32,
    pub binary: Option<PathBuf>,
    pub sample: Option<Sample>,
    pub sha256: String,
    pub slice: usize,
    pub raw: Option<RawOptions>,
    pub firmware: Option<Mapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banks: Vec<MemoryBank>,
    pub address: u64,
    #[serde(default = "default_mapping_revision")]
    pub mapping_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_version: Option<u32>,
}

/// Pure-Rust transactional project database (`.zeusdb`) backed by `redb`.
pub struct ZeusDb {
    db: Database,
}

impl ZeusDb {
    pub fn create(path: &Path) -> Result<Self, String> {
        let db = project_builder()
            .create(path)
            .map_err(|error| format!("Could not create .zeusdb database. {error}"))?;
        let instance = Self { db };
        instance.ensure_tables()?;
        Ok(instance)
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        let db = project_builder()
            .open(path)
            .map_err(|error| format!("Could not open .zeusdb database. {error}"))?;
        Ok(Self { db })
    }

    pub fn open_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let instance = Self::open(path)?;
            instance.ensure_tables()?;
            Ok(instance)
        } else {
            Self::create(path)
        }
    }

    fn ensure_tables(&self) -> Result<(), String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not start database transaction. {error}"))?;
        {
            write
                .open_table(META)
                .map_err(|error| format!("Could not initialize meta table. {error}"))?;
            write
                .open_table(ANNOTATIONS)
                .map_err(|error| format!("Could not initialize annotations table. {error}"))?;
            write
                .open_table(PATCHES)
                .map_err(|error| format!("Could not initialize patches table. {error}"))?;
            write
                .open_table(TYPES)
                .map_err(|error| format!("Could not initialize types table. {error}"))?;
            write
                .open_table(KV)
                .map_err(|error| format!("Could not initialize kv table. {error}"))?;
            write
                .open_table(ZSLA_CACHE)
                .map_err(|error| format!("Could not initialize zsla_cache table. {error}"))?;
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit database schema. {error}"))
    }

    pub fn write_meta(&self, meta: &ProjectMeta) -> Result<(), String> {
        let encoded = serde_json::to_string(meta).map_err(|error| error.to_string())?;
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(META)
                .map_err(|error| format!("Could not open meta table. {error}"))?;
            table
                .insert("project", encoded.as_str())
                .map_err(|error| format!("Could not write project metadata. {error}"))?;
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit metadata. {error}"))
    }

    pub fn read_meta(&self) -> Result<ProjectMeta, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = read
            .open_table(META)
            .map_err(|error| format!("Could not open meta table. {error}"))?;
        let raw = table
            .get("project")
            .map_err(|error| format!("Could not read project metadata. {error}"))?
            .ok_or("Database is missing project metadata.")?;
        let meta: ProjectMeta = serde_json::from_str(raw.value())
            .map_err(|error| format!("Corrupt project metadata. {error}"))?;
        if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&meta.schema_version) {
            return Err(format!(
                "Database schema version {} is unsupported.",
                meta.schema_version
            ));
        }
        Ok(meta)
    }

    pub fn set_annotation(
        &self,
        address: u64,
        annotation: Option<&Annotation>,
    ) -> Result<(), String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(ANNOTATIONS)
                .map_err(|error| format!("Could not open annotations table. {error}"))?;
            match annotation.filter(|item| !item.is_empty()) {
                Some(item) => {
                    let encoded = serde_json::to_string(item).map_err(|error| error.to_string())?;
                    table
                        .insert(address, encoded.as_str())
                        .map_err(|error| format!("Could not save annotation. {error}"))?;
                }
                None => {
                    table
                        .remove(address)
                        .map_err(|error| format!("Could not delete annotation. {error}"))?;
                }
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit annotation. {error}"))
    }

    pub fn all_annotations(&self) -> Result<BTreeMap<u64, Annotation>, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = read
            .open_table(ANNOTATIONS)
            .map_err(|error| format!("Could not open annotations table. {error}"))?;
        let mut out = BTreeMap::new();
        for entry in table
            .iter()
            .map_err(|error| format!("Could not iterate annotations. {error}"))?
        {
            let (key, value) =
                entry.map_err(|error| format!("Could not read annotation entry. {error}"))?;
            let parsed: Annotation = serde_json::from_str(value.value())
                .map_err(|error| format!("Corrupt annotation entry. {error}"))?;
            if !parsed.is_empty() {
                out.insert(key.value(), parsed);
            }
        }
        Ok(out)
    }

    pub fn save_patches(&self, layer: &PatchLayer) -> Result<(), String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(PATCHES)
                .map_err(|error| format!("Could not open patches table. {error}"))?;
            let existing: Vec<u64> = table
                .iter()
                .map_err(|error| format!("Could not list patches. {error}"))?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for id in existing {
                table
                    .remove(id)
                    .map_err(|error| format!("Could not clear old patch. {error}"))?;
            }
            for patch in layer.patches() {
                let encoded = serde_json::to_string(patch).map_err(|error| error.to_string())?;
                table
                    .insert(patch.id, encoded.as_str())
                    .map_err(|error| format!("Could not write patch. {error}"))?;
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit patches. {error}"))
    }

    pub fn load_patches(&self) -> Result<PatchLayer, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = read
            .open_table(PATCHES)
            .map_err(|error| format!("Could not open patches table. {error}"))?;
        let mut layer = PatchLayer::new();
        for entry in table
            .iter()
            .map_err(|error| format!("Could not iterate patches. {error}"))?
        {
            let (_, value) =
                entry.map_err(|error| format!("Could not read patch entry. {error}"))?;
            let patch: Patch = serde_json::from_str(value.value())
                .map_err(|error| format!("Corrupt patch entry. {error}"))?;
            layer.insert_existing(patch);
        }
        Ok(layer)
    }

    pub fn set_type_def(&self, name: &str, json_def: Option<&str>) -> Result<(), String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(TYPES)
                .map_err(|error| format!("Could not open types table. {error}"))?;
            match json_def {
                Some(def) => {
                    table
                        .insert(name, def)
                        .map_err(|error| format!("Could not save type definition. {error}"))?;
                }
                None => {
                    table
                        .remove(name)
                        .map_err(|error| format!("Could not remove type definition. {error}"))?;
                }
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit type definition. {error}"))
    }

    pub fn all_type_defs(&self) -> Result<BTreeMap<String, String>, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = read
            .open_table(TYPES)
            .map_err(|error| format!("Could not open types table. {error}"))?;
        let mut out = BTreeMap::new();
        for entry in table
            .iter()
            .map_err(|error| format!("Could not iterate types. {error}"))?
        {
            let (k, v) = entry.map_err(|error| format!("Could not read type entry. {error}"))?;
            out.insert(k.value().to_owned(), v.value().to_owned());
        }
        Ok(out)
    }

    pub fn set_kv(&self, key: &str, value: Option<&str>) -> Result<(), String> {
        self.write_kv(key, value, None).map(|_| ())
    }

    pub fn compare_exchange_kv(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, String> {
        self.write_kv(key, Some(value), Some(expected))
    }

    fn write_kv(
        &self,
        key: &str,
        value: Option<&str>,
        expected: Option<Option<&str>>,
    ) -> Result<bool, String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(KV)
                .map_err(|error| format!("Could not open kv table. {error}"))?;
            if let Some(expected) = expected {
                let present = table
                    .get(key)
                    .map_err(|error| format!("Could not read kv entry. {error}"))?;
                if present.as_ref().map(|entry| entry.value()) != expected {
                    return Ok(false);
                }
            }
            match value {
                Some(val) => {
                    table
                        .insert(key, val)
                        .map_err(|error| format!("Could not write kv entry. {error}"))?;
                }
                None => {
                    table
                        .remove(key)
                        .map_err(|error| format!("Could not remove kv entry. {error}"))?;
                }
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit kv entry. {error}"))?;
        Ok(true)
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>, String> {
        Self::read_kv(&self.db, key)
    }

    pub fn read_saved_kv(path: &Path, key: &str) -> Result<Option<String>, String> {
        let db = project_builder()
            .open_read_only(path)
            .map_err(|error| format!("Could not open the project for reading. {error}"))?;
        Self::read_kv(&db, key)
    }

    fn read_kv(db: &impl ReadableDatabase, key: &str) -> Result<Option<String>, String> {
        let read = db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = read
            .open_table(KV)
            .map_err(|error| format!("Could not open kv table. {error}"))?;
        Ok(table
            .get(key)
            .map_err(|error| format!("Could not read kv entry. {error}"))?
            .map(|v| v.value().to_owned()))
    }

    pub fn write_ecu_flash(&self, image_id: u32, bytes: &[u8]) -> Result<(), String> {
        let write = self.db.begin_write().map_err(|e| e.to_string())?;
        write
            .open_table(ECU_FLASH)
            .map_err(|e| e.to_string())?
            .insert(image_id, bytes)
            .map_err(|e| e.to_string())?;
        write.commit().map_err(|e| e.to_string())
    }

    pub fn read_ecu_flash(&self, image_id: u32) -> Result<crate::ByteSource, String> {
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read.open_table(ECU_FLASH).map_err(|e| e.to_string())?;
        let bytes = table
            .get(image_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Missing ECU flash bytes for image {image_id}."))?;
        Ok(crate::ByteSource::from(std::sync::Arc::<[u8]>::from(
            bytes.value(),
        )))
    }

    pub fn set_zsla_blob(&self, key: &str, blob: Option<&[u8]>) -> Result<(), String> {
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin write transaction. {error}"))?;
        {
            let mut table = write
                .open_table(ZSLA_CACHE)
                .map_err(|error| format!("Could not open zsla_cache table. {error}"))?;
            match blob {
                Some(bytes) => {
                    table
                        .insert(key, bytes)
                        .map_err(|error| format!("Could not store .zsla cache entry. {error}"))?;
                }
                None => {
                    table
                        .remove(key)
                        .map_err(|error| format!("Could not remove .zsla cache entry. {error}"))?;
                }
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit .zsla cache entry. {error}"))
    }

    pub fn get_zsla_blob(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = match read.open_table(ZSLA_CACHE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(format!("Could not open zsla_cache table. {error}")),
        };
        Ok(table
            .get(key)
            .map_err(|error| format!("Could not read .zsla cache entry. {error}"))?
            .map(|v| v.value().to_vec()))
    }

    pub fn list_zsla_keys(&self) -> Result<Vec<String>, String> {
        let read = self
            .db
            .begin_read()
            .map_err(|error| format!("Could not begin read transaction. {error}"))?;
        let table = match read.open_table(ZSLA_CACHE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(format!("Could not open zsla_cache table. {error}")),
        };
        let mut keys = Vec::new();
        for entry in table
            .iter()
            .map_err(|error| format!("Could not iterate zsla_cache table. {error}"))?
        {
            let (k, _) =
                entry.map_err(|error| format!("Could not read zsla_cache key. {error}"))?;
            keys.push(k.value().to_owned());
        }
        Ok(keys)
    }

    /// Atomically import a legacy `.zeus.json` Project into `.zeusdb`.
    pub fn import_project(&self, project: &Project) -> Result<(), String> {
        let meta = ProjectMeta {
            schema_version: SCHEMA_VERSION,
            binary: project.binary.clone(),
            sample: project.sample,
            sha256: project.sha256.clone(),
            slice: project.slice,
            raw: project.raw,
            firmware: project.firmware,
            banks: project.banks.clone(),
            address: project.address,
            mapping_revision: 1,
            project_version: Some(project.version),
        };
        let encoded_meta = serde_json::to_string(&meta).map_err(|error| error.to_string())?;
        let write = self
            .db
            .begin_write()
            .map_err(|error| format!("Could not begin import transaction. {error}"))?;
        {
            let mut meta_table = write
                .open_table(META)
                .map_err(|error| format!("Could not open meta table. {error}"))?;
            meta_table
                .insert("project", encoded_meta.as_str())
                .map_err(|error| format!("Could not store metadata. {error}"))?;

            let mut ann_table = write
                .open_table(ANNOTATIONS)
                .map_err(|error| format!("Could not open annotations table. {error}"))?;
            let old_keys: Vec<u64> = ann_table
                .iter()
                .map_err(|error| format!("Could not list annotations. {error}"))?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for key in old_keys {
                ann_table
                    .remove(key)
                    .map_err(|error| format!("Could not clear old annotation. {error}"))?;
            }
            for (&address, annotation) in &project.annotations {
                if !annotation.is_empty() {
                    let encoded =
                        serde_json::to_string(annotation).map_err(|error| error.to_string())?;
                    ann_table
                        .insert(address, encoded.as_str())
                        .map_err(|error| format!("Could not store annotation. {error}"))?;
                }
            }
        }
        write
            .commit()
            .map_err(|error| format!("Could not commit project import. {error}"))
    }

    /// Export a `.zeusdb` database as a portable `.zeus.json`-compatible `Project`.
    pub fn export_project(&self, db_path: Option<&Path>) -> Result<Project, String> {
        let mut meta = self.read_meta()?;
        if let (Some(path), Some(binary)) = (db_path, &mut meta.binary)
            && binary.is_relative()
        {
            *binary = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&binary);
        }
        let annotations = self.all_annotations()?;
        Ok(Project {
            version: meta.project_version.unwrap_or(1),
            binary: meta.binary,
            sample: meta.sample,
            sha256: meta.sha256,
            slice: meta.slice,
            raw: meta.raw,
            firmware: meta.firmware,
            banks: meta.banks,
            address: meta.address,
            annotations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeusdb_persists_projects_patches_types_and_kv_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sample.zeusdb");
        let project = Project {
            version: 1,
            binary: None,
            sample: Some(Sample::Executable),
            sha256: "abc123".into(),
            slice: 0,
            raw: None,
            firmware: None,
            banks: Vec::new(),
            address: 0x100000498,
            annotations: BTreeMap::from([(
                0x100000498,
                Annotation {
                    label: "summarize".into(),
                    note: "Verified in redb".into(),
                    bookmarked: true,
                },
            )]),
        };

        let db = ZeusDb::create(&db_path).unwrap();
        db.import_project(&project).unwrap();
        let mut patches = PatchLayer::new();
        patches
            .record(
                &[0x00, 0x01, 0x02, 0x03],
                1,
                Some(0x1001),
                vec![0x90],
                "nop",
            )
            .unwrap();
        db.save_patches(&patches).unwrap();
        db.set_type_def("PacketHeader", Some(r#"{"kind":"struct"}"#))
            .unwrap();
        db.set_kv("yara.last_scan", Some("0 matches")).unwrap();
        drop(db);

        let reopened = ZeusDb::open(&db_path).unwrap();
        assert_eq!(reopened.export_project(None).unwrap(), project);
        assert_eq!(reopened.load_patches().unwrap(), patches);
        assert_eq!(
            reopened
                .all_type_defs()
                .unwrap()
                .get("PacketHeader")
                .map(String::as_str),
            Some(r#"{"kind":"struct"}"#)
        );
        assert_eq!(
            reopened.get_kv("yara.last_scan").unwrap().as_deref(),
            Some("0 matches")
        );
    }

    #[test]
    fn mixed_version_zeusdb_reopens_v1_v2_and_rejects_unsupported() {
        let dir = tempfile::tempdir().unwrap();

        let v1_path = dir.path().join("legacy_v1.zeusdb");
        let db1 = ZeusDb::create(&v1_path).unwrap();
        let legacy_meta_json = serde_json::json!({
            "schema_version": 1,
            "binary": null,
            "sample": "executable",
            "sha256": "deadbeef",
            "slice": 0,
            "raw": null,
            "firmware": null,
            "banks": [],
            "address": 4096
        })
        .to_string();
        let write = db1.db.begin_write().unwrap();
        {
            let mut table = write.open_table(META).unwrap();
            table.insert("project", legacy_meta_json.as_str()).unwrap();
        }
        write.commit().unwrap();
        drop(db1);

        let reopened_v1 = ZeusDb::open(&v1_path).unwrap();
        let meta_v1 = reopened_v1.read_meta().unwrap();
        assert_eq!(meta_v1.schema_version, 1);
        assert_eq!(meta_v1.mapping_revision, 1);
        assert_eq!(reopened_v1.export_project(None).unwrap().version, 1);

        let v2_path = dir.path().join("modern_v2.zeusdb");
        let db2 = ZeusDb::create(&v2_path).unwrap();
        let project_v2 = Project {
            version: 2,
            binary: None,
            sample: Some(Sample::Executable),
            sha256: "cafebabe".into(),
            slice: 0,
            raw: None,
            firmware: None,
            banks: Vec::new(),
            address: 0x2000,
            annotations: BTreeMap::new(),
        };
        db2.import_project(&project_v2).unwrap();
        drop(db2);

        let reopened_v2 = ZeusDb::open(&v2_path).unwrap();
        let meta_v2 = reopened_v2.read_meta().unwrap();
        assert_eq!(meta_v2.schema_version, SCHEMA_VERSION);
        assert_eq!(reopened_v2.export_project(None).unwrap().version, 2);

        let bad_path = dir.path().join("future_v99.zeusdb");
        let db_bad = ZeusDb::create(&bad_path).unwrap();
        let future_meta_json = serde_json::json!({
            "schema_version": 99,
            "binary": null,
            "sample": "executable",
            "sha256": "deadbeef",
            "slice": 0,
            "raw": null,
            "firmware": null,
            "banks": [],
            "address": 4096
        })
        .to_string();
        let write = db_bad.db.begin_write().unwrap();
        {
            let mut table = write.open_table(META).unwrap();
            table.insert("project", future_meta_json.as_str()).unwrap();
        }
        write.commit().unwrap();
        drop(db_bad);

        let err = ZeusDb::open(&bad_path).unwrap().read_meta().unwrap_err();
        assert!(err.contains("99") && err.contains("unsupported"), "{err}");
    }
}
