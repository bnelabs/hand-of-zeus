use super::bin_codec::{BinReader, BinWriter};
use super::{ZeusDb, project_builder};
use crate::project::Project;
use redb::{
    CompactionMode, Database, Durability, ReadOnlyDatabase, ReadableDatabase, ReadableTable,
    TableDefinition, TableError,
};
use serde::{Deserialize, Serialize};
use std::{ops::RangeInclusive, path::Path};

const HEADER: TableDefinition<(), &[u8]> = TableDefinition::new("analysis_header_v1");
const ROWS: TableDefinition<(u8, u64, u64), &[u8]> = TableDefinition::new("analysis_rows_v1");
const INCOMING: TableDefinition<(u64, u64, u8), ()> = TableDefinition::new("analysis_incoming_v1");
const OUTGOING: TableDefinition<(u64, u64, u8), ()> = TableDefinition::new("analysis_outgoing_v1");

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum IndexKind {
    Function,
    Instruction,
    Block,
    String,
    Type,
}

pub struct IndexEntry {
    pub kind: IndexKind,
    pub address: u64,
    pub ordinal: u64,
    pub data: Vec<u8>,
}

pub type IndexReference = (u64, u64, u8);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndexCounts {
    pub functions: u64,
    pub capped_functions: u64,
    pub undecoded_functions: u64,
    pub instructions: u64,
    pub blocks: u64,
    pub references: u64,
    pub strings: u64,
    pub types: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexMetadata {
    pub identity: String,
    pub counts: IndexCounts,
}

pub struct IndexBulkTx<'txn> {
    rows: redb::Table<'txn, (u8, u64, u64), &'static [u8]>,
    outgoing: redb::Table<'txn, (u64, u64, u8), ()>,
    incoming: redb::Table<'txn, (u64, u64, u8), ()>,
}

impl IndexBulkTx<'_> {
    pub fn append_sorted(
        &mut self,
        entries: &mut [IndexEntry],
        references: &mut [IndexReference],
    ) -> Result<(u64, u64, u64), String> {
        entries.sort_unstable_by_key(|e| (e.kind as u8, e.address, e.ordinal));
        references.sort_unstable();
        let (mut instructions, mut strings, mut added_references) = (0, 0, 0);
        let mut prev_key: Option<(u8, u64, u64)> = None;
        for entry in entries.iter() {
            let key = (entry.kind as u8, entry.address, entry.ordinal);
            if prev_key == Some(key) {
                continue;
            }
            prev_key = Some(key);
            if self
                .rows
                .insert(key, entry.data.as_slice())
                .map_err(describe)?
                .is_none()
            {
                instructions += u64::from(matches!(entry.kind, IndexKind::Instruction));
                strings += u64::from(matches!(entry.kind, IndexKind::String));
            }
        }
        let mut prev_ref: Option<IndexReference> = None;
        let mut incoming_refs = Vec::with_capacity(references.len());
        for &(from, to, kind) in references.iter() {
            let r = (from, to, kind);
            if prev_ref == Some(r) {
                continue;
            }
            prev_ref = Some(r);
            if self.outgoing.insert(r, ()).map_err(describe)?.is_none() {
                incoming_refs.push((to, from, kind));
                added_references += 1;
            }
        }
        incoming_refs.sort_unstable();
        for inc in incoming_refs {
            self.incoming.insert(inc, ()).map_err(describe)?;
        }
        Ok((instructions, strings, added_references))
    }
}

/// A published index is immutable. Project annotations and settings are written separately.
pub struct ProjectIndex {
    db: ReadOnlyDatabase,
    pub metadata: IndexMetadata,
}

fn describe(error: impl std::fmt::Display) -> String {
    format!("Analysis index error. {error}")
}

const HEADER_MAGIC: [u8; 4] = *b"ZIDX";
const HEADER_BINARY_VERSION: u16 = 2;

fn pack_metadata(meta: &IndexMetadata) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 + meta.identity.len());
    w.write_magic(HEADER_MAGIC, HEADER_BINARY_VERSION);
    w.write_str(&meta.identity);
    w.write_varu64(meta.counts.functions);
    w.write_varu64(meta.counts.capped_functions);
    w.write_varu64(meta.counts.undecoded_functions);
    w.write_varu64(meta.counts.instructions);
    w.write_varu64(meta.counts.blocks);
    w.write_varu64(meta.counts.references);
    w.write_varu64(meta.counts.strings);
    w.write_varu64(meta.counts.types);
    w.into_vec()
}

fn unpack_metadata(bytes: &[u8]) -> Result<IndexMetadata, String> {
    if bytes.starts_with(&HEADER_MAGIC) {
        let mut r = BinReader::new(bytes);
        let version = r.read_magic(HEADER_MAGIC)?;
        if version != HEADER_BINARY_VERSION {
            return Err(format!("Unsupported index header version {version}."));
        }
        let identity = r.read_str()?.to_owned();
        let counts = IndexCounts {
            functions: r.read_varu64()?,
            capped_functions: r.read_varu64()?,
            undecoded_functions: r.read_varu64()?,
            instructions: r.read_varu64()?,
            blocks: r.read_varu64()?,
            references: r.read_varu64()?,
            strings: r.read_varu64()?,
            types: r.read_varu64()?,
        };
        return Ok(IndexMetadata { identity, counts });
    }
    serde_json::from_slice(bytes).map_err(|e| format!("Invalid project index header: {e}"))
}

impl ProjectIndex {
    pub fn open(path: &Path, identity: &str) -> Result<Option<Self>, String> {
        let db = project_builder().open_read_only(path).map_err(describe)?;
        let metadata: IndexMetadata = {
            let read = db.begin_read().map_err(describe)?;
            let table = match read.open_table(HEADER) {
                Ok(table) => table,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(error) => return Err(describe(error)),
            };
            let Some(value) = table.get(()).map_err(describe)? else {
                return Ok(None);
            };
            unpack_metadata(value.value()).map_err(describe)?
        };
        Ok((metadata.identity == identity).then_some(Self { db, metadata }))
    }

    /// Visit address-ordered rows; return false from the visitor to stop paging.
    pub fn scan(
        &self,
        kind: IndexKind,
        range: RangeInclusive<u64>,
        mut visitor: impl FnMut(u64, &[u8]) -> Result<bool, String>,
    ) -> Result<(), String> {
        let read = self.db.begin_read().map_err(describe)?;
        let table = read.open_table(ROWS).map_err(describe)?;
        let kind = kind as u8;
        for row in table
            .range((kind, *range.start(), 0)..=(kind, *range.end(), u64::MAX))
            .map_err(describe)?
        {
            let (key, value) = row.map_err(describe)?;
            if !visitor(key.value().1, value.value())? {
                break;
            }
        }
        Ok(())
    }

    pub fn references(
        &self,
        incoming: bool,
        range: RangeInclusive<u64>,
        mut visitor: impl FnMut(IndexReference) -> bool,
    ) -> Result<(), String> {
        let read = self.db.begin_read().map_err(describe)?;
        let table = read
            .open_table(if incoming { INCOMING } else { OUTGOING })
            .map_err(describe)?;
        for row in table
            .range((*range.start(), 0, 0)..=(*range.end(), u64::MAX, u8::MAX))
            .map_err(describe)?
        {
            let (key, _) = row.map_err(describe)?;
            let (a, b, kind) = key.value();
            if !visitor(if incoming { (b, a, kind) } else { (a, b, kind) }) {
                break;
            }
        }
        Ok(())
    }
}

impl ZeusDb {
    /// Publish only a complete project and never replace an existing destination.
    pub fn build_indexed<T>(
        path: &Path,
        project: &Project,
        build: impl FnOnce(&Self) -> Result<(IndexMetadata, T), String>,
    ) -> Result<T, String> {
        if path.exists() {
            return Err(
                "The index output already exists. Choose a new .zeusdb destination.".into(),
            );
        }
        let folder = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temp = tempfile::NamedTempFile::new_in(folder).map_err(describe)?;
        let mut db = Self {
            db: Database::builder()
                .set_cache_size(16 * 1024 * 1024)
                .create(temp.path())
                .map_err(describe)?,
        };
        db.ensure_tables()?;
        db.import_project(project)?;
        let (metadata, result) = build(&db)?;
        let header = pack_metadata(&metadata);
        let write = db.db.begin_write().map_err(describe)?;
        write
            .open_table(HEADER)
            .map_err(describe)?
            .insert((), header.as_slice())
            .map_err(describe)?;
        write.commit().map_err(describe)?;
        db.db.compact(CompactionMode::Balanced).map_err(describe)?;
        drop(db);
        temp.as_file().sync_all().map_err(describe)?;
        temp.persist_noclobber(path).map_err(describe)?;
        Ok(result)
    }

    /// Commit bounded batches to a private build database. The header is written at publication.
    pub fn append_index(
        &self,
        entries: &[IndexEntry],
        references: &[IndexReference],
    ) -> Result<(u64, u64, u64), String> {
        let mut write = self.db.begin_write().map_err(describe)?;
        write.set_durability(Durability::None).map_err(describe)?;
        let (mut instructions, mut strings, mut added_references) = (0, 0, 0);
        {
            let mut rows = write.open_table(ROWS).map_err(describe)?;
            for entry in entries {
                let key = (entry.kind as u8, entry.address, entry.ordinal);
                if rows
                    .insert(key, entry.data.as_slice())
                    .map_err(describe)?
                    .is_none()
                {
                    instructions += u64::from(matches!(entry.kind, IndexKind::Instruction));
                    strings += u64::from(matches!(entry.kind, IndexKind::String));
                }
            }
            let mut outgoing = write.open_table(OUTGOING).map_err(describe)?;
            let mut incoming = write.open_table(INCOMING).map_err(describe)?;
            for &(from, to, kind) in references {
                if outgoing
                    .insert((from, to, kind), ())
                    .map_err(describe)?
                    .is_none()
                {
                    incoming.insert((to, from, kind), ()).map_err(describe)?;
                    added_references += 1;
                }
            }
        }
        write.commit().map_err(describe)?;
        Ok((instructions, strings, added_references))
    }

    /// Commit a pre-collected index in a single sorted `WriteTransaction` for sequential B-tree inserts.
    pub fn append_index_bulk(
        &self,
        entries: &mut [IndexEntry],
        references: &mut [IndexReference],
    ) -> Result<(u64, u64, u64), String> {
        self.with_index_bulk_writer(|tx| tx.append_sorted(entries, references))
    }

    /// Open a single `WriteTransaction` with `Durability::None` so chunked callers can stream
    /// bounded sorted batches without paying per-batch commit overhead.
    pub fn with_index_bulk_writer<T>(
        &self,
        f: impl FnOnce(&mut IndexBulkTx<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut write = self.db.begin_write().map_err(describe)?;
        write.set_durability(Durability::None).map_err(describe)?;
        let result = {
            let rows = write.open_table(ROWS).map_err(describe)?;
            let outgoing = write.open_table(OUTGOING).map_err(describe)?;
            let incoming = write.open_table(INCOMING).map_err(describe)?;
            let mut tx = IndexBulkTx {
                rows,
                outgoing,
                incoming,
            };
            f(&mut tx)?
        };
        write.commit().map_err(describe)?;
        Ok(result)
    }

    pub fn copy_workspace_edits(&self, source: &Self) -> Result<(), String> {
        let read = source.db.begin_read().map_err(describe)?;
        let write = self.db.begin_write().map_err(describe)?;
        {
            let old = read.open_table(super::PATCHES).map_err(describe)?;
            let mut new = write.open_table(super::PATCHES).map_err(describe)?;
            for entry in old.iter().map_err(describe)? {
                let (key, value) = entry.map_err(describe)?;
                new.insert(key.value(), value.value()).map_err(describe)?;
            }
            for definition in [super::TYPES, super::KV] {
                let old = read.open_table(definition).map_err(describe)?;
                let mut new = write.open_table(definition).map_err(describe)?;
                for entry in old.iter().map_err(describe)? {
                    let (key, value) = entry.map_err(describe)?;
                    new.insert(key.value(), value.value()).map_err(describe)?;
                }
            }
        }
        write.commit().map_err(describe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_batch_never_publishes_a_project() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("workspace.zeusdb");
        let project = Project {
            version: 1,
            binary: None,
            sample: None,
            sha256: "source".into(),
            slice: 0,
            raw: None,
            firmware: None,
            banks: Vec::new(),
            address: 7,
            annotations: Default::default(),
            type_library: None,
            patches: crate::patch::PatchLayer::new(),
        };
        let failed = ZeusDb::build_indexed::<()>(&path, &project, |db| {
            db.append_index(&[], &[(7, 8, 0)])?;
            Err("Test interruption".into())
        });
        assert!(failed.is_err());
        assert!(!path.exists());

        ZeusDb::build_indexed(&path, &project, |db| {
            db.append_index(&[], &[(7, 9, 0)])?;
            Ok((
                IndexMetadata {
                    identity: "mapped-source".into(),
                    counts: IndexCounts::default(),
                },
                (),
            ))
        })
        .unwrap();
        assert!(ProjectIndex::open(&path, "other-source").unwrap().is_none());
        let index = ProjectIndex::open(&path, "mapped-source").unwrap().unwrap();
        let mut rows = Vec::new();
        index
            .references(true, 9..=9, |row| {
                rows.push(row);
                true
            })
            .unwrap();
        assert_eq!(rows, vec![(7, 9, 0)]);
    }
}
