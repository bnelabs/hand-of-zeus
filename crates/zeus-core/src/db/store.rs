#![forbid(unsafe_code)]
//! Persistent binary-encoded analysis & decompilation store backed by `redb` and `lz4_flex`.

use super::bin_codec::{BinReader, BinWriter};
use lz4_flex::{compress_prepend_size, decompress_size_prepended};
#[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
use redb::ConcurrencyMode;
use redb::{
    Builder, Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, TableDefinition,
    TableError,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub const STORE_SCHEMA_VERSION: u16 = 1;
const BLOB_CACHE_BYTES: usize = 4 * 1024 * 1024;
const PATH_INDEX_CACHE_BYTES: usize = 1024 * 1024;

const PATH_INDEX_MAGIC: [u8; 4] = *b"ZPTH";
const HEADER_MAGIC: [u8; 4] = *b"ZSTR";
const FN_MAGIC: [u8; 4] = *b"ZSFN";
const STR_MAGIC: [u8; 4] = *b"ZSSR";
const SUM_MAGIC: [u8; 4] = *b"ZSSM";
const DEC_MAGIC: [u8; 4] = *b"ZSDC";
const TRI_MAGIC: [u8; 4] = *b"ZTRI";

const PATH_INDEX_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("path_index");
const STORE_HEADER_TABLE: TableDefinition<(), &[u8]> = TableDefinition::new("store_header");
const FUNCTIONS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("functions");
const NAME_TO_VA_TABLE: TableDefinition<&str, u64> = TableDefinition::new("name_to_va");
const CALL_GRAPH_TABLE: TableDefinition<(u64, u64), u8> = TableDefinition::new("call_graph");
const CALLERS_TABLE: TableDefinition<(u64, u64), u8> = TableDefinition::new("callers");
const XREFS_OUT_TABLE: TableDefinition<(u64, u64, u8), ()> = TableDefinition::new("xrefs_out");
const XREFS_IN_TABLE: TableDefinition<(u64, u64, u8), ()> = TableDefinition::new("xrefs_in");
const STRINGS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("strings");
const INTERPROC_SUMMARIES_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("interproc_summaries");
const DECOMPILED_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("decompiled");
const TRIAGE_CACHE_TABLE: TableDefinition<(), &[u8]> = TableDefinition::new("triage_cache");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreHeader {
    pub schema_version: u16,
    pub sha256: String,
    pub arch: String,
    pub format: String,
    pub bits: u8,
    pub endian: u8,
    pub function_count: u64,
    pub string_count: u64,
    pub xref_count: u64,
    pub sweep_complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFunction {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredString {
    pub address: u64,
    pub length: u32,
    pub wide: bool,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredInterprocSummary {
    pub va: u64,
    pub arity: Option<u8>,
    pub variadic: bool,
    pub noreturn: bool,
    pub sret_x8: bool,
    pub returns_value: bool,
    pub return_bits: u16,
    pub stack_args: Vec<(i64, u16)>,
    pub param_types: Vec<String>,
    pub return_type: String,
    pub param_regs: Vec<String>,
    pub param_widths: Vec<u16>,
    pub param_ptr_mask: u64,
    pub return_reg: String,
    pub stack_delta: i32,
    pub preserved_regs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDecompiledFn {
    pub va: u64,
    pub name: String,
    pub size: u64,
    pub status: u8,
    pub elapsed_ms: u32,
    pub line_count: u32,
    pub goto_count: u32,
    pub note: String,
    pub signature: String,
    pub c_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PathIndexEntry {
    file_len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    quick_hash: [u8; 32],
    sha256: String,
}

enum StoreDb {
    ReadOnly(ReadOnlyDatabase),
    ReadWrite(Database),
}

pub struct ZeusStore {
    store_dir: PathBuf,
    blob_path: PathBuf,
    sha256: String,
    db: Mutex<StoreDb>,
}

fn describe(error: impl std::fmt::Display) -> String {
    format!("Zeus store error: {error}")
}

fn blob_builder() -> Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(BLOB_CACHE_BYTES);
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    builder.set_concurrency_mode(ConcurrencyMode::SingleWriter);
    builder
}

fn path_index_builder() -> Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(PATH_INDEX_CACHE_BYTES);
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    builder.set_concurrency_mode(ConcurrencyMode::SingleWriter);
    builder
}

fn file_mtime_and_len(path: &Path) -> Result<(u64, i64, u32), String> {
    let meta = std::fs::metadata(path).map_err(describe)?;
    let len = meta.len();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((len, meta.mtime(), meta.mtime_nsec() as u32))
    }
    #[cfg(not(unix))]
    {
        let dur = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        Ok((len, dur.as_secs() as i64, dur.subsec_nanos()))
    }
}

fn compute_quick_hash(path: &Path, len: u64) -> Result<[u8; 32], String> {
    let mut file = File::open(path).map_err(describe)?;
    let mut hasher = Sha256::new();
    hasher.update(len.to_le_bytes());
    let mut buf = [0u8; 4096];
    let head_len = usize::try_from(len.min(4096)).unwrap_or(4096);
    if head_len > 0 {
        file.read_exact(&mut buf[..head_len]).map_err(describe)?;
        hasher.update(&buf[..head_len]);
    }
    if len > 4096 {
        let tail_start = len.saturating_sub(4096);
        let tail_len = usize::try_from(len - tail_start).unwrap_or(0);
        file.seek(SeekFrom::Start(tail_start)).map_err(describe)?;
        file.read_exact(&mut buf[..tail_len]).map_err(describe)?;
        hasher.update(&buf[..tail_len]);
    }
    Ok(hasher.finalize().into())
}

fn pack_path_entry(e: &PathIndexEntry) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 + e.sha256.len());
    w.write_magic(PATH_INDEX_MAGIC, STORE_SCHEMA_VERSION);
    w.write_u64(e.file_len);
    w.write_i64(e.mtime_sec);
    w.write_u32(e.mtime_nsec);
    w.write_raw_bytes(&e.quick_hash);
    w.write_str(&e.sha256);
    w.into_vec()
}

fn unpack_path_entry(bytes: &[u8]) -> Result<PathIndexEntry, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(PATH_INDEX_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION {
        return Err(format!("Unsupported path index version {ver}."));
    }
    let file_len = r.read_u64()?;
    let mtime_sec = r.read_i64()?;
    let mtime_nsec = r.read_u32()?;
    let qh_slice = r.read_raw_bytes(32)?;
    let mut quick_hash = [0u8; 32];
    quick_hash.copy_from_slice(qh_slice);
    let sha256 = r.read_str()?.to_owned();
    Ok(PathIndexEntry {
        file_len,
        mtime_sec,
        mtime_nsec,
        quick_hash,
        sha256,
    })
}

fn pack_header(h: &StoreHeader) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(96);
    w.write_magic(HEADER_MAGIC, STORE_SCHEMA_VERSION);
    w.write_u16(h.schema_version);
    w.write_str(&h.sha256);
    w.write_str(&h.arch);
    w.write_str(&h.format);
    w.write_u8(h.bits);
    w.write_u8(h.endian);
    w.write_varu64(h.function_count);
    w.write_varu64(h.string_count);
    w.write_varu64(h.xref_count);
    w.write_bool(h.sweep_complete);
    w.into_vec()
}

fn unpack_header(bytes: &[u8]) -> Result<StoreHeader, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(HEADER_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION {
        return Err(format!("Unsupported store header version {ver}."));
    }
    let schema_version = r.read_u16()?;
    Ok(StoreHeader {
        schema_version,
        sha256: r.read_str()?.to_owned(),
        arch: r.read_str()?.to_owned(),
        format: r.read_str()?.to_owned(),
        bits: r.read_u8()?,
        endian: r.read_u8()?,
        function_count: r.read_varu64()?,
        string_count: r.read_varu64()?,
        xref_count: r.read_varu64()?,
        sweep_complete: r.read_bool()?,
    })
}

fn pack_function(f: &StoredFunction) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(32 + f.name.len() + f.source.len());
    w.write_magic(FN_MAGIC, STORE_SCHEMA_VERSION);
    w.write_u64(f.start);
    w.write_u64(f.end);
    w.write_str(&f.name);
    w.write_str(&f.source);
    w.into_vec()
}

fn unpack_function(bytes: &[u8]) -> Result<StoredFunction, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(FN_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION {
        return Err(format!("Unsupported stored function version {ver}."));
    }
    Ok(StoredFunction {
        start: r.read_u64()?,
        end: r.read_u64()?,
        name: r.read_str()?.to_owned(),
        source: r.read_str()?.to_owned(),
    })
}

fn pack_string(s: &StoredString) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(24 + s.text.len());
    w.write_magic(STR_MAGIC, STORE_SCHEMA_VERSION);
    w.write_u64(s.address);
    w.write_varu64(u64::from(s.length));
    w.write_bool(s.wide);
    w.write_str(&s.text);
    w.into_vec()
}

fn unpack_string(bytes: &[u8]) -> Result<StoredString, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(STR_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION {
        return Err(format!("Unsupported stored string version {ver}."));
    }
    let address = r.read_u64()?;
    let length =
        u32::try_from(r.read_varu64()?).map_err(|_| "String length overflow".to_owned())?;
    let wide = r.read_bool()?;
    let text = r.read_str()?.to_owned();
    Ok(StoredString {
        address,
        length,
        wide,
        text,
    })
}

const INTERPROC_SUMMARY_CODEC_V2: u16 = 2;

fn pack_summary(s: &StoredInterprocSummary) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(96);
    w.write_magic(SUM_MAGIC, INTERPROC_SUMMARY_CODEC_V2);
    w.write_u64(s.va);
    match s.arity {
        Some(a) => {
            w.write_u8(1);
            w.write_u8(a);
        }
        None => w.write_u8(0),
    }
    let flags = u8::from(s.variadic)
        | (u8::from(s.noreturn) << 1)
        | (u8::from(s.sret_x8) << 2)
        | (u8::from(s.returns_value) << 3);
    w.write_u8(flags);
    w.write_u16(s.return_bits);
    w.write_varu64(s.stack_args.len() as u64);
    for &(off, bits) in &s.stack_args {
        w.write_vari64(off);
        w.write_u16(bits);
    }
    w.write_varu64(s.param_types.len() as u64);
    for ty in &s.param_types {
        w.write_str(ty);
    }
    w.write_str(&s.return_type);
    w.write_varu64(s.param_regs.len() as u64);
    for reg in &s.param_regs {
        w.write_str(reg);
    }
    w.write_varu64(s.param_widths.len() as u64);
    for &width in &s.param_widths {
        w.write_u16(width);
    }
    w.write_u64(s.param_ptr_mask);
    w.write_str(&s.return_reg);
    w.write_vari64(i64::from(s.stack_delta));
    w.write_varu64(s.preserved_regs.len() as u64);
    for reg in &s.preserved_regs {
        w.write_str(reg);
    }
    w.into_vec()
}

fn unpack_summary(bytes: &[u8]) -> Result<StoredInterprocSummary, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(SUM_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION && ver != INTERPROC_SUMMARY_CODEC_V2 {
        return Err(format!("Unsupported stored summary version {ver}."));
    }
    let va = r.read_u64()?;
    let arity = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u8()?),
        _ => return Err("Invalid arity tag in summary.".into()),
    };
    let flags = r.read_u8()?;
    let return_bits = r.read_u16()?;
    let stack_len =
        usize::try_from(r.read_varu64()?).map_err(|_| "Stack args overflow".to_owned())?;
    let mut stack_args = Vec::with_capacity(stack_len.min(256));
    for _ in 0..stack_len {
        stack_args.push((r.read_vari64()?, r.read_u16()?));
    }
    let param_len =
        usize::try_from(r.read_varu64()?).map_err(|_| "Param types overflow".to_owned())?;
    let mut param_types = Vec::with_capacity(param_len.min(256));
    for _ in 0..param_len {
        param_types.push(r.read_str()?.to_owned());
    }
    let return_type = r.read_str()?.to_owned();
    let (param_regs, param_widths, param_ptr_mask, return_reg, stack_delta, preserved_regs) =
        if ver >= INTERPROC_SUMMARY_CODEC_V2 {
            let reg_len =
                usize::try_from(r.read_varu64()?).map_err(|_| "Param regs overflow".to_owned())?;
            let mut param_regs = Vec::with_capacity(reg_len.min(256));
            for _ in 0..reg_len {
                param_regs.push(r.read_str()?.to_owned());
            }
            let width_len = usize::try_from(r.read_varu64()?)
                .map_err(|_| "Param widths overflow".to_owned())?;
            let mut param_widths = Vec::with_capacity(width_len.min(256));
            for _ in 0..width_len {
                param_widths.push(r.read_u16()?);
            }
            let param_ptr_mask = r.read_u64()?;
            let return_reg = r.read_str()?.to_owned();
            let stack_delta = i32::try_from(r.read_vari64()?).unwrap_or(0);
            let pres_len = usize::try_from(r.read_varu64()?)
                .map_err(|_| "Preserved regs overflow".to_owned())?;
            let mut preserved_regs = Vec::with_capacity(pres_len.min(256));
            for _ in 0..pres_len {
                preserved_regs.push(r.read_str()?.to_owned());
            }
            (
                param_regs,
                param_widths,
                param_ptr_mask,
                return_reg,
                stack_delta,
                preserved_regs,
            )
        } else {
            (Vec::new(), Vec::new(), 0, String::new(), 0, Vec::new())
        };
    Ok(StoredInterprocSummary {
        va,
        arity,
        variadic: flags & 1 != 0,
        noreturn: flags & 2 != 0,
        sret_x8: flags & 4 != 0,
        returns_value: flags & 8 != 0,
        return_bits,
        stack_args,
        param_types,
        return_type,
        param_regs,
        param_widths,
        param_ptr_mask,
        return_reg,
        stack_delta,
        preserved_regs,
    })
}

fn pack_decompiled(d: &StoredDecompiledFn) -> Vec<u8> {
    let compressed = compress_prepend_size(d.c_code.as_bytes());
    let mut w = BinWriter::with_capacity(64 + d.name.len() + d.signature.len() + compressed.len());
    w.write_magic(DEC_MAGIC, STORE_SCHEMA_VERSION);
    w.write_u64(d.va);
    w.write_str(&d.name);
    w.write_varu64(d.size);
    w.write_u8(d.status);
    w.write_varu64(u64::from(d.elapsed_ms));
    w.write_varu64(u64::from(d.line_count));
    w.write_varu64(u64::from(d.goto_count));
    w.write_str(&d.note);
    w.write_str(&d.signature);
    w.write_bytes(&compressed);
    w.into_vec()
}

fn unpack_decompiled(bytes: &[u8]) -> Result<StoredDecompiledFn, String> {
    let mut r = BinReader::new(bytes);
    let ver = r.read_magic(DEC_MAGIC)?;
    if ver != STORE_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported stored decompiled record version {ver}."
        ));
    }
    let va = r.read_u64()?;
    let name = r.read_str()?.to_owned();
    let size = r.read_varu64()?;
    let status = r.read_u8()?;
    let elapsed_ms =
        u32::try_from(r.read_varu64()?).map_err(|_| "elapsed_ms overflow".to_owned())?;
    let line_count =
        u32::try_from(r.read_varu64()?).map_err(|_| "line_count overflow".to_owned())?;
    let goto_count =
        u32::try_from(r.read_varu64()?).map_err(|_| "goto_count overflow".to_owned())?;
    let note = r.read_str()?.to_owned();
    let signature = r.read_str()?.to_owned();
    let compressed = r.read_bytes()?;
    let raw = decompress_size_prepended(compressed)
        .map_err(|e| format!("Failed LZ4 decompression for stored C: {e}"))?;
    let c_code = String::from_utf8(raw).map_err(|e| format!("Invalid UTF-8 in stored C: {e}"))?;
    Ok(StoredDecompiledFn {
        va,
        name,
        size,
        status,
        elapsed_ms,
        line_count,
        goto_count,
        note,
        signature,
        c_code,
    })
}

fn ensure_all_tables(db: &Database) -> Result<(), String> {
    let write = db.begin_write().map_err(describe)?;
    write.open_table(STORE_HEADER_TABLE).map_err(describe)?;
    write.open_table(FUNCTIONS_TABLE).map_err(describe)?;
    write.open_table(NAME_TO_VA_TABLE).map_err(describe)?;
    write.open_table(CALL_GRAPH_TABLE).map_err(describe)?;
    write.open_table(CALLERS_TABLE).map_err(describe)?;
    write.open_table(XREFS_OUT_TABLE).map_err(describe)?;
    write.open_table(XREFS_IN_TABLE).map_err(describe)?;
    write.open_table(STRINGS_TABLE).map_err(describe)?;
    write
        .open_table(INTERPROC_SUMMARIES_TABLE)
        .map_err(describe)?;
    write.open_table(DECOMPILED_TABLE).map_err(describe)?;
    write.open_table(TRIAGE_CACHE_TABLE).map_err(describe)?;
    write.commit().map_err(describe)
}

fn read_header_from_db(db: &impl ReadableDatabase) -> Result<Option<StoreHeader>, String> {
    let read = db.begin_read().map_err(describe)?;
    let table = match read.open_table(STORE_HEADER_TABLE) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(describe(e)),
    };
    let Some(val) = table.get(()).map_err(describe)? else {
        return Ok(None);
    };
    unpack_header(val.value()).map(Some)
}

fn sanitize_sha_component(sha256: &str) -> Result<&str, String> {
    if sha256.is_empty()
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-')
    {
        return Err("Invalid SHA-256 identifier for ZeusStore.".into());
    }
    Ok(sha256)
}

fn upsert_path_index(store_dir: &Path, binary_path: &Path, sha256: &str) -> Result<(), String> {
    let Ok(canon) = std::fs::canonicalize(binary_path) else {
        return Ok(());
    };
    let Ok((file_len, mtime_sec, mtime_nsec)) = file_mtime_and_len(&canon) else {
        return Ok(());
    };
    let Ok(quick_hash) = compute_quick_hash(&canon, file_len) else {
        return Ok(());
    };
    let entry = PathIndexEntry {
        file_len,
        mtime_sec,
        mtime_nsec,
        quick_hash,
        sha256: sha256.to_owned(),
    };
    let packed = pack_path_entry(&entry);
    let idx_path = store_dir.join("path_index.redb");
    let db = path_index_builder().create(&idx_path).map_err(describe)?;
    let write = db.begin_write().map_err(describe)?;
    write
        .open_table(PATH_INDEX_TABLE)
        .map_err(describe)?
        .insert(canon.to_string_lossy().as_ref(), packed.as_slice())
        .map_err(describe)?;
    write.commit().map_err(describe)
}

impl ZeusStore {
    pub fn default_cache_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os("ZEUS_STORE").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("zeus").join("store");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".cache")
                .join("zeus")
                .join("store");
        }
        std::env::temp_dir().join("zeus-store")
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Fast (< 1 ms) warm store lookup keyed by canonical path, size/mtime, and 4 KiB head/tail hash.
    /// Avoids parsing the binary or hashing the full file on warm hits.
    pub fn open_warm_for_path(
        store_dir: &Path,
        binary_path: &Path,
    ) -> Result<Option<Self>, String> {
        let Ok(canon) = std::fs::canonicalize(binary_path) else {
            return Ok(None);
        };
        let Ok((file_len, mtime_sec, mtime_nsec)) = file_mtime_and_len(&canon) else {
            return Ok(None);
        };
        let idx_path = store_dir.join("path_index.redb");
        if !idx_path.is_file() {
            return Ok(None);
        }
        let Ok(idx_db) = path_index_builder().open_read_only(&idx_path) else {
            return Ok(None);
        };
        let read = idx_db.begin_read().map_err(describe)?;
        let table = match read.open_table(PATH_INDEX_TABLE) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(describe(e)),
        };
        let canon_str = canon.to_string_lossy();
        let Some(raw) = table.get(canon_str.as_ref()).map_err(describe)? else {
            return Ok(None);
        };
        let Ok(entry) = unpack_path_entry(raw.value()) else {
            return Ok(None);
        };
        if entry.file_len != file_len
            || entry.mtime_sec != mtime_sec
            || entry.mtime_nsec != mtime_nsec
        {
            return Ok(None);
        }
        let Ok(qh) = compute_quick_hash(&canon, file_len) else {
            return Ok(None);
        };
        if entry.quick_hash != qh {
            return Ok(None);
        }
        let Ok(sha) = sanitize_sha_component(&entry.sha256) else {
            return Ok(None);
        };
        let blob_path = store_dir.join("blobs").join(format!("{sha}.redb"));
        if !blob_path.is_file() {
            return Ok(None);
        }
        let Ok(blob_db) = blob_builder().open_read_only(&blob_path) else {
            return Ok(None);
        };
        match read_header_from_db(&blob_db) {
            Ok(Some(hdr)) if hdr.schema_version == STORE_SCHEMA_VERSION => Ok(Some(Self {
                store_dir: store_dir.to_path_buf(),
                blob_path,
                sha256: hdr.sha256,
                db: Mutex::new(StoreDb::ReadOnly(blob_db)),
            })),
            _ => Ok(None),
        }
    }

    pub fn open_or_create(
        store_dir: &Path,
        binary_path: Option<&Path>,
        sha256: &str,
    ) -> Result<Self, String> {
        let sha = sanitize_sha_component(sha256)?;
        let blobs_dir = store_dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir).map_err(describe)?;
        let blob_path = blobs_dir.join(format!("{sha}.redb"));
        let mut recreate = !blob_path.is_file();
        if !recreate {
            if let Ok(db) = blob_builder().open(&blob_path) {
                match read_header_from_db(&db) {
                    Ok(Some(hdr)) if hdr.schema_version == STORE_SCHEMA_VERSION => {
                        if let Some(path) = binary_path {
                            let _ = upsert_path_index(store_dir, path, sha);
                        }
                        return Ok(Self {
                            store_dir: store_dir.to_path_buf(),
                            blob_path,
                            sha256: sha.to_owned(),
                            db: Mutex::new(StoreDb::ReadWrite(db)),
                        });
                    }
                    Ok(None) => {
                        ensure_all_tables(&db)?;
                        if let Some(path) = binary_path {
                            let _ = upsert_path_index(store_dir, path, sha);
                        }
                        return Ok(Self {
                            store_dir: store_dir.to_path_buf(),
                            blob_path,
                            sha256: sha.to_owned(),
                            db: Mutex::new(StoreDb::ReadWrite(db)),
                        });
                    }
                    _ => {
                        recreate = true;
                    }
                }
            } else {
                recreate = true;
            }
        }
        if recreate && blob_path.exists() {
            let _ = std::fs::remove_file(&blob_path);
        }
        let db = blob_builder().create(&blob_path).map_err(describe)?;
        ensure_all_tables(&db)?;
        if let Some(path) = binary_path {
            let _ = upsert_path_index(store_dir, path, sha);
        }
        Ok(Self {
            store_dir: store_dir.to_path_buf(),
            blob_path,
            sha256: sha.to_owned(),
            db: Mutex::new(StoreDb::ReadWrite(db)),
        })
    }

    fn with_rw<R>(&self, f: impl FnOnce(&Database) -> Result<R, String>) -> Result<R, String> {
        let mut guard = self.db.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*guard, StoreDb::ReadOnly(_)) {
            let placeholder = blob_builder().open_read_only(&self.blob_path);
            let old = std::mem::replace(
                &mut *guard,
                StoreDb::ReadOnly(placeholder.map_err(describe)?),
            );
            drop(old);
            let rw = blob_builder().open(&self.blob_path).map_err(describe)?;
            ensure_all_tables(&rw)?;
            *guard = StoreDb::ReadWrite(rw);
        }
        match &*guard {
            StoreDb::ReadWrite(db) => f(db),
            StoreDb::ReadOnly(_) => unreachable!(),
        }
    }

    fn with_ro<R>(
        &self,
        f: impl FnOnce(&ReadOnlyDatabase) -> Result<R, String>,
        f_rw: impl FnOnce(&Database) -> Result<R, String>,
    ) -> Result<R, String> {
        let guard = self.db.lock().unwrap_or_else(|e| e.into_inner());
        match &*guard {
            StoreDb::ReadOnly(db) => f(db),
            StoreDb::ReadWrite(db) => f_rw(db),
        }
    }

    pub fn read_header(&self) -> Result<Option<StoreHeader>, String> {
        self.with_ro(read_header_from_db, read_header_from_db)
    }

    pub fn write_header(&self, header: &StoreHeader) -> Result<(), String> {
        let packed = pack_header(header);
        self.with_rw(|db| {
            let write = db.begin_write().map_err(describe)?;
            write
                .open_table(STORE_HEADER_TABLE)
                .map_err(describe)?
                .insert((), packed.as_slice())
                .map_err(describe)?;
            write.commit().map_err(describe)
        })
    }

    pub fn write_metadata_batch(
        &self,
        header: &StoreHeader,
        functions: &[StoredFunction],
        xrefs: &[(u64, u64, u8)],
        strings: &[StoredString],
    ) -> Result<(), String> {
        let packed_hdr = pack_header(header);
        self.with_rw(|db| {
            let write = db.begin_write().map_err(describe)?;
            {
                write
                    .open_table(STORE_HEADER_TABLE)
                    .map_err(describe)?
                    .insert((), packed_hdr.as_slice())
                    .map_err(describe)?;
                let mut fn_tbl = write.open_table(FUNCTIONS_TABLE).map_err(describe)?;
                let mut name_tbl = write.open_table(NAME_TO_VA_TABLE).map_err(describe)?;
                for func in functions {
                    let bytes = pack_function(func);
                    fn_tbl
                        .insert(func.start, bytes.as_slice())
                        .map_err(describe)?;
                    if !func.name.is_empty() {
                        let _ = name_tbl.insert(func.name.as_str(), func.start);
                    }
                }
                let mut cg_tbl = write.open_table(CALL_GRAPH_TABLE).map_err(describe)?;
                let mut callers_tbl = write.open_table(CALLERS_TABLE).map_err(describe)?;
                let mut xo_tbl = write.open_table(XREFS_OUT_TABLE).map_err(describe)?;
                let mut xi_tbl = write.open_table(XREFS_IN_TABLE).map_err(describe)?;
                for &(from, to, kind) in xrefs {
                    xo_tbl.insert((from, to, kind), ()).map_err(describe)?;
                    xi_tbl.insert((to, from, kind), ()).map_err(describe)?;
                    if kind == 0 {
                        cg_tbl.insert((from, to), kind).map_err(describe)?;
                        callers_tbl.insert((to, from), kind).map_err(describe)?;
                    }
                }
                let mut str_tbl = write.open_table(STRINGS_TABLE).map_err(describe)?;
                for s in strings {
                    let bytes = pack_string(s);
                    str_tbl
                        .insert(s.address, bytes.as_slice())
                        .map_err(describe)?;
                }
            }
            write.commit().map_err(describe)
        })
    }

    pub fn write_decompiled_batch(
        &self,
        fns: &[StoredDecompiledFn],
        summaries: &[StoredInterprocSummary],
    ) -> Result<(), String> {
        self.finish_decompiled_batch(fns, summaries, None)
    }

    pub fn finish_decompiled_batch(
        &self,
        fns: &[StoredDecompiledFn],
        summaries: &[StoredInterprocSummary],
        header: Option<&StoreHeader>,
    ) -> Result<(), String> {
        if fns.is_empty() && summaries.is_empty() && header.is_none() {
            return Ok(());
        }
        let packed_hdr = header.map(pack_header);
        self.with_rw(|db| {
            let write = db.begin_write().map_err(describe)?;
            {
                if !fns.is_empty() {
                    let mut dec_tbl = write.open_table(DECOMPILED_TABLE).map_err(describe)?;
                    for item in fns {
                        let bytes = pack_decompiled(item);
                        dec_tbl
                            .insert(item.va, bytes.as_slice())
                            .map_err(describe)?;
                    }
                }
                if !summaries.is_empty() {
                    let mut sum_tbl = write
                        .open_table(INTERPROC_SUMMARIES_TABLE)
                        .map_err(describe)?;
                    for s in summaries {
                        let bytes = pack_summary(s);
                        sum_tbl.insert(s.va, bytes.as_slice()).map_err(describe)?;
                    }
                }
                if let Some(ref hdr_bytes) = packed_hdr {
                    write
                        .open_table(STORE_HEADER_TABLE)
                        .map_err(describe)?
                        .insert((), hdr_bytes.as_slice())
                        .map_err(describe)?;
                }
            }
            write.commit().map_err(describe)
        })
    }

    pub fn write_single_decompiled(
        &self,
        fn_rec: &StoredDecompiledFn,
        summary: Option<&StoredInterprocSummary>,
    ) -> Result<(), String> {
        let dec_bytes = pack_decompiled(fn_rec);
        let sum_bytes = summary.map(pack_summary);
        self.with_rw(|db| {
            let write = db.begin_write().map_err(describe)?;
            {
                write
                    .open_table(DECOMPILED_TABLE)
                    .map_err(describe)?
                    .insert(fn_rec.va, dec_bytes.as_slice())
                    .map_err(describe)?;
                if !fn_rec.name.is_empty() {
                    write
                        .open_table(NAME_TO_VA_TABLE)
                        .map_err(describe)?
                        .insert(fn_rec.name.as_str(), fn_rec.va)
                        .map_err(describe)?;
                }
                if let Some(ref sb) = sum_bytes {
                    write
                        .open_table(INTERPROC_SUMMARIES_TABLE)
                        .map_err(describe)?
                        .insert(fn_rec.va, sb.as_slice())
                        .map_err(describe)?;
                }
            }
            write.commit().map_err(describe)
        })
    }

    pub fn read_decompiled(&self, va: u64) -> Result<Option<StoredDecompiledFn>, String> {
        fn read_impl(
            db: &impl ReadableDatabase,
            va: u64,
        ) -> Result<Option<StoredDecompiledFn>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(DECOMPILED_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            let Some(val) = tbl.get(va).map_err(describe)? else {
                return Ok(None);
            };
            unpack_decompiled(val.value()).map(Some)
        }
        self.with_ro(|ro| read_impl(ro, va), |rw| read_impl(rw, va))
    }

    pub fn read_function(&self, va: u64) -> Result<Option<StoredFunction>, String> {
        fn read_impl(
            db: &impl ReadableDatabase,
            va: u64,
        ) -> Result<Option<StoredFunction>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(FUNCTIONS_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            let Some(val) = tbl.get(va).map_err(describe)? else {
                return Ok(None);
            };
            unpack_function(val.value()).map(Some)
        }
        self.with_ro(|ro| read_impl(ro, va), |rw| read_impl(rw, va))
    }

    pub fn read_string(&self, va: u64) -> Result<Option<StoredString>, String> {
        fn read_impl(db: &impl ReadableDatabase, va: u64) -> Result<Option<StoredString>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(STRINGS_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            let Some(val) = tbl.get(va).map_err(describe)? else {
                return Ok(None);
            };
            unpack_string(val.value()).map(Some)
        }
        self.with_ro(|ro| read_impl(ro, va), |rw| read_impl(rw, va))
    }

    pub fn resolve_function_by_name(&self, name: &str) -> Result<Option<u64>, String> {
        fn read_impl(db: &impl ReadableDatabase, name: &str) -> Result<Option<u64>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(NAME_TO_VA_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            Ok(tbl.get(name).map_err(describe)?.map(|v| v.value()))
        }
        self.with_ro(|ro| read_impl(ro, name), |rw| read_impl(rw, name))
    }

    pub fn completed_decompiled_vas(&self) -> Result<HashSet<u64>, String> {
        fn read_impl(db: &impl ReadableDatabase) -> Result<HashSet<u64>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(DECOMPILED_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(HashSet::new()),
                Err(e) => return Err(describe(e)),
            };
            let mut vas = HashSet::new();
            for row in tbl.iter().map_err(describe)? {
                let (k, _) = row.map_err(describe)?;
                vas.insert(k.value());
            }
            Ok(vas)
        }
        self.with_ro(read_impl, read_impl)
    }

    pub fn read_interproc_summary(
        &self,
        va: u64,
    ) -> Result<Option<StoredInterprocSummary>, String> {
        fn read_impl(
            db: &impl ReadableDatabase,
            va: u64,
        ) -> Result<Option<StoredInterprocSummary>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(INTERPROC_SUMMARIES_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            let Some(val) = tbl.get(va).map_err(describe)? else {
                return Ok(None);
            };
            unpack_summary(val.value()).map(Some)
        }
        self.with_ro(|ro| read_impl(ro, va), |rw| read_impl(rw, va))
    }

    pub fn load_interproc_summaries(&self) -> Result<HashMap<u64, StoredInterprocSummary>, String> {
        fn read_impl(
            db: &impl ReadableDatabase,
        ) -> Result<HashMap<u64, StoredInterprocSummary>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(INTERPROC_SUMMARIES_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(HashMap::new()),
                Err(e) => return Err(describe(e)),
            };
            let mut out = HashMap::new();
            for row in tbl.iter().map_err(describe)? {
                let (_, val) = row.map_err(describe)?;
                if let Ok(sum) = unpack_summary(val.value()) {
                    out.insert(sum.va, sum);
                }
            }
            Ok(out)
        }
        self.with_ro(read_impl, read_impl)
    }

    pub fn read_triage(&self) -> Result<Option<(String, String)>, String> {
        fn read_impl(db: &impl ReadableDatabase) -> Result<Option<(String, String)>, String> {
            let read = db.begin_read().map_err(describe)?;
            let tbl = match read.open_table(TRIAGE_CACHE_TABLE) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(describe(e)),
            };
            let Some(val) = tbl.get(()).map_err(describe)? else {
                return Ok(None);
            };
            let mut r = BinReader::new(val.value());
            if r.read_magic(TRI_MAGIC)? != STORE_SCHEMA_VERSION {
                return Ok(None);
            }
            let text_raw = decompress_size_prepended(r.read_bytes()?)
                .map_err(|e| format!("Failed decompressing triage text: {e}"))?;
            let json_raw = decompress_size_prepended(r.read_bytes()?)
                .map_err(|e| format!("Failed decompressing triage JSON: {e}"))?;
            let text = String::from_utf8(text_raw).map_err(describe)?;
            let json_str = String::from_utf8(json_raw).map_err(describe)?;
            Ok(Some((text, json_str)))
        }
        self.with_ro(read_impl, read_impl)
    }

    pub fn write_triage(&self, text: &str, json_str: &str) -> Result<(), String> {
        let mut w = BinWriter::with_capacity(text.len() + json_str.len());
        w.write_magic(TRI_MAGIC, STORE_SCHEMA_VERSION);
        w.write_bytes(&compress_prepend_size(text.as_bytes()));
        w.write_bytes(&compress_prepend_size(json_str.as_bytes()));
        let bytes = w.into_vec();
        self.with_rw(|db| {
            let write = db.begin_write().map_err(describe)?;
            write
                .open_table(TRIAGE_CACHE_TABLE)
                .map_err(describe)?
                .insert((), bytes.as_slice())
                .map_err(describe)?;
            write.commit().map_err(describe)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeus_store_persists_binary_records_warm_lookup_resumable_and_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let bin_path = tmp.path().join("sample.bin");
        let mut payload = vec![0x90u8; 16 * 1024];
        payload[0..4].copy_from_slice(b"ZEUS");
        payload[16 * 1024 - 4..].copy_from_slice(b"END!");
        std::fs::write(&bin_path, &payload).unwrap();
        let sha = crate::sha256_hex(&payload);

        let store = ZeusStore::open_or_create(&store_dir, Some(&bin_path), &sha).unwrap();
        let hdr = StoreHeader {
            schema_version: STORE_SCHEMA_VERSION,
            sha256: sha.clone(),
            arch: "x86_64".into(),
            format: "ELF".into(),
            bits: 64,
            endian: 0,
            function_count: 2,
            string_count: 1,
            xref_count: 1,
            sweep_complete: false,
        };
        store
            .write_metadata_batch(
                &hdr,
                &[
                    StoredFunction {
                        start: 0x1000,
                        end: 0x1040,
                        name: "main".into(),
                        source: "Symbol table".into(),
                    },
                    StoredFunction {
                        start: 0x1050,
                        end: 0x1080,
                        name: "helper".into(),
                        source: "Symbol table".into(),
                    },
                ],
                &[(0x1000, 0x1050, 0)],
                &[StoredString {
                    address: 0x2000,
                    length: 5,
                    wide: false,
                    text: "hello".into(),
                }],
            )
            .unwrap();

        let dec = StoredDecompiledFn {
            va: 0x1000,
            name: "main".into(),
            size: 0x40,
            status: 0,
            elapsed_ms: 4,
            line_count: 3,
            goto_count: 0,
            note: String::new(),
            signature: "int main(void) {".into(),
            c_code: "int main(void) {\n    return helper();\n}\n".into(),
        };
        let sum = StoredInterprocSummary {
            va: 0x1000,
            arity: Some(1),
            variadic: false,
            noreturn: false,
            sret_x8: false,
            returns_value: true,
            return_bits: 32,
            stack_args: vec![(8, 32)],
            param_types: vec!["void *".into()],
            return_type: "int32_t".into(),
            param_regs: vec!["rdi".into()],
            param_widths: vec![8],
            param_ptr_mask: 1,
            return_reg: "eax".into(),
            stack_delta: 0,
            preserved_regs: vec!["rbx".into()],
        };
        store
            .write_decompiled_batch(std::slice::from_ref(&dec), std::slice::from_ref(&sum))
            .unwrap();
        // Verify legacy v1 summary decoding stays compatible
        let mut legacy = BinWriter::with_capacity(48);
        legacy.write_magic(SUM_MAGIC, STORE_SCHEMA_VERSION);
        legacy.write_u64(0x2000);
        legacy.write_u8(1);
        legacy.write_u8(2);
        legacy.write_u8(0b1010); // noreturn + returns_value
        legacy.write_u16(64);
        legacy.write_varu64(0);
        legacy.write_varu64(0);
        legacy.write_str("int64_t");
        let v1_decoded = unpack_summary(&legacy.into_vec()).unwrap();
        assert_eq!(v1_decoded.va, 0x2000);
        assert!(v1_decoded.noreturn);
        assert_eq!(v1_decoded.param_ptr_mask, 0);
        store.write_triage("triage text", "{\"ok\":true}").unwrap();
        drop(store);

        // Warm reopen without hashing full file
        let warm = ZeusStore::open_warm_for_path(&store_dir, &bin_path)
            .unwrap()
            .expect("warm hit");
        assert_eq!(warm.read_header().unwrap().unwrap(), hdr);
        assert_eq!(warm.read_function(0x1000).unwrap().unwrap().name, "main");
        assert_eq!(warm.read_string(0x2000).unwrap().unwrap().text, "hello");
        assert_eq!(warm.resolve_function_by_name("main").unwrap(), Some(0x1000));
        assert_eq!(warm.read_decompiled(0x1000).unwrap().unwrap(), dec);
        assert_eq!(warm.read_interproc_summary(0x1000).unwrap().unwrap(), sum);
        assert_eq!(
            warm.completed_decompiled_vas().unwrap(),
            HashSet::from([0x1000])
        );
        assert_eq!(
            warm.read_triage().unwrap(),
            Some(("triage text".into(), "{\"ok\":true}".into()))
        );
        drop(warm);

        // Modifying tail byte of file invalidates warm path lookup
        payload[16 * 1024 - 1] ^= 0xFF;
        std::fs::write(&bin_path, &payload).unwrap();
        assert!(
            ZeusStore::open_warm_for_path(&store_dir, &bin_path)
                .unwrap()
                .is_none()
        );
    }
}
