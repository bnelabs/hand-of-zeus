#![forbid(unsafe_code)]
//! Disk-backed, LZ4-compressed chunked Time-Travel Debugging (`ttd_*_v1`) store in `.zeusdb`.
//!
//! Designed for constant-memory streaming ingest and backward queries across 2,000,000+ steps:
//! - `ttd_meta_v1`: per-trace metadata + interned register name dictionary.
//! - `ttd_chunks_v1`: LZ4-compressed fixed-count step chunks (`chunk_size` steps/chunk).
//! - `ttd_checkpoints_v1`: LZ4-compressed full register/memory snapshots at chunk boundaries.
//! - `ttd_mem_idx_v1`: reverse memory-write index keyed by `(trace_id, page_4k, seq)`.

#[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
use redb::ConcurrencyMode;
use redb::{
    Builder, CompactionMode, Database, Durability, ReadableDatabase, ReadableTable,
    TableDefinition, TableError,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

pub const TTD_STORE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_TTD_CHUNK_SIZE: u64 = 4096;
pub const DEFAULT_TTD_CHECKPOINT_INTERVAL: u64 = 4096;

const TTD_META: TableDefinition<&str, &str> = TableDefinition::new("ttd_meta_v1");
const TTD_CHUNKS: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("ttd_chunks_v1");
const TTD_CHECKPOINTS: TableDefinition<(&str, u64), &[u8]> =
    TableDefinition::new("ttd_checkpoints_v1");
const TTD_MEM_IDX: TableDefinition<(&str, u64, u64), &[u8]> =
    TableDefinition::new("ttd_mem_idx_v1");

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamingTtdMeta {
    pub schema_version: u32,
    pub trace_id: String,
    pub architecture: String,
    pub total_steps: u64,
    pub chunk_size: u64,
    pub checkpoint_interval: u64,
    pub num_chunks: u64,
    pub reg_names: Vec<String>,
    pub initial_regs: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamingMemWrite {
    pub addr: u64,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamingMemRead {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamingTtdStep {
    pub seq: u64,
    pub tid: u32,
    pub pc: u64,
    /// `(reg_id, old_val, new_val)` indexed into `StreamingTtdMeta::reg_names`.
    pub reg_deltas: Vec<(u16, u64, u64)>,
    pub mem_writes: Vec<StreamingMemWrite>,
    pub mem_reads: Vec<StreamingMemRead>,
    pub indirect_target: Option<u64>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamingMemWriteIndexHit {
    pub seq: u64,
    pub addr: u64,
    pub len: u32,
    pub pc: u64,
    pub chunk_id: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StreamingCheckpoint {
    pub seq: u64,
    pub regs: Vec<(u16, u64)>,
    pub memory_runs: Vec<(u64, Vec<u8>)>,
}

fn ttd_db_builder() -> Builder {
    let mut builder = Builder::new();
    builder.set_cache_size(4 * 1024 * 1024);
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    builder.set_concurrency_mode(ConcurrencyMode::SingleWriter);
    builder
}

fn open_ttd_db(path: &Path) -> Result<Database, String> {
    if path.exists() {
        ttd_db_builder()
            .open(path)
            .map_err(|e| format!("Could not open .zeusdb for streaming TTD: {e}"))
    } else {
        ttd_db_builder()
            .create(path)
            .map_err(|e| format!("Could not create .zeusdb for streaming TTD: {e}"))
    }
}

fn encode_chunk(steps: &[StreamingTtdStep]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(steps.len() * 32);
    raw.extend_from_slice(&(steps.len() as u32).to_le_bytes());
    for s in steps {
        raw.extend_from_slice(&s.seq.to_le_bytes());
        raw.extend_from_slice(&s.tid.to_le_bytes());
        raw.extend_from_slice(&s.pc.to_le_bytes());
        let mut flags = 0u8;
        if s.indirect_target.is_some() {
            flags |= 1;
        }
        if s.note.is_some() {
            flags |= 2;
        }
        raw.push(flags);
        raw.extend_from_slice(&(s.reg_deltas.len().min(u16::MAX as usize) as u16).to_le_bytes());
        raw.extend_from_slice(&(s.mem_writes.len().min(u16::MAX as usize) as u16).to_le_bytes());
        raw.extend_from_slice(&(s.mem_reads.len().min(u16::MAX as usize) as u16).to_le_bytes());
        if let Some(ind) = s.indirect_target {
            raw.extend_from_slice(&ind.to_le_bytes());
        }
        if let Some(note) = &s.note {
            let nb = note.as_bytes();
            let nlen = nb.len().min(u16::MAX as usize);
            raw.extend_from_slice(&(nlen as u16).to_le_bytes());
            raw.extend_from_slice(&nb[..nlen]);
        }
        for &(rid, old_v, new_v) in s.reg_deltas.iter().take(u16::MAX as usize) {
            raw.extend_from_slice(&rid.to_le_bytes());
            raw.extend_from_slice(&old_v.to_le_bytes());
            raw.extend_from_slice(&new_v.to_le_bytes());
        }
        for w in s.mem_writes.iter().take(u16::MAX as usize) {
            raw.extend_from_slice(&w.addr.to_le_bytes());
            let olen = w.old_bytes.len().min(u16::MAX as usize);
            let nlen = w.new_bytes.len().min(u16::MAX as usize);
            raw.extend_from_slice(&(olen as u16).to_le_bytes());
            raw.extend_from_slice(&(nlen as u16).to_le_bytes());
            raw.extend_from_slice(&w.old_bytes[..olen]);
            raw.extend_from_slice(&w.new_bytes[..nlen]);
        }
        for r in s.mem_reads.iter().take(u16::MAX as usize) {
            raw.extend_from_slice(&r.addr.to_le_bytes());
            let blen = r.bytes.len().min(u16::MAX as usize);
            raw.extend_from_slice(&(blen as u16).to_le_bytes());
            raw.extend_from_slice(&r.bytes[..blen]);
        }
    }
    lz4_flex::compress_prepend_size(&raw)
}

fn read_u16(src: &[u8], off: &mut usize) -> Result<u16, String> {
    let slice = src
        .get(*off..*off + 2)
        .ok_or("Truncated streaming TTD chunk (u16)")?;
    *off += 2;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(src: &[u8], off: &mut usize) -> Result<u32, String> {
    let slice = src
        .get(*off..*off + 4)
        .ok_or("Truncated streaming TTD chunk (u32)")?;
    *off += 4;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(src: &[u8], off: &mut usize) -> Result<u64, String> {
    let slice = src
        .get(*off..*off + 8)
        .ok_or("Truncated streaming TTD chunk (u64)")?;
    *off += 8;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn decode_chunk(compressed: &[u8]) -> Result<Vec<StreamingTtdStep>, String> {
    let raw = lz4_flex::decompress_size_prepended(compressed)
        .map_err(|e| format!("LZ4 chunk decompress failed: {e}"))?;
    let mut off = 0usize;
    let count = read_u32(&raw, &mut off)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let seq = read_u64(&raw, &mut off)?;
        let tid = read_u32(&raw, &mut off)?;
        let pc = read_u64(&raw, &mut off)?;
        let flags = *raw
            .get(off)
            .ok_or("Truncated streaming TTD chunk (flags)")?;
        off += 1;
        let reg_cnt = read_u16(&raw, &mut off)? as usize;
        let mw_cnt = read_u16(&raw, &mut off)? as usize;
        let mr_cnt = read_u16(&raw, &mut off)? as usize;
        let indirect_target = if (flags & 1) != 0 {
            Some(read_u64(&raw, &mut off)?)
        } else {
            None
        };
        let note = if (flags & 2) != 0 {
            let nlen = read_u16(&raw, &mut off)? as usize;
            let nb = raw
                .get(off..off + nlen)
                .ok_or("Truncated streaming TTD note")?;
            off += nlen;
            Some(String::from_utf8_lossy(nb).into_owned())
        } else {
            None
        };
        let mut reg_deltas = Vec::with_capacity(reg_cnt);
        for _ in 0..reg_cnt {
            let rid = read_u16(&raw, &mut off)?;
            let old_v = read_u64(&raw, &mut off)?;
            let new_v = read_u64(&raw, &mut off)?;
            reg_deltas.push((rid, old_v, new_v));
        }
        let mut mem_writes = Vec::with_capacity(mw_cnt);
        for _ in 0..mw_cnt {
            let addr = read_u64(&raw, &mut off)?;
            let olen = read_u16(&raw, &mut off)? as usize;
            let nlen = read_u16(&raw, &mut off)? as usize;
            let ob = raw
                .get(off..off + olen)
                .ok_or("Truncated streaming TTD write old_bytes")?
                .to_vec();
            off += olen;
            let nb = raw
                .get(off..off + nlen)
                .ok_or("Truncated streaming TTD write new_bytes")?
                .to_vec();
            off += nlen;
            mem_writes.push(StreamingMemWrite {
                addr,
                old_bytes: ob,
                new_bytes: nb,
            });
        }
        let mut mem_reads = Vec::with_capacity(mr_cnt);
        for _ in 0..mr_cnt {
            let addr = read_u64(&raw, &mut off)?;
            let blen = read_u16(&raw, &mut off)? as usize;
            let bytes = raw
                .get(off..off + blen)
                .ok_or("Truncated streaming TTD read bytes")?
                .to_vec();
            off += blen;
            mem_reads.push(StreamingMemRead { addr, bytes });
        }
        out.push(StreamingTtdStep {
            seq,
            tid,
            pc,
            reg_deltas,
            mem_writes,
            mem_reads,
            indirect_target,
            note,
        });
    }
    Ok(out)
}

fn encode_checkpoint(cp: &StreamingCheckpoint) -> Vec<u8> {
    let mut raw = Vec::with_capacity(64 + cp.regs.len() * 10);
    raw.extend_from_slice(&cp.seq.to_le_bytes());
    raw.extend_from_slice(&(cp.regs.len() as u32).to_le_bytes());
    for &(rid, val) in &cp.regs {
        raw.extend_from_slice(&rid.to_le_bytes());
        raw.extend_from_slice(&val.to_le_bytes());
    }
    raw.extend_from_slice(&(cp.memory_runs.len() as u32).to_le_bytes());
    for (addr, bytes) in &cp.memory_runs {
        raw.extend_from_slice(&addr.to_le_bytes());
        raw.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(bytes);
    }
    lz4_flex::compress_prepend_size(&raw)
}

fn decode_checkpoint(compressed: &[u8]) -> Result<StreamingCheckpoint, String> {
    let raw = lz4_flex::decompress_size_prepended(compressed)
        .map_err(|e| format!("LZ4 checkpoint decompress failed: {e}"))?;
    let mut off = 0usize;
    let seq = read_u64(&raw, &mut off)?;
    let rcnt = read_u32(&raw, &mut off)? as usize;
    let mut regs = Vec::with_capacity(rcnt);
    for _ in 0..rcnt {
        let rid = read_u16(&raw, &mut off)?;
        let val = read_u64(&raw, &mut off)?;
        regs.push((rid, val));
    }
    let mcnt = read_u32(&raw, &mut off)? as usize;
    let mut memory_runs = Vec::with_capacity(mcnt);
    for _ in 0..mcnt {
        let addr = read_u64(&raw, &mut off)?;
        let len = read_u32(&raw, &mut off)? as usize;
        let bytes = raw
            .get(off..off + len)
            .ok_or("Truncated streaming TTD checkpoint memory run")?
            .to_vec();
        off += len;
        memory_runs.push((addr, bytes));
    }
    Ok(StreamingCheckpoint {
        seq,
        regs,
        memory_runs,
    })
}

fn pack_mem_runs(mem: &BTreeMap<u64, u8>) -> Vec<(u64, Vec<u8>)> {
    let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
    for (&addr, &b) in mem {
        if let Some((base, buf)) = runs.last_mut()
            && base.saturating_add(buf.len() as u64) == addr
        {
            buf.push(b);
        } else {
            runs.push((addr, vec![b]));
        }
    }
    runs
}

/// Constant-memory streaming writer for multi-million-step TTD traces backed by `.zeusdb`.
pub struct StreamingTtdWriter {
    db: Database,
    trace_id: String,
    architecture: String,
    chunk_size: u64,
    checkpoint_interval: u64,
    reg_names: Vec<String>,
    reg_to_id: HashMap<String, u16>,
    initial_regs: BTreeMap<String, u64>,
    live_regs: Vec<u64>,
    live_mem: BTreeMap<u64, u8>,
    buffer: Vec<StreamingTtdStep>,
    pending_chunks: Vec<(u64, Vec<u8>)>,
    pending_checkpoints: Vec<(u64, Vec<u8>)>,
    pending_mem_idx: Vec<(u64, u64, Vec<u8>)>,
    next_seq: u64,
    next_chunk_id: u64,
    next_checkpoint_seq: u64,
}

impl StreamingTtdWriter {
    pub fn create(
        db_path: &Path,
        trace_id: impl Into<String>,
        architecture: impl Into<String>,
        initial_regs: BTreeMap<String, u64>,
        initial_memory: &BTreeMap<u64, Vec<u8>>,
        chunk_size: u64,
        checkpoint_interval: u64,
    ) -> Result<Self, String> {
        let trace_id = trace_id.into();
        let db = open_ttd_db(db_path)?;
        let write = db
            .begin_write()
            .map_err(|e| format!("Failed starting streaming TTD schema txn: {e}"))?;
        {
            write.open_table(TTD_META).map_err(|e| e.to_string())?;
            write.open_table(TTD_CHUNKS).map_err(|e| e.to_string())?;
            write
                .open_table(TTD_CHECKPOINTS)
                .map_err(|e| e.to_string())?;
            write.open_table(TTD_MEM_IDX).map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())?;

        let mut reg_names = Vec::new();
        let mut reg_to_id = HashMap::new();
        let mut live_regs = Vec::new();
        for (k, &v) in &initial_regs {
            let id = reg_names.len() as u16;
            reg_names.push(k.clone());
            reg_to_id.insert(k.clone(), id);
            live_regs.push(v);
        }
        let mut live_mem = BTreeMap::new();
        for (&base, bytes) in initial_memory {
            for (off, &b) in bytes.iter().enumerate() {
                live_mem.insert(base.wrapping_add(off as u64), b);
            }
        }
        let chunk_sz = chunk_size.max(64);
        let cp_int = checkpoint_interval.max(chunk_sz);
        let cp0 = StreamingCheckpoint {
            seq: 0,
            regs: live_regs
                .iter()
                .enumerate()
                .map(|(i, &v)| (i as u16, v))
                .collect(),
            memory_runs: pack_mem_runs(&live_mem),
        };
        Ok(Self {
            db,
            trace_id,
            architecture: architecture.into(),
            chunk_size: chunk_sz,
            checkpoint_interval: cp_int,
            reg_names,
            reg_to_id,
            initial_regs,
            live_regs,
            live_mem,
            buffer: Vec::with_capacity(chunk_sz as usize),
            pending_chunks: Vec::with_capacity(8),
            pending_checkpoints: vec![(0, encode_checkpoint(&cp0))],
            pending_mem_idx: Vec::new(),
            next_seq: 0,
            next_chunk_id: 0,
            next_checkpoint_seq: cp_int,
        })
    }

    pub fn intern_reg(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.reg_to_id.get(name) {
            return id;
        }
        let id = self.reg_names.len().min(u16::MAX as usize) as u16;
        if (id as usize) == self.reg_names.len() {
            self.reg_names.push(name.to_owned());
            self.reg_to_id.insert(name.to_owned(), id);
            self.live_regs.push(0);
        }
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_step(
        &mut self,
        tid: u32,
        pc: u64,
        reg_deltas: &[(&str, u64, u64)],
        mem_writes: &[StreamingMemWrite],
        mem_reads: &[StreamingMemRead],
        indirect_target: Option<u64>,
        note: Option<&str>,
    ) -> Result<u64, String> {
        let mut enc_regs = Vec::with_capacity(reg_deltas.len());
        for &(rname, old_v, new_v) in reg_deltas {
            let rid = self.intern_reg(rname);
            if let Some(slot) = self.live_regs.get_mut(rid as usize) {
                *slot = new_v;
            }
            enc_regs.push((rid, old_v, new_v));
        }
        self.push_step_interned(
            tid,
            pc,
            enc_regs,
            mem_writes.to_vec(),
            mem_reads.to_vec(),
            indirect_target,
            note.map(str::to_owned),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_step_interned(
        &mut self,
        tid: u32,
        pc: u64,
        reg_deltas: Vec<(u16, u64, u64)>,
        mem_writes: Vec<StreamingMemWrite>,
        mem_reads: Vec<StreamingMemRead>,
        indirect_target: Option<u64>,
        note: Option<String>,
    ) -> Result<u64, String> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let chunk_id = self.next_chunk_id;

        for &(rid, _, new_v) in &reg_deltas {
            if let Some(slot) = self.live_regs.get_mut(rid as usize) {
                *slot = new_v;
            }
        }
        for w in &mem_writes {
            if self.live_mem.len() < 262_144 {
                for (off, &b) in w.new_bytes.iter().enumerate() {
                    self.live_mem.insert(w.addr.wrapping_add(off as u64), b);
                }
            }
            let len = w.new_bytes.len().max(1) as u32;
            let start_pg = w.addr >> 12;
            let end_pg = w.addr.saturating_add(u64::from(len) - 1) >> 12;
            let mut row = Vec::with_capacity(28);
            row.extend_from_slice(&w.addr.to_le_bytes());
            row.extend_from_slice(&len.to_le_bytes());
            row.extend_from_slice(&pc.to_le_bytes());
            row.extend_from_slice(&chunk_id.to_le_bytes());
            for pg in start_pg..=end_pg {
                self.pending_mem_idx.push((pg, seq, row.clone()));
            }
        }

        self.buffer.push(StreamingTtdStep {
            seq,
            tid,
            pc,
            reg_deltas,
            mem_writes,
            mem_reads,
            indirect_target,
            note,
        });

        if self.next_seq >= self.next_checkpoint_seq {
            let cp = StreamingCheckpoint {
                seq: self.next_seq,
                regs: self
                    .live_regs
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| (i as u16, v))
                    .collect(),
                memory_runs: pack_mem_runs(&self.live_mem),
            };
            self.pending_checkpoints
                .push((self.next_seq, encode_checkpoint(&cp)));
            self.next_checkpoint_seq += self.checkpoint_interval;
        }

        if self.buffer.len() as u64 >= self.chunk_size {
            self.seal_current_chunk(false)?;
        }
        Ok(seq)
    }

    fn seal_current_chunk(&mut self, force_flush: bool) -> Result<(), String> {
        if !self.buffer.is_empty() {
            let compressed = encode_chunk(&self.buffer);
            self.pending_chunks.push((self.next_chunk_id, compressed));
            self.next_chunk_id += 1;
            self.buffer.clear();
        }
        if force_flush || self.pending_chunks.len() >= 16 || self.pending_mem_idx.len() >= 4096 {
            self.flush_pending(Durability::Immediate)?;
        }
        Ok(())
    }

    fn flush_pending(&mut self, durability: Durability) -> Result<(), String> {
        if self.pending_chunks.is_empty()
            && self.pending_checkpoints.is_empty()
            && self.pending_mem_idx.is_empty()
        {
            return Ok(());
        }
        let mut write = self
            .db
            .begin_write()
            .map_err(|e| format!("Failed beginning streaming TTD write txn: {e}"))?;
        write
            .set_durability(durability)
            .map_err(|e| e.to_string())?;
        {
            let mut chunks_tbl = write.open_table(TTD_CHUNKS).map_err(|e| e.to_string())?;
            for (cid, blob) in self.pending_chunks.drain(..) {
                chunks_tbl
                    .insert((self.trace_id.as_str(), cid), blob.as_slice())
                    .map_err(|e| e.to_string())?;
            }
            let mut cp_tbl = write
                .open_table(TTD_CHECKPOINTS)
                .map_err(|e| e.to_string())?;
            for (seq, blob) in self.pending_checkpoints.drain(..) {
                cp_tbl
                    .insert((self.trace_id.as_str(), seq), blob.as_slice())
                    .map_err(|e| e.to_string())?;
            }
            let mut idx_tbl = write.open_table(TTD_MEM_IDX).map_err(|e| e.to_string())?;
            for (pg, seq, row) in self.pending_mem_idx.drain(..) {
                let key = (self.trace_id.as_str(), pg, seq);
                let combined =
                    if let Some(existing) = idx_tbl.get(key).map_err(|e| e.to_string())? {
                        let mut v = existing.value().to_vec();
                        v.extend_from_slice(&row);
                        v
                    } else {
                        row
                    };
                idx_tbl
                    .insert(key, combined.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
        write.commit().map_err(|e| e.to_string())
    }

    pub fn finish(mut self) -> Result<StreamingTtdMeta, String> {
        self.seal_current_chunk(true)?;
        let meta = StreamingTtdMeta {
            schema_version: TTD_STORE_SCHEMA_VERSION,
            trace_id: self.trace_id.clone(),
            architecture: self.architecture.clone(),
            total_steps: self.next_seq,
            chunk_size: self.chunk_size,
            checkpoint_interval: self.checkpoint_interval,
            num_chunks: self.next_chunk_id,
            reg_names: self.reg_names.clone(),
            initial_regs: self.initial_regs.clone(),
        };
        let encoded_meta = serde_json::to_string(&meta).map_err(|e| e.to_string())?;
        let write = self
            .db
            .begin_write()
            .map_err(|e| format!("Failed writing streaming TTD metadata: {e}"))?;
        {
            let mut tbl = write.open_table(TTD_META).map_err(|e| e.to_string())?;
            tbl.insert(self.trace_id.as_str(), encoded_meta.as_str())
                .map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())?;
        let _ = self.db.compact(CompactionMode::Balanced);
        Ok(meta)
    }
}

/// Read-only disk-backed streaming TTD store inside `.zeusdb`.
pub struct StreamingTtdStore {
    db: Database,
    meta: StreamingTtdMeta,
}

impl StreamingTtdStore {
    pub fn list_traces(db_path: &Path) -> Result<Vec<StreamingTtdMeta>, String> {
        if !db_path.exists() {
            return Ok(Vec::new());
        }
        let db = ttd_db_builder()
            .open(db_path)
            .map_err(|e| format!("Could not open .zeusdb for TTD listing: {e}"))?;
        let read = db.begin_read().map_err(|e| e.to_string())?;
        let tbl = match read.open_table(TTD_META) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let mut out = Vec::new();
        for entry in tbl.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            if let Ok(m) = serde_json::from_str::<StreamingTtdMeta>(val.value()) {
                out.push(m);
            }
        }
        Ok(out)
    }

    pub fn open(db_path: &Path, trace_id: &str) -> Result<Self, String> {
        let db = ttd_db_builder()
            .open(db_path)
            .map_err(|e| format!("Could not open .zeusdb for streaming TTD: {e}"))?;
        let read = db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read
            .open_table(TTD_META)
            .map_err(|e| format!("TTD metadata table missing: {e}"))?;
        let raw = tbl
            .get(trace_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Streaming TTD trace '{trace_id}' not found in .zeusdb."))?;
        let meta: StreamingTtdMeta = serde_json::from_str(raw.value())
            .map_err(|e| format!("Corrupt streaming TTD meta: {e}"))?;
        drop(read);
        Ok(Self { db, meta })
    }

    pub fn meta(&self) -> &StreamingTtdMeta {
        &self.meta
    }

    pub fn read_chunk(&self, chunk_id: u64) -> Result<Vec<StreamingTtdStep>, String> {
        if chunk_id >= self.meta.num_chunks {
            return Err(format!(
                "TTD chunk {chunk_id} out of range (num_chunks={}).",
                self.meta.num_chunks
            ));
        }
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read.open_table(TTD_CHUNKS).map_err(|e| e.to_string())?;
        let blob = tbl
            .get((self.meta.trace_id.as_str(), chunk_id))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Missing TTD chunk {chunk_id}"))?;
        decode_chunk(blob.value())
    }

    pub fn read_checkpoint_at_or_before(&self, seq: u64) -> Result<StreamingCheckpoint, String> {
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read
            .open_table(TTD_CHECKPOINTS)
            .map_err(|e| e.to_string())?;
        let start = (self.meta.trace_id.as_str(), 0u64);
        let end = (self.meta.trace_id.as_str(), seq);
        let mut iter = tbl.range(start..=end).map_err(|e| e.to_string())?;
        if let Some(last) = iter.next_back() {
            let (_, blob) = last.map_err(|e| e.to_string())?;
            return decode_checkpoint(blob.value());
        }
        Ok(StreamingCheckpoint {
            seq: 0,
            regs: self
                .meta
                .initial_regs
                .iter()
                .filter_map(|(k, &v)| {
                    self.meta
                        .reg_names
                        .iter()
                        .position(|n| n == k)
                        .map(|idx| (idx as u16, v))
                })
                .collect(),
            memory_runs: Vec::new(),
        })
    }

    /// Query indexed memory writes overlapping `[addr, addr + size)` with `seq < before_seq_exclusive`.
    pub fn query_mem_writes(
        &self,
        addr: u64,
        size: u64,
        before_seq_exclusive: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StreamingMemWriteIndexHit>, String> {
        let end_addr = addr.saturating_add(size.max(1));
        let start_pg = addr >> 12;
        let end_pg = end_addr.saturating_sub(1) >> 12;
        let max_seq = before_seq_exclusive
            .map(|s| s.saturating_sub(1))
            .unwrap_or(u64::MAX);
        if before_seq_exclusive == Some(0) {
            return Ok(Vec::new());
        }
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read.open_table(TTD_MEM_IDX).map_err(|e| e.to_string())?;
        let mut hits = Vec::new();
        for pg in start_pg..=end_pg {
            let lo = (self.meta.trace_id.as_str(), pg, 0u64);
            let hi = (self.meta.trace_id.as_str(), pg, max_seq);
            for entry in tbl.range(lo..=hi).map_err(|e| e.to_string())? {
                let (k, val) = entry.map_err(|e| e.to_string())?;
                let seq = k.value().2;
                let blob = val.value();
                for chunk in blob.as_chunks::<28>().0 {
                    let w_addr = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let w_len = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
                    let w_pc = u64::from_le_bytes(chunk[12..20].try_into().unwrap());
                    let w_cid = u64::from_le_bytes(chunk[20..28].try_into().unwrap());
                    let w_end = w_addr.saturating_add(u64::from(w_len.max(1)));
                    if w_addr < end_addr && w_end > addr {
                        hits.push(StreamingMemWriteIndexHit {
                            seq,
                            addr: w_addr,
                            len: w_len,
                            pc: w_pc,
                            chunk_id: w_cid,
                        });
                    }
                }
            }
        }
        hits.sort_by_key(|h| h.seq);
        hits.dedup_by(|a, b| a.seq == b.seq && a.addr == b.addr);
        if hits.len() > limit {
            let drain_n = hits.len() - limit;
            hits.drain(..drain_n);
        }
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_ttd_store_chunk_checkpoint_and_mem_idx_round_trip() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("ttd_test.zeusdb");
        let init_regs = BTreeMap::from([("rax".into(), 1u64), ("rdi".into(), 0x50_0000)]);
        let init_mem = BTreeMap::from([(0x50_0000u64, vec![0xAA, 0xBB, 0xCC, 0xDD])]);
        let mut writer = StreamingTtdWriter::create(
            &db_path, "trace_1", "x86_64", init_regs, &init_mem, 128, 256,
        )
        .unwrap();

        for seq in 0..320u64 {
            let writes = if seq == 210 {
                vec![StreamingMemWrite {
                    addr: 0x50_0000,
                    old_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
                    new_bytes: b"HOZ!".to_vec(),
                }]
            } else {
                Vec::new()
            };
            writer
                .push_step(
                    1,
                    0x40_1000 + (seq & 0x3F) * 4,
                    &[("rax", seq, seq + 1)],
                    &writes,
                    &[],
                    None,
                    None,
                )
                .unwrap();
        }
        let meta = writer.finish().unwrap();
        assert_eq!(meta.total_steps, 320);
        assert_eq!(meta.num_chunks, 3);

        let store = StreamingTtdStore::open(&db_path, "trace_1").unwrap();
        let cp = store.read_checkpoint_at_or_before(300).unwrap();
        assert_eq!(cp.seq, 256);
        let hits = store.query_mem_writes(0x50_0000, 4, Some(320), 16).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seq, 210);
        let c1 = store.read_chunk(hits[0].chunk_id).unwrap();
        let step = c1.iter().find(|s| s.seq == 210).unwrap();
        assert_eq!(step.mem_writes[0].new_bytes, b"HOZ!");
    }
}
