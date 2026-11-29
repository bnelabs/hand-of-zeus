#![forbid(unsafe_code)]
//! Multiplayer CRDT operation log, Git-friendly `.zeuslog` JSONL 3-way merge,
//! and lightweight pure-Rust HTTP/TCP sync server & client.
//!
//! Guarantees deterministic convergence (commutativity, associativity, idempotency)
//! across concurrent peers without silent data loss: concurrent conflicting mutations
//! on the same field key or overlapping byte-patch range select a deterministic LWW
//! winner by total order `(lamport, peer_id, seq)` while preserving an explicit
//! [`ConflictRecord`] audit trail.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const CRDT_SCHEMA_VERSION: u32 = 1;
const MAX_SYNC_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SYNC_HEADER_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct OpId {
    pub lamport: u64,
    pub peer_id: String,
    pub seq: u64,
}

impl OpId {
    pub fn key_string(&self) -> String {
        format!("{}:{}:{}", self.lamport, self.peer_id, self.seq)
    }
}

impl Ord for OpId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.lamport
            .cmp(&other.lamport)
            .then_with(|| self.peer_id.cmp(&other.peer_id))
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for OpId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeobfRule {
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_taken: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_hash: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MutationKind {
    SetSymbolName {
        address: u64,
        name: String,
    },
    SetComment {
        address: u64,
        comment: String,
    },
    SetBookmark {
        address: u64,
        bookmarked: bool,
    },
    AddTag {
        address: u64,
        tag: String,
    },
    RemoveTag {
        address: u64,
        tag: String,
    },
    DefineType {
        name: String,
        c_decl: String,
    },
    SetPrototype {
        address: u64,
        symbol: String,
        prototype: String,
    },
    ApplyBytePatch {
        file_offset: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
        original: Vec<u8>,
        replacement: Vec<u8>,
        description: String,
    },
    SetPatchEnabled {
        patch_key: String,
        enabled: bool,
    },
    SetDeobfRule {
        address: u64,
        rule: DeobfRule,
    },
}

impl MutationKind {
    pub fn target_key(&self) -> String {
        match self {
            Self::SetSymbolName { address, .. } => format!("sym:0x{address:X}"),
            Self::SetComment { address, .. } => format!("comment:0x{address:X}"),
            Self::SetBookmark { address, .. } => format!("bookmark:0x{address:X}"),
            Self::AddTag { address, tag } | Self::RemoveTag { address, tag } => {
                format!("tag:0x{address:X}:{tag}")
            }
            Self::DefineType { name, .. } => format!("type:{name}"),
            Self::SetPrototype { address, .. } => format!("proto:0x{address:X}"),
            Self::ApplyBytePatch {
                file_offset,
                replacement,
                ..
            } => format!("patch:0x{file_offset:X}:{}", replacement.len()),
            Self::SetPatchEnabled { patch_key, .. } => format!("patch_toggle:{patch_key}"),
            Self::SetDeobfRule { address, rule } => {
                format!("deobf:0x{address:X}:{}", rule.kind)
            }
        }
    }

    pub fn value_digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex_local(&bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CrdtOp {
    pub schema_version: u32,
    pub id: OpId,
    pub parents: Vec<String>,
    pub sample_sha256: String,
    pub mapping_revision: u64,
    pub hlc_ms: u64,
    pub mutation: MutationKind,
    pub op_hash: String,
}

impl CrdtOp {
    pub fn compute_hash(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalOp<'a> {
            schema_version: u32,
            id: &'a OpId,
            parents: &'a [String],
            sample_sha256: &'a str,
            mapping_revision: u64,
            hlc_ms: u64,
            mutation: &'a MutationKind,
        }
        let body = CanonicalOp {
            schema_version: self.schema_version,
            id: &self.id,
            parents: &self.parents,
            sample_sha256: &self.sample_sha256,
            mapping_revision: self.mapping_revision,
            hlc_ms: self.hlc_ms,
            mutation: &self.mutation,
        };
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        sha256_hex_local(&bytes)
    }

    pub fn verify_op(&self) -> Result<(), String> {
        if self.schema_version != CRDT_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported CRDT operation schema_version {}.",
                self.schema_version
            ));
        }
        let expected = self.compute_hash();
        if self.op_hash != expected {
            return Err(format!(
                "Operation {} hash mismatch: got '{}', expected '{expected}'.",
                self.id.key_string(),
                self.op_hash
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectedPatch {
    pub patch_key: String,
    pub file_offset: usize,
    pub address: Option<u64>,
    pub original: Vec<u8>,
    pub replacement: Vec<u8>,
    pub description: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub target_key: String,
    pub winner: OpId,
    pub loser: OpId,
    pub winner_hash: String,
    pub loser_hash: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectedState {
    pub symbols: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub bookmarks: BTreeMap<u64, bool>,
    pub tags: BTreeMap<u64, BTreeSet<String>>,
    pub types: BTreeMap<String, String>,
    pub prototypes: BTreeMap<u64, (String, String)>,
    pub patches: BTreeMap<String, ProjectedPatch>,
    #[serde(
        serialize_with = "serialize_deobf_rules_map",
        deserialize_with = "deserialize_deobf_rules_map"
    )]
    pub deobf_rules: BTreeMap<(u64, String), DeobfRule>,
    pub conflicts: Vec<ConflictRecord>,
}

fn serialize_deobf_rules_map<S>(
    rules: &BTreeMap<(u64, String), DeobfRule>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let items: Vec<(&(u64, String), &DeobfRule)> = rules.iter().collect();
    items.serialize(serializer)
}

fn deserialize_deobf_rules_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<(u64, String), DeobfRule>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<((u64, String), DeobfRule)>::deserialize(deserializer)?;
    Ok(items.into_iter().collect())
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MergeSummary {
    pub accepted: usize,
    pub duplicates: usize,
    pub total_ops: usize,
    pub conflicts: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CrdtLog {
    pub schema_version: u32,
    pub sample_sha256: String,
    pub peer_id: String,
    pub lamport: u64,
    pub seq: u64,
    #[serde(
        serialize_with = "serialize_ops_map",
        deserialize_with = "deserialize_ops_map"
    )]
    pub ops: BTreeMap<OpId, CrdtOp>,
    pub heads: BTreeSet<String>,
    pub vector_clock: BTreeMap<String, u64>,
}

fn serialize_ops_map<S>(ops: &BTreeMap<OpId, CrdtOp>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let items: Vec<&CrdtOp> = ops.values().collect();
    items.serialize(serializer)
}

fn deserialize_ops_map<'de, D>(deserializer: D) -> Result<BTreeMap<OpId, CrdtOp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<CrdtOp>::deserialize(deserializer)?;
    let mut map = BTreeMap::new();
    for op in items {
        map.insert(op.id.clone(), op);
    }
    Ok(map)
}

impl CrdtLog {
    pub fn new(sample_sha256: impl Into<String>, peer_id: impl Into<String>) -> Self {
        Self {
            schema_version: CRDT_SCHEMA_VERSION,
            sample_sha256: sample_sha256.into(),
            peer_id: peer_id.into(),
            lamport: 0,
            seq: 0,
            ops: BTreeMap::new(),
            heads: BTreeSet::new(),
            vector_clock: BTreeMap::new(),
        }
    }

    pub fn record_local(&mut self, mapping_revision: u64, mutation: MutationKind) -> CrdtOp {
        self.lamport = self.lamport.saturating_add(1);
        self.seq = self.seq.saturating_add(1);
        let parents: Vec<String> = self.heads.iter().cloned().collect();
        let hlc_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut op = CrdtOp {
            schema_version: CRDT_SCHEMA_VERSION,
            id: OpId {
                lamport: self.lamport,
                peer_id: self.peer_id.clone(),
                seq: self.seq,
            },
            parents,
            sample_sha256: self.sample_sha256.clone(),
            mapping_revision,
            hlc_ms,
            mutation,
            op_hash: String::new(),
        };
        op.op_hash = op.compute_hash();
        let _ = self.apply_op(op.clone());
        op
    }

    pub fn apply_op(&mut self, op: CrdtOp) -> Result<bool, String> {
        if op.sample_sha256 != self.sample_sha256 {
            return Err(format!(
                "Sample SHA-256 mismatch: op '{}' != log '{}'.",
                op.sample_sha256, self.sample_sha256
            ));
        }
        op.verify_op()?;
        if self.ops.contains_key(&op.id) {
            return Ok(false);
        }
        self.lamport = self.lamport.max(op.id.lamport);
        if op.id.peer_id == self.peer_id {
            self.seq = self.seq.max(op.id.seq);
        }
        let clock_entry = self.vector_clock.entry(op.id.peer_id.clone()).or_insert(0);
        *clock_entry = (*clock_entry).max(op.id.seq);

        for parent in &op.parents {
            self.heads.remove(parent);
        }
        let op_hash = op.op_hash.clone();
        self.ops.insert(op.id.clone(), op);

        // Keep op_hash in heads only if no already-known op lists it as a parent.
        let already_parented = self
            .ops
            .values()
            .any(|existing| existing.parents.iter().any(|p| p == &op_hash));
        if !already_parented {
            self.heads.insert(op_hash);
        }
        Ok(true)
    }

    pub fn merge(&mut self, other: &Self) -> Result<MergeSummary, String> {
        if other.sample_sha256 != self.sample_sha256 {
            return Err(format!(
                "Cannot merge logs for different samples ('{}' vs '{}').",
                self.sample_sha256, other.sample_sha256
            ));
        }
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        for op in other.ops.values() {
            if self.apply_op(op.clone())? {
                accepted += 1;
            } else {
                duplicates += 1;
            }
        }
        let projected = self.project();
        Ok(MergeSummary {
            accepted,
            duplicates,
            total_ops: self.ops.len(),
            conflicts: projected.conflicts.len(),
        })
    }

    pub fn delta_since(&self, since_clock: &BTreeMap<String, u64>) -> Vec<CrdtOp> {
        self.ops
            .values()
            .filter(|op| op.id.seq > since_clock.get(&op.id.peer_id).copied().unwrap_or(0))
            .cloned()
            .collect()
    }

    pub fn project(&self) -> ProjectedState {
        let mut state = ProjectedState::default();

        // Build hash -> OpId lookup and transitive ancestor cache for causal concurrency detection.
        let mut hash_to_id: BTreeMap<&str, &OpId> = BTreeMap::new();
        for (id, op) in &self.ops {
            hash_to_id.insert(op.op_hash.as_str(), id);
        }

        let mut ancestors: BTreeMap<OpId, BTreeSet<String>> = BTreeMap::new();
        for op in self.ops.values() {
            let mut set = BTreeSet::new();
            let mut stack: Vec<String> = op.parents.clone();
            while let Some(parent_hash) = stack.pop() {
                if set.insert(parent_hash.clone())
                    && let Some(&pid) = hash_to_id.get(parent_hash.as_str())
                    && let Some(prev) = ancestors.get(pid)
                {
                    set.extend(prev.iter().cloned());
                } else if let Some(&pid) = hash_to_id.get(parent_hash.as_str())
                    && let Some(parent_op) = self.ops.get(pid)
                {
                    for gp in &parent_op.parents {
                        if !set.contains(gp) {
                            stack.push(gp.clone());
                        }
                    }
                }
            }
            ancestors.insert(op.id.clone(), set);
        }

        // Track last winning op per target_key to audit concurrent conflicting edits.
        let mut last_by_key: BTreeMap<String, &CrdtOp> = BTreeMap::new();
        let mut patch_ranges: Vec<(usize, usize, &CrdtOp)> = Vec::new();

        for op in self.ops.values() {
            let key = op.mutation.target_key();
            if let Some(prev) = last_by_key.get(&key) {
                let prev_is_ancestor = ancestors
                    .get(&op.id)
                    .is_some_and(|set| set.contains(&prev.op_hash));
                if !prev_is_ancestor && prev.mutation.value_digest() != op.mutation.value_digest() {
                    state.conflicts.push(ConflictRecord {
                        target_key: key.clone(),
                        winner: op.id.clone(),
                        loser: prev.id.clone(),
                        winner_hash: op.op_hash.clone(),
                        loser_hash: prev.op_hash.clone(),
                        reason: "concurrent_field_edit_lww".into(),
                    });
                }
            }
            last_by_key.insert(key.clone(), op);

            match &op.mutation {
                MutationKind::SetSymbolName { address, name } => {
                    if name.is_empty() {
                        state.symbols.remove(address);
                    } else {
                        state.symbols.insert(*address, name.clone());
                    }
                }
                MutationKind::SetComment { address, comment } => {
                    if comment.is_empty() {
                        state.comments.remove(address);
                    } else {
                        state.comments.insert(*address, comment.clone());
                    }
                }
                MutationKind::SetBookmark {
                    address,
                    bookmarked,
                } => {
                    if *bookmarked {
                        state.bookmarks.insert(*address, true);
                    } else {
                        state.bookmarks.remove(address);
                    }
                }
                MutationKind::AddTag { address, tag } => {
                    state.tags.entry(*address).or_default().insert(tag.clone());
                }
                MutationKind::RemoveTag { address, tag } => {
                    if let Some(set) = state.tags.get_mut(address) {
                        set.remove(tag);
                        if set.is_empty() {
                            state.tags.remove(address);
                        }
                    }
                }
                MutationKind::DefineType { name, c_decl } => {
                    if c_decl.is_empty() {
                        state.types.remove(name);
                    } else {
                        state.types.insert(name.clone(), c_decl.clone());
                    }
                }
                MutationKind::SetPrototype {
                    address,
                    symbol,
                    prototype,
                } => {
                    state
                        .prototypes
                        .insert(*address, (symbol.clone(), prototype.clone()));
                }
                MutationKind::ApplyBytePatch {
                    file_offset,
                    address,
                    original,
                    replacement,
                    description,
                } => {
                    let end = file_offset.saturating_add(replacement.len());
                    for &(p_start, p_end, prev) in &patch_ranges {
                        let overlap = *file_offset < p_end && p_start < end;
                        if overlap && prev.mutation.target_key() != key {
                            let prev_is_ancestor = ancestors
                                .get(&op.id)
                                .is_some_and(|set| set.contains(&prev.op_hash));
                            if !prev_is_ancestor {
                                state.conflicts.push(ConflictRecord {
                                    target_key: key.clone(),
                                    winner: op.id.clone(),
                                    loser: prev.id.clone(),
                                    winner_hash: op.op_hash.clone(),
                                    loser_hash: prev.op_hash.clone(),
                                    reason: "concurrent_overlapping_byte_patch".into(),
                                });
                            }
                        }
                    }
                    patch_ranges.push((*file_offset, end, op));
                    state.patches.insert(
                        key.clone(),
                        ProjectedPatch {
                            patch_key: key,
                            file_offset: *file_offset,
                            address: *address,
                            original: original.clone(),
                            replacement: replacement.clone(),
                            description: description.clone(),
                            enabled: true,
                        },
                    );
                }
                MutationKind::SetPatchEnabled { patch_key, enabled } => {
                    if let Some(patch) = state.patches.get_mut(patch_key) {
                        patch.enabled = *enabled;
                    }
                }
                MutationKind::SetDeobfRule { address, rule } => {
                    state
                        .deobf_rules
                        .insert((*address, rule.kind.clone()), rule.clone());
                }
            }
        }

        state
    }

    pub fn export_jsonl(&self) -> String {
        let mut out = String::new();
        for op in self.ops.values() {
            if let Ok(line) = serde_json::to_string(op) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }

    pub fn import_jsonl(sample_sha256: &str, peer_id: &str, text: &str) -> Result<Self, String> {
        let mut log = Self::new(sample_sha256, peer_id);
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let op: CrdtOp = serde_json::from_str(trimmed)
                .map_err(|e| format!("Invalid .zeuslog JSONL at line {}: {e}", idx + 1))?;
            log.apply_op(op)?;
        }
        Ok(log)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitMerge3Result {
    pub merged_jsonl: String,
    pub total_ops: usize,
    pub new_from_ours: usize,
    pub new_from_theirs: usize,
    pub conflicts: Vec<ConflictRecord>,
    pub state: ProjectedState,
}

pub fn git_merge3(
    sample_sha256: &str,
    base_jsonl: &str,
    ours_jsonl: &str,
    theirs_jsonl: &str,
) -> Result<GitMerge3Result, String> {
    let base = CrdtLog::import_jsonl(sample_sha256, "merge-base", base_jsonl)?;
    let ours = CrdtLog::import_jsonl(sample_sha256, "merge-ours", ours_jsonl)?;
    let theirs = CrdtLog::import_jsonl(sample_sha256, "merge-theirs", theirs_jsonl)?;

    let mut merged = CrdtLog::new(sample_sha256, "merge");
    merged.merge(&base)?;
    let ours_summary = merged.merge(&ours)?;
    let theirs_summary = merged.merge(&theirs)?;
    let state = merged.project();
    Ok(GitMerge3Result {
        merged_jsonl: merged.export_jsonl(),
        total_ops: merged.ops.len(),
        new_from_ours: ours_summary.accepted,
        new_from_theirs: theirs_summary.accepted,
        conflicts: state.conflicts.clone(),
        state,
    })
}

pub fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    digest_to_hex(&outer.finalize())
}

fn sha256_hex_local(bytes: &[u8]) -> String {
    digest_to_hex(&Sha256::digest(bytes))
}

fn digest_to_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Default)]
struct SyncServerState {
    rooms: BTreeMap<String, CrdtLog>,
}

pub struct ZeusSyncServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ZeusSyncServer {
    pub fn spawn(
        listen_addr: &str,
        auth_token: Option<String>,
        persist_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(listen_addr)
            .map_err(|e| format!("Could not bind sync server on {listen_addr}: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Could not inspect sync server address: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Could not configure sync listener: {e}"))?;

        let state = Arc::new(Mutex::new(SyncServerState::default()));
        if let Some(dir) = persist_dir.as_ref() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("Could not create sync persist dir {}: {e}", dir.display()))?;
            if let Ok(entries) = fs::read_dir(dir) {
                let mut guard = state.lock().map_err(|_| "Sync state lock poisoned.")?;
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("zeuslog")
                        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                        && let Ok(text) = fs::read_to_string(&path)
                        && let Ok(log) = CrdtLog::import_jsonl(stem, "server", &text)
                    {
                        guard.rooms.insert(stem.to_owned(), log);
                    }
                }
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let auth = auth_token.map(Arc::<str>::from);
        let persist = persist_dir.map(Arc::new);

        let handle = thread::Builder::new()
            .name("zeus-sync-server".into())
            .spawn(move || {
                while !stop_flag.load(AtomicOrdering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&state);
                            let auth = auth.clone();
                            let persist = persist.clone();
                            let _ = handle_sync_connection(
                                stream,
                                &state,
                                auth.as_deref(),
                                persist.as_deref(),
                            );
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn sync server thread: {e}"))?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ZeusSyncServer {
    fn drop(&mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Deserialize)]
struct PushRequest {
    sample_sha256: String,
    ops: Vec<CrdtOp>,
}

#[derive(Serialize)]
struct PushResponse {
    sample_sha256: String,
    accepted: usize,
    duplicates: usize,
    total_ops: usize,
    conflicts: usize,
    vector_clock: BTreeMap<String, u64>,
}

#[derive(Deserialize)]
struct PullRequest {
    sample_sha256: String,
    #[serde(default)]
    since_clock: BTreeMap<String, u64>,
}

#[derive(Serialize)]
struct PullResponse {
    sample_sha256: String,
    ops: Vec<CrdtOp>,
    total_ops: usize,
    vector_clock: BTreeMap<String, u64>,
}

fn handle_sync_connection(
    mut stream: TcpStream,
    state: &Arc<Mutex<SyncServerState>>,
    auth_token: Option<&str>,
    persist_dir: Option<&PathBuf>,
) -> Result<(), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    let n = reader
        .by_ref()
        .take(MAX_SYNC_HEADER_BYTES as u64)
        .read_line(&mut request_line)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut total_header_bytes = n;
    loop {
        let mut line = String::new();
        let read = reader
            .by_ref()
            .take(MAX_SYNC_HEADER_BYTES as u64)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        total_header_bytes += read;
        if total_header_bytes > MAX_SYNC_HEADER_BYTES {
            return write_http_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &serde_json::json!({"error": "Headers too large"}),
            );
        }
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_SYNC_BODY_BYTES {
        return write_http_json(
            &mut stream,
            413,
            "Payload Too Large",
            &serde_json::json!({"error": "Body exceeds 4 MiB limit"}),
        );
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    if method == "GET" && target == "/health" {
        return write_http_json(
            &mut stream,
            200,
            "OK",
            &serde_json::json!({"status": "ok", "protocol": "zeus-sync/1"}),
        );
    }

    if let Some(secret) = auth_token {
        let bearer_ok = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|tok| constant_time_eq(tok.trim(), secret));
        let hmac_expected = hmac_sha256_hex(secret.as_bytes(), &body);
        let hmac_ok = headers
            .get("x-zeus-signature")
            .is_some_and(|sig| constant_time_eq(sig.trim(), &hmac_expected));
        if !bearer_ok && !hmac_ok {
            return write_http_json(
                &mut stream,
                401,
                "Unauthorized",
                &serde_json::json!({"error": "Missing or invalid sync credentials"}),
            );
        }
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/v1/status") => {
            let sample = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("sample="))
                .unwrap_or("");
            let guard = state.lock().map_err(|_| "Sync lock poisoned.")?;
            if let Some(room) = guard.rooms.get(sample) {
                let proj = room.project();
                write_http_json(
                    &mut stream,
                    200,
                    "OK",
                    &serde_json::json!({
                        "sample_sha256": sample,
                        "total_ops": room.ops.len(),
                        "conflicts": proj.conflicts.len(),
                        "vector_clock": room.vector_clock,
                    }),
                )
            } else {
                write_http_json(
                    &mut stream,
                    200,
                    "OK",
                    &serde_json::json!({
                        "sample_sha256": sample,
                        "total_ops": 0,
                        "conflicts": 0,
                        "vector_clock": {},
                    }),
                )
            }
        }
        ("POST", "/v1/push") => {
            let req: PushRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &serde_json::json!({"error": format!("Invalid push JSON: {e}")}),
                    );
                }
            };
            if req.sample_sha256.is_empty() {
                return write_http_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    &serde_json::json!({"error": "sample_sha256 is required"}),
                );
            }
            for op in &req.ops {
                if op.sample_sha256 != req.sample_sha256 {
                    return write_http_json(
                        &mut stream,
                        409,
                        "Conflict",
                        &serde_json::json!({
                            "error": format!(
                                "Cross-binary pollution rejected: op sample '{}' != request sample '{}'",
                                op.sample_sha256, req.sample_sha256
                            )
                        }),
                    );
                }
                if let Err(e) = op.verify_op() {
                    return write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &serde_json::json!({"error": e}),
                    );
                }
            }
            let mut guard = state.lock().map_err(|_| "Sync lock poisoned.")?;
            let room = guard
                .rooms
                .entry(req.sample_sha256.clone())
                .or_insert_with(|| CrdtLog::new(&req.sample_sha256, "server"));
            let mut accepted = 0usize;
            let mut duplicates = 0usize;
            let mut newly_added = Vec::new();
            for op in req.ops {
                if room.apply_op(op.clone())? {
                    accepted += 1;
                    newly_added.push(op);
                } else {
                    duplicates += 1;
                }
            }
            if !newly_added.is_empty()
                && let Some(dir) = persist_dir
            {
                let log_path = dir.join(format!("{}.zeuslog", req.sample_sha256));
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
                    for op in &newly_added {
                        if let Ok(line) = serde_json::to_string(op) {
                            let _ = writeln!(f, "{line}");
                        }
                    }
                }
            }
            let conflicts = room.project().conflicts.len();
            write_http_json(
                &mut stream,
                200,
                "OK",
                &PushResponse {
                    sample_sha256: req.sample_sha256,
                    accepted,
                    duplicates,
                    total_ops: room.ops.len(),
                    conflicts,
                    vector_clock: room.vector_clock.clone(),
                },
            )
        }
        ("POST", "/v1/pull") => {
            let req: PullRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &serde_json::json!({"error": format!("Invalid pull JSON: {e}")}),
                    );
                }
            };
            let guard = state.lock().map_err(|_| "Sync lock poisoned.")?;
            if let Some(room) = guard.rooms.get(&req.sample_sha256) {
                let ops = room.delta_since(&req.since_clock);
                write_http_json(
                    &mut stream,
                    200,
                    "OK",
                    &PullResponse {
                        sample_sha256: req.sample_sha256,
                        ops,
                        total_ops: room.ops.len(),
                        vector_clock: room.vector_clock.clone(),
                    },
                )
            } else {
                write_http_json(
                    &mut stream,
                    200,
                    "OK",
                    &PullResponse {
                        sample_sha256: req.sample_sha256,
                        ops: Vec::new(),
                        total_ops: 0,
                        vector_clock: BTreeMap::new(),
                    },
                )
            }
        }
        _ => write_http_json(
            &mut stream,
            404,
            "Not Found",
            &serde_json::json!({"error": "Unknown sync endpoint"}),
        ),
    }
}

fn write_http_json(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    payload: &impl Serialize,
) -> Result<(), String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Failed to write sync HTTP response: {e}"))
}

#[derive(Clone, Debug)]
pub struct SyncClient {
    base_url: String,
    auth_token: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyncPullOutcome {
    pub accepted: usize,
    pub duplicates: usize,
    pub received_ops: usize,
    pub total_ops: usize,
    pub conflicts: usize,
    pub vector_clock: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyncPushOutcome {
    pub accepted: usize,
    pub duplicates: usize,
    pub total_ops: usize,
    pub conflicts: usize,
    pub vector_clock: BTreeMap<String, u64>,
}

impl SyncClient {
    pub fn new(base_url: impl Into<String>, auth_token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            auth_token,
        }
    }

    pub fn health(&self) -> Result<serde_json::Value, String> {
        let (status, body) = self.request("GET", "/health", &[])?;
        if status != 200 {
            return Err(format!("Sync health check failed ({status}): {body}"));
        }
        serde_json::from_str(&body).map_err(|e| e.to_string())
    }

    pub fn push(&self, log: &CrdtLog) -> Result<SyncPushOutcome, String> {
        let ops: Vec<&CrdtOp> = log.ops.values().collect();
        self.push_ops(&log.sample_sha256, &ops)
    }

    pub fn push_ops(
        &self,
        sample_sha256: &str,
        ops: &[&CrdtOp],
    ) -> Result<SyncPushOutcome, String> {
        let req_body = serde_json::to_vec(&serde_json::json!({
            "sample_sha256": sample_sha256,
            "ops": ops,
        }))
        .map_err(|e| e.to_string())?;
        let (status, body) = self.request("POST", "/v1/push", &req_body)?;
        if status != 200 {
            return Err(format!("Sync push failed ({status}): {body}"));
        }
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        Ok(SyncPushOutcome {
            accepted: val["accepted"].as_u64().unwrap_or(0) as usize,
            duplicates: val["duplicates"].as_u64().unwrap_or(0) as usize,
            total_ops: val["total_ops"].as_u64().unwrap_or(0) as usize,
            conflicts: val["conflicts"].as_u64().unwrap_or(0) as usize,
            vector_clock: serde_json::from_value(val["vector_clock"].clone()).unwrap_or_default(),
        })
    }

    pub fn pull(
        &self,
        log: &mut CrdtLog,
        since_clock: Option<&BTreeMap<String, u64>>,
    ) -> Result<SyncPullOutcome, String> {
        let clock = since_clock.unwrap_or(&log.vector_clock);
        let req_body = serde_json::to_vec(&serde_json::json!({
            "sample_sha256": log.sample_sha256,
            "since_clock": clock,
        }))
        .map_err(|e| e.to_string())?;
        let (status, body) = self.request("POST", "/v1/pull", &req_body)?;
        if status != 200 {
            return Err(format!("Sync pull failed ({status}): {body}"));
        }
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        let ops: Vec<CrdtOp> =
            serde_json::from_value(val["ops"].clone()).map_err(|e| e.to_string())?;
        let received_ops = ops.len();
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        for op in ops {
            if log.apply_op(op)? {
                accepted += 1;
            } else {
                duplicates += 1;
            }
        }
        let conflicts = log.project().conflicts.len();
        Ok(SyncPullOutcome {
            accepted,
            duplicates,
            received_ops,
            total_ops: log.ops.len(),
            conflicts,
            vector_clock: log.vector_clock.clone(),
        })
    }

    pub fn sync_bidirectional(
        &self,
        log: &mut CrdtLog,
    ) -> Result<(SyncPushOutcome, SyncPullOutcome), String> {
        let push = self.push(log)?;
        let pull = self.pull(log, None)?;
        Ok((push, pull))
    }

    fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, String), String> {
        let host_port = self
            .base_url
            .strip_prefix("http://")
            .unwrap_or(self.base_url.as_str());
        let (host, _) = host_port.split_once('/').unwrap_or((host_port, ""));
        let mut stream = TcpStream::connect(host)
            .map_err(|e| format!("Could not connect to sync server at {host}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(tok) = self.auth_token.as_deref() {
            let sig = hmac_sha256_hex(tok.as_bytes(), body);
            let _ = write!(
                req,
                "Authorization: Bearer {tok}\r\nX-Zeus-Signature: {sig}\r\n"
            );
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("Failed sending sync request: {e}"))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("Failed reading sync response: {e}"))?;
        let raw_text = String::from_utf8_lossy(&raw);
        let (head, resp_body) = raw_text
            .split_once("\r\n\r\n")
            .or_else(|| raw_text.split_once("\n\n"))
            .ok_or("Malformed HTTP response from sync server.")?;
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("Missing HTTP status code from sync server.")?;
        Ok((status, resp_body.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crdt_is_commutative_associative_idempotent_across_three_peers() {
        let sample = "sha256_target_binary";
        let mut a = CrdtLog::new(sample, "alice");
        let mut b = CrdtLog::new(sample, "bob");
        let mut c = CrdtLog::new(sample, "carol");

        // Concurrent edits: alice & bob conflict on symbol at 0x1000, while carol adds a comment
        // on the SAME address (field-level non-conflicting!) and a type definition.
        a.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "decrypt_alice".into(),
            },
        );
        a.record_local(
            1,
            MutationKind::SetBookmark {
                address: 0x1000,
                bookmarked: true,
            },
        );

        b.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "decrypt_bob".into(),
            },
        );
        b.record_local(
            1,
            MutationKind::ApplyBytePatch {
                file_offset: 0x20,
                address: Some(0x1020),
                original: vec![0x90, 0x90],
                replacement: vec![0x1f, 0x20],
                description: "bob patch".into(),
            },
        );

        c.record_local(
            1,
            MutationKind::SetComment {
                address: 0x1000,
                comment: "carol verified XOR loop".into(),
            },
        );
        c.record_local(
            1,
            MutationKind::DefineType {
                name: "Config".into(),
                c_decl: "struct Config { uint32_t magic; };".into(),
            },
        );
        c.record_local(
            1,
            MutationKind::SetDeobfRule {
                address: 0x1000,
                rule: DeobfRule {
                    kind: "opaque_branch".into(),
                    summary: "always true".into(),
                    branch_taken: Some(true),
                    formula: None,
                    evidence_hash: Some("deadbeef".into()),
                },
            },
        );

        let peers = [&a, &b, &c];
        let perms = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let mut states = Vec::new();
        for p in perms {
            let mut m = CrdtLog::new(sample, "observer");
            for idx in p {
                m.merge(peers[idx]).unwrap();
            }
            // Idempotency check
            let before = m.project();
            m.merge(peers[p[0]]).unwrap();
            assert_eq!(m.project(), before);
            states.push(before);
        }

        for s in &states[1..] {
            assert_eq!(s, &states[0]);
        }
        // Bob wins over Alice at same lamport=1 because "bob" > "alice", and conflict is audited.
        assert_eq!(
            states[0].symbols.get(&0x1000).map(String::as_str),
            Some("decrypt_bob")
        );
        // Carol's comment & bookmark survive alongside Bob's symbol!
        assert_eq!(
            states[0].comments.get(&0x1000).map(String::as_str),
            Some("carol verified XOR loop")
        );
        assert_eq!(states[0].bookmarks.get(&0x1000), Some(&true));
        assert_eq!(states[0].conflicts.len(), 1);
        assert_eq!(states[0].conflicts[0].target_key, "sym:0x1000");
    }

    #[test]
    fn crdt_rejects_mismatched_sample_and_tampered_op_hash() {
        let mut log = CrdtLog::new("sample_a", "alice");
        let mut foreign = CrdtLog::new("sample_b", "bob");
        let foreign_op = foreign.record_local(
            1,
            MutationKind::SetComment {
                address: 0x10,
                comment: "bad".into(),
            },
        );
        assert!(log.apply_op(foreign_op).is_err());

        let mut tampered = CrdtLog::new("sample_a", "bob").record_local(
            1,
            MutationKind::SetComment {
                address: 0x10,
                comment: "orig".into(),
            },
        );
        tampered.mutation = MutationKind::SetComment {
            address: 0x10,
            comment: "evil".into(),
        };
        assert!(log.apply_op(tampered).is_err());
    }

    #[test]
    fn git_jsonl_merge3_and_live_sync_server_roundtrip() {
        let sample = "sample_live_sync";
        let mut base = CrdtLog::new(sample, "alice");
        base.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "entry_fn".into(),
            },
        );
        let base_jsonl = base.export_jsonl();

        let mut ours = CrdtLog::import_jsonl(sample, "alice", &base_jsonl).unwrap();
        ours.record_local(
            1,
            MutationKind::SetComment {
                address: 0x1000,
                comment: "alice note".into(),
            },
        );

        let mut theirs = CrdtLog::import_jsonl(sample, "bob", &base_jsonl).unwrap();
        theirs.record_local(
            1,
            MutationKind::AddTag {
                address: 0x1000,
                tag: "crypto".into(),
            },
        );

        let m3 = git_merge3(
            sample,
            &base_jsonl,
            &ours.export_jsonl(),
            &theirs.export_jsonl(),
        )
        .unwrap();
        assert_eq!(m3.total_ops, 3);
        assert!(m3.conflicts.is_empty());
        assert_eq!(
            m3.state.comments.get(&0x1000).map(String::as_str),
            Some("alice note")
        );
        assert!(m3.state.tags[&0x1000].contains("crypto"));

        // Live server with bearer/HMAC auth & persistence.
        let dir = tempfile::tempdir().unwrap();
        let srv = ZeusSyncServer::spawn(
            "127.0.0.1:0",
            Some("secret-token".into()),
            Some(dir.path().to_path_buf()),
        )
        .unwrap();

        let unauth = SyncClient::new(srv.url(), None);
        assert!(unauth.health().is_ok());
        assert!(unauth.push(&ours).is_err());

        let client_a = SyncClient::new(srv.url(), Some("secret-token".into()));
        let push_a = client_a.push(&ours).unwrap();
        assert_eq!(push_a.accepted, 2);

        let mut peer_b = CrdtLog::new(sample, "bob");
        let pull_b = client_a.pull(&mut peer_b, None).unwrap();
        assert_eq!(pull_b.accepted, 2);
        assert_eq!(peer_b.project(), ours.project());

        // Cross-sample pollution rejected by server.
        let mut wrong = CrdtLog::new("other_binary", "mallory");
        let wrong_op = wrong.record_local(
            1,
            MutationKind::SetBookmark {
                address: 0x10,
                bookmarked: true,
            },
        );
        assert!(client_a.push_ops(sample, &[&wrong_op]).is_err());

        srv.shutdown();
    }
}
