#![forbid(unsafe_code)]
//! Multiplayer CRDT operation log, Git-friendly `.zeuslog` JSONL 3-way merge,
//! and lightweight pure-Rust HTTP/TCP sync server & client.
//!
//! Guarantees deterministic convergence (commutativity, associativity, idempotency)
//! across concurrent peers without silent data loss: concurrent conflicting mutations
//! on the same field key or overlapping byte-patch range select a deterministic LWW
//! winner by total order `(lamport, peer_id, seq)` while preserving an explicit
//! [`ConflictRecord`] audit trail.

use crate::sync_crypto::{EncryptedSyncStream, ZENC_MAGIC};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    ops::Bound,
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
    RenameLocalVar {
        function_addr: u64,
        slot: String,
        name: String,
    },
    SetVarType {
        function_addr: u64,
        slot: String,
        ty: String,
    },
    ResolveConflict {
        target_key: String,
        chosen_op_hash: String,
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
            Self::RenameLocalVar {
                function_addr,
                slot,
                ..
            } => format!("lvar:0x{function_addr:X}:{slot}"),
            Self::SetVarType {
                function_addr,
                slot,
                ..
            } => format!("lvartype:0x{function_addr:X}:{slot}"),
            Self::ResolveConflict { target_key, .. } => target_key.clone(),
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
pub struct ProjectedLocalVar {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedConflict {
    pub target_key: String,
    pub chosen_op_hash: String,
    pub resolver: OpId,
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
    #[serde(
        default,
        serialize_with = "serialize_local_vars_map",
        deserialize_with = "deserialize_local_vars_map"
    )]
    pub local_vars: BTreeMap<(u64, String), ProjectedLocalVar>,
    pub conflicts: Vec<ConflictRecord>,
    #[serde(default)]
    pub resolved_conflicts: Vec<ResolvedConflict>,
}

fn serialize_local_vars_map<S>(
    vars: &BTreeMap<(u64, String), ProjectedLocalVar>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let items: Vec<(&(u64, String), &ProjectedLocalVar)> = vars.iter().collect();
    items.serialize(serializer)
}

fn deserialize_local_vars_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<(u64, String), ProjectedLocalVar>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<((u64, String), ProjectedLocalVar)>::deserialize(deserializer)?;
    Ok(items.into_iter().collect())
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

#[derive(Clone, Debug, Default)]
struct CrdtCheckpoint {
    max_op_id: Option<OpId>,
    op_count: usize,
    state: ProjectedState,
    hash_to_id: BTreeMap<String, OpId>,
    ancestors: BTreeMap<OpId, BTreeSet<String>>,
    last_by_key: BTreeMap<String, (OpId, String, String)>,
    patch_ranges: Vec<(usize, usize, OpId, String, String)>,
}

#[derive(Clone, Debug, Default)]
struct CheckpointCache(Option<Box<CrdtCheckpoint>>);

impl PartialEq for CheckpointCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for CheckpointCache {}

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
    #[serde(skip)]
    checkpoint: CheckpointCache,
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
            checkpoint: CheckpointCache::default(),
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
        if let Some(ref cp) = self.checkpoint.0
            && cp.max_op_id.as_ref().is_some_and(|max_id| &op.id <= max_id)
        {
            self.checkpoint.0 = None;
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

    pub fn resolve_conflict(
        &mut self,
        target_key: &str,
        chosen_op_hash: &str,
        mapping_revision: u64,
    ) -> Result<CrdtOp, String> {
        let Some(chosen) = self
            .ops
            .values()
            .find(|op| op.op_hash == chosen_op_hash)
            .cloned()
        else {
            return Err(format!(
                "Cannot resolve conflict for '{target_key}': chosen op hash '{chosen_op_hash}' not found in CRDT log."
            ));
        };
        if chosen.mutation.target_key() != target_key {
            return Err(format!(
                "Chosen op '{chosen_op_hash}' belongs to '{}', not '{target_key}'.",
                chosen.mutation.target_key()
            ));
        }
        Ok(self.record_local(
            mapping_revision,
            MutationKind::ResolveConflict {
                target_key: target_key.to_owned(),
                chosen_op_hash: chosen_op_hash.to_owned(),
            },
        ))
    }

    /// Materialize/advance an incremental checkpoint snapshot so subsequent merges and queries
    /// only process tail operations added after `cp.max_op_id` instead of replaying from op 0.
    pub fn create_checkpoint(&mut self) -> &ProjectedState {
        let _ = self.project_incremental();
        &self
            .checkpoint
            .0
            .as_ref()
            .expect("checkpoint initialized")
            .state
    }

    /// Project the current CRDT log state incrementally using the stored checkpoint snapshot
    /// whenever only strictly newer `OpId`s were appended since the previous projection.
    pub fn project_incremental(&mut self) -> ProjectedState {
        let mut cp = self.checkpoint.0.take().unwrap_or_default();
        if let Some(ref max_id) = cp.max_op_id
            && cp.op_count == self.ops.len()
            && self.ops.keys().next_back() == Some(max_id)
        {
            let state = cp.state.clone();
            self.checkpoint.0 = Some(cp);
            return state;
        }

        let range_start = match cp.max_op_id.as_ref() {
            Some(prev_id) => Bound::Excluded(prev_id.clone()),
            None => Bound::Unbounded,
        };
        let tail_ops: Vec<&CrdtOp> = self
            .ops
            .range((range_start, Bound::Unbounded))
            .map(|(_, op)| op)
            .collect();

        for op in tail_ops {
            cp.hash_to_id.insert(op.op_hash.clone(), op.id.clone());
            let mut set = BTreeSet::new();
            let mut stack: Vec<String> = op.parents.clone();
            while let Some(parent_hash) = stack.pop() {
                if set.insert(parent_hash.clone())
                    && let Some(pid) = cp.hash_to_id.get(parent_hash.as_str()).cloned()
                {
                    if let Some(prev) = cp.ancestors.get(&pid) {
                        set.extend(prev.iter().cloned());
                    } else if let Some(parent_op) = self.ops.get(&pid) {
                        for gp in &parent_op.parents {
                            if !set.contains(gp) {
                                stack.push(gp.clone());
                            }
                        }
                    }
                }
            }
            cp.ancestors.insert(op.id.clone(), set);

            let key = op.mutation.target_key();
            if let MutationKind::ResolveConflict {
                target_key,
                chosen_op_hash,
            } = &op.mutation
            {
                if let Some(chosen_id) = cp.hash_to_id.get(chosen_op_hash.as_str()).cloned()
                    && let Some(chosen_op) = self.ops.get(&chosen_id)
                {
                    apply_mutation_value_owned(
                        &mut cp.state,
                        chosen_op,
                        &key,
                        &mut cp.patch_ranges,
                        &cp.ancestors,
                        false,
                    );
                    cp.last_by_key.insert(
                        target_key.clone(),
                        (
                            op.id.clone(),
                            op.op_hash.clone(),
                            op.mutation.value_digest(),
                        ),
                    );
                    cp.state.conflicts.retain(|c| c.target_key != *target_key);
                    cp.state.resolved_conflicts.push(ResolvedConflict {
                        target_key: target_key.clone(),
                        chosen_op_hash: chosen_op_hash.clone(),
                        resolver: op.id.clone(),
                    });
                }
            } else {
                if let Some((prev_id, prev_hash, prev_digest)) = cp.last_by_key.get(&key) {
                    let prev_is_ancestor = cp
                        .ancestors
                        .get(&op.id)
                        .is_some_and(|set| set.contains(prev_hash));
                    if !prev_is_ancestor && *prev_digest != op.mutation.value_digest() {
                        cp.state.conflicts.push(ConflictRecord {
                            target_key: key.clone(),
                            winner: op.id.clone(),
                            loser: prev_id.clone(),
                            winner_hash: op.op_hash.clone(),
                            loser_hash: prev_hash.clone(),
                            reason: "concurrent_field_edit_lww".into(),
                        });
                    }
                }
                cp.last_by_key.insert(
                    key.clone(),
                    (
                        op.id.clone(),
                        op.op_hash.clone(),
                        op.mutation.value_digest(),
                    ),
                );
                apply_mutation_value_owned(
                    &mut cp.state,
                    op,
                    &key,
                    &mut cp.patch_ranges,
                    &cp.ancestors,
                    true,
                );
            }
            cp.max_op_id = Some(op.id.clone());
            cp.op_count += 1;
        }

        let state = cp.state.clone();
        self.checkpoint.0 = Some(cp);
        state
    }

    pub fn project(&self) -> ProjectedState {
        if let Some(ref cp) = self.checkpoint.0
            && cp.op_count == self.ops.len()
            && cp.max_op_id.as_ref() == self.ops.keys().next_back()
        {
            return cp.state.clone();
        }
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
            if let MutationKind::ResolveConflict {
                target_key,
                chosen_op_hash,
            } = &op.mutation
            {
                if let Some(&chosen_id) = hash_to_id.get(chosen_op_hash.as_str())
                    && let Some(chosen_op) = self.ops.get(chosen_id)
                {
                    apply_mutation_value(
                        &mut state,
                        chosen_op,
                        &key,
                        &mut patch_ranges,
                        &ancestors,
                        false,
                    );
                    last_by_key.insert(target_key.clone(), op);
                    state.conflicts.retain(|c| c.target_key != *target_key);
                    state.resolved_conflicts.push(ResolvedConflict {
                        target_key: target_key.clone(),
                        chosen_op_hash: chosen_op_hash.clone(),
                        resolver: op.id.clone(),
                    });
                }
                continue;
            }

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
            apply_mutation_value(&mut state, op, &key, &mut patch_ranges, &ancestors, true);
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

fn apply_mutation_value_owned(
    state: &mut ProjectedState,
    op: &CrdtOp,
    key: &str,
    patch_ranges: &mut Vec<(usize, usize, OpId, String, String)>,
    ancestors: &BTreeMap<OpId, BTreeSet<String>>,
    check_patch_overlap: bool,
) {
    match &op.mutation {
        MutationKind::ApplyBytePatch {
            file_offset,
            address,
            original,
            replacement,
            description,
        } => {
            let end = file_offset.saturating_add(replacement.len());
            if check_patch_overlap {
                for (p_start, p_end, prev_id, prev_hash, prev_key) in patch_ranges.iter() {
                    let overlap = *file_offset < *p_end && *p_start < end;
                    if overlap && prev_key != key {
                        let prev_is_ancestor = ancestors
                            .get(&op.id)
                            .is_some_and(|set| set.contains(prev_hash));
                        if !prev_is_ancestor {
                            state.conflicts.push(ConflictRecord {
                                target_key: key.to_owned(),
                                winner: op.id.clone(),
                                loser: prev_id.clone(),
                                winner_hash: op.op_hash.clone(),
                                loser_hash: prev_hash.clone(),
                                reason: "concurrent_overlapping_byte_patch".into(),
                            });
                        }
                    }
                }
                patch_ranges.push((
                    *file_offset,
                    end,
                    op.id.clone(),
                    op.op_hash.clone(),
                    key.to_owned(),
                ));
            }
            state.patches.insert(
                key.to_owned(),
                ProjectedPatch {
                    patch_key: key.to_owned(),
                    file_offset: *file_offset,
                    address: *address,
                    original: original.clone(),
                    replacement: replacement.clone(),
                    description: description.clone(),
                    enabled: true,
                },
            );
        }
        _ => {
            let mut dummy_ranges: Vec<(usize, usize, &CrdtOp)> = Vec::new();
            apply_mutation_value(state, op, key, &mut dummy_ranges, ancestors, false);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_mutation_value<'a>(
    state: &mut ProjectedState,
    op: &'a CrdtOp,
    key: &str,
    patch_ranges: &mut Vec<(usize, usize, &'a CrdtOp)>,
    ancestors: &BTreeMap<OpId, BTreeSet<String>>,
    check_patch_overlap: bool,
) {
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
            if check_patch_overlap {
                for &(p_start, p_end, prev) in patch_ranges.iter() {
                    let overlap = *file_offset < p_end && p_start < end;
                    if overlap && prev.mutation.target_key() != key {
                        let prev_is_ancestor = ancestors
                            .get(&op.id)
                            .is_some_and(|set| set.contains(&prev.op_hash));
                        if !prev_is_ancestor {
                            state.conflicts.push(ConflictRecord {
                                target_key: key.to_owned(),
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
            }
            state.patches.insert(
                key.to_owned(),
                ProjectedPatch {
                    patch_key: key.to_owned(),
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
        MutationKind::RenameLocalVar {
            function_addr,
            slot,
            name,
        } => {
            let entry = state
                .local_vars
                .entry((*function_addr, slot.clone()))
                .or_default();
            entry.name = (!name.is_empty()).then(|| name.clone());
        }
        MutationKind::SetVarType {
            function_addr,
            slot,
            ty,
        } => {
            let entry = state
                .local_vars
                .entry((*function_addr, slot.clone()))
                .or_default();
            entry.ty = (!ty.is_empty()).then(|| ty.clone());
        }
        MutationKind::ResolveConflict { .. } => {}
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRole {
    Viewer,
    Analyst,
    Admin,
}

impl SyncRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Analyst => "analyst",
            Self::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" | "read" | "ro" => Ok(Self::Viewer),
            "analyst" | "editor" | "rw" => Ok(Self::Analyst),
            "admin" | "owner" => Ok(Self::Admin),
            other => Err(format!(
                "Unsupported sync role '{other}' (expected viewer, analyst, admin)."
            )),
        }
    }

    pub fn can_push(self) -> bool {
        matches!(self, Self::Analyst | Self::Admin)
    }

    pub fn can_update_presence(self) -> bool {
        matches!(self, Self::Analyst | Self::Admin)
    }

    pub fn can_view_audit(self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyncAuthConfig {
    pub admin_token: Option<String>,
    pub scoped_tokens: BTreeMap<String, SyncRole>,
    /// Explicitly opt into plaintext HTTP debugging (`--insecure-plaintext`). Defaults to `false`
    /// so all sync traffic enforces ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM (`ZENC`).
    #[serde(default)]
    pub allow_insecure_plaintext: bool,
}

impl SyncAuthConfig {
    pub fn from_token_and_env(admin_token: Option<String>) -> Self {
        let mut cfg = Self {
            admin_token,
            scoped_tokens: BTreeMap::new(),
            allow_insecure_plaintext: false,
        };
        if let Ok(raw) = std::env::var("ZEUS_SYNC_TOKENS")
            && !raw.trim().is_empty()
            && let Ok(parsed) = Self::parse_tokens_spec(&raw)
        {
            cfg.scoped_tokens = parsed;
        }
        cfg
    }

    pub fn parse_tokens_spec(spec: &str) -> Result<BTreeMap<String, SyncRole>, String> {
        let mut out = BTreeMap::new();
        for entry in spec.split([',', ';']) {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (tok, role_str) = trimmed
                .split_once('=')
                .ok_or_else(|| format!("Invalid token spec '{trimmed}' (expected token=role)."))?;
            let tok = tok.trim();
            if tok.is_empty() {
                return Err("Empty token in token spec.".into());
            }
            out.insert(tok.to_owned(), SyncRole::parse(role_str)?);
        }
        Ok(out)
    }

    pub fn is_open(&self) -> bool {
        self.admin_token.is_none() && self.scoped_tokens.is_empty()
    }

    fn authenticate(&self, headers: &BTreeMap<String, String>, body: &[u8]) -> Option<SyncRole> {
        if self.is_open() {
            return Some(SyncRole::Admin);
        }
        let bearer = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        let sig = headers
            .get("x-zeus-signature")
            .map(String::as_str)
            .map(str::trim);

        if let Some(secret) = self.admin_token.as_deref() {
            let bearer_ok = bearer.is_some_and(|t| constant_time_eq(t, secret));
            let expected = hmac_sha256_hex(secret.as_bytes(), body);
            let hmac_ok = sig.is_some_and(|s| constant_time_eq(s, &expected));
            if bearer_ok || hmac_ok {
                return Some(SyncRole::Admin);
            }
        }
        for (tok, role) in &self.scoped_tokens {
            let bearer_ok = bearer.is_some_and(|t| constant_time_eq(t, tok));
            let expected = hmac_sha256_hex(tok.as_bytes(), body);
            let hmac_ok = sig.is_some_and(|s| constant_time_eq(s, &expected));
            if bearer_ok || hmac_ok {
                return Some(*role);
            }
        }
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PeerPresence {
    pub sample_sha256: String,
    pub peer_id: String,
    pub address: u64,
    pub function_name: String,
    pub status: String,
    pub updated_epoch_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyncAuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor_role: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_sha256: Option<String>,
    pub outcome: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SseSyncEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

#[derive(Default)]
struct SyncServerState {
    rooms: BTreeMap<String, CrdtLog>,
    presence: BTreeMap<(String, String), PeerPresence>,
    sse_events: std::collections::VecDeque<(u64, String, CrdtOp)>,
    next_stream_seq: u64,
    audit_log: std::collections::VecDeque<SyncAuditEvent>,
    next_audit_seq: u64,
}

impl SyncServerState {
    fn record_audit(
        &mut self,
        persist_dir: Option<&PathBuf>,
        actor_role: &str,
        action: &str,
        sample_sha256: Option<&str>,
        outcome: &str,
        detail: impl Into<String>,
    ) {
        self.next_audit_seq += 1;
        let ev = SyncAuditEvent {
            seq: self.next_audit_seq,
            timestamp_ms: unix_epoch_ms(),
            actor_role: actor_role.to_owned(),
            action: action.to_owned(),
            sample_sha256: sample_sha256.map(str::to_owned),
            outcome: outcome.to_owned(),
            detail: detail.into(),
        };
        if self.audit_log.len() >= 1024 {
            self.audit_log.pop_front();
        }
        if let Some(dir) = persist_dir
            && let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("sync_audit.jsonl"))
            && let Ok(line) = serde_json::to_string(&ev)
        {
            let _ = writeln!(f, "{line}");
        }
        self.audit_log.push_back(ev);
    }
}

struct SyncHub {
    state: Mutex<SyncServerState>,
    events_cvar: std::sync::Condvar,
}

fn unix_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct ZeusSyncServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    hub: Arc<SyncHub>,
    queue: Arc<(
        Mutex<std::collections::VecDeque<TcpStream>>,
        std::sync::Condvar,
    )>,
    handles: Vec<JoinHandle<()>>,
}

impl ZeusSyncServer {
    pub fn spawn(
        listen_addr: &str,
        auth_token: Option<String>,
        persist_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::spawn_with_config(
            listen_addr,
            SyncAuthConfig::from_token_and_env(auth_token),
            persist_dir,
        )
    }

    pub fn spawn_with_config(
        listen_addr: &str,
        auth_config: SyncAuthConfig,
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

        let hub = Arc::new(SyncHub {
            state: Mutex::new(SyncServerState::default()),
            events_cvar: std::sync::Condvar::new(),
        });
        if let Some(dir) = persist_dir.as_ref() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("Could not create sync persist dir {}: {e}", dir.display()))?;
            if let Ok(entries) = fs::read_dir(dir) {
                let mut guard = hub.state.lock().map_err(|_| "Sync state lock poisoned.")?;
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
        let auth = Arc::new(auth_config);
        let persist = persist_dir.map(Arc::new);
        let queue = Arc::new((
            Mutex::new(std::collections::VecDeque::<TcpStream>::new()),
            std::sync::Condvar::new(),
        ));

        let mut handles = Vec::with_capacity(7);
        for worker_idx in 0..6usize {
            let stop_w = Arc::clone(&stop);
            let hub_w = Arc::clone(&hub);
            let auth_w = Arc::clone(&auth);
            let persist_w = persist.clone();
            let queue_w = Arc::clone(&queue);
            let w_handle = thread::Builder::new()
                .name(format!("zeus-sync-worker-{worker_idx}"))
                .spawn(move || {
                    let (q_lock, q_cvar) = &*queue_w;
                    loop {
                        let stream = {
                            let Ok(mut guard) = q_lock.lock() else {
                                break;
                            };
                            while guard.is_empty() && !stop_w.load(AtomicOrdering::Relaxed) {
                                let (g, _) =
                                    match q_cvar.wait_timeout(guard, Duration::from_millis(25)) {
                                        Ok(pair) => pair,
                                        Err(_) => return,
                                    };
                                guard = g;
                            }
                            if stop_w.load(AtomicOrdering::Relaxed) {
                                break;
                            }
                            guard.pop_front()
                        };
                        if let Some(stream) = stream {
                            let _ = handle_sync_connection(
                                stream,
                                &hub_w,
                                &auth_w,
                                persist_w.as_deref(),
                                &stop_w,
                            );
                        }
                    }
                })
                .map_err(|e| format!("Failed to spawn sync worker thread: {e}"))?;
            handles.push(w_handle);
        }

        let stop_accept = Arc::clone(&stop);
        let queue_accept = Arc::clone(&queue);
        let accept_handle = thread::Builder::new()
            .name("zeus-sync-acceptor".into())
            .spawn(move || {
                let (q_lock, q_cvar) = &*queue_accept;
                while !stop_accept.load(AtomicOrdering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if let Ok(mut guard) = q_lock.lock() {
                                if guard.len() >= 128 {
                                    guard.pop_front();
                                }
                                guard.push_back(stream);
                                q_cvar.notify_one();
                            }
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
            .map_err(|e| format!("Failed to spawn sync acceptor thread: {e}"))?;
        handles.push(accept_handle);

        Ok(Self {
            addr,
            stop,
            hub,
            queue,
            handles,
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(mut self) {
        self.stop_all();
    }

    fn stop_all(&mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        self.queue.1.notify_all();
        self.hub.events_cvar.notify_all();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for ZeusSyncServer {
    fn drop(&mut self) {
        self.stop_all();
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

#[derive(Deserialize)]
struct PresenceRequest {
    sample_sha256: String,
    peer_id: String,
    address: u64,
    #[serde(default)]
    function_name: String,
    #[serde(default = "default_presence_status")]
    status: String,
}

fn default_presence_status() -> String {
    "active".into()
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

fn prune_stale_presence(presence: &mut BTreeMap<(String, String), PeerPresence>, now_ms: u64) {
    presence.retain(|_, p| now_ms.saturating_sub(p.updated_epoch_ms) <= 120_000);
}

enum SyncStream {
    Plain(TcpStream),
    Encrypted(Box<EncryptedSyncStream<TcpStream>>),
}

impl Read for SyncStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Encrypted(s) => s.read(buf),
        }
    }
}

impl Write for SyncStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Encrypted(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Encrypted(s) => s.flush(),
        }
    }
}

#[allow(clippy::type_complexity)]
fn read_sync_http_request(
    stream: &mut SyncStream,
) -> Result<Option<(String, String, BTreeMap<String, String>, Vec<u8>)>, String> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end;
    let delim_len;
    loop {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err("Truncated HTTP request header".into());
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.len() > MAX_SYNC_HEADER_BYTES {
            return Err("Headers too large".into());
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            delim_len = 4;
            break;
        }
        if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
            head_end = pos;
            delim_len = 2;
            break;
        }
    }

    let head_text = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("/").to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_SYNC_BODY_BYTES {
        return Err("BODY_TOO_LARGE".into());
    }
    let already = raw[head_end + delim_len..].to_vec();
    let mut body = Vec::with_capacity(content_len);
    if already.len() >= content_len {
        body.extend_from_slice(&already[..content_len]);
    } else {
        body.extend_from_slice(&already);
        let rem = content_len - already.len();
        let old_len = body.len();
        body.resize(old_len + rem, 0);
        stream
            .read_exact(&mut body[old_len..])
            .map_err(|e| e.to_string())?;
    }
    Ok(Some((method, target, headers, body)))
}

fn handle_sync_connection(
    tcp_stream: TcpStream,
    hub: &SyncHub,
    auth_config: &SyncAuthConfig,
    persist_dir: Option<&PathBuf>,
    stop_flag: &AtomicBool,
) -> Result<(), String> {
    let _ = tcp_stream.set_nonblocking(false);
    let _ = tcp_stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp_stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut peek_magic = [0u8; 4];
    let peeked = tcp_stream.peek(&mut peek_magic).unwrap_or(0);
    let mut stream = if peeked == 4 && peek_magic == ZENC_MAGIC {
        SyncStream::Encrypted(Box::new(EncryptedSyncStream::server_handshake(tcp_stream)?))
    } else if !auth_config.allow_insecure_plaintext {
        let mut plain = SyncStream::Plain(tcp_stream);
        return write_http_json(
            &mut plain,
            426,
            "Upgrade Required",
            &serde_json::json!({
                "error": "Encrypted ZENC (P-256 ECDH + AES-256-GCM) transport required; start zeus-sync with --insecure-plaintext only for local debugging"
            }),
        );
    } else {
        SyncStream::Plain(tcp_stream)
    };

    let (method, target, headers, body) = match read_sync_http_request(&mut stream) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(ref e) if e == "Headers too large" => {
            return write_http_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &serde_json::json!({"error": "Headers too large"}),
            );
        }
        Err(ref e) if e == "BODY_TOO_LARGE" => {
            return write_http_json(
                &mut stream,
                413,
                "Payload Too Large",
                &serde_json::json!({"error": "Body exceeds 4 MiB limit"}),
            );
        }
        Err(e) => return Err(e),
    };
    let method = method.as_str();
    let target = target.as_str();

    if method == "GET" && target == "/health" {
        return write_http_json(
            &mut stream,
            200,
            "OK",
            &serde_json::json!({"status": "ok", "protocol": "zeus-sync/1.1"}),
        );
    }

    let Some(role) = auth_config.authenticate(&headers, &body) else {
        if let Ok(mut guard) = hub.state.lock() {
            guard.record_audit(
                persist_dir,
                "anonymous",
                &format!("{method} {target}"),
                None,
                "denied_401",
                "Missing or invalid sync credentials",
            );
        }
        return write_http_json(
            &mut stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "Missing or invalid sync credentials"}),
        );
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/v1/status") => {
            let sample = query_param(query, "sample").unwrap_or("");
            let guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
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
                        "stream_head_seq": guard.next_stream_seq,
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
                        "stream_head_seq": guard.next_stream_seq,
                    }),
                )
            }
        }
        ("POST", "/v1/push") => {
            if !role.can_push() {
                if let Ok(mut guard) = hub.state.lock() {
                    guard.record_audit(
                        persist_dir,
                        role.as_str(),
                        "POST /v1/push",
                        None,
                        "denied_403",
                        "Viewer role cannot push mutations",
                    );
                }
                return write_http_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    &serde_json::json!({"error": "Forbidden: viewer role cannot push mutations"}),
                );
            }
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
            let mut guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
            let (accepted, duplicates, newly_added, total_ops, conflicts, vector_clock) = {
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
                (
                    accepted,
                    duplicates,
                    newly_added,
                    room.ops.len(),
                    conflicts,
                    room.vector_clock.clone(),
                )
            };
            for op in &newly_added {
                guard.next_stream_seq += 1;
                let seq = guard.next_stream_seq;
                if guard.sse_events.len() >= 1024 {
                    guard.sse_events.pop_front();
                }
                guard
                    .sse_events
                    .push_back((seq, req.sample_sha256.clone(), op.clone()));
            }
            guard.record_audit(
                persist_dir,
                role.as_str(),
                "POST /v1/push",
                Some(&req.sample_sha256),
                "ok",
                format!("accepted={accepted}, duplicates={duplicates}, total={total_ops}"),
            );
            if !newly_added.is_empty() {
                hub.events_cvar.notify_all();
            }
            drop(guard);
            write_http_json(
                &mut stream,
                200,
                "OK",
                &PushResponse {
                    sample_sha256: req.sample_sha256,
                    accepted,
                    duplicates,
                    total_ops,
                    conflicts,
                    vector_clock,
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
            let mut guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
            let (ops, total_ops, vector_clock) =
                if let Some(room) = guard.rooms.get(&req.sample_sha256) {
                    (
                        room.delta_since(&req.since_clock),
                        room.ops.len(),
                        room.vector_clock.clone(),
                    )
                } else {
                    (Vec::new(), 0, BTreeMap::new())
                };
            guard.record_audit(
                persist_dir,
                role.as_str(),
                "POST /v1/pull",
                Some(&req.sample_sha256),
                "ok",
                format!("returned={}", ops.len()),
            );
            drop(guard);
            write_http_json(
                &mut stream,
                200,
                "OK",
                &PullResponse {
                    sample_sha256: req.sample_sha256,
                    ops,
                    total_ops,
                    vector_clock,
                },
            )
        }
        ("POST", "/v1/presence") => {
            if !role.can_update_presence() {
                if let Ok(mut guard) = hub.state.lock() {
                    guard.record_audit(
                        persist_dir,
                        role.as_str(),
                        "POST /v1/presence",
                        None,
                        "denied_403",
                        "Viewer role cannot publish presence",
                    );
                }
                return write_http_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    &serde_json::json!({"error": "Forbidden: viewer role cannot update presence"}),
                );
            }
            let req: PresenceRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &serde_json::json!({"error": format!("Invalid presence JSON: {e}")}),
                    );
                }
            };
            let now_ms = unix_epoch_ms();
            let mut guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
            prune_stale_presence(&mut guard.presence, now_ms);
            guard.presence.insert(
                (req.sample_sha256.clone(), req.peer_id.clone()),
                PeerPresence {
                    sample_sha256: req.sample_sha256.clone(),
                    peer_id: req.peer_id,
                    address: req.address,
                    function_name: req.function_name,
                    status: req.status,
                    updated_epoch_ms: now_ms,
                },
            );
            let peers: Vec<PeerPresence> = guard
                .presence
                .values()
                .filter(|p| p.sample_sha256 == req.sample_sha256)
                .cloned()
                .collect();
            drop(guard);
            write_http_json(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({
                    "sample_sha256": req.sample_sha256,
                    "peers": peers,
                }),
            )
        }
        ("GET", "/v1/presence") => {
            let sample = query_param(query, "sample").unwrap_or("");
            let now_ms = unix_epoch_ms();
            let mut guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
            prune_stale_presence(&mut guard.presence, now_ms);
            let peers: Vec<PeerPresence> = guard
                .presence
                .values()
                .filter(|p| sample.is_empty() || p.sample_sha256 == sample)
                .cloned()
                .collect();
            drop(guard);
            write_http_json(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({
                    "sample_sha256": sample,
                    "peers": peers,
                }),
            )
        }
        ("GET", "/v1/audit") => {
            if !role.can_view_audit() {
                if let Ok(mut guard) = hub.state.lock() {
                    guard.record_audit(
                        persist_dir,
                        role.as_str(),
                        "GET /v1/audit",
                        None,
                        "denied_403",
                        "Admin role required to inspect sync audit log",
                    );
                }
                return write_http_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    &serde_json::json!({"error": "Forbidden: admin role required to view audit log"}),
                );
            }
            let limit = query_param(query, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 1024);
            let guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
            let total = guard.audit_log.len();
            let skip = total.saturating_sub(limit);
            let events: Vec<SyncAuditEvent> = guard.audit_log.iter().skip(skip).cloned().collect();
            drop(guard);
            write_http_json(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({
                    "count": events.len(),
                    "events": events,
                }),
            )
        }
        ("GET", "/v1/stream") => {
            let sample = query_param(query, "sample").unwrap_or("");
            let since_seq = query_param(query, "since_seq").and_then(|v| v.parse::<u64>().ok());
            let idle_ms = query_param(query, "timeout_ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(10_000)
                .clamp(50, 30_000);
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
            if stream.write_all(header.as_bytes()).is_err() {
                return Ok(());
            }
            let mut cursor_seq = {
                let guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
                since_seq.unwrap_or(guard.next_stream_seq)
            };
            let ready_payload = serde_json::json!({
                "sample_sha256": sample,
                "head_seq": cursor_seq,
            });
            let ready_msg = format!("event: ready\ndata: {ready_payload}\n\n");
            if stream
                .write_all(ready_msg.as_bytes())
                .and_then(|_| stream.flush())
                .is_err()
            {
                return Ok(());
            }

            let started = std::time::Instant::now();
            while !stop_flag.load(AtomicOrdering::Relaxed)
                && started.elapsed() < Duration::from_millis(idle_ms)
            {
                let batch: Vec<(u64, CrdtOp)> = {
                    let mut guard = hub.state.lock().map_err(|_| "Sync lock poisoned.")?;
                    let mut found: Vec<(u64, CrdtOp)> = guard
                        .sse_events
                        .iter()
                        .filter(|(seq, s, _)| {
                            *seq > cursor_seq && (sample.is_empty() || s == sample)
                        })
                        .map(|(seq, _, op)| (*seq, op.clone()))
                        .collect();
                    if found.is_empty() {
                        let (g, _) = hub
                            .events_cvar
                            .wait_timeout(guard, Duration::from_millis(25))
                            .map_err(|_| "Sync cvar lock poisoned.")?;
                        guard = g;
                        found = guard
                            .sse_events
                            .iter()
                            .filter(|(seq, s, _)| {
                                *seq > cursor_seq && (sample.is_empty() || s == sample)
                            })
                            .map(|(seq, _, op)| (*seq, op.clone()))
                            .collect();
                    }
                    found
                };
                for (seq, op) in batch {
                    cursor_seq = cursor_seq.max(seq);
                    if let Ok(json) = serde_json::to_string(&op) {
                        let frame = format!("id: {seq}\nevent: op\ndata: {json}\n\n");
                        if stream
                            .write_all(frame.as_bytes())
                            .and_then(|_| stream.flush())
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                }
            }
            Ok(())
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
    stream: &mut impl Write,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyncSecurityConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default = "default_verify_tls")]
    pub verify_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
}

fn default_verify_tls() -> bool {
    true
}

impl Default for SyncSecurityConfig {
    fn default() -> Self {
        Self {
            ca_cert_path: None,
            verify_tls: true,
            oidc_issuer: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SyncClient {
    base_url: String,
    auth_token: Option<String>,
    security: SyncSecurityConfig,
    allow_insecure_plaintext: bool,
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
            security: SyncSecurityConfig::default(),
            allow_insecure_plaintext: false,
        }
    }

    pub fn with_insecure_plaintext(mut self, allow: bool) -> Self {
        self.allow_insecure_plaintext = allow;
        self
    }

    pub fn with_security(mut self, security: SyncSecurityConfig) -> Self {
        self.security = security;
        self
    }

    pub fn security(&self) -> &SyncSecurityConfig {
        &self.security
    }

    pub fn validate_security(&self) -> Result<(), String> {
        if let Some(ca_path) = self
            .security
            .ca_cert_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let content = std::fs::read_to_string(ca_path)
                .map_err(|e| format!("Could not read TLS CA certificate '{ca_path}': {e}"))?;
            if !content.contains("-----BEGIN CERTIFICATE-----") {
                return Err(format!(
                    "TLS CA certificate '{ca_path}' does not contain a PEM certificate block."
                ));
            }
        }
        if self.base_url.starts_with("https://")
            && self.security.verify_tls
            && self
                .security
                .ca_cert_path
                .as_deref()
                .is_some_and(|s| s.trim().is_empty())
        {
            return Err(
                "HTTPS sync requires a valid CA certificate path or disabling TLS verification."
                    .into(),
            );
        }
        Ok(())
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

    pub fn update_presence(
        &self,
        sample_sha256: &str,
        peer_id: &str,
        address: u64,
        function_name: &str,
        status: &str,
    ) -> Result<Vec<PeerPresence>, String> {
        let req_body = serde_json::to_vec(&serde_json::json!({
            "sample_sha256": sample_sha256,
            "peer_id": peer_id,
            "address": address,
            "function_name": function_name,
            "status": status,
        }))
        .map_err(|e| e.to_string())?;
        let (status_code, body) = self.request("POST", "/v1/presence", &req_body)?;
        if status_code != 200 {
            return Err(format!(
                "Sync presence update failed ({status_code}): {body}"
            ));
        }
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        serde_json::from_value(val["peers"].clone()).map_err(|e| e.to_string())
    }

    pub fn get_presence(&self, sample_sha256: &str) -> Result<Vec<PeerPresence>, String> {
        let path = format!("/v1/presence?sample={sample_sha256}");
        let (status_code, body) = self.request("GET", &path, &[])?;
        if status_code != 200 {
            return Err(format!(
                "Sync presence query failed ({status_code}): {body}"
            ));
        }
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        serde_json::from_value(val["peers"].clone()).map_err(|e| e.to_string())
    }

    pub fn get_audit(&self, limit: usize) -> Result<Vec<SyncAuditEvent>, String> {
        let path = format!("/v1/audit?limit={limit}");
        let (status_code, body) = self.request("GET", &path, &[])?;
        if status_code != 200 {
            return Err(format!("Sync audit query failed ({status_code}): {body}"));
        }
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        serde_json::from_value(val["events"].clone()).map_err(|e| e.to_string())
    }

    pub fn subscribe_sse_events(
        &self,
        sample_sha256: &str,
        since_seq: Option<u64>,
        timeout_ms: u64,
        max_op_events: usize,
    ) -> Result<Vec<SseSyncEvent>, String> {
        let host_port = self
            .base_url
            .strip_prefix("http://")
            .unwrap_or(self.base_url.as_str());
        let (host, _) = host_port.split_once('/').unwrap_or((host_port, ""));
        let tcp_stream = TcpStream::connect(host)
            .map_err(|e| format!("Could not connect to sync server SSE at {host}: {e}"))?;
        let _ =
            tcp_stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(100, 30_000))));
        let _ = tcp_stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut stream = if self.allow_insecure_plaintext {
            SyncStream::Plain(tcp_stream)
        } else {
            SyncStream::Encrypted(Box::new(EncryptedSyncStream::client_handshake(tcp_stream)?))
        };

        let mut path = format!("/v1/stream?sample={sample_sha256}&timeout_ms={timeout_ms}");
        if let Some(seq) = since_seq {
            let _ = write!(path, "&since_seq={seq}");
        }
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
        );
        if let Some(tok) = self.auth_token.as_deref() {
            let sig = hmac_sha256_hex(tok.as_bytes(), &[]);
            let _ = write!(
                req,
                "Authorization: Bearer {tok}\r\nX-Zeus-Signature: {sig}\r\n"
            );
        }
        if let Some(issuer) = self
            .security
            .oidc_issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = write!(req, "X-Zeus-OIDC-Issuer: {issuer}\r\n");
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| format!("Failed sending SSE request: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| format!("Failed reading SSE status: {e}"))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(format!("SSE subscription failed ({status}): {status_line}"));
        }
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("Failed reading SSE header: {e}"))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }

        let mut events = Vec::new();
        let mut op_count = 0usize;
        let mut cur_id: Option<String> = None;
        let mut cur_event = String::new();
        let mut cur_data = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        while std::time::Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        if !cur_data.is_empty() || !cur_event.is_empty() {
                            let ev = SseSyncEvent {
                                id: cur_id.take(),
                                event: if cur_event.is_empty() {
                                    "message".into()
                                } else {
                                    std::mem::take(&mut cur_event)
                                },
                                data: cur_data.join("\n"),
                            };
                            if ev.event == "op" {
                                op_count += 1;
                            }
                            events.push(ev);
                            cur_data.clear();
                            if max_op_events > 0 && op_count >= max_op_events {
                                break;
                            }
                        }
                    } else if let Some(val) = trimmed.strip_prefix("id:") {
                        cur_id = Some(val.trim().to_owned());
                    } else if let Some(val) = trimmed.strip_prefix("event:") {
                        cur_event = val.trim().to_owned();
                    } else if let Some(val) = trimmed.strip_prefix("data:") {
                        cur_data.push(val.trim_start().to_owned());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(format!("SSE read error: {e}")),
            }
        }
        Ok(events)
    }

    fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, String), String> {
        self.validate_security()?;
        if self.base_url.starts_with("https://") {
            return Err("Direct TLS transport requires an HTTPS-terminating proxy or stunnel when using the pure-Rust TCP SyncClient.".into());
        }
        let host_port = self
            .base_url
            .strip_prefix("http://")
            .unwrap_or(self.base_url.as_str());
        let (host, _) = host_port.split_once('/').unwrap_or((host_port, ""));
        let tcp_stream = TcpStream::connect(host)
            .map_err(|e| format!("Could not connect to sync server at {host}: {e}"))?;
        let _ = tcp_stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp_stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut stream = if self.allow_insecure_plaintext {
            SyncStream::Plain(tcp_stream)
        } else {
            SyncStream::Encrypted(Box::new(EncryptedSyncStream::client_handshake(tcp_stream)?))
        };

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
        if let Some(issuer) = self
            .security
            .oidc_issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = write!(req, "X-Zeus-OIDC-Issuer: {issuer}\r\n");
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

    #[test]
    fn rbac_sse_presence_local_vars_and_conflict_resolution() {
        let sample = "sha256_m16_5_collab";
        let mut a = CrdtLog::new(sample, "alice");
        let mut b = CrdtLog::new(sample, "bob");

        let op_a = a.record_local(
            1,
            MutationKind::RenameLocalVar {
                function_addr: 0x1000,
                slot: "var_1".into(),
                name: "rc4_key".into(),
            },
        );
        b.record_local(
            1,
            MutationKind::RenameLocalVar {
                function_addr: 0x1000,
                slot: "var_1".into(),
                name: "aes_iv".into(),
            },
        );
        b.record_local(
            1,
            MutationKind::SetVarType {
                function_addr: 0x1000,
                slot: "var_1".into(),
                ty: "uint8_t[16]".into(),
            },
        );

        a.merge(&b).unwrap();
        let conflicted = a.project();
        assert_eq!(conflicted.conflicts.len(), 1);
        // LWW winner was bob ("aes_iv"), now alice explicitly resolves choosing op_a ("rc4_key").
        a.resolve_conflict(&op_a.mutation.target_key(), &op_a.op_hash, 1)
            .unwrap();
        let resolved = a.project();
        assert!(resolved.conflicts.is_empty());
        assert_eq!(resolved.resolved_conflicts.len(), 1);
        let lv = &resolved.local_vars[&(0x1000, "var_1".into())];
        assert_eq!(lv.name.as_deref(), Some("rc4_key"));
        assert_eq!(lv.ty.as_deref(), Some("uint8_t[16]"));

        // Live server with RBAC + SSE + Presence + Audit.
        let dir = tempfile::tempdir().unwrap();
        let mut scoped = BTreeMap::new();
        scoped.insert("viewer-tok".into(), SyncRole::Viewer);
        scoped.insert("analyst-tok".into(), SyncRole::Analyst);
        let srv = ZeusSyncServer::spawn_with_config(
            "127.0.0.1:0",
            SyncAuthConfig {
                admin_token: Some("admin-tok".into()),
                scoped_tokens: scoped,
                allow_insecure_plaintext: false,
            },
            Some(dir.path().to_path_buf()),
        )
        .unwrap();

        let viewer = SyncClient::new(srv.url(), Some("viewer-tok".into()));
        let analyst = SyncClient::new(srv.url(), Some("analyst-tok".into()));
        let admin = SyncClient::new(srv.url(), Some("admin-tok".into()));

        assert!(viewer.push(&a).unwrap_err().contains("403"));
        assert!(analyst.get_audit(10).unwrap_err().contains("403"));

        // Presence roundtrip.
        let peers = analyst
            .update_presence(sample, "alice", 0x1000, "decrypt_cfg", "editing")
            .unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(viewer.get_presence(sample).unwrap().len(), 1);

        // Concurrent SSE stream receives op pushed on another thread.
        let srv_url = srv.url();
        let sse_handle = thread::spawn(move || {
            let sub = SyncClient::new(srv_url, Some("viewer-tok".into()));
            sub.subscribe_sse_events(sample, Some(0), 2_000, 1)
        });
        thread::sleep(Duration::from_millis(60));
        let push_res = analyst.push(&a).unwrap();
        assert!(push_res.accepted >= 4);

        let sse_events = sse_handle.join().unwrap().unwrap();
        assert!(
            sse_events.iter().any(|e| e.event == "ready"),
            "{sse_events:?}"
        );
        assert!(sse_events.iter().any(|e| e.event == "op"), "{sse_events:?}");

        let audit = admin.get_audit(20).unwrap();
        assert!(audit.iter().any(|e| e.outcome == "denied_403"));
        assert!(dir.path().join("sync_audit.jsonl").exists());

        srv.shutdown();
    }
}
