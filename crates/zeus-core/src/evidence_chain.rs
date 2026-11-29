#![forbid(unsafe_code)]
//! Tamper-evident SHA-256 hash-chained evidence ledger for autonomous verification.
//!
//! Every hypothesis test (verified, refuted, or inconclusive) appends a canonical
//! [`EvidenceEntry`] anchored to the sample's SHA-256 digest, active mapping
//! revision, bounded experiment inputs/outputs, witness status, and any resulting
//! CRDT mutation `OpId`s.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const EVIDENCE_CHAIN_SCHEMA_VERSION: u32 = 1;
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Refuted,
    Inconclusive,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExperimentBounds {
    pub max_steps: usize,
    pub timeout_ms: u64,
    pub steps_used: usize,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub sample_sha256: String,
    pub mapping_revision: u64,
    pub hypothesis_kind: String,
    pub location: Option<String>,
    pub claim: String,
    pub engine: String,
    pub status: VerificationStatus,
    pub bounds: ExperimentBounds,
    pub inputs: serde_json::Value,
    pub outputs: serde_json::Value,
    pub witness: Option<String>,
    pub committed: bool,
    pub committed_op_ids: Vec<String>,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub entry_count: usize,
    pub head_hash: String,
    pub expected_sample_sha256: String,
    pub expected_mapping_revision: Option<u64>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceChain {
    pub schema_version: u32,
    pub sample_sha256: String,
    pub entries: Vec<EvidenceEntry>,
}

pub struct NewEvidenceRecord {
    pub mapping_revision: u64,
    pub hypothesis_kind: String,
    pub location: Option<String>,
    pub claim: String,
    pub engine: String,
    pub status: VerificationStatus,
    pub bounds: ExperimentBounds,
    pub inputs: serde_json::Value,
    pub outputs: serde_json::Value,
    pub witness: Option<String>,
    pub committed: bool,
    pub committed_op_ids: Vec<String>,
}

impl EvidenceChain {
    pub fn new(sample_sha256: impl Into<String>) -> Self {
        Self {
            schema_version: EVIDENCE_CHAIN_SCHEMA_VERSION,
            sample_sha256: sample_sha256.into(),
            entries: Vec::new(),
        }
    }

    pub fn head_hash(&self) -> &str {
        self.entries
            .last()
            .map_or(GENESIS_HASH, |e| e.entry_hash.as_str())
    }

    pub fn append(&mut self, record: NewEvidenceRecord) -> EvidenceEntry {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self.head_hash().to_owned();
        let mut entry = EvidenceEntry {
            seq,
            prev_hash,
            sample_sha256: self.sample_sha256.clone(),
            mapping_revision: record.mapping_revision,
            hypothesis_kind: record.hypothesis_kind,
            location: record.location,
            claim: record.claim,
            engine: record.engine,
            status: record.status,
            bounds: record.bounds,
            inputs: record.inputs,
            outputs: record.outputs,
            witness: record.witness,
            committed: record.committed,
            committed_op_ids: record.committed_op_ids,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);
        self.entries.push(entry.clone());
        entry
    }

    pub fn verify_chain(
        &self,
        expected_sample_sha256: &str,
        expected_mapping_revision: Option<u64>,
    ) -> ChainVerificationReport {
        let mut errors = Vec::new();
        if self.schema_version != EVIDENCE_CHAIN_SCHEMA_VERSION {
            errors.push(format!(
                "Unsupported evidence chain schema_version {}",
                self.schema_version
            ));
        }
        if self.sample_sha256 != expected_sample_sha256 {
            errors.push(format!(
                "Chain sample_sha256 '{}' does not match expected '{}'.",
                self.sample_sha256, expected_sample_sha256
            ));
        }
        let mut expected_prev = GENESIS_HASH.to_owned();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq {
                errors.push(format!(
                    "Entry {} has seq {} (expected {}).",
                    idx, entry.seq, expected_seq
                ));
            }
            if entry.prev_hash != expected_prev {
                errors.push(format!(
                    "Entry seq {} prev_hash mismatch: got '{}', expected '{}'.",
                    entry.seq, entry.prev_hash, expected_prev
                ));
            }
            if entry.sample_sha256 != expected_sample_sha256 {
                errors.push(format!(
                    "Entry seq {} sample_sha256 '{}' does not match expected '{}'.",
                    entry.seq, entry.sample_sha256, expected_sample_sha256
                ));
            }
            if let Some(rev) = expected_mapping_revision
                && entry.mapping_revision != rev
            {
                errors.push(format!(
                    "Entry seq {} mapping_revision {} is stale (expected {}).",
                    entry.seq, entry.mapping_revision, rev
                ));
            }
            let recomputed = compute_entry_hash(entry);
            if entry.entry_hash != recomputed {
                errors.push(format!(
                    "Entry seq {} entry_hash mismatch (tampered): stored '{}', recomputed '{}'.",
                    entry.seq, entry.entry_hash, recomputed
                ));
            }
            expected_prev = entry.entry_hash.clone();
        }
        ChainVerificationReport {
            valid: errors.is_empty(),
            entry_count: self.entries.len(),
            head_hash: self.head_hash().to_owned(),
            expected_sample_sha256: expected_sample_sha256.to_owned(),
            expected_mapping_revision,
            errors,
        }
    }
}

pub fn compute_entry_hash(entry: &EvidenceEntry) -> String {
    #[derive(Serialize)]
    struct HashInput<'a> {
        schema_version: u32,
        seq: u64,
        prev_hash: &'a str,
        sample_sha256: &'a str,
        mapping_revision: u64,
        hypothesis_kind: &'a str,
        location: &'a Option<String>,
        claim: &'a str,
        engine: &'a str,
        status: VerificationStatus,
        bounds: &'a ExperimentBounds,
        inputs: &'a serde_json::Value,
        outputs: &'a serde_json::Value,
        witness: &'a Option<String>,
        committed: bool,
        committed_op_ids: &'a [String],
    }

    let payload = HashInput {
        schema_version: EVIDENCE_CHAIN_SCHEMA_VERSION,
        seq: entry.seq,
        prev_hash: &entry.prev_hash,
        sample_sha256: &entry.sample_sha256,
        mapping_revision: entry.mapping_revision,
        hypothesis_kind: &entry.hypothesis_kind,
        location: &entry.location,
        claim: &entry.claim,
        engine: &entry.engine,
        status: entry.status,
        bounds: &entry.bounds,
        inputs: &entry.inputs,
        outputs: &entry.outputs,
        witness: &entry.witness,
        committed: entry.committed,
        committed_op_ids: &entry.committed_op_ids,
    };
    let canonical = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evidence_chain_verifies_and_detects_tampering_sample_and_revision_mismatch() {
        let mut chain = EvidenceChain::new("abc123sample");
        let e1 = chain.append(NewEvidenceRecord {
            mapping_revision: 1,
            hypothesis_kind: "decrypt_buffer".into(),
            location: Some("0x1000".into()),
            claim: "Decrypts config string".into(),
            engine: "zir_emulator".into(),
            status: VerificationStatus::Verified,
            bounds: ExperimentBounds {
                max_steps: 50_000,
                timeout_ms: 2_000,
                steps_used: 42,
                elapsed_ms: 1,
            },
            inputs: json!({"x0": "0x2000"}),
            outputs: json!({"plaintext": "SECRET"}),
            witness: Some("SECRET".into()),
            committed: true,
            committed_op_ids: vec!["1:alice:1".into()],
        });
        let e2 = chain.append(NewEvidenceRecord {
            mapping_revision: 1,
            hypothesis_kind: "opaque_predicate".into(),
            location: Some("0x1100".into()),
            claim: "Branch always taken".into(),
            engine: "zeus_smt".into(),
            status: VerificationStatus::Verified,
            bounds: ExperimentBounds {
                max_steps: 12_000,
                timeout_ms: 2_000,
                steps_used: 3,
                elapsed_ms: 0,
            },
            inputs: json!({"expr": "((x*(x+1))&1)==0"}),
            outputs: json!({"result": "ProvenTrue"}),
            witness: Some("ProvenTrue".into()),
            committed: true,
            committed_op_ids: vec!["2:alice:2".into()],
        });
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let report = chain.verify_chain("abc123sample", Some(1));
        assert!(report.valid, "{:?}", report.errors);
        assert_eq!(report.entry_count, 2);
        assert_eq!(report.head_hash, e2.entry_hash);

        // Wrong sample SHA-256 fails.
        let wrong_sample = chain.verify_chain("wrong_hash", Some(1));
        assert!(!wrong_sample.valid);

        // Stale mapping revision fails when strictly checked.
        let stale_rev = chain.verify_chain("abc123sample", Some(2));
        assert!(!stale_rev.valid);

        // Bit-flip tampering in entry 1 claim is detected.
        let mut tampered = chain.clone();
        tampered.entries[0].claim = "Decrypts WRONG string".into();
        let tamper_report = tampered.verify_chain("abc123sample", Some(1));
        assert!(!tamper_report.valid);
        assert!(
            tamper_report
                .errors
                .iter()
                .any(|e| e.contains("tampered") || e.contains("entry_hash")),
            "{:?}",
            tamper_report.errors
        );
    }
}
