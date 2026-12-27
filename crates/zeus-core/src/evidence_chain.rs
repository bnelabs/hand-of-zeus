#![forbid(unsafe_code)]
//! Tamper-evident SHA-256 hash-chained evidence ledger for autonomous verification.
//!
//! Every hypothesis test (verified, refuted, or inconclusive) appends a canonical
//! [`EvidenceEntry`] anchored to the sample's SHA-256 digest, active mapping
//! revision, bounded experiment inputs/outputs, witness status, and any resulting
//! CRDT mutation `OpId`s.

use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

/// Deterministic ECDSA P-256 signer for cryptographic evidence attestation.
#[derive(Clone)]
pub struct EvidenceSigner {
    pub signer_id: String,
    signing_key: P256SigningKey,
}

impl EvidenceSigner {
    /// Construct a signer from a 32-byte (64-hex-char) P-256 scalar.
    pub fn from_secret_hex(signer_id: impl Into<String>, secret_hex: &str) -> Result<Self, String> {
        let bytes = decode_hex(secret_hex.trim())?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            format!(
                "expected 32-byte P-256 secret key (64 hex chars), got {} bytes",
                v.len()
            )
        })?;
        let signing_key = P256SigningKey::from_bytes((&arr).into())
            .map_err(|e| format!("invalid P-256 secret key: {e}"))?;
        Ok(Self {
            signer_id: signer_id.into(),
            signing_key,
        })
    }

    /// Derive a deterministic P-256 signing key from a passphrase (domain-separated SHA-256).
    pub fn from_passphrase(signer_id: impl Into<String>, passphrase: &str) -> Result<Self, String> {
        let (signer, _) = Self::from_passphrase_with_secret(signer_id, passphrase)?;
        Ok(signer)
    }

    /// Generate a fresh ECDSA P-256 signing keypair from the OS CSPRNG (`getrandom`).
    pub fn generate_random(signer_id: impl Into<String>) -> Result<(Self, String), String> {
        let signer_id = signer_id.into();
        for _ in 0..16 {
            let mut raw = [0u8; 32];
            getrandom::fill(&mut raw)
                .map_err(|e| format!("OS CSPRNG failure generating P-256 keypair: {e}"))?;
            if let Ok(signing_key) = P256SigningKey::from_bytes((&raw).into()) {
                return Ok((
                    Self {
                        signer_id,
                        signing_key,
                    },
                    encode_hex(&raw),
                ));
            }
        }
        Err("Failed to generate valid P-256 keypair from OS CSPRNG.".into())
    }

    /// Derive a P-256 signing key and its lowercase hex secret scalar from a seed string.
    pub fn from_passphrase_with_secret(
        signer_id: impl Into<String>,
        passphrase: &str,
    ) -> Result<(Self, String), String> {
        let mut hasher = Sha256::new();
        hasher.update(b"hoz-evidence-p256-v1:");
        hasher.update(passphrase.as_bytes());
        let digest = hasher.finalize();
        let signing_key = P256SigningKey::from_bytes(&digest)
            .map_err(|e| format!("derived P-256 key invalid: {e}"))?;
        Ok((
            Self {
                signer_id: signer_id.into(),
                signing_key,
            },
            encode_hex(digest.as_slice()),
        ))
    }

    /// SEC1-compressed public key encoded as lowercase hex (33 bytes = 66 hex chars).
    pub fn pubkey_hex(&self) -> String {
        let vk = self.signing_key.verifying_key();
        let point = vk.to_sec1_point(true);
        encode_hex(point.as_bytes())
    }

    /// Sign an `entry_hash` (UTF-8 hex digest bytes) with ECDSA P-256 / SHA-256.
    pub fn sign_hex(&self, entry_hash: &str) -> String {
        let sig: P256Signature = self.signing_key.sign(entry_hash.as_bytes());
        encode_hex(sig.to_bytes().as_slice())
    }
}

/// Verify an ECDSA P-256 signature over `entry_hash` using a compressed/uncompressed SEC1 pubkey.
pub fn verify_signature_hex(
    pubkey_hex: &str,
    entry_hash: &str,
    signature_hex: &str,
) -> Result<(), String> {
    let pk_bytes = decode_hex(pubkey_hex.trim())?;
    let vk = P256VerifyingKey::from_sec1_bytes(&pk_bytes)
        .map_err(|e| format!("invalid P-256 public key: {e}"))?;
    let sig_bytes = decode_hex(signature_hex.trim())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 64-byte P-256 signature, got {} bytes", v.len()))?;
    let sig = P256Signature::from_bytes((&sig_arr).into())
        .map_err(|e| format!("invalid P-256 signature encoding: {e}"))?;
    vk.verify(entry_hash.as_bytes(), &sig)
        .map_err(|e| format!("P-256 signature verification failed: {e}"))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", hex.len()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for chunk in chunks {
        let s = std::str::from_utf8(chunk).map_err(|e| format!("invalid hex utf8: {e}"))?;
        let byte = u8::from_str_radix(s, 16).map_err(|e| format!("invalid hex byte '{s}': {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub entry_count: usize,
    pub signed_entries: usize,
    pub verified_signatures: usize,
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
        self.append_signed(record, None)
    }

    pub fn append_signed(
        &mut self,
        record: NewEvidenceRecord,
        signer: Option<&EvidenceSigner>,
    ) -> EvidenceEntry {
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
            signer_id: None,
            signer_pubkey_hex: None,
            signature_hex: None,
        };
        entry.entry_hash = compute_entry_hash(&entry);
        if let Some(s) = signer {
            entry.signer_id = Some(s.signer_id.clone());
            entry.signer_pubkey_hex = Some(s.pubkey_hex());
            entry.signature_hex = Some(s.sign_hex(&entry.entry_hash));
        }
        self.entries.push(entry.clone());
        entry
    }

    pub fn verify_chain(
        &self,
        expected_sample_sha256: &str,
        expected_mapping_revision: Option<u64>,
    ) -> ChainVerificationReport {
        self.verify_chain_with_policy(
            expected_sample_sha256,
            expected_mapping_revision,
            None,
            false,
        )
    }

    pub fn verify_chain_with_policy(
        &self,
        expected_sample_sha256: &str,
        expected_mapping_revision: Option<u64>,
        required_pubkey_hex: Option<&str>,
        require_signatures: bool,
    ) -> ChainVerificationReport {
        let mut errors = Vec::new();
        let mut signed_entries = 0usize;
        let mut verified_signatures = 0usize;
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
            match (&entry.signer_pubkey_hex, &entry.signature_hex) {
                (Some(pk), Some(sig)) => {
                    signed_entries += 1;
                    if let Some(req_pk) = required_pubkey_hex
                        && !pk.eq_ignore_ascii_case(req_pk.trim())
                    {
                        errors.push(format!(
                            "Entry seq {} signed by unexpected pubkey '{}' (expected '{}').",
                            entry.seq, pk, req_pk
                        ));
                    }
                    match verify_signature_hex(pk, &entry.entry_hash, sig) {
                        Ok(()) => verified_signatures += 1,
                        Err(e) => errors.push(format!("Entry seq {} {e}", entry.seq)),
                    }
                }
                (Some(_), None) | (None, Some(_)) => {
                    signed_entries += 1;
                    errors.push(format!(
                        "Entry seq {} has incomplete signature metadata.",
                        entry.seq
                    ));
                }
                (None, None) => {
                    if require_signatures || required_pubkey_hex.is_some() {
                        errors.push(format!(
                            "Entry seq {} is unsigned but signature policy requires P-256 signature.",
                            entry.seq
                        ));
                    }
                }
            }
            expected_prev = entry.entry_hash.clone();
        }
        ChainVerificationReport {
            valid: errors.is_empty(),
            entry_count: self.entries.len(),
            signed_entries,
            verified_signatures,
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

    #[test]
    fn p256_signed_evidence_chain_verifies_and_rejects_wrong_key() {
        let signer = EvidenceSigner::from_passphrase("ci-bot", "zeus-ci-secret-passphrase")
            .expect("valid passphrase signer");
        let wrong_signer = EvidenceSigner::from_passphrase("evil", "wrong-passphrase")
            .expect("valid wrong signer");

        let mut chain = EvidenceChain::new("deadbeefsample");
        let entry = chain.append_signed(
            NewEvidenceRecord {
                mapping_revision: 3,
                hypothesis_kind: "smt".into(),
                location: Some("0x100001234".into()),
                claim: "Opaque branch always false".into(),
                engine: "z3".into(),
                status: VerificationStatus::Verified,
                bounds: ExperimentBounds {
                    max_steps: 1_000,
                    timeout_ms: 500,
                    steps_used: 1,
                    elapsed_ms: 0,
                },
                inputs: json!({"expr": "(x ^ x) != 0"}),
                outputs: json!({"result": "ProvenFalse"}),
                witness: Some("ProvenFalse".into()),
                committed: true,
                committed_op_ids: vec!["1:ci-bot:1".into()],
            },
            Some(&signer),
        );
        assert!(entry.signature_hex.is_some());
        assert_eq!(
            entry.signer_pubkey_hex.as_deref(),
            Some(signer.pubkey_hex().as_str())
        );

        let ok = chain.verify_chain_with_policy(
            "deadbeefsample",
            Some(3),
            Some(&signer.pubkey_hex()),
            true,
        );
        assert!(ok.valid, "{:?}", ok.errors);
        assert_eq!(ok.signed_entries, 1);
        assert_eq!(ok.verified_signatures, 1);

        let wrong_pk = chain.verify_chain_with_policy(
            "deadbeefsample",
            Some(3),
            Some(&wrong_signer.pubkey_hex()),
            true,
        );
        assert!(!wrong_pk.valid);

        let mut bad_sig = chain.clone();
        bad_sig.entries[0].signature_hex =
            Some(wrong_signer.sign_hex(&bad_sig.entries[0].entry_hash));
        let forged = bad_sig.verify_chain_with_policy("deadbeefsample", Some(3), None, true);
        assert!(!forged.valid);
    }

    #[test]
    fn generate_random_produces_distinct_valid_p256_keypairs() {
        let (s1, sk1) = EvidenceSigner::generate_random("ci-1").expect("random keypair 1");
        let (s2, sk2) = EvidenceSigner::generate_random("ci-2").expect("random keypair 2");
        assert_ne!(sk1, sk2);
        assert_ne!(s1.pubkey_hex(), s2.pubkey_hex());
        assert_eq!(sk1.len(), 64);
        assert_eq!(s1.pubkey_hex().len(), 66);
        let sig = s1.sign_hex("abcdef");
        verify_signature_hex(&s1.pubkey_hex(), "abcdef", &sig).expect("signature verifies");
    }
}
