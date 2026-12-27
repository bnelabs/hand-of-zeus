//! Automated security & reverse-engineering report generation (SARIF v2.1.0 & Markdown).

use serde_json::{Value, json};
use zeus_analysis::document::Document;
use zeus_core::evidence_chain::{EvidenceChain, VerificationStatus};
use zeus_firmware::{chi_square, triage_bytes};

/// Generate a SARIF v2.1.0 JSON report combining YARA-X hits, `.zsig` signatures,
/// and firmware/binary secret triage findings.
pub fn generate_sarif(document: &Document) -> Value {
    generate_sarif_with_evidence(document, None)
}

/// Generate a SARIF v2.1.0 JSON report including cryptographic autonomous verification evidence.
pub fn generate_sarif_with_evidence(document: &Document, chain: Option<&EvidenceChain>) -> Value {
    let analysis = &document.analysis;
    let yara_hits = analysis.scan_yara_builtin().unwrap_or_default();
    let sig_hits = analysis.scan_signatures_builtin();
    let triage_hits = triage_bytes(&analysis.bytes, 256);

    let mut rules: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();

    for hit in &yara_hits {
        let rule_id = format!("zeus/yara/{}", hit.rule);
        rules.push(json!({
            "id": rule_id,
            "name": hit.rule,
            "shortDescription": { "text": format!("YARA-X rule match: {}", hit.rule) },
            "properties": { "tags": hit.tags }
        }));
        for occ in &hit.occurrences {
            let addr_note = occ
                .address
                .map(|a| format!(" (VA 0x{a:X})"))
                .unwrap_or_default();
            results.push(json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": {
                    "text": format!(
                        "YARA-X rule '{}' matched pattern {} at file offset 0x{:X}{addr_note} ({} bytes)",
                        hit.rule, occ.identifier, occ.file_offset, occ.length
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": document.title },
                        "region": {
                            "byteOffset": occ.file_offset,
                            "byteLength": occ.length
                        }
                    }
                }],
                "properties": {
                    "sha256": analysis.hash,
                    "file_offset": occ.file_offset,
                    "virtual_address": occ.address.map(|a| format!("0x{a:X}"))
                }
            }));
        }
    }

    for hit in &sig_hits {
        let rule_id = format!("zeus/zsig/{}", hit.name);
        results.push(json!({
            "ruleId": rule_id,
            "level": "note",
            "message": {
                "text": format!(
                    "Signature '{}' ({}) matched at file offset 0x{:X}",
                    hit.name, hit.category, hit.file_offset
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": document.title },
                    "region": {
                        "byteOffset": hit.file_offset,
                        "byteLength": hit.length
                    }
                }
            }]
        }));
    }

    for finding in &triage_hits {
        let level = match finding.severity.as_str() {
            "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        let rule_id = format!("zeus/triage/{}", finding.category);
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": format!(
                    "Firmware/binary triage [{}]: {} at offset 0x{:X}",
                    finding.category, finding.excerpt, finding.offset
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": document.title },
                    "region": {
                        "byteOffset": finding.offset,
                        "byteLength": finding.excerpt.len().max(1)
                    }
                }
            }]
        }));
    }

    let mut chain_summary = json!(null);
    if let Some(evidence) = chain {
        let verification = evidence.verify_chain(&analysis.hash, None);
        chain_summary = json!({
            "valid": verification.valid,
            "entry_count": verification.entry_count,
            "head_hash": verification.head_hash,
            "errors": verification.errors,
        });
        for entry in &evidence.entries {
            let rule_id = format!("zeus/verify/{}", entry.hypothesis_kind);
            if !rules
                .iter()
                .any(|r| r.get("id").and_then(Value::as_str) == Some(&rule_id))
            {
                rules.push(json!({
                    "id": rule_id,
                    "name": entry.hypothesis_kind,
                    "shortDescription": { "text": format!("Autonomous verification: {}", entry.hypothesis_kind) }
                }));
            }
            let level = match entry.status {
                VerificationStatus::Verified => "note",
                VerificationStatus::Refuted => "warning",
                VerificationStatus::Inconclusive => "none",
            };
            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": format!(
                        "[{:?}] {} (engine={}, rev={}, entry_hash={})",
                        entry.status, entry.claim, entry.engine, entry.mapping_revision, entry.entry_hash
                    )
                },
                "properties": {
                    "seq": entry.seq,
                    "prev_hash": entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                    "sample_sha256": entry.sample_sha256,
                    "mapping_revision": entry.mapping_revision,
                    "location": entry.location,
                    "witness": entry.witness,
                    "committed": entry.committed,
                    "committed_op_ids": entry.committed_op_ids,
                    "signer_id": entry.signer_id,
                    "signer_pubkey_hex": entry.signer_pubkey_hex,
                    "signature_hex": entry.signature_hex,
                }
            }));
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": zeus_core::APP_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/bnelabs/hand-of-zeus",
                    "rules": rules
                }
            },
            "artifacts": [{
                "location": { "uri": document.title },
                "length": analysis.bytes.len(),
                "hashes": { "sha-256": analysis.hash }
            }],
            "results": results,
            "properties": {
                "format": analysis.layout.format.to_string(),
                "architecture": analysis.layout.architecture.label(),
                "functions": analysis.functions.len(),
                "instructions": analysis.instruction_count(),
                "strings": analysis.strings.len(),
                "chi_square": chi_square(&analysis.bytes),
                "fingerprint": analysis.fingerprint,
                "evidence_chain": chain_summary
            }
        }]
    })
}

/// Generate a human-readable Markdown triage report for an analyzed document.
pub fn generate_markdown(document: &Document) -> String {
    generate_markdown_with_evidence(document, None)
}

/// Generate a Markdown triage report including verified autonomous evidence chains.
pub fn generate_markdown_with_evidence(
    document: &Document,
    chain: Option<&EvidenceChain>,
) -> String {
    let analysis = &document.analysis;
    let yara_hits = analysis.scan_yara_builtin().unwrap_or_default();
    let sig_hits = analysis.scan_signatures_builtin();
    let triage_hits = triage_bytes(&analysis.bytes, 128);
    let fp = &analysis.fingerprint;
    let chi = chi_square(&analysis.bytes);

    let mut md = String::new();
    md.push_str(&format!(
        "# {} Triage Report — `{}`\n\n",
        zeus_core::APP_NAME,
        document.title
    ));
    md.push_str("## Binary Summary\n\n");
    md.push_str("| Property | Value |\n| --- | --- |\n");
    md.push_str(&format!("| SHA-256 | `{}` |\n", analysis.hash));
    md.push_str(&format!("| Size | {} bytes |\n", analysis.bytes.len()));
    md.push_str(&format!("| Format | {} |\n", analysis.layout.format));
    md.push_str(&format!(
        "| Architecture | {} ({:?}) |\n",
        analysis.layout.architecture.label(),
        analysis.layout.endian
    ));
    md.push_str(&format!("| Functions | {} |\n", analysis.functions.len()));
    md.push_str(&format!(
        "| Instructions | {} |\n",
        analysis.instruction_count()
    ));
    md.push_str(&format!("| Strings | {} |\n", analysis.strings.len()));
    md.push_str(&format!("| Chi-Square Uniformity | {chi:.2} |\n\n"));

    md.push_str("## Fingerprint & Mitigations\n\n");
    md.push_str(&format!(
        "- **Languages:** {}\n",
        if fp.languages.is_empty() {
            "None detected".into()
        } else {
            fp.languages.join(", ")
        }
    ));
    md.push_str(&format!(
        "- **Compilers:** {}\n",
        if fp.compilers.is_empty() {
            "None detected".into()
        } else {
            fp.compilers.join(", ")
        }
    ));
    md.push_str(&format!(
        "- **Packers:** {}\n",
        if fp.packers.is_empty() {
            "None detected".into()
        } else {
            fp.packers.join(", ")
        }
    ));
    md.push_str(&format!(
        "- **Mitigations:** {}\n\n",
        if fp.mitigations.is_empty() {
            "None detected".into()
        } else {
            fp.mitigations.join(", ")
        }
    ));

    md.push_str(&format!("## YARA-X Matches ({})\n\n", yara_hits.len()));
    if yara_hits.is_empty() {
        md.push_str("_No built-in YARA-X matches._\n\n");
    } else {
        for hit in &yara_hits {
            md.push_str(&format!(
                "- **{}** (tags: `{}`): {} occurrence(s)\n",
                hit.rule,
                hit.tags.join(", "),
                hit.occurrences.len()
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!("## Signatures (`.zsig`) ({})\n\n", sig_hits.len()));
    if sig_hits.is_empty() {
        md.push_str("_No `.zsig` signature matches._\n\n");
    } else {
        for hit in sig_hits.iter().take(40) {
            let data_tag = if hit.in_data { " [data]" } else { "" };
            md.push_str(&format!(
                "- `{}` ({}) at `0x{:X}`{}\n",
                hit.name, hit.category, hit.file_offset, data_tag
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## Security & Secret Triage ({})\n\n",
        triage_hits.len()
    ));
    if triage_hits.is_empty() {
        md.push_str("_No hardcoded secrets, keys, or risky strings detected._\n\n");
    } else {
        for finding in triage_hits.iter().take(40) {
            md.push_str(&format!(
                "- **[{}]** `{}` at `0x{:X}`: `{}`\n",
                finding.severity.to_uppercase(),
                finding.category,
                finding.offset,
                finding.excerpt.replace('`', "'")
            ));
        }
        md.push('\n');
    }

    if let Some(evidence) = chain {
        let verification = evidence.verify_chain(&analysis.hash, None);
        md.push_str(&format!(
            "## Autonomous Cryptographic Evidence Chain ({} entries, valid={})\n\n",
            verification.entry_count, verification.valid
        ));
        md.push_str(&format!(
            "- **Head Hash:** `{}`\n\n",
            verification.head_hash
        ));
        if !evidence.entries.is_empty() {
            md.push_str(
                "| Seq | Kind | Status | Location | Engine | Rev | Signature | Entry Hash |\n",
            );
            md.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
            for entry in &evidence.entries {
                let sig_badge = match (&entry.signer_pubkey_hex, &entry.signature_hex) {
                    (Some(pk), Some(_)) => {
                        let prefix = &pk[..pk.len().min(12)];
                        format!("`SIGNED P-256:{prefix}…`")
                    }
                    _ => "`unsigned`".into(),
                };
                md.push_str(&format!(
                    "| {} | `{}` | `{:?}` | `{}` | `{}` | {} | {} | `{}…` |\n",
                    entry.seq,
                    entry.hypothesis_kind,
                    entry.status,
                    entry.location.as_deref().unwrap_or("-"),
                    entry.engine,
                    entry.mapping_revision,
                    sig_badge,
                    &entry.entry_hash[..entry.entry_hash.len().min(16)],
                ));
            }
            md.push('\n');
        }
    }

    md
}
