#![forbid(unsafe_code)]
//! Closed-loop autonomous hypothesis formulation, bounded local verification,
//! atomic verified mutation commit, and tamper-evident SHA-256 evidence chains.

use crate::evidence::{self, ToolResult};
use crate::{report, suite_tools};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use zeus_analysis::{document::Document, workspace::Workspace};
use zeus_core::{
    collab::{DeobfRule, MutationKind},
    evidence_chain::{
        EvidenceChain, EvidenceEntry, EvidenceSigner, ExperimentBounds, NewEvidenceRecord,
        VerificationStatus,
    },
    project::Annotation,
};
use zeus_decompiler::decompile_ssa_with_deobf;
use zeus_dynamic::{
    DynamicBufferObservation, DynamicFeedbackBundle, ExecutionTrace,
    devirtualize_from_traces_verified, emulate_analysis_with_hooks, record_function_trace,
};
use zeus_ir::deobf::{DeobfConfig, ZirTransform};
use zeus_ir::mba::{MbaConfig, MbaExpr, format_mba_expr, parse_mba_expr, simplify_mba_expr};
use zeus_ir::smt::{ProofResult, parse_bv_predicates_shared, prove_predicate};
use zeus_types::TypeLibrary;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyArgs {
    pub action: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub claim: Option<String>,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub smt_solver: Option<String>,
    #[serde(default)]
    pub regs: BTreeMap<String, Value>,
    #[serde(default)]
    pub memory: Vec<suite_tools::MemorySeed>,
    #[serde(default)]
    pub output_address: Option<String>,
    #[serde(default)]
    pub output_len: Option<usize>,
    #[serde(default)]
    pub expected_substring: Option<String>,
    #[serde(default)]
    pub expected_hex: Option<String>,
    #[serde(default)]
    pub function_name: Option<String>,
    #[serde(default)]
    pub expr: Option<String>,
    #[serde(default)]
    pub candidate_expr: Option<String>,
    #[serde(default)]
    pub width_bits: Option<u8>,
    #[serde(default)]
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub expected_result: Option<String>,
    #[serde(default)]
    pub c_header: Option<String>,
    #[serde(default)]
    pub test_inputs: Vec<Value>,
    #[serde(default)]
    pub input_sets: Vec<BTreeMap<String, Value>>,
    #[serde(default)]
    pub input_regs: Vec<String>,
    #[serde(default)]
    pub expected_outputs: Vec<u64>,
    #[serde(default)]
    pub chain: Option<Value>,
    #[serde(default)]
    pub expected_sample_sha256: Option<String>,
    #[serde(default)]
    pub expected_mapping_revision: Option<u64>,
    #[serde(default)]
    pub strict_revision: Option<bool>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub signer_id: Option<String>,
    #[serde(default)]
    pub signer_secret_hex: Option<String>,
    #[serde(default)]
    pub signer_passphrase: Option<String>,
    #[serde(default)]
    pub required_pubkey_hex: Option<String>,
    #[serde(default)]
    pub require_signatures: Option<bool>,
    #[serde(default)]
    pub max_functions: Option<usize>,
    #[serde(default)]
    pub enable_mba: Option<bool>,
    #[serde(default)]
    pub enable_decryptors: Option<bool>,
    #[serde(default)]
    pub enable_prototypes: Option<bool>,
    #[serde(default)]
    pub auto_commit: Option<bool>,
}

pub(crate) struct VerifyContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, Annotation>,
    pub types: &'a mut TypeLibrary,
    pub revision: u64,
    pub resolved_addr: Option<u64>,
}

fn resolve_signer(args: &VerifyArgs, default_id: &str) -> Result<Option<EvidenceSigner>, String> {
    let sid = args.signer_id.as_deref().unwrap_or(default_id);
    if let Some(secret_hex) = args.signer_secret_hex.as_deref() {
        Ok(Some(EvidenceSigner::from_secret_hex(sid, secret_hex)?))
    } else if let Some(passphrase) = args.signer_passphrase.as_deref() {
        Ok(Some(EvidenceSigner::from_passphrase(sid, passphrase)?))
    } else {
        Ok(None)
    }
}

fn append_evidence(
    ws: &mut Workspace,
    signer: Option<&EvidenceSigner>,
    record: NewEvidenceRecord,
) -> EvidenceEntry {
    ws.ensure_evidence_chain().append_signed(record, signer)
}

fn push_ir_transform_unique(ws: &mut Workspace, xform: &ZirTransform) {
    if let Ok(val) = serde_json::to_value(xform)
        && !ws.m16_ir_transforms.iter().any(|existing| existing == &val)
    {
        ws.m16_ir_transforms.push(val);
    }
}

pub(crate) fn run_verify(ctx: VerifyContext<'_>, args: VerifyArgs) -> ToolResult {
    match args.action.as_str() {
        "hypothesize" => run_hypothesize(ctx, args),
        "auto_analyze" => run_auto_analyze(ctx, args),
        "generate_keypair" => run_generate_keypair(args),
        "verify_chain" => run_verify_chain(ctx.ws, ctx.document, ctx.revision, args),
        "list_evidence" => {
            let chain = ctx
                .ws
                .m16_evidence_chain
                .as_ref()
                .cloned()
                .unwrap_or_else(|| EvidenceChain::new(ctx.document.analysis.hash.clone()));
            let rep = chain.verify_chain(&ctx.document.analysis.hash, None);
            Ok(json!({
                "action": "list_evidence",
                "valid": rep.valid,
                "signed_entries": rep.signed_entries,
                "verified_signatures": rep.verified_signatures,
                "head_hash": rep.head_hash,
                "entry_count": chain.entries.len(),
                "entries": chain.entries,
            }))
        }
        "export_report" => {
            let chain = ctx.ws.m16_evidence_chain.as_ref();
            match args.format.as_deref().unwrap_or("sarif") {
                "sarif" => Ok(json!({
                    "action": "export_report",
                    "format": "sarif",
                    "report": report::generate_sarif_with_evidence(ctx.document, chain),
                })),
                "markdown" | "md" => Ok(json!({
                    "action": "export_report",
                    "format": "markdown",
                    "markdown": report::generate_markdown_with_evidence(ctx.document, chain),
                })),
                other => Err(format!(
                    "Unsupported report format '{other}'. Use 'sarif' or 'markdown'."
                )),
            }
        }
        other => Err(format!(
            "Unknown zeus_verify action '{other}'. Use 'hypothesize', 'auto_analyze', 'generate_keypair', 'verify_chain', 'list_evidence', or 'export_report'."
        )),
    }
}

fn run_generate_keypair(args: VerifyArgs) -> ToolResult {
    static KEY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let sid = args.signer_id.as_deref().unwrap_or("zeus-verifier");
    if let Some(pass) = args.signer_passphrase.as_deref() {
        let signer = EvidenceSigner::from_passphrase(sid, pass)?;
        return Ok(json!({
            "action": "generate_keypair",
            "signer_id": signer.signer_id,
            "pubkey_hex": signer.pubkey_hex(),
            "deterministic": true,
        }));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = KEY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut attempt = 0u64;
    loop {
        let seed_str = format!("hoz-keygen:{}:{nanos}:{seq}:{attempt}", std::process::id());
        if let Ok((signer, secret_hex)) =
            EvidenceSigner::from_passphrase_with_secret(sid, &seed_str)
        {
            return Ok(json!({
                "action": "generate_keypair",
                "signer_id": signer.signer_id,
                "secret_hex": secret_hex,
                "pubkey_hex": signer.pubkey_hex(),
                "deterministic": false,
            }));
        }
        attempt += 1;
        if attempt > 16 {
            return Err("Failed to generate valid P-256 keypair.".into());
        }
    }
}

fn run_verify_chain(
    ws: &Workspace,
    document: &Document,
    revision: u64,
    args: VerifyArgs,
) -> ToolResult {
    let chain: EvidenceChain = if let Some(val) = args.chain {
        serde_json::from_value(val).map_err(|e| format!("Invalid evidence chain JSON: {e}"))?
    } else {
        ws.m16_evidence_chain
            .clone()
            .unwrap_or_else(|| EvidenceChain::new(document.analysis.hash.clone()))
    };
    let expected_sha = args
        .expected_sample_sha256
        .unwrap_or_else(|| document.analysis.hash.clone());
    let expected_rev = if let Some(r) = args.expected_mapping_revision {
        Some(r)
    } else if args.strict_revision.unwrap_or(false) {
        Some(revision)
    } else {
        None
    };
    let report = chain.verify_chain_with_policy(
        &expected_sha,
        expected_rev,
        args.required_pubkey_hex.as_deref(),
        args.require_signatures.unwrap_or(false),
    );
    Ok(json!({
        "action": "verify_chain",
        "valid": report.valid,
        "entry_count": report.entry_count,
        "signed_entries": report.signed_entries,
        "verified_signatures": report.verified_signatures,
        "required_pubkey_hex": args.required_pubkey_hex,
        "head_hash": report.head_hash,
        "expected_sample_sha256": report.expected_sample_sha256,
        "expected_mapping_revision": report.expected_mapping_revision,
        "errors": report.errors,
    }))
}

fn run_hypothesize(mut ctx: VerifyContext<'_>, args: VerifyArgs) -> ToolResult {
    let kind = args
        .kind
        .as_deref()
        .ok_or("Supply `kind` for zeus_verify action='hypothesize'.")?;
    let peer_id = args.peer_id.as_deref().unwrap_or("verifier").to_owned();
    let signer = resolve_signer(&args, &peer_id)?;
    let max_steps = args.max_steps.unwrap_or(50_000).clamp(64, 200_000) as usize;
    let timeout_ms = args.timeout_ms.unwrap_or(2_000).clamp(50, 30_000);
    let started = Instant::now();

    let (outcome, refresh_types, clear_caches) = match kind {
        "decrypt_buffer" => verify_decrypt_buffer(
            &mut ctx,
            &args,
            &peer_id,
            signer.as_ref(),
            max_steps,
            timeout_ms,
            started,
        )?,
        "opaque_predicate" => verify_opaque_predicate(
            &mut ctx,
            &args,
            &peer_id,
            signer.as_ref(),
            max_steps,
            timeout_ms,
            started,
        )?,
        "mba_equivalence" => verify_mba_equivalence(
            &mut ctx,
            &args,
            &peer_id,
            signer.as_ref(),
            max_steps,
            timeout_ms,
            started,
        )?,
        "function_prototype" => verify_function_prototype(
            &mut ctx,
            &args,
            &peer_id,
            signer.as_ref(),
            max_steps,
            timeout_ms,
            started,
        )?,
        "vm_semantic_equivalence" => verify_vm_equivalence(
            &mut ctx,
            &args,
            &peer_id,
            signer.as_ref(),
            max_steps,
            timeout_ms,
            started,
        )?,
        other => {
            return Err(format!(
                "Unknown hypothesis kind '{other}'. Use 'decrypt_buffer', 'opaque_predicate', 'mba_equivalence', 'function_prototype', or 'vm_semantic_equivalence'."
            ));
        }
    };

    if refresh_types && !ctx.document.analysis.struct_overlays.is_empty() {
        Arc::make_mut(ctx.document)
            .analysis
            .reapply_struct_overlays(ctx.types);
    }

    Ok(json!({
        "action": "hypothesize",
        "kind": kind,
        "status": outcome.status,
        "committed": outcome.committed,
        "committed_op_ids": outcome.committed_op_ids,
        "entry": outcome,
        "head_hash": ctx.ws.m16_evidence_chain.as_ref().map(|c| c.head_hash().to_owned()),
        "cache_invalidated": clear_caches,
    }))
}

fn run_auto_analyze(ctx: VerifyContext<'_>, args: VerifyArgs) -> ToolResult {
    let peer_id = args
        .peer_id
        .as_deref()
        .unwrap_or("auto_verifier")
        .to_owned();
    let signer = resolve_signer(&args, &peer_id)?;
    let max_functions = args.max_functions.unwrap_or(16).clamp(1, 64);
    let enable_mba = args.enable_mba.unwrap_or(true);
    let enable_decryptors = args.enable_decryptors.unwrap_or(true);
    let enable_prototypes = args.enable_prototypes.unwrap_or(true);
    let auto_commit = args.auto_commit.unwrap_or(true);
    let max_steps = args.max_steps.unwrap_or(30_000).clamp(64, 200_000) as usize;
    let timeout_ms = args.timeout_ms.unwrap_or(2_000).clamp(50, 30_000);
    let started = Instant::now();

    let solver =
        suite_tools::build_solver_config(args.smt_solver.as_deref(), Some(max_steps as u64));
    let deobf_cfg = DeobfConfig {
        mba: MbaConfig {
            solver: solver.clone(),
            ..MbaConfig::default()
        },
        solver,
        ..DeobfConfig::default()
    };

    let candidates: Vec<(u64, u64, String)> = ctx
        .document
        .analysis
        .functions
        .iter()
        .filter(|f| f.end.saturating_sub(f.start) >= 8 && !f.name.starts_with("stub_"))
        .take(max_functions)
        .map(|f| (f.start, f.end, f.name.clone()))
        .collect();

    let mut deobf_findings = Vec::new();
    let mut decryptor_findings = Vec::new();
    let mut prototype_findings = Vec::new();
    let mut entries = Vec::new();
    let mut committed_count = 0usize;
    let mut refresh_types = false;

    for (fn_start, fn_end, fn_name) in &candidates {
        let fn_start = *fn_start;
        let fn_end = *fn_end;

        // 1. Self-directed Opaque Predicate / MBA / CFF verification pass
        if enable_mba {
            let analysis_snapshot = ctx.document.analysis.clone();
            if let Ok(deobf_res) = decompile_ssa_with_deobf(
                &analysis_snapshot,
                fn_start,
                Some(ctx.types),
                None,
                Some(&deobf_cfg),
            ) && let Some(rep) = deobf_res.deobf_report
                && (rep.opaque_branches_pruned > 0
                    || rep.mba_rewrites > 0
                    || rep.cff_dispatchers_removed > 0)
            {
                let mut committed_op_ids = Vec::new();
                if auto_commit {
                    let kind_label = if rep.opaque_branches_pruned > 0 {
                        "opaque_branch"
                    } else {
                        "mba_formula"
                    };
                    let summary = format!(
                        "opaque_pruned={}, mba_rewrites={}, cff_removed={}",
                        rep.opaque_branches_pruned, rep.mba_rewrites, rep.cff_dispatchers_removed
                    );
                    let rule = DeobfRule {
                        kind: kind_label.into(),
                        summary: summary.clone(),
                        branch_taken: None,
                        formula: None,
                        evidence_hash: None,
                    };
                    ctx.ws
                        .m16_deobf_rules
                        .insert((fn_start, rule.kind.clone()), rule.clone());
                    let op_r = ctx.ws.ensure_collab_log(&peer_id).record_local(
                        ctx.revision,
                        MutationKind::SetDeobfRule {
                            address: fn_start,
                            rule,
                        },
                    );
                    committed_op_ids.push(op_r.id.key_string());

                    let note = format!("[auto-verified:deobf] {summary}");
                    ctx.notes.entry(fn_start).or_default().note = note.clone();
                    let op_c = ctx.ws.ensure_collab_log(&peer_id).record_local(
                        ctx.revision,
                        MutationKind::SetComment {
                            address: fn_start,
                            comment: note,
                        },
                    );
                    committed_op_ids.push(op_c.id.key_string());

                    if let Ok(rep_val) = serde_json::to_value(&rep) {
                        ctx.ws.m14_deobf_overlays.insert(fn_start, rep_val);
                    }
                    committed_count += 1;
                }

                let hyp_kind = if rep.opaque_branches_pruned > 0 {
                    "opaque_predicate"
                } else {
                    "mba_equivalence"
                };
                let entry = append_evidence(
                    ctx.ws,
                    signer.as_ref(),
                    NewEvidenceRecord {
                        mapping_revision: ctx.revision,
                        hypothesis_kind: hyp_kind.into(),
                        location: Some(format!("0x{fn_start:X}")),
                        claim: format!(
                            "Auto-verified deobfuscation in {fn_name} (opaque_pruned={}, mba_rewrites={})",
                            rep.opaque_branches_pruned, rep.mba_rewrites
                        ),
                        engine: "zeus_ir_deobf+smt".into(),
                        status: VerificationStatus::Verified,
                        bounds: ExperimentBounds {
                            max_steps,
                            timeout_ms,
                            steps_used: rep.passes_run,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                        },
                        inputs: json!({ "function": fn_name, "address": format!("0x{fn_start:X}") }),
                        outputs: json!(rep),
                        witness: Some(format!(
                            "opaque_branches_pruned={}, mba_rewrites={}",
                            rep.opaque_branches_pruned, rep.mba_rewrites
                        )),
                        committed: auto_commit,
                        committed_op_ids,
                    },
                );
                deobf_findings.push(json!({
                    "address": format!("0x{fn_start:X}"),
                    "function": fn_name,
                    "opaque_branches_pruned": rep.opaque_branches_pruned,
                    "mba_rewrites": rep.mba_rewrites,
                    "entry_seq": entry.seq,
                }));
                entries.push(entry);
            }
        }

        // 2. Self-directed XOR / decryptor loop discovery + bounded emulation
        if enable_decryptors && looks_like_xor_decryptor(&ctx.document.analysis, fn_start, fn_end) {
            let scratch_out = 0x7000_0000_u64;
            let mem_seeds = vec![(scratch_out, vec![0u8; 256])];
            let mut reg_map = BTreeMap::new();
            reg_map.insert("x0".into(), scratch_out);
            reg_map.insert("x1".into(), 64);
            reg_map.insert("rdi".into(), scratch_out);
            reg_map.insert("rsi".into(), 64);
            let analysis_snapshot = ctx.document.analysis.clone();
            if let Ok((emu_res, (out_bytes, out_cstr))) = emulate_analysis_with_hooks(
                &analysis_snapshot,
                fn_start,
                &reg_map,
                &mem_seeds,
                max_steps as u64,
                false,
                |emu| {
                    emu.include_stack_strings = true;
                },
                |emu| {
                    (
                        emu.read_memory(scratch_out, 128),
                        emu.read_cstring(scratch_out, 128),
                    )
                },
            ) && emu_res.unlifted_steps == 0
            {
                let decrypted =
                    pick_printable_ascii(&out_cstr, &out_bytes, &emu_res.recovered_strings);
                if let Some(plain) = decrypted {
                    let mut committed_op_ids = Vec::new();
                    if auto_commit {
                        let note = format!("[auto-verified:decrypt_buffer] decrypted \"{plain}\"");
                        ctx.notes.entry(fn_start).or_default().note = note.clone();
                        let op_c = ctx.ws.ensure_collab_log(&peer_id).record_local(
                            ctx.revision,
                            MutationKind::SetComment {
                                address: fn_start,
                                comment: note,
                            },
                        );
                        committed_op_ids.push(op_c.id.key_string());
                        let op_t = ctx.ws.ensure_collab_log(&peer_id).record_local(
                            ctx.revision,
                            MutationKind::AddTag {
                                address: fn_start,
                                tag: "decrypted".into(),
                            },
                        );
                        committed_op_ids.push(op_t.id.key_string());
                        let rule = DeobfRule {
                            kind: "decrypted_string".into(),
                            summary: format!("decrypted=\"{plain}\""),
                            branch_taken: None,
                            formula: None,
                            evidence_hash: None,
                        };
                        ctx.ws
                            .m16_deobf_rules
                            .insert((fn_start, rule.kind.clone()), rule.clone());
                        let op_r = ctx.ws.ensure_collab_log(&peer_id).record_local(
                            ctx.revision,
                            MutationKind::SetDeobfRule {
                                address: fn_start,
                                rule,
                            },
                        );
                        committed_op_ids.push(op_r.id.key_string());
                        committed_count += 1;
                    }
                    let entry = append_evidence(
                        ctx.ws,
                        signer.as_ref(),
                        NewEvidenceRecord {
                            mapping_revision: ctx.revision,
                            hypothesis_kind: "decrypt_buffer".into(),
                            location: Some(format!("0x{fn_start:X}")),
                            claim: format!(
                                "Auto-discovered XOR decryptor at {fn_name} yielding \"{plain}\""
                            ),
                            engine: "zir_emulator".into(),
                            status: VerificationStatus::Verified,
                            bounds: ExperimentBounds {
                                max_steps,
                                timeout_ms,
                                steps_used: emu_res.steps_executed as usize,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            },
                            inputs: json!({ "function": fn_name, "scratch_out": format!("0x{scratch_out:X}") }),
                            outputs: json!({ "plaintext": plain, "steps_executed": emu_res.steps_executed }),
                            witness: Some(plain.clone()),
                            committed: auto_commit,
                            committed_op_ids,
                        },
                    );
                    decryptor_findings.push(json!({
                        "address": format!("0x{fn_start:X}"),
                        "function": fn_name,
                        "plaintext": plain,
                        "entry_seq": entry.seq,
                    }));
                    entries.push(entry);
                }
            }
        }

        // 3. Self-directed pointer-offset struct layout recovery
        if enable_prototypes
            && let Some((struct_name, c_header, offsets)) =
                infer_struct_header_for_function(&ctx.document.analysis, fn_start, fn_end)
        {
            let mut scratch = ctx.types.clone();
            if scratch.load_c_header(&c_header).is_ok() {
                let mut committed_op_ids = Vec::new();
                if auto_commit && ctx.types.load_c_header(&c_header).is_ok() {
                    let op_t = ctx.ws.ensure_collab_log(&peer_id).record_local(
                        ctx.revision,
                        MutationKind::DefineType {
                            name: struct_name.clone(),
                            c_decl: c_header.clone(),
                        },
                    );
                    committed_op_ids.push(op_t.id.key_string());
                    let op_p = ctx.ws.ensure_collab_log(&peer_id).record_local(
                        ctx.revision,
                        MutationKind::SetPrototype {
                            address: fn_start,
                            symbol: fn_name.clone(),
                            prototype: c_header.clone(),
                        },
                    );
                    committed_op_ids.push(op_p.id.key_string());
                    refresh_types = true;
                    committed_count += 1;
                }
                let entry = append_evidence(
                    ctx.ws,
                    signer.as_ref(),
                    NewEvidenceRecord {
                        mapping_revision: ctx.revision,
                        hypothesis_kind: "function_prototype".into(),
                        location: Some(format!("0x{fn_start:X}")),
                        claim: format!(
                            "Recovered {struct_name} ({} pointer offsets) for {fn_name}",
                            offsets.len()
                        ),
                        engine: "zeus_types+offset_recovery".into(),
                        status: VerificationStatus::Verified,
                        bounds: ExperimentBounds {
                            max_steps,
                            timeout_ms,
                            steps_used: offsets.len(),
                            elapsed_ms: started.elapsed().as_millis() as u64,
                        },
                        inputs: json!({ "function": fn_name, "offsets": offsets }),
                        outputs: json!({ "struct_name": struct_name, "c_header": c_header }),
                        witness: Some(c_header),
                        committed: auto_commit,
                        committed_op_ids,
                    },
                );
                prototype_findings.push(json!({
                    "address": format!("0x{fn_start:X}"),
                    "function": fn_name,
                    "struct_name": struct_name,
                    "offsets_count": offsets.len(),
                    "entry_seq": entry.seq,
                }));
                entries.push(entry);
            }
        }
    }

    if refresh_types && !ctx.document.analysis.struct_overlays.is_empty() {
        Arc::make_mut(ctx.document)
            .analysis
            .reapply_struct_overlays(ctx.types);
    }

    Ok(json!({
        "action": "auto_analyze",
        "functions_scanned": candidates.len(),
        "findings_count": entries.len(),
        "committed_count": committed_count,
        "committed": committed_count > 0,
        "deobf_findings": deobf_findings,
        "decryptor_findings": decryptor_findings,
        "prototype_findings": prototype_findings,
        "signer_pubkey_hex": signer.as_ref().map(|s| s.pubkey_hex()),
        "head_hash": ctx.ws.m16_evidence_chain.as_ref().map(|c| c.head_hash().to_owned()),
        "entries": entries,
    }))
}

fn looks_like_xor_decryptor(
    analysis: &zeus_analysis::analysis::Analysis,
    fn_start: u64,
    fn_end: u64,
) -> bool {
    let mut has_xor = false;
    let mut has_backedge = false;
    let mut calls = 0usize;
    for insn in &analysis.instructions {
        if insn.address < fn_start || insn.address >= fn_end {
            continue;
        }
        let m = insn.mnemonic.to_ascii_lowercase();
        if m == "eor" || m == "xor" {
            has_xor = true;
        } else if matches!(m.as_str(), "bl" | "call" | "blr") {
            calls += 1;
        }
        if matches!(
            insn.flow,
            zeus_arch::decode::Flow::Jump | zeus_arch::decode::Flow::Conditional
        ) && insn
            .target
            .is_some_and(|target| target >= fn_start && target < insn.address)
        {
            has_backedge = true;
        }
    }
    has_xor && has_backedge && calls <= 1
}

fn pick_printable_ascii(
    cstr: &str,
    bytes: &[u8],
    recovered_strings: &[(u64, String)],
) -> Option<String> {
    let is_clean = |s: &str| {
        s.len() >= 6
            && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            && s.bytes().filter(|b| b.is_ascii_alphanumeric()).count() >= 4
    };
    if is_clean(cstr) {
        return Some(cstr.to_owned());
    }
    let nul_trimmed = bytes
        .split(|&b| b == 0)
        .next()
        .and_then(|slice| std::str::from_utf8(slice).ok())
        .unwrap_or("");
    if is_clean(nul_trimmed) {
        return Some(nul_trimmed.to_owned());
    }
    recovered_strings
        .iter()
        .map(|(_, s)| s)
        .find(|s| is_clean(s))
        .cloned()
}

fn infer_struct_header_for_function(
    analysis: &zeus_analysis::analysis::Analysis,
    fn_start: u64,
    fn_end: u64,
) -> Option<(String, String, Vec<u64>)> {
    let mut offsets = std::collections::BTreeSet::new();
    for insn in &analysis.instructions {
        if insn.address < fn_start || insn.address >= fn_end {
            continue;
        }
        let op = insn.operands.as_str();
        let mnem = insn.mnemonic.to_ascii_lowercase();
        for base_bare in ["[x0]", "[rdi]", "[rcx]"] {
            if op.contains(base_bare) {
                offsets.insert(0);
                if mnem == "ldp" && base_bare == "[x0]" {
                    offsets.insert(8);
                }
            }
        }
        for base in ["[x0, #", "[rdi + ", "[rcx + "] {
            if let Some(idx) = op.find(base) {
                let rest = &op[idx + base.len()..];
                let num_str: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == 'x' || *c == 'X')
                    .collect();
                if let Some(off) = parse_disp_u64(&num_str)
                    && off <= 0x200
                {
                    offsets.insert(off);
                    if mnem == "ldp" {
                        offsets.insert(off + 8);
                    }
                }
            }
        }
    }
    if offsets.len() < 2 {
        return None;
    }
    let struct_name = format!("auto_ctx_{fn_start:x}");
    let mut fields = String::new();
    let mut cursor = 0u64;
    for &off in &offsets {
        if off > cursor {
            let pad = off - cursor;
            fields.push_str(&format!("  uint8_t pad_{cursor:x}[{pad}];\n"));
        }
        fields.push_str(&format!("  uint64_t field_{off:x};\n"));
        cursor = off + 8;
    }
    let c_header = format!(
        "struct {struct_name} {{\n{fields}}};\nuint64_t auto_fn_{fn_start:x}(struct {struct_name}* ctx);"
    );
    Some((struct_name, c_header, offsets.into_iter().collect()))
}

fn parse_disp_u64(raw: &str) -> Option<u64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

fn verify_decrypt_buffer(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
    signer: Option<&EvidenceSigner>,
    max_steps: usize,
    timeout_ms: u64,
    started: Instant,
) -> Result<(zeus_core::evidence_chain::EvidenceEntry, bool, bool), String> {
    let addr = ctx
        .resolved_addr
        .ok_or("Supply `location` for hypothesis kind='decrypt_buffer'.")?;
    let regs = suite_tools::parse_reg_map(&args.regs)?;
    let mem_seeds = suite_tools::parse_mem_seeds(&args.memory)?;
    let out_addr = args
        .output_address
        .as_deref()
        .map(evidence::address)
        .transpose()?;
    let out_len = args.output_len.unwrap_or(128).clamp(1, 4096);

    let (analysis_clone, target_fn_start) = {
        let analysis = suite_tools::analysis_for_addr(ctx.ws, ctx.document, addr);
        let start = analysis.function(addr).map_or(addr, |f| f.start);
        (analysis.clone(), start)
    };

    let emu_result = emulate_analysis_with_hooks(
        &analysis_clone,
        target_fn_start,
        &regs,
        &mem_seeds,
        max_steps as u64,
        false,
        |emu| {
            emu.include_stack_strings = true;
        },
        |emu| {
            out_addr.map(|oa| {
                (
                    oa,
                    emu.read_memory(oa, out_len),
                    emu.read_cstring(oa, out_len),
                )
            })
        },
    );

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let mut status = VerificationStatus::Inconclusive;
    let mut witness = None;
    let mut committed = false;
    let mut committed_op_ids = Vec::new();
    let mut steps_used = 0usize;
    let mut outputs = json!({});

    match emu_result {
        Ok((emu_res, maybe_out)) => {
            steps_used = emu_res.steps_executed as usize;
            let mut candidate_text: Option<String> = None;
            let mut raw_hex: Option<String> = None;
            let mut buf_addr = out_addr.unwrap_or(0);

            if let Some((oa, bytes, cstr)) = maybe_out {
                raw_hex = Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                if !cstr.is_empty() {
                    candidate_text = Some(cstr);
                }
                buf_addr = oa;
            } else if let Some((sa, text)) = emu_res.recovered_strings.first() {
                buf_addr = *sa;
                candidate_text = Some(text.clone());
            } else if let Some((wa, wbytes)) = emu_res.written_ranges.first() {
                buf_addr = *wa;
                raw_hex = Some(
                    wbytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                );
                let text: String = wbytes
                    .iter()
                    .take_while(|&&b| b != 0)
                    .filter(|&&b| b.is_ascii_graphic() || b == b' ')
                    .map(|&b| b as char)
                    .collect();
                if !text.is_empty() {
                    candidate_text = Some(text);
                }
            }

            outputs = json!({
                "return_value": emu_res.return_value,
                "steps_executed": emu_res.steps_executed,
                "unlifted_steps": emu_res.unlifted_steps,
                "plaintext": candidate_text,
                "raw_hex": raw_hex,
                "recovered_strings": emu_res.recovered_strings,
            });

            if emu_res.unlifted_steps == 0 {
                let mut matched = candidate_text.as_ref().is_some_and(|s| !s.is_empty());
                if let Some(sub) = args.expected_substring.as_deref() {
                    if candidate_text.as_deref().is_some_and(|s| s.contains(sub)) {
                        matched = true;
                    } else {
                        matched = false;
                        status = VerificationStatus::Refuted;
                    }
                }
                if let Some(exp_hex) = args.expected_hex.as_deref() {
                    let norm_exp = exp_hex.trim().to_ascii_lowercase();
                    if raw_hex.as_deref().is_some_and(|h| h.starts_with(&norm_exp)) {
                        matched = true;
                    } else {
                        matched = false;
                        status = VerificationStatus::Refuted;
                    }
                }
                if matched {
                    status = VerificationStatus::Verified;
                    let text_val = candidate_text
                        .clone()
                        .or_else(|| raw_hex.clone())
                        .unwrap_or_default();
                    witness = Some(text_val.clone());

                    // Atomic commit into Document, Workspace, DynamicFeedback, DeobfRules, & CRDT log
                    let comment = format!(
                        "[verified:decrypt_buffer] recovered \"{text_val}\" at 0x{buf_addr:X} ({steps_used} ZIR steps)"
                    );
                    let note = ctx.notes.entry(target_fn_start).or_default();
                    note.note = comment.clone();
                    if let Some(new_name) = args.function_name.clone() {
                        note.label = new_name.clone();
                        Arc::make_mut(ctx.document)
                            .analysis
                            .rename_symbol(target_fn_start, new_name.clone());
                        if let Some(img) = ctx.ws.image_at(target_fn_start).map(|i| i.meta.id)
                            && let Some(img_mut) = ctx.ws.image_mut(img)
                        {
                            img_mut
                                .analysis
                                .rename_symbol(target_fn_start, new_name.clone());
                        }
                        let op = ctx.ws.ensure_collab_log(peer_id).record_local(
                            ctx.revision,
                            MutationKind::SetSymbolName {
                                address: target_fn_start,
                                name: new_name,
                            },
                        );
                        committed_op_ids.push(op.id.key_string());
                    }

                    let op_c = ctx.ws.ensure_collab_log(peer_id).record_local(
                        ctx.revision,
                        MutationKind::SetComment {
                            address: target_fn_start,
                            comment: comment.clone(),
                        },
                    );
                    committed_op_ids.push(op_c.id.key_string());

                    let mut bundle: DynamicFeedbackBundle = if ctx.ws.m15_dynamic_feedback.is_null()
                    {
                        DynamicFeedbackBundle::default()
                    } else {
                        serde_json::from_value(ctx.ws.m15_dynamic_feedback.clone())
                            .unwrap_or_default()
                    };
                    bundle.recovered_strings.push(DynamicBufferObservation {
                        address: target_fn_start,
                        size: text_val.len(),
                        utf8_preview: text_val.clone(),
                        hook_id: 0,
                    });
                    if let Ok(val) = serde_json::to_value(&bundle) {
                        ctx.ws.m15_dynamic_feedback = val;
                    }

                    let rule = DeobfRule {
                        kind: "decrypted_string".into(),
                        summary: format!("decrypted=\"{text_val}\""),
                        branch_taken: None,
                        formula: None,
                        evidence_hash: None,
                    };
                    ctx.ws
                        .m16_deobf_rules
                        .insert((target_fn_start, rule.kind.clone()), rule.clone());
                    let op_r = ctx.ws.ensure_collab_log(peer_id).record_local(
                        ctx.revision,
                        MutationKind::SetDeobfRule {
                            address: target_fn_start,
                            rule,
                        },
                    );
                    committed_op_ids.push(op_r.id.key_string());
                    committed = true;
                }
            }
        }
        Err(err) => {
            outputs = json!({ "error": err });
        }
    }

    let entry = append_evidence(
        ctx.ws,
        signer,
        NewEvidenceRecord {
            mapping_revision: ctx.revision,
            hypothesis_kind: "decrypt_buffer".into(),
            location: Some(format!("0x{target_fn_start:X}")),
            claim: args.claim.clone().unwrap_or_else(|| {
                format!("Function at 0x{target_fn_start:X} decrypts a readable payload")
            }),
            engine: "zir_emulator".into(),
            status,
            bounds: ExperimentBounds {
                max_steps,
                timeout_ms,
                steps_used,
                elapsed_ms,
            },
            inputs: json!({ "regs": args.regs, "output_address": args.output_address, "expected_substring": args.expected_substring }),
            outputs,
            witness,
            committed,
            committed_op_ids,
        },
    );
    Ok((entry, false, committed))
}

fn verify_opaque_predicate(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
    signer: Option<&EvidenceSigner>,
    max_steps: usize,
    timeout_ms: u64,
    started: Instant,
) -> Result<(zeus_core::evidence_chain::EvidenceEntry, bool, bool), String> {
    let expr_text = args
        .expr
        .as_deref()
        .ok_or("Supply `expr` predicate for hypothesis kind='opaque_predicate'.")?;
    let width = args.width_bits.unwrap_or(64).clamp(1, 64);
    let (pred, assumptions, vars) =
        parse_bv_predicates_shared(expr_text, &args.assumptions, width)?;
    let solver =
        suite_tools::build_solver_config(args.smt_solver.as_deref(), Some(max_steps as u64));
    let outcome = prove_predicate(&pred, &assumptions, &solver);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let expected_true = match args.expected_result.as_deref().unwrap_or("always_true") {
        "always_true" | "true" | "ProvenTrue" => true,
        "always_false" | "false" | "ProvenFalse" => false,
        other => {
            return Err(format!(
                "Invalid expected_result '{other}' (use 'always_true' or 'always_false')."
            ));
        }
    };

    let (status, branch_taken) = match (outcome.result, expected_true) {
        (ProofResult::ProvenTrue, true) => (VerificationStatus::Verified, Some(true)),
        (ProofResult::ProvenFalse, false) => (VerificationStatus::Verified, Some(false)),
        (ProofResult::ProvenTrue, false) | (ProofResult::ProvenFalse, true) => {
            (VerificationStatus::Refuted, None)
        }
        (ProofResult::Unknown, _) => (VerificationStatus::Inconclusive, None),
    };

    let mut committed = false;
    let mut committed_op_ids = Vec::new();
    let mut deobf_report = Value::Null;

    if status == VerificationStatus::Verified
        && let Some(addr) = ctx.resolved_addr
    {
        let analysis = suite_tools::analysis_for_addr(ctx.ws, ctx.document, addr);
        let fn_start = analysis.function(addr).map_or(addr, |f| f.start);
        let cfg = DeobfConfig {
            solver: solver.clone(),
            ..DeobfConfig::default()
        };
        if let Ok(deobf_res) =
            decompile_ssa_with_deobf(analysis, fn_start, Some(ctx.types), None, Some(&cfg))
            && let Some(rep) = deobf_res.deobf_report
        {
            deobf_report = serde_json::to_value(&rep).unwrap_or(Value::Null);
            ctx.ws
                .m14_deobf_overlays
                .insert(fn_start, deobf_report.clone());
        }
        let comment = format!(
            "[verified:opaque_predicate] `{expr_text}` => {:?} via {:?}",
            outcome.result, outcome.engine
        );
        ctx.notes.entry(fn_start).or_default().note = comment.clone();
        let op_c = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetComment {
                address: fn_start,
                comment,
            },
        );
        committed_op_ids.push(op_c.id.key_string());

        let rule = DeobfRule {
            kind: "opaque_branch".into(),
            summary: format!("{expr_text} => {:?}", outcome.result),
            branch_taken,
            formula: Some(expr_text.to_owned()),
            evidence_hash: None,
        };
        ctx.ws
            .m16_deobf_rules
            .insert((fn_start, rule.kind.clone()), rule.clone());
        let op_r = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetDeobfRule {
                address: fn_start,
                rule,
            },
        );
        committed_op_ids.push(op_r.id.key_string());
        if let Some(taken) = branch_taken {
            push_ir_transform_unique(
                ctx.ws,
                &ZirTransform::PruneBranch {
                    address: addr,
                    taken,
                },
            );
        }
        committed = true;
    } else if status == VerificationStatus::Verified {
        // Pure expression proof without function target still commits deobf rule at VA 0
        let rule = DeobfRule {
            kind: "opaque_branch".into(),
            summary: format!("{expr_text} => {:?}", outcome.result),
            branch_taken,
            formula: Some(expr_text.to_owned()),
            evidence_hash: None,
        };
        ctx.ws
            .m16_deobf_rules
            .insert((0, rule.kind.clone()), rule.clone());
        let op_r = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetDeobfRule { address: 0, rule },
        );
        committed_op_ids.push(op_r.id.key_string());
        committed = true;
    }

    let engine = format!("{:?}", outcome.engine);
    let witness = (status == VerificationStatus::Verified).then(|| outcome.detail.clone());
    let entry = append_evidence(
        ctx.ws,
        signer,
        NewEvidenceRecord {
            mapping_revision: ctx.revision,
            hypothesis_kind: "opaque_predicate".into(),
            location: ctx.resolved_addr.map(|a| format!("0x{a:X}")),
            claim: args
                .claim
                .clone()
                .unwrap_or_else(|| format!("Predicate `{expr_text}` is {:?}", outcome.result)),
            engine,
            status,
            bounds: ExperimentBounds {
                max_steps,
                timeout_ms,
                steps_used: outcome.steps,
                elapsed_ms,
            },
            inputs: json!({ "expr": expr_text, "width_bits": width, "vars": vars, "assumptions": args.assumptions }),
            outputs: json!({ "result": outcome.result, "engine": outcome.engine, "detail": outcome.detail, "deobf_report": deobf_report }),
            witness,
            committed,
            committed_op_ids,
        },
    );
    Ok((entry, false, committed))
}

fn verify_mba_equivalence(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
    signer: Option<&EvidenceSigner>,
    max_steps: usize,
    timeout_ms: u64,
    started: Instant,
) -> Result<(zeus_core::evidence_chain::EvidenceEntry, bool, bool), String> {
    let obf = args
        .expr
        .as_deref()
        .ok_or("Supply `expr` (obfuscated MBA) for hypothesis kind='mba_equivalence'.")?;
    let width = args.width_bits.unwrap_or(64).clamp(1, 64);
    let solver =
        suite_tools::build_solver_config(args.smt_solver.as_deref(), Some(max_steps as u64));

    let candidate = if let Some(cand) = args.candidate_expr.clone() {
        cand
    } else {
        let (parsed, vars) = parse_mba_expr(obf, width)?;
        let mba_cfg = MbaConfig {
            solver: solver.clone(),
            ..MbaConfig::default()
        };
        let simplified = simplify_mba_expr(&parsed, width, &mba_cfg);
        format_mba_expr(&simplified.simplified, &vars, width)
    };

    let eq_pred = format!("({obf}) == ({candidate})");
    let (pred, assumptions, vars) = parse_bv_predicates_shared(&eq_pred, &args.assumptions, width)?;
    let outcome = prove_predicate(&pred, &assumptions, &solver);

    let mut algebraic_verified = false;
    if outcome.result == ProofResult::Unknown {
        let diff_str = format!("({obf}) - ({candidate})");
        if let Ok((diff_expr, _)) = parse_mba_expr(&diff_str, width) {
            let mba_cfg = MbaConfig {
                solver: solver.clone(),
                ..MbaConfig::default()
            };
            let diff_res = simplify_mba_expr(&diff_expr, width, &mba_cfg);
            if diff_res.simplified == MbaExpr::Const(0) {
                algebraic_verified = true;
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let status = match outcome.result {
        ProofResult::ProvenTrue => VerificationStatus::Verified,
        ProofResult::ProvenFalse => VerificationStatus::Refuted,
        ProofResult::Unknown if algebraic_verified => VerificationStatus::Verified,
        ProofResult::Unknown => VerificationStatus::Inconclusive,
    };

    let mut committed = false;
    let mut committed_op_ids = Vec::new();
    if status == VerificationStatus::Verified {
        let target = ctx.resolved_addr.unwrap_or(0);
        let summary = format!("{obf} == {candidate}");
        if target != 0 {
            let comment = format!("[verified:mba_equivalence] {summary}");
            ctx.notes.entry(target).or_default().note = comment.clone();
            let op_c = ctx.ws.ensure_collab_log(peer_id).record_local(
                ctx.revision,
                MutationKind::SetComment {
                    address: target,
                    comment,
                },
            );
            committed_op_ids.push(op_c.id.key_string());
        }
        let rule = DeobfRule {
            kind: "mba_formula".into(),
            summary: summary.clone(),
            branch_taken: None,
            formula: Some(candidate.clone()),
            evidence_hash: None,
        };
        ctx.ws
            .m16_deobf_rules
            .insert((target, rule.kind.clone()), rule.clone());
        let op_r = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetDeobfRule {
                address: target,
                rule,
            },
        );
        committed_op_ids.push(op_r.id.key_string());
        committed = true;
    }

    let engine = if algebraic_verified {
        "mba_algebraic_simba".into()
    } else {
        format!("{:?}", outcome.engine)
    };
    let witness = (status == VerificationStatus::Verified).then_some(candidate.clone());
    let entry = append_evidence(
        ctx.ws,
        signer,
        NewEvidenceRecord {
            mapping_revision: ctx.revision,
            hypothesis_kind: "mba_equivalence".into(),
            location: ctx.resolved_addr.map(|a| format!("0x{a:X}")),
            claim: args
                .claim
                .clone()
                .unwrap_or_else(|| format!("MBA `{obf}` is bitvector-equivalent to `{candidate}`")),
            engine,
            status,
            bounds: ExperimentBounds {
                max_steps,
                timeout_ms,
                steps_used: outcome.steps,
                elapsed_ms,
            },
            inputs: json!({ "expr": obf, "candidate_expr": candidate, "width_bits": width, "vars": vars }),
            outputs: json!({ "result": outcome.result, "engine": outcome.engine, "detail": outcome.detail }),
            witness,
            committed,
            committed_op_ids,
        },
    );
    Ok((entry, false, committed))
}

fn verify_function_prototype(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
    signer: Option<&EvidenceSigner>,
    max_steps: usize,
    timeout_ms: u64,
    started: Instant,
) -> Result<(zeus_core::evidence_chain::EvidenceEntry, bool, bool), String> {
    let c_header = args
        .c_header
        .as_deref()
        .ok_or("Supply `c_header` for hypothesis kind='function_prototype'.")?;

    let mut scratch = ctx.types.clone();
    let mut parse_err = None;
    let mut parsed_defs = 0usize;
    match scratch.load_c_header(c_header) {
        Ok(count) => {
            parsed_defs = count;
        }
        Err(e) => {
            parse_err = Some(e);
        }
    }
    let parsed_fns = scratch
        .functions
        .len()
        .saturating_sub(ctx.types.functions.len());

    let mut status = if parse_err.is_some() {
        VerificationStatus::Refuted
    } else {
        VerificationStatus::Verified
    };

    let mut test_results = Vec::new();
    let mut total_steps = 0usize;
    if status == VerificationStatus::Verified && !args.test_inputs.is_empty() {
        let addr = ctx
            .resolved_addr
            .ok_or("Supply `location` when `test_inputs` is specified for function_prototype.")?;
        let analysis = suite_tools::analysis_for_addr(ctx.ws, ctx.document, addr);
        let fn_start = analysis.function(addr).map_or(addr, |f| f.start);
        for case_val in &args.test_inputs {
            let regs_val = case_val
                .get("regs")
                .and_then(Value::as_object)
                .ok_or("Each test_inputs item must have a `regs` object.")?;
            let regs_map: BTreeMap<String, Value> = regs_val
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let regs = suite_tools::parse_reg_map(&regs_map)?;
            let mem_seeds = if let Some(mem_arr) = case_val.get("memory").and_then(Value::as_array)
            {
                let mut seeds = Vec::new();
                for item in mem_arr {
                    let seed: suite_tools::MemorySeed = serde_json::from_value(item.clone())
                        .map_err(|e| format!("Invalid test_inputs memory seed: {e}"))?;
                    seeds.push(seed);
                }
                suite_tools::parse_mem_seeds(&seeds)?
            } else {
                Vec::new()
            };
            let exp_ret = case_val
                .get("expected_return")
                .map(suite_tools::parse_u64_val)
                .transpose()?;
            match emulate_analysis_with_hooks(
                analysis,
                fn_start,
                &regs,
                &mem_seeds,
                max_steps as u64,
                false,
                |_| {},
                |_| (),
            ) {
                Ok((emu_res, ())) => {
                    total_steps += emu_res.steps_executed as usize;
                    let ok = emu_res.unlifted_steps == 0
                        && exp_ret.is_none_or(|e| e == emu_res.return_value);
                    test_results.push(json!({
                        "return_value": emu_res.return_value,
                        "expected_return": exp_ret,
                        "unlifted_steps": emu_res.unlifted_steps,
                        "ok": ok,
                    }));
                    if !ok {
                        status = if emu_res.unlifted_steps > 0 {
                            VerificationStatus::Inconclusive
                        } else {
                            VerificationStatus::Refuted
                        };
                        break;
                    }
                }
                Err(e) => {
                    test_results.push(json!({ "error": e, "ok": false }));
                    status = VerificationStatus::Inconclusive;
                    break;
                }
            }
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let mut committed = false;
    let mut committed_op_ids = Vec::new();
    let mut witness = None;

    if status == VerificationStatus::Verified {
        ctx.types.load_c_header(c_header)?;
        let op_t = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::DefineType {
                name: args
                    .function_name
                    .clone()
                    .unwrap_or_else(|| "header".into()),
                c_decl: c_header.to_owned(),
            },
        );
        committed_op_ids.push(op_t.id.key_string());

        if let Some(addr) = ctx.resolved_addr {
            let fn_start = ctx
                .document
                .analysis
                .function(addr)
                .map_or(addr, |f| f.start);
            if let Some(fname) = args.function_name.clone() {
                ctx.notes.entry(fn_start).or_default().label = fname.clone();
                Arc::make_mut(ctx.document)
                    .analysis
                    .rename_symbol(fn_start, fname.clone());
                let op_s = ctx.ws.ensure_collab_log(peer_id).record_local(
                    ctx.revision,
                    MutationKind::SetSymbolName {
                        address: fn_start,
                        name: fname.clone(),
                    },
                );
                committed_op_ids.push(op_s.id.key_string());
                let op_p = ctx.ws.ensure_collab_log(peer_id).record_local(
                    ctx.revision,
                    MutationKind::SetPrototype {
                        address: fn_start,
                        symbol: fname,
                        prototype: c_header.to_owned(),
                    },
                );
                committed_op_ids.push(op_p.id.key_string());
            }
        }
        witness = Some(format!("types={parsed_defs}, prototypes={parsed_fns}"));
        committed = true;
    }

    let entry = append_evidence(
        ctx.ws,
        signer,
        NewEvidenceRecord {
            mapping_revision: ctx.revision,
            hypothesis_kind: "function_prototype".into(),
            location: ctx.resolved_addr.map(|a| format!("0x{a:X}")),
            claim: args
                .claim
                .clone()
                .unwrap_or_else(|| "Function matches declared C prototype & ABI test cases".into()),
            engine: "zeus_types+zir_emulator".into(),
            status,
            bounds: ExperimentBounds {
                max_steps,
                timeout_ms,
                steps_used: total_steps,
                elapsed_ms,
            },
            inputs: json!({ "c_header": c_header, "test_inputs_count": args.test_inputs.len() }),
            outputs: json!({ "parse_error": parse_err, "parsed_types": parsed_defs, "parsed_prototypes": parsed_fns, "tests": test_results }),
            witness,
            committed,
            committed_op_ids,
        },
    );
    Ok((entry, committed, committed))
}

fn verify_vm_equivalence(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
    signer: Option<&EvidenceSigner>,
    max_steps: usize,
    timeout_ms: u64,
    started: Instant,
) -> Result<(zeus_core::evidence_chain::EvidenceEntry, bool, bool), String> {
    let addr = ctx
        .resolved_addr
        .ok_or("Supply `location` for hypothesis kind='vm_semantic_equivalence'.")?;
    let mem_seeds = suite_tools::parse_mem_seeds(&args.memory)?;
    let solver =
        suite_tools::build_solver_config(args.smt_solver.as_deref(), Some(max_steps as u64));
    let cfg = DeobfConfig {
        solver,
        ..DeobfConfig::default()
    };

    let (mut traces, total_steps, unlifted, devirt_res, fn_start, pseudocode_lines) = {
        let analysis = suite_tools::analysis_for_addr(ctx.ws, ctx.document, addr);
        let fn_start = analysis.function(addr).map_or(addr, |f| f.start);

        let mut traces: Vec<ExecutionTrace> = Vec::new();
        let mut total_steps = 0usize;
        let mut unlifted = 0u64;
        let inputs: Vec<BTreeMap<String, Value>> = if args.input_sets.is_empty() {
            vec![args.regs.clone()]
        } else {
            args.input_sets.clone()
        };

        for (idx, reg_json) in inputs.iter().enumerate() {
            let reg_map = suite_tools::parse_reg_map(reg_json)?;
            let tid = format!("verify_vm_0x{fn_start:X}_{}", idx + 1);
            let (tr, _) = record_function_trace(
                analysis,
                fn_start,
                &tid,
                &reg_map,
                &mem_seeds,
                max_steps as u64,
            )?;
            total_steps += tr.events.len();
            unlifted += tr.unlifted_steps;
            traces.push(tr);
        }

        let input_reg_filter = (!args.input_regs.is_empty()).then_some(args.input_regs.as_slice());
        let devirt_res = devirtualize_from_traces_verified(
            analysis,
            fn_start,
            &traces,
            &[],
            input_reg_filter,
            &cfg,
        )?;
        let lines: Vec<String> =
            zeus_decompiler::decompile_zir_function(analysis, &devirt_res.devirt_zir, None)
                .map(|r| r.pseudocode.lines.into_iter().map(|l| l.text).collect())
                .unwrap_or_default();
        (traces, total_steps, unlifted, devirt_res, fn_start, lines)
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let mut status = if unlifted == 0 && devirt_res.all_equivalent {
        VerificationStatus::Verified
    } else {
        VerificationStatus::Inconclusive
    };
    if !args.expected_outputs.is_empty() && status == VerificationStatus::Verified {
        let actual: Vec<u64> = traces.iter().map(|t| t.return_value).collect();
        if actual != args.expected_outputs {
            status = VerificationStatus::Refuted;
        }
    }

    let mut committed = false;
    let mut committed_op_ids = Vec::new();
    let witness = (status == VerificationStatus::Verified).then(|| {
        format!(
            "all_equivalent=true, checks={}, traces={}",
            devirt_res.equivalence_checks.len(),
            traces.len()
        )
    });

    if status == VerificationStatus::Verified {
        let comment = format!(
            "[verified:vm_semantic_equivalence] devirtualized {} trace(s), equivalence checks={}",
            traces.len(),
            devirt_res.equivalence_checks.len()
        );
        ctx.notes.entry(fn_start).or_default().note = comment.clone();
        if let Some(fname) = args.function_name.clone() {
            ctx.notes.entry(fn_start).or_default().label = fname.clone();
            Arc::make_mut(ctx.document)
                .analysis
                .rename_symbol(fn_start, fname.clone());
            let op_s = ctx.ws.ensure_collab_log(peer_id).record_local(
                ctx.revision,
                MutationKind::SetSymbolName {
                    address: fn_start,
                    name: fname,
                },
            );
            committed_op_ids.push(op_s.id.key_string());
        }
        let op_c = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetComment {
                address: fn_start,
                comment,
            },
        );
        committed_op_ids.push(op_c.id.key_string());

        let rule = DeobfRule {
            kind: "vm_devirt".into(),
            summary: pseudocode_lines
                .first()
                .cloned()
                .unwrap_or_else(|| "devirtualized".into()),
            branch_taken: None,
            formula: None,
            evidence_hash: None,
        };
        ctx.ws
            .m16_deobf_rules
            .insert((fn_start, rule.kind.clone()), rule.clone());
        let op_r = ctx.ws.ensure_collab_log(peer_id).record_local(
            ctx.revision,
            MutationKind::SetDeobfRule {
                address: fn_start,
                rule,
            },
        );
        committed_op_ids.push(op_r.id.key_string());
        committed = true;
    }

    let input_sets_count = traces.len();
    traces.clear();
    let entry = append_evidence(
        ctx.ws,
        signer,
        NewEvidenceRecord {
            mapping_revision: ctx.revision,
            hypothesis_kind: "vm_semantic_equivalence".into(),
            location: Some(format!("0x{fn_start:X}")),
            claim: args.claim.clone().unwrap_or_else(|| {
                format!("Devirtualized IR at 0x{fn_start:X} matches trace semantics")
            }),
            engine: "zir_devirt+smt".into(),
            status,
            bounds: ExperimentBounds {
                max_steps,
                timeout_ms,
                steps_used: total_steps,
                elapsed_ms,
            },
            inputs: json!({ "input_sets_count": input_sets_count, "expected_outputs": args.expected_outputs }),
            outputs: json!({ "all_equivalent": devirt_res.all_equivalent, "equivalence_checks": devirt_res.equivalence_checks, "unlifted_steps": unlifted, "pseudocode_lines": pseudocode_lines }),
            witness,
            committed,
            committed_op_ids,
        },
    );
    Ok((entry, false, committed))
}
