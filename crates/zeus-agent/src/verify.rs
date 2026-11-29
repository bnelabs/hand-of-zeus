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
    evidence_chain::{EvidenceChain, ExperimentBounds, NewEvidenceRecord, VerificationStatus},
    project::Annotation,
};
use zeus_decompiler::decompile_ssa_with_deobf;
use zeus_dynamic::{
    DynamicBufferObservation, DynamicFeedbackBundle, ExecutionTrace,
    devirtualize_from_traces_verified, emulate_analysis_with_hooks, record_function_trace,
};
use zeus_ir::deobf::DeobfConfig;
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
}

pub(crate) struct VerifyContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, Annotation>,
    pub types: &'a mut TypeLibrary,
    pub revision: u64,
    pub resolved_addr: Option<u64>,
}

pub(crate) fn run_verify(ctx: VerifyContext<'_>, args: VerifyArgs) -> ToolResult {
    match args.action.as_str() {
        "hypothesize" => run_hypothesize(ctx, args),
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
            "Unknown zeus_verify action '{other}'. Use 'hypothesize', 'verify_chain', 'list_evidence', or 'export_report'."
        )),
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
    let report = chain.verify_chain(&expected_sha, expected_rev);
    Ok(json!({
        "action": "verify_chain",
        "valid": report.valid,
        "entry_count": report.entry_count,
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
    let max_steps = args.max_steps.unwrap_or(50_000).clamp(64, 200_000) as usize;
    let timeout_ms = args.timeout_ms.unwrap_or(2_000).clamp(50, 30_000);
    let started = Instant::now();

    let (outcome, refresh_types, clear_caches) = match kind {
        "decrypt_buffer" => {
            verify_decrypt_buffer(&mut ctx, &args, &peer_id, max_steps, timeout_ms, started)?
        }
        "opaque_predicate" => {
            verify_opaque_predicate(&mut ctx, &args, &peer_id, max_steps, timeout_ms, started)?
        }
        "mba_equivalence" => {
            verify_mba_equivalence(&mut ctx, &args, &peer_id, max_steps, timeout_ms, started)?
        }
        "function_prototype" => {
            verify_function_prototype(&mut ctx, &args, &peer_id, max_steps, timeout_ms, started)?
        }
        "vm_semantic_equivalence" => {
            verify_vm_equivalence(&mut ctx, &args, &peer_id, max_steps, timeout_ms, started)?
        }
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

fn verify_decrypt_buffer(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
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

    let entry = ctx.ws.ensure_evidence_chain().append(NewEvidenceRecord {
        mapping_revision: ctx.revision,
        hypothesis_kind: "decrypt_buffer".into(),
        location: Some(format!("0x{target_fn_start:X}")),
        claim: args
            .claim
            .clone()
            .unwrap_or_else(|| format!("Function at 0x{target_fn_start:X} decrypts a readable payload")),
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
    });
    Ok((entry, false, committed))
}

fn verify_opaque_predicate(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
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
    let entry = ctx.ws.ensure_evidence_chain().append(NewEvidenceRecord {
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
    });
    Ok((entry, false, committed))
}

fn verify_mba_equivalence(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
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
    let entry = ctx.ws.ensure_evidence_chain().append(NewEvidenceRecord {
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
    });
    Ok((entry, false, committed))
}

fn verify_function_prototype(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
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

    let entry = ctx.ws.ensure_evidence_chain().append(NewEvidenceRecord {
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
    });
    Ok((entry, committed, committed))
}

fn verify_vm_equivalence(
    ctx: &mut VerifyContext<'_>,
    args: &VerifyArgs,
    peer_id: &str,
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
    let entry = ctx.ws.ensure_evidence_chain().append(NewEvidenceRecord {
        mapping_revision: ctx.revision,
        hypothesis_kind: "vm_semantic_equivalence".into(),
        location: Some(format!("0x{fn_start:X}")),
        claim: args
            .claim
            .clone()
            .unwrap_or_else(|| format!("Devirtualized IR at 0x{fn_start:X} matches trace semantics")),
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
    });
    Ok((entry, false, committed))
}
