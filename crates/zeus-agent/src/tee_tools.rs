#![forbid(unsafe_code)]

//! CLI & MCP handlers for ARM TrustZone (`OP-TEE .ta`, `TF-A FIP`, `QSEE`),
//! Secure Boot (`AVB vbmeta`, `U-Boot FIT`, `NXP HAB`), UICC/JavaCard `.cap`,
//! and `ISO 7816-4 APDU` / `eSIM SGP.22` / `TS 03.48` OTA forensics.

use crate::CliOutput;
use crate::iot_tools::paginate;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeus_analysis::analysis::Analysis;
use zeus_analysis::document::Document;
use zeus_analysis::tee_audit::audit_tee_and_boot;
use zeus_core::ByteSource;
use zeus_firmware::telecom::apdu::dissect_and_audit_apdu_path;
use zeus_formats::javacard::{inspect_and_audit_cap_bytes, inspect_and_audit_cap_path};
use zeus_formats::tee::{TeeInspectReport, inspect_tee_bytes, inspect_tee_path};

fn analyze_tee_embedded_elf(bytes: &[u8], report: &TeeInspectReport) -> Option<Analysis> {
    if let Some(sh) = report.optee_ta.as_ref()
        && let Some(elf) = zeus_formats::tee::extract_optee_elf(bytes, sh)
    {
        return Analysis::analyze(Arc::from(elf), None, None).ok();
    }
    let (start, end) = report.embedded_elf_range?;
    let slice = bytes.get(start..end)?;
    if !slice.starts_with(b"\x7FELF") {
        return None;
    }
    Analysis::analyze(Arc::from(slice.to_vec()), None, None).ok()
}

fn audit_tee_file(path: &Path) -> Result<(TeeInspectReport, Value), String> {
    let inspect = inspect_tee_path(path)?;
    let embedded = if inspect.embedded_elf_range.is_some() {
        let src = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        analyze_tee_embedded_elf(&src, &inspect)
    } else {
        None
    };
    let audit = audit_tee_and_boot(&inspect, embedded.as_ref());
    Ok((
        inspect,
        serde_json::to_value(audit).map_err(|e| e.to_string())?,
    ))
}

fn take_path_and_page(
    mut args: impl Iterator<Item = OsString>,
    cmd: &str,
) -> Result<(PathBuf, Option<usize>, Option<usize>), String> {
    let mut input: Option<PathBuf> = None;
    let mut offset = Some(0usize);
    let mut limit = Some(64usize);
    let mut options = true;
    while let Some(arg) = args.next() {
        if options && arg == "--" {
            options = false;
        } else if options && arg == "--offset" {
            let s = args
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or("Supply N after --offset")?;
            offset = Some(s.parse().map_err(|_| "Invalid --offset")?);
        } else if options && arg == "--limit" {
            let s = args
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or("Supply N after --limit")?;
            limit = Some(s.parse().map_err(|_| "Invalid --limit")?);
        } else if input.is_none() {
            input = Some(PathBuf::from(arg));
        }
    }
    let path = input.ok_or_else(|| format!("Supply path for `zeus tee {cmd}`."))?;
    Ok((path, offset, limit))
}

pub(crate) fn run_tee_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or("Supply a tee subcommand: inspect, audit, javacard, apdu")?;

    match sub.as_str() {
        "inspect" => {
            let (path, _, _) = take_path_and_page(args, "inspect")?;
            let rep = inspect_tee_path(&path)?;
            Ok(CliOutput::Json(
                serde_json::to_value(&rep).map_err(|e| e.to_string())?,
            ))
        }
        "audit" => {
            let (path, offset, limit) = take_path_and_page(args, "audit")?;
            let (inspect, mut audit_v) = audit_tee_file(&path)?;
            if let Some(obj) = audit_v.as_object_mut() {
                let items = obj
                    .get("findings")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                obj.insert("findings_page".into(), paginate(&items, offset, limit)?);
                obj.insert(
                    "inspect".into(),
                    serde_json::to_value(&inspect).map_err(|e| e.to_string())?,
                );
            }
            Ok(CliOutput::Json(audit_v))
        }
        "javacard" => {
            let (path, offset, limit) = take_path_and_page(args, "javacard")?;
            let rep = inspect_and_audit_cap_path(&path)?;
            let mut v = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "findings_page".into(),
                    paginate(&rep.findings, offset, limit)?,
                );
                obj.insert(
                    "disassembly_page".into(),
                    paginate(&rep.disassembly_sample, offset, limit)?,
                );
            }
            Ok(CliOutput::Json(v))
        }
        "apdu" => {
            let (path, offset, limit) = take_path_and_page(args, "apdu")?;
            let rep = dissect_and_audit_apdu_path(&path)?;
            let mut v = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "findings_page".into(),
                    paginate(&rep.findings, offset, limit)?,
                );
                obj.insert(
                    "apdu_page".into(),
                    paginate(&rep.sample_apdus, offset, limit)?,
                );
            }
            Ok(CliOutput::Json(v))
        }
        other => Err(format!(
            "Unknown `zeus tee` subcommand '{other}'. Expected inspect, audit, javacard, apdu."
        )),
    }
}

pub(crate) fn run_tee_firmware_extract_action(
    document: &Document,
    action: &str,
    args: &crate::suite_tools::FirmwareExtractArgs,
) -> Result<Value, String> {
    let offset = args.offset;
    let limit = args.limit;
    match action {
        "tee_inspect" => {
            let rep = if let Some(p) = args.other_path.as_deref() {
                inspect_tee_path(Path::new(p))?
            } else {
                inspect_tee_bytes(&document.analysis.bytes, &document.title)
            };
            serde_json::to_value(&rep).map_err(|e| e.to_string())
        }
        "tee_audit" => {
            if let Some(p) = args.other_path.as_deref() {
                let (inspect, mut audit_v) = audit_tee_file(Path::new(p))?;
                if let Some(obj) = audit_v.as_object_mut() {
                    let items = obj
                        .get("findings")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    obj.insert("findings_page".into(), paginate(&items, offset, limit)?);
                    obj.insert(
                        "inspect".into(),
                        serde_json::to_value(&inspect).map_err(|e| e.to_string())?,
                    );
                }
                Ok(audit_v)
            } else {
                let inspect = inspect_tee_bytes(&document.analysis.bytes, &document.title);
                let emb = analyze_tee_embedded_elf(&document.analysis.bytes, &inspect);
                let audit = audit_tee_and_boot(&inspect, emb.as_ref().or(Some(&document.analysis)));
                let findings_page = paginate(&audit.findings, offset, limit)?;
                Ok(json!({
                    "target_name": audit.target_name,
                    "format": audit.format,
                    "architecture": audit.architecture,
                    "functions_inspected": audit.functions_inspected,
                    "finding_count": audit.finding_count,
                    "rule_counts": audit.rule_counts,
                    "findings": findings_page,
                }))
            }
        }
        "javacard_audit" => {
            let rep = if let Some(p) = args.other_path.as_deref() {
                inspect_and_audit_cap_path(Path::new(p))?
            } else {
                inspect_and_audit_cap_bytes(&document.analysis.bytes, &document.title)?
            };
            let findings_page = paginate(&rep.findings, offset, limit)?;
            let disasm_page = paginate(&rep.disassembly_sample, offset, limit)?;
            Ok(json!({
                "target_name": rep.target_name,
                "jcvm_version": rep.jcvm_version,
                "package_aid": rep.package_aid,
                "applets": rep.applets,
                "has_debug_info": rep.has_debug_info,
                "has_owner_pin": rep.has_owner_pin,
                "has_secure_channel": rep.has_secure_channel,
                "method_count": rep.methods.len(),
                "methods": rep.methods,
                "finding_count": rep.finding_count,
                "rule_counts": rep.rule_counts,
                "findings": findings_page,
                "disassembly": disasm_page,
                "disassembly_sample_truncated": rep.disassembly_sample_truncated,
            }))
        }
        "apdu_audit" => {
            let cap = args
                .capture_path
                .as_deref()
                .or(args.other_path.as_deref())
                .ok_or("Supply `capture_path` for action='apdu_audit'.")?;
            let rep = dissect_and_audit_apdu_path(Path::new(cap))?;
            let findings_page = paginate(&rep.findings, offset, limit)?;
            let apdu_page = paginate(&rep.sample_apdus, offset, limit)?;
            Ok(json!({
                "target_path": rep.target_path,
                "format": rep.format,
                "total_packets": rep.total_packets,
                "apdu_count": rep.apdu_count,
                "ins_counts": rep.ins_counts,
                "sgp22_tags": rep.sgp22_tags,
                "ota_0348_packets": rep.ota_0348_packets,
                "finding_count": rep.finding_count,
                "malformed_count": rep.malformed_count,
                "malformed_samples": rep.malformed_samples,
                "sample_apdus_truncated": rep.sample_apdus_truncated,
                "rule_counts": rep.rule_counts,
                "findings": findings_page,
                "sample_apdus": apdu_page,
            }))
        }
        _ => Err(format!("Unknown tee firmware_extract action '{action}'.")),
    }
}
