#![forbid(unsafe_code)]

use crate::evidence;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use zeus_analysis::{
    Document,
    ecu::{
        correlate_bus_to_firmware, discover_calibration_maps, recover_autosar_tables,
        recover_sda_and_xrefs, run_ecu_triage, scan_ecu_security_markers,
    },
};
use zeus_core::arch::Architecture;
use zeus_dynamic::emu::emulate_analysis_function_with_modules;
use zeus_firmware::automotive::{
    A2lDatabase, BusCapture, BusDatabase, DiagDatabase, analyze_unknown_frames, diff_captures,
    parse_a2l, parse_arxml, parse_capture, parse_cdd_xml, parse_dbc, parse_odx_xml, parse_pdx_zip,
    synthesize_a2l,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyVector {
    #[serde(default)]
    pub input_regs: BTreeMap<String, Value>,
    #[serde(default)]
    pub expected_reg: Option<String>,
    pub expected_value: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EcuArgs {
    pub action: String,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub capture_path: Option<String>,
    #[serde(default)]
    pub baseline_capture_path: Option<String>,
    #[serde(default)]
    pub dbc_path: Option<String>,
    #[serde(default)]
    pub arxml_path: Option<String>,
    #[serde(default)]
    pub odx_path: Option<String>,
    #[serde(default)]
    pub a2l_path: Option<String>,
    #[serde(default)]
    pub export_a2l_path: Option<String>,
    #[serde(default)]
    pub vectors: Vec<VerifyVector>,
    #[serde(default)]
    pub max_steps: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct VectorCheckResult {
    index: usize,
    passed: bool,
    actual: String,
    expected: String,
    unlifted_steps: u64,
    steps_executed: u64,
}

fn page_bounds(offset: Option<usize>, limit: Option<usize>) -> Result<(usize, usize), String> {
    let off = offset.unwrap_or(0);
    let lim = limit.unwrap_or(64);
    if !(1..=64).contains(&lim) {
        return Err("Pagination limit must satisfy 1 <= limit <= 64.".into());
    }
    Ok((off, lim))
}

fn read_text_file(path: &str) -> Result<String, String> {
    let bytes = zeus_core::read_bounded_file(Path::new(path))?;
    std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|_| format!("File '{path}' is not UTF-8 text."))
}

fn load_a2l_opt(path: Option<&str>) -> Result<Option<A2lDatabase>, String> {
    let Some(p) = path else {
        return Ok(None);
    };
    let text = read_text_file(p)?;
    parse_a2l(&text).map(Some)
}

fn load_bus_db_opt(dbc: Option<&str>, arxml: Option<&str>) -> Result<Option<BusDatabase>, String> {
    if let Some(p) = dbc {
        let text = read_text_file(p)?;
        return parse_dbc(&text).map(Some);
    }
    if let Some(p) = arxml {
        let text = read_text_file(p)?;
        return parse_arxml(&text).map(Some);
    }
    Ok(None)
}

fn load_diag_db_opt(odx: Option<&str>) -> Result<Option<DiagDatabase>, String> {
    let Some(p) = odx else {
        return Ok(None);
    };
    let bytes = zeus_core::read_bounded_file(Path::new(p))?;
    if bytes.starts_with(b"PK\x03\x04") || p.to_ascii_lowercase().ends_with(".pdx") {
        return parse_pdx_zip(&bytes).map(Some);
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("Diagnostic file '{p}' is not UTF-8."))?;
    if p.to_ascii_lowercase().ends_with(".cdd")
        || text.contains("<CANDELA")
        || text.contains("<DIDVAL")
    {
        return parse_cdd_xml(text).map(Some);
    }
    parse_odx_xml(text).map(Some)
}

fn load_capture_req(path: Option<&str>) -> Result<BusCapture, String> {
    let p = path.ok_or("Supply capture_path for this zeus_ecu action.")?;
    let bytes = zeus_core::read_bounded_file(Path::new(p))?;
    parse_capture(&bytes, Some(p))
}

fn parse_u64_json(v: &Value) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(n) = v.as_i64() {
        return Ok(n as u64);
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).map_err(|_| format!("Invalid hex integer '{s}'."));
        }
        return t
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer '{s}'."));
    }
    Err(format!("Expected integer or hex string, got {v}."))
}

fn hex_to_u32_be(hex: &str) -> Option<u32> {
    if hex.len() < 8 {
        return u32::from_str_radix(hex, 16).ok();
    }
    u32::from_str_radix(&hex[..8], 16).ok()
}

fn default_abi_arg0_and_ret(arch: Architecture) -> (&'static str, &'static str, &'static str) {
    match arch {
        Architecture::TriCore => ("d4", "d5", "d2"),
        Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle => {
            ("r3", "r4", "r3")
        }
        Architecture::Rh850 => ("r6", "r7", "r10"),
        Architecture::Arm | Architecture::Thumb => ("r0", "r1", "r0"),
        Architecture::Arm64 => ("x0", "x1", "x0"),
        Architecture::X86_64 => ("rdi", "rsi", "rax"),
        _ => ("r0", "r1", "r0"),
    }
}

pub(crate) fn run_ecu_tool(document: Option<&Document>, args: EcuArgs) -> Result<Value, String> {
    match args.action.as_str() {
        "triage" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let rep = run_ecu_triage(&doc.analysis, a2l.as_ref());
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        "sda_resolve" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let rep = recover_sda_and_xrefs(&doc.analysis);
            let total = rep.xrefs.len();
            let page: Vec<_> = rep.xrefs.into_iter().skip(off).take(lim).collect();
            let next_offset = (off + page.len() < total).then_some(off + page.len());
            Ok(json!({
                "bases": rep.bases,
                "total_xrefs": total,
                "offset": off,
                "next_offset": next_offset,
                "xrefs": page,
            }))
        }
        "maps" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let sda = recover_sda_and_xrefs(&doc.analysis);
            let rep = discover_calibration_maps(&doc.analysis, Some(&sda), a2l.as_ref());
            if let Some(export_path) = &args.export_a2l_path {
                let synth_entries: Vec<(String, u64, String, usize, usize)> = rep
                    .maps
                    .iter()
                    .map(|m| (m.name.clone(), m.address, m.kind.clone(), m.nx, m.ny))
                    .collect();
                let a2l_text = synthesize_a2l("HOZ_ECU", &synth_entries);
                std::fs::write(export_path, a2l_text).map_err(|e| {
                    format!("Failed writing synthesized A2L to '{export_path}': {e}")
                })?;
            }
            let total = rep.maps.len();
            let page: Vec<_> = rep.maps.into_iter().skip(off).take(lim).collect();
            let next_offset = (off + page.len() < total).then_some(off + page.len());
            Ok(json!({
                "total_maps": total,
                "offset": off,
                "next_offset": next_offset,
                "a2l_matched": rep.a2l_matched,
                "interp_helpers": rep.interp_helpers,
                "exported_a2l": args.export_a2l_path,
                "maps": page,
            }))
        }
        "autosar" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let sda = recover_sda_and_xrefs(&doc.analysis);
            let autosar = recover_autosar_tables(&doc.analysis, Some(&sda));
            let security = scan_ecu_security_markers(&doc.analysis, Some(&sda));
            Ok(json!({
                "autosar": autosar,
                "security": security,
            }))
        }
        "parse_bus" => {
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let capture = if let Some(cp) = args.capture_path.as_deref() {
                Some(load_capture_req(Some(cp))?)
            } else {
                None
            };
            Ok(json!({
                "bus_db": bus_db,
                "diag_db": diag_db,
                "a2l": a2l,
                "capture": capture,
            }))
        }
        "frame_re" => {
            let capture = load_capture_req(args.capture_path.as_deref())?;
            let frame_re = analyze_unknown_frames(&capture);
            let diff = if let Some(base_path) = args.baseline_capture_path.as_deref() {
                let base_cap = load_capture_req(Some(base_path))?;
                Some(diff_captures(&base_cap, &capture))
            } else {
                None
            };
            Ok(json!({
                "capture_format": capture.format,
                "uds_transactions_count": capture.uds_transactions.len(),
                "doip_packets_count": capture.doip_packets.len(),
                "someip_packets_count": capture.someip_packets.len(),
                "frame_re": frame_re,
                "capture_diff": diff,
            }))
        }
        "correlate" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let triage = run_ecu_triage(&doc.analysis, a2l.as_ref());
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let capture = load_capture_req(args.capture_path.as_deref())?;
            let frame_re = analyze_unknown_frames(&capture);
            let corr = correlate_bus_to_firmware(
                &triage,
                &capture,
                bus_db.as_ref(),
                diag_db.as_ref(),
                Some(&frame_re),
            );
            Ok(json!({
                "triage_summary": {
                    "architecture": triage.architecture,
                    "sda_bases": triage.sda.bases.len(),
                    "sda_xrefs": triage.sda.xrefs.len(),
                    "calibration_maps": triage.calibration.maps.len(),
                    "dcm_sids": triage.autosar.dcm_sids.len(),
                    "dcm_dids": triage.autosar.dcm_dids.len(),
                    "dcm_rids": triage.autosar.dcm_rids.len(),
                    "canif_routes": triage.autosar.canif_routes.len(),
                    "security_markers": triage.security.markers.len(),
                },
                "correlation": corr,
            }))
        }
        "verify_handler" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let loc = args
                .location
                .as_deref()
                .ok_or("Supply location (VA or symbol) for verify_handler.")?;
            let addr = if let Some(va) = doc.analysis.by_name(loc) {
                va
            } else {
                evidence::address(loc)?
            };
            let max_steps = args.max_steps.unwrap_or(50_000).clamp(1, 500_000);
            let mut local_analysis;
            let analysis_ref = if doc.analysis.function(addr).is_some_and(|f| f.start == addr) {
                &doc.analysis
            } else {
                local_analysis = doc.analysis.clone();
                local_analysis.define_code(addr, 512, Some(format!("ecu_handler_{addr:X}")));
                &local_analysis
            };
            let (arg0_reg, arg1_reg, default_ret) =
                default_abi_arg0_and_ret(analysis_ref.layout.architecture);

            let mut vectors = args.vectors;
            if vectors.is_empty()
                && let Some(cp) = args.capture_path.as_deref()
            {
                let cap = load_capture_req(Some(cp))?;
                // Pair observed 0x27 RequestSeed (odd subfunc) -> SendKey (even subfunc) pairs
                let mut last_seed: Option<(u8, u32)> = None;
                for tx in &cap.uds_transactions {
                    if tx.sid != 0x27 {
                        continue;
                    }
                    if let Some(seed_hex) = &tx.seed_hex
                        && let Some(seed_u32) = hex_to_u32_be(seed_hex)
                    {
                        last_seed = Some((tx.security_level.unwrap_or(1), seed_u32));
                    } else if let Some(key_hex) = &tx.key_hex
                        && tx.positive
                        && let Some(key_u32) = hex_to_u32_be(key_hex)
                        && let Some((lvl, seed_u32)) = last_seed.take()
                    {
                        let mut input_regs = BTreeMap::new();
                        input_regs.insert(arg0_reg.to_owned(), json!(seed_u32));
                        input_regs.insert(arg1_reg.to_owned(), json!(lvl));
                        vectors.push(VerifyVector {
                            input_regs,
                            expected_reg: Some(default_ret.to_owned()),
                            expected_value: json!(key_u32),
                        });
                    }
                }
            }
            if vectors.is_empty() {
                return Err(
                    "Supply explicit vectors or a capture_path with valid 0x27 (seed, key) pairs."
                        .into(),
                );
            }

            let mut results = Vec::with_capacity(vectors.len());
            let mut all_passed = true;
            for (index, vec_item) in vectors.into_iter().enumerate() {
                let mut regs = BTreeMap::new();
                for (rname, rval) in &vec_item.input_regs {
                    regs.insert(rname.clone(), parse_u64_json(rval)?);
                }
                let expected = parse_u64_json(&vec_item.expected_value)?;
                let res = emulate_analysis_function_with_modules(
                    analysis_ref,
                    &[],
                    addr,
                    &regs,
                    &[],
                    max_steps,
                )?;
                let actual = if let Some(reg) = &vec_item.expected_reg {
                    if reg == default_ret {
                        res.return_value
                    } else {
                        res.final_state
                            .registers
                            .get(reg)
                            .copied()
                            .unwrap_or(res.return_value)
                    }
                } else {
                    res.return_value
                };
                let passed =
                    (actual & 0xFFFF_FFFF) == (expected & 0xFFFF_FFFF) && res.unlifted_steps == 0;
                all_passed &= passed;
                results.push(VectorCheckResult {
                    index,
                    passed,
                    actual: format!("0x{:08X}", actual & 0xFFFF_FFFF),
                    expected: format!("0x{:08X}", expected & 0xFFFF_FFFF),
                    unlifted_steps: res.unlifted_steps,
                    steps_executed: res.steps_executed,
                });
            }

            Ok(json!({
                "handler_va": format!("0x{addr:X}"),
                "vectors_checked": results.len(),
                "all_passed": all_passed,
                "results": results,
            }))
        }
        other => Err(format!(
            "Unknown zeus_ecu action '{other}'. Expected one of: triage, sda_resolve, maps, autosar, parse_bus, frame_re, correlate, verify_handler."
        )),
    }
}
