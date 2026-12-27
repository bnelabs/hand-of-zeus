#![forbid(unsafe_code)]

//! CLI & MCP handlers for cellular baseband inspection (`Qualcomm MBN/PIL/QSR`,
//! `Samsung Shannon TOC/MPU/PAL/DBGS`, `MediaTek md1img/GFH/KAL`) and stripped
//! `Qualcomm Hexagon (QDSP6)` VLIW function recovery.

use crate::iot_tools::paginate;
use crate::{CliOutput, parse_raw_flag};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use zeus_analysis::analysis::Analysis;
use zeus_analysis::document::Document;
use zeus_analysis::rtos::recover_rtos_structures;
use zeus_analysis::telecom_audit::audit_telecom_capture;
use zeus_core::ByteSource;
use zeus_core::arch::{Architecture, RawOptions};
use zeus_dynamic::telecom_twin::{TwinInputPacket, TwinReplayConfig, run_virtual_telecom_twin};
use zeus_dynamic::{FuzzConfig, FuzzInputDelivery, FuzzProtocol, fuzz_ecu_firmware};
use zeus_firmware::telecom::{dissect_telecom_capture, extract_capture_payloads};
use zeus_formats::baseband::{
    inspect_baseband_bytes_with, inspect_baseband_path_with, load_pil_layout,
};

fn parse_u64_hex_or_dec(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex address '{s}'"))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("Invalid integer address '{s}'"))
    }
}

fn resolve_entry_va(analysis: &Analysis, spec: Option<&str>) -> Result<Option<u64>, String> {
    let Some(raw) = spec else {
        return Ok(None);
    };
    if let Ok(v) = parse_u64_hex_or_dec(raw) {
        return Ok(Some(v));
    }
    analysis
        .functions
        .iter()
        .find(|f| f.name == raw || f.name.ends_with(raw))
        .map(|f| Some(f.start))
        .ok_or_else(|| format!("Unknown symbol or address '{raw}'."))
}

#[allow(clippy::too_many_arguments)]
fn build_telecom_fuzz_config(
    analysis: &Analysis,
    protocol: FuzzProtocol,
    entry_va: Option<u64>,
    buf_addr: Option<u64>,
    iterations: usize,
    seed: u64,
    max_steps: u64,
    max_seconds: Option<u64>,
) -> FuzzConfig {
    let delivery = if entry_va.is_some() {
        let (ptr_reg, len_reg) = if analysis.layout.architecture == Architecture::Arm64 {
            ("x0".to_string(), "x1".to_string())
        } else {
            ("r0".to_string(), "r1".to_string())
        };
        FuzzInputDelivery::Hybrid {
            buf_addr: buf_addr.unwrap_or(0x2000_4000),
            max_len: 512,
            ptr_reg: Some(ptr_reg),
            len_reg: Some(len_reg),
        }
    } else {
        FuzzInputDelivery::MmioStream
    };
    FuzzConfig {
        boot_entry_va: None,
        harness_va: entry_va,
        protocol,
        delivery,
        iterations,
        max_steps_per_iter: max_steps,
        max_seconds,
        seed,
        ..Default::default()
    }
}

fn execute_telecom_fuzz(
    analysis: &Analysis,
    backend: &str,
    cfg: &FuzzConfig,
) -> Result<(String, zeus_dynamic::FuzzReport), String> {
    if backend.eq_ignore_ascii_case("zir") {
        let rep = fuzz_ecu_firmware(analysis, cfg)?;
        Ok(("zir".into(), rep))
    } else {
        let rep = crate::ecu_rehost::run_compiled_fast_rehost(analysis, cfg, None)?;
        Ok(("fast_c11".into(), rep))
    }
}

fn mtk_extra_decomp(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let kind = zeus_firmware::decompress::Compression::detect(data)?;
    let out = zeus_firmware::decompress::decompress(kind, data, 16 * 1024 * 1024).ok()?;
    Some((kind.label().to_string(), out))
}

fn open_hexagon_or_pil_analysis(path: &Path, raw: Option<RawOptions>) -> Result<Analysis, String> {
    if raw.is_none()
        && path.extension().and_then(|e| e.to_str()) == Some("mdt")
        && let Ok((layout, payload)) = load_pil_layout(path)
    {
        return Ok(Analysis::with_layout(
            std::sync::Arc::from(payload),
            layout,
            &mut |_| {},
        ));
    }
    let bytes = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let hash = bytes
        .sha256()
        .map_err(|e| format!("hash {}: {e}", path.display()))?;
    let layout = zeus_formats::binary::parse(&bytes, None, raw)?;
    Ok(Analysis::with_source_and_hash(
        bytes,
        layout,
        hash,
        false,
        &mut |_| {},
    ))
}

fn decode_hex_bytes(hex_s: &str) -> Result<Vec<u8>, String> {
    let s = hex_s.trim().strip_prefix("0x").unwrap_or(hex_s.trim());
    if !s.len().is_multiple_of(2) {
        return Err(format!("Odd hex length in '{hex_s}'."));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("Invalid hex '{hex_s}'."))
        })
        .collect()
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn run_telecom_cli(
    mut args: impl Iterator<Item = OsString>,
) -> Result<CliOutput, String> {
    let sub = args.next().and_then(|s| s.into_string().ok()).ok_or(
        "Supply a telecom subcommand: baseband-inspect, hexagon-functions, dissect, audit",
    )?;

    match sub.as_str() {
        "baseband-inspect" => {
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
            let path = input.ok_or("Supply path for `zeus telecom baseband-inspect`.")?;
            let rep = inspect_baseband_path_with(&path, Some(&mtk_extra_decomp))?;
            let mut v = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            if let Some(obj) = v.as_object_mut()
                && !rep.qsr_entries.is_empty()
            {
                obj.insert(
                    "qsr_page".into(),
                    paginate(&rep.qsr_entries, offset, limit)?,
                );
            }
            Ok(CliOutput::Json(v))
        }
        "hexagon-functions" => {
            let mut input: Option<PathBuf> = None;
            let mut raw: Option<RawOptions> = None;
            let mut offset: usize = 0;
            let mut limit: usize = 64;
            let mut all = false;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--raw" {
                    let spec = args
                        .next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw")?;
                    raw = Some(parse_raw_flag(&spec)?);
                } else if options && arg == "--offset" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --offset")?;
                    offset = s.parse().map_err(|_| "Invalid --offset")?;
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --limit")?;
                    limit = s.parse().map_err(|_| "Invalid --limit")?;
                } else if options && arg == "--all" {
                    all = true;
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply ELF/PIL path for `zeus telecom hexagon-functions`.")?;
            let analysis = open_hexagon_or_pil_analysis(&path, raw)?;
            if !all && !(1..=64).contains(&limit) {
                return Err("`limit` must satisfy 1 <= limit <= 64 (or pass --all).".into());
            }
            let rtos = if analysis.layout.architecture != Architecture::Hexagon {
                Some(recover_rtos_structures(&analysis))
            } else {
                None
            };
            let slice: Vec<Value> = analysis
                .functions
                .iter()
                .skip(if all { 0 } else { offset })
                .take(if all { usize::MAX } else { limit })
                .map(|f| {
                    json!({
                        "start": format!("0x{:x}", f.start),
                        "end": format!("0x{:x}", f.end),
                        "name": f.name,
                        "source": f.source,
                    })
                })
                .collect();
            let next_offset = if !all && offset + slice.len() < analysis.functions.len() {
                Some(offset + slice.len())
            } else {
                None
            };
            let vliw_end_packets = analysis
                .instructions
                .iter()
                .filter(|i| {
                    matches!(i.mnemonic.as_str(), "duplex" | "dealloc_return" | "jumpr")
                        || i.operands.contains(":endloop")
                })
                .count();
            Ok(CliOutput::Json(json!({
                "architecture": analysis.layout.architecture.label(),
                "instruction_count": analysis.instruction_count(),
                "vliw_packet_markers": vliw_end_packets,
                "function_count": analysis.functions.len(),
                "offset": if all { 0 } else { offset },
                "limit": if all { analysis.functions.len() } else { limit },
                "next_offset": next_offset,
                "functions": slice,
                "rtos": rtos,
            })))
        }
        "dissect" | "audit" => {
            let mut input: Option<PathBuf> = None;
            let mut with_audit = sub == "audit";
            let mut offset = Some(0usize);
            let mut limit = Some(64usize);
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--audit" {
                    with_audit = true;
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
            let path = input.ok_or("Supply capture path for `zeus telecom dissect|audit`.")?;
            let rep = dissect_telecom_capture(&path)?;
            let audit = if with_audit {
                Some(audit_telecom_capture(&rep))
            } else {
                None
            };
            if sub == "audit" {
                let a = audit.expect("audit present");
                let findings_page = paginate(&a.findings, offset, limit)?;
                return Ok(CliOutput::Json(json!({
                    "capture_path": a.capture_path,
                    "total_packets": a.total_packets,
                    "finding_count": a.finding_count,
                    "rule_counts": a.rule_counts,
                    "findings": findings_page,
                })));
            }
            let samples_page = paginate(&rep.sample_packets, offset, limit)?;
            Ok(CliOutput::Json(json!({
                "capture_path": rep.capture_path,
                "format": rep.format,
                "gzip_compressed": rep.gzip_compressed,
                "link_types": rep.link_types,
                "total_packets": rep.total_packets,
                "protocol_counts": rep.protocol_counts,
                "ngap_procedure_codes": rep.ngap_procedure_codes,
                "s1ap_procedure_codes": rep.s1ap_procedure_codes,
                "nas_5gs_mm_types": rep.nas_5gs_mm_types,
                "nas_eps_emm_types": rep.nas_eps_emm_types,
                "nas_5gs_sm_types": rep.nas_5gs_sm_types,
                "nas_eps_esm_types": rep.nas_eps_esm_types,
                "gtpv2_msg_types": rep.gtpv2_msg_types,
                "pfcp_msg_types": rep.pfcp_msg_types,
                "diameter_cmd_codes": rep.diameter_cmd_codes,
                "sip_methods": rep.sip_methods,
                "gsmtap_types": rep.gsmtap_types,
                "ss7_map_opcodes": rep.ss7_map_opcodes,
                "isup_message_types": rep.isup_message_types,
                "ranap_procedure_codes": rep.ranap_procedure_codes,
                "dtap_mm_types": rep.dtap_mm_types,
                "lapd_sapi_types": rep.lapd_sapi_types,
                "rtp_payload_types": rep.rtp_payload_types,
                "q931_message_types": rep.q931_message_types,
                "rrc_c1_choices": rep.rrc_c1_choices,
                "nr_rrc_c1_choices": rep.nr_rrc_c1_choices,
                "lte_rrc_c1_choices": rep.lte_rrc_c1_choices,
                "rrc_messages": rep.rrc_messages,
                "rrc_cipher_algs": rep.rrc_cipher_algs,
                "rrc_integrity_algs": rep.rrc_integrity_algs,
                "qcdm_frames": rep.qcdm_frames,
                "malformed_count": rep.malformed_count,
                "sample_packets": samples_page,
                "audit": audit,
            })))
        }
        "fuzz" => {
            let mut input: Option<PathBuf> = None;
            let mut raw: Option<RawOptions> = None;
            let mut proto = FuzzProtocol::Nas5g;
            let mut entry: Option<String> = None;
            let mut buf_addr: Option<u64> = None;
            let mut iterations: usize = 2_000;
            let mut seed: u64 = 1337;
            let mut max_steps: u64 = 20_000;
            let mut max_seconds: Option<u64> = None;
            let mut backend = "fast_c11".to_string();
            let mut offset = Some(0usize);
            let mut limit = Some(64usize);
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--raw" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw")?;
                    raw = Some(parse_raw_flag(&s)?);
                } else if options && arg == "--protocol" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply protocol after --protocol")?;
                    proto = FuzzProtocol::parse(&s)?;
                } else if options && arg == "--entry" {
                    entry = args.next().and_then(|v| v.into_string().ok());
                } else if options && arg == "--buf-addr" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply hex addr after --buf-addr")?;
                    buf_addr = Some(parse_u64_hex_or_dec(&s)?);
                } else if options && arg == "--iterations" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --iterations")?;
                    iterations = s.parse().map_err(|_| "Invalid --iterations")?;
                } else if options && arg == "--seed" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --seed")?;
                    seed = s.parse().map_err(|_| "Invalid --seed")?;
                } else if options && arg == "--max-seconds" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --max-seconds")?;
                    max_seconds = Some(s.parse().map_err(|_| "Invalid --max-seconds")?);
                } else if options && arg == "--max-steps" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --max-steps")?;
                    max_steps = s.parse().map_err(|_| "Invalid --max-steps")?;
                } else if options && arg == "--backend" {
                    backend = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply fast_c11 or zir after --backend")?;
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
            let path = input.ok_or("Supply ELF/binary path for `zeus telecom fuzz`.")?;
            let analysis = open_hexagon_or_pil_analysis(&path, raw)?;
            let entry_va = resolve_entry_va(&analysis, entry.as_deref())?;
            let cfg = build_telecom_fuzz_config(
                &analysis,
                proto,
                entry_va,
                buf_addr,
                iterations,
                seed,
                max_steps,
                max_seconds,
            );
            let (used_backend, rep) = execute_telecom_fuzz(&analysis, &backend, &cfg)?;
            let findings_page = paginate(&rep.findings, offset, limit)?;
            Ok(CliOutput::Json(json!({
                "backend": used_backend,
                "architecture": rep.architecture,
                "protocol": rep.protocol,
                "harness_va": format!("0x{:x}", rep.harness_va),
                "iterations_executed": rep.iterations_executed,
                "elapsed_ms": rep.elapsed_ms,
                "execs_per_sec": rep.execs_per_sec,
                "corpus_size": rep.corpus_size,
                "new_coverage_inputs": rep.new_coverage_inputs,
                "unique_edges": rep.unique_edges,
                "covered_blocks": rep.covered_blocks,
                "total_crashes": rep.total_crashes,
                "unique_crashes": rep.unique_crashes,
                "findings": findings_page,
            })))
        }
        "twin-replay" => {
            let mut input: Option<PathBuf> = None;
            let mut cap_path: Option<PathBuf> = None;
            let mut raw: Option<RawOptions> = None;
            let mut entry: Option<String> = None;
            let mut buf_addr: Option<u64> = None;
            let mut max_packets: usize = 64;
            let mut queue_depth: usize = 32;
            let mut stateful: bool = true;
            let mut offset = Some(0usize);
            let mut limit = Some(64usize);
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--capture" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply capture path after --capture")?;
                    cap_path = Some(PathBuf::from(s));
                } else if options && arg == "--raw" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw")?;
                    raw = Some(parse_raw_flag(&s)?);
                } else if options && arg == "--entry" {
                    entry = args.next().and_then(|v| v.into_string().ok());
                } else if options && arg == "--buf-addr" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply hex addr after --buf-addr")?;
                    buf_addr = Some(parse_u64_hex_or_dec(&s)?);
                } else if options && arg == "--max-packets" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --max-packets")?;
                    max_packets = s.parse().map_err(|_| "Invalid --max-packets")?;
                } else if options && arg == "--queue-depth" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --queue-depth")?;
                    queue_depth = s.parse().map_err(|_| "Invalid --queue-depth")?;
                } else if options && arg == "--stateless" {
                    stateful = false;
                } else if options && arg == "--stateful" {
                    stateful = true;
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
            let path = input.ok_or("Supply ELF/binary path for `zeus telecom twin-replay`.")?;
            let cap =
                cap_path.ok_or("Supply `--capture <pcap>` for `zeus telecom twin-replay`.")?;
            let analysis = open_hexagon_or_pil_analysis(&path, raw)?;
            let entry_va = resolve_entry_va(&analysis, entry.as_deref())?;
            let raw_pkts = extract_capture_payloads(&cap, max_packets)?;
            let packets: Vec<TwinInputPacket> = raw_pkts
                .into_iter()
                .map(|(packet_index, protocol, payload)| TwinInputPacket {
                    packet_index,
                    protocol,
                    payload,
                })
                .collect();
            let cfg = TwinReplayConfig {
                capture_path: cap.display().to_string(),
                entry_va,
                buf_addr: buf_addr.unwrap_or(0x2000_4000),
                queue_depth,
                stateful,
                ..Default::default()
            };
            let rep = run_virtual_telecom_twin(&analysis, &packets, &cfg)?;
            let outcomes_page = paginate(&rep.outcomes, offset, limit)?;
            Ok(CliOutput::Json(json!({
                "architecture": rep.architecture,
                "capture_path": rep.capture_path,
                "hex_entry_va": rep.hex_entry_va,
                "stateful": rep.stateful,
                "queue_depth": rep.queue_depth,
                "packets_enqueued": rep.packets_enqueued,
                "packets_replayed": rep.packets_replayed,
                "total_covered_blocks": rep.total_covered_blocks,
                "cumulative_block_progression": rep.cumulative_block_progression,
                "unique_edges": rep.unique_edges,
                "crash_count": rep.crash_count,
                "elapsed_ms": rep.elapsed_ms,
                "outcomes": outcomes_page,
            })))
        }
        "hexagon-emu" => {
            let mut input: Option<PathBuf> = None;
            let mut entry: Option<String> = None;
            let mut regs: Vec<(String, u64)> = Vec::new();
            let mut mem_ins: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut mem_outs: Vec<(u64, usize)> = Vec::new();
            let mut max_steps: u64 = 500_000;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--entry" {
                    entry = args.next().and_then(|v| v.into_string().ok());
                } else if options && arg == "--reg" {
                    let spec = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply reg=val after --reg")?;
                    let (rn, rv) = spec.split_once('=').ok_or("Expected reg=val for --reg")?;
                    regs.push((rn.trim().to_string(), parse_u64_hex_or_dec(rv)?));
                } else if options && arg == "--mem" {
                    let spec = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply 0xADDR=HEX after --mem")?;
                    let (addr_s, hex_s) = spec
                        .split_once('=')
                        .ok_or("Expected 0xADDR=HEX for --mem")?;
                    mem_ins.push((parse_u64_hex_or_dec(addr_s)?, decode_hex_bytes(hex_s)?));
                } else if options && arg == "--out-mem" {
                    let spec = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply 0xADDR:LEN after --out-mem")?;
                    let (addr_s, len_s) = spec
                        .split_once(':')
                        .ok_or("Expected 0xADDR:LEN for --out-mem")?;
                    let len = len_s
                        .parse::<usize>()
                        .map_err(|_| "Invalid length in --out-mem")?;
                    mem_outs.push((parse_u64_hex_or_dec(addr_s)?, len));
                } else if options && arg == "--max-steps" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --max-steps")?;
                    max_steps = s.parse().map_err(|_| "Invalid --max-steps")?;
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply ELF path for `zeus telecom hexagon-emu`.")?;
            let analysis = open_hexagon_or_pil_analysis(&path, None)?;
            let entry_va = resolve_entry_va(&analysis, entry.as_deref())?
                .or(analysis.layout.entry)
                .ok_or("Supply --entry <va|symbol> for `zeus telecom hexagon-emu`.")?;
            let space = zeus_core::memory::AddressSpace::from_source(
                analysis.bytes.clone(),
                &analysis.layout,
            );
            let mut emu = zeus_dynamic::ZirEmulator::new(
                analysis.layout.architecture,
                analysis.layout.endian,
            )
            .with_code_endian(analysis.layout.code_endian())
            .with_address_space(space)
            .with_max_steps(max_steps);
            // Seed a clean stack region (`0x7FFE_0000..0x7FFF_1000`, `r29 = 0x7FFF_0000`)
            emu.seed_memory(0x7FFE_0000, &vec![0u8; 0x11000]);
            emu.set_reg("r29", 0x7FFF_0000);
            for (addr, data) in &mem_ins {
                emu.seed_memory(*addr, data);
            }
            for (name, val) in &regs {
                emu.set_reg(name, *val);
            }
            let res = emu.run_with_analysis(&analysis, entry_va, 64)?;
            let mut out_map = serde_json::Map::new();
            for (addr, len) in &mem_outs {
                let bytes = emu.read_memory(*addr, *len);
                out_map.insert(format!("0x{addr:x}"), json!(encode_hex_bytes(&bytes)));
            }
            Ok(CliOutput::Json(json!({
                "entry": format!("0x{entry_va:x}"),
                "return_value": format!("0x{:x}", res.return_value as u32),
                "r0": format!("0x{:x}", emu.get_reg("r0") as u32),
                "r1": format!("0x{:x}", emu.get_reg("r1") as u32),
                "steps": res.steps_executed,
                "unlifted_steps": res.unlifted_steps,
                "stop_reason": format!("{:?}", res.stop_reason),
                "mem_outputs": out_map,
            })))
        }
        other => Err(format!(
            "Unknown `zeus telecom` subcommand '{other}'. Expected baseband-inspect, hexagon-functions, hexagon-emu, dissect, audit, fuzz, twin-replay."
        )),
    }
}

pub(crate) fn run_telecom_firmware_extract_action(
    document: &Document,
    action: &str,
    args: &crate::suite_tools::FirmwareExtractArgs,
) -> Result<Value, String> {
    let offset = args.offset;
    let limit = args.limit;
    match action {
        "baseband_inspect" => {
            let rep = if let Some(p) = args.capture_path.as_deref().or(args.other_path.as_deref()) {
                inspect_baseband_path_with(Path::new(p), Some(&mtk_extra_decomp))?
            } else {
                inspect_baseband_bytes_with(
                    &document.analysis.bytes,
                    &document.title,
                    Some(&mtk_extra_decomp),
                )?
            };
            let mut v = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "qsr_page".into(),
                    paginate(&rep.qsr_entries, offset, limit)?,
                );
            }
            Ok(v)
        }
        "telecom_dissect" => {
            let cap = args
                .capture_path
                .as_deref()
                .or(args.other_path.as_deref())
                .ok_or("Supply `capture_path` for action='telecom_dissect'.")?;
            let rep = dissect_telecom_capture(Path::new(cap))?;
            let samples_page = paginate(&rep.sample_packets, offset, limit)?;
            Ok(json!({
                "capture_path": rep.capture_path,
                "format": rep.format,
                "total_packets": rep.total_packets,
                "protocol_counts": rep.protocol_counts,
                "ngap_procedure_codes": rep.ngap_procedure_codes,
                "s1ap_procedure_codes": rep.s1ap_procedure_codes,
                "nas_5gs_mm_types": rep.nas_5gs_mm_types,
                "nas_eps_emm_types": rep.nas_eps_emm_types,
                "nas_5gs_sm_types": rep.nas_5gs_sm_types,
                "nas_eps_esm_types": rep.nas_eps_esm_types,
                "gtpv2_msg_types": rep.gtpv2_msg_types,
                "pfcp_msg_types": rep.pfcp_msg_types,
                "diameter_cmd_codes": rep.diameter_cmd_codes,
                "sip_methods": rep.sip_methods,
                "gsmtap_types": rep.gsmtap_types,
                "ss7_map_opcodes": rep.ss7_map_opcodes,
                "isup_message_types": rep.isup_message_types,
                "ranap_procedure_codes": rep.ranap_procedure_codes,
                "dtap_mm_types": rep.dtap_mm_types,
                "lapd_sapi_types": rep.lapd_sapi_types,
                "rtp_payload_types": rep.rtp_payload_types,
                "q931_message_types": rep.q931_message_types,
                "rrc_c1_choices": rep.rrc_c1_choices,
                "nr_rrc_c1_choices": rep.nr_rrc_c1_choices,
                "lte_rrc_c1_choices": rep.lte_rrc_c1_choices,
                "rrc_messages": rep.rrc_messages,
                "rrc_cipher_algs": rep.rrc_cipher_algs,
                "rrc_integrity_algs": rep.rrc_integrity_algs,
                "sample_packets": samples_page,
            }))
        }
        "telecom_audit" => {
            let cap = args
                .capture_path
                .as_deref()
                .or(args.other_path.as_deref())
                .ok_or("Supply `capture_path` for action='telecom_audit'.")?;
            let rep = dissect_telecom_capture(Path::new(cap))?;
            let audit = audit_telecom_capture(&rep);
            let findings_page = paginate(&audit.findings, offset, limit)?;
            Ok(json!({
                "capture_path": audit.capture_path,
                "total_packets": audit.total_packets,
                "finding_count": audit.finding_count,
                "rule_counts": audit.rule_counts,
                "findings": findings_page,
            }))
        }
        "telecom_fuzz" => {
            let proto = args
                .protocol
                .as_deref()
                .map(FuzzProtocol::parse)
                .transpose()?
                .unwrap_or(FuzzProtocol::Nas5g);
            let entry_va = resolve_entry_va(&document.analysis, args.entry.as_deref())?;
            let buf_addr = args
                .buf_addr
                .as_deref()
                .map(parse_u64_hex_or_dec)
                .transpose()?;
            let iterations = args.iterations.unwrap_or(2_000).clamp(1, 500_000);
            let seed = args.seed.unwrap_or(1337);
            let cfg = build_telecom_fuzz_config(
                &document.analysis,
                proto,
                entry_va,
                buf_addr,
                iterations,
                seed,
                20_000,
                args.max_seconds,
            );
            let (backend, rep) = execute_telecom_fuzz(&document.analysis, "fast_c11", &cfg)?;
            let findings_page = paginate(&rep.findings, offset, limit)?;
            Ok(json!({
                "backend": backend,
                "architecture": rep.architecture,
                "protocol": rep.protocol,
                "harness_va": format!("0x{:x}", rep.harness_va),
                "iterations_executed": rep.iterations_executed,
                "elapsed_ms": rep.elapsed_ms,
                "execs_per_sec": rep.execs_per_sec,
                "corpus_size": rep.corpus_size,
                "unique_edges": rep.unique_edges,
                "covered_blocks": rep.covered_blocks,
                "unique_crashes": rep.unique_crashes,
                "findings": findings_page,
            }))
        }
        "telecom_twin_replay" => {
            let cap = args
                .capture_path
                .as_deref()
                .or(args.other_path.as_deref())
                .ok_or("Supply `capture_path` for action='telecom_twin_replay'.")?;
            let entry_va = resolve_entry_va(&document.analysis, args.entry.as_deref())?;
            let buf_addr = args
                .buf_addr
                .as_deref()
                .map(parse_u64_hex_or_dec)
                .transpose()?;
            let max_pkts = args.max_packets.unwrap_or(64).clamp(1, 4096);
            let packets: Vec<TwinInputPacket> = extract_capture_payloads(Path::new(cap), max_pkts)?
                .into_iter()
                .map(|(packet_index, protocol, payload)| TwinInputPacket {
                    packet_index,
                    protocol,
                    payload,
                })
                .collect();
            let cfg = TwinReplayConfig {
                capture_path: cap.to_string(),
                entry_va,
                buf_addr: buf_addr.unwrap_or(0x2000_4000),
                ..Default::default()
            };
            let rep = run_virtual_telecom_twin(&document.analysis, &packets, &cfg)?;
            let outcomes_page = paginate(&rep.outcomes, offset, limit)?;
            Ok(json!({
                "architecture": rep.architecture,
                "capture_path": rep.capture_path,
                "hex_entry_va": rep.hex_entry_va,
                "stateful": rep.stateful,
                "packets_enqueued": rep.packets_enqueued,
                "packets_replayed": rep.packets_replayed,
                "total_covered_blocks": rep.total_covered_blocks,
                "unique_edges": rep.unique_edges,
                "crash_count": rep.crash_count,
                "outcomes": outcomes_page,
            }))
        }
        _ => Err(format!(
            "Unknown telecom firmware_extract action '{action}'."
        )),
    }
}
