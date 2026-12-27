#![forbid(unsafe_code)]

//! CLI & MCP handlers for IoT firmware unpacking, ESP32 inspection/diffing,
//! RTOS recovery, rootfs indexing, SSA dataflow QA, and protocol dissection.

use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeus_analysis::analysis::Analysis;
use zeus_analysis::document::Document;
use zeus_analysis::iot_correlate::correlate_protocol_to_firmware;
use zeus_analysis::iot_dataflow::{analyze_iot_dataflow, analyze_rootfs_dataflow};
use zeus_analysis::iot_rootfs::{RootfsQuery, index_rootfs_to_db, query_rootfs_db};
use zeus_analysis::rtos::recover_rtos_structures;
use zeus_core::arch::RawOptions;
use zeus_dynamic::ecu_fuzz::{FuzzConfig, FuzzInputDelivery, FuzzProtocol, fuzz_ecu_firmware};
use zeus_dynamic::mmio_model::FaultMonitorConfig;
use zeus_firmware::iot::{
    diff_esp32_ota_partitions, esp32_auto_image_to_layout, inspect_iot_firmware, parse_esp32_nvs,
    unpack_iot_firmware,
};
use zeus_firmware::iot_proto::{DissectOptions, dissect_capture_file, parse_matter_key_spec};

/// Compare two telecom captures packet-by-packet at the protocol level:
/// per-protocol count deltas plus Q.931/LAPD detail diffs for signaling
/// captures (the classic accept-vs-reject call comparison).
fn compare_telecom_capture_pair(
    a: &zeus_firmware::telecom::TelecomDissectReport,
    b: &zeus_firmware::telecom::TelecomDissectReport,
) -> Value {
    let mut protocols: Vec<Value> = Vec::new();
    let mut keys: Vec<&String> = a
        .protocol_counts
        .keys()
        .chain(b.protocol_counts.keys())
        .collect();
    keys.sort();
    keys.dedup();
    let mut shared = 0usize;
    for k in keys {
        let ca = a.protocol_counts.get(k).copied().unwrap_or(0);
        let cb = b.protocol_counts.get(k).copied().unwrap_or(0);
        if ca > 0 && cb > 0 {
            shared += 1;
        }
        protocols.push(json!({ "protocol": k, "first": ca, "second": cb }));
    }
    let q931_diff = |map_a: &std::collections::BTreeMap<String, usize>,
                     map_b: &std::collections::BTreeMap<String, usize>| {
        let mut ks: Vec<&String> = map_a.keys().chain(map_b.keys()).collect();
        ks.sort();
        ks.dedup();
        ks.into_iter()
            .map(|k| {
                json!({
                    "message": k,
                    "first": map_a.get(k).copied().unwrap_or(0),
                    "second": map_b.get(k).copied().unwrap_or(0),
                })
            })
            .collect::<Vec<Value>>()
    };
    json!({
        "mode": "capture-pair",
        "capture_path": a.capture_path,
        "other_path": b.capture_path,
        "first_packets": a.total_packets,
        "second_packets": b.total_packets,
        "protocol_counts_first": a.protocol_counts,
        "protocol_counts_second": b.protocol_counts,
        "protocols": protocols,
        "lapd_sapi_types_first": a.lapd_sapi_types,
        "lapd_sapi_types_second": b.lapd_sapi_types,
        "q931_message_types_first": a.q931_message_types,
        "q931_message_types_second": b.q931_message_types,
        "q931_diff": q931_diff(&a.q931_message_types, &b.q931_message_types),
        "match_count": shared,
    })
}

fn parse_zigbee_hex_key(hex: &str) -> Result<[u8; 16], String> {
    let clean = hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() != 32 {
        return Err("Zigbee key must be 32 hex characters (16 bytes).".into());
    }
    let mut key = [0u8; 16];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Invalid hex byte in --zigbee-key.")?;
    }
    Ok(key)
}

use crate::{CliOutput, parse_raw_flag};

pub(crate) fn paginate<T: Clone + serde::Serialize>(
    items: &[T],
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<Value, String> {
    let off = offset.unwrap_or(0);
    let lim = limit.unwrap_or(64);
    if !(1..=64).contains(&lim) {
        return Err("`limit` must satisfy 1 <= limit <= 64.".into());
    }
    let total = items.len();
    let slice: Vec<T> = items.iter().skip(off).take(lim).cloned().collect();
    let next_offset = if off + slice.len() < total {
        Some(off + slice.len())
    } else {
        None
    };
    Ok(json!({
        "total": total,
        "offset": off,
        "limit": lim,
        "next_offset": next_offset,
        "items": slice,
    }))
}

fn open_analysis_auto_esp32(path: &Path, raw: Option<RawOptions>) -> Result<Arc<Analysis>, String> {
    let bytes = zeus_core::ByteSource::open(path)
        .map_err(|e| format!("Could not open {}: {e}", path.display()))?;
    let hash = bytes
        .sha256()
        .map_err(|e| format!("Could not hash {}: {e}", path.display()))?;
    if raw.is_none()
        && bytes.first() == Some(&0xE9)
        && let Ok(layout) = esp32_auto_image_to_layout(&bytes)
    {
        return Ok(Arc::new(Analysis::with_source_and_hash(
            bytes,
            layout,
            hash,
            false,
            &mut |_| {},
        )));
    }
    let layout = zeus_formats::binary::parse(&bytes, None, raw)?;
    Ok(Arc::new(Analysis::with_source_and_hash(
        bytes,
        layout,
        hash,
        false,
        &mut |_| {},
    )))
}

pub(crate) fn run_iot_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args.next().and_then(|s| s.into_string().ok()).ok_or(
        "Supply an iot subcommand: inspect, unpack, esp32-diff, esp32-nvs, rtos, functions",
    )?;

    match sub.as_str() {
        "inspect" => {
            let mut input: Option<PathBuf> = None;
            let mut options = true;
            for arg in args {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--json" {
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply firmware path for `zeus iot inspect`.")?;
            let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let report = inspect_iot_firmware(&bytes);
            Ok(CliOutput::Json(
                serde_json::to_value(report).map_err(|e| e.to_string())?,
            ))
        }
        "unpack" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut max_bytes: usize = 128 * 1024 * 1024;
            let mut max_files: usize = 8192;
            let mut input: Option<PathBuf> = None;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--json" {
                } else if options && arg == "--out" {
                    out_dir = Some(PathBuf::from(args.next().ok_or("Missing --out DIR")?));
                } else if options && arg == "--max-bytes" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --max-bytes value")?;
                    max_bytes = s.parse().map_err(|_| "Invalid --max-bytes")?;
                } else if options && arg == "--max-files" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --max-files value")?;
                    max_files = s.parse().map_err(|_| "Invalid --max-files")?;
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply firmware path for `zeus iot unpack`.")?;
            let out = out_dir.ok_or("Supply --out DIR for `zeus iot unpack`.")?;
            let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let report = unpack_iot_firmware(&bytes, &out, max_files, max_bytes)?;
            Ok(CliOutput::Json(
                serde_json::to_value(report).map_err(|e| e.to_string())?,
            ))
        }
        "esp32-diff" => {
            let mut files = Vec::new();
            for arg in args {
                if arg == "--" {
                    continue;
                }
                files.push(PathBuf::from(arg));
            }
            if files.len() != 2 {
                return Err(
                    "Supply two ESP32 image paths: `zeus iot esp32-diff A.bin B.bin`.".into(),
                );
            }
            let a = fs::read(&files[0]).map_err(|e| format!("read {}: {e}", files[0].display()))?;
            let b = fs::read(&files[1]).map_err(|e| format!("read {}: {e}", files[1].display()))?;
            let diff = diff_esp32_ota_partitions(&a, &b)?;
            Ok(CliOutput::Json(
                serde_json::to_value(diff).map_err(|e| e.to_string())?,
            ))
        }
        "esp32-nvs" => {
            let mut input: Option<PathBuf> = None;
            for arg in args {
                if arg != "--" && input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply NVS partition or flash path.")?;
            let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let entries = parse_esp32_nvs(&bytes);
            Ok(CliOutput::Json(json!({
                "entry_count": entries.len(),
                "entries": entries,
            })))
        }
        "rtos" => {
            let mut raw: Option<RawOptions> = None;
            let mut input: Option<PathBuf> = None;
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
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply binary/firmware path for `zeus iot rtos`.")?;
            let analysis = open_analysis_auto_esp32(&path, raw)?;
            let rtos = recover_rtos_structures(&analysis);
            Ok(CliOutput::Json(json!({
                "architecture": analysis.layout.architecture.label(),
                "function_count": analysis.functions.len(),
                "rtos": rtos,
            })))
        }
        "functions" => {
            // Fast JSON summary of discovered functions (supports ESP32 .bin as well as ELF/Raw)
            let mut raw: Option<RawOptions> = None;
            let mut input: Option<PathBuf> = None;
            let mut limit: usize = 0;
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
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply N after --limit")?;
                    limit = s.parse().map_err(|_| "Invalid --limit")?;
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path = input.ok_or("Supply binary/firmware path for `zeus iot functions`.")?;
            let analysis = open_analysis_auto_esp32(&path, raw)?;
            let funcs: Vec<Value> = analysis
                .functions
                .iter()
                .take(if limit == 0 { usize::MAX } else { limit })
                .map(|f| {
                    json!({
                        "start": format!("0x{:x}", f.start),
                        "end": format!("0x{:x}", f.end),
                        "name": f.name,
                        "source": f.source,
                    })
                })
                .collect();
            Ok(CliOutput::Json(json!({
                "architecture": analysis.layout.architecture.label(),
                "instruction_count": analysis.instruction_count(),
                "function_count": analysis.functions.len(),
                "functions": funcs,
            })))
        }
        "rootfs-index" => {
            let mut db_path: Option<PathBuf> = None;
            let mut firmware_name: Option<String> = None;
            let mut rootfs: Option<PathBuf> = None;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--db" {
                    db_path = Some(PathBuf::from(args.next().ok_or("Missing --db PATH")?));
                } else if options && arg == "--firmware-name" {
                    firmware_name = Some(
                        args.next()
                            .and_then(|v| v.into_string().ok())
                            .ok_or("Missing --firmware-name VALUE")?,
                    );
                } else if rootfs.is_none() {
                    rootfs = Some(PathBuf::from(arg));
                }
            }
            let root = rootfs.ok_or("Supply rootfs directory path for `zeus iot rootfs-index`.")?;
            let db = db_path.ok_or("Supply --db OUT.zeusdb for `zeus iot rootfs-index`.")?;
            let summary = index_rootfs_to_db(&root, &db, firmware_name.as_deref())?;
            Ok(CliOutput::Json(
                serde_json::to_value(summary).map_err(|e| e.to_string())?,
            ))
        }
        "rootfs-query" => {
            let mut db_path: Option<PathBuf> = None;
            let mut q = RootfsQuery {
                kind: "summary".into(),
                ..Default::default()
            };
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--kind" {
                    q.kind = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --kind VALUE")?;
                } else if options && arg == "--search" {
                    q.search = Some(
                        args.next()
                            .and_then(|v| v.into_string().ok())
                            .ok_or("Missing --search VALUE")?,
                    );
                } else if options && arg == "--filter" {
                    q.filter = Some(
                        args.next()
                            .and_then(|v| v.into_string().ok())
                            .ok_or("Missing --filter VALUE")?,
                    );
                } else if options && arg == "--offset" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --offset N")?;
                    q.offset = Some(s.parse().map_err(|_| "Invalid --offset")?);
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --limit N")?;
                    q.limit = Some(s.parse().map_err(|_| "Invalid --limit")?);
                } else if db_path.is_none() {
                    db_path = Some(PathBuf::from(arg));
                }
            }
            let db = db_path.ok_or("Supply DB.zeusdb path for `zeus iot rootfs-query`.")?;
            let out = query_rootfs_db(&db, &q)?;
            Ok(CliOutput::Json(out))
        }
        "dataflow" => {
            let mut input: Option<PathBuf> = None;
            let mut max_binaries: usize = 128;
            let mut offset: Option<usize> = None;
            let mut limit: Option<usize> = None;
            let mut raw: Option<RawOptions> = None;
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
                } else if options && arg == "--max-binaries" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --max-binaries N")?;
                    max_binaries = s.parse().map_err(|_| "Invalid --max-binaries")?;
                } else if options && arg == "--offset" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --offset N")?;
                    offset = Some(s.parse().map_err(|_| "Invalid --offset")?);
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --limit N")?;
                    limit = Some(s.parse().map_err(|_| "Invalid --limit")?);
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let path =
                input.ok_or("Supply ELF binary or rootfs directory for `zeus iot dataflow`.")?;
            if path.is_dir() {
                let rep = analyze_rootfs_dataflow(&path, max_binaries)?;
                let paged = paginate(&rep.findings, offset, limit)?;
                let cross_paged = paginate(&rep.cross_binary_flows, offset, limit)?;
                Ok(CliOutput::Json(json!({
                    "rootfs_path": rep.rootfs_path,
                    "binaries_analyzed": rep.binaries_analyzed,
                    "binaries_with_findings": rep.binaries_with_findings,
                    "total_findings": rep.total_findings,
                    "cross_binary_flow_count": rep.cross_binary_flows.len(),
                    "cross_binary_flows": cross_paged,
                    "findings": paged,
                })))
            } else {
                let analysis = open_analysis_auto_esp32(&path, raw)?;
                let rep = analyze_iot_dataflow(&analysis, &path.display().to_string());
                let paged = paginate(&rep.findings, offset, limit)?;
                Ok(CliOutput::Json(json!({
                    "binary_path": rep.binary_path,
                    "architecture": rep.architecture,
                    "functions_scanned": rep.functions_scanned,
                    "candidate_functions_lifted": rep.candidate_functions_lifted,
                    "finding_count": rep.finding_count,
                    "findings": paged,
                })))
            }
        }
        "proto-dissect" => {
            let mut input: Option<PathBuf> = None;
            let mut keylog_path: Option<PathBuf> = None;
            let mut zigbee_keys: Vec<([u8; 16], String)> = Vec::new();
            let mut matter_keys: Vec<[u8; 16]> = Vec::new();
            let mut matter_keyfile: Option<PathBuf> = None;
            let mut offset: Option<usize> = None;
            let mut limit: Option<usize> = None;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--keylog" {
                    keylog_path = Some(PathBuf::from(args.next().ok_or("Missing --keylog PATH")?));
                } else if options && arg == "--zigbee-key" {
                    let k = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --zigbee-key HEX")?;
                    zigbee_keys.push((parse_zigbee_hex_key(&k)?, "user".into()));
                } else if options && arg == "--matter-key" {
                    let k = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --matter-key HEX")?;
                    for mk in parse_matter_key_spec(&k)? {
                        if !matter_keys.contains(&mk) {
                            matter_keys.push(mk);
                        }
                    }
                } else if options && arg == "--matter-keyfile" {
                    matter_keyfile = Some(PathBuf::from(
                        args.next().ok_or("Missing --matter-keyfile PATH")?,
                    ));
                } else if options && arg == "--offset" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --offset N")?;
                    offset = Some(s.parse().map_err(|_| "Invalid --offset")?);
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --limit N")?;
                    limit = Some(s.parse().map_err(|_| "Invalid --limit")?);
                } else if input.is_none() {
                    input = Some(PathBuf::from(arg));
                }
            }
            let cap_path = input.ok_or("Supply capture path for `zeus iot proto-dissect`.")?;
            let rep = dissect_capture_file(
                &cap_path,
                &DissectOptions {
                    keylog_path,
                    zigbee_keys,
                    matter_keys,
                    matter_keyfile,
                    max_sample_packets: 64,
                },
            )?;
            let samples_page = paginate(&rep.sample_packets, offset, limit)?;
            let findings_page = paginate(&rep.compliance_findings, offset, limit)?;
            Ok(CliOutput::Json(json!({
                "capture_path": rep.capture_path,
                "format": rep.format,
                "gzip_compressed": rep.gzip_compressed,
                "link_types": rep.link_types,
                "total_packets": rep.total_packets,
                "protocol_counts": rep.protocol_counts,
                "ble": rep.ble,
                "zigbee_thread": rep.zigbee_thread,
                "iot_industrial": rep.iot_industrial,
                "compliance_finding_count": rep.compliance_finding_count,
                "compliance_findings": findings_page,
                "sample_packets": samples_page,
            })))
        }
        "proto-correlate" => {
            let mut cap_input: Option<PathBuf> = None;
            let mut fw_path: Option<PathBuf> = None;
            let mut raw: Option<RawOptions> = None;
            let mut keylog_path: Option<PathBuf> = None;
            let mut zigbee_keys: Vec<([u8; 16], String)> = Vec::new();
            let mut matter_keys: Vec<[u8; 16]> = Vec::new();
            let mut matter_keyfile: Option<PathBuf> = None;
            let mut offset: Option<usize> = None;
            let mut limit: Option<usize> = None;
            let mut options = true;
            while let Some(arg) = args.next() {
                if options && arg == "--" {
                    options = false;
                } else if options && arg == "--firmware" {
                    fw_path = Some(PathBuf::from(args.next().ok_or("Missing --firmware PATH")?));
                } else if options && arg == "--raw" {
                    let spec = args
                        .next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw")?;
                    raw = Some(parse_raw_flag(&spec)?);
                } else if options && arg == "--keylog" {
                    keylog_path = Some(PathBuf::from(args.next().ok_or("Missing --keylog PATH")?));
                } else if options && arg == "--zigbee-key" {
                    let k = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --zigbee-key HEX")?;
                    zigbee_keys.push((parse_zigbee_hex_key(&k)?, "user".into()));
                } else if options && arg == "--matter-key" {
                    let k = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --matter-key HEX")?;
                    for mk in parse_matter_key_spec(&k)? {
                        if !matter_keys.contains(&mk) {
                            matter_keys.push(mk);
                        }
                    }
                } else if options && arg == "--matter-keyfile" {
                    matter_keyfile = Some(PathBuf::from(
                        args.next().ok_or("Missing --matter-keyfile PATH")?,
                    ));
                } else if options && arg == "--offset" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --offset N")?;
                    offset = Some(s.parse().map_err(|_| "Invalid --offset")?);
                } else if options && arg == "--limit" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --limit N")?;
                    limit = Some(s.parse().map_err(|_| "Invalid --limit")?);
                } else if cap_input.is_none() {
                    cap_input = Some(PathBuf::from(arg));
                }
            }
            let cap_path =
                cap_input.ok_or("Supply capture path for `zeus iot proto-correlate`.")?;
            let fw = fw_path.ok_or("Supply --firmware PATH for `zeus iot proto-correlate`.")?;
            let cap = dissect_capture_file(
                &cap_path,
                &DissectOptions {
                    keylog_path,
                    zigbee_keys,
                    matter_keys,
                    matter_keyfile,
                    max_sample_packets: 64,
                },
            )?;
            let analysis = open_analysis_auto_esp32(&fw, raw)?;
            let corr = correlate_protocol_to_firmware(&cap, &analysis);
            let matches_page = paginate(&corr.matches, offset, limit)?;
            Ok(CliOutput::Json(json!({
                "capture_path": corr.capture_path,
                "firmware_arch": corr.firmware_arch,
                "indicators_extracted": corr.indicators_extracted,
                "match_count": corr.match_count,
                "matches": matches_page,
            })))
        }
        "proto-parity" => {
            let mut fw_path: Option<PathBuf> = None;
            let mut raw: Option<RawOptions> = None;
            let mut iters: usize = 300;
            let mut max_closure: Option<usize> = Some(256);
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
                } else if options && arg == "--iters" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --iters N")?;
                    iters = s.parse().map_err(|_| "Invalid --iters")?;
                } else if options && arg == "--max-closure" {
                    let s = args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Missing --max-closure N")?;
                    max_closure = Some(s.parse().map_err(|_| "Invalid --max-closure")?);
                } else if fw_path.is_none() {
                    fw_path = Some(PathBuf::from(arg));
                }
            }
            let fw = fw_path.ok_or("Supply firmware path for `zeus iot proto-parity`.")?;
            let analysis = open_analysis_auto_esp32(&fw, raw)?;
            let cfg = FuzzConfig {
                protocol: FuzzProtocol::Raw,
                delivery: FuzzInputDelivery::MmioStream,
                iterations: iters.clamp(10, 50_000),
                max_steps_per_iter: 12_000,
                max_call_depth: 16,
                fault_monitor: FaultMonitorConfig::default(),
                minimize_crashes: false,
                ttd_backslice_crashes: false,
                ..Default::default()
            };
            let fast = crate::ecu_rehost::run_compiled_fast_rehost(&analysis, &cfg, max_closure)?;
            let mut zir_cfg = cfg.clone();
            zir_cfg.iterations = iters.min(64);
            let zir = fuzz_ecu_firmware(&analysis, &zir_cfg)?;
            Ok(CliOutput::Json(json!({
                "firmware": fw.display().to_string(),
                "architecture": analysis.layout.architecture.label(),
                "backend": "fast_c11",
                "fast_c11": {
                    "iterations": fast.iterations_executed,
                    "covered_blocks": fast.covered_blocks,
                    "unique_edges": fast.unique_edges,
                    "elapsed_ms": fast.elapsed_ms,
                    "execs_per_sec": fast.execs_per_sec,
                    "unique_crashes": fast.unique_crashes,
                },
                "zir_baseline": {
                    "iterations": zir.iterations_executed,
                    "covered_blocks": zir.covered_blocks,
                    "unique_edges": zir.unique_edges,
                    "elapsed_ms": zir.elapsed_ms,
                },
                "coverage_parity_ok": fast.covered_blocks >= zir.covered_blocks,
            })))
        }
        other => Err(format!(
            "Unknown `zeus iot` subcommand '{other}'. Expected inspect, unpack, esp32-diff, esp32-nvs, rtos, functions, rootfs-index, rootfs-query, dataflow, proto-dissect, proto-correlate, proto-parity."
        )),
    }
}

pub(crate) fn run_iot_firmware_extract_action(
    document: &Document,
    action: &str,
    args: &crate::suite_tools::FirmwareExtractArgs,
) -> Result<Value, String> {
    let other_path = args.other_path.as_deref();
    let offset = args.offset;
    let limit = args.limit;
    match action {
        "iot_inspect" => {
            let report = inspect_iot_firmware(&document.analysis.bytes);
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "iot_rtos" => {
            let report = recover_rtos_structures(&document.analysis);
            Ok(json!({
                "detected_rtos": report.detected_rtos,
                "confidence": report.confidence,
                "tasks": paginate(&report.tasks, offset, limit)?,
                "queues": paginate(&report.queues, offset, limit)?,
                "timers": paginate(&report.timers, offset, limit)?,
                "shell_commands": paginate(&report.shell_commands, offset, limit)?,
            }))
        }
        "esp32_nvs" => {
            let entries = parse_esp32_nvs(&document.analysis.bytes);
            paginate(&entries, offset, limit)
        }
        "esp32_diff" => {
            let other = other_path.ok_or("Supply `other_path` for action='esp32_diff'.")?;
            let other_bytes = fs::read(other).map_err(|e| format!("read {other}: {e}"))?;
            let diff = diff_esp32_ota_partitions(&document.analysis.bytes, &other_bytes)?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "rootfs_index" => {
            let root = Path::new(
                other_path
                    .ok_or("Supply `other_path` (rootfs directory) for action='rootfs_index'.")?,
            );
            let db = Path::new(
                args.db_path
                    .as_deref()
                    .ok_or("Supply `db_path` for action='rootfs_index'.")?,
            );
            let summary = index_rootfs_to_db(root, db, args.firmware_name.as_deref())?;
            serde_json::to_value(summary).map_err(|e| e.to_string())
        }
        "rootfs_query" => {
            let db = Path::new(
                args.db_path
                    .as_deref()
                    .or(other_path)
                    .ok_or("Supply `db_path` for action='rootfs_query'.")?,
            );
            let q = RootfsQuery {
                kind: args.query_kind.clone().unwrap_or_else(|| "summary".into()),
                search: args.search.clone(),
                filter: args.filter.clone(),
                offset,
                limit,
            };
            query_rootfs_db(db, &q)
        }
        "iot_dataflow" => {
            if let Some(p) = other_path
                && Path::new(p).is_dir()
            {
                let rep = analyze_rootfs_dataflow(Path::new(p), args.max_binaries.unwrap_or(128))?;
                let paged = paginate(&rep.findings, offset, limit)?;
                let cross_paged = paginate(&rep.cross_binary_flows, offset, limit)?;
                return Ok(json!({
                    "rootfs_path": rep.rootfs_path,
                    "binaries_analyzed": rep.binaries_analyzed,
                    "binaries_with_findings": rep.binaries_with_findings,
                    "total_findings": rep.total_findings,
                    "cross_binary_flow_count": rep.cross_binary_flows.len(),
                    "cross_binary_flows": cross_paged,
                    "findings": paged,
                }));
            }
            let rep = analyze_iot_dataflow(&document.analysis, &document.title);
            let paged = paginate(&rep.findings, offset, limit)?;
            Ok(json!({
                "binary_path": rep.binary_path,
                "architecture": rep.architecture,
                "functions_scanned": rep.functions_scanned,
                "candidate_functions_lifted": rep.candidate_functions_lifted,
                "finding_count": rep.finding_count,
                "findings": paged,
            }))
        }
        "proto_dissect" => {
            let cap = Path::new(
                args.capture_path
                    .as_deref()
                    .or(other_path)
                    .ok_or("Supply `capture_path` for action='proto_dissect'.")?,
            );
            let zigbee_keys = match args.zigbee_key.as_deref() {
                Some(k) => vec![(parse_zigbee_hex_key(k)?, "user".into())],
                None => Vec::new(),
            };
            let matter_keys = match args.matter_key.as_deref() {
                Some(k) => parse_matter_key_spec(k)?,
                None => Vec::new(),
            };
            let rep = dissect_capture_file(
                cap,
                &DissectOptions {
                    keylog_path: args.keylog_path.as_deref().map(PathBuf::from),
                    zigbee_keys,
                    matter_keys,
                    matter_keyfile: args.matter_keyfile.as_deref().map(PathBuf::from),
                    max_sample_packets: 64,
                },
            )?;
            let samples_page = paginate(&rep.sample_packets, offset, limit)?;
            let findings_page = paginate(&rep.compliance_findings, offset, limit)?;
            Ok(json!({
                "capture_path": rep.capture_path,
                "format": rep.format,
                "total_packets": rep.total_packets,
                "protocol_counts": rep.protocol_counts,
                "ble": rep.ble,
                "zigbee_thread": rep.zigbee_thread,
                "iot_industrial": rep.iot_industrial,
                "compliance_finding_count": rep.compliance_finding_count,
                "compliance_findings": findings_page,
                "sample_packets": samples_page,
            }))
        }
        "proto_correlate" => {
            let cap = Path::new(
                args.capture_path
                    .as_deref()
                    .or(other_path)
                    .ok_or("Supply `capture_path` for action='proto_correlate'.")?,
            );
            let zigbee_keys = match args.zigbee_key.as_deref() {
                Some(k) => vec![(parse_zigbee_hex_key(k)?, "user".into())],
                None => Vec::new(),
            };
            let matter_keys = match args.matter_key.as_deref() {
                Some(k) => parse_matter_key_spec(k)?,
                None => Vec::new(),
            };
            let opts = || DissectOptions {
                keylog_path: args.keylog_path.as_deref().map(PathBuf::from),
                zigbee_keys: zigbee_keys.clone(),
                matter_keys: matter_keys.clone(),
                matter_keyfile: args.matter_keyfile.as_deref().map(PathBuf::from),
                max_sample_packets: 64,
            };
            // Two-capture mode: compare the captures directly (e.g. an
            // accept vs reject GSM call pair) instead of silently
            // correlating one capture against the placeholder document.
            if let Some(other) = other_path {
                let a = zeus_firmware::telecom::dissect_telecom_capture(cap)?;
                let b = zeus_firmware::telecom::dissect_telecom_capture(Path::new(other))?;
                return Ok(compare_telecom_capture_pair(&a, &b));
            }
            let report = dissect_capture_file(cap, &opts())?;
            let corr = correlate_protocol_to_firmware(&report, &document.analysis);
            let matches_page = paginate(&corr.matches, offset, limit)?;
            Ok(json!({
                "capture_path": corr.capture_path,
                "firmware_arch": corr.firmware_arch,
                "indicators_extracted": corr.indicators_extracted,
                "match_count": corr.match_count,
                "matches": matches_page,
            }))
        }
        "baseband_inspect"
        | "telecom_dissect"
        | "telecom_audit"
        | "telecom_fuzz"
        | "telecom_twin_replay" => {
            crate::telecom_tools::run_telecom_firmware_extract_action(document, action, args)
        }
        "tee_inspect" | "tee_audit" | "javacard_audit" | "apdu_audit" => {
            crate::tee_tools::run_tee_firmware_extract_action(document, action, args)
        }
        other => Err(format!(
            "Unknown zeus_firmware_extract action '{other}'. Expected extract, iot_inspect, iot_rtos, esp32_nvs, esp32_diff, rootfs_index, rootfs_query, iot_dataflow, proto_dissect, proto_correlate, baseband_inspect, telecom_dissect, telecom_audit, telecom_fuzz, telecom_twin_replay, tee_inspect, tee_audit, javacard_audit, apdu_audit."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_args(items: &[&str]) -> impl Iterator<Item = OsString> {
        items
            .iter()
            .map(|s| OsString::from(*s))
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn iot_inspect_and_unpack_accept_json_flag_and_respect_double_dash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fw = dir.path().join("fw.bin");
        fs::write(&fw, [0u8; 64]).expect("write fw");
        let fw_s = fw.to_str().expect("utf8 path");
        let out_dir = dir.path().join("out");
        let out_s = out_dir.to_str().expect("utf8 out");

        let res1 = run_iot_cli(cli_args(&["inspect", "--json", fw_s]));
        assert!(matches!(res1, Ok(CliOutput::Json(_))));

        let res2 = run_iot_cli(cli_args(&["inspect", fw_s, "--json"]));
        assert!(matches!(res2, Ok(CliOutput::Json(_))));

        let res3 = run_iot_cli(cli_args(&["unpack", "--json", fw_s, "--out", out_s]));
        assert!(matches!(res3, Ok(CliOutput::Json(_))));

        // `--` terminates option parsing, so `--json` is treated as a file path.
        let res4 = run_iot_cli(cli_args(&["inspect", "--", "--json"]));
        let err = match res4 {
            Err(e) => e,
            Ok(_) => panic!("expected read error for literal '--json' filename"),
        };
        assert!(err.contains("--json"), "{err}");
    }
}
