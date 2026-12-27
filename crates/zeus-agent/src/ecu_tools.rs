#![forbid(unsafe_code)]

use crate::evidence;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};
use zeus_analysis::{
    Analysis, Document,
    aaos::{AaosReport, AaosSummary, analyze_vhal_binary, inspect_aaos_image},
    ecu::{
        AutosarReport, CalibrationReport, EcuTriageReport, MapAnnotation, RecoveredSecOcKey,
        analyze_adaptive_autosar, audit_hsm_analysis, audit_hsm_workspace, bind_arxml_to_autosar,
        correlate_calibration_capture, correlate_com_with_dbc, correlate_p6_bus_security,
        discover_calibration_maps_with_helpers, ecu_mmio_map, extract_secoc_key_candidates,
        migrate_a2l, recover_autosar_tables, recover_mmio_references, recover_sda_and_xrefs,
        run_ecu_triage_with_helpers, scan_ecu_security_markers,
    },
    ecu_workspace::assemble_flash_project,
    qnx::{QnxReport, analyze_qnx_binary, analyze_qnx_image},
    sdv::{build_sdv_graph_with_bus, load_sdv_graph_from_project, save_sdv_graph_to_project},
    workspace::Workspace,
};
use zeus_core::arch::{Architecture, Endian};
use zeus_core::mmio::{MmioScript, MmioState, MmioWrite};
use zeus_decompiler::{
    DifferentialVector, ExportCOptions, ExportMemory, export_compilable_c_project,
};
use zeus_dynamic::emu::{
    EmuStopReason, emulate_analysis_function_with_modules, emulate_analysis_with_hooks,
};
use zeus_firmware::android_images::{
    IviManifest, OtaPayload, SuperImage, inspect_avb, inspect_ivi,
};
use zeus_firmware::automotive::{
    A2lDatabase, AdaptiveManifest, ArxmlBswExtract, BusCapture, BusDatabase, BusSecurityOptions,
    CalibrationCanIds, CalibrationCaptureOptions, CanopenDictionary, DiagDatabase, FibexDatabase,
    LinDatabase, Mdf4File, SecOcStreamSpec, SslKeyLog, StreamingBusAuditReport,
    analyze_unknown_frames, analyze_unknown_frames_with_databases, audit_capture_file,
    decode_canopen, decode_hex_16, decode_j1939, diff_captures, enrich_can_frames,
    enrich_lin_frames, parse_a2l, parse_adaptive_manifest_json, parse_arxml, parse_arxml_bsw,
    parse_capture_p6, parse_capture_with_options, parse_cdd_xml, parse_dbc, parse_eds, parse_fibex,
    parse_ldf_bytes, parse_odx_xml, parse_pdx_zip, synthesize_typed_a2l,
};
use zeus_firmware::{SvdMap, parse_cmsis_svd};
use zeus_formats::ecu_flash::{
    FlashInspectionReport, inspect_flash_container, inspect_layout_flash,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyVector {
    #[serde(default)]
    pub input_regs: BTreeMap<String, Value>,
    #[serde(default)]
    pub expected_reg: Option<String>,
    pub expected_value: Value,
    #[serde(default)]
    pub initial_memory: Vec<ExportMemory>,
    #[serde(default)]
    pub expected_memory: Vec<ExportMemory>,
    #[serde(default)]
    pub expected_registers: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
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
    pub ldf_path: Option<String>,
    pub eds_path: Option<String>,
    pub group: Option<usize>,
    pub channel: Option<String>,
    #[serde(default)]
    pub odx_path: Option<String>,
    #[serde(default)]
    pub a2l_path: Option<String>,
    #[serde(default)]
    pub autosar_types: bool,
    #[serde(default)]
    pub export_a2l_path: Option<String>,
    #[serde(default)]
    pub target_binary_path: Option<String>,
    #[serde(default)]
    pub vectors: Vec<VerifyVector>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    pub view: Option<String>,
    #[serde(default)]
    pub interp_helpers: Vec<Value>,
    #[serde(default)]
    pub apply_annotations: bool,
    pub revision: Option<u64>,
    pub xcp_can_ids: Option<[Value; 2]>,
    pub ccp_can_ids: Option<[Value; 2]>,
    pub can_channel: Option<u8>,
    pub ccp_byte_order: Option<String>,
    pub svd_path: Option<String>,
    #[serde(default)]
    pub mmio_reads: BTreeMap<u64, Vec<u64>>,
    #[serde(default)]
    pub mmio_write_addresses: BTreeSet<u64>,
    #[serde(default)]
    pub read_returns_last_write: BTreeMap<u64, u64>,
    pub expected_mmio_writes: Option<Vec<MmioWrite>>,
    #[serde(default)]
    pub harness_vectors: Vec<DifferentialVector>,
    pub output_path: Option<String>,
    #[serde(default)]
    pub image_path: Option<String>,
    #[serde(default)]
    pub project_path: Option<String>,
    #[serde(default)]
    pub cow_path: Option<String>,
    #[serde(default)]
    pub partition: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub qnx_image_path: Option<String>,
    #[serde(default)]
    pub aaos_image_path: Option<String>,
    #[serde(default)]
    pub adaptive_binary_path: Option<String>,
    #[serde(default)]
    pub save_project_path: Option<String>,
    #[serde(default)]
    pub keylog_path: Option<String>,
    #[serde(default)]
    pub secoc_keys: Option<String>,
    #[serde(default)]
    pub fibex_path: Option<String>,
    #[serde(default)]
    pub ecu_binary_path: Option<String>,
    #[serde(default)]
    pub hil_config_path: Option<String>,
    #[serde(default)]
    pub hil_script_path: Option<String>,
    #[serde(default)]
    pub hil_endpoint: Option<String>,
    #[serde(default)]
    pub hil_duration_ms: Option<u64>,
    #[serde(default)]
    pub hil_iterations: Option<usize>,
    #[serde(default)]
    pub allow_live_tx: bool,
    #[serde(default)]
    pub pcapng_out_path: Option<String>,
    #[serde(default)]
    pub xcp_addr: Option<Value>,
    #[serde(default)]
    pub xcp_len: Option<usize>,
    #[serde(default)]
    pub xcp_write_hex: Option<String>,
    #[serde(default)]
    pub handler_va: Option<Value>,
    #[serde(default)]
    pub uds_handler_va: Option<Value>,
    #[serde(default)]
    pub fault_rules_json: Option<String>,
    #[serde(default)]
    pub signal_overrides_json: Option<String>,
    #[serde(default)]
    pub safety_policy_json: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub iterations: Option<usize>,
    #[serde(default)]
    pub models_path: Option<String>,
    #[serde(default)]
    pub stop_pcs: Option<String>,
    #[serde(default)]
    pub irq_vectors: Option<String>,
    #[serde(default)]
    pub buf_addr: Option<Value>,
    #[serde(default)]
    pub ptr_reg: Option<String>,
    #[serde(default)]
    pub len_reg: Option<String>,
    #[serde(default)]
    pub packet_sequence: bool,
    #[serde(default)]
    pub verify_vectors: Option<Value>,
    #[serde(default)]
    pub native_fuzz_iters: Option<usize>,
    #[serde(default)]
    pub max_closure: Option<usize>,
    #[serde(default)]
    pub fuzz_seed: Option<u64>,
    #[serde(default)]
    pub vehicle_manifest_path: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub replay_report_path: Option<String>,
    #[serde(default)]
    pub bundle_path: Option<String>,
    #[serde(default)]
    pub signer_id: Option<String>,
    #[serde(default)]
    pub signing_passphrase: Option<String>,
    #[serde(default)]
    pub expected_pubkey_hex: Option<String>,
    #[serde(default)]
    pub mdf4_path: Option<String>,
    #[serde(default)]
    pub fast_rehost: bool,
    #[serde(default)]
    pub fast_compile: bool,
}

impl EcuArgs {
    fn mmio_script(&self) -> MmioScript {
        let mut script = MmioScript {
            mmio_reads: self.mmio_reads.clone(),
            read_returns_last_write: self.read_returns_last_write.clone(),
            mmio_write_addresses: self.mmio_write_addresses.clone(),
        };
        script.mmio_write_addresses.extend(
            self.expected_mmio_writes
                .iter()
                .flatten()
                .map(|entry| entry.address),
        );
        script
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EcuSocArgs {
    pub action: String,
    pub manifest_path: Option<String>,
    pub project_path: Option<String>,
    pub core: Option<String>,
    pub view: Option<String>,
    pub block: Option<u16>,
    pub enabled: Option<bool>,
    pub revision: Option<u64>,
    pub address: Option<Value>,
    pub length: Option<usize>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub image_path: Option<String>,
    pub base_path: Option<String>,
    pub output_path: Option<String>,
    pub partition: Option<String>,
    pub slot: Option<u32>,
    pub trusted_key_sha256: Option<String>,
}

pub(crate) fn is_soc_action(action: &str) -> bool {
    standalone_soc_action(action) || matches!(action, "ovc_overlay" | "soc_ipc_graph")
}

pub(crate) fn standalone_soc_action(action: &str) -> bool {
    matches!(
        action,
        "assemble_flash"
            | "android_ota"
            | "android_super"
            | "android_avb"
            | "ivi_services"
            | "ipcf_snapshot"
    )
}

pub(crate) fn page_items<T: Serialize>(items: &[T], off: usize, limit: usize) -> Value {
    let start = off.min(items.len());
    let end = start.saturating_add(limit).min(items.len());
    json!({
        "items": &items[start..end],
        "total": items.len(),
        "next_offset": (end < items.len()).then_some(end),
    })
}

fn run_android_tool(args: &EcuSocArgs, off: usize, limit: usize) -> Result<Value, String> {
    if args.action == "ivi_services" {
        let path = Path::new(
            args.manifest_path
                .as_deref()
                .ok_or("Supply manifest_path.")?,
        );
        if path.metadata().map_err(|e| e.to_string())?.len() > 1024 * 1024 {
            return Err("Infotainment manifest exceeds 1 MiB.".into());
        }
        let source = zeus_core::read_bounded_file(path)?;
        let manifest: IviManifest = serde_json::from_slice(&source).map_err(|e| e.to_string())?;
        let directory = path.parent().unwrap_or(Path::new("."));
        let report = inspect_ivi(&manifest, directory)?;
        return match args.view.as_deref().unwrap_or("services") {
            "services" => Ok(page_items(&report.services, off, limit)),
            "observations" => Ok(page_items(&report.observations, off, limit)),
            "clients" => Ok(page_items(
                &crate::ivi_clients::find(&manifest, &report, directory)?,
                off,
                limit,
            )),
            _ => Err("Use services, clients, or observations for view.".into()),
        };
    }
    let path = Path::new(args.image_path.as_deref().ok_or("Supply image_path.")?);
    let output = args.output_path.as_deref().map(Path::new);
    match args.action.as_str() {
        "android_ota" => {
            let mut ota = OtaPayload::open(path)?;
            if let Some(output) = output {
                let name = args
                    .partition
                    .as_deref()
                    .ok_or("Supply partition for reconstruction.")?;
                let base = args.base_path.as_deref().map(Path::new);
                let result = ota.reconstruct(name, base, output)?;
                return serde_json::to_value(result).map_err(|e| e.to_string());
            }
            match args.view.as_deref().unwrap_or("partitions") {
                "extents" => {
                    let name = args
                        .partition
                        .as_deref()
                        .ok_or("Supply partition for OTA extent inspection.")?;
                    return Ok(page_items(&ota.extents(name)?, off, limit));
                }
                "partitions" => {}
                _ => return Err("Use partitions or extents for view.".into()),
            }
            let report = ota.report();
            Ok(json!({
                "payload_size": report.payload_size,
                "major_version": report.major_version,
                "minor_version": report.minor_version,
                "block_size": report.block_size,
                "data_offset": report.data_offset,
                "metadata_signature_present": report.metadata_signature_present,
                "payload_signature_present": report.payload_signature_present,
                "signature_verified": report.signature_verified,
                "partitions": page_items(&report.partitions, off, limit)
            }))
        }
        "android_super" => {
            let mut image = SuperImage::open(path, args.slot)?;
            if let Some(output) = output {
                let name = args
                    .partition
                    .as_deref()
                    .ok_or("Supply partition for extraction.")?;
                return serde_json::to_value(image.extract(name, output)?)
                    .map_err(|e| e.to_string());
            }
            let report = &image.report;
            let data = match args.view.as_deref().unwrap_or("partitions") {
                "partitions" => {
                    let rows: Vec<_> = report.partitions.iter().map(|p| json!({
                        "name": p.name, "metadata_name": p.metadata_name, "group": p.group,
                        "attributes": p.attributes, "size": p.logical_size, "extent_count": p.extents.len()
                    })).collect();
                    page_items(&rows, off, limit)
                }
                "extents" => {
                    let name = args
                        .partition
                        .as_deref()
                        .ok_or("Supply partition for extent inspection.")?;
                    let part = report
                        .partitions
                        .iter()
                        .find(|part| part.name == name)
                        .ok_or("Unknown logical partition.")?;
                    page_items(&part.extents, off, limit)
                }
                _ => return Err("Use partitions or extents for view.".into()),
            };
            Ok(json!({
                "metadata_slot": report.metadata_slot,
                "slot_count": report.slot_count,
                "metadata_copy": report.metadata_copy,
                "metadata_offset": report.metadata_offset,
                "logical_block_size": report.logical_block_size,
                "sparse": report.sparse,
                "logical_image_size": report.logical_image_size,
                "page": data
            }))
        }
        "android_avb" => {
            if output.is_some() {
                return Err("AVB inspection accepts no output_path.".into());
            }
            let mut report = inspect_avb(path, args.trusted_key_sha256.as_deref())?;
            let partition_hash = args
                .partition
                .as_deref()
                .map(|name| {
                    report.verify_partition_hash(
                        name,
                        args.base_path.as_deref().map(Path::new).unwrap_or(path),
                    )
                })
                .transpose()?;
            let page = page_items(&std::mem::take(&mut report.descriptors), off, limit);
            let mut value = serde_json::to_value(report).map_err(|e| e.to_string())?;
            value["descriptors"] = page;
            value["partition_hash"] = json!(partition_hash);
            Ok(value)
        }
        _ => Err("Unknown Android ECU action.".into()),
    }
}

fn run_ipcf_tool(args: &EcuSocArgs, off: usize, limit: usize) -> Result<Value, String> {
    let path = Path::new(
        args.manifest_path
            .as_deref()
            .ok_or("Supply manifest_path.")?,
    );
    if path.metadata().map_err(|e| e.to_string())?.len() > 1024 * 1024 {
        return Err("IPCF manifest exceeds 1 MiB.".into());
    }
    let source = zeus_core::read_bounded_file(path)?;
    let spec = serde_json::from_slice(&source).map_err(|e| e.to_string())?;
    let report = crate::ipcf::inspect(spec, path.parent().unwrap_or(Path::new(".")), off, limit)?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

pub(crate) fn run_ecu_soc_tool(
    workspace: Option<&mut Workspace>,
    args: EcuSocArgs,
) -> Result<Value, String> {
    let (off, limit) = page_bounds(args.offset, args.limit)?;
    if args.action == "ipcf_snapshot" {
        return run_ipcf_tool(&args, off, limit);
    }
    if matches!(
        args.action.as_str(),
        "android_ota" | "android_super" | "android_avb" | "ivi_services"
    ) {
        return run_android_tool(&args, off, limit);
    }
    if args.action == "assemble_flash" {
        let manifest = args
            .manifest_path
            .as_deref()
            .ok_or("Supply manifest_path.")?;
        let project = args
            .project_path
            .as_deref()
            .ok_or("Supply project_path for a new .zeusdb.")?;
        let report = assemble_flash_project(Path::new(manifest), Path::new(project))?;
        return Ok(json!({
            "project": report.project,
            "cores": page_items(&report.cores, off, limit),
            "diagnostics": page_items(&report.diagnostics, off, limit),
            "source_count": report.source_count
        }));
    }
    let ws = workspace.ok_or("Open an assembled ECU .zeusdb project first.")?;
    if args.action == "soc_ipc_graph" {
        let graph = ws
            .ecu_ipc_graph()
            .ok_or("Open an assembled ECU .zeusdb project first.")?;
        let view = args.view.as_deref().unwrap_or("edges");
        let core_id = args
            .core
            .as_deref()
            .map(|name| ws.ecu_core(Some(name)).map(|i| i.meta.id))
            .transpose()?;
        let selected = |id: u32| core_id.is_none_or(|core| core == id);
        let live = |id: u32| ws.image(id).is_some();
        let mut page = match view {
            "edges" => page_items(
                &graph
                    .edges
                    .iter()
                    .filter(|e| {
                        live(e.writer.image_id)
                            && live(e.reader.image_id)
                            && (selected(e.writer.image_id) || selected(e.reader.image_id))
                    })
                    .collect::<Vec<_>>(),
                off,
                limit,
            ),
            "accesses" => page_items(
                &graph
                    .accesses
                    .iter()
                    .filter(|a| live(a.endpoint.image_id) && selected(a.endpoint.image_id))
                    .collect::<Vec<_>>(),
                off,
                limit,
            ),
            "regions" => page_items(
                &graph
                    .regions
                    .iter()
                    .filter(|r| {
                        r.views.keys().filter(|&&id| live(id)).count() >= 2
                            && r.views.keys().any(|&id| selected(id))
                    })
                    .collect::<Vec<_>>(),
                off,
                limit,
            ),
            "cores" => page_items(
                &ws.images()
                    .filter(|img| {
                        img.meta.origin == zeus_core::workspace::ImageOrigin::EcuFlash
                            && selected(img.meta.id)
                    })
                    .map(|img| &img.meta)
                    .collect::<Vec<_>>(),
                off,
                limit,
            ),
            "diagnostics" => page_items(ws.ecu_flash_diagnostics().unwrap_or_default(), off, limit),
            "sources" => {
                let rows: Vec<_> = ws
                    .ecu_flash_sources()
                    .iter()
                    .filter(|source| {
                        ws.image_by_name(&source.core)
                            .is_some_and(|image| selected(image.meta.id))
                    })
                    .map(|source| {
                        json!({
                            "core": source.core, "partition": source.partition, "path": source.path,
                            "format": source.format, "sha256": source.sha256, "size": source.size,
                            "extent_count": source.extents.len()
                        })
                    })
                    .collect();
                page_items(&rows, off, limit)
            }
            "extents" => {
                let core = args
                    .core
                    .as_deref()
                    .ok_or("Supply core to inspect source extents.")?;
                let part = args
                    .partition
                    .as_deref()
                    .ok_or("Supply partition to inspect source extents.")?;
                let source = ws
                    .ecu_flash_sources()
                    .iter()
                    .find(|source| {
                        source.core.eq_ignore_ascii_case(core) && source.partition == part
                    })
                    .ok_or("Unknown flash source partition.")?;
                page_items(&source.extents, off, limit)
            }
            "observations" => {
                let Some(trace) = ws.ecu_ipc_trace() else {
                    return Ok(
                        json!({ "items": [], "total": 0, "next_offset": null, "trace": null }),
                    );
                };
                let observations: Vec<_> = trace
                    .observations
                    .iter()
                    .filter(|event| {
                        live(event.writer.image_id)
                            && live(event.reader.image_id)
                            && (selected(event.writer.image_id) || selected(event.reader.image_id))
                    })
                    .collect();
                let mut response = page_items(&observations, off, limit);
                response["trace"] = json!({
                    "sha256": trace.sha256, "clock": trace.clock, "event_count": trace.event_count,
                    "unresolved_events": trace.unresolved_events
                });
                response
            }
            _ => {
                return Err("Use edges, accesses, regions, cores, diagnostics, sources, extents, or observations for view.".into());
            }
        };
        page["view"] = json!(view);
        page["functions_scanned"] = json!(graph.functions_scanned);
        page["functions_skipped"] = json!(graph.functions_skipped);
        page["unsupported_cores"] = json!(graph.unsupported_cores);
        page["call_contexts_scanned"] = json!(graph.call_contexts_scanned);
        page["omitted_call_contexts"] = json!(graph.omitted_call_contexts);
        return Ok(page);
    }
    if args.action != "ovc_overlay" {
        return Err(format!("Unknown ECU SoC action '{}'.", args.action));
    }
    let image = ws.ecu_core(args.core.as_deref())?;
    let id = image.meta.id;
    let mut space = ws.ecu_address_space(id)?;
    let mut state_changed = false;
    if let Some(enabled) = args.enabled {
        let block = args
            .block
            .ok_or("Supply block when switching an OVC block.")?;
        let current = space
            .banks()
            .iter()
            .any(|b| b.redirects_tricore_data() && b.id == block && b.active);
        space.set_tricore_ovc(block, enabled)?;
        state_changed = current != enabled;
    }
    let memory = args
        .address
        .as_ref()
        .map(|value| -> Result<_, String> {
            let address = parse_u64_json(value)?;
            let length = args.length.unwrap_or(4);
            if !(1..=256).contains(&length) {
                return Err("Read length must satisfy 1 <= length <= 256.".into());
            }
            let bytes = space
                .read_virtual(address, length)
                .ok_or_else(|| format!("Unmapped read at 0x{address:X} on {}.", image.meta.name))?;
            Ok(json!({"address": address, "length": length, "hex": evidence::hex_bytes(&bytes)}))
        })
        .transpose()?;
    let banks = space
        .banks()
        .iter()
        .filter(|b| b.redirects_tricore_data() && args.block.is_none_or(|id| id == b.id))
        .collect::<Vec<_>>();
    if args.block.is_some() && banks.is_empty() {
        return Err("The requested OVC block is absent.".into());
    }
    let result = json!({
        "core": image.meta.name,
        "image_id": id,
        "banks": page_items(&banks, off, limit),
        "memory": memory,
        "state_changed": state_changed,
    });
    if state_changed {
        ws.image_mut(id)
            .expect("ECU image selected")
            .analysis
            .layout
            .banks = space.banks().to_vec();
    }
    Ok(result)
}

#[derive(Clone, Debug, Serialize)]
struct VectorCheckResult {
    index: usize,
    passed: bool,
    actual: String,
    expected: String,
    unlifted_steps: u64,
    steps_executed: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mmio_write_log: Vec<MmioWrite>,
}

pub(crate) fn page_bounds(
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<(usize, usize), String> {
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

fn load_lin_db(path: Option<&str>) -> Result<Option<LinDatabase>, String> {
    path.map(|path| parse_ldf_bytes(&zeus_core::read_bounded_file(Path::new(path))?))
        .transpose()
}

fn load_canopen_db(path: Option<&str>) -> Result<Option<CanopenDictionary>, String> {
    path.map(|path| parse_eds(&read_text_file(path)?))
        .transpose()
}

fn read_capture_file(path: Option<&str>) -> Result<Vec<u8>, String> {
    const MDF_LIMIT: usize = 64 * 1024 * 1024;
    let path = Path::new(path.ok_or("Supply capture_path for this zeus_ecu action.")?);
    let metadata = path
        .metadata()
        .map_err(|error| format!("Cannot read capture metadata. {error}"))?;
    if !metadata.is_file() {
        return Err("Select a regular capture file.".into());
    }
    let file = File::open(path).map_err(|error| format!("Cannot open capture file. {error}"))?;
    let mut input = BufReader::new(file);
    let prefix = input
        .fill_buf()
        .map_err(|error| format!("Cannot read capture file. {error}"))?;
    let limit = if matches!(prefix.get(..8), Some(b"MDF     " | b"UnFinMF ")) {
        MDF_LIMIT
    } else {
        zeus_core::MAX_FILE_BYTES
    };
    let too_large = || {
        format!(
            "Capture file exceeds the {} MiB input limit.",
            limit / (1024 * 1024)
        )
    };
    if metadata.len() > limit as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    input
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read capture file. {error}"))?;
    if bytes.len() > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

fn load_capture_req(
    path: Option<&str>,
    options: CalibrationCaptureOptions,
) -> Result<BusCapture, String> {
    let bytes = read_capture_file(path)?;
    parse_capture_with_options(&bytes, path, options)
}

/// File inputs shared by offline forensics clients.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EcuForensicsPaths {
    pub a2l_path: Option<String>,
    pub capture_path: Option<String>,
    pub dbc_path: Option<String>,
    pub arxml_path: Option<String>,
    pub odx_path: Option<String>,
    pub ldf_path: Option<String>,
    pub eds_path: Option<String>,
    pub svd_path: Option<String>,
    pub fibex_path: Option<String>,
    pub keylog_path: Option<String>,
    #[serde(alias = "secoc_keys_path")]
    pub secoc_keys: Option<String>,
    pub xcp_can_ids: Option<[u32; 2]>,
    pub ccp_can_ids: Option<[u32; 2]>,
    pub can_channel: Option<u8>,
    pub ccp_byte_order: Option<Endian>,
    pub interpolation_helpers: Vec<u64>,
}

pub struct EcuForensicsSources {
    pub a2l: Option<A2lDatabase>,
    pub bus: Option<BusDatabase>,
    pub arxml_bsw: Option<ArxmlBswExtract>,
    pub diagnostics: Option<DiagDatabase>,
    pub fibex: Option<FibexDatabase>,
    pub lin: Option<LinDatabase>,
    pub canopen: Option<CanopenDictionary>,
    pub capture: Option<BusCapture>,
    pub mdf4: Option<Vec<u8>>,
    pub mdf4_path: Option<String>,
    pub svd: Option<SvdMap>,
}

impl EcuForensicsPaths {
    pub fn load(&self) -> Result<EcuForensicsSources, String> {
        let ids = |[master, slave]: [u32; 2]| CalibrationCanIds {
            master,
            slave,
            channel: self.can_channel,
        };
        let options = CalibrationCaptureOptions {
            xcp_can: self.xcp_can_ids.map(ids),
            ccp_can: self.ccp_can_ids.map(ids),
            ccp_byte_order: self.ccp_byte_order,
        };
        let a2l = load_a2l_opt(self.a2l_path.as_deref())?;
        let arxml_bsw = if let Some(p) = self.arxml_path.as_deref() {
            let text = read_text_file(p)?;
            Some(parse_arxml_bsw(&text)?)
        } else {
            None
        };
        let bus = if let Some(p) = self.dbc_path.as_deref() {
            Some(parse_dbc(&read_text_file(p)?)?)
        } else if let Some(p) = self.arxml_path.as_deref() {
            parse_arxml(&read_text_file(p)?).ok()
        } else {
            None
        };
        let diagnostics = load_diag_db_opt(self.odx_path.as_deref())?;
        let fibex = load_fibex_opt(self.fibex_path.as_deref())?;
        let lin = load_lin_db(self.ldf_path.as_deref())?;
        let canopen = load_canopen_db(self.eds_path.as_deref())?;
        let svd = load_svd(self.svd_path.as_deref())?;
        let keylog = load_keylog_opt(self.keylog_path.as_deref())?;
        let (secoc_specs, candidate_secoc_keys) = parse_secoc_keys_arg(self.secoc_keys.as_deref())?;
        let p6_opts = BusSecurityOptions {
            calibration: options,
            keylog,
            fibex: fibex.clone(),
            secoc_specs,
            candidate_secoc_keys,
            arxml_secoc_pdus: arxml_bsw
                .as_ref()
                .map(|b| b.secoc_pdus.clone())
                .unwrap_or_default(),
        };
        let (capture, mdf4, mdf4_path) = if let Some(cap_path) = self.capture_path.as_deref() {
            let path = Path::new(cap_path);
            let is_large = path.metadata().map(|m| m.len()).unwrap_or(0) > 16 * 1024 * 1024;
            let looks_mdf4 = is_mdf4_file(path);
            if looks_mdf4 && is_large {
                let rep = audit_capture_file(path, &p6_opts)?;
                (
                    Some(streaming_report_to_summary_capture(&rep)),
                    None,
                    Some(cap_path.to_owned()),
                )
            } else {
                let bytes = read_capture_file(Some(cap_path))?;
                let mut capture = parse_capture_p6(&bytes, Some(cap_path), &p6_opts)?;
                if let Some(db) = &bus {
                    enrich_can_frames(&mut capture.frames, db);
                }
                if let Some(db) = &lin {
                    enrich_lin_frames(&mut capture.lin_frames, db);
                }
                let is_mdf4 = capture.mdf4.is_some();
                (
                    Some(capture),
                    is_mdf4.then_some(bytes),
                    is_mdf4.then(|| cap_path.to_owned()),
                )
            }
        } else {
            (None, None, None)
        };
        Ok(EcuForensicsSources {
            a2l,
            bus,
            arxml_bsw,
            diagnostics,
            fibex,
            lin,
            canopen,
            capture,
            mdf4,
            mdf4_path,
            svd,
        })
    }
}

pub(crate) fn load_svd(path: Option<&str>) -> Result<Option<SvdMap>, String> {
    const MAX_SVD_BYTES: u64 = 16 * 1024 * 1024;
    let Some(path) = path else { return Ok(None) };
    let mut xml = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_SVD_BYTES + 1).read_to_string(&mut xml))
        .map_err(|error| format!("Read SVD {path}: {error}"))?;
    if xml.len() as u64 > MAX_SVD_BYTES {
        return Err("The SVD exceeds 16 MiB.".into());
    }
    parse_cmsis_svd(&xml).map(Some)
}

pub(crate) fn ecu_object_types(
    analysis: &Analysis,
    types: &zeus_types::TypeLibrary,
    svd: Option<&str>,
    a2l: Option<&str>,
    autosar: bool,
) -> Result<Option<zeus_types::TypeLibrary>, String> {
    use zeus_firmware::automotive::A2lDataType;
    use zeus_types::TypeKind;

    if svd.is_none() && a2l.is_none() && !autosar {
        return Ok(None);
    }
    let mut hints = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    let mut insert = |address: u64, ty: TypeKind| {
        if !conflicts.contains(&address)
            && hints
                .insert(address, ty.clone())
                .is_some_and(|old| old != ty)
        {
            hints.remove(&address);
            conflicts.insert(address);
        }
    };
    if let Some(map) = load_svd(svd)? {
        for (address, name) in map.peripheral_types {
            insert(address, TypeKind::Named(name));
        }
    }
    if let Some(model) = load_a2l_opt(a2l)? {
        let report = zeus_analysis::ecu::discover_calibration_maps(analysis, None, Some(&model));
        for map in report.maps.into_iter().filter(|map| {
            map.discovery_source == Some(zeus_analysis::ecu::CalibrationDiscoverySource::A2lLayout)
        }) {
            let typed = |kind: A2lDataType| {
                let bits = kind.width() as u16 * 8;
                if matches!(kind, A2lDataType::F32 | A2lDataType::F64) {
                    TypeKind::Float { bits }
                } else {
                    TypeKind::Int {
                        bits,
                        signed: matches!(
                            kind,
                            A2lDataType::I8
                                | A2lDataType::I16
                                | A2lDataType::I32
                                | A2lDataType::I64
                        ),
                    }
                }
            };
            if let Some(address) = map.values_va {
                insert(address, typed(map.element_type));
            }
            for (address, kind) in [map.x_axis_va, map.y_axis_va, map.z_axis_va]
                .into_iter()
                .zip(map.axis_types)
            {
                if let (Some(address), Some(kind)) = (address, kind) {
                    insert(address, typed(kind));
                }
            }
        }
    }
    if autosar {
        let report = zeus_analysis::ecu::recover_autosar_tables(analysis, None);
        for row in report.nvm_blocks {
            insert(row.table_va, TypeKind::Named("NvM_BlockDescriptor".into()));
        }
        for row in report.dem_dtcs {
            insert(row.table_va, TypeKind::Named("Dem_EventDescriptor".into()));
        }
    }
    if hints.is_empty() {
        return Ok(None);
    }
    let mut staged = types.clone();
    for (address, ty) in hints {
        staged.data_object_types.entry(address).or_insert(ty);
    }
    Ok(Some(staged))
}

pub(crate) fn svd_references(
    analysis: &zeus_analysis::Analysis,
    path: &str,
    function: Option<u64>,
) -> Result<zeus_analysis::ecu::EcuMmioReport, String> {
    let map = ecu_mmio_map(analysis.layout.architecture, load_svd(Some(path))?);
    Ok(recover_mmio_references(analysis, &map, function))
}

fn calibration_capture_options(args: &EcuArgs) -> Result<CalibrationCaptureOptions, String> {
    let ids = |pair: Option<&[Value; 2]>| {
        pair.map(|[master, slave]| {
            let id = |value| {
                u32::try_from(parse_u64_json(value)?)
                    .map_err(|_| "Expected a 29-bit CAN ID.".to_owned())
            };
            Ok::<_, String>(CalibrationCanIds {
                master: id(master)?,
                slave: id(slave)?,
                channel: args.can_channel,
            })
        })
        .transpose()
    };
    let ccp_byte_order = match args.ccp_byte_order.as_deref() {
        None => None,
        Some("big") => Some(Endian::Big),
        Some("little") => Some(Endian::Little),
        Some(_) => return Err("Use big or little for ccp_byte_order.".into()),
    };
    Ok(CalibrationCaptureOptions {
        xcp_can: ids(args.xcp_can_ids.as_ref())?,
        ccp_can: ids(args.ccp_can_ids.as_ref())?,
        ccp_byte_order,
    })
}

fn helper_addresses(analysis: &Analysis, args: &EcuArgs) -> Result<Vec<u64>, String> {
    if args.interp_helpers.len() > 64 {
        return Err("Supply at most 64 interpolation helpers.".into());
    }
    args.interp_helpers
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|name| analysis.by_name(name))
                .map_or_else(|| parse_u64_json(value), Ok)
        })
        .collect()
}

enum WorkspaceRef<'a> {
    Borrowed(&'a Workspace),
    Owned(Box<Workspace>),
}

impl WorkspaceRef<'_> {
    fn as_workspace(&self) -> &Workspace {
        match self {
            Self::Borrowed(ws) => ws,
            Self::Owned(ws) => ws,
        }
    }
}

fn open_project_workspace(project_path: &str) -> Result<Workspace, String> {
    let path = Path::new(project_path);
    let (doc, _) = Document::open_project(path, &mut |_| {})?;
    let mut ws = Workspace::from_document(&doc);
    ws.restore_from_zeusdb_into(path)?;
    Ok(ws)
}

fn resolve_multi_core_workspace<'a>(
    document: Option<&Document>,
    workspace: Option<&'a Workspace>,
    project_path: Option<&str>,
) -> Result<Option<WorkspaceRef<'a>>, String> {
    if let Some(proj) = project_path {
        return Ok(Some(WorkspaceRef::Owned(Box::new(open_project_workspace(
            proj,
        )?))));
    }
    if let Some(ws) = workspace
        && (document.is_none() || ws.images().count() > 1)
    {
        return Ok(Some(WorkspaceRef::Borrowed(ws)));
    }
    Ok(None)
}

fn extend_autosar_report(dst: &mut AutosarReport, src: AutosarReport) {
    dst.dcm_sids.extend(src.dcm_sids);
    dst.dcm_dids.extend(src.dcm_dids);
    dst.dcm_rids.extend(src.dcm_rids);
    dst.canif_routes.extend(src.canif_routes);
    for cand in src.security_27_candidates {
        if !dst.security_27_candidates.contains(&cand) {
            dst.security_27_candidates.push(cand);
        }
    }
    dst.nvm_blocks.extend(src.nvm_blocks);
    dst.dem_dtcs.extend(src.dem_dtcs);
    dst.pdur_routes.extend(src.pdur_routes);
    dst.com_signals.extend(src.com_signals);
    dst.secoc_configs.extend(src.secoc_configs);
    dst.os_objects.extend(src.os_objects);
    dst.rte_runnables.extend(src.rte_runnables);
    dst.cryif_jobs.extend(src.cryif_jobs);
    dst.fee_blocks.extend(src.fee_blocks);
    dst.routing_edges.extend(src.routing_edges);
    dst.arxml_bindings.extend(src.arxml_bindings);
}

fn extend_calibration_report(dst: &mut CalibrationReport, src: CalibrationReport) {
    dst.maps.extend(src.maps);
    for helper in src.interp_helpers {
        if !dst.interp_helpers.contains(&helper) {
            dst.interp_helpers.push(helper);
        }
    }
    dst.a2l_matched += src.a2l_matched;
    for addr in src.ambiguous_a2l_addresses {
        if !dst.ambiguous_a2l_addresses.contains(&addr) {
            dst.ambiguous_a2l_addresses.push(addr);
        }
    }
    dst.annotations.extend(src.annotations);
    dst.shared_axes.extend(src.shared_axes);
    dst.shared_axis_edges.extend(src.shared_axis_edges);
}

fn inspect_workspace_flash(ws: &Workspace) -> FlashInspectionReport {
    let mut images = ws.images();
    let Some(first) = images.next() else {
        return FlashInspectionReport {
            container_kind: "Workspace Project".into(),
            sw_part_number: None,
            hw_part_number: None,
            sw_version: None,
            signature_present: None,
            global_checksum_expected: None,
            global_checksum_computed: None,
            global_checksum_valid: None,
            sha256: None,
            blocks: Vec::new(),
            oem_headers: Vec::new(),
            diagnostics: Vec::new(),
            boot_security: Default::default(),
        };
    };
    let mut combined = inspect_layout_flash(&first.analysis.bytes, &first.analysis.layout);
    let mut extra_count = 0usize;
    for image in images {
        extra_count += 1;
        let sub = inspect_layout_flash(&image.analysis.bytes, &image.analysis.layout);
        if combined.sw_part_number.is_none() {
            combined.sw_part_number = sub.sw_part_number;
        }
        if combined.hw_part_number.is_none() {
            combined.hw_part_number = sub.hw_part_number;
        }
        if combined.sw_version.is_none() {
            combined.sw_version = sub.sw_version;
        }
        combined.signature_present = match (combined.signature_present, sub.signature_present) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        };
        for mut block in sub.blocks {
            block.index = combined.blocks.len();
            combined.blocks.push(block);
        }
        combined.oem_headers.extend(sub.oem_headers);
        combined.diagnostics.extend(sub.diagnostics);
        combined
            .boot_security
            .aurix_ucbs
            .extend(sub.boot_security.aurix_ucbs);
        combined
            .boot_security
            .nxp_boot
            .extend(sub.boot_security.nxp_boot);
        combined
            .boot_security
            .rh850_opbt
            .extend(sub.boot_security.rh850_opbt);
        combined
            .boot_security
            .issues
            .extend(sub.boot_security.issues);
    }
    if extra_count > 0 {
        combined.container_kind = "Workspace Project".into();
        combined.global_checksum_expected = None;
        combined.global_checksum_computed = None;
        combined.global_checksum_valid = None;
    }
    combined
}

fn trim_page<T>(items: &mut Vec<T>, offset: usize, limit: usize) -> Value {
    let total = items.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    items.truncate(end);
    items.drain(..start);
    json!({ "offset": offset, "total": total, "next_offset": (end < total).then_some(end) })
}

pub(crate) fn named_page<T: Serialize>(
    view: &str,
    items: &[T],
    offset: usize,
    limit: usize,
) -> Value {
    let mut page = page_items(items, offset, limit);
    page["view"] = json!(view);
    page["offset"] = json!(offset);
    page
}

fn is_mdf4_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 8];
    f.read_exact(&mut head).is_ok() && matches!(&head, b"MDF     " | b"UnFinMF ")
}

fn load_fibex_opt(path: Option<&str>) -> Result<Option<FibexDatabase>, String> {
    path.map(|p| parse_fibex(&read_text_file(p)?)).transpose()
}

fn load_keylog_opt(path: Option<&str>) -> Result<Option<SslKeyLog>, String> {
    let Some(p) = path else { return Ok(None) };
    let text = read_text_file(p)?;
    SslKeyLog::parse(&text).map(Some)
}

fn parse_secoc_id(raw: &str) -> Result<u32, String> {
    let t = raw.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).map_err(|_| format!("Invalid SecOC CAN ID '{raw}'."))
    } else {
        t.parse::<u32>()
            .map_err(|_| format!("Invalid SecOC CAN ID '{raw}'."))
    }
}

type ParsedSecOcKeys = (Vec<SecOcStreamSpec>, Vec<([u8; 16], String)>);

fn parse_secoc_keys_arg(spec: Option<&str>) -> Result<ParsedSecOcKeys, String> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let text = if !raw.starts_with('[') && !raw.starts_with('{') && Path::new(raw).is_file() {
        read_text_file(raw)?
    } else {
        raw.to_owned()
    };
    let t = text.trim();
    if t.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut specs = Vec::new();
    let mut cands = Vec::new();
    if t.starts_with('[') {
        let arr: Vec<Value> =
            serde_json::from_str(t).map_err(|e| format!("Parse secoc_keys JSON array: {e}"))?;
        for (idx, item) in arr.into_iter().enumerate() {
            if let Some(s) = item.as_str() {
                cands.push((decode_hex_16(s)?, format!("user_candidate[{idx}]")));
            } else {
                let s: SecOcStreamSpec = serde_json::from_value(item)
                    .map_err(|e| format!("Parse SecOcStreamSpec entry: {e}"))?;
                specs.push(s);
            }
        }
    } else if t.starts_with('{') {
        let map: BTreeMap<String, String> =
            serde_json::from_str(t).map_err(|e| format!("Parse secoc_keys JSON map: {e}"))?;
        for (k, v) in map {
            let key = decode_hex_16(&v)?;
            if k.trim() == "*" {
                cands.push((key, "user_wildcard".into()));
            } else {
                let id = parse_secoc_id(&k)?;
                specs.push(SecOcStreamSpec::new("can", id, (id & 0xFFFF) as u16, key));
                cands.push((key, format!("user_id:0x{id:X}")));
            }
        }
    } else {
        for (idx, tok) in t
            .split([',', '\n', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .enumerate()
        {
            cands.push((decode_hex_16(tok)?, format!("user_key[{idx}]")));
        }
    }
    Ok((specs, cands))
}

fn build_bus_security_options(
    args: &EcuArgs,
    calibration: CalibrationCaptureOptions,
    ecu_analysis: Option<&Analysis>,
    ecu_triage: Option<&EcuTriageReport>,
) -> Result<(BusSecurityOptions, Vec<RecoveredSecOcKey>), String> {
    let keylog = load_keylog_opt(args.keylog_path.as_deref())?;
    let fibex = load_fibex_opt(args.fibex_path.as_deref())?;
    let (secoc_specs, mut candidate_secoc_keys) = parse_secoc_keys_arg(args.secoc_keys.as_deref())?;
    let arxml_secoc_pdus = if let Some(p) = args.arxml_path.as_deref() {
        parse_arxml_bsw(&read_text_file(p)?)?.secoc_pdus
    } else {
        Vec::new()
    };
    let recovered = if let Some(analysis) = ecu_analysis {
        let list = extract_secoc_key_candidates(analysis, ecu_triage.map(|t| &t.autosar));
        for k in &list {
            if let Ok(raw) = decode_hex_16(&k.key_hex) {
                candidate_secoc_keys.push((raw, format!("firmware(.rodata@0x{:x})", k.va)));
            }
        }
        list
    } else {
        Vec::new()
    };
    Ok((
        BusSecurityOptions {
            calibration,
            keylog,
            fibex,
            secoc_specs,
            candidate_secoc_keys,
            arxml_secoc_pdus,
        },
        recovered,
    ))
}

fn streaming_report_to_summary_capture(rep: &StreamingBusAuditReport) -> BusCapture {
    BusCapture {
        format: rep.format.clone(),
        mdf4: rep.mdf4.clone(),
        flexray_frames: rep.sample_flexray.clone(),
        canxl_frames: rep.sample_canxl.clone(),
        flexray_schedule: rep.flexray_schedule.clone(),
        uds_transactions: rep.sample_uds.clone(),
        doip_packets: rep.sample_doip.clone(),
        someip_packets: rep.sample_someip.clone(),
        someip_sd_report: rep.someip_sd_report.clone(),
        tls_sessions: rep.tls_sessions.clone(),
        secoc_audit: rep.secoc_audit.clone(),
        e2e_audit: rep.e2e_audit.clone(),
        ..Default::default()
    }
}

fn open_optional_ecu_doc(
    args: &EcuArgs,
    document: Option<&Document>,
) -> Result<(Option<Document>, Option<EcuTriageReport>), String> {
    if let Some(ecu_path) = args.ecu_binary_path.as_deref() {
        let doc = Document::open(Path::new(ecu_path).to_path_buf(), None, None, None)?;
        let triage = run_ecu_triage_with_helpers(&doc.analysis, None, &[]);
        return Ok((Some(doc), Some(triage)));
    }
    if let Some(doc) = document {
        let triage = run_ecu_triage_with_helpers(&doc.analysis, None, &[]);
        return Ok((None, Some(triage)));
    }
    Ok((None, None))
}

fn inspect_mdf4(args: &EcuArgs, view: &str, offset: usize, limit: usize) -> Result<Value, String> {
    let path = args
        .capture_path
        .as_deref()
        .ok_or("Supply capture_path for this zeus_ecu action.")?;
    let file = Mdf4File::open_file(Path::new(path))?;
    if view == "mdf4_groups" {
        let report = file.report();
        let groups: Vec<_> = report
            .groups
            .iter()
            .filter(|cg| args.group.is_none_or(|group| cg.group == group))
            .collect();
        let mut page = named_page(view, &groups, offset, limit);
        page["version"] = json!(report.version);
        page["unfinalized_standard_flags"] = json!(report.unfinalized_standard_flags);
        page["unfinalized_custom_flags"] = json!(report.unfinalized_custom_flags);
        return Ok(page);
    }
    let channel_index = args
        .channel
        .as_deref()
        .and_then(|channel| channel.parse::<usize>().ok());
    let mut channels = file.channels().filter(|cn| {
        args.group.is_none_or(|group| group == cn.group)
            && args
                .channel
                .as_deref()
                .is_none_or(|name| cn.name == name || channel_index == Some(cn.channel))
    });
    if view == "mdf4_channels" {
        return Ok(named_page(
            view,
            &channels.collect::<Vec<_>>(),
            offset,
            limit,
        ));
    }
    if args.channel.is_none() {
        return Err("Supply channel, and group if needed, for mdf4_samples.".into());
    }
    let channel = channels
        .next()
        .ok_or("No MDF4 channel matches the selection.")?;
    if channels.next().is_some() {
        return Err("MDF4 channel selection is ambiguous. Supply an exact name or channel index within a group.".into());
    }
    let window = file.samples(channel.group, channel.channel, offset, limit)?;
    let mut page = serde_json::to_value(window).map_err(|error| error.to_string())?;
    page["view"] = json!(view);
    page["name"] = json!(channel.name);
    page["unit"] = json!(channel.unit);
    Ok(page)
}

fn capture_view(
    args: &EcuArgs,
    view: &str,
    offset: usize,
    limit: usize,
    options: CalibrationCaptureOptions,
) -> Result<Value, String> {
    if matches!(view, "mdf4_groups" | "mdf4_samples") {
        return inspect_mdf4(args, view, offset, limit);
    }
    let path = args
        .capture_path
        .as_deref()
        .ok_or("Supply capture_path for this zeus_ecu action.")?;
    let (opts, _) = build_bus_security_options(args, options, None, None)?;
    let bytes = read_capture_file(Some(path))?;
    let mut capture = parse_capture_p6(&bytes, Some(path), &opts)?;
    let mut result = match view {
        "frames" => {
            if let Some(db) = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?
            {
                let end = offset.saturating_add(limit).min(capture.frames.len());
                if offset < end {
                    enrich_can_frames(&mut capture.frames[offset..end], &db);
                }
            }
            named_page(view, &capture.frames, offset, limit)
        }
        "flexray" => named_page(view, &capture.flexray_frames, offset, limit),
        "canxl" => named_page(view, &capture.canxl_frames, offset, limit),
        "someip_sd" => {
            if let Some(sd) = &capture.someip_sd_report {
                let mut page = named_page(view, &capture.someip_sd_entries, offset, limit);
                page["active_offers"] = json!(sd.active_offers);
                page["subscriptions"] = json!(sd.subscriptions);
                page["anomalies"] = json!(sd.anomalies);
                page
            } else {
                named_page(view, &capture.someip_sd_entries, offset, limit)
            }
        }
        "tls_sessions" => named_page(view, &capture.tls_sessions, offset, limit),
        "secoc" => {
            if let Some(sec) = &capture.secoc_audit {
                let mut page = named_page(view, &sec.alerts, offset, limit);
                page["streams"] = json!(sec.streams);
                page
            } else {
                named_page(view, &Vec::<Value>::new(), offset, limit)
            }
        }
        "e2e" => {
            if let Some(e2e) = &capture.e2e_audit {
                named_page(view, &e2e.streams, offset, limit)
            } else {
                named_page(view, &Vec::<Value>::new(), offset, limit)
            }
        }
        "uds" => named_page(view, &capture.uds_transactions, offset, limit),
        "lin" => {
            if let Some(db) = load_lin_db(args.ldf_path.as_deref())? {
                enrich_lin_frames(&mut capture.lin_frames, &db);
            }
            named_page(view, &capture.lin_frames, offset, limit)
        }
        "lin_uds" => named_page(view, &capture.lin_uds_transactions, offset, limit),
        "j1939" => {
            let db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            named_page(view, &decode_j1939(&capture.frames, db.as_ref()), offset, limit)
        }
        "canopen" => {
            let db = load_canopen_db(args.eds_path.as_deref())?;
            named_page(view, &decode_canopen(&capture.frames, db.as_ref()), offset, limit)
        }
        "gptp" => named_page(view, &capture.gptp_packets, offset, limit),
        "avtp" => named_page(view, &capture.avtp_packets, offset, limit),
        "xcp" | "xcp_events" => named_page(view, &capture.xcp_events, offset, limit),
        "xcp_daq_samples" => named_page(view, &capture.xcp_daq_samples, offset, limit),
        "ccp" | "ccp_events" => named_page(view, &capture.ccp_events, offset, limit),
        "ccp_daq_samples" => named_page(view, &capture.ccp_daq_samples, offset, limit),
        _ => return Err("Unknown parse_bus view. Use frames, flexray, canxl, someip_sd, tls_sessions, secoc, e2e, uds, lin, lin_uds, j1939, canopen, gptp, avtp, mdf4_groups, mdf4_samples, xcp, ccp, or a calibration event/sample view.".into()),
    };
    if let Some(count) = capture.untimestamped_frames {
        result["untimestamped_frames"] = json!(count);
    }
    Ok(result)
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
        Architecture::TiC28x => ("acc", "xar4", "acc"),
        Architecture::GtmMcs => ("r0", "r1", "r0"),
        Architecture::Rl78 => ("ax", "bc", "ax"),
        Architecture::Arm | Architecture::Thumb => ("r0", "r1", "r0"),
        Architecture::Arm64 => ("x0", "x1", "x0"),
        Architecture::X86_64 => ("rdi", "rsi", "rax"),
        _ => ("r0", "r1", "r0"),
    }
}

type ApplyMapNotes<'a> = dyn FnMut(&[MapAnnotation]) -> usize + 'a;

pub(crate) fn run_ecu_tool(document: Option<&Document>, args: EcuArgs) -> Result<Value, String> {
    run_ecu_tool_with_workspace(document, None, args, None)
}

pub(crate) fn run_ecu_tool_with_notes(
    document: Option<&Document>,
    args: EcuArgs,
    apply_notes: Option<&mut ApplyMapNotes<'_>>,
) -> Result<Value, String> {
    run_ecu_tool_with_workspace(document, None, args, apply_notes)
}

pub(crate) fn run_ecu_tool_with_workspace(
    document: Option<&Document>,
    workspace: Option<&Workspace>,
    args: EcuArgs,
    apply_notes: Option<&mut ApplyMapNotes<'_>>,
) -> Result<Value, String> {
    if args.apply_annotations && (args.action != "maps" || apply_notes.is_none()) {
        return Err("Use apply_annotations on the maps action in an active MCP session.".into());
    }
    let capture_options = calibration_capture_options(&args)?;
    match args.action.as_str() {
        "svd_mmio" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let analysis = &doc.analysis;
            let vendor = load_svd(args.svd_path.as_deref())?;
            let map = ecu_mmio_map(analysis.layout.architecture, vendor);
            let function = args
                .location
                .as_deref()
                .map(|location| {
                    let address = analysis
                        .by_name(location)
                        .map_or_else(|| evidence::address(location), Ok)?;
                    analysis
                        .function(address)
                        .map(|f| f.start)
                        .ok_or("Unknown function.".to_owned())
                })
                .transpose()?;
            let report = recover_mmio_references(analysis, &map, function);
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            Ok(json!({
                "device": report.device,
                "functions_scanned": report.functions_scanned,
                "functions_skipped": report.functions_skipped,
                "references": page_items(&report.references, off, lim),
            }))
        }
        "export_harness" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let out_dir = args
                .output_path
                .as_deref()
                .ok_or("Supply output_path for the C11 project.")?;
            if args.harness_vectors.is_empty() {
                return Err("Supply at least one harness_vectors entry.".into());
            }
            let script = args.mmio_script();
            let mut vectors = args.harness_vectors;
            for vector in &mut vectors {
                if vector.mmio.is_empty() {
                    vector.mmio = script.clone();
                }
                if vector.expected_mmio_writes.is_empty()
                    && let Some(expected) = &args.expected_mmio_writes
                {
                    vector.expected_mmio_writes.clone_from(expected);
                }
            }
            let mut mmio_symbols = BTreeMap::<u64, BTreeSet<String>>::new();
            if let Some(path) = args.svd_path.as_deref() {
                for row in svd_references(&doc.analysis, path, None)?.references {
                    mmio_symbols
                        .entry(row.instruction)
                        .or_default()
                        .insert(row.symbol);
                }
            }
            let options = ExportCOptions {
                verify_compile: true,
                function_filter: Some(vectors.iter().map(|vector| vector.function_va).collect()),
                expand_callees: true,
                differential_vectors: vectors,
                mmio_symbols,
                ..ExportCOptions::default()
            };
            let types = ecu_object_types(
                &doc.analysis,
                &zeus_types::TypeLibrary::with_builtins(),
                args.svd_path.as_deref(),
                args.a2l_path.as_deref(),
                args.autosar_types,
            )?;
            let report = export_compilable_c_project(
                &doc.analysis,
                types.as_ref(),
                Path::new(out_dir),
                &options,
            )?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "triage" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let rep = run_ecu_triage_with_helpers(
                &doc.analysis,
                a2l.as_ref(),
                &helper_addresses(&doc.analysis, &args)?,
            );
            let mut value = serde_json::to_value(rep).map_err(|e| e.to_string())?;
            if args.svd_path.is_some() {
                let map = ecu_mmio_map(
                    doc.analysis.layout.architecture,
                    load_svd(args.svd_path.as_deref())?,
                );
                let report = recover_mmio_references(&doc.analysis, &map, None);
                let (off, lim) = page_bounds(args.offset, args.limit)?;
                value["mmio"] = json!({
                    "device": report.device,
                    "functions_scanned": report.functions_scanned,
                    "functions_skipped": report.functions_skipped,
                    "references": page_items(&report.references, off, lim),
                });
            }
            Ok(value)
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
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let view = args.view.as_deref().unwrap_or("maps");
            if !matches!(
                view,
                "maps" | "annotations" | "interp_helpers" | "shared_axes"
            ) {
                return Err(
                    "Use maps, annotations, interp_helpers, or shared_axes for view.".into(),
                );
            }
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let mut rep = CalibrationReport::default();
            if let Some(ws_ref) =
                resolve_multi_core_workspace(document, workspace, args.project_path.as_deref())?
            {
                for image in ws_ref.as_workspace().images() {
                    let helpers = helper_addresses(&image.analysis, &args)?;
                    let sda = recover_sda_and_xrefs(&image.analysis);
                    let part = discover_calibration_maps_with_helpers(
                        &image.analysis,
                        Some(&sda),
                        a2l.as_ref(),
                        &helpers,
                    );
                    extend_calibration_report(&mut rep, part);
                }
            } else {
                let doc = document.ok_or("Open an ECU binary or flash container first.")?;
                let helpers = helper_addresses(&doc.analysis, &args)?;
                let sda = recover_sda_and_xrefs(&doc.analysis);
                rep = discover_calibration_maps_with_helpers(
                    &doc.analysis,
                    Some(&sda),
                    a2l.as_ref(),
                    &helpers,
                );
            }
            let mut unexported = Vec::new();
            if let Some(export_path) = &args.export_a2l_path {
                let entries: Vec<_> = rep
                    .maps
                    .iter()
                    .filter_map(|map| {
                        if map.can_export_a2l() {
                            Some(map.a2l_export())
                        } else {
                            unexported.push(map.address);
                            None
                        }
                    })
                    .collect();
                let a2l_text = synthesize_typed_a2l("HOZ_ECU", &entries);
                std::fs::write(export_path, a2l_text).map_err(|e| {
                    format!("Failed writing synthesized A2L to '{export_path}': {e}")
                })?;
            }
            let applied = if args.apply_annotations {
                apply_notes
                    .map(|apply| apply(&rep.annotations))
                    .unwrap_or_default()
            } else {
                0
            };
            let mut result = match view {
                "annotations" => named_page(view, &rep.annotations, off, lim),
                "interp_helpers" => named_page(view, &rep.interp_helpers, off, lim),
                "shared_axes" => {
                    let mut page = named_page(view, &rep.shared_axes, off, lim);
                    page["edges"] = json!(rep.shared_axis_edges);
                    page
                }
                _ => {
                    let maps = trim_page(&mut rep.maps, off, lim);
                    let annotations = trim_page(&mut rep.annotations, off, lim);
                    let helpers = trim_page(&mut rep.interp_helpers, off, lim);
                    let shared_axes_page = trim_page(&mut rep.shared_axes, off, lim);
                    json!({
                        "total_maps": maps["total"],
                        "offset": off,
                        "next_offset": maps["next_offset"],
                        "interp_helpers": rep.interp_helpers,
                        "interp_helpers_page": helpers,
                        "maps": rep.maps,
                        "annotations": rep.annotations,
                        "annotations_page": annotations,
                        "shared_axes": rep.shared_axes,
                        "shared_axes_page": shared_axes_page,
                        "shared_axis_edges": rep.shared_axis_edges,
                    })
                }
            };
            result["a2l_matched"] = json!(rep.a2l_matched);
            if !rep.ambiguous_a2l_addresses.is_empty() {
                result["ambiguous_a2l_addresses"] = json!(rep.ambiguous_a2l_addresses);
            }
            result["exported_a2l"] = json!(args.export_a2l_path);
            if !unexported.is_empty() {
                result["unexported_a2l_map_addresses"] = json!(unexported);
            }
            if args.apply_annotations {
                result["annotations_applied"] = json!(applied);
            }
            Ok(result)
        }
        "autosar" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let mut autosar = AutosarReport::default();
            let mut security: Option<zeus_analysis::ecu::SecurityMarkersReport> = None;
            if let Some(ws_ref) =
                resolve_multi_core_workspace(document, workspace, args.project_path.as_deref())?
            {
                for image in ws_ref.as_workspace().images() {
                    let sda = recover_sda_and_xrefs(&image.analysis);
                    let part = recover_autosar_tables(&image.analysis, Some(&sda));
                    extend_autosar_report(&mut autosar, part);
                    let sec = scan_ecu_security_markers(&image.analysis, Some(&sda));
                    if let Some(acc) = &mut security {
                        acc.bmhd.extend(sec.bmhd);
                        acc.markers.extend(sec.markers);
                    } else {
                        security = Some(sec);
                    }
                }
            } else {
                let doc = document.ok_or("Open an ECU binary or flash container first.")?;
                let sda = recover_sda_and_xrefs(&doc.analysis);
                autosar = recover_autosar_tables(&doc.analysis, Some(&sda));
                security = Some(scan_ecu_security_markers(&doc.analysis, Some(&sda)));
            }
            match args.view.as_deref() {
                Some("nvm_blocks") => {
                    return Ok(named_page("nvm_blocks", &autosar.nvm_blocks, off, lim));
                }
                Some("dem_dtcs") => return Ok(named_page("dem_dtcs", &autosar.dem_dtcs, off, lim)),
                None => {}
                Some(_) => return Err("Use nvm_blocks or dem_dtcs for view.".into()),
            }
            let nvm = trim_page(&mut autosar.nvm_blocks, off, lim);
            let dem = trim_page(&mut autosar.dem_dtcs, off, lim);
            Ok(json!({
                "autosar": autosar,
                "security": security,
                "nvm_blocks_page": nvm,
                "dem_dtcs_page": dem,
            }))
        }
        "mdf4_channels" => {
            let (offset, limit) = page_bounds(args.offset, args.limit)?;
            inspect_mdf4(&args, "mdf4_channels", offset, limit)
        }
        "parse_bus" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            if let Some(view) = args.view.as_deref() {
                return capture_view(&args, view, off, lim, capture_options);
            }
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let mut capture = args
                .capture_path
                .as_deref()
                .map(|path| load_capture_req(Some(path), capture_options))
                .transpose()?;
            let ldf = load_lin_db(args.ldf_path.as_deref())?;
            let eds = load_canopen_db(args.eds_path.as_deref())?;
            let frames_page = capture.as_mut().and_then(|capture| {
                (capture.format == "MF4" && capture.frames.len() > 65_536)
                    .then(|| trim_page(&mut capture.frames, off, lim))
            });
            let capture_pages = capture.as_mut().map(|capture| {
                if let Some(db) = &bus_db {
                    enrich_can_frames(&mut capture.frames, db);
                }
                if let Some(db) = &ldf {
                    enrich_lin_frames(&mut capture.lin_frames, db);
                }
                json!({
                    "xcp_events": trim_page(&mut capture.xcp_events, off, lim),
                    "xcp_daq_samples": trim_page(&mut capture.xcp_daq_samples, off, lim),
                    "ccp_events": trim_page(&mut capture.ccp_events, off, lim),
                    "ccp_daq_samples": trim_page(&mut capture.ccp_daq_samples, off, lim),
                })
            });
            let mut result = json!({
                "bus_db": bus_db, "diag_db": diag_db, "a2l": a2l,
                "capture": capture, "calibration_pages": capture_pages,
            });
            if let Some(ldf) = ldf {
                result["lin_db"] = json!(ldf);
            }
            if let Some(eds) = eds {
                result["canopen_db"] = json!(eds);
            }
            if let Some(page) = frames_page {
                result["frames_page"] = page;
            }
            Ok(result)
        }
        "frame_re" => {
            let capture = load_capture_req(args.capture_path.as_deref(), capture_options)?;
            let dbc = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let ldf = load_lin_db(args.ldf_path.as_deref())?;
            let eds = load_canopen_db(args.eds_path.as_deref())?;
            let frame_re = analyze_unknown_frames_with_databases(
                &capture,
                dbc.as_ref(),
                ldf.as_ref(),
                eds.as_ref(),
            );
            let diff = if let Some(base_path) = args.baseline_capture_path.as_deref() {
                let base_cap = load_capture_req(Some(base_path), capture_options)?;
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
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let triage = run_ecu_triage_with_helpers(
                &doc.analysis,
                a2l.as_ref(),
                &helper_addresses(&doc.analysis, &args)?,
            );
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let cap_path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for this zeus_ecu action.")?;
            let (p6_opts, _) = build_bus_security_options(
                &args,
                capture_options,
                Some(&doc.analysis),
                Some(&triage),
            )?;
            let cap_bytes = read_capture_file(Some(cap_path))?;
            let capture = parse_capture_p6(&cap_bytes, Some(cap_path), &p6_opts)?;
            let frame_re = analyze_unknown_frames(&capture);
            let mut corr = correlate_calibration_capture(
                &doc.analysis,
                &triage,
                &capture,
                a2l.as_ref(),
                bus_db.as_ref(),
                diag_db.as_ref(),
                Some(&frame_re),
            );
            if !capture.flexray_frames.is_empty()
                || !capture.canxl_frames.is_empty()
                || !capture.tls_sessions.is_empty()
                || capture.someip_sd_report.is_some()
                || capture.secoc_audit.is_some()
            {
                let p6 = correlate_p6_bus_security(
                    None,
                    None,
                    Some(&doc.analysis),
                    Some(&triage),
                    &capture,
                    p6_opts.fibex.as_ref(),
                );
                corr.flexray_correlations = p6.flexray_correlations;
                corr.canxl_correlations = p6.canxl_correlations;
                corr.someip_sd_correlations = p6.someip_sd_correlations;
                corr.secoc_correlations = p6.secoc_correlations;
                corr.tls_doip_correlations = p6.tls_doip_correlations;
                corr.recovered_secoc_keys = p6.recovered_secoc_keys;
            }
            match args.view.as_deref() {
                Some("calibration_correlations") => {
                    return Ok(named_page(
                        "calibration_correlations",
                        &corr.calibration_correlations,
                        off,
                        lim,
                    ));
                }
                Some("dtc_correlations") => {
                    return Ok(named_page(
                        "dtc_correlations",
                        &corr.dtc_correlations,
                        off,
                        lim,
                    ));
                }
                None => {}
                Some(_) => {
                    return Err("Use calibration_correlations or dtc_correlations for view.".into());
                }
            }
            let cal_page = trim_page(&mut corr.calibration_correlations, off, lim);
            let dtc_page = trim_page(&mut corr.dtc_correlations, off, lim);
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
                    "nvm_blocks": triage.autosar.nvm_blocks.len(),
                    "dem_dtcs": triage.autosar.dem_dtcs.len(),
                },
                "correlation": corr,
                "calibration_correlations_page": cal_page,
                "dtc_correlations_page": dtc_page,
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

            let script = args.mmio_script();
            let scripted = !script.is_empty() || args.expected_mmio_writes.is_some();
            if scripted && args.vectors.is_empty() {
                return Err("Scripted MMIO verification requires explicit offline vectors.".into());
            }
            let mut vectors = args.vectors;
            if vectors.is_empty()
                && let Some(cp) = args.capture_path.as_deref()
            {
                let cap = load_capture_req(Some(cp), capture_options)?;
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
                            initial_memory: Vec::new(),
                            expected_memory: Vec::new(),
                            expected_registers: BTreeMap::new(),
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
                let memory: Vec<_> = vec_item
                    .initial_memory
                    .iter()
                    .map(|region| (region.address, region.bytes.clone()))
                    .collect();
                let checked = scripted
                    || !memory.is_empty()
                    || !vec_item.expected_memory.is_empty()
                    || !vec_item.expected_registers.is_empty();
                let (res, matches_state) = if checked {
                    let state = scripted.then(|| MmioState::new(&script)).transpose()?;
                    emulate_analysis_with_hooks(
                        analysis_ref,
                        addr,
                        &regs,
                        &memory,
                        max_steps,
                        false,
                        |emulator| emulator.set_mmio(state),
                        |emulator| {
                            vec_item.expected_memory.iter().all(|region| {
                                emulator.read_memory(region.address, region.bytes.len())
                                    == region.bytes
                            }) && vec_item
                                .expected_registers
                                .iter()
                                .all(|(reg, &value)| emulator.get_reg(reg) == value)
                        },
                    )?
                } else {
                    (
                        emulate_analysis_function_with_modules(
                            analysis_ref,
                            &[],
                            addr,
                            &regs,
                            &[],
                            max_steps,
                        )?,
                        true,
                    )
                };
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
                let passed = (actual & 0xFFFF_FFFF) == (expected & 0xFFFF_FFFF)
                    && res.unlifted_steps == 0
                    && matches_state
                    && (!checked || matches!(res.stop_reason, EmuStopReason::Returned(_)))
                    && args
                        .expected_mmio_writes
                        .as_ref()
                        .is_none_or(|log| log == &res.mmio_write_log);
                all_passed &= passed;
                results.push(VectorCheckResult {
                    index,
                    passed,
                    actual: format!("0x{:08X}", actual & 0xFFFF_FFFF),
                    expected: format!("0x{:08X}", expected & 0xFFFF_FFFF),
                    unlifted_steps: res.unlifted_steps,
                    steps_executed: res.steps_executed,
                    mmio_write_log: res.mmio_write_log,
                });
            }

            let mut report = json!({
                "handler_va": format!("0x{addr:X}"),
                "vectors_checked": results.len(),
                "all_passed": all_passed,
                "results": results,
            });
            if let Some(path) = args.svd_path.as_deref() {
                report["mmio_references"] =
                    json!(svd_references(analysis_ref, path, Some(addr))?.references);
            }
            Ok(report)
        }
        "migrate_a2l" => {
            let doc = document.ok_or("Open the v1.0 ECU binary first.")?;
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let a2l_path = args
                .a2l_path
                .as_deref()
                .ok_or("Supply a2l_path (v1.0 .a2l) for migrate_a2l.")?;
            let target_path = args
                .target_binary_path
                .as_deref()
                .ok_or("Supply target_binary_path (v2.0 binary) for migrate_a2l.")?;
            let a2l = load_a2l_opt(Some(a2l_path))?.ok_or("Failed to parse v1.0 A2L.")?;
            let v2_doc = Document::open(std::path::PathBuf::from(target_path), None, None, None)?;
            let mut report = migrate_a2l(&doc.analysis, &a2l, &v2_doc.analysis);
            if let Some(export_path) = &args.export_a2l_path {
                std::fs::write(export_path, &report.ported_a2l)
                    .map_err(|e| format!("Failed writing ported A2L to '{export_path}': {e}"))?;
            }
            let entries_page = trim_page(&mut report.entries, off, lim);
            let mut out = json!({
                "v1_sha256": report.v1_sha256,
                "v2_sha256": report.v2_sha256,
                "total_entries": report.total_entries,
                "migrated_count": report.migrated_count,
                "ambiguous_count": report.ambiguous_count,
                "unmatched_count": report.unmatched_count,
                "entries": report.entries,
                "entries_page": entries_page,
                "exported_a2l": args.export_a2l_path,
            });
            if off == 0 {
                out["ported_a2l"] = json!(report.ported_a2l);
            }
            Ok(out)
        }
        "bsw_graph" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let arxml = match args.arxml_path.as_deref() {
                Some(p) => Some(parse_arxml_bsw(&read_text_file(p)?)?),
                None => None,
            };
            let dbc = match args.dbc_path.as_deref() {
                Some(p) => Some(parse_dbc(&read_text_file(p)?)?),
                None => None,
            };
            let mut autosar = AutosarReport::default();
            if let Some(ws_ref) =
                resolve_multi_core_workspace(document, workspace, args.project_path.as_deref())?
            {
                for image in ws_ref.as_workspace().images() {
                    let sda = recover_sda_and_xrefs(&image.analysis);
                    let mut part = recover_autosar_tables(&image.analysis, Some(&sda));
                    if let Some(extract) = arxml.as_ref() {
                        bind_arxml_to_autosar(&mut part, extract);
                    }
                    if let Some(bus) = dbc.as_ref() {
                        correlate_com_with_dbc(&mut part, bus);
                    }
                    extend_autosar_report(&mut autosar, part);
                }
            } else {
                let doc = document.ok_or("Open an ECU binary or flash container first.")?;
                let sda = recover_sda_and_xrefs(&doc.analysis);
                autosar = recover_autosar_tables(&doc.analysis, Some(&sda));
                if let Some(extract) = arxml.as_ref() {
                    bind_arxml_to_autosar(&mut autosar, extract);
                }
                if let Some(bus) = dbc.as_ref() {
                    correlate_com_with_dbc(&mut autosar, bus);
                }
            }
            match args.view.as_deref() {
                Some("pdur") => return Ok(named_page("pdur", &autosar.pdur_routes, off, lim)),
                Some("com") => return Ok(named_page("com", &autosar.com_signals, off, lim)),
                Some("secoc") => return Ok(named_page("secoc", &autosar.secoc_configs, off, lim)),
                Some("os") => return Ok(named_page("os", &autosar.os_objects, off, lim)),
                Some("rte") => return Ok(named_page("rte", &autosar.rte_runnables, off, lim)),
                Some("cryif") => return Ok(named_page("cryif", &autosar.cryif_jobs, off, lim)),
                Some("fee") => return Ok(named_page("fee", &autosar.fee_blocks, off, lim)),
                Some("dcm_sids") => return Ok(named_page("dcm_sids", &autosar.dcm_sids, off, lim)),
                Some("dcm_dids") => return Ok(named_page("dcm_dids", &autosar.dcm_dids, off, lim)),
                Some("dcm_rids") => return Ok(named_page("dcm_rids", &autosar.dcm_rids, off, lim)),
                Some("canif") => return Ok(named_page("canif", &autosar.canif_routes, off, lim)),
                Some("nvm_blocks") => {
                    return Ok(named_page("nvm_blocks", &autosar.nvm_blocks, off, lim));
                }
                Some("dem_dtcs") => return Ok(named_page("dem_dtcs", &autosar.dem_dtcs, off, lim)),
                Some("edges") => return Ok(named_page("edges", &autosar.routing_edges, off, lim)),
                Some("bindings") => {
                    return Ok(named_page("bindings", &autosar.arxml_bindings, off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown bsw_graph view '{other}'. Expected pdur, com, secoc, os, rte, cryif, fee, dcm_sids, dcm_dids, dcm_rids, canif, nvm_blocks, dem_dtcs, edges, or bindings."
                    ));
                }
            }
            Ok(json!({
                "counts": {
                    "dcm_sids": autosar.dcm_sids.len(),
                    "dcm_dids": autosar.dcm_dids.len(),
                    "dcm_rids": autosar.dcm_rids.len(),
                    "canif_routes": autosar.canif_routes.len(),
                    "pdur_routes": autosar.pdur_routes.len(),
                    "com_signals": autosar.com_signals.len(),
                    "secoc_configs": autosar.secoc_configs.len(),
                    "os_objects": autosar.os_objects.len(),
                    "rte_runnables": autosar.rte_runnables.len(),
                    "cryif_jobs": autosar.cryif_jobs.len(),
                    "fee_blocks": autosar.fee_blocks.len(),
                    "nvm_blocks": autosar.nvm_blocks.len(),
                    "dem_dtcs": autosar.dem_dtcs.len(),
                    "routing_edges": autosar.routing_edges.len(),
                    "arxml_bindings": autosar.arxml_bindings.len(),
                },
                "pdur_routes_page": page_items(&autosar.pdur_routes, off, lim),
                "com_signals_page": page_items(&autosar.com_signals, off, lim),
                "secoc_configs_page": page_items(&autosar.secoc_configs, off, lim),
                "os_objects_page": page_items(&autosar.os_objects, off, lim),
                "rte_runnables_page": page_items(&autosar.rte_runnables, off, lim),
                "cryif_jobs_page": page_items(&autosar.cryif_jobs, off, lim),
                "fee_blocks_page": page_items(&autosar.fee_blocks, off, lim),
                "canif_routes_page": page_items(&autosar.canif_routes, off, lim),
                "dcm_sids_page": page_items(&autosar.dcm_sids, off, lim),
                "dcm_dids_page": page_items(&autosar.dcm_dids, off, lim),
                "nvm_blocks_page": page_items(&autosar.nvm_blocks, off, lim),
                "dem_dtcs_page": page_items(&autosar.dem_dtcs, off, lim),
                "routing_edges_page": page_items(&autosar.routing_edges, off, lim),
                "arxml_bindings_page": page_items(&autosar.arxml_bindings, off, lim),
            }))
        }
        "flash_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let report = if let Some(path) = args.image_path.as_deref() {
                let bytes = zeus_core::read_bounded_file(Path::new(path))?;
                inspect_flash_container(&bytes, None)?
            } else if let Some(ws_ref) =
                resolve_multi_core_workspace(document, workspace, args.project_path.as_deref())?
            {
                inspect_workspace_flash(ws_ref.as_workspace())
            } else {
                let doc = document
                    .ok_or("Open a flash container or supply image_path or project_path.")?;
                inspect_layout_flash(&doc.analysis.bytes, &doc.analysis.layout)
            };
            match args.view.as_deref() {
                Some("blocks") => return Ok(named_page("blocks", &report.blocks, off, lim)),
                Some("diagnostics") => {
                    return Ok(named_page("diagnostics", &report.diagnostics, off, lim));
                }
                Some("oem_headers") => {
                    return Ok(named_page("oem_headers", &report.oem_headers, off, lim));
                }
                Some("ucbs") => {
                    return Ok(named_page(
                        "ucbs",
                        &report.boot_security.aurix_ucbs,
                        off,
                        lim,
                    ));
                }
                Some("nxp") => {
                    return Ok(named_page("nxp", &report.boot_security.nxp_boot, off, lim));
                }
                Some("rh850") => {
                    return Ok(named_page(
                        "rh850",
                        &report.boot_security.rh850_opbt,
                        off,
                        lim,
                    ));
                }
                Some("issues") => {
                    return Ok(named_page("issues", &report.boot_security.issues, off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown flash_inspect view '{other}'. Expected blocks, diagnostics, oem_headers, ucbs, nxp, rh850, or issues."
                    ));
                }
            }
            Ok(json!({
                "container_kind": report.container_kind,
                "sw_part_number": report.sw_part_number,
                "hw_part_number": report.hw_part_number,
                "sw_version": report.sw_version,
                "sha256": report.sha256,
                "signature_present": report.signature_present,
                "global_checksum_expected": report.global_checksum_expected,
                "global_checksum_computed": report.global_checksum_computed,
                "global_checksum_valid": report.global_checksum_valid,
                "blocks_page": page_items(&report.blocks, off, lim),
                "oem_headers_page": page_items(&report.oem_headers, off, lim),
                "diagnostics_page": page_items(&report.diagnostics, off, lim),
                "aurix_ucbs_page": page_items(&report.boot_security.aurix_ucbs, off, lim),
                "nxp_boot_page": page_items(&report.boot_security.nxp_boot, off, lim),
                "rh850_opbt_page": page_items(&report.boot_security.rh850_opbt, off, lim),
                "boot_issues_page": page_items(&report.boot_security.issues, off, lim),
            }))
        }
        "audit_hsm" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let report = if let Some(ws) = workspace {
                audit_hsm_workspace(ws)
            } else if let Some(proj) = args.project_path.as_deref() {
                audit_hsm_workspace(&open_project_workspace(proj)?)
            } else {
                let doc = document.ok_or("Open an ECU binary or supply project_path.")?;
                audit_hsm_analysis(&doc.analysis, "primary")
            };
            match args.view.as_deref() {
                Some("findings") => return Ok(named_page("findings", &report.findings, off, lim)),
                Some("mailbox_accesses") => {
                    return Ok(named_page(
                        "mailbox_accesses",
                        &report.mailbox_accesses,
                        off,
                        lim,
                    ));
                }
                Some("mailbox_edges") => {
                    return Ok(named_page("mailbox_edges", &report.mailbox_edges, off, lim));
                }
                Some("handlers") => {
                    return Ok(named_page("handlers", &report.audited_handlers, off, lim));
                }
                Some("boot_security") => {
                    return Ok(named_page("boot_security", &report.boot_security, off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown audit_hsm view '{other}'. Expected findings, mailbox_accesses, mailbox_edges, handlers, or boot_security."
                    ));
                }
            }
            Ok(json!({
                "summary": report.summary,
                "findings_page": page_items(&report.findings, off, lim),
                "mailbox_accesses_page": page_items(&report.mailbox_accesses, off, lim),
                "mailbox_edges_page": page_items(&report.mailbox_edges, off, lim),
                "audited_handlers_page": page_items(&report.audited_handlers, off, lim),
                "boot_security_page": page_items(&report.boot_security, off, lim),
            }))
        }
        "qnx_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let report: QnxReport = if let Some(img) = args.image_path.as_deref() {
                let bytes =
                    std::fs::read(img).map_err(|e| format!("Read QNX image failed: {e}"))?;
                if bytes.starts_with(b"\x7fELF") {
                    let doc = Document::open(Path::new(img).to_path_buf(), None, None, None)?;
                    analyze_qnx_binary(&doc.analysis, img)
                } else {
                    analyze_qnx_image(&bytes)?
                }
            } else {
                let doc = document.ok_or("Open a QNX ELF binary or supply image_path.")?;
                analyze_qnx_binary(&doc.analysis, "primary")
            };
            match args.view.as_deref() {
                Some("binaries") => return Ok(named_page("binaries", &report.binaries, off, lim)),
                Some("mounts") => return Ok(named_page("mounts", &report.mounts, off, lim)),
                Some("devctl") => {
                    return Ok(named_page("devctl", &report.devctl_commands, off, lim));
                }
                Some("ipc") => return Ok(named_page("ipc", &report.ipc_edges, off, lim)),
                Some("pps") => return Ok(named_page("pps", &report.pps_endpoints, off, lim)),
                Some("findings") => return Ok(named_page("findings", &report.findings, off, lim)),
                Some("entries") => {
                    let empty = Vec::new();
                    let entries = report
                        .ifs
                        .as_ref()
                        .map(|r| &r.entries)
                        .or_else(|| report.qnx6fs.as_ref().map(|r| &r.entries))
                        .unwrap_or(&empty);
                    return Ok(named_page("entries", entries, off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown qnx_inspect view '{other}'. Expected binaries, mounts, devctl, ipc, pps, findings, or entries."
                    ));
                }
            }
            Ok(json!({
                "source_kind": report.source_kind,
                "summary": report.summary,
                "ifs_compression": report.ifs.as_ref().map(|r| &r.compression),
                "qnx6fs_superblock": report.qnx6fs.as_ref().map(|r| &r.superblock),
                "binaries_page": page_items(&report.binaries, off, lim),
                "mounts_page": page_items(&report.mounts, off, lim),
                "devctl_commands_page": page_items(&report.devctl_commands, off, lim),
                "ipc_edges_page": page_items(&report.ipc_edges, off, lim),
                "pps_endpoints_page": page_items(&report.pps_endpoints, off, lim),
                "findings_page": page_items(&report.findings, off, lim),
            }))
        }
        "aaos_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let report: AaosReport = if let Some(img) = args.image_path.as_deref() {
                let p = Path::new(img);
                let head = std::fs::read(p).map_err(|e| format!("Read AAOS image failed: {e}"))?;
                if head.starts_with(b"\x7fELF") {
                    let doc = Document::open(p.to_path_buf(), None, None, None)?;
                    let brep = analyze_vhal_binary(&doc.analysis, img, &[], &[], None, &[], None);
                    let mut rep = AaosReport {
                        source_kind: "elf".into(),
                        ..Default::default()
                    };
                    rep.handlers = brep.handlers.clone();
                    rep.bridges = brep.bridges.clone();
                    rep.findings = brep.findings.clone();
                    rep.summary.binaries_analyzed = 1;
                    rep.summary.vhal_binaries = usize::from(brep.is_vhal);
                    rep.summary.recovered_handlers = rep.handlers.len();
                    rep.summary.bridges_found = rep.bridges.len();
                    rep.summary.finding_count = rep.findings.len();
                    rep.binaries.push(brep);
                    rep
                } else {
                    inspect_aaos_image(
                        p,
                        args.partition.as_deref(),
                        args.cow_path.as_deref().map(Path::new),
                    )?
                }
            } else {
                let doc = document.ok_or("Open an AAOS VHAL ELF binary or supply image_path.")?;
                let brep = analyze_vhal_binary(&doc.analysis, "primary", &[], &[], None, &[], None);
                let mut rep = AaosReport {
                    source_kind: "elf".into(),
                    ..Default::default()
                };
                rep.handlers = brep.handlers.clone();
                rep.bridges = brep.bridges.clone();
                rep.findings = brep.findings.clone();
                rep.summary.binaries_analyzed = 1;
                rep.summary.vhal_binaries = usize::from(brep.is_vhal);
                rep.summary.recovered_handlers = rep.handlers.len();
                rep.summary.bridges_found = rep.bridges.len();
                rep.summary.finding_count = rep.findings.len();
                rep.binaries.push(brep);
                rep
            };
            match args.view.as_deref() {
                Some("entries") => {
                    let empty = Vec::new();
                    let entries = report.erofs.as_ref().map(|e| &e.entries).unwrap_or(&empty);
                    return Ok(named_page("entries", entries, off, lim));
                }
                Some("vab_deltas") => {
                    let empty = Vec::new();
                    let deltas = report
                        .vab_delta
                        .as_ref()
                        .map(|d| &d.file_deltas)
                        .unwrap_or(&empty);
                    return Ok(named_page("vab_deltas", deltas, off, lim));
                }
                Some("vhal_handlers") => {
                    return Ok(named_page("vhal_handlers", &report.handlers, off, lim));
                }
                Some("bridges") => return Ok(named_page("bridges", &report.bridges, off, lim)),
                Some("findings") => return Ok(named_page("findings", &report.findings, off, lim)),
                Some("binaries") => return Ok(named_page("binaries", &report.binaries, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown aaos_inspect view '{other}'. Expected entries, vab_deltas, vhal_handlers, bridges, findings, or binaries."
                    ));
                }
            }
            Ok(json!({
                "source_kind": report.source_kind,
                "partition": report.partition,
                "avb": report.avb,
                "erofs_superblock": report.erofs.as_ref().map(|e| &e.superblock),
                "vab_delta": report.vab_delta,
                "summary": report.summary,
                "binaries_page": page_items(&report.binaries, off, lim),
                "handlers_page": page_items(&report.handlers, off, lim),
                "bridges_page": page_items(&report.bridges, off, lim),
                "findings_page": page_items(&report.findings, off, lim),
            }))
        }
        "adaptive_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let owned_doc;
            let doc_ref = if let Some(d) = document {
                d
            } else if let Some(bin) = args
                .adaptive_binary_path
                .as_deref()
                .or(args.image_path.as_deref())
            {
                owned_doc = Document::open(Path::new(bin).to_path_buf(), None, None, None)?;
                &owned_doc
            } else {
                return Err("Open an Adaptive AUTOSAR binary or supply image_path.".into());
            };
            let manifest_opt = load_adaptive_manifest_opt(args.manifest_path.as_deref())?;
            let capture_opt = load_bus_capture_opt(args.capture_path.as_deref())?;
            let report = analyze_adaptive_autosar(
                &doc_ref.analysis,
                args.adaptive_binary_path
                    .as_deref()
                    .or(args.image_path.as_deref())
                    .unwrap_or("primary"),
                capture_opt.as_ref(),
                manifest_opt.as_ref(),
            );
            match args.view.as_deref() {
                Some("services") => return Ok(named_page("services", &report.services, off, lim)),
                Some("methods") => {
                    let methods: Vec<_> = report
                        .services
                        .iter()
                        .flat_map(|s| s.methods.iter().chain(s.events.iter()))
                        .collect();
                    return Ok(named_page("methods", &methods, off, lim));
                }
                Some("vtables") => return Ok(named_page("vtables", &report.vtables, off, lim)),
                Some("diag") => return Ok(named_page("diag", &report.diag_handlers, off, lim)),
                Some("exec") => return Ok(named_page("exec", &report.exec_hooks, off, lim)),
                Some("pcap") => {
                    return Ok(named_page("pcap", &report.pcap_correlations, off, lim));
                }
                Some("sd") => {
                    return Ok(named_page("sd", &report.someip_sd_services, off, lim));
                }
                Some("classic_gateway") => {
                    return Ok(named_page(
                        "classic_gateway",
                        &report.classic_gateway_edges,
                        off,
                        lim,
                    ));
                }
                Some("findings") => {
                    return Ok(named_page("findings", &report.iam_findings, off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown adaptive_inspect view '{other}'. Expected services, methods, vtables, diag, exec, pcap, sd, classic_gateway, or findings."
                    ));
                }
            }
            Ok(json!({
                "binary_name": report.binary_name,
                "architecture": report.architecture,
                "decoy_vtables_filtered": report.decoy_vtables_filtered,
                "manifest_bound_count": report.manifest_bound_count,
                "blind_only_count": report.blind_only_count,
                "summary": report.summary,
                "vtables_page": page_items(&report.vtables, off, lim),
                "services_page": page_items(&report.services, off, lim),
                "diag_handlers_page": page_items(&report.diag_handlers, off, lim),
                "exec_hooks_page": page_items(&report.exec_hooks, off, lim),
                "classic_gateway_edges_page": page_items(&report.classic_gateway_edges, off, lim),
                "pcap_correlations_page": page_items(&report.pcap_correlations, off, lim),
                "someip_sd_services_page": page_items(&report.someip_sd_services, off, lim),
                "iam_findings_page": page_items(&report.iam_findings, off, lim),
            }))
        }
        "sdv_graph" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let has_inputs = args.qnx_image_path.is_some()
                || args.aaos_image_path.is_some()
                || args.adaptive_binary_path.is_some()
                || args.ecu_binary_path.is_some()
                || args.capture_path.is_some()
                || document.is_some();
            let report = if !has_inputs && let Some(proj) = args.project_path.as_deref() {
                load_sdv_graph_from_project(Path::new(proj))?
            } else {
                let (ecu_doc_owned, ecu_triage) = open_optional_ecu_doc(&args, document)?;
                let ecu_analysis =
                    ecu_doc_owned
                        .as_ref()
                        .map(|d| d.analysis.as_ref())
                        .or_else(|| {
                            (args.ecu_binary_path.is_none() && args.adaptive_binary_path.is_none())
                                .then_some(document.map(|d| d.analysis.as_ref()))
                                .flatten()
                        });
                let (p6_opts, _) = build_bus_security_options(
                    &args,
                    capture_options,
                    ecu_analysis,
                    ecu_triage.as_ref(),
                )?;
                let full_capture = if let Some(cap_path) = args.capture_path.as_deref() {
                    let p = Path::new(cap_path);
                    let is_large = p.metadata().map(|m| m.len()).unwrap_or(0) > 16 * 1024 * 1024;
                    if is_mdf4_file(p) && is_large {
                        let rep = audit_capture_file(p, &p6_opts)?;
                        Some(streaming_report_to_summary_capture(&rep))
                    } else {
                        let bytes = read_capture_file(Some(cap_path))?;
                        Some(parse_capture_p6(&bytes, Some(cap_path), &p6_opts)?)
                    }
                } else {
                    None
                };

                let qnx_rep = if let Some(qimg) = args.qnx_image_path.as_deref() {
                    let bytes =
                        std::fs::read(qimg).map_err(|e| format!("Read QNX image failed: {e}"))?;
                    if bytes.starts_with(b"\x7fELF") {
                        let doc = Document::open(Path::new(qimg).to_path_buf(), None, None, None)?;
                        Some(analyze_qnx_binary(&doc.analysis, qimg))
                    } else {
                        Some(analyze_qnx_image(&bytes)?)
                    }
                } else if let Some(doc) = document
                    && args.aaos_image_path.is_none()
                    && args.adaptive_binary_path.is_none()
                    && args.ecu_binary_path.is_none()
                {
                    let q = analyze_qnx_binary(&doc.analysis, "primary");
                    (q.binaries.iter().any(|b| b.is_qnx)
                        || !q.mounts.is_empty()
                        || !q.ipc_edges.is_empty()
                        || !q.findings.is_empty())
                    .then_some(q)
                } else {
                    None
                };
                let aaos_rep = if let Some(aimg) = args.aaos_image_path.as_deref() {
                    Some(inspect_aaos_image(
                        Path::new(aimg),
                        args.partition.as_deref(),
                        args.cow_path.as_deref().map(Path::new),
                    )?)
                } else if let Some(doc) = document
                    && args.qnx_image_path.is_none()
                    && args.adaptive_binary_path.is_none()
                    && args.ecu_binary_path.is_none()
                {
                    let vhal_rep =
                        analyze_vhal_binary(&doc.analysis, "primary", &[], &[], None, &[], None);
                    (!vhal_rep.handlers.is_empty() || !vhal_rep.findings.is_empty()).then(|| {
                        AaosReport {
                            source_kind: "elf".into(),
                            handlers: vhal_rep.handlers.clone(),
                            bridges: vhal_rep.bridges.clone(),
                            findings: vhal_rep.findings.clone(),
                            summary: AaosSummary {
                                binaries_analyzed: 1,
                                vhal_binaries: usize::from(vhal_rep.is_vhal),
                                recovered_handlers: vhal_rep.handlers.len(),
                                bridges_found: vhal_rep.bridges.len(),
                                finding_count: vhal_rep.findings.len(),
                                ..Default::default()
                            },
                            binaries: vec![vhal_rep],
                            ..Default::default()
                        }
                    })
                } else {
                    None
                };
                let gw_doc_owned = if let Some(abin) = args.adaptive_binary_path.as_deref() {
                    Some(Document::open(
                        Path::new(abin).to_path_buf(),
                        None,
                        None,
                        None,
                    )?)
                } else {
                    None
                };
                let adaptive_rep = if let Some(gw_doc) = gw_doc_owned.as_ref() {
                    let abin = args.adaptive_binary_path.as_deref().unwrap_or("gateway");
                    let man = load_adaptive_manifest_opt(args.manifest_path.as_deref())?;
                    Some(analyze_adaptive_autosar(
                        &gw_doc.analysis,
                        abin,
                        full_capture.as_ref(),
                        man.as_ref(),
                    ))
                } else if let Some(doc) = document
                    && args.ecu_binary_path.is_none()
                {
                    let man = load_adaptive_manifest_opt(args.manifest_path.as_deref())?;
                    Some(analyze_adaptive_autosar(
                        &doc.analysis,
                        "primary",
                        full_capture.as_ref(),
                        man.as_ref(),
                    ))
                } else {
                    None
                };
                let gw_analysis =
                    gw_doc_owned
                        .as_ref()
                        .map(|d| d.analysis.as_ref())
                        .or_else(|| {
                            (args.ecu_binary_path.is_none())
                                .then_some(document.map(|d| d.analysis.as_ref()))
                                .flatten()
                        });
                let bus_corr = full_capture.as_ref().map(|cap| {
                    correlate_p6_bus_security(
                        gw_analysis,
                        adaptive_rep.as_ref(),
                        ecu_analysis,
                        ecu_triage.as_ref(),
                        cap,
                        p6_opts.fibex.as_ref(),
                    )
                });
                let g = build_sdv_graph_with_bus(
                    qnx_rep,
                    aaos_rep,
                    adaptive_rep,
                    full_capture.as_ref(),
                    bus_corr,
                );
                if let Some(save_path) = args
                    .save_project_path
                    .as_deref()
                    .or(args.project_path.as_deref())
                {
                    save_sdv_graph_to_project(Path::new(save_path), &g)?;
                }
                g
            };
            match args.view.as_deref() {
                Some("nodes") => return Ok(named_page("nodes", &report.nodes, off, lim)),
                Some("edges") => return Ok(named_page("edges", &report.edges, off, lim)),
                Some("attack_chains") => {
                    return Ok(named_page("attack_chains", &report.attack_chains, off, lim));
                }
                Some("findings") => return Ok(named_page("findings", &report.findings, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown sdv_graph view '{other}'. Expected nodes, edges, attack_chains, or findings."
                    ));
                }
            }
            Ok(json!({
                "summary": report.summary,
                "project_saved": args.save_project_path.as_deref().or(args.project_path.as_deref()),
                "bus_security": report.bus_security,
                "nodes_page": page_items(&report.nodes, off, lim),
                "edges_page": page_items(&report.edges, off, lim),
                "attack_chains_page": page_items(&report.attack_chains, off, lim),
                "findings_page": page_items(&report.findings, off, lim),
            }))
        }
        "flexray" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for flexray.")?;
            let (opts, _) = build_bus_security_options(&args, capture_options, None, None)?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            match args.view.as_deref() {
                Some("frames") => return Ok(named_page("frames", &rep.sample_flexray, off, lim)),
                Some("signals") => return Ok(named_page("signals", &rep.fibex_signals, off, lim)),
                Some("schedule") => {
                    if let Some(sched) = &rep.flexray_schedule {
                        let mut page = named_page("schedule", &sched.slots, off, lim);
                        page["cycles_observed"] = json!(sched.cycles_observed);
                        page["inferred_static_slot_limit"] =
                            json!(sched.inferred_static_slot_limit);
                        page["header_crc_errors"] = json!(sched.header_crc_errors);
                        page["frame_crc_errors"] = json!(sched.frame_crc_errors);
                        page["diagnostics"] = json!(sched.diagnostics);
                        return Ok(page);
                    }
                    return Ok(named_page("schedule", &Vec::<Value>::new(), off, lim));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown flexray view '{other}'. Expected frames, signals, or schedule."
                    ));
                }
            }
            Ok(json!({
                "format": rep.format,
                "flexray_frames_count": rep.flexray_frames_count,
                "header_crc_errors": rep.flexray_schedule.as_ref().map_or(0, |s| s.header_crc_errors),
                "frame_crc_errors": rep.flexray_schedule.as_ref().map_or(0, |s| s.frame_crc_errors),
                "schedule": rep.flexray_schedule,
                "signals_page": page_items(&rep.fibex_signals, off, lim),
                "frames_page": page_items(&rep.sample_flexray, off, lim),
            }))
        }
        "canxl" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for canxl.")?;
            let (opts, _) = build_bus_security_options(&args, capture_options, None, None)?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let mut vcid_counts: BTreeMap<u8, usize> = BTreeMap::new();
            let mut sdt_counts: BTreeMap<String, usize> = BTreeMap::new();
            for xl in &rep.sample_canxl {
                *vcid_counts.entry(xl.vcid).or_insert(0) += 1;
                *sdt_counts.entry(format!("0x{:02X}", xl.sdt)).or_insert(0) += 1;
            }
            match args.view.as_deref() {
                Some("frames") => return Ok(named_page("frames", &rep.sample_canxl, off, lim)),
                Some("someip") => return Ok(named_page("someip", &rep.sample_someip, off, lim)),
                Some("doip") => return Ok(named_page("doip", &rep.sample_doip, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown canxl view '{other}'. Expected frames, someip, or doip."
                    ));
                }
            }
            Ok(json!({
                "format": rep.format,
                "canxl_frames_count": rep.canxl_frames_count,
                "vcid_counts": vcid_counts,
                "sdt_counts": sdt_counts,
                "unwrapped_ethernet_count": rep.ethernet_frames_count,
                "someip_packets_count": rep.someip_packets_count,
                "doip_packets_count": rep.doip_packets_count,
                "frames_page": page_items(&rep.sample_canxl, off, lim),
                "someip_page": page_items(&rep.sample_someip, off, lim),
                "doip_page": page_items(&rep.sample_doip, off, lim),
            }))
        }
        "someip_sd" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for someip_sd.")?;
            let (opts, _) = build_bus_security_options(&args, capture_options, None, None)?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let sd = rep.someip_sd_report.unwrap_or_default();
            match args.view.as_deref() {
                Some("entries") | Some("offers") => {
                    return Ok(named_page("offers", &sd.active_offers, off, lim));
                }
                Some("subscriptions") => {
                    return Ok(named_page("subscriptions", &sd.subscriptions, off, lim));
                }
                Some("anomalies") => return Ok(named_page("anomalies", &sd.anomalies, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown someip_sd view '{other}'. Expected entries, offers, subscriptions, or anomalies."
                    ));
                }
            }
            Ok(json!({
                "messages_count": sd.messages_count,
                "entries_count": sd.entries_count,
                "active_offers_count": sd.active_offers.len(),
                "subscriptions_count": sd.subscriptions.len(),
                "anomalies_count": sd.anomalies.len(),
                "reboot_resets": sd.reboot_resets,
                "ttl_expirations": sd.ttl_expirations,
                "active_offers_page": page_items(&sd.active_offers, off, lim),
                "subscriptions_page": page_items(&sd.subscriptions, off, lim),
                "anomalies_page": page_items(&sd.anomalies, off, lim),
            }))
        }
        "tls_sessions" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for tls_sessions.")?;
            let (opts, _) = build_bus_security_options(&args, capture_options, None, None)?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            match args.view.as_deref() {
                Some("sessions") => return Ok(named_page("sessions", &rep.tls_sessions, off, lim)),
                Some("doip") => return Ok(named_page("doip", &rep.sample_doip, off, lim)),
                Some("uds") => return Ok(named_page("uds", &rep.sample_uds, off, lim)),
                Some("someip") => return Ok(named_page("someip", &rep.sample_someip, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown tls_sessions view '{other}'. Expected sessions, doip, uds, or someip."
                    ));
                }
            }
            Ok(json!({
                "sessions_count": rep.tls_sessions.len(),
                "doip_packets_count": rep.doip_packets_count,
                "uds_transactions_count": rep.uds_transactions_count,
                "someip_packets_count": rep.someip_packets_count,
                "sessions_page": page_items(&rep.tls_sessions, off, lim),
                "decrypted_doip_page": page_items(&rep.sample_doip, off, lim),
                "decrypted_uds_page": page_items(&rep.sample_uds, off, lim),
                "decrypted_someip_page": page_items(&rep.sample_someip, off, lim),
            }))
        }
        "secoc_audit" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for secoc_audit.")?;
            let (ecu_doc_owned, ecu_triage) = open_optional_ecu_doc(&args, document)?;
            let ecu_analysis = ecu_doc_owned
                .as_ref()
                .map(|d| d.analysis.as_ref())
                .or_else(|| document.map(|d| d.analysis.as_ref()));
            let (opts, recovered_keys) = build_bus_security_options(
                &args,
                capture_options,
                ecu_analysis,
                ecu_triage.as_ref(),
            )?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let secoc = rep.secoc_audit.unwrap_or_default();
            match args.view.as_deref() {
                Some("streams") => return Ok(named_page("streams", &secoc.streams, off, lim)),
                Some("alerts") => return Ok(named_page("alerts", &secoc.alerts, off, lim)),
                Some("keys") => return Ok(named_page("keys", &recovered_keys, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown secoc_audit view '{other}'. Expected streams, alerts, or keys."
                    ));
                }
            }
            Ok(json!({
                "total_authenticated_frames": secoc.total_authenticated_frames,
                "valid_frames": secoc.valid_frames,
                "mac_mismatches": secoc.mac_mismatches,
                "freshness_replays": secoc.freshness_replays,
                "freshness_jumps": secoc.freshness_jumps,
                "missing_key_frames": secoc.missing_key_frames,
                "recovered_firmware_keys": recovered_keys,
                "streams_page": page_items(&secoc.streams, off, lim),
                "alerts_page": page_items(&secoc.alerts, off, lim),
            }))
        }
        "e2e_audit" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for e2e_audit.")?;
            let (opts, _) = build_bus_security_options(&args, capture_options, None, None)?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let e2e = rep.e2e_audit.unwrap_or_default();
            match args.view.as_deref() {
                Some("streams") => return Ok(named_page("streams", &e2e.streams, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown e2e_audit view '{other}'. Expected streams."
                    ));
                }
            }
            Ok(json!({
                "protected_streams": e2e.protected_streams,
                "decoy_or_unprotected_streams": e2e.decoy_or_unprotected_streams,
                "total_protected_frames": e2e.total_protected_frames,
                "total_valid_frames": e2e.total_valid_frames,
                "total_crc_errors": e2e.total_crc_errors,
                "total_counter_jumps": e2e.total_counter_jumps,
                "total_counter_repeats": e2e.total_counter_repeats,
                "streams_page": page_items(&e2e.streams, off, lim),
                "faults_page": page_items(&e2e.faults, off, lim),
            }))
        }
        "mdf4_bus" | "mdf4_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for mdf4_inspect.")?;
            let (ecu_doc_owned, ecu_triage) = open_optional_ecu_doc(&args, document)?;
            let ecu_analysis = ecu_doc_owned
                .as_ref()
                .map(|d| d.analysis.as_ref())
                .or_else(|| document.map(|d| d.analysis.as_ref()));
            let (opts, _) = build_bus_security_options(
                &args,
                capture_options,
                ecu_analysis,
                ecu_triage.as_ref(),
            )?;
            let mdf = Mdf4File::open_file(Path::new(path))?;
            let mdf_rep = mdf.report();
            let channels_count = mdf.channels().count();
            match args.view.as_deref() {
                Some("groups") => return Ok(named_page("groups", &mdf_rep.groups, off, lim)),
                Some("channels") => {
                    let chans: Vec<_> = mdf.channels().collect();
                    return Ok(named_page("channels", &chans, off, lim));
                }
                _ => {}
            }
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let e2e = rep.e2e_audit.clone().unwrap_or_default();
            match args.view.as_deref() {
                Some("flexray") => return Ok(named_page("flexray", &rep.sample_flexray, off, lim)),
                Some("canxl") => return Ok(named_page("canxl", &rep.sample_canxl, off, lim)),
                Some("e2e") => return Ok(named_page("e2e", &e2e.streams, off, lim)),
                Some("signals") => return Ok(named_page("signals", &rep.fibex_signals, off, lim)),
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown mdf4_inspect view '{other}'. Expected groups, channels, flexray, canxl, e2e, or signals."
                    ));
                }
            }
            Ok(json!({
                "format": rep.format,
                "file_size_bytes": rep.file_size_bytes,
                "version": mdf_rep.version,
                "groups_count": mdf_rep.groups.len(),
                "channels_count": channels_count,
                "bus_counts": {
                    "total_frames": rep.total_frames,
                    "can": rep.can_frames_count,
                    "canfd": rep.canfd_frames_count,
                    "canxl": rep.canxl_frames_count,
                    "flexray": rep.flexray_frames_count,
                    "lin": rep.lin_frames_count,
                    "ethernet": rep.ethernet_frames_count,
                },
                "flexray_schedule": rep.flexray_schedule,
                "secoc_audit": rep.secoc_audit,
                "e2e_summary": {
                    "protected_streams": e2e.protected_streams,
                    "decoy_or_unprotected_streams": e2e.decoy_or_unprotected_streams,
                    "total_protected_frames": e2e.total_protected_frames,
                    "total_valid_frames": e2e.total_valid_frames,
                    "total_crc_errors": e2e.total_crc_errors,
                    "total_counter_jumps": e2e.total_counter_jumps,
                    "total_counter_repeats": e2e.total_counter_repeats,
                },
                "e2e_streams_page": page_items(&e2e.streams, off, lim),
                "fibex_signals_page": page_items(&rep.fibex_signals, off, lim),
                "groups_page": page_items(&mdf_rep.groups, off, lim),
            }))
        }
        "bus_audit" | "capture_inspect" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let path = args
                .capture_path
                .as_deref()
                .ok_or("Supply capture_path for bus_audit.")?;
            let (ecu_doc_owned, ecu_triage) = open_optional_ecu_doc(&args, document)?;
            let ecu_analysis = ecu_doc_owned
                .as_ref()
                .map(|d| d.analysis.as_ref())
                .or_else(|| {
                    (args.ecu_binary_path.is_none() && args.adaptive_binary_path.is_none())
                        .then_some(document.map(|d| d.analysis.as_ref()))
                        .flatten()
                });
            let gw_doc_owned = if let Some(abin) = args.adaptive_binary_path.as_deref() {
                Some(Document::open(
                    Path::new(abin).to_path_buf(),
                    None,
                    None,
                    None,
                )?)
            } else {
                None
            };
            let (opts, recovered_keys) = build_bus_security_options(
                &args,
                capture_options,
                ecu_analysis,
                ecu_triage.as_ref(),
            )?;
            let rep = audit_capture_file(Path::new(path), &opts)?;
            let corr = if ecu_analysis.is_some() || gw_doc_owned.is_some() {
                let p = Path::new(path);
                let is_large = p.metadata().map(|m| m.len()).unwrap_or(0) > 16 * 1024 * 1024;
                let cap = if is_mdf4_file(p) && is_large {
                    streaming_report_to_summary_capture(&rep)
                } else {
                    let bytes = read_capture_file(Some(path))?;
                    parse_capture_p6(&bytes, Some(path), &opts)?
                };
                let man = load_adaptive_manifest_opt(args.manifest_path.as_deref())?;
                let gw_adaptive = gw_doc_owned.as_ref().map(|gd| {
                    analyze_adaptive_autosar(
                        &gd.analysis,
                        args.adaptive_binary_path.as_deref().unwrap_or("gateway"),
                        Some(&cap),
                        man.as_ref(),
                    )
                });
                let c = correlate_p6_bus_security(
                    gw_doc_owned.as_ref().map(|d| d.analysis.as_ref()),
                    gw_adaptive.as_ref(),
                    ecu_analysis,
                    ecu_triage.as_ref(),
                    &cap,
                    opts.fibex.as_ref(),
                );
                if let Some(save_path) = args
                    .save_project_path
                    .as_deref()
                    .or(args.project_path.as_deref())
                {
                    let g = build_sdv_graph_with_bus(
                        None,
                        None,
                        gw_adaptive,
                        Some(&cap),
                        Some(c.clone()),
                    );
                    save_sdv_graph_to_project(Path::new(save_path), &g)?;
                }
                Some(c)
            } else {
                None
            };
            let sd = rep.someip_sd_report.clone().unwrap_or_default();
            let secoc = rep.secoc_audit.clone().unwrap_or_default();
            let e2e = rep.e2e_audit.clone().unwrap_or_default();
            match args.view.as_deref() {
                Some("flexray") => return Ok(named_page("flexray", &rep.sample_flexray, off, lim)),
                Some("canxl") => return Ok(named_page("canxl", &rep.sample_canxl, off, lim)),
                Some("someip_sd") => {
                    return Ok(named_page("someip_sd", &sd.active_offers, off, lim));
                }
                Some("tls") => return Ok(named_page("tls", &rep.tls_sessions, off, lim)),
                Some("secoc") => return Ok(named_page("secoc", &secoc.alerts, off, lim)),
                Some("e2e") => return Ok(named_page("e2e", &e2e.streams, off, lim)),
                Some("uds") => return Ok(named_page("uds", &rep.sample_uds, off, lim)),
                Some("correlations") => {
                    return Ok(json!({ "view": "correlations", "correlations": corr }));
                }
                None => {}
                Some(other) => {
                    return Err(format!(
                        "Unknown bus_audit view '{other}'. Expected flexray, canxl, someip_sd, tls, secoc, e2e, uds, or correlations."
                    ));
                }
            }
            Ok(json!({
                "format": rep.format,
                "file_size_bytes": rep.file_size_bytes,
                "bus_counts": {
                    "total_frames": rep.total_frames,
                    "can": rep.can_frames_count,
                    "canfd": rep.canfd_frames_count,
                    "canxl": rep.canxl_frames_count,
                    "flexray": rep.flexray_frames_count,
                    "lin": rep.lin_frames_count,
                    "ethernet": rep.ethernet_frames_count,
                    "uds": rep.uds_transactions_count,
                    "doip": rep.doip_packets_count,
                    "someip": rep.someip_packets_count,
                    "someip_sd": rep.someip_sd_entries_count,
                },
                "flexray_schedule": rep.flexray_schedule,
                "fibex_signals_page": page_items(&rep.fibex_signals, off, lim),
                "someip_sd": sd,
                "tls_sessions": rep.tls_sessions,
                "decrypted_doip_page": page_items(&rep.sample_doip, off, lim),
                "decrypted_uds_page": page_items(&rep.sample_uds, off, lim),
                "decrypted_someip_page": page_items(&rep.sample_someip, off, lim),
                "secoc_audit": secoc,
                "recovered_firmware_keys": recovered_keys,
                "e2e_audit": {
                    "protected_streams": e2e.protected_streams,
                    "decoy_or_unprotected_streams": e2e.decoy_or_unprotected_streams,
                    "total_protected_frames": e2e.total_protected_frames,
                    "total_valid_frames": e2e.total_valid_frames,
                    "total_crc_errors": e2e.total_crc_errors,
                    "total_counter_jumps": e2e.total_counter_jumps,
                    "total_counter_repeats": e2e.total_counter_repeats,
                },
                "e2e_streams_page": page_items(&e2e.streams, off, lim),
                "correlations": corr,
                "project_saved": args.save_project_path.as_deref().or(args.project_path.as_deref()),
            }))
        }
        "hil_restbus" | "hil_mitm" | "hil_virtual_ecu" | "hil_coverage" | "hil_xcp"
        | "hil_script" => crate::ecu_hil::run_hil_action(document, args),
        "rehost" | "fuzz" | "mmio_models" | "export_subsystem" => {
            crate::ecu_rehost::run_rehost_action(document, args)
        }
        "vehicle_build"
        | "vehicle_paths"
        | "vehicle_replay"
        | "vehicle_report"
        | "vehicle_verify_bundle" => crate::ecu_vehicle::run_vehicle_action(document, args),
        other => Err(format!(
            "Unknown zeus_ecu action '{other}'. Expected one of: triage, sda_resolve, maps, migrate_a2l, autosar, bsw_graph, flash_inspect, audit_hsm, qnx_inspect, aaos_inspect, adaptive_inspect, sdv_graph, parse_bus, mdf4_channels, frame_re, correlate, verify_handler, flexray, canxl, someip_sd, tls_sessions, secoc_audit, e2e_audit, mdf4_bus, mdf4_inspect, bus_audit, capture_inspect, hil_restbus, hil_mitm, hil_virtual_ecu, hil_coverage, hil_xcp, hil_script, rehost, fuzz, mmio_models, export_subsystem, vehicle_build, vehicle_paths, vehicle_replay, vehicle_report, vehicle_verify_bundle."
        )),
    }
}

pub(crate) fn load_adaptive_manifest_opt(
    path_spec: Option<&str>,
) -> Result<Option<AdaptiveManifest>, String> {
    let Some(spec) = path_spec else {
        return Ok(None);
    };
    let mut merged = AdaptiveManifest::default();
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let txt = std::fs::read_to_string(part)
            .map_err(|e| format!("Read Adaptive manifest '{part}' failed: {e}"))?;
        let parsed = parse_adaptive_manifest_json(&txt)?;
        merged.merge(parsed);
    }
    Ok(Some(merged))
}

fn load_bus_capture_opt(path_spec: Option<&str>) -> Result<Option<BusCapture>, String> {
    let Some(path) = path_spec else {
        return Ok(None);
    };
    let bytes = std::fs::read(path).map_err(|e| format!("Read capture '{path}' failed: {e}"))?;
    let cap = parse_capture_with_options(&bytes, Some(path), CalibrationCaptureOptions::default())?;
    Ok(Some(cap))
}

#[cfg(test)]
mod p2_tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::RawOptions;
    use zeus_decompiler::{DifferentialVector, ExportMemory, export_compilable_c_project};
    use zeus_dynamic::EmuStopReason;

    fn make_be_arm_elf(code_and_pool: &[u8], base: u32, is_be8: bool) -> Vec<u8> {
        // Minimal ET_EXEC ELF32 big-endian ARM image with one PT_LOAD RWE segment.
        let ehsize = 52u32;
        let phsize = 32u32;
        let shsize = 40u32;
        let shstrtab = b"\0.text\0.shstrtab\0";
        let text_off = ehsize + phsize;
        let str_off = text_off + code_and_pool.len() as u32;
        let sh_off = (str_off + shstrtab.len() as u32 + 3) & !3;
        let total = sh_off + 3 * shsize;
        let mut out = vec![0u8; total as usize];
        // e_ident
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 1; // ELFCLASS32
        out[5] = 2; // ELFDATA2MSB (big-endian)
        out[6] = 1; // EV_CURRENT
        let w16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
        };
        let w32 = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        w16(&mut out, 16, 2); // ET_EXEC
        w16(&mut out, 18, 40); // EM_ARM
        w32(&mut out, 20, 1);
        w32(&mut out, 24, base); // e_entry
        w32(&mut out, 28, ehsize); // e_phoff
        w32(&mut out, 32, sh_off); // e_shoff
        let flags = 0x0500_0000u32 | if is_be8 { 0x0080_0000 } else { 0 };
        w32(&mut out, 36, flags); // e_flags (EF_ARM_EABI_VER5 | optional EF_ARM_BE8)
        w16(&mut out, 40, ehsize as u16);
        w16(&mut out, 42, phsize as u16);
        w16(&mut out, 44, 1); // e_phnum
        w16(&mut out, 46, shsize as u16);
        w16(&mut out, 48, 3); // e_shnum
        w16(&mut out, 50, 2); // e_shstrndx
        // PT_LOAD
        w32(&mut out, ehsize as usize, 1);
        w32(&mut out, ehsize as usize + 4, text_off);
        w32(&mut out, ehsize as usize + 8, base);
        w32(&mut out, ehsize as usize + 12, base);
        w32(&mut out, ehsize as usize + 16, code_and_pool.len() as u32);
        w32(&mut out, ehsize as usize + 20, code_and_pool.len() as u32);
        w32(&mut out, ehsize as usize + 24, 7); // PF_R|PF_W|PF_X
        w32(&mut out, ehsize as usize + 28, 4);
        // .text + .shstrtab
        out[text_off as usize..text_off as usize + code_and_pool.len()]
            .copy_from_slice(code_and_pool);
        out[str_off as usize..str_off as usize + shstrtab.len()].copy_from_slice(shstrtab);
        // sh[1] = .text
        let s1 = (sh_off + shsize) as usize;
        w32(&mut out, s1, 1);
        w32(&mut out, s1 + 4, 1); // SHT_PROGBITS
        w32(&mut out, s1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
        w32(&mut out, s1 + 12, base);
        w32(&mut out, s1 + 16, text_off);
        w32(&mut out, s1 + 20, code_and_pool.len() as u32);
        w32(&mut out, s1 + 32, 4);
        // sh[2] = .shstrtab
        let s2 = (sh_off + 2 * shsize) as usize;
        w32(&mut out, s2, 7);
        w32(&mut out, s2 + 4, 3); // SHT_STRTAB
        w32(&mut out, s2 + 16, str_off);
        w32(&mut out, s2 + 20, shstrtab.len() as u32);
        out
    }

    fn verify_zir_and_c11_parity(
        analysis: &Analysis,
        entry: u64,
        init_regs: &[(&str, u64)],
        init_mem: &[(u64, &[u8])],
        expected_mem: &[(u64, &[u8])],
        expected_ret: u64,
        out_dir: &Path,
    ) {
        let mode = analysis.layout.architecture_at(entry);
        let regs_map: BTreeMap<String, u64> =
            init_regs.iter().map(|&(k, v)| (k.to_owned(), v)).collect();
        let mem_vec: Vec<(u64, Vec<u8>)> = init_mem
            .iter()
            .map(|&(addr, bytes)| (addr, bytes.to_vec()))
            .collect();
        let (res, mem_ok) = emulate_analysis_with_hooks(
            analysis,
            entry,
            &regs_map,
            &mem_vec,
            50_000,
            false,
            |_| {},
            |emu| {
                expected_mem
                    .iter()
                    .all(|&(addr, bytes)| emu.read_memory(addr, bytes.len()) == bytes)
            },
        )
        .expect("zir emulate");
        assert_eq!(res.unlifted_steps, 0, "{mode:?} had unlifted ZIR steps");
        assert!(
            matches!(res.stop_reason, EmuStopReason::Returned(_)),
            "{mode:?} stop reason: {:?}",
            res.stop_reason
        );
        assert_eq!(
            res.return_value & 0xFFFF_FFFF,
            expected_ret & 0xFFFF_FFFF,
            "{mode:?} ZIR return mismatch; decoded={:?}, stop={:?}, regs={:?}",
            analysis
                .instructions
                .iter()
                .map(|i| (i.address, i.size, &i.mnemonic, &i.operands))
                .collect::<Vec<_>>(),
            res.stop_reason,
            res.final_state.registers,
        );
        assert!(mem_ok, "{mode:?} ZIR memory mismatch");

        let vector = DifferentialVector {
            function_va: entry,
            initial_registers: regs_map,
            initial_memory: init_mem
                .iter()
                .map(|&(address, bytes)| ExportMemory {
                    address,
                    bytes: bytes.to_vec(),
                })
                .collect(),
            expected_return: Some(res.return_value),
            expected_registers: BTreeMap::new(),
            expected_memory: expected_mem
                .iter()
                .map(|&(address, bytes)| ExportMemory {
                    address,
                    bytes: bytes.to_vec(),
                })
                .collect(),
            mmio: Default::default(),
            expected_mmio_writes: Vec::new(),
        };
        let report = export_compilable_c_project(
            analysis,
            None,
            out_dir,
            &ExportCOptions {
                verify_compile: true,
                function_filter: Some(vec![entry]),
                expand_callees: true,
                differential_vectors: vec![vector],
                ..ExportCOptions::default()
            },
        )
        .expect("export c project");
        assert_eq!(
            report.compile_ok,
            Some(true),
            "{mode:?} C compile failed: {:?}",
            report.compile_stderr
        );
        assert_eq!(
            report.differential_ok,
            Some(true),
            "{mode:?} C differential mismatch: {:?}",
            report.harness_output
        );
    }

    #[test]
    fn ecu_isas_zir_and_strict_c11_differential() {
        let dir = std::env::temp_dir().join(format!("hoz_p2_parity_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        // 1. ARM Cortex-R5 BE-32 & BE-8: ldr r1, [pc, #0]; add r0, r0, r1; bx lr; .word 0x12345678
        // Note: at 0x1000, pc = 0x1008; pool word is at 0x100C, so offset = #4 (0xE59F1004).
        let be32_bytes = [
            0xE5u8, 0x9F, 0x10, 0x04, // ldr r1, [pc, #4] (BE code)
            0xE0, 0x80, 0x00, 0x01, // add r0, r0, r1
            0xE1, 0x2F, 0xFF, 0x1E, // bx lr
            0x12, 0x34, 0x56, 0x78, // BE literal pool
        ];
        let be32_elf = make_be_arm_elf(&be32_bytes, 0x1000, false);
        let be32 = Analysis::analyze(Arc::from(be32_elf), None, None).expect("be32");
        assert!(!be32.layout.elf_arm_be8);
        verify_zir_and_c11_parity(
            &be32,
            0x1000,
            &[("r0", 0x100)],
            &[],
            &[],
            0x1234_5778,
            &dir.join("c_be32"),
        );

        let be8_bytes = [
            0x04u8, 0x10, 0x9F, 0xE5, // ldr r1, [pc, #4] (LE code for BE-8)
            0x01, 0x00, 0x80, 0xE0, // add r0, r0, r1
            0x1E, 0xFF, 0x2F, 0xE1, // bx lr
            0x12, 0x34, 0x56, 0x78, // BE literal pool
        ];
        let be8_elf = make_be_arm_elf(&be8_bytes, 0x1000, true);
        let be8 = Analysis::analyze(Arc::from(be8_elf), None, None).expect("be8");
        assert!(be8.layout.elf_arm_be8);
        verify_zir_and_c11_parity(
            &be8,
            0x1000,
            &[("r0", 0x100)],
            &[],
            &[],
            0x1234_5778,
            &dir.join("c_be8"),
        );

        // 2. TI C2000 (C28x + FPU32 + TMU) in 16-bit word-addressed space:
        //    0x0000: mov32 r1h, *xar4   (0xE231, 0x00B4 -> loads angle 0.125f from word addr 0x0200)
        //    0x0002: sinpuf32 r0h, r1h  (0xE820, 0x0008 -> sin(pi/4) = ~0.70710677f)
        //    0x0004: sqrtf32 r2h, r0h   (0xE810, 0x0002)
        //    0x0006: mov32 *xar5, r2h   (0xE202, 0x00B5 -> stores result at word addr 0x0202)
        //    0x0008: movl acc, *xar5    (0x06B5 -> return bits in acc)
        //    0x0009: lretr              (0x0006)
        let c28_words: &[u16] = &[
            0xE231, 0x00B4, // mov32 r1h, *xar4
            0xE820, 0x0008, // sinpuf32 r0h, r1h
            0xE810, 0x0002, // sqrtf32 r2h, r0h
            0xE202, 0x00B5, // mov32 *xar5, r2h
            0x06B5, // movl acc, *xar5
            0x0006, // lretr
        ];
        let mut c28_bytes = Vec::with_capacity(c28_words.len() * 2);
        for w in c28_words {
            c28_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let c28 = Analysis::analyze(
            Arc::from(c28_bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::TiC28x,
                base: 0,
                endian: Some(Endian::Little),
            }),
        )
        .expect("c28");
        let angle_bits = 0.125_f32.to_bits().to_le_bytes();
        let expected_bits = (core::f64::consts::FRAC_1_SQRT_2 as f32).sqrt().to_bits();
        let expected_word = expected_bits.to_le_bytes();
        // Check exact polynomial + sqrtf output matches between ZIR and C11 (0 ULP drift!).
        verify_zir_and_c11_parity(
            &c28,
            0x0000,
            &[("xar4", 0x0200), ("xar5", 0x0202)],
            &[(0x0200, &angle_bits)],
            &[(0x0202, &expected_word)],
            u64::from(expected_bits),
            &dir.join("c_c28x"),
        );

        // 3. Bosch GTM MCS:
        //    MRD r1, 0x2000; MOVL r2, #10; ADD r1, r2; JBS r1, #0, 0x18; ADDL r1, #1;
        //    @0x14: BWR r1, 0x2004; MOV r0, r1; RET
        let gtm_words: &[u32] = &[
            0x8100_2000, // 0x00: MRD r1, 0x2000
            0x1200_000A, // 0x04: MOVL r2, #10
            0xF112_0000, // 0x08: ADD r1, r2
            0xD110_0014, // 0x0C: JBS r1, #0, 0x14
            0x2100_0001, // 0x10: ADDL r1, #1
            0xB100_2004, // 0x14: BWR r1, 0x2004
            0xF001_0000, // 0x18: MOV r0, r1
            0x0300_0000, // 0x1C: RET
        ];
        let mut gtm_bytes = Vec::new();
        for w in gtm_words {
            gtm_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let gtm = Analysis::analyze(
            Arc::from(gtm_bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::GtmMcs,
                base: 0,
                endian: Some(Endian::Little),
            }),
        )
        .expect("gtm");
        // Input 5 + 10 = 15 (bit 0 set -> skips ADDL #1 -> stores 15 at 0x2004, returns 15)
        verify_zir_and_c11_parity(
            &gtm,
            0x0000,
            &[],
            &[(0x2000, &5u32.to_le_bytes())],
            &[(0x2004, &15u32.to_le_bytes())],
            15,
            &dir.join("c_gtm"),
        );

        // 4. Renesas RL78 (bank switching SEL RB1/RB0 + ES: 20-bit far read + MULU/DIVHU + RET):
        let rl78_bytes: &[u8] = &[
            0x41, 0x02, // MOV ES, #2
            0x36, 0x00, 0x01, // MOVW HL, #0x0100
            0x11, 0x8B, // MOV A, ES:[HL]
            0x50, 0x06, // MOV X, #6
            0xD6, // MULU X
            0x61, 0xDF, // SEL RB1
            0x30, 0x34, 0x12, // MOVW AX, #0x1234
            0x61, 0xCF, // SEL RB0
            0x34, 0x05, 0x00, // MOVW DE, #5
            0xCE, 0xFB, 0x03, // DIVHU
            0x05, // ADDW AX, DE
            0xD7, // RET
        ];
        let rl78 = Analysis::analyze(
            Arc::from(rl78_bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::Rl78,
                base: 0,
                endian: Some(Endian::Little),
            }),
        )
        .expect("rl78");
        verify_zir_and_c11_parity(
            &rl78,
            0x0000,
            &[],
            &[(0x20100, &[7u8])],
            &[],
            10,
            &dir.join("c_rl78"),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_a2l_tool_ports_addresses_and_paginates() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_migrate_a2l_tool_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build v1.0 & v2.0 ARM LE ELFs (.text at 0x1000, .rodata at 0x2000 with shifted offsets)
        let mut v1_code = vec![0u8; 0x20];
        v1_code[0..4].copy_from_slice(&0xE59F_0008u32.to_le_bytes()); // 0x1000: ldr r0, [pc, #8] -> 0x1010
        v1_code[4..8].copy_from_slice(&0xE59F_1008u32.to_le_bytes()); // 0x1004: ldr r1, [pc, #8] -> 0x1014
        v1_code[8..12].copy_from_slice(&0xE12F_FF1Eu32.to_le_bytes()); // 0x1008: bx lr
        v1_code[12..16].copy_from_slice(&0xE1A0_0000u32.to_le_bytes()); // 0x100C: nop
        v1_code[0x10..0x14].copy_from_slice(&0x0000_2000u32.to_le_bytes());
        v1_code[0x14..0x18].copy_from_slice(&0x0000_2020u32.to_le_bytes());
        let mut v1_ro = vec![0u8; 0x40];
        for i in 0..4u16 {
            v1_ro[(i as usize) * 2..(i as usize) * 2 + 2]
                .copy_from_slice(&(100 + i * 20).to_le_bytes());
            v1_ro[0x20 + (i as usize) * 2..0x20 + (i as usize) * 2 + 2]
                .copy_from_slice(&(500 + i * 50).to_le_bytes());
        }

        let mut v2_code = vec![0u8; 0x20];
        v2_code[0..4].copy_from_slice(&0xE59F_0008u32.to_le_bytes()); // 0x1000: ldr r0, [pc, #8] -> 0x1010
        v2_code[4..8].copy_from_slice(&0xE59F_1008u32.to_le_bytes()); // 0x1004: ldr r1, [pc, #8] -> 0x1014
        v2_code[8..12].copy_from_slice(&0xE12F_FF1Eu32.to_le_bytes()); // 0x1008: bx lr
        v2_code[12..16].copy_from_slice(&0xE1A0_0000u32.to_le_bytes()); // 0x100C: nop
        v2_code[0x10..0x14].copy_from_slice(&0x0000_2040u32.to_le_bytes());
        v2_code[0x14..0x18].copy_from_slice(&0x0000_2070u32.to_le_bytes());
        let mut v2_ro = vec![0u8; 0x90];
        for i in 0..4u16 {
            let v1_val = if i == 2 { 155 } else { 100 + i * 20 };
            v2_ro[0x40 + (i as usize) * 2..0x40 + (i as usize) * 2 + 2]
                .copy_from_slice(&v1_val.to_le_bytes());
            v2_ro[0x70 + (i as usize) * 2..0x70 + (i as usize) * 2 + 2]
                .copy_from_slice(&(500 + i * 50).to_le_bytes());
        }

        let a2l_path = dir.join("ecu_v1.a2l");
        let out_a2l = dir.join("ecu_v2.a2l");
        std::fs::write(
            &a2l_path,
            r#"ASAP2_VERSION 1 71
/begin PROJECT P "t"
  /begin MODULE M "m"
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin AXIS_PTS AxV1 "Axis" 0x2020 NO_INPUT_QUANTITY RL_U16 0 NO_COMPU_METHOD 4 0 5000 /end AXIS_PTS
    /begin CHARACTERISTIC CurveV1 "Curve" CURVE 0x2000 RL_U16 0 NO_COMPU_METHOD 0 1000
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 5000 AXIS_PTS_REF AxV1 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin MEASUREMENT MissingMeas "Missing" UWORD NO_COMPU_METHOD 0 0 0 1000 ECU_ADDRESS 0x1FFF /end MEASUREMENT
  /end MODULE
/end PROJECT
"#,
        )
        .unwrap();

        let make_arm_elf = |code: &[u8], rodata: &[u8], base: u32, ro_base: u32| -> Vec<u8> {
            let eh = 52u32;
            let ph = 32u32;
            let sh = 40u32;
            let strs = b"\0.text\0.rodata\0.shstrtab\0";
            let toff = eh + 2 * ph;
            let roff = toff + code.len() as u32;
            let soff = roff + rodata.len() as u32;
            let shoff = (soff + strs.len() as u32 + 3) & !3;
            let mut buf = vec![0u8; (shoff + 4 * sh) as usize];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 1;
            buf[5] = 1;
            buf[6] = 1;
            let w16 =
                |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
            let w32 =
                |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            w16(&mut buf, 16, 2);
            w16(&mut buf, 18, 40);
            w32(&mut buf, 20, 1);
            w32(&mut buf, 24, base);
            w32(&mut buf, 28, eh);
            w32(&mut buf, 32, shoff);
            w32(&mut buf, 36, 0x0500_0000);
            w16(&mut buf, 40, eh as u16);
            w16(&mut buf, 42, ph as u16);
            w16(&mut buf, 44, 2);
            w16(&mut buf, 46, sh as u16);
            w16(&mut buf, 48, 4);
            w16(&mut buf, 50, 3);
            // PT_LOAD 0: .text
            w32(&mut buf, eh as usize, 1);
            w32(&mut buf, eh as usize + 4, toff);
            w32(&mut buf, eh as usize + 8, base);
            w32(&mut buf, eh as usize + 12, base);
            w32(&mut buf, eh as usize + 16, code.len() as u32);
            w32(&mut buf, eh as usize + 20, code.len() as u32);
            w32(&mut buf, eh as usize + 24, 5); // PF_R | PF_X
            w32(&mut buf, eh as usize + 28, 4);
            // PT_LOAD 1: .rodata
            let p1 = eh as usize + ph as usize;
            w32(&mut buf, p1, 1);
            w32(&mut buf, p1 + 4, roff);
            w32(&mut buf, p1 + 8, ro_base);
            w32(&mut buf, p1 + 12, ro_base);
            w32(&mut buf, p1 + 16, rodata.len() as u32);
            w32(&mut buf, p1 + 20, rodata.len() as u32);
            w32(&mut buf, p1 + 24, 4); // PF_R
            w32(&mut buf, p1 + 28, 4);

            buf[toff as usize..toff as usize + code.len()].copy_from_slice(code);
            buf[roff as usize..roff as usize + rodata.len()].copy_from_slice(rodata);
            buf[soff as usize..soff as usize + strs.len()].copy_from_slice(strs);

            let s1 = shoff as usize + sh as usize;
            w32(&mut buf, s1, 1); // .text
            w32(&mut buf, s1 + 4, 1);
            w32(&mut buf, s1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
            w32(&mut buf, s1 + 12, base);
            w32(&mut buf, s1 + 16, toff);
            w32(&mut buf, s1 + 20, code.len() as u32);
            w32(&mut buf, s1 + 32, 4);

            let s2 = s1 + sh as usize;
            w32(&mut buf, s2, 7); // .rodata
            w32(&mut buf, s2 + 4, 1);
            w32(&mut buf, s2 + 8, 2); // SHF_ALLOC (RO)
            w32(&mut buf, s2 + 12, ro_base);
            w32(&mut buf, s2 + 16, roff);
            w32(&mut buf, s2 + 20, rodata.len() as u32);
            w32(&mut buf, s2 + 32, 4);

            let s3 = s2 + sh as usize;
            w32(&mut buf, s3, 15); // .shstrtab
            w32(&mut buf, s3 + 4, 3);
            w32(&mut buf, s3 + 16, soff);
            w32(&mut buf, s3 + 20, strs.len() as u32);
            w32(&mut buf, s3 + 32, 1);
            buf
        };
        let elf1 = dir.join("v1.elf");
        let elf2 = dir.join("v2.elf");
        std::fs::write(&elf1, make_arm_elf(&v1_code, &v1_ro, 0x1000, 0x2000)).unwrap();
        std::fs::write(&elf2, make_arm_elf(&v2_code, &v2_ro, 0x1000, 0x2000)).unwrap();

        let doc1 = Document::open(elf1, None, None, None).unwrap();
        let page0 = run_ecu_tool_with_notes(
            Some(&doc1),
            EcuArgs {
                action: "migrate_a2l".into(),
                a2l_path: Some(a2l_path.to_string_lossy().into_owned()),
                target_binary_path: Some(elf2.to_string_lossy().into_owned()),
                export_a2l_path: Some(out_a2l.to_string_lossy().into_owned()),
                limit: Some(2),
                offset: Some(0),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(page0["total_entries"], 3);
        assert_eq!(page0["entries"].as_array().unwrap().len(), 2);
        assert_eq!(page0["entries_page"]["next_offset"], 2);
        assert_eq!(page0["migrated_count"], 2);
        assert_eq!(page0["unmatched_count"], 1);
        assert!(page0["ported_a2l"].as_str().is_some());

        let page1 = run_ecu_tool_with_notes(
            Some(&doc1),
            EcuArgs {
                action: "migrate_a2l".into(),
                a2l_path: Some(a2l_path.to_string_lossy().into_owned()),
                target_binary_path: Some(elf2.to_string_lossy().into_owned()),
                limit: Some(2),
                offset: Some(2),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(page1["entries"].as_array().unwrap().len(), 1);
        assert!(page1.get("ported_a2l").is_none());

        let ported_text = std::fs::read_to_string(&out_a2l).unwrap();
        let parsed = zeus_firmware::automotive::parse_a2l(&ported_text).unwrap();
        assert_eq!(
            parsed
                .characteristics
                .iter()
                .find(|c| c.name == "CurveV1")
                .unwrap()
                .address,
            0x2040
        );
        assert_eq!(
            parsed
                .axis_pts
                .iter()
                .find(|a| a.name == "AxV1")
                .unwrap()
                .address,
            0x2070
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bsw_graph_flash_inspect_and_audit_hsm_paginate() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_p4_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build minimal VBF container + test flash_inspect
        let mut vbf = b"vbf_version = 2.4;\nheader {\n  sw_part_number = \"P4-TEST\";\n  data_format_identifier = 0x00;\n  file_checksum = 0xDEADBEEF;\n}\n".to_vec();
        vbf.extend_from_slice(&0x8000_0000u32.to_be_bytes());
        vbf.extend_from_slice(&4u32.to_be_bytes());
        vbf.extend_from_slice(&[0x82, 0x72, 0x00, 0x90]);
        vbf.extend_from_slice(&0u16.to_be_bytes()); // bad crc16
        let vbf_path = dir.join("bad.vbf");
        std::fs::write(&vbf_path, &vbf).unwrap();

        let flash_res = run_ecu_tool(
            None,
            EcuArgs {
                action: "flash_inspect".into(),
                image_path: Some(vbf_path.to_string_lossy().into_owned()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(flash_res["container_kind"], "Ford/Volvo VBF");
        assert_eq!(flash_res["global_checksum_valid"], false);
        assert!(flash_res["diagnostics_page"]["total"].as_u64().unwrap() >= 1);

        // Build Thumb-2 ELF with 3 PduR routes + Dcm SID table (0x23 unauthenticated) -> test bsw_graph & audit_hsm pagination
        let base = 0x0800_0000u32;
        let ro_base = 0x0802_0000u32;
        let code = [0x01u8, 0x20, 0x70, 0x47, 0x00, 0x20, 0x70, 0x47];
        let mut ro = vec![0xFFu8; 0x100];
        for i in 0..3u16 {
            let off = usize::from(i) * 12;
            ro[off..off + 2].copy_from_slice(&(i + 1).to_le_bytes());
            ro[off + 2..off + 4].copy_from_slice(&(i + 10).to_le_bytes());
            ro[off + 4..off + 6].copy_from_slice(&50u16.to_le_bytes()); // Com
            ro[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
            ro[off + 8..off + 12].copy_from_slice(&(base + 1).to_le_bytes());
        }
        // Dcm SID table at 0x60: 0x10, 0x22, 0x23 (sec=0 -> finding)
        for (i, sid) in [0x10u8, 0x22, 0x23].into_iter().enumerate() {
            let off = 0x60 + i * 8;
            ro[off] = sid;
            ro[off + 1] = 0x03;
            ro[off + 2] = 0x00;
            ro[off + 3] = 0x00;
            ro[off + 4..off + 8].copy_from_slice(&(base + 1).to_le_bytes());
        }
        let elf_path = dir.join("bsw.elf");
        let elf_bytes = {
            let mut buf = vec![0u8; 0x300];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 1;
            buf[5] = 1;
            buf[6] = 1;
            buf[16..18].copy_from_slice(&2u16.to_le_bytes());
            buf[18..20].copy_from_slice(&40u16.to_le_bytes());
            buf[20..24].copy_from_slice(&1u32.to_le_bytes());
            buf[24..28].copy_from_slice(&(base + 1).to_le_bytes());
            buf[28..32].copy_from_slice(&52u32.to_le_bytes());
            buf[42..44].copy_from_slice(&32u16.to_le_bytes());
            buf[44..46].copy_from_slice(&2u16.to_le_bytes());
            let mut ph = |idx: usize, off: u32, va: u32, sz: u32, flags: u32| {
                let p = 52 + idx * 32;
                buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&off.to_le_bytes());
                buf[p + 8..p + 12].copy_from_slice(&va.to_le_bytes());
                buf[p + 12..p + 16].copy_from_slice(&va.to_le_bytes());
                buf[p + 16..p + 20].copy_from_slice(&sz.to_le_bytes());
                buf[p + 20..p + 24].copy_from_slice(&sz.to_le_bytes());
                buf[p + 24..p + 28].copy_from_slice(&flags.to_le_bytes());
                buf[p + 28..p + 32].copy_from_slice(&4u32.to_le_bytes());
            };
            ph(0, 0x100, base, code.len() as u32, 5);
            ph(1, 0x140, ro_base, ro.len() as u32, 4);
            buf[0x100..0x100 + code.len()].copy_from_slice(&code);
            buf[0x140..0x140 + ro.len()].copy_from_slice(&ro);
            buf
        };
        std::fs::write(&elf_path, elf_bytes).unwrap();
        let doc = Document::open(elf_path, None, None, None).unwrap();

        let bsw_page0 = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "bsw_graph".into(),
                view: Some("pdur".into()),
                limit: Some(2),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(bsw_page0["total"], 3);
        assert_eq!(bsw_page0["next_offset"], 2);
        assert_eq!(bsw_page0["items"].as_array().unwrap().len(), 2);

        let audit_res = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "audit_hsm".into(),
                view: Some("findings".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(audit_res["total"].as_u64().unwrap() >= 1);
        assert_eq!(
            audit_res["items"][0]["id"],
            "unauthenticated_privileged_uds"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sdv_tools_paginate_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ecu_p5_mcp_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut elf = vec![0u8; 0x400];
        elf[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x09");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0x200u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[88..96].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&4u64.to_le_bytes());
        elf[104..112].copy_from_slice(&4u64.to_le_bytes());
        elf[0x200..0x204].copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());

        let elf_path = dir.join("p5_test.elf");
        std::fs::write(&elf_path, &elf).unwrap();
        let doc = Document::open(elf_path.clone(), None, None, None).unwrap();

        let q = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "qnx_inspect".into(),
                view: Some("binaries".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(q["total"], 1);
        assert_eq!(q["items"][0]["is_qnx"], true);

        let a = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "aaos_inspect".into(),
                view: Some("binaries".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(a["total"], 1);

        let ad = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "adaptive_inspect".into(),
                view: Some("vtables".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ad["total"], 0);

        let proj_path = dir.join("sdv.zeusdb");
        let sdv = run_ecu_tool(
            Some(&doc),
            EcuArgs {
                action: "sdv_graph".into(),
                save_project_path: Some(proj_path.display().to_string()),
                limit: Some(2),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        let domains = sdv["summary"]["domains_present"].as_array().unwrap();
        assert!(domains.iter().any(|d| d == "qnx"));
        assert!(domains.iter().any(|d| d == "adaptive_autosar"));
        let reloaded = run_ecu_tool(
            None,
            EcuArgs {
                action: "sdv_graph".into(),
                project_path: Some(proj_path.display().to_string()),
                view: Some("nodes".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(reloaded["total"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bus_security_tools_and_pagination() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ecu_p6_mcp_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let key = [
            0x2Bu8, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF,
            0x4F, 0x3C,
        ];
        let payload = b"SECOC_OK";
        let mac0 = zeus_firmware::automotive::compute_secoc_mac(&key, 0x210, payload, 1, 64);
        let mac1 = zeus_firmware::automotive::compute_secoc_mac(&key, 0x210, payload, 2, 64);
        let mac_bad = [0xAA, 0xBB, 0xCC];
        let fmt_hex = |b: &[u8]| {
            b.iter()
                .map(|x| format!("{x:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let pdu0 = [payload.as_slice(), &1u16.to_be_bytes(), &mac0[..3]].concat();
        let pdu1 = [payload.as_slice(), &2u16.to_be_bytes(), &mac1[..3]].concat();
        let pdu_bad = [b"TAMPERED".as_slice(), &3u16.to_be_bytes(), &mac_bad].concat();

        let asc = format!(
            concat!(
                "base hex timestamps absolute\n",
                "0.001000 Fr 1 A 10 1 8 11 22 33 44 55 66 77 88 Rx\n",
                "0.002000 CANFD 1 Rx 210 1 0 a a {} {} 0 0 1000 0 0 0\n",
                "0.003000 CANFD 1 Rx 210 1 0 a a {} {} 0 0 1000 0 0 0\n",
                "0.004000 CANFD 1 Rx 210 1 0 a a {} {} 0 0 1000 0 0 0\n",
            ),
            pdu0.len(),
            fmt_hex(&pdu0),
            pdu1.len(),
            fmt_hex(&pdu1),
            pdu_bad.len(),
            fmt_hex(&pdu_bad),
        );
        let asc_path = dir.join("p6_test.asc");
        std::fs::write(&asc_path, asc).unwrap();

        let fr = run_ecu_tool(
            None,
            EcuArgs {
                action: "flexray".into(),
                capture_path: Some(asc_path.display().to_string()),
                view: Some("frames".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fr["total"], 1);
        assert_eq!(fr["items"][0]["slot_id"], 10);

        let sec = run_ecu_tool(
            None,
            EcuArgs {
                action: "secoc_audit".into(),
                capture_path: Some(asc_path.display().to_string()),
                secoc_keys: Some("2b7e151628aed2a6abf7158809cf4f3c".into()),
                limit: Some(2),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sec["valid_frames"], 2);
        assert_eq!(sec["mac_mismatches"], 1);

        let audit = run_ecu_tool(
            None,
            EcuArgs {
                action: "bus_audit".into(),
                capture_path: Some(asc_path.display().to_string()),
                secoc_keys: Some("2b7e151628aed2a6abf7158809cf4f3c".into()),
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(audit["bus_counts"]["flexray"], 1);
        assert_eq!(audit["secoc_audit"]["mac_mismatches"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod p7_hil_tests {
    use super::*;

    #[test]
    fn hil_mcp_actions_restbus_mitm_xcp_coverage_script_and_tool_count() {
        assert_eq!(crate::tools_list(true).len(), crate::TOOLS.len());

        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_p7_hil_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dbc_path = dir.join("chassis.dbc");
        std::fs::write(
            &dbc_path,
            "BO_ 528 TorqueCmd: 8 GW\n SG_ TorqueNm : 0|16@1- (0.1,0) [-100|100] \"Nm\" ECU\n",
        )
        .unwrap();
        let pcap_out = dir.join("live_hil.pcapng");

        let rb = run_ecu_tool(
            None,
            EcuArgs {
                action: "hil_restbus".into(),
                dbc_path: Some(dbc_path.display().to_string()),
                secoc_keys: Some("2b7e151628aed2a6abf7158809cf4f3c".into()),
                hil_duration_ms: Some(60),
                pcapng_out_path: Some(pcap_out.display().to_string()),
                signal_overrides_json: Some("{\"0x210:TorqueNm\": 18.5}".into()),
                ..Default::default()
            },
        )
        .expect("hil_restbus");
        assert!(rb["frames_sent"].as_u64().unwrap() >= 2);
        assert!(rb["secoc_signed_frames"].as_u64().unwrap() >= 2);
        assert!(pcap_out.exists());

        let mitm_pcap = dir.join("mitm_out.pcapng");
        let mitm = run_ecu_tool(
            None,
            EcuArgs {
                action: "hil_mitm".into(),
                capture_path: Some(pcap_out.display().to_string()),
                dbc_path: Some(dbc_path.display().to_string()),
                secoc_keys: Some("2b7e151628aed2a6abf7158809cf4f3c".into()),
                pcapng_out_path: Some(mitm_pcap.display().to_string()),
                fault_rules_json: Some(
                    r#"[{"kind":"signal_override","id":528,"signal_name":"TorqueNm","value":80.0,"resign_e2e":false,"resign_secoc":true}]"#.into(),
                ),
                safety_policy_json: Some(r#"{"signal_clamps":{"TorqueNm":[-40.0,40.0]}}"#.into()),
                limit: Some(8),
                offset: Some(0),
                ..Default::default()
            },
        )
        .expect("hil_mitm");
        assert!(mitm["modified"].as_u64().unwrap() >= 2);
        assert!(mitm["re_signed_secoc"].as_u64().unwrap() >= 2);
        assert!(mitm["safety_events_page"]["total"].as_u64().unwrap() >= 1);

        let script_rep = run_ecu_tool(
            None,
            EcuArgs {
                action: "hil_script".into(),
                dbc_path: Some(dbc_path.display().to_string()),
                hil_script_path: Some(
                    r#"
let a = hil_send_signal(528, "TorqueNm", 50.0);
let b = hil_send_can(999, [1, 2, 3, 4]);
print("a=" + a + " b=" + b);
"#
                    .into(),
                ),
                safety_policy_json: Some(r#"{"allowed_ids":[528]}"#.into()),
                ..Default::default()
            },
        )
        .expect("hil_script");
        assert_eq!(script_rep["frames_sent"], 1);
        assert_eq!(script_rep["frames_blocked"], 1);

        // External UDP TX without allow_live_tx must be refused by SafetyInterlock / hil_xcp gate
        let err = run_ecu_tool(
            None,
            EcuArgs {
                action: "hil_xcp".into(),
                hil_endpoint: Some("127.0.0.1:1".into()),
                allow_live_tx: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("allow-live-tx") || err.contains("allow_live_tx"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vehicle_actions_and_mcp_tool_count_invariant() {
        assert_eq!(crate::tools_list(true).len(), crate::TOOLS.len());
        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_p8_vehicle_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build minimal Thumb-2 ELF
        let mut elf = vec![0u8; 0x200];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&40u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x0800_0009u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52u32.to_le_bytes());
        elf[40..42].copy_from_slice(&52u16.to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[52..56].copy_from_slice(&1u32.to_le_bytes());
        elf[56..60].copy_from_slice(&0x100u32.to_le_bytes());
        elf[60..64].copy_from_slice(&0x0800_0000u32.to_le_bytes());
        elf[64..68].copy_from_slice(&0x0800_0000u32.to_le_bytes());
        elf[68..72].copy_from_slice(&0x100u32.to_le_bytes());
        elf[72..76].copy_from_slice(&0x100u32.to_le_bytes());
        elf[76..80].copy_from_slice(&5u32.to_le_bytes());
        elf[0x100..0x104].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        elf[0x104..0x108].copy_from_slice(&0x0800_0009u32.to_le_bytes());
        elf[0x108..0x10a].copy_from_slice(&0x4770u16.to_le_bytes());
        let ecu_path = dir.join("ecu.elf");
        std::fs::write(&ecu_path, &elf).unwrap();

        let manifest_path = dir.join("vehicle.json");
        std::fs::write(
            &manifest_path,
            json!({
                "vehicle_name": "UnitTestEV",
                "ecus": [{
                    "name": "cm7_unit",
                    "isa": "Thumb",
                    "role": "inverter",
                    "binary_path": ecu_path.display().to_string(),
                    "auto_rehost": true
                }]
            })
            .to_string(),
        )
        .unwrap();

        let db_path = dir.join("vehicle.zeusdb");
        let built = run_ecu_tool(
            None,
            EcuArgs {
                action: "vehicle_build".into(),
                vehicle_manifest_path: Some(manifest_path.display().to_string()),
                save_project_path: Some(db_path.display().to_string()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("vehicle_build");
        assert!(built["summary"]["node_count"].as_u64().unwrap() >= 2);

        let paths = run_ecu_tool(
            None,
            EcuArgs {
                action: "vehicle_paths".into(),
                project_path: Some(db_path.display().to_string()),
                view: Some("nodes".into()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("vehicle_paths");
        assert!(paths["total"].as_u64().unwrap() >= 2);

        let bundle_path = dir.join("audit_bundle.json");
        let rep = run_ecu_tool(
            None,
            EcuArgs {
                action: "vehicle_report".into(),
                project_path: Some(db_path.display().to_string()),
                output_path: Some(bundle_path.display().to_string()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("vehicle_report");
        assert!(rep["evidence_entries"].as_u64().unwrap() >= 1);

        let ver = run_ecu_tool(
            None,
            EcuArgs {
                action: "vehicle_verify_bundle".into(),
                bundle_path: Some(bundle_path.display().to_string()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("vehicle_verify_bundle");
        assert_eq!(ver["valid"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_bus_enriches_can_frames_when_dbc_provided_and_stays_compact_without() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_parse_bus_dbc_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dbc_path = dir.join("test.dbc");
        let log_path = dir.join("test.log");
        std::fs::write(
            &dbc_path,
            r#"VERSION ""
BO_ 192 EngineStatus: 6 ECU1
 SG_ EngineRPM : 0|16@1+ (0.25,0) [0|16383] "rpm" ECU1
 SG_ VehicleSpeed : 16|16@1+ (0.05,0) [0|3276] "km/h" ECU1
BO_ 33551624 DoorStatus: 8 ECU2
 SG_ DoorFL : 0|1@1+ (1,0) [0|1] "" ECU2
 SG_ LockState : 8|4@1+ (1,0) [0|15] "" ECU2
VAL_ 33551624 LockState 2 "Locked" ;
"#,
        )
        .expect("write dbc");
        std::fs::write(
            &log_path,
            "(1700000000.000000) can0 0C0#213800000000\n\
             (1700000000.010000) can0 100#017C00000000\n\
             (1700000000.020000) can0 1FFF508#180200000000\n",
        )
        .expect("write log");

        // Without --dbc: compact JSON, no decoded fields.
        let compact = run_ecu_tool(
            None,
            EcuArgs {
                action: "parse_bus".into(),
                capture_path: Some(log_path.display().to_string()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("parse_bus compact");
        let f0 = &compact["capture"]["frames"][0];
        assert!(f0.get("message_name").is_none());
        assert!(f0.get("decoded_signals").is_none());

        // With --dbc (default parse_bus): enriched.
        let default_res = run_ecu_tool(
            None,
            EcuArgs {
                action: "parse_bus".into(),
                capture_path: Some(log_path.display().to_string()),
                dbc_path: Some(dbc_path.display().to_string()),
                limit: Some(8),
                ..Default::default()
            },
        )
        .expect("parse_bus default with dbc");
        let frames = default_res["capture"]["frames"].as_array().expect("frames");
        assert_eq!(frames[0]["message_name"], "EngineStatus");
        assert!(
            (frames[0]["decoded_signals"][0]["value"].as_f64().unwrap() - 3592.25).abs() < 1e-6
        );
        assert!(frames[1].get("message_name").is_none());
        assert!(frames[1].get("decoded_signals").is_none());
        assert_eq!(frames[2]["message_name"], "DoorStatus");
        assert_eq!(frames[2]["decoded_signals"][1]["label"], "Locked");

        // With --dbc (--view frames): enriched + paginated.
        let view_res = run_ecu_tool(
            None,
            EcuArgs {
                action: "parse_bus".into(),
                capture_path: Some(log_path.display().to_string()),
                dbc_path: Some(dbc_path.display().to_string()),
                view: Some("frames".into()),
                offset: Some(1),
                limit: Some(2),
                ..Default::default()
            },
        )
        .expect("parse_bus view frames with dbc");
        let vframes = view_res["items"].as_array().expect("view frames");
        assert_eq!(vframes.len(), 2);
        assert!(vframes[0].get("message_name").is_none());
        assert_eq!(vframes[1]["message_name"], "DoorStatus");
        assert_eq!(vframes[1]["decoded_signals"][1]["value"], 2.0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
