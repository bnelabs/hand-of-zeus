#![forbid(unsafe_code)]

use crate::evidence;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use zeus_analysis::{
    Document,
    ecu::{
        MapAnnotation, correlate_calibration_capture, discover_calibration_maps_with_helpers,
        recover_autosar_tables, recover_sda_and_xrefs, run_ecu_triage_with_helpers,
        scan_ecu_security_markers,
    },
    ecu_workspace::assemble_flash_project,
    workspace::Workspace,
};
use zeus_core::arch::{Architecture, Endian};
use zeus_dynamic::emu::emulate_analysis_function_with_modules;
use zeus_firmware::android_images::{
    IviManifest, OtaPayload, SuperImage, inspect_avb, inspect_ivi,
};
use zeus_firmware::automotive::{
    A2lDatabase, BusCapture, BusDatabase, CalibrationCanIds, CalibrationCaptureOptions,
    DiagDatabase, analyze_unknown_frames, diff_captures, parse_a2l, parse_arxml,
    parse_capture_with_options, parse_cdd_xml, parse_dbc, parse_odx_xml, parse_pdx_zip,
    synthesize_typed_a2l,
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

fn page_items<T: Serialize>(items: &[T], off: usize, limit: usize) -> Value {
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

fn load_capture_req(
    path: Option<&str>,
    options: CalibrationCaptureOptions,
) -> Result<BusCapture, String> {
    let p = path.ok_or("Supply capture_path for this zeus_ecu action.")?;
    let bytes = zeus_core::read_bounded_file(Path::new(p))?;
    parse_capture_with_options(&bytes, Some(p), options)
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

fn helper_addresses(doc: &Document, args: &EcuArgs) -> Result<Vec<u64>, String> {
    if args.interp_helpers.len() > 64 {
        return Err("Supply at most 64 interpolation helpers.".into());
    }
    args.interp_helpers
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|name| doc.analysis.by_name(name))
                .map_or_else(|| parse_u64_json(value), Ok)
        })
        .collect()
}

fn trim_page<T>(items: &mut Vec<T>, offset: usize, limit: usize) -> Value {
    let total = items.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    items.truncate(end);
    items.drain(..start);
    json!({ "offset": offset, "total": total, "next_offset": (end < total).then_some(end) })
}

fn named_page<T: Serialize>(view: &str, items: &[T], offset: usize, limit: usize) -> Value {
    let mut page = page_items(items, offset, limit);
    page["view"] = json!(view);
    page["offset"] = json!(offset);
    page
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
    run_ecu_tool_with_notes(document, args, None)
}

type ApplyMapNotes<'a> = dyn FnMut(&[MapAnnotation]) -> usize + 'a;

pub(crate) fn run_ecu_tool_with_notes(
    document: Option<&Document>,
    args: EcuArgs,
    apply_notes: Option<&mut ApplyMapNotes<'_>>,
) -> Result<Value, String> {
    if args.apply_annotations && (args.action != "maps" || apply_notes.is_none()) {
        return Err("Use apply_annotations on the maps action in an active MCP session.".into());
    }
    let capture_options = calibration_capture_options(&args)?;
    match args.action.as_str() {
        "triage" => {
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let rep = run_ecu_triage_with_helpers(
                &doc.analysis,
                a2l.as_ref(),
                &helper_addresses(doc, &args)?,
            );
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
            let view = args.view.as_deref().unwrap_or("maps");
            if !matches!(view, "maps" | "annotations" | "interp_helpers") {
                return Err("Use maps, annotations, or interp_helpers for view.".into());
            }
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let sda = recover_sda_and_xrefs(&doc.analysis);
            let mut rep = discover_calibration_maps_with_helpers(
                &doc.analysis,
                Some(&sda),
                a2l.as_ref(),
                &helper_addresses(doc, &args)?,
            );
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
                _ => {
                    let maps = trim_page(&mut rep.maps, off, lim);
                    let annotations = trim_page(&mut rep.annotations, off, lim);
                    let helpers = trim_page(&mut rep.interp_helpers, off, lim);
                    json!({
                        "total_maps": maps["total"],
                        "offset": off,
                        "next_offset": maps["next_offset"],
                        "interp_helpers": rep.interp_helpers,
                        "interp_helpers_page": helpers,
                        "maps": rep.maps,
                        "annotations": rep.annotations,
                        "annotations_page": annotations,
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
            let doc = document.ok_or("Open an ECU binary or flash container first.")?;
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            let sda = recover_sda_and_xrefs(&doc.analysis);
            let mut autosar = recover_autosar_tables(&doc.analysis, Some(&sda));
            match args.view.as_deref() {
                Some("nvm_blocks") => {
                    return Ok(named_page("nvm_blocks", &autosar.nvm_blocks, off, lim));
                }
                Some("dem_dtcs") => return Ok(named_page("dem_dtcs", &autosar.dem_dtcs, off, lim)),
                None => {}
                Some(_) => return Err("Use nvm_blocks or dem_dtcs for view.".into()),
            }
            let security = scan_ecu_security_markers(&doc.analysis, Some(&sda));
            let nvm = trim_page(&mut autosar.nvm_blocks, off, lim);
            let dem = trim_page(&mut autosar.dem_dtcs, off, lim);
            Ok(json!({
                "autosar": autosar,
                "security": security,
                "nvm_blocks_page": nvm,
                "dem_dtcs_page": dem,
            }))
        }
        "parse_bus" => {
            let (off, lim) = page_bounds(args.offset, args.limit)?;
            if let Some(view) = args.view.as_deref() {
                let capture = load_capture_req(args.capture_path.as_deref(), capture_options)?;
                let page = match view {
                    "xcp_events" => named_page(view, &capture.xcp_events, off, lim),
                    "xcp_daq_samples" => named_page(view, &capture.xcp_daq_samples, off, lim),
                    "ccp_events" => named_page(view, &capture.ccp_events, off, lim),
                    "ccp_daq_samples" => named_page(view, &capture.ccp_daq_samples, off, lim),
                    _ => return Err(
                        "Use xcp_events, xcp_daq_samples, ccp_events, or ccp_daq_samples for view."
                            .into(),
                    ),
                };
                return Ok(page);
            }
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
            let mut capture = args
                .capture_path
                .as_deref()
                .map(|path| load_capture_req(Some(path), capture_options))
                .transpose()?;
            let capture_pages = capture.as_mut().map(|capture| {
                json!({
                    "xcp_events": trim_page(&mut capture.xcp_events, off, lim),
                    "xcp_daq_samples": trim_page(&mut capture.xcp_daq_samples, off, lim),
                    "ccp_events": trim_page(&mut capture.ccp_events, off, lim),
                    "ccp_daq_samples": trim_page(&mut capture.ccp_daq_samples, off, lim),
                })
            });
            Ok(json!({
                "bus_db": bus_db, "diag_db": diag_db, "a2l": a2l,
                "capture": capture, "calibration_pages": capture_pages,
            }))
        }
        "frame_re" => {
            let capture = load_capture_req(args.capture_path.as_deref(), capture_options)?;
            let frame_re = analyze_unknown_frames(&capture);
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
                &helper_addresses(doc, &args)?,
            );
            let bus_db = load_bus_db_opt(args.dbc_path.as_deref(), args.arxml_path.as_deref())?;
            let diag_db = load_diag_db_opt(args.odx_path.as_deref())?;
            let capture = load_capture_req(args.capture_path.as_deref(), capture_options)?;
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
