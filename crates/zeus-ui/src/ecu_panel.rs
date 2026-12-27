#![forbid(unsafe_code)]

mod bus;
mod map_hunter;
mod surface_view;

use super::*;
use eframe::egui::{Color32, RichText, ScrollArea, Stroke};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use zeus_agent::{EcuForensicsPaths, EcuForensicsSources, export_c::EmulationVector};
use zeus_analysis::{
    aaos::analyze_vhal_binary,
    ecu::{
        A2lMigrationReport, AuditSeverity, DiscoveredMap, EcuMmioReport, EcuTriageReport,
        HsmAuditReport, analyze_adaptive_autosar, audit_hsm_analysis, audit_hsm_workspace,
        bind_arxml_to_autosar, correlate_calibration_capture, correlate_p6_bus_security,
        ecu_mmio_map, migrate_a2l, recover_mmio_references, run_ecu_triage_with_helpers,
    },
    qnx::analyze_qnx_binary,
    sdv::{SdvGraphReport, build_sdv_graph, load_sdv_graph_from_project},
    vehicle_graph::{VehicleGraph, load_vehicle_graph_from_project},
    workspace::Workspace,
};
use zeus_core::{mapping::set_tricore_ovc, memory::AddressSpace};
use zeus_decompiler::{DifferentialVector, ExportCOptions, ExportCReport};
use zeus_firmware::automotive::{
    A2lExportMap, A2lPhysicalValue, convert_raw_to_physical_in, synthesize_typed_a2l,
};
use zeus_formats::{
    ecu_flash::{FlashInspectionReport, inspect_layout_flash},
    patch_export::{export_patched_ihex, export_patched_source, export_patched_srec},
};

pub(super) use bus::EcuBusView;
pub(super) use map_hunter::{CellEditOp, MapHunterConfig, PromotedMap};
pub(super) use surface_view::{CalibrationDiffMode, SliceAxis, SurfacePlotMode, SurfaceViewState};
const PAGE: usize = 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EcuPanelTab {
    #[default]
    Maps,
    Autosar,
    Security,
    Sdv,
    Vehicle,
    Bus,
    Peripherals,
    Export,
}

impl EcuPanelTab {
    const ALL: [Self; 8] = [
        Self::Maps,
        Self::Autosar,
        Self::Security,
        Self::Sdv,
        Self::Vehicle,
        Self::Bus,
        Self::Peripherals,
        Self::Export,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Maps => "Calibration",
            Self::Autosar => "AUTOSAR & SoC",
            Self::Security => "Flash & HSM",
            Self::Sdv => "SDV (QNX/AAOS/ARA)",
            Self::Vehicle => "Whole-Vehicle",
            Self::Bus => "Bus & MDF4",
            Self::Peripherals => "Peripherals",
            Self::Export => "C11 Export",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EcuSource {
    A2l,
    Dbc,
    Arxml,
    Diagnostic,
    Ldf,
    Eds,
    Capture,
    Svd,
}

impl EcuSource {
    const ALL: [Self; 8] = [
        Self::A2l,
        Self::Dbc,
        Self::Arxml,
        Self::Diagnostic,
        Self::Ldf,
        Self::Eds,
        Self::Capture,
        Self::Svd,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::A2l => "A2L",
            Self::Dbc => "DBC",
            Self::Arxml => "ARXML",
            Self::Diagnostic => "ODX / PDX / CDD",
            Self::Ldf => "LDF",
            Self::Eds => "EDS / DCF",
            Self::Capture => "Capture",
            Self::Svd => "SVD",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::A2l => &["a2l"],
            Self::Dbc => &["dbc"],
            Self::Arxml => &["arxml"],
            Self::Diagnostic => &["odx", "pdx", "cdd", "xml"],
            Self::Ldf => &["ldf"],
            Self::Eds => &["eds", "dcf"],
            Self::Capture => &["asc", "blf", "mf4", "csv", "log", "trc", "pcap", "pcapng"],
            Self::Svd => &["svd", "xml"],
        }
    }

    fn path(self, paths: &mut EcuForensicsPaths) -> &mut Option<String> {
        match self {
            Self::A2l => &mut paths.a2l_path,
            Self::Dbc => &mut paths.dbc_path,
            Self::Arxml => &mut paths.arxml_path,
            Self::Diagnostic => &mut paths.odx_path,
            Self::Ldf => &mut paths.ldf_path,
            Self::Eds => &mut paths.eds_path,
            Self::Capture => &mut paths.capture_path,
            Self::Svd => &mut paths.svd_path,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct OverlayCellDiff {
    pub stock: Option<f64>,
    pub overlay: Option<f64>,
    pub delta: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct CellTuneDiff {
    pub stock_raw: Option<f64>,
    pub tuned_raw: Option<f64>,
    pub delta_raw: Option<f64>,
    pub stock_physical: Option<f64>,
    pub tuned_physical: Option<f64>,
    pub delta_physical: Option<f64>,
    pub delta_pct: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct MapCellView {
    pub x: usize,
    pub y: usize,
    pub z: usize,
    pub address: u64,
    pub raw: Option<f64>,
    pub physical: Option<A2lPhysicalValue>,
    pub overlay: Option<OverlayCellDiff>,
    pub tune_diff: Option<CellTuneDiff>,
    pub color: [u8; 3],
}

impl MapCellView {
    pub(super) fn label(&self, physical: bool) -> String {
        match (physical, &self.physical) {
            (true, Some(A2lPhysicalValue::Number(value))) => value.to_string(),
            (true, Some(A2lPhysicalValue::Text(value))) => value.clone(),
            (true, None) | (false, _) if self.raw.is_none() => "—".into(),
            (false, _) => self.raw.map_or_else(|| "—".into(), |v| v.to_string()),
            (true, None) => "—".into(),
        }
    }

    pub(super) fn label_for(&self, physical: bool, diff_mode: CalibrationDiffMode) -> String {
        match diff_mode {
            CalibrationDiffMode::Tuned => self.label(physical),
            CalibrationDiffMode::DeltaRaw
            | CalibrationDiffMode::DeltaPhysical
            | CalibrationDiffMode::DeltaPercent => {
                match surface_view::cell_display_value(self, physical, diff_mode) {
                    Some(v) if v.abs() < 1e-9 => "0".into(),
                    Some(v) => format!("{v:+.2}"),
                    None => "—".into(),
                }
            }
        }
    }

    pub(super) fn number(&self, physical: bool) -> Option<f64> {
        if physical {
            match self.physical {
                Some(A2lPhysicalValue::Number(value)) => Some(value),
                _ => None,
            }
        } else {
            self.raw
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct MapGridView {
    pub address: u64,
    pub nx: usize,
    pub ny: usize,
    pub nz: usize,
    pub slice: usize,
    pub unit: Option<String>,
    pub cells: Vec<MapCellView>,
    pub range: Option<[f64; 2]>,
    pub curve_x: Option<Vec<f64>>,
    pub curve_x_unit: Option<String>,
}

pub(super) fn cell_color(value: Option<f64>, range: Option<[f64; 2]>) -> [u8; 3] {
    let Some(t) = value
        .zip(range)
        .map(|(v, [lo, hi])| if lo == hi { 0.5 } else { (v - lo) / (hi - lo) })
    else {
        return [89, 92, 100];
    };
    let (a, b, t) = if t <= 0.5 {
        ([31., 64., 123.], [143., 58., 97.], 2. * t)
    } else {
        ([143., 58., 97.], [249., 196., 85.], 2. * t - 1.)
    };
    std::array::from_fn(|i| (a[i] + (b[i] - a[i]) * t.clamp(0., 1.)).round() as u8)
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct EcuJumpTarget {
    label: String,
    address: u64,
    image_id: Option<u32>,
    code: bool,
}

impl EcuJumpTarget {
    fn at(label: impl Into<String>, address: u64, code: bool) -> Self {
        Self {
            label: label.into(),
            address,
            image_id: None,
            code,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct AutosarRow {
    kind: &'static str,
    label: String,
    detail: String,
    targets: Vec<EcuJumpTarget>,
}

fn autosar_rows(triage: &EcuTriageReport, workspace: Option<&Workspace>) -> Vec<AutosarRow> {
    let report = &triage.autosar;
    let mut rows = Vec::new();
    let mut row = |kind, label, detail, targets| {
        rows.push(AutosarRow {
            kind,
            label,
            detail,
            targets,
        })
    };
    for item in &report.dcm_sids {
        row(
            "Dcm SID",
            format!("{:02X} {}", item.sid, item.service_name),
            format!(
                "Session mask 0x{:X} · Security mask 0x{:X}",
                item.session_mask, item.sec_mask
            ),
            vec![EcuJumpTarget::at("Handler", item.handler_va, true)],
        );
    }
    for item in &report.dcm_dids {
        let mut targets = vec![EcuJumpTarget::at("Read handler", item.read_fn, true)];
        if let Some(address) = item.write_fn {
            targets.push(EcuJumpTarget::at("Write handler", address, true));
        }
        row(
            "Dcm DID",
            format!("0x{:04X}", item.did),
            format!("{} bytes", item.data_len),
            targets,
        );
    }
    for item in &report.dcm_rids {
        let mut targets = vec![EcuJumpTarget::at("Start handler", item.start_fn, true)];
        if let Some(address) = item.stop_fn {
            targets.push(EcuJumpTarget::at("Stop handler", address, true));
        }
        row(
            "Dcm RID",
            format!("0x{:04X}", item.rid),
            String::new(),
            targets,
        );
    }
    for item in &report.canif_routes {
        row(
            "CanIf",
            format!("CAN 0x{:X}", item.can_id),
            format!("PDU {}", item.pdu_id),
            vec![EcuJumpTarget::at(
                "Receive handler",
                item.rx_handler_va,
                true,
            )],
        );
    }
    for item in &report.nvm_blocks {
        let mut targets = vec![EcuJumpTarget::at("Descriptor", item.table_va, false)];
        targets.extend(
            item.ram_block_va
                .map(|va| EcuJumpTarget::at("RAM", va, false)),
        );
        targets.extend(
            item.rom_default_va
                .map(|va| EcuJumpTarget::at("ROM default", va, false)),
        );
        row(
            "NvM",
            format!("Block {}", item.block_id),
            format!("{} bytes · {}", item.block_length, item.crc_type),
            targets,
        );
    }
    for item in &report.dem_dtcs {
        let mut targets = vec![EcuJumpTarget::at("Descriptor", item.table_va, false)];
        targets.extend(
            item.linked_sid_19_handler
                .map(|va| EcuJumpTarget::at("SID 19 handler", va, true)),
        );
        row(
            "Dem",
            item.dtc_text.clone(),
            format!("Event {}", item.event_id),
            targets,
        );
    }
    for item in &report.pdur_routes {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("PDU {} → {}", item.src_pdu_id, item.dest_module));
        let detail = if let Some(can_id) = item.linked_can_id {
            format!("CAN 0x{can_id:X} · Dest PDU {}", item.dest_pdu_id)
        } else {
            format!("Dest PDU {}", item.dest_pdu_id)
        };
        row(
            "PduR",
            lbl,
            detail,
            vec![EcuJumpTarget::at("Route handler", item.handler_va, true)],
        );
    }
    for item in &report.com_signals {
        let lbl = item
            .arxml_name
            .clone()
            .or_else(|| item.dbc_signal.clone())
            .unwrap_or_else(|| format!("Signal {}", item.signal_id));
        let mut targets = Vec::new();
        if let Some(va) = item.rx_callback_va {
            targets.push(EcuJumpTarget::at("Rx CB", va, true));
        }
        if let Some(va) = item.timeout_callback_va {
            targets.push(EcuJumpTarget::at("Timeout CB", va, true));
        }
        row(
            "Com",
            lbl,
            format!(
                "IPdu {} · bit {} len {}",
                item.ipdu_id, item.bit_position, item.bit_length
            ),
            targets,
        );
    }
    for item in &report.secoc_configs {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("SecOC PDU {}", item.pdu_id));
        let mut targets = Vec::new();
        if let Some(va) = item.mac_generate_fn {
            targets.push(EcuJumpTarget::at("MAC Gen", va, true));
        }
        if let Some(va) = item.mac_verify_fn {
            targets.push(EcuJumpTarget::at("MAC Verify", va, true));
        }
        row(
            "SecOC",
            lbl,
            format!(
                "FV {} · Key {} · {}b MAC",
                item.freshness_value_id, item.key_id, item.auth_info_tx_length
            ),
            targets,
        );
    }
    for item in &report.os_objects {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("{} {}", item.kind, item.object_id));
        let mut targets = vec![EcuJumpTarget::at("Entry", item.entry_va, true)];
        if let Some(stack) = item.stack_base_va {
            targets.push(EcuJumpTarget::at("Stack", stack, false));
        }
        row(
            "Os",
            lbl,
            format!("Prio {} · Stack {}B", item.priority, item.stack_size),
            targets,
        );
    }
    for item in &report.rte_runnables {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("Task {} Runnable", item.task_id));
        row(
            "Rte",
            lbl,
            format!("{} ms", item.period_ms),
            vec![EcuJumpTarget::at("Runnable", item.runnable_va, true)],
        );
    }
    for item in &report.cryif_jobs {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("Job {} ({})", item.job_id, item.primitive));
        row(
            "CryIf",
            lbl,
            format!("Key {}", item.key_id),
            vec![EcuJumpTarget::at("Handler", item.handler_va, true)],
        );
    }
    for item in &report.fee_blocks {
        let lbl = item
            .arxml_name
            .clone()
            .unwrap_or_else(|| format!("Fee Block {}", item.block_number));
        let targets = item
            .backing_va
            .map(|va| vec![EcuJumpTarget::at("Backing", va, false)])
            .unwrap_or_default();
        row(
            "Fee",
            lbl,
            format!("{}B · {} cycles", item.block_size, item.num_write_cycles),
            targets,
        );
    }
    if let Some(workspace) = workspace {
        let mut seen = std::collections::BTreeSet::new();
        let mut ipc = |region: &str,
                       offset: u64,
                       writer: &zeus_analysis::ecu_workspace::IpcEndpoint,
                       reader: &zeus_analysis::ecu_workspace::IpcEndpoint,
                       trace: bool| {
            // The same edge may have both static and trace evidence.
            if !seen.insert((
                region.to_owned(),
                offset,
                writer.image_id,
                writer.instruction,
                reader.image_id,
                reader.instruction,
            )) {
                return;
            }
            row(
                "IPC",
                format!("{region} + 0x{offset:X}"),
                if trace {
                    "Trace-confirmed".into()
                } else {
                    "Static access evidence".into()
                },
                vec![ipc_target(writer), ipc_target(reader)],
            );
        };
        if let Some(trace) = workspace.ecu_ipc_trace() {
            for observation in &trace.observations {
                ipc(
                    &observation.region,
                    observation.offset,
                    &observation.writer,
                    &observation.reader,
                    true,
                );
            }
        }
        if let Some(graph) = workspace.ecu_ipc_graph() {
            for edge in &graph.edges {
                ipc(&edge.region, edge.offset, &edge.writer, &edge.reader, false);
            }
        }
    }
    rows
}

fn ipc_target(endpoint: &zeus_analysis::ecu_workspace::IpcEndpoint) -> EcuJumpTarget {
    EcuJumpTarget {
        label: endpoint.core.clone(),
        address: endpoint.instruction,
        image_id: Some(endpoint.image_id),
        code: true,
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcuExportRequest {
    pub out_dir: String,
    #[serde(default)]
    pub functions: Vec<u64>,
    #[serde(default)]
    pub emulate_vectors: Vec<EmulationVector>,
    #[serde(default)]
    pub differential_vectors: Vec<DifferentialVector>,
}

struct PeerOrigin {
    document: Arc<Document>,
    original_bytes: ByteSource,
    annotations: BTreeMap<u64, Annotation>,
    patches: PatchLayer,
    live_patched_ranges: Vec<std::ops::Range<usize>>,
    undo: UndoStack,
    dirty: bool,
}

#[derive(Default)]
pub(super) struct EcuPanelState {
    pub tab: EcuPanelTab,
    pub physical: bool,
    pub filter: String,
    paths: EcuForensicsPaths,
    sources: Option<EcuForensicsSources>,
    triage: Option<EcuTriageReport>,
    workspace: Option<Workspace>,
    autosar: Vec<AutosarRow>,
    flash_inspection: Option<FlashInspectionReport>,
    hsm_audit: Option<HsmAuditReport>,
    sdv: Option<SdvGraphReport>,
    vehicle_graph: Option<VehicleGraph>,
    pub selected_vehicle_path: usize,
    mmio: Option<EcuMmioReport>,
    bus: bus::BusState,
    rehost_report: Option<zeus_dynamic::RehostReport>,
    fuzz_report: Option<zeus_dynamic::FuzzReport>,
    pub(super) selected_map: Option<u64>,
    pub slice: usize,
    grid: Option<MapGridView>,
    overlay: Option<u16>,
    last_jump: Option<EcuJumpTarget>,
    active_image: Option<u32>,
    peer_origin: Option<PeerOrigin>,
    export: Option<ExportCReport>,
    export_functions: String,
    export_vectors: String,
    pub surface: SurfaceViewState,
    pub hunter: MapHunterConfig,
    pub hunter_score: Option<f64>,
    pub(super) promoted_maps: Vec<PromotedMap>,
    merged_maps: Vec<DiscoveredMap>,
    pub edit_value_text: String,
    pub edit_op: CellEditOp,
    pub migration: Option<A2lMigrationReport>,
    pub last_patch_export: Option<String>,
    pub last_a2l_export: Option<String>,
    error: Option<String>,
    pending: Option<PanelAction>,
}

impl EcuPanelState {
    fn maps(&self) -> &[DiscoveredMap] {
        &self.merged_maps
    }

    pub(super) fn rebuild_merged_maps(&mut self, analysis: &Analysis) {
        let min_score = self.hunter.min_rank_score;
        let mut out = Vec::new();
        for promoted in &self.promoted_maps {
            out.push(promoted.to_discovered_map(analysis));
        }
        if let Some(triage) = &self.triage {
            for m in &triage.calibration.maps {
                if self.promoted_maps.iter().any(|p| p.address == m.address) {
                    continue;
                }
                let score = m.score.as_ref().map_or(m.confidence, |s| s.composite);
                if score >= min_score {
                    out.push(m.clone());
                }
            }
        }
        self.merged_maps = out;
    }

    fn selected(&self) -> Option<&DiscoveredMap> {
        self.maps()
            .iter()
            .find(|m| Some(m.address) == self.selected_map)
    }

    fn analyze(
        &mut self,
        document: &Document,
        original_bytes: &ByteSource,
        project: Option<&Path>,
        paths: EcuForensicsPaths,
    ) -> Result<(), String> {
        let sources = paths.load()?;
        let analysis = &document.analysis;
        let mut triage = run_ecu_triage_with_helpers(
            analysis,
            sources.a2l.as_ref(),
            &paths.interpolation_helpers,
        );
        if let Some(arxml_bsw) = sources.arxml_bsw.as_ref() {
            bind_arxml_to_autosar(&mut triage.autosar, arxml_bsw);
        }
        let workspace = if let Some(project) = project.filter(|p| project::is_zeusdb(p))
            && analysis.layout.format == zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
        {
            let mut workspace = Workspace::from_document(document);
            workspace.restore_from_zeusdb_into(project)?;
            Some(workspace)
        } else {
            None
        };
        let autosar = autosar_rows(&triage, workspace.as_ref());
        let flash_inspection = Some(inspect_layout_flash(&analysis.bytes, &analysis.layout));
        let hsm_audit = Some(if let Some(ws) = workspace.as_ref() {
            audit_hsm_workspace(ws)
        } else {
            audit_hsm_analysis(analysis, "primary")
        });
        let sdv =
            if let Some(project) = project.filter(|p| project::is_zeusdb(p))
                && let Ok(loaded) = load_sdv_graph_from_project(project)
            {
                Some(loaded)
            } else if matches!(
                analysis.layout.architecture,
                zeus_core::arch::Architecture::Arm64 | zeus_core::arch::Architecture::X86_64
            ) {
                let qnx_rep = Some(analyze_qnx_binary(analysis, "primary"));
                let vhal_rep = analyze_vhal_binary(analysis, "primary", &[], &[], None, &[], None);
                let aaos_rep = (!vhal_rep.handlers.is_empty() || !vhal_rep.findings.is_empty())
                    .then(|| zeus_analysis::aaos::AaosReport {
                        source_kind: "elf".into(),
                        handlers: vhal_rep.handlers.clone(),
                        bridges: vhal_rep.bridges.clone(),
                        findings: vhal_rep.findings.clone(),
                        summary: zeus_analysis::aaos::AaosSummary {
                            binaries_analyzed: 1,
                            vhal_binaries: usize::from(vhal_rep.is_vhal),
                            recovered_handlers: vhal_rep.handlers.len(),
                            bridges_found: vhal_rep.bridges.len(),
                            finding_count: vhal_rep.findings.len(),
                            ..Default::default()
                        },
                        binaries: vec![vhal_rep],
                        ..Default::default()
                    });
                let adaptive_rep = Some(analyze_adaptive_autosar(
                    analysis,
                    "primary",
                    sources.capture.as_ref(),
                    None,
                ));
                Some(build_sdv_graph(qnx_rep, aaos_rep, adaptive_rep))
            } else {
                None
            };
        let mmio = sources.svd.as_ref().map(|svd| {
            let map = ecu_mmio_map(analysis.layout.architecture, Some(svd.clone()));
            recover_mmio_references(analysis, &map, None)
        });
        let bus = bus::BusState::load(&sources)?;
        self.overlay = analysis
            .layout
            .banks
            .iter()
            .filter(|bank| bank.redirects_tricore_data())
            .find(|bank| bank.active)
            .or_else(|| {
                analysis
                    .layout
                    .banks
                    .iter()
                    .find(|bank| bank.redirects_tricore_data())
            })
            .map(|bank| bank.id);
        self.workspace = workspace;
        self.active_image = self.workspace.as_ref().map(Workspace::primary_id);
        self.triage = Some(triage);
        self.paths = paths;
        self.sources = Some(sources);
        self.autosar = autosar;
        self.flash_inspection = flash_inspection;
        self.hsm_audit = hsm_audit;
        self.sdv = sdv;
        self.mmio = mmio;
        self.bus = bus;
        self.rebuild_merged_maps(analysis);
        let selected = self
            .merged_maps
            .iter()
            .find(|map| Some(map.address) == self.selected_map)
            .or(self.merged_maps.first())
            .cloned();
        self.selected_map = selected.as_ref().map(|m| m.address);
        self.slice = selected
            .as_ref()
            .map_or(0, |m| self.slice.min(m.nz.saturating_sub(1)));
        self.refresh_grid(analysis, original_bytes)?;
        self.error = None;
        Ok(())
    }

    pub(super) fn refresh_grid(
        &mut self,
        analysis: &Analysis,
        original_bytes: &ByteSource,
    ) -> Result<(), String> {
        if self.hunter.enabled {
            let (grid, score) = map_hunter::build_hunter_grid(
                analysis,
                original_bytes,
                &self.hunter,
                self.slice,
                self.physical,
                self.surface.diff_mode,
            )?;
            self.surface.clamp_selection(grid.nx, grid.ny);
            self.hunter_score = Some(score);
            self.grid = Some(grid);
            return Ok(());
        }
        self.hunter_score = None;
        let Some(map) = self.selected().cloned() else {
            self.grid = None;
            return Ok(());
        };
        let cells = map
            .nx
            .checked_mul(map.ny)
            .and_then(|count| count.checked_mul(map.nz))
            .filter(|count| (1..=65_536).contains(count))
            .ok_or("The calibration grid exceeds the supported dimensions.")?;
        let width = map.element_type.width();
        let values_va = map.values_va.ok_or("The map has no mapped values.")?;
        let data = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
        let stock_space = AddressSpace::from_source(original_bytes.clone(), &analysis.layout);
        let endianness = map.byte_order.unwrap_or(analysis.layout.endian);
        let active = analysis
            .layout
            .banks
            .iter()
            .any(|bank| bank.active && bank.redirects_tricore_data());
        let promoted = self.promoted_maps.iter().find(|p| p.address == map.address);
        let promoted_stride = promoted.and_then(|p| p.row_stride_bytes);
        let read_bytes = if let Some(stride) = promoted_stride {
            map_hunter::cell_byte_offset(
                map.nx,
                map.ny,
                [
                    map.nx.saturating_sub(1),
                    map.ny.saturating_sub(1),
                    map.nz.saturating_sub(1),
                ],
                width,
                map.column_major,
                Some(stride),
            )
            .ok_or("The calibration grid stride exceeds addressable span.")?
            .saturating_add(width)
        } else {
            width * cells
        };
        let values = data
            .read_virtual(values_va, read_bytes)
            .ok_or("The complete calibration values are not mapped.")?;
        let stock_patch_bytes = stock_space.read_virtual(values_va, read_bytes);
        let stock = if active {
            let mut layout = analysis.layout.clone();
            for bank in &mut layout.banks {
                if bank.redirects_tricore_data() {
                    bank.active = false;
                }
            }
            AddressSpace::from_source(analysis.bytes.clone(), &layout)
                .read_virtual(values_va, read_bytes)
        } else {
            None
        };
        let promoted_scale = promoted.map(|p| (p.scale, p.offset));
        let convert = |raw: f64| -> Option<A2lPhysicalValue> {
            if let Some((scale, offset)) = promoted_scale {
                return Some(A2lPhysicalValue::Number(scale * raw + offset));
            }
            let db = self.sources.as_ref()?.a2l.as_ref()?;
            convert_raw_to_physical_in(
                db,
                map.a2l_module.as_deref(),
                map.compu_method.as_deref()?,
                raw,
                map.a2l_limits,
            )
        };
        let mut range: Option<[f64; 2]> = None;
        let mut slice_cells = Vec::with_capacity(map.nx * map.ny);
        let unit_bytes = map.address_unit.max(1);
        for z in 0..map.nz {
            for y in 0..map.ny {
                for x in 0..map.nx {
                    let index = if let Some(stride) = promoted_stride {
                        map_hunter::cell_byte_offset(
                            map.nx,
                            map.ny,
                            [x, y, z],
                            width,
                            map.column_major,
                            Some(stride),
                        )
                        .ok_or("Invalid calibration cell coordinate.")?
                    } else {
                        map.stored_cell_index([x, y, z])
                            .ok_or("Invalid calibration cell coordinate.")?
                            * width
                    };
                    let bytes = &values[index..index + width];
                    let raw = map
                        .element_type
                        .decode(bytes, endianness)
                        .filter(|v| v.is_finite());
                    let physical = raw.and_then(convert);
                    let phys_num = match &physical {
                        Some(A2lPhysicalValue::Number(value)) => Some(*value),
                        _ => None,
                    };
                    if z == self.slice {
                        let overlay = stock
                            .as_ref()
                            .map(|data| &data[index..index + width])
                            .filter(|stock| *stock != bytes)
                            .map(|bytes| {
                                let stock = map
                                    .element_type
                                    .decode(bytes, endianness)
                                    .filter(|v| v.is_finite());
                                OverlayCellDiff {
                                    stock,
                                    overlay: raw,
                                    delta: stock.zip(raw).map(|(a, b)| b - a),
                                }
                            });
                        let tune_diff = stock_patch_bytes.as_ref().and_then(|sb| {
                            let sbytes = &sb[index..index + width];
                            if sbytes == bytes {
                                return None;
                            }
                            let stock_raw = map
                                .element_type
                                .decode(sbytes, endianness)
                                .filter(|v| v.is_finite());
                            let stock_physical = stock_raw.and_then(|r| match convert(r) {
                                Some(A2lPhysicalValue::Number(v)) => Some(v),
                                _ => None,
                            });
                            let delta_raw = stock_raw.zip(raw).map(|(a, b)| b - a);
                            let delta_physical = stock_physical.zip(phys_num).map(|(a, b)| b - a);
                            let delta_pct = stock_raw.zip(delta_raw).and_then(|(a, d)| {
                                (a.abs() > 1e-9).then_some((d / a.abs()) * 100.0)
                            });
                            Some(CellTuneDiff {
                                stock_raw,
                                tuned_raw: raw,
                                delta_raw,
                                stock_physical,
                                tuned_physical: phys_num,
                                delta_physical,
                                delta_pct,
                            })
                        });
                        let cell = MapCellView {
                            x,
                            y,
                            z,
                            address: values_va + (index as u64) / unit_bytes,
                            raw,
                            physical,
                            overlay,
                            tune_diff,
                            color: [0; 3],
                        };
                        if let Some(value) = surface_view::cell_display_value(
                            &cell,
                            self.physical,
                            self.surface.diff_mode,
                        ) {
                            let [lo, hi] = range.get_or_insert([value, value]);
                            *lo = lo.min(value);
                            *hi = hi.max(value);
                        }
                        slice_cells.push(cell);
                    }
                }
            }
        }
        for cell in &mut slice_cells {
            let value =
                surface_view::cell_display_value(cell, self.physical, self.surface.diff_mode);
            cell.color = cell_color(value, range);
        }
        let mut curve_x = None;
        let mut curve_x_unit = None;
        if map.ny == 1 && map.nz == 1 {
            if self.physical && map.x_axis_physical.len() == map.nx {
                curve_x = map
                    .x_axis_physical
                    .iter()
                    .map(|value| match value {
                        Some(A2lPhysicalValue::Number(v)) if v.is_finite() => Some(*v),
                        _ => None,
                    })
                    .collect();
                if curve_x.is_some() {
                    curve_x_unit = map.axis_units[0].clone();
                }
            }
            if curve_x.is_none() && map.x_axis_raw.len() == map.nx {
                curve_x = Some(map.x_axis_raw.clone());
            }
        }
        self.surface.clamp_selection(map.nx, map.ny);
        self.grid = Some(MapGridView {
            address: map.address,
            nx: map.nx,
            ny: map.ny,
            nz: map.nz,
            slice: self.slice,
            unit: self.physical.then(|| map.a2l_unit.clone()).flatten(),
            cells: slice_cells,
            range,
            curve_x,
            curve_x_unit,
        });
        Ok(())
    }

    fn row_matches(&self, row: &AutosarRow) -> bool {
        let needle = self.filter.trim().to_ascii_lowercase();
        [row.kind, &row.label, &row.detail]
            .iter()
            .any(|s| s.to_ascii_lowercase().contains(&needle))
    }

    fn targets(&self) -> Vec<EcuJumpTarget> {
        match self.tab {
            EcuPanelTab::Maps => self
                .selected()
                .into_iter()
                .flat_map(|m| &m.xref_sites)
                .map(|&va| EcuJumpTarget::at("Map reference", va, true))
                .collect(),
            EcuPanelTab::Autosar => self
                .autosar
                .iter()
                .filter(|r| self.row_matches(r))
                .flat_map(|r| r.targets.clone())
                .collect(),
            EcuPanelTab::Security => {
                self.hsm_audit
                    .iter()
                    .flat_map(|audit| {
                        audit
                            .findings
                            .iter()
                            .filter_map(|f| {
                                f.instruction_va
                                    .or(f.function_va)
                                    .map(|va| EcuJumpTarget::at(&f.id, va, f.function_va.is_some()))
                            })
                            .chain(audit.mailbox_edges.iter().map(|e| {
                                EcuJumpTarget::at(&e.channel, e.writer_instruction_va, true)
                            }))
                    })
                    .collect()
            }
            EcuPanelTab::Sdv => {
                let mut out = Vec::new();
                if let Some(sdv) = &self.sdv {
                    for f in &sdv.findings {
                        if let Some(va) = f.va {
                            out.push(EcuJumpTarget::at(&f.category, va, true));
                        }
                    }
                    if let Some(ad) = &sdv.adaptive {
                        for svc in &ad.services {
                            for m in svc.methods.iter().chain(svc.events.iter()) {
                                out.push(EcuJumpTarget::at(
                                    format!("0x{:04X}:0x{:04X}", svc.service_id, m.method_id),
                                    m.handler_va,
                                    true,
                                ));
                            }
                        }
                    }
                    if let Some(q) = &sdv.qnx {
                        for m in &q.mounts {
                            for h in &m.handlers {
                                out.push(EcuJumpTarget::at(&h.slot_name, h.handler_va, true));
                            }
                        }
                    }
                    if let Some(a) = &sdv.aaos {
                        for h in &a.handlers {
                            out.push(EcuJumpTarget::at(&h.property_name, h.handler_va, true));
                        }
                    }
                }
                out
            }
            EcuPanelTab::Vehicle => {
                let mut out = Vec::new();
                if let Some(vg) = &self.vehicle_graph {
                    let node_map: std::collections::BTreeMap<
                        &str,
                        &zeus_analysis::vehicle_graph::VehicleNode,
                    > = vg.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
                    if let Some(path) = vg.attack_paths.get(self.selected_vehicle_path) {
                        for hid in &path.hop_ids {
                            if let Some(node) = node_map.get(hid.as_str())
                                && let Some(va) = node.va
                            {
                                out.push(EcuJumpTarget::at(&node.label, va, true));
                            }
                        }
                    }
                    for f in &vg.findings {
                        if let Some(va) = f.va {
                            out.push(EcuJumpTarget::at(&f.category, va, true));
                        }
                    }
                    for n in &vg.nodes {
                        if let Some(va) = n.va {
                            out.push(EcuJumpTarget::at(&n.label, va, true));
                        }
                    }
                }
                out
            }
            EcuPanelTab::Bus => {
                if self.bus.view == EcuBusView::Hil
                    && let Some(hil) = &self.bus.hil_report
                    && let Some(va_str) = hil["handler_va"].as_str()
                    && let Ok(va) = u64::from_str_radix(va_str.trim_start_matches("0x"), 16)
                {
                    return vec![EcuJumpTarget::at(format!("HIL handler {va_str}"), va, true)];
                }
                self.bus
                    .correlation_rows()
                    .into_iter()
                    .flat_map(|r| r.targets)
                    .collect()
            }
            EcuPanelTab::Peripherals => {
                let mut out = Vec::new();
                if let Some(fuzz) = &self.fuzz_report {
                    for f in &fuzz.findings {
                        out.push(EcuJumpTarget::at(
                            format!("Crash #{}: {}", f.id, f.fault.kind.as_str()),
                            f.fault.pc,
                            true,
                        ));
                    }
                }
                if let Some(rehost) = &self.rehost_report {
                    for m in &rehost.mmio_models.entries {
                        if m.pc_site != 0 {
                            out.push(EcuJumpTarget::at(
                                format!("MMIO 0x{:08X}", m.mmio_addr),
                                m.pc_site,
                                true,
                            ));
                        }
                    }
                }
                if let Some(report) = &self.mmio {
                    out.extend(
                        report
                            .references
                            .iter()
                            .take(PAGE)
                            .map(|row| EcuJumpTarget::at(&row.symbol, row.instruction, true)),
                    );
                }
                out
            }
            EcuPanelTab::Export => Vec::new(),
        }
    }

    pub(super) fn snapshot(&self) -> Value {
        json!({
            "tab": self.tab, "physical": self.physical, "slice": self.slice,
            "maps": self.maps().iter().map(|m| json!({
                "address": m.address, "name": m.name, "kind": m.kind,
                "dimensions": [m.nx, m.ny, m.nz], "element_type": m.element_type,
                "confidence": m.confidence, "compu_method": m.compu_method,
                "score": m.score,
                "shared_axis_names": m.shared_axis_names,
            })).collect::<Vec<_>>(),
            "shared_axes": self.triage.as_ref().map(|t| &t.calibration.shared_axes),
            "shared_axis_edges": self.triage.as_ref().map(|t| &t.calibration.shared_axis_edges),
            "selected_map": self.selected_map, "grid": self.grid, "overlay_block": self.overlay,
            "surface": self.surface,
            "hunter": self.hunter,
            "hunter_score": self.hunter_score,
            "promoted_maps": self.promoted_maps,
            "migration": self.migration,
            "last_patch_export": self.last_patch_export,
            "last_a2l_export": self.last_a2l_export,
            "autosar": self.autosar.iter().filter(|row| self.row_matches(row)).take(128).collect::<Vec<_>>(),
            "flash_inspection": self.flash_inspection,
            "hsm_audit": self.hsm_audit,
            "sdv": self.sdv,
            "vehicle": self.vehicle_graph.as_ref().map(|vg| json!({
                "vehicle_name": vg.vehicle_name,
                "summary": vg.summary,
                "selected_path_index": self.selected_vehicle_path,
                "attack_paths": vg.attack_paths,
                "recovered_keys": vg.recovered_keys,
                "dynamic_proofs": vg.dynamic_proofs,
                "findings_count": vg.findings.len(),
            })),
            "bus": self.bus.snapshot(self.sources.as_ref()), "targets": self.targets(),
            "peripherals": self.mmio.as_ref().map(|report| json!({
                "device": report.device,
                "total": report.references.len(),
                "references": report.references.iter().take(PAGE).collect::<Vec<_>>(),
            })),
            "rehost_report": self.rehost_report,
            "fuzz_report": self.fuzz_report,
            "last_jump": self.last_jump, "active_image": self.active_image,
            "export": self.export, "error": self.error,
        })
    }

    pub(super) fn load_sdv_project(&mut self, path: &Path) -> Result<(), String> {
        self.sdv = Some(load_sdv_graph_from_project(path)?);
        self.error = None;
        Ok(())
    }

    pub(super) fn load_vehicle_project(&mut self, path: &Path) -> Result<(), String> {
        self.vehicle_graph = Some(load_vehicle_graph_from_project(path)?);
        self.selected_vehicle_path = 0;
        self.tab = EcuPanelTab::Vehicle;
        self.error = None;
        Ok(())
    }
}

enum PanelAction {
    Analyze,
    Source(EcuSource),
    Tab(EcuPanelTab),
    Map(u64),
    Slice(usize),
    Units(bool),
    Overlay(u16, bool),
    Jump(EcuJumpTarget),
    Export,
    Mdf(usize, usize, usize),
    Bus(EcuBusView),
    ReturnPrimary,
    RefreshGrid,
    PromoteHunter,
    RunRehost,
    RunFuzz,
    ApplyCellEdit {
        op: CellEditOp,
        value: f64,
        all_in_slice: bool,
    },
}

fn draw_vehicle(ui: &mut egui::Ui, panel: &mut EcuPanelState, action: &mut Option<PanelAction>) {
    let Some(vg) = &panel.vehicle_graph else {
        ui.label("Load a Whole-Vehicle .zeusdb (`vehicle-build`) to explore cross-domain attack chains (AAOS -> SOME/IP-SD/TLS-DoIP -> QNX/ara::com -> SecOC/BSW/Cal -> HSM -> Dynamic Proof).");
        return;
    };
    ui.strong(format!(
        "Whole-Vehicle Graph ({}): {} nodes · {} edges · {} attack paths ({} dynamically proven) · {} keys · {} findings ({} hardened excluded)",
        vg.vehicle_name,
        vg.summary.node_count,
        vg.summary.edge_count,
        vg.summary.attack_path_count,
        vg.summary.dynamically_proven_paths,
        vg.summary.recovered_key_count,
        vg.summary.finding_count,
        vg.summary.hardened_controls_count,
    ));
    ui.label(format!(
        "Domains: {}",
        vg.summary.domains_present.join(" · ")
    ));
    ui.separator();
    let node_map: std::collections::BTreeMap<&str, &zeus_analysis::vehicle_graph::VehicleNode> =
        vg.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    for (idx, path) in vg.attack_paths.iter().take(PAGE).enumerate() {
        let selected = idx == panel.selected_vehicle_path;
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(
                    selected,
                    format!(
                        "#{} [{} score={}{}] {}",
                        idx + 1,
                        path.severity,
                        path.score,
                        if path.dynamically_proven {
                            " · PROVEN"
                        } else {
                            ""
                        },
                        path.title
                    ),
                )
                .clicked()
            {
                panel.selected_vehicle_path = idx;
            }
            ui.label(path.hop_labels.join(" -> "));
            let links: Vec<_> = path
                .hop_ids
                .iter()
                .filter_map(|hid| node_map.get(hid.as_str()))
                .filter_map(|n| n.va.map(|va| EcuJumpTarget::at(&n.domain, va, true)))
                .collect();
            if !links.is_empty() {
                draw_links(ui, &links, action);
            }
        });
    }
    ui.separator();
    for f in vg.findings.iter().take(PAGE) {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(format!("[{}:{}]", f.domain, f.severity));
            ui.strong(&f.category);
            ui.label(&f.detail);
            if let Some(va) = f.va {
                draw_links(ui, &[EcuJumpTarget::at(&f.binary, va, true)], action);
            }
        });
    }
}

fn draw_sdv(ui: &mut egui::Ui, panel: &EcuPanelState, action: &mut Option<PanelAction>) {
    let Some(sdv) = &panel.sdv else {
        ui.label("Open an AArch64/x86_64 SDV binary or load a .zeusdb SDV project to inspect QNX, AAOS, and Adaptive AUTOSAR.");
        return;
    };
    ui.strong(format!(
        "SDV Cross-Domain Graph: {} node(s) · {} edge(s) · {} attack chain(s) · {} finding(s)",
        sdv.summary.node_count,
        sdv.summary.edge_count,
        sdv.summary.attack_chain_count,
        sdv.summary.finding_count,
    ));
    for chain in &sdv.attack_chains {
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("[{}] {}", chain.severity, chain.title));
            ui.label(chain.hops.join(" -> "));
        });
    }
    for f in &sdv.findings {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(format!("[{}:{}]", f.domain, f.severity));
            ui.strong(&f.category);
            ui.label(&f.detail);
            if let Some(va) = f.va {
                draw_links(ui, &[EcuJumpTarget::at(&f.category, va, true)], action);
            }
        });
    }
    if let Some(ad) = &sdv.adaptive {
        for svc in &ad.services {
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!(
                    "ara::com 0x{:04X}:{} ({} method(s))",
                    svc.service_id,
                    svc.instance_id,
                    svc.methods.len()
                ));
                let links: Vec<_> = svc
                    .methods
                    .iter()
                    .chain(svc.events.iter())
                    .map(|m| {
                        EcuJumpTarget::at(format!("0x{:04X}", m.method_id), m.handler_va, true)
                    })
                    .collect();
                draw_links(ui, &links, action);
            });
        }
    }
}

impl Zeus {
    pub(super) fn open_ecu_panel(&mut self) {
        self.workstation.dock.enabled = true;
        self.workstation
            .dock
            .focus_or_open_pane(dock::PaneKind::EcuForensics);
    }

    fn ecu_analysis(&self) -> &Analysis {
        &self
            .workstation
            .ecu_panel
            .peer_origin
            .as_ref()
            .map_or(self.document.as_ref(), |peer| &peer.document)
            .analysis
    }

    pub(super) fn analyze_ecu(&mut self, paths: EcuForensicsPaths) -> Result<(), String> {
        self.ecu_return_primary();
        self.open_ecu_panel();
        self.workstation.ecu_panel.analyze(
            &self.document,
            &self.original_bytes,
            self.project_path.as_deref(),
            paths,
        )
    }

    pub(super) fn pick_ecu_source(&mut self, source: EcuSource) -> Result<(), String> {
        self.open_ecu_panel();
        if let Some(path) = rfd::FileDialog::new()
            .set_title(source.label())
            .add_filter(source.label(), source.extensions())
            .pick_file()
        {
            let mut paths = self.workstation.ecu_panel.paths.clone();
            let path = path
                .to_str()
                .ok_or("The selected path is not UTF-8.")?
                .to_owned();
            *source.path(&mut paths) = Some(path);
            if source == EcuSource::Dbc {
                paths.arxml_path = None;
            } else if source == EcuSource::Arxml {
                paths.dbc_path = None;
            }
            self.analyze_ecu(paths)?;
        }
        Ok(())
    }

    pub(super) fn ecu_select_map(&mut self, address: u64, slice: usize) -> Result<(), String> {
        let panel = &mut self.workstation.ecu_panel;
        let nz = panel
            .maps()
            .iter()
            .find(|m| m.address == address)
            .ok_or("The calibration map was not discovered.")?
            .nz;
        if slice >= nz {
            return Err(format!(
                "Select a Z slice from 0 to {}.",
                nz.saturating_sub(1)
            ));
        }
        panel.hunter.enabled = false;
        panel.selected_map = Some(address);
        panel.slice = slice;
        self.refresh_ecu_grid()
    }

    pub(super) fn ecu_set_physical(&mut self, physical: bool) -> Result<(), String> {
        self.workstation.ecu_panel.physical = physical;
        self.refresh_ecu_grid()
    }

    pub(super) fn refresh_ecu_grid(&mut self) -> Result<(), String> {
        let panel = &mut self.workstation.ecu_panel;
        let (doc, orig) = if let Some(peer) = &panel.peer_origin {
            (Arc::clone(&peer.document), peer.original_bytes.clone())
        } else {
            (Arc::clone(&self.document), self.original_bytes.clone())
        };
        panel.rebuild_merged_maps(&doc.analysis);
        panel.refresh_grid(&doc.analysis, &orig)
    }

    pub(super) fn ecu_map_hunter_configure(
        &mut self,
        mut config: MapHunterConfig,
    ) -> Result<(), String> {
        if config.address == 0 && !config.address_text.trim().is_empty() {
            let t = config.address_text.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                if let Ok(parsed) = u64::from_str_radix(hex, 16) {
                    config.address = parsed;
                }
            } else if let Ok(parsed) = t.parse::<u64>() {
                config.address = parsed;
            }
        } else if config.address_text.trim().is_empty() || config.address_text == "0x0" {
            config.address_text = format!("0x{:X}", config.address);
        }
        self.workstation.ecu_panel.hunter = config;
        self.workstation.ecu_panel.slice = 0;
        self.refresh_ecu_grid()
    }

    pub(super) fn ecu_map_hunter_promote(&mut self, name: Option<String>) -> Result<u64, String> {
        let doc = if let Some(peer) = &self.workstation.ecu_panel.peer_origin {
            Arc::clone(&peer.document)
        } else {
            Arc::clone(&self.document)
        };
        let orig = if let Some(peer) = &self.workstation.ecu_panel.peer_origin {
            peer.original_bytes.clone()
        } else {
            self.original_bytes.clone()
        };
        let panel = &mut self.workstation.ecu_panel;
        let (_, score) = map_hunter::build_hunter_grid(
            &doc.analysis,
            &orig,
            &panel.hunter,
            0,
            panel.physical,
            panel.surface.diff_mode,
        )?;
        let cfg = &panel.hunter;
        let resolved_name = name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                (!cfg.name_draft.trim().is_empty()).then(|| cfg.name_draft.trim().to_owned())
            })
            .unwrap_or_else(|| format!("HUNTER_{:08X}", cfg.address));
        let promoted = PromotedMap {
            name: resolved_name,
            address: cfg.address,
            nx: cfg.nx,
            ny: cfg.ny,
            nz: cfg.nz,
            element_type: cfg.element_type,
            endian: cfg.endian,
            column_major: cfg.column_major,
            row_stride_bytes: cfg.row_stride_bytes,
            header_skip_bytes: cfg.header_skip_bytes,
            scale: cfg.scale,
            offset: cfg.offset,
            unit: (!cfg.unit.trim().is_empty()).then(|| cfg.unit.trim().to_owned()),
            preview_score: score,
        };
        let addr = promoted.address;
        if let Some(existing) = panel.promoted_maps.iter_mut().find(|p| p.address == addr) {
            *existing = promoted;
        } else {
            panel.promoted_maps.push(promoted);
        }
        panel.hunter.enabled = false;
        panel.selected_map = Some(addr);
        panel.slice = 0;
        panel.rebuild_merged_maps(&doc.analysis);
        panel.refresh_grid(&doc.analysis, &orig)?;
        self.dirty = true;
        Ok(addr)
    }

    pub(super) fn ecu_edit_cells(
        &mut self,
        cells: &[(usize, usize)],
        z: Option<usize>,
        physical_input: bool,
        op: CellEditOp,
        operand: f64,
    ) -> Result<usize, String> {
        if !operand.is_finite() {
            return Err("Edit value must be finite.".into());
        }
        if cells.is_empty() {
            return Err("Select at least one cell to edit.".into());
        }
        self.ecu_return_primary();
        let (
            values_va,
            nx,
            ny,
            nz,
            elem_type,
            endian,
            col_major,
            row_stride,
            scale,
            offset,
            map_name,
            a2l_module,
            compu_method,
            limits,
        ) = {
            let panel = &self.workstation.ecu_panel;
            if panel.hunter.enabled {
                let c = &panel.hunter;
                let unit = u64::from(self.document.analysis.layout.address_unit_bytes().max(1));
                let va = c
                    .address
                    .saturating_add((c.header_skip_bytes as u64).div_ceil(unit));
                (
                    va,
                    c.nx,
                    c.ny,
                    c.nz,
                    c.element_type,
                    c.endian,
                    c.column_major,
                    c.row_stride_bytes,
                    Some((c.scale, c.offset)),
                    0.0,
                    format!("HUNTER_{:X}", c.address),
                    None,
                    None,
                    None,
                )
            } else {
                let map = panel
                    .selected()
                    .ok_or("Select a calibration map or enable Map Hunter first.")?;
                let va = map
                    .values_va
                    .ok_or("The selected map has no mapped values.")?;
                let promoted_so = panel
                    .promoted_maps
                    .iter()
                    .find(|p| p.address == map.address)
                    .map(|p| (p.scale, p.offset));
                let promoted_stride = panel
                    .promoted_maps
                    .iter()
                    .find(|p| p.address == map.address)
                    .and_then(|p| p.row_stride_bytes);
                (
                    va,
                    map.nx,
                    map.ny,
                    map.nz,
                    map.element_type,
                    map.byte_order
                        .unwrap_or(self.document.analysis.layout.endian),
                    map.column_major,
                    promoted_stride,
                    promoted_so,
                    0.0,
                    map.name.clone(),
                    map.a2l_module.clone(),
                    map.compu_method.clone(),
                    map.a2l_limits,
                )
            }
        };
        let _ = offset;
        let z = z.unwrap_or(self.workstation.ecu_panel.slice);
        if z >= nz {
            return Err(format!("Slice z={z} out of range (nz={nz})."));
        }
        let width = elem_type.width();
        let unit = u64::from(self.document.analysis.layout.address_unit_bytes().max(1));
        let space = AddressSpace::from_source(
            self.document.analysis.bytes.clone(),
            &self.document.analysis.layout,
        );
        let a2l_db = self
            .workstation
            .ecu_panel
            .sources
            .as_ref()
            .and_then(|s| s.a2l.as_ref());
        let to_phys = |raw: f64| -> Option<f64> {
            if let Some((s, o)) = scale {
                return Some(s * raw + o);
            }
            let db = a2l_db?;
            let method = compu_method.as_deref()?;
            match convert_raw_to_physical_in(db, a2l_module.as_deref(), method, raw, limits) {
                Some(A2lPhysicalValue::Number(v)) => Some(v),
                _ => None,
            }
        };
        let to_raw = |phys: f64| -> Result<f64, String> {
            if let Some((s, o)) = scale {
                if s.abs() < 1e-12 {
                    return Err("Zero scale factor cannot invert physical value.".into());
                }
                return Ok((phys - o) / s);
            }
            let db = a2l_db.ok_or("No A2L COMPU_METHOD available for physical edit.")?;
            let method = compu_method
                .as_deref()
                .ok_or("Selected map has no COMPU_METHOD for physical edit.")?;
            let p0 =
                match convert_raw_to_physical_in(db, a2l_module.as_deref(), method, 0.0, limits) {
                    Some(A2lPhysicalValue::Number(v)) => v,
                    _ => return Err("Physical COMPU_METHOD is non-numeric.".into()),
                };
            let p1 =
                match convert_raw_to_physical_in(db, a2l_module.as_deref(), method, 1.0, limits) {
                    Some(A2lPhysicalValue::Number(v)) => v,
                    _ => return Err("Physical COMPU_METHOD is non-numeric.".into()),
                };
            let slope = p1 - p0;
            if slope.abs() < 1e-12 {
                return Err("Constant COMPU_METHOD cannot be inverted.".into());
            }
            Ok((phys - p0) / slope)
        };

        let mut undo_batch = Vec::with_capacity(cells.len());
        let mut applied = 0usize;
        for &(x, y) in cells {
            if x >= nx || y >= ny {
                return Err(format!("Cell ({x}, {y}) out of bounds ({nx}x{ny})."));
            }
            let byte_off =
                map_hunter::cell_byte_offset(nx, ny, [x, y, z], width, col_major, row_stride)
                    .ok_or("Cell byte offset overflow.")?;
            if !(byte_off as u64).is_multiple_of(unit) {
                return Err("Cell byte offset is misaligned for address unit.".into());
            }
            let cell_va = values_va.saturating_add((byte_off as u64) / unit);
            let cur_bytes = space
                .read_virtual(cell_va, width)
                .ok_or_else(|| format!("Cell ({x}, {y}) at 0x{cell_va:X} is unmapped."))?;
            let cur_raw = elem_type
                .decode(&cur_bytes, endian)
                .ok_or("Failed decoding current cell value.")?;
            let next_raw = if physical_input {
                let cur_phys =
                    to_phys(cur_raw).ok_or("Cannot evaluate current physical value for edit.")?;
                let next_phys = match op {
                    CellEditOp::Set => operand,
                    CellEditOp::AddDelta => cur_phys + operand,
                    CellEditOp::MultiplyPercent => cur_phys * (1.0 + operand / 100.0),
                };
                to_raw(next_phys)?
            } else {
                match op {
                    CellEditOp::Set => operand,
                    CellEditOp::AddDelta => cur_raw + operand,
                    CellEditOp::MultiplyPercent => cur_raw * (1.0 + operand / 100.0),
                }
            };
            let new_bytes = map_hunter::encode_cell_value(elem_type, endian, next_raw)?;
            let file_off = self
                .document
                .analysis
                .layout
                .file_offset(cell_va)
                .ok_or_else(|| {
                    format!("Cell at 0x{cell_va:X} has no file backing for patching.")
                })?;
            let desc = format!("ecu {map_name}[{x},{y},{z}] = {next_raw}");
            let patch_id = self.patches.record(
                &self.original_bytes,
                file_off,
                Some(cell_va),
                new_bytes,
                desc,
            )?;
            if let Some(patch) = self
                .patches
                .patches()
                .iter()
                .find(|p| p.id == patch_id)
                .cloned()
            {
                undo_batch.push(UndoAction::AddPatch { patch });
            }
            applied += 1;
        }
        if undo_batch.len() == 1 {
            self.undo_stack.push(undo_batch.remove(0));
        } else if !undo_batch.is_empty() {
            self.undo_stack.push(UndoAction::Batch(undo_batch));
        }
        self.dirty = true;
        self.sync_live_patches();
        self.refresh_ecu_grid()?;
        Ok(applied)
    }

    pub(super) fn ecu_export_patched(&mut self, format: &str, path: &str) -> Result<(), String> {
        let out_path = Path::new(path);
        let fmt = format.trim().to_ascii_lowercase();
        let report = match fmt.as_str() {
            "bin" | "binary" | "raw" => {
                export_patched_source(out_path, &self.original_bytes, &self.patches)?
            }
            "ihex" | "hex" => export_patched_ihex(
                out_path,
                &self.document.analysis.layout,
                &self.original_bytes,
                &self.patches,
            )?,
            "srec" | "mot" => export_patched_srec(
                out_path,
                &self.document.analysis.layout,
                &self.original_bytes,
                &self.patches,
            )?,
            other => return Err(format!("Unsupported patched export format '{other}'.")),
        };
        let summary = format!(
            "{fmt} -> {path} ({} patches, {} B, sha256={})",
            report.patches_applied, report.bytes_changed, report.after_sha256
        );
        self.workstation.ecu_panel.last_patch_export = Some(summary);
        Ok(())
    }

    pub(super) fn ecu_export_a2l(
        &mut self,
        path: &str,
        project_name: Option<&str>,
    ) -> Result<(), String> {
        let entries: Vec<A2lExportMap> = self
            .workstation
            .ecu_panel
            .maps()
            .iter()
            .map(|m| {
                let mut export = m.a2l_export();
                if let Some(p) = self
                    .workstation
                    .ecu_panel
                    .promoted_maps
                    .iter()
                    .find(|p| p.address == m.address)
                {
                    export.header_padding_bytes = p.header_skip_bytes;
                    if ((p.scale - 1.0).abs() > 1e-12 || p.offset.abs() > 1e-12)
                        && p.scale.is_finite()
                        && p.offset.is_finite()
                    {
                        export.compu_linear = Some([p.scale, p.offset]);
                    }
                    export.unit = p.unit.clone();
                    if let Some(stride) = p.row_stride_bytes {
                        export.row_padding_bytes =
                            stride.saturating_sub(p.nx.saturating_mul(p.element_type.width()));
                    }
                }
                export
            })
            .collect();
        if entries.is_empty() {
            return Err("No calibration maps available to export to A2L.".into());
        }
        let title = project_name.unwrap_or("ZEUS_ECU");
        let text = synthesize_typed_a2l(title, &entries);
        std::fs::write(path, &text)
            .map_err(|e| format!("Failed writing exported A2L to '{path}': {e}"))?;
        self.workstation.ecu_panel.last_a2l_export =
            Some(format!("{path} ({} entries)", entries.len()));
        Ok(())
    }

    pub(super) fn ecu_migrate_a2l(
        &mut self,
        a2l_path: &str,
        target_binary_path: &str,
        export_a2l_path: Option<&str>,
    ) -> Result<(), String> {
        let a2l_text = std::fs::read_to_string(a2l_path)
            .map_err(|e| format!("Failed reading source A2L '{a2l_path}': {e}"))?;
        let db = zeus_firmware::automotive::parse_a2l(&a2l_text)
            .map_err(|e| format!("Invalid source A2L '{a2l_path}': {e}"))?;
        let target_doc = Document::open(PathBuf::from(target_binary_path), None, None, None)?;
        let report = migrate_a2l(&self.document.analysis, &db, &target_doc.analysis);
        if let Some(out) = export_a2l_path {
            std::fs::write(out, &report.ported_a2l)
                .map_err(|e| format!("Failed writing ported A2L '{out}': {e}"))?;
            self.workstation.ecu_panel.last_a2l_export = Some(out.to_owned());
        }
        self.workstation.ecu_panel.migration = Some(report);
        Ok(())
    }

    pub(super) fn ecu_set_overlay(&mut self, block: u16, enabled: bool) -> Result<(), String> {
        self.ecu_return_primary();
        let analysis = &mut Arc::make_mut(&mut self.document).analysis;
        set_tricore_ovc(&mut analysis.layout.banks, block, enabled)?;
        self.workstation.ecu_panel.overlay = Some(block);
        self.refresh_ecu_grid()
    }

    pub(super) fn ecu_toggle_current_overlay(&mut self) -> Result<(), String> {
        let block = self
            .workstation
            .ecu_panel
            .overlay
            .ok_or("Analyze an ECU with an OVC block first.")?;
        let enabled = self
            .ecu_analysis()
            .layout
            .banks
            .iter()
            .any(|b| b.id == block && b.redirects_tricore_data() && b.active);
        self.ecu_set_overlay(block, !enabled)
    }

    pub(super) fn ecu_jump_index(&mut self, index: usize) -> Result<(), String> {
        let target = self
            .workstation
            .ecu_panel
            .targets()
            .get(index)
            .cloned()
            .ok_or("No ECU row target at that index.")?;
        self.ecu_jump(target)
    }

    fn ecu_jump(&mut self, target: EcuJumpTarget) -> Result<(), String> {
        let panel = &mut self.workstation.ecu_panel;
        let primary = panel.workspace.as_ref().map(Workspace::primary_id);
        let image = target.image_id.or(primary);
        if image == primary {
            self.ecu_return_primary();
        } else if image != panel.active_image {
            let peer = panel
                .workspace
                .as_ref()
                .and_then(|w| w.image(image?))
                .ok_or("The IPC endpoint image is not mounted.")?;
            let doc = Arc::new(Document::from_analysis(
                peer.meta.name.clone(),
                None,
                peer.analysis.clone(),
            ));
            if panel.peer_origin.is_none() {
                panel.peer_origin = Some(PeerOrigin {
                    document: Arc::clone(&self.document),
                    original_bytes: self.original_bytes.clone(),
                    annotations: std::mem::take(&mut self.annotations),
                    patches: std::mem::take(&mut self.patches),
                    live_patched_ranges: std::mem::take(&mut self.live_patched_ranges),
                    undo: std::mem::take(&mut self.undo_stack),
                    dirty: self.dirty,
                });
            }
            self.original_bytes = doc.analysis.bytes.clone();
            self.document = doc;
            self.ecu_invalidate_navigation();
        }
        if self
            .document
            .analysis
            .layout
            .section(target.address)
            .is_none()
        {
            return Err(format!(
                "Address 0x{:X} is outside the mapped core.",
                target.address
            ));
        }
        self.workstation.ecu_panel.active_image = image;
        self.workstation.ecu_panel.last_jump = Some(target.clone());
        if target.code {
            self.workstation.use_ssa_decompiler = true;
        } else {
            self.workstation
                .dock
                .focus_or_open_pane(dock::PaneKind::Hex);
        }
        self.jump(
            target.address,
            Some(if target.code {
                View::Disassembly
            } else {
                View::Hex
            }),
        );
        Ok(())
    }

    fn ecu_invalidate_navigation(&mut self) {
        self.graph = None;
        self.decompile_result.clear();
        self.decompile_job = None;
        self.workstation.il_stage_cache.clear();
        self.workstation.decompile_vars.clear();
        self.workstation.decompile_vars_job = None;
        self.active_token = None;
        self.history = vec![self.location()];
        self.history_position = 0;
    }

    fn ecu_return_primary(&mut self) {
        let Some(primary) = self.workstation.ecu_panel.peer_origin.take() else {
            return;
        };
        self.document = primary.document;
        self.original_bytes = primary.original_bytes;
        self.annotations = primary.annotations;
        self.patches = primary.patches;
        self.live_patched_ranges = primary.live_patched_ranges;
        self.undo_stack = primary.undo;
        self.dirty = primary.dirty;
        self.workstation.ecu_panel.active_image = self
            .workstation
            .ecu_panel
            .workspace
            .as_ref()
            .map(Workspace::primary_id);
        let address = self.document.start_address();
        self.ecu_invalidate_navigation();
        self.jump(address, Some(View::Disassembly));
    }

    pub(super) fn ecu_viewing_peer(&self) -> bool {
        self.workstation.ecu_panel.peer_origin.is_some()
    }

    pub(super) fn ecu_load_hil_report(&mut self, path: &Path) -> Result<(), String> {
        let txt = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read HIL report '{}': {e}", path.display()))?;
        let val: Value =
            serde_json::from_str(&txt).map_err(|e| format!("Invalid HIL report JSON: {e}"))?;
        self.workstation.ecu_panel.bus.hil_report = Some(val);
        self.workstation.ecu_panel.tab = EcuPanelTab::Bus;
        self.workstation.ecu_panel.bus.view = EcuBusView::Hil;
        Ok(())
    }

    pub(super) fn ecu_run_rehost(
        &mut self,
        entry_va: Option<u64>,
        max_steps: Option<u64>,
    ) -> Result<(), String> {
        let analysis = &self.ecu_analysis().clone();
        let cfg = zeus_dynamic::RehostConfig {
            entry_va,
            max_steps: max_steps.unwrap_or(25_000),
            ..Default::default()
        };
        let report = zeus_dynamic::rehost_firmware(analysis, &cfg)?;
        self.workstation.ecu_panel.rehost_report = Some(report);
        self.workstation.ecu_panel.tab = EcuPanelTab::Peripherals;
        Ok(())
    }

    pub(super) fn ecu_run_fuzz(
        &mut self,
        protocol: &str,
        iterations: usize,
        handler_va: Option<u64>,
    ) -> Result<(), String> {
        let analysis = &self.ecu_analysis().clone();
        let proto = zeus_dynamic::FuzzProtocol::parse(protocol)?;
        let delivery = if handler_va.is_some() {
            zeus_dynamic::FuzzInputDelivery::Hybrid {
                buf_addr: 0x2000_8000,
                max_len: 512,
                ptr_reg: Some("r0".into()),
                len_reg: Some("r1".into()),
            }
        } else {
            zeus_dynamic::FuzzInputDelivery::MmioStream
        };
        let cfg = zeus_dynamic::FuzzConfig {
            harness_va: handler_va,
            protocol: proto,
            delivery,
            iterations: iterations.clamp(1, 50_000),
            fault_monitor: zeus_dynamic::fault_monitor_for_analysis(analysis),
            ..Default::default()
        };
        let report = zeus_dynamic::fuzz_ecu_firmware(analysis, &cfg)?;
        self.workstation.ecu_panel.fuzz_report = Some(report);
        self.workstation.ecu_panel.tab = EcuPanelTab::Peripherals;
        Ok(())
    }

    pub(super) fn ecu_load_fuzz_report(&mut self, path: &Path) -> Result<(), String> {
        let txt = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read fuzz report '{}': {e}", path.display()))?;
        let report: zeus_dynamic::FuzzReport =
            serde_json::from_str(&txt).map_err(|e| format!("Invalid fuzz report JSON: {e}"))?;
        self.workstation.ecu_panel.fuzz_report = Some(report);
        self.workstation.ecu_panel.tab = EcuPanelTab::Peripherals;
        Ok(())
    }

    pub(super) fn ecu_select_bus(&mut self, view: EcuBusView, offset: usize) {
        let panel = &mut self.workstation.ecu_panel;
        panel.bus.select(panel.sources.as_ref(), view, offset);
        if view == EcuBusView::Correlations
            && panel.bus.correlations.is_none()
            && let (Some(triage), Some(sources)) = (&panel.triage, &panel.sources)
            && let Some(capture) = &sources.capture
        {
            let document = panel
                .peer_origin
                .as_ref()
                .map_or(&self.document, |peer| &peer.document);
            let mut corr = correlate_calibration_capture(
                &document.analysis,
                triage,
                capture,
                sources.a2l.as_ref(),
                sources.bus.as_ref(),
                sources.diagnostics.as_ref(),
                panel.bus.frame_re.as_ref(),
            );
            let p6 = correlate_p6_bus_security(
                None,
                None,
                Some(&document.analysis),
                Some(triage),
                capture,
                sources.fibex.as_ref(),
            );
            corr.flexray_correlations = p6.flexray_correlations;
            corr.canxl_correlations = p6.canxl_correlations;
            corr.someip_sd_correlations = p6.someip_sd_correlations;
            corr.secoc_correlations = p6.secoc_correlations;
            corr.tls_doip_correlations = p6.tls_doip_correlations;
            corr.recovered_secoc_keys = p6.recovered_secoc_keys;
            panel.bus.correlations = Some(corr);
        }
    }

    pub(super) fn ecu_mdf_samples(
        &mut self,
        group: usize,
        channel: usize,
        offset: usize,
    ) -> Result<(), String> {
        let panel = &mut self.workstation.ecu_panel;
        panel
            .bus
            .sample(panel.sources.as_ref(), group, channel, offset)
    }

    pub(super) fn ecu_export(&mut self, request: EcuExportRequest) -> Result<(), String> {
        if request.functions.is_empty()
            && request.emulate_vectors.is_empty()
            && request.differential_vectors.is_empty()
        {
            return Err("Select at least one function or differential vector.".into());
        }
        let options = ExportCOptions {
            verify_compile: true,
            function_filter: (!request.functions.is_empty()).then_some(request.functions),
            differential_vectors: request.differential_vectors,
            ..Default::default()
        };
        self.workstation.ecu_panel.export = Some(zeus_agent::export_c::export_with_emulation(
            &self.document.analysis,
            Some(&self.workstation.type_library),
            Path::new(&request.out_dir),
            options,
            &request.emulate_vectors,
        )?);
        Ok(())
    }

    pub(super) fn draw_ecu_panel(&mut self, ui: &mut Ui) {
        let mut action = None;
        let banks: BTreeMap<_, _> = self
            .ecu_analysis()
            .layout
            .banks
            .iter()
            .filter(|b| b.redirects_tricore_data())
            .map(|b| (b.id, b.active))
            .collect();
        ui.horizontal_wrapped(|ui| {
            if ui.button("Analyze ECU").clicked() {
                action = Some(PanelAction::Analyze);
            }
            ui.menu_button("Load file", |ui| {
                for source in EcuSource::ALL {
                    if ui.button(source.label()).clicked() {
                        action = Some(PanelAction::Source(source));
                        ui.close();
                    }
                }
            });
            if self.ecu_viewing_peer() && ui.button("Return to primary core").clicked() {
                action = Some(PanelAction::ReturnPrimary);
            }
        });
        let panel = &mut self.workstation.ecu_panel;
        let widget_rects = &mut self.widget_rects;
        ui.horizontal_wrapped(|ui| {
            for tab in EcuPanelTab::ALL {
                let response = ui.selectable_label(panel.tab == tab, tab.label());
                widget_rects.insert(format!("ecu_tab_{}", tab.label()), response.rect);
                if response.clicked() {
                    action = Some(PanelAction::Tab(tab));
                }
            }
        });
        if let Some(error) = &panel.error {
            ui.label(RichText::new(error).color(ui.visuals().error_fg_color));
        }
        ui.separator();
        ScrollArea::vertical()
            .id_salt("ecu_panel_scroll")
            .show(ui, |ui| match panel.tab {
                EcuPanelTab::Maps => draw_calibration(ui, panel, &banks, widget_rects, &mut action),
                EcuPanelTab::Autosar => {
                    ui.add(
                        egui::TextEdit::singleline(&mut panel.filter)
                            .hint_text("Filter AUTOSAR and IPC rows"),
                    );
                    for row in panel.autosar.iter().filter(|row| panel.row_matches(row)) {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(format!("{} · {}", row.kind, row.label));
                            ui.label(&row.detail);
                            draw_links(ui, &row.targets, &mut action);
                        });
                    }
                }
                EcuPanelTab::Security => draw_security(ui, panel, &mut action),
                EcuPanelTab::Sdv => draw_sdv(ui, panel, &mut action),
                EcuPanelTab::Vehicle => draw_vehicle(ui, panel, &mut action),
                EcuPanelTab::Bus => panel.bus.draw(ui, panel.sources.as_ref(), &mut action),
                EcuPanelTab::Peripherals => {
                    ui.horizontal(|ui| {
                        if ui.button("Run Autonomous Rehost").clicked() {
                            action = Some(PanelAction::RunRehost);
                        }
                        if ui.button("Run ECU Fuzz (UDS)").clicked() {
                            action = Some(PanelAction::RunFuzz);
                        }
                    });
                    if let Some(rehost) = &panel.rehost_report {
                        ui.separator();
                        ui.strong(format!(
                            "Autonomous Rehost ({}): entry={} · {} steps · {} edges · {} MMIO models",
                            rehost.architecture,
                            rehost.hex_entry_va,
                            rehost.steps_executed,
                            rehost.unique_edges,
                            rehost.mmio_models.entries.len(),
                        ));
                        for entry in rehost.mmio_models.entries.iter().take(PAGE) {
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(format!(
                                    "0x{:08X} ({}B) {:?}",
                                    entry.mmio_addr, entry.width, entry.model
                                ));
                                if entry.pc_site != 0 {
                                    draw_links(
                                        ui,
                                        &[EcuJumpTarget::at(
                                            format!("PC 0x{:X}", entry.pc_site),
                                            entry.pc_site,
                                            true,
                                        )],
                                        &mut action,
                                    );
                                }
                                if let Some(note) = &entry.synthesis_note {
                                    ui.label(note);
                                }
                            });
                        }
                    }
                    if let Some(fuzz) = &panel.fuzz_report {
                        ui.separator();
                        ui.strong(format!(
                            "ECU Fuzzer ({}): {} iters · {:.0} execs/s · {} edges · {} blocks · {} unique crashes",
                            fuzz.protocol,
                            fuzz.iterations_executed,
                            fuzz.execs_per_sec,
                            fuzz.unique_edges,
                            fuzz.covered_blocks,
                            fuzz.unique_crashes,
                        ));
                        for f in &fuzz.findings {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(format!("#{} {}", f.id, f.fault.kind.as_str()));
                                draw_links(
                                    ui,
                                    &[EcuJumpTarget::at(
                                        format!("Crash VA 0x{:X}", f.fault.pc),
                                        f.fault.pc,
                                        true,
                                    )],
                                    &mut action,
                                );
                                ui.monospace(format!("min={}B {}", f.minimized_len, f.minimized_input_hex));
                                if let Some(ttd) = &f.ttd_analysis {
                                    ui.label(format!(
                                        "TTD hops={} offsets={:?}",
                                        ttd.backslice_hops, ttd.offending_input_offsets
                                    ));
                                }
                            });
                        }
                    }
                    ui.separator();
                    if let Some(report) = &panel.mmio {
                        ui.strong(&report.device);
                        ui.label(format!("{} peripheral references", report.references.len()));
                        for row in report.references.iter().take(PAGE) {
                            ui.horizontal_wrapped(|ui| {
                                let operation = if row.write { "Write" } else { "Read" };
                                ui.label(format!(
                                    "{operation} · {} bytes · 0x{:08X}",
                                    row.width, row.address
                                ));
                                draw_links(
                                    ui,
                                    &[EcuJumpTarget::at(&row.symbol, row.instruction, true)],
                                    &mut action,
                                );
                                for field in &row.fields {
                                    ui.monospace(format!("{} 0x{:X}", field.name, field.mask));
                                }
                            });
                        }
                    } else if panel.rehost_report.is_none() && panel.fuzz_report.is_none() {
                        ui.label("Run Autonomous Rehost or load a CMSIS-SVD file to inspect peripherals.");
                    }
                }
                EcuPanelTab::Export => draw_export(ui, panel, &mut action),
            });
        if action.is_some() {
            panel.pending = action;
        }
    }

    pub(super) fn apply_ecu_panel_action(&mut self) {
        if let Some(action) = self.workstation.ecu_panel.pending.take() {
            let result = self.ecu_panel_action(action);
            self.workstation.ecu_panel.error = result.err();
        }
    }

    fn ecu_panel_action(&mut self, action: PanelAction) -> Result<(), String> {
        match action {
            PanelAction::Analyze => self.analyze_ecu(self.workstation.ecu_panel.paths.clone()),
            PanelAction::Source(source) => self.pick_ecu_source(source),
            PanelAction::Tab(tab) => {
                self.workstation.ecu_panel.tab = tab;
                Ok(())
            }
            PanelAction::Map(address) => self.ecu_select_map(address, 0),
            PanelAction::Slice(slice) => {
                let address = self
                    .workstation
                    .ecu_panel
                    .selected_map
                    .ok_or("Select a calibration map.")?;
                self.ecu_select_map(address, slice)
            }
            PanelAction::Units(physical) => self.ecu_set_physical(physical),
            PanelAction::Overlay(block, enabled) => self.ecu_set_overlay(block, enabled),
            PanelAction::Jump(target) => self.ecu_jump(target),
            PanelAction::ReturnPrimary => {
                self.ecu_return_primary();
                Ok(())
            }
            PanelAction::Mdf(group, channel, offset) => {
                self.ecu_mdf_samples(group, channel, offset)
            }
            PanelAction::Bus(view) => {
                self.ecu_select_bus(view, 0);
                Ok(())
            }
            PanelAction::RefreshGrid => self.refresh_ecu_grid(),
            PanelAction::PromoteHunter => {
                self.ecu_map_hunter_promote(None)?;
                Ok(())
            }
            PanelAction::RunRehost => self.ecu_run_rehost(None, None),
            PanelAction::RunFuzz => self.ecu_run_fuzz("uds", 256, None),
            PanelAction::ApplyCellEdit {
                op,
                value,
                all_in_slice,
            } => {
                let grid = self
                    .workstation
                    .ecu_panel
                    .grid
                    .as_ref()
                    .ok_or("No calibration grid selected.")?;
                let coords: Vec<(usize, usize)> = if all_in_slice {
                    grid.cells.iter().map(|c| (c.x, c.y)).collect()
                } else {
                    vec![
                        self.workstation
                            .ecu_panel
                            .surface
                            .selected_cell
                            .unwrap_or((0, 0)),
                    ]
                };
                let physical = self.workstation.ecu_panel.physical;
                self.ecu_edit_cells(&coords, None, physical, op, value)?;
                Ok(())
            }
            PanelAction::Export => {
                let panel = &self.workstation.ecu_panel;
                let mut functions = Vec::new();
                for key in panel
                    .export_functions
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|key| !key.is_empty())
                {
                    functions.push(
                        self.resolve_address(key)
                            .ok_or_else(|| format!("Unknown function '{key}'."))?,
                    );
                }
                if functions.is_empty() && panel.export_vectors.trim().is_empty() {
                    functions.push(
                        self.document
                            .analysis
                            .function(self.address)
                            .ok_or("Move the cursor into a function or supply function addresses.")?
                            .start,
                    );
                }
                let emulate_vectors = if panel.export_vectors.trim().is_empty() {
                    Vec::new()
                } else {
                    serde_json::from_str(&panel.export_vectors)
                        .map_err(|error| format!("Invalid vector JSON: {error}"))?
                };
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("C11 project destination")
                    .pick_folder()
                {
                    self.ecu_export(EcuExportRequest {
                        out_dir: path.to_string_lossy().into_owned(),
                        functions,
                        emulate_vectors,
                        differential_vectors: Vec::new(),
                    })?;
                }
                Ok(())
            }
        }
    }
}

fn severity_color(severity: AuditSeverity) -> Color32 {
    match severity {
        AuditSeverity::Critical => Color32::from_rgb(220, 60, 60),
        AuditSeverity::High => Color32::from_rgb(235, 130, 50),
        AuditSeverity::Medium => Color32::from_rgb(225, 190, 65),
        AuditSeverity::Low => Color32::from_rgb(100, 175, 230),
        AuditSeverity::Info => Color32::from_rgb(150, 155, 165),
    }
}

fn draw_security(ui: &mut Ui, panel: &EcuPanelState, action: &mut Option<PanelAction>) {
    if let Some(flash) = &panel.flash_inspection {
        ui.strong(format!(
            "Flash Container: {} · {} block(s)",
            flash.container_kind,
            flash.blocks.len()
        ));
        if let Some(valid) = flash.global_checksum_valid {
            let text = if valid {
                "Global checksum: PASS"
            } else {
                "Global checksum: FAIL"
            };
            let color = if valid {
                Color32::from_rgb(90, 210, 120)
            } else {
                Color32::from_rgb(225, 70, 70)
            };
            ui.label(RichText::new(text).color(color));
        }
        for ucb in &flash.boot_security.aurix_ucbs {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("AURIX {}", ucb.slot_name));
                ui.label(format!(
                    "0x{:08X} · {}",
                    ucb.address, ucb.confirmation_state
                ));
                if let Some(locked) = ucb.dbg_interface_locked {
                    ui.label(if locked { "DBG_LOCKED" } else { "DBG_UNLOCKED" });
                }
                if let Some(hsm) = ucb.hsm_boot_enabled {
                    ui.label(if hsm { "HSM_ON" } else { "HSM_OFF" });
                }
            });
        }
        for nxp in &flash.boot_security.nxp_boot {
            ui.label(format!(
                "NXP {} @ 0x{:08X} · hsm={} · dbg_locked={}",
                nxp.kind, nxp.address, nxp.hsm_boot_enabled, nxp.debug_locked
            ));
        }
        for rh in &flash.boot_security.rh850_opbt {
            ui.label(format!(
                "RH850 OPBT @ 0x{:08X} · icu={} · ocd_locked={}",
                rh.address, rh.icu_enabled, rh.ocd_debug_locked
            ));
        }
        for diag in &flash.diagnostics {
            ui.label(format!(
                "[{:?}] 0x{:X}..0x{:X}: {}",
                diag.kind,
                diag.start,
                diag.end,
                diag.detail.as_deref().unwrap_or(&diag.previous_partition)
            ));
        }
        ui.separator();
    }

    let Some(audit) = &panel.hsm_audit else {
        ui.label("Run Analyze ECU to inspect HSM mailbox IPC and UDS security posture.");
        return;
    };

    ui.strong(format!(
        "HSM & UDS Audit: {} finding(s) ({} critical, {} high) · {} mailbox access(es) · {} edge(s)",
        audit.summary.total_findings,
        audit.summary.critical,
        audit.summary.high,
        audit.summary.mailbox_access_count,
        audit.summary.mailbox_edge_count,
    ));

    for edge in &audit.mailbox_edges {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(format!("{} · {}", edge.family, edge.channel));
            ui.label(format!("{} -> {}", edge.writer_core, edge.reader_core));
            draw_links(
                ui,
                &[EcuJumpTarget::at(
                    "Writer",
                    edge.writer_instruction_va,
                    true,
                )],
                action,
            );
        });
    }

    for finding in &audit.findings {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("[{}]", finding.severity.label()))
                    .strong()
                    .color(severity_color(finding.severity)),
            );
            ui.strong(&finding.title);
            if let Some(va) = finding.instruction_va.or(finding.function_va) {
                draw_links(
                    ui,
                    &[EcuJumpTarget::at(
                        &finding.id,
                        va,
                        finding.function_va.is_some(),
                    )],
                    action,
                );
            }
        });
        ui.label(&finding.detail);
    }
}

fn draw_links(ui: &mut Ui, targets: &[EcuJumpTarget], action: &mut Option<PanelAction>) {
    for target in targets {
        if ui
            .link(format!("{} 0x{:X}", target.label, target.address))
            .clicked()
        {
            *action = Some(PanelAction::Jump(target.clone()));
        }
    }
}

fn draw_calibration(
    ui: &mut Ui,
    panel: &mut EcuPanelState,
    banks: &BTreeMap<u16, bool>,
    widget_rects: &mut BTreeMap<String, eframe::egui::Rect>,
    action: &mut Option<PanelAction>,
) {
    ui.horizontal_wrapped(|ui| {
        for (physical, label) in [(false, "Raw"), (true, "Physical")] {
            if ui
                .selectable_label(panel.physical == physical, label)
                .clicked()
            {
                *action = Some(PanelAction::Units(physical));
            }
        }
        for (&block, &enabled) in banks {
            let mut next = enabled;
            if ui.checkbox(&mut next, format!("OVC {block}")).changed() {
                *action = Some(PanelAction::Overlay(block, next));
            }
        }
        ui.separator();
        ui.label("Min score:");
        let mut min_score = panel.hunter.min_rank_score;
        if ui
            .add(
                egui::DragValue::new(&mut min_score)
                    .range(0.0..=1.0)
                    .speed(0.05),
            )
            .changed()
        {
            panel.hunter.min_rank_score = min_score;
            *action = Some(PanelAction::RefreshGrid);
        }
    });

    let (hunter_changed, hunter_promote) =
        map_hunter::draw_hunter_controls(ui, &mut panel.hunter, panel.hunter_score);
    if hunter_promote {
        *action = Some(PanelAction::PromoteHunter);
    } else if hunter_changed {
        *action = Some(PanelAction::RefreshGrid);
    }

    if panel.maps().is_empty() && !panel.hunter.enabled {
        ui.label("No calibration maps discovered. Enable Map Hunter above to slice an arbitrary address.");
        return;
    }

    if !panel.maps().is_empty() {
        let selected_text = panel
            .selected()
            .map_or_else(|| "Select map".into(), |m| m.name.clone());
        egui::ComboBox::from_id_salt("ecu_map")
            .selected_text(selected_text)
            .show_ui(ui, |ui| {
                for map in panel.maps() {
                    let score_pct = map
                        .score
                        .as_ref()
                        .map_or(map.confidence * 100.0, |s| s.composite * 100.0);
                    let label = format!(
                        "{} · 0x{:X} · {}×{}×{} · {} · {:.0}%{}{}",
                        map.name,
                        map.address,
                        map.nx,
                        map.ny,
                        map.nz,
                        map.element_type.asap2(),
                        score_pct,
                        if map.compu_method.is_some() {
                            " · A2L"
                        } else {
                            ""
                        },
                        if map.shared_axis_names.iter().any(|a| a.is_some()) {
                            " · SharedAxis"
                        } else {
                            ""
                        }
                    );
                    if ui
                        .selectable_label(panel.selected_map == Some(map.address), label)
                        .clicked()
                    {
                        *action = Some(PanelAction::Map(map.address));
                    }
                }
            });
    }

    if let Some(map) = panel.selected()
        && let Some(sc) = &map.score
    {
        ui.label(format!(
            "Rank {:.2} (xref {:.2} · smooth {:.2} · mono {:.2} · grad {:.2})",
            sc.composite,
            sc.code_xref_score,
            sc.surface_smoothness_score,
            sc.axis_monotonicity_score,
            sc.gradient_coherence_score
        ));
    }

    let ny = panel.grid.as_ref().map_or(1, |g| g.ny);
    let prev_diff = panel.surface.diff_mode;
    surface_view::draw_surface_controls(ui, &mut panel.surface, ny);
    if panel.surface.diff_mode != prev_diff {
        *action = Some(PanelAction::RefreshGrid);
    }

    if let Some(grid) = &panel.grid {
        if grid.nz > 1 {
            let mut slice = grid.slice;
            if ui
                .add(egui::Slider::new(&mut slice, 0..=grid.nz - 1).text("Z slice"))
                .changed()
            {
                *action = Some(PanelAction::Slice(slice));
            }
        }
        if let Some(unit) = &grid.unit {
            ui.label(unit);
        }

        match panel.surface.mode {
            SurfacePlotMode::HeatmapOnly => {}
            SurfacePlotMode::Curve2D => {
                surface_view::draw_2d_curve(
                    ui,
                    grid,
                    panel.physical,
                    &mut panel.surface,
                    widget_rects,
                );
            }
            SurfacePlotMode::Surface3D => {
                surface_view::draw_3d_surface(
                    ui,
                    grid,
                    panel.physical,
                    &mut panel.surface,
                    widget_rects,
                );
            }
            SurfacePlotMode::Split => {
                surface_view::draw_2d_curve(
                    ui,
                    grid,
                    panel.physical,
                    &mut panel.surface,
                    widget_rects,
                );
                if grid.nx >= 2 && grid.ny >= 2 {
                    surface_view::draw_3d_surface(
                        ui,
                        grid,
                        panel.physical,
                        &mut panel.surface,
                        widget_rects,
                    );
                }
            }
        }

        let sel_cell = panel.surface.selected_cell;
        ScrollArea::horizontal()
            .id_salt("calibration_values")
            .show(ui, |ui| {
                for row in grid.cells.chunks(grid.nx) {
                    ui.horizontal(|ui| {
                        for cell in row {
                            let [r, g, b] = cell.color;
                            let foreground = if u16::from(r) + u16::from(g) + u16::from(b) > 430 {
                                Color32::BLACK
                            } else {
                                Color32::WHITE
                            };
                            let is_sel = sel_cell == Some((cell.x, cell.y));
                            let border = if is_sel {
                                Stroke::new(2.2_f32, Color32::from_rgb(255, 220, 80))
                            } else if cell.tune_diff.is_some() || cell.overlay.is_some() {
                                Stroke::new(2.0_f32, Color32::from_rgb(119, 239, 178))
                            } else {
                                Stroke::NONE
                            };
                            let response = ui.add_sized(
                                [76.0, 25.0],
                                egui::Button::new(
                                    RichText::new(
                                        cell.label_for(panel.physical, panel.surface.diff_mode),
                                    )
                                    .monospace()
                                    .color(foreground),
                                )
                                .fill(Color32::from_rgb(r, g, b))
                                .stroke(border),
                            );
                            if response.clicked() {
                                panel.surface.selected_cell = Some((cell.x, cell.y));
                                if let Some(v) = cell.number(panel.physical) {
                                    panel.edit_value_text = format!("{v}");
                                }
                            }
                            let mut tooltip = format!(
                                "[{}, {}, {}] · 0x{:X}",
                                cell.x, cell.y, cell.z, cell.address
                            );
                            if let Some(diff) = &cell.tune_diff {
                                tooltip.push_str(&format!(
                                    "\nStock {} → tuned {} (Δraw {}, Δ% {})",
                                    diff.stock_raw
                                        .map_or_else(|| "—".into(), |v| format!("{v:.3}")),
                                    diff.tuned_raw
                                        .map_or_else(|| "—".into(), |v| format!("{v:.3}")),
                                    diff.delta_raw
                                        .map_or_else(|| "—".into(), |v| format!("{v:+.3}")),
                                    diff.delta_pct
                                        .map_or_else(|| "—".into(), |v| format!("{v:+.1}%")),
                                ));
                            }
                            if let Some(diff) = &cell.overlay {
                                tooltip.push_str(&format!(
                                    "\nStock {} → overlay {} (Δ {})",
                                    diff.stock.map_or_else(|| "—".into(), |v| v.to_string()),
                                    diff.overlay.map_or_else(|| "—".into(), |v| v.to_string()),
                                    diff.delta.map_or_else(|| "—".into(), |v| v.to_string())
                                ));
                            }
                            response.on_hover_text(tooltip);
                        }
                    });
                }
            });

        // Inline CoW cell/region patch editor
        ui.horizontal_wrapped(|ui| {
            let (sx, sy) = panel.surface.selected_cell.unwrap_or((0, 0));
            ui.label(format!("Edit [{sx}, {sy}]:"));
            for (op, label) in [
                (CellEditOp::Set, "Set"),
                (CellEditOp::AddDelta, "+Delta"),
                (CellEditOp::MultiplyPercent, "*%"),
            ] {
                if ui.selectable_label(panel.edit_op == op, label).clicked() {
                    panel.edit_op = op;
                }
            }
            ui.add(egui::TextEdit::singleline(&mut panel.edit_value_text).desired_width(72.0));
            if ui.button("Apply Cell").clicked()
                && let Ok(val) = panel.edit_value_text.trim().parse::<f64>()
            {
                *action = Some(PanelAction::ApplyCellEdit {
                    op: panel.edit_op,
                    value: val,
                    all_in_slice: false,
                });
            }
            if ui.button("Apply Slice").clicked()
                && let Ok(val) = panel.edit_value_text.trim().parse::<f64>()
            {
                *action = Some(PanelAction::ApplyCellEdit {
                    op: panel.edit_op,
                    value: val,
                    all_in_slice: true,
                });
            }
        });
    }
    if let Some(info) = &panel.last_patch_export {
        ui.label(format!("Patched export: {info}"));
    }
    if let Some(info) = &panel.last_a2l_export {
        ui.label(format!("A2L export: {info}"));
    }
    let targets = panel.targets();
    ui.horizontal_wrapped(|ui| draw_links(ui, &targets, action));
}

fn draw_export(ui: &mut Ui, panel: &mut EcuPanelState, action: &mut Option<PanelAction>) {
    ui.add(
        egui::TextEdit::singleline(&mut panel.export_functions)
            .hint_text("Function names or addresses. Blank uses cursor."),
    );
    ui.add(
        egui::TextEdit::multiline(&mut panel.export_vectors)
            .desired_rows(4)
            .code_editor()
            .hint_text("Optional emulator vector JSON"),
    );
    if ui.button("Export C11 and verify").clicked() {
        *action = Some(PanelAction::Export);
    }
    if let Some(report) = &panel.export {
        ui.label(&report.output_dir);
        ui.label(if report.compile_ok == Some(true) {
            "C11 compilation passed"
        } else {
            "C11 compilation failed"
        });
        if let (Some(passed), Some(total)) =
            (report.harness_vectors_passed, report.harness_vectors_total)
        {
            ui.label(format!("Differential vectors: {passed}/{total} passed"));
        }
        if let Some(error) = &report.compile_stderr {
            ui.monospace(error);
        }
        if let Some(output) = &report.harness_output {
            ui.monospace(output);
        }
        for file in &report.files {
            ui.monospace(file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headless_driver::{UiScript, run_script};

    #[test]
    fn automotive_layout_renders_ecu_panel_in_headless_driver() {
        let opened = Opened {
            document: Document::sample().unwrap(),
            project: None,
        };
        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "set_layout_preset", "preset": "automotive_ecu"},
            {"op": "ecu_toggle_physical_units", "enabled": true},
            {"op": "ecu_select_tab", "tab": "bus"},
            {"op": "ecu_select_bus", "view": "mdf4"},
            {"op": "ecu_snapshot", "label": "workspace"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snapshot = &report["snapshots"][0];
        assert_eq!(snapshot["ecu"]["tab"], "bus");
        assert_eq!(snapshot["ecu"]["physical"], true);
        assert_eq!(snapshot["ecu"]["bus"]["view"], "mdf4");
        assert!(
            snapshot["dock_active_panes"]
                .as_array()
                .unwrap()
                .contains(&json!("ECU & Bus"))
        );
        assert!(
            snapshot["widget_keys"]
                .as_array()
                .unwrap()
                .contains(&json!("ecu_tab_Bus & MDF4"))
        );
    }

    fn make_test_le_arm_elf(payload: &[u8], base: u32) -> Vec<u8> {
        let ehsize = 52u32;
        let phsize = 32u32;
        let shsize = 40u32;
        let shstrtab = b"\0.text\0.shstrtab\0";
        let text_off = ehsize + phsize;
        let str_off = text_off + payload.len() as u32;
        let sh_off = (str_off + shstrtab.len() as u32 + 3) & !3;
        let total = sh_off + 3 * shsize;
        let mut out = vec![0u8; total as usize];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 1; // ELFCLASS32
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1;
        let w16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        w16(&mut out, 16, 2); // ET_EXEC
        w16(&mut out, 18, 40); // EM_ARM
        w32(&mut out, 20, 1);
        w32(&mut out, 24, base);
        w32(&mut out, 28, ehsize);
        w32(&mut out, 32, sh_off);
        w32(&mut out, 36, 0x0500_0000);
        w16(&mut out, 40, ehsize as u16);
        w16(&mut out, 42, phsize as u16);
        w16(&mut out, 44, 1);
        w16(&mut out, 46, shsize as u16);
        w16(&mut out, 48, 3);
        w16(&mut out, 50, 2);
        // PT_LOAD
        w32(&mut out, ehsize as usize, 1);
        w32(&mut out, ehsize as usize + 4, text_off);
        w32(&mut out, ehsize as usize + 8, base);
        w32(&mut out, ehsize as usize + 12, base);
        w32(&mut out, ehsize as usize + 16, payload.len() as u32);
        w32(&mut out, ehsize as usize + 20, payload.len() as u32);
        w32(&mut out, ehsize as usize + 24, 7);
        w32(&mut out, ehsize as usize + 28, 4);
        out[text_off as usize..text_off as usize + payload.len()].copy_from_slice(payload);
        out[str_off as usize..str_off as usize + shstrtab.len()].copy_from_slice(shstrtab);
        // .text section header
        let s1 = sh_off as usize + shsize as usize;
        w32(&mut out, s1, 1);
        w32(&mut out, s1 + 4, 1); // SHT_PROGBITS
        w32(&mut out, s1 + 8, 7);
        w32(&mut out, s1 + 12, base);
        w32(&mut out, s1 + 16, text_off);
        w32(&mut out, s1 + 20, payload.len() as u32);
        w32(&mut out, s1 + 32, 4);
        // .shstrtab
        let s2 = s1 + shsize as usize;
        w32(&mut out, s2, 7);
        w32(&mut out, s2 + 4, 3);
        w32(&mut out, s2 + 16, str_off);
        w32(&mut out, s2 + 20, shstrtab.len() as u32);
        w32(&mut out, s2 + 32, 1);
        out
    }

    #[test]
    fn map_hunter_2d_3d_edit_undo_diff_and_exports_in_headless_driver() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_map_hunter_ui_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build ELF with BX LR stub (0x00..0x20) + 4x4 u16 calibration surface at +0x20
        let base = 0x0800_0000u32;
        let mut payload = vec![0u8; 0x20];
        payload[0..4].copy_from_slice(&0xE12F_FF1Eu32.to_le_bytes()); // bx lr
        for y in 0..4u16 {
            for x in 0..4u16 {
                let val = 100u16 + y * 40 + x * 10;
                payload.extend_from_slice(&val.to_le_bytes());
            }
        }
        let elf_path = dir.join("cal_target.elf");
        std::fs::write(&elf_path, make_test_le_arm_elf(&payload, base)).unwrap();

        let opened = Opened {
            document: Document::open(elf_path.clone(), None, None, None).unwrap(),
            project: None,
        };
        let table_va = u64::from(base + 0x20);
        let zeusdb_path = dir.join("session.zeusdb");
        let bin_out = dir.join("tuned.bin");
        let hex_out = dir.join("tuned.hex");
        let srec_out = dir.join("tuned.srec");
        let a2l_out = dir.join("tuned.a2l");

        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_select_tab", "tab": "maps"},
            {"op": "ecu_map_hunter_configure", "config": {
                "enabled": true,
                "address": table_va,
                "address_text": format!("0x{table_va:X}"),
                "nx": 4,
                "ny": 4,
                "nz": 1,
                "element_type": "u16",
                "endian": "Little",
                "column_major": false,
                "row_stride_bytes": null,
                "header_skip_bytes": 0,
                "scale": 0.5,
                "offset": -10.0,
                "unit": "deg",
                "min_rank_score": 0.0,
                "name_draft": "SparkAdvance"
            }},
            {"op": "ecu_set_surface_view", "mode": "split", "diff_mode": "tuned"},
            {"op": "ecu_toggle_physical_units", "enabled": true},
            {"op": "ecu_snapshot", "label": "hunter_preview"},
            {"op": "ecu_map_hunter_promote", "name": "SparkAdvance"},
            {"op": "ecu_select_cell", "x": 1, "y": 1},
            {"op": "ecu_edit_cells", "cells": [[1, 1]], "physical": false, "edit_op": "set", "value": 500.0},
            {"op": "ecu_edit_cells", "cells": [[2, 1], [3, 1]], "physical": false, "edit_op": "add_delta", "value": 25.0},
            {"op": "ecu_edit_cells", "cells": [[0, 2]], "physical": true, "edit_op": "multiply_percent", "value": 10.0},
            {"op": "ecu_set_surface_view", "diff_mode": "delta_raw"},
            {"op": "ecu_snapshot", "label": "delta_raw"},
            {"op": "ecu_set_surface_view", "diff_mode": "delta_physical"},
            {"op": "ecu_snapshot", "label": "delta_phys"},
            {"op": "ecu_set_surface_view", "diff_mode": "delta_percent"},
            {"op": "ecu_snapshot", "label": "delta_pct"},
            {"op": "undo"},
            {"op": "undo"},
            {"op": "ecu_snapshot", "label": "after_two_undos"},
            {"op": "redo"},
            {"op": "ecu_snapshot", "label": "after_redo"},
            {"op": "save_project", "path": zeusdb_path},
            {"op": "reopen_project", "path": zeusdb_path},
            {"op": "ecu_open"},
            {"op": "ecu_snapshot", "label": "reopened"},
            {"op": "ecu_export_patched", "format": "bin", "path": bin_out},
            {"op": "ecu_export_patched", "format": "ihex", "path": hex_out},
            {"op": "ecu_export_patched", "format": "srec", "path": srec_out},
            {"op": "ecu_export_a2l", "path": a2l_out, "project_name": "SPARK_ECU"},
            {"op": "ecu_snapshot", "label": "final"}
        ]}))
        .unwrap();

        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let by_label = |lbl: &str| {
            snaps
                .iter()
                .find(|s| s["label"] == lbl)
                .expect("missing snapshot")
        };

        let preview = &by_label("hunter_preview")["ecu"];
        assert!(preview["hunter_score"].as_f64().unwrap() > 0.7);
        assert_eq!(preview["surface"]["last_curve_points_drawn"], 4);
        assert_eq!(preview["surface"]["last_quads_drawn"], 9);

        // Cell [1, 1] was stock 150 (y=1,x=1 -> 100+40+10=150), edited to 500 -> +350
        let draw = &by_label("delta_raw")["ecu"]["grid"]["cells"];
        let cell11 = draw
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["x"] == 1 && c["y"] == 1)
            .unwrap();
        assert_eq!(cell11["raw"], 500.0);
        assert_eq!(cell11["tune_diff"]["stock_raw"], 150.0);
        assert_eq!(cell11["tune_diff"]["delta_raw"], 350.0);

        let cell21 = draw
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["x"] == 2 && c["y"] == 1)
            .unwrap();
        assert_eq!(cell21["tune_diff"]["delta_raw"], 25.0);

        // After two undos: [0,2] and batch ([2,1],[3,1]) reverted, leaving only [1,1] = 500
        let undone = &by_label("after_two_undos")["ecu"]["grid"]["cells"];
        let c21_undone = undone
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["x"] == 2 && c["y"] == 1)
            .unwrap();
        assert!(c21_undone["tune_diff"].is_null());
        assert_eq!(c21_undone["raw"], 160.0);

        // Redo restores the 2-cell batch
        let redone = &by_label("after_redo")["ecu"]["grid"]["cells"];
        let c21_redone = redone
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["x"] == 2 && c["y"] == 1)
            .unwrap();
        assert_eq!(c21_redone["raw"], 185.0);

        // Reopened .zeusdb retains SparkAdvance promoted map & patch diff
        let reopened = &by_label("reopened")["ecu"];
        assert_eq!(reopened["promoted_maps"].as_array().unwrap().len(), 1);
        assert_eq!(reopened["promoted_maps"][0]["name"], "SparkAdvance");
        let c11_reopen = reopened["grid"]["cells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["x"] == 1 && c["y"] == 1)
            .unwrap();
        assert_eq!(c11_reopen["raw"], 500.0);

        // Patched binary, IHEX, SREC, and A2L exports are valid
        let patched_bytes = std::fs::read(&bin_out).unwrap();
        assert_ne!(patched_bytes, std::fs::read(&elf_path).unwrap());
        let ihex = std::fs::read_to_string(&hex_out).unwrap();
        assert!(ihex.contains(":00000001FF"));
        let srec = std::fs::read_to_string(&srec_out).unwrap();
        assert!(srec.starts_with("S0"));
        assert!(srec.contains("S3"));
        let a2l_text = std::fs::read_to_string(&a2l_out).unwrap();
        let parsed_a2l = zeus_firmware::automotive::parse_a2l(&a2l_text).unwrap();
        assert!(
            parsed_a2l
                .characteristics
                .iter()
                .any(|c| c.name == "SparkAdvance" && c.address == table_va)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ecu_strided_signed_big_endian_grid_and_a2l_linear_compu_export() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ecu_strided_be_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build ELF with BX LR + 8x4 strided BE i16 table (row_stride = 20 = 16 B data + 4 B trailing CRC)
        let base = 0x0800_0000u32;
        let mut payload = vec![0u8; 0x20];
        payload[0..4].copy_from_slice(&0xE12F_FF1Eu32.to_le_bytes());
        for y in 0..4usize {
            for x in 0..8usize {
                let raw: i16 = -400 + (y as i16) * 200 + (x as i16) * 60;
                payload.extend_from_slice(&raw.to_be_bytes());
            }
            payload.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        }
        let elf_path = dir.join("strided_be.elf");
        std::fs::write(&elf_path, make_test_le_arm_elf(&payload, base)).unwrap();

        let opened = Opened {
            document: Document::open(elf_path, None, None, None).unwrap(),
            project: None,
        };
        let table_va = u64::from(base + 0x20);
        let a2l_out = dir.join("strided_be.a2l");
        let bin_out = dir.join("strided_be_patched.bin");

        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_select_tab", "tab": "maps"},
            {"op": "ecu_map_hunter_configure", "config": {
                "enabled": true,
                "address": table_va,
                "address_text": format!("0x{table_va:X}"),
                "nx": 8,
                "ny": 4,
                "nz": 1,
                "element_type": "i16",
                "endian": "Big",
                "column_major": false,
                "row_stride_bytes": 20,
                "header_skip_bytes": 0,
                "scale": 0.25,
                "offset": -10.0,
                "unit": "Nm",
                "min_rank_score": 0.0,
                "name_draft": "StridedSignedBE"
            }},
            {"op": "ecu_map_hunter_promote", "name": "StridedSignedBE"},
            {"op": "ecu_toggle_physical_units", "enabled": true},
            {"op": "ecu_snapshot", "label": "promoted_strided"},
            {"op": "ecu_edit_cells", "cells": [[0, 1]], "physical": true, "edit_op": "set", "value": 550.0},
            {"op": "ecu_snapshot", "label": "after_edit"},
            {"op": "ecu_export_patched", "format": "bin", "path": bin_out},
            {"op": "ecu_export_a2l", "path": a2l_out, "project_name": "STRIDED_ECU"}
        ]}))
        .unwrap();

        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let snap0 = snaps
            .iter()
            .find(|s| s["label"] == "promoted_strided")
            .unwrap();
        let cells0 = snap0["ecu"]["grid"]["cells"].as_array().unwrap();
        // (x=0, y=0): raw=-400 -> 0.25*(-400) - 10 = -110.0
        let c00 = cells0.iter().find(|c| c["x"] == 0 && c["y"] == 0).unwrap();
        assert_eq!(c00["raw"], -400.0);
        assert_eq!(c00["physical"], -110.0);
        // (x=0, y=1): raw=-200 (must skip the 4-byte 0xDEADBEEF row trailer!)
        let c01 = cells0.iter().find(|c| c["x"] == 0 && c["y"] == 1).unwrap();
        assert_eq!(c01["raw"], -200.0);
        assert_eq!(c01["physical"], -60.0);

        let snap1 = snaps.iter().find(|s| s["label"] == "after_edit").unwrap();
        let cells1 = snap1["ecu"]["grid"]["cells"].as_array().unwrap();
        let c01_after = cells1.iter().find(|c| c["x"] == 0 && c["y"] == 1).unwrap();
        assert_eq!(c01_after["physical"], 550.0);

        // Verify trailing 0xDEADBEEF CRC bytes remain intact in exported binary
        let patched_bytes = std::fs::read(&bin_out).unwrap();
        assert!(
            patched_bytes
                .windows(4)
                .filter(|w| *w == [0xDE, 0xAD, 0xBE, 0xEF])
                .count()
                == 4
        );

        // Verify A2L export preserves LINEAR COMPU_METHOD and RESERVED row padding
        let a2l_text = std::fs::read_to_string(&a2l_out).unwrap();
        let parsed = zeus_firmware::automotive::parse_a2l(&a2l_text).unwrap();
        let ch = parsed
            .characteristics
            .iter()
            .find(|c| c.name == "StridedSignedBE")
            .unwrap();
        let cm = parsed.compu_method(&ch.compu_method).unwrap();
        assert_eq!(cm.conversion_type, "LINEAR");
        assert_eq!(cm.coeffs_linear, Some([0.25, -10.0]));
        assert_eq!(cm.unit, "Nm");
        let rl = parsed.record_layout(&ch.record_layout).unwrap();
        assert!(
            rl.fields.iter().any(|f| f.kind == "RESERVED"
                && f.datatype == zeus_firmware::automotive::A2lDataType::U32)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autosar_bsw_and_hsm_security_panel_work_in_headless_driver() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ecu_p4_ui_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let base = 0x0800_0000u32;
        let mut payload = vec![0u8; 0x180];
        // 0x00: ARM bx lr (0xE12F_FF1E)
        payload[0..4].copy_from_slice(&0xE12F_FF1Eu32.to_le_bytes());
        // 0x40: PduR table (3 rows, stride 12)
        for i in 0..3u16 {
            let off = 0x40 + usize::from(i) * 12;
            payload[off..off + 2].copy_from_slice(&(i + 1).to_le_bytes());
            payload[off + 2..off + 4].copy_from_slice(&(i + 10).to_le_bytes());
            payload[off + 4..off + 6].copy_from_slice(&50u16.to_le_bytes());
            payload[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
            payload[off + 8..off + 12].copy_from_slice(&base.to_le_bytes());
        }
        // 0x80: Dcm SID table (3 rows, stride 8) including unauthenticated 0x23
        for (i, sid) in [0x10u8, 0x22, 0x23].into_iter().enumerate() {
            let off = 0x80 + i * 8;
            payload[off] = sid;
            payload[off + 1] = 0x03;
            payload[off + 2] = 0x00;
            payload[off + 4..off + 8].copy_from_slice(&base.to_le_bytes());
        }
        let elf_path = dir.join("p4_ui.elf");
        let mut rx_elf = make_test_le_arm_elf(&payload, base);
        // Set PT_LOAD flags to PF_R|PF_X (5) and .text sh_flags to SHF_ALLOC|SHF_EXECINSTR (6)
        // so BSW scanners inspect non-writable flash ROM.
        rx_elf[52 + 24..52 + 28].copy_from_slice(&5u32.to_le_bytes());
        let sh_off = u32::from_le_bytes(rx_elf[32..36].try_into().unwrap()) as usize;
        rx_elf[sh_off + 40 + 8..sh_off + 40 + 12].copy_from_slice(&6u32.to_le_bytes());
        std::fs::write(&elf_path, rx_elf).unwrap();

        let opened = Opened {
            document: Document::open(elf_path, None, None, None).unwrap(),
            project: None,
        };
        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_analyze"},
            {"op": "ecu_select_tab", "tab": "autosar"},
            {"op": "ecu_snapshot", "label": "autosar"},
            {"op": "ecu_select_tab", "tab": "security"},
            {"op": "ecu_jump_to_row", "index": 0},
            {"op": "ecu_snapshot", "label": "security"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let auto = &snaps.iter().find(|s| s["label"] == "autosar").unwrap()["ecu"];
        assert!(
            auto["autosar"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["kind"] == "PduR")
        );
        let sec = &snaps.iter().find(|s| s["label"] == "security").unwrap()["ecu"];
        assert!(
            sec["hsm_audit"]["summary"]["total_findings"]
                .as_u64()
                .unwrap()
                >= 1
        );
        assert_eq!(sec["last_jump"]["address"], u64::from(base));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sdv_qnx_aaos_adaptive_panel_works_in_headless_driver() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ecu_p5_ui_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build a minimal AArch64 QNX ELF64 with a resmgr mount + unchecked io_devctl
        let mut rodata = vec![0u8; 0x100];
        rodata[0x00..0x11].copy_from_slice(b"/dev/veh_gateway\0");
        rodata[0x20..0x2e].copy_from_slice(b"/dev/hsm_gate\0");
        rodata[0x60..0x64].copy_from_slice(&8u32.to_le_bytes());
        rodata[0x60 + 8 + 5 * 8..0x60 + 8 + 6 * 8].copy_from_slice(&0x400100u64.to_le_bytes());

        let mut text = vec![0u8; 0x200];
        let mut emit = |off: usize, w: u32| text[off..off + 4].copy_from_slice(&w.to_le_bytes());
        // entry @ 0x400000: adrp+add /dev/veh_gateway (0x410000) & io_funcs (0x410060), bl 0x400100, ret
        emit(0x00, 0x9000_0080); // adrp x0, 0x410000
        emit(0x04, 0x9100_0000);
        emit(0x08, 0x9000_0081); // adrp x1, 0x410060
        emit(0x0c, 0x9101_8021); // add x1, x1, #0x60
        emit(0x10, 0x9400_003c); // bl 0x400100
        emit(0x14, 0xD65F_03C0);
        // io_devctl @ 0x400100: loads DCMD 0xC0045601, cmp w0, w1, ret
        emit(0x100, 0x528A_C021); // movz w1, #0x5601
        emit(0x104, 0x72B8_0081); // movk w1, #0xC004, lsl #16
        emit(0x108, 0x6B01_001F); // cmp w0, w1
        emit(0x10c, 0x9000_0082); // adrp x2, 0x410000
        emit(0x110, 0x9100_8042); // add x2, x2, #0x20 (/dev/hsm_gate)
        emit(0x114, 0xD65F_03C0);

        let mut elf = vec![0u8; 0x600];
        elf[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x09");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        let p0 = 64;
        elf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[p0 + 8..p0 + 16].copy_from_slice(&0x200u64.to_le_bytes());
        elf[p0 + 16..p0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[p0 + 24..p0 + 32].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[p0 + 32..p0 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        elf[p0 + 40..p0 + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
        let p1 = 64 + 56;
        elf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
        elf[p1 + 8..p1 + 16].copy_from_slice(&0x400u64.to_le_bytes());
        elf[p1 + 16..p1 + 24].copy_from_slice(&0x410000u64.to_le_bytes());
        elf[p1 + 24..p1 + 32].copy_from_slice(&0x410000u64.to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        elf[p1 + 40..p1 + 48].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        elf[0x200..0x200 + text.len()].copy_from_slice(&text);
        elf[0x400..0x400 + rodata.len()].copy_from_slice(&rodata);

        let elf_path = dir.join("p5_ui.elf");
        std::fs::write(&elf_path, &elf).unwrap();
        let opened = Opened {
            document: Document::open(elf_path, None, None, None).unwrap(),
            project: None,
        };
        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_analyze"},
            {"op": "ecu_select_tab", "tab": "sdv"},
            {"op": "ecu_jump_to_row", "index": 0},
            {"op": "ecu_snapshot", "label": "sdv"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let sdv = &snaps.iter().find(|s| s["label"] == "sdv").unwrap()["ecu"];
        assert!(sdv["sdv"]["summary"]["finding_count"].as_u64().unwrap() >= 1);
        assert_eq!(sdv["last_jump"]["address"], 0x400100u64);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bus_views_and_correlations_render_in_headless_driver() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ui_p6_bus_{}",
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
        let payload = b"SECOC_UI";
        let m0 = zeus_firmware::automotive::compute_secoc_mac(&key, 0x210, payload, 1, 64);
        let m1 = zeus_firmware::automotive::compute_secoc_mac(&key, 0x210, payload, 2, 64);
        let fmt_hex = |b: &[u8]| {
            b.iter()
                .map(|x| format!("{x:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let p0 = [payload.as_slice(), &1u16.to_be_bytes(), &m0[..3]].concat();
        let p1 = [payload.as_slice(), &2u16.to_be_bytes(), &m1[..3]].concat();
        let asc = format!(
            "base hex timestamps absolute\n0.001 Fr 1 A 10 1 8 11 22 33 44 55 66 77 88 Rx\n0.002 CANFD 1 Rx 210 1 0 a a {} {} 0 0 1000 0 0 0\n0.003 CANFD 1 Rx 210 1 0 a a {} {} 0 0 1000 0 0 0\n",
            p0.len(),
            fmt_hex(&p0),
            p1.len(),
            fmt_hex(&p1)
        );
        let asc_path = dir.join("p6_ui.asc");
        std::fs::write(&asc_path, asc).unwrap();

        let opened = Opened {
            document: Document::sample().unwrap(),
            project: None,
        };
        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_analyze", "capture_path": asc_path.display().to_string(), "secoc_keys": "2b7e151628aed2a6abf7158809cf4f3c"},
            {"op": "ecu_select_tab", "tab": "bus"},
            {"op": "ecu_select_bus", "view": "flexray"},
            {"op": "ecu_snapshot", "label": "fr"},
            {"op": "ecu_select_bus", "view": "secoc"},
            {"op": "ecu_snapshot", "label": "secoc"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let fr = &snaps.iter().find(|s| s["label"] == "fr").unwrap()["ecu"];
        assert_eq!(fr["bus"]["page"]["total"], 1);
        let sec = &snaps.iter().find(|s| s["label"] == "secoc").unwrap()["ecu"];
        assert!(sec["bus"]["page"]["total"].as_u64().unwrap() >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hil_view_and_jumps_render_in_headless_driver() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ui_p7_hil_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let opened = Opened {
            document: Document::sample().unwrap(),
            project: None,
        };
        let target_va = opened
            .document
            .analysis
            .functions
            .first()
            .map(|f| f.start)
            .unwrap_or(0x1000);
        let hil_path = dir.join("p7_hil.json");
        std::fs::write(
            &hil_path,
            json!({
                "action": "hil_coverage",
                "handler_va": format!("0x{target_va:x}"),
                "iterations": 80,
                "total_pcs_covered": 14,
                "total_edges_covered": 13
            })
            .to_string(),
        )
        .unwrap();

        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_load_hil_report", "path": hil_path.display().to_string()},
            {"op": "frame", "count": 2},
            {"op": "ecu_jump_to_row", "index": 0},
            {"op": "ecu_snapshot", "label": "hil"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let hil_snap = &snaps.iter().find(|s| s["label"] == "hil").unwrap()["ecu"];
        assert_eq!(hil_snap["bus"]["view"], "hil");
        assert_eq!(hil_snap["bus"]["hil_report"]["action"], "hil_coverage");
        assert_eq!(hil_snap["last_jump"]["address"], target_va);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn whole_vehicle_explorer_renders_and_jumps_in_headless_driver() {
        use zeus_analysis::aaos::{
            AaosBridgeEdge, AaosReport, AaosSecurityFinding, VhalPropertyHandler,
        };
        use zeus_analysis::ecu::{AutosarReport, DcmSidEntry, EcuTriageReport};
        use zeus_analysis::vehicle_graph::{
            DynamicProofRecord, VehicleEcuInput, VehicleGraphInput, build_vehicle_graph,
            save_vehicle_graph_to_project,
        };

        let dir = std::env::temp_dir().join(format!(
            "zeus_ui_p8_vehicle_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let opened = Opened {
            document: Document::sample().unwrap(),
            project: None,
        };
        let target_va = opened
            .document
            .analysis
            .functions
            .first()
            .map(|f| f.start)
            .unwrap_or(0x1000);

        let graph = build_vehicle_graph(VehicleGraphInput {
            vehicle_name: "UI-Test-EV".into(),
            aaos: Some(AaosReport {
                source_kind: "erofs".into(),
                handlers: vec![VhalPropertyHandler {
                    binary_name: "vhal".into(),
                    property_id: 0x2100_0042,
                    property_name: "TORQUE_OVERRIDE".into(),
                    safety_critical: true,
                    operation: "set".into(),
                    handler_va: target_va,
                    discovery_source: "test".into(),
                    has_caller_auth: false,
                    vab_modified: true,
                    bridges: vec!["vsock".into()],
                    target_paths: vec!["ecu".into()],
                }],
                bridges: vec![AaosBridgeEdge {
                    binary_name: "vhal".into(),
                    property_id: 0x2100_0042,
                    property_name: "TORQUE_OVERRIDE".into(),
                    handler_va: target_va,
                    bridge_kind: "vsock".into(),
                    target: "ecu".into(),
                }],
                findings: vec![AaosSecurityFinding {
                    severity: "critical".into(),
                    category: "vab_bypass".into(),
                    binary_name: "vhal".into(),
                    property_id: Some(0x2100_0042),
                    property_name: Some("TORQUE_OVERRIDE".into()),
                    handler_va: Some(target_va),
                    selinux_context: None,
                    detail: "VAB bypass".into(),
                }],
                ..Default::default()
            }),
            ecus: vec![VehicleEcuInput {
                name: "cm7".into(),
                isa: "Thumb".into(),
                role_hint: Some("inverter".into()),
                binary_path: "cm7.elf".into(),
                sha256: "abc".into(),
                size_bytes: 128,
                triage: Some(EcuTriageReport {
                    architecture: "ARM".into(),
                    format: "ELF".into(),
                    section_count: 1,
                    function_count: 1,
                    sda: Default::default(),
                    calibration: Default::default(),
                    autosar: AutosarReport {
                        dcm_sids: vec![DcmSidEntry {
                            table_va: target_va,
                            sid: 0x36,
                            service_name: "TransferData".into(),
                            session_mask: 2,
                            sec_mask: 0,
                            handler_va: target_va,
                            arxml_name: None,
                        }],
                        ..Default::default()
                    },
                    security: Default::default(),
                    mpu_regions: Vec::new(),
                }),
                dynamic_proofs: vec![DynamicProofRecord {
                    ecu_name: "cm7".into(),
                    kind: "uds_fuzz".into(),
                    entry_va: Some(target_va),
                    unique_crashes: 1,
                    summary: "Proven crash".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        });
        let db_path = dir.join("ui_vehicle.zeusdb");
        save_vehicle_graph_to_project(&db_path, &graph).unwrap();

        let script: UiScript = serde_json::from_value(json!({"steps": [
            {"op": "ecu_open"},
            {"op": "ecu_load_vehicle_project", "path": db_path.display().to_string()},
            {"op": "ecu_select_vehicle_path", "index": 0},
            {"op": "frame", "count": 2},
            {"op": "ecu_jump_to_row", "index": 0},
            {"op": "ecu_snapshot", "label": "vehicle"}
        ]}))
        .unwrap();
        let report = run_script(&script, opened).unwrap();
        let snaps = report["snapshots"].as_array().unwrap();
        let vsnap = &snaps.iter().find(|s| s["label"] == "vehicle").unwrap()["ecu"];
        assert_eq!(vsnap["tab"], "vehicle");
        assert_eq!(vsnap["vehicle"]["vehicle_name"], "UI-Test-EV");
        assert_eq!(vsnap["last_jump"]["address"], target_va);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
