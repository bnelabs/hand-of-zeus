#![forbid(unsafe_code)]
//! Unified Whole-Vehicle Cross-Domain Graph, Attack-Path & Blast-Radius Engine.
//!
//! Fuses all 8 automotive/SDV/ECU reverse-engineering domains inside a single `.zeusdb`
//! (`vehicle_graph_v1` in `redb`) with zero `unsafe` code:
//! - AAOS (`super.img` / `EROFS` / `VAB COW` / `VHAL`)
//! - QNX Neutrino (`IFS` / `QNX6FS` / `resmgr_attach` / `io_devctl` / `/pps`)
//! - Adaptive AUTOSAR (`ara::com` / `ara::diag` / `-fno-rtti` C++ vtables)
//! - Bus & Telemetry (`TLS DoIP`, `SOME/IP-SD`, `CAN XL`, `SecOC CAN-FD`, `FlexRay/FIBEX`, `E2E`, `MDF4`)
//! - OEM Flash Containers & Boot Headers (`VBF`/`FRF`/`SGO`/`BMHD`/`UCB`/`RCHW`/`IVT`/`OPBT`)
//! - Classic ECUs, AUTOSAR BSW (`PduR`/`Com`/`SecOC`/`Dcm`/`CanIf`), Co-Procs (`GTM MCS`, `C28x`, `Cortex-R BE`)
//! - Calibration Assets (Blind/A2L `Map2D`/`Map3D`/`AXIS_PTS`, Shared-Axis clusters, v1->v2 migration)
//! - HSM Assets & Security Findings + Dynamic Proofs (MMIO Rehosting, Fuzzing + TTD Backslice, C11 Twins)

use crate::aaos::AaosReport;
use crate::ecu::{
    A2lMigrationReport, AdaptiveAutosarReport, BusFirmwareCorrelationReport, CortexRMpuRegion,
    EcuTriageReport, HsmAuditReport, RecoveredSecOcKey,
};
use crate::ecu_workspace::IpcGraph;
use crate::qnx::QnxReport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use zeus_core::db::ZeusDb;
use zeus_firmware::automotive::{
    BusCapture, E2eAuditReport, FlexRayScheduleReport, SecOcAuditReport, SomeIpSdReport,
    StreamingBusAuditReport, TlsSessionSummary,
};
use zeus_formats::ecu_flash::FlashInspectionReport;

pub const VEHICLE_GRAPH_SCHEMA_VERSION: u32 = 1;
pub const VEHICLE_GRAPH_PROJECT_KEY: &str = "vehicle_graph_v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VehicleNodeKind {
    BusEndpoint,
    CaptureEvent,
    SdvArtifact,
    SdvService,
    FlashContainer,
    BootHeader,
    EcuNode,
    BswHandler,
    CalibrationAsset,
    HsmAsset,
    SecurityFinding,
    DynamicProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VehicleNodeRole {
    Ingress,
    Pivot,
    Control,
    Sink,
    HardenedControl,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleNode {
    pub id: String,
    pub domain: String,
    pub kind: VehicleNodeKind,
    pub role: VehicleNodeRole,
    pub label: String,
    #[serde(default)]
    pub hardened: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleEdge {
    pub from_id: String,
    pub to_id: String,
    pub relation: String,
    pub protocol: String,
    pub label: String,
    pub evidence_score: u32,
    pub anomalous: bool,
    #[serde(default)]
    pub blocked_by_hardening: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleFinding {
    pub id: String,
    pub domain: String,
    pub severity: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleAttackPath {
    pub id: String,
    pub severity: String,
    pub score: u32,
    pub title: String,
    pub ingress_id: String,
    pub sink_id: String,
    pub hop_ids: Vec<String>,
    pub hop_labels: Vec<String>,
    pub domains_crossed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_tags: Vec<String>,
    #[serde(default)]
    pub dynamically_proven: bool,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleArtifactRef {
    pub name: String,
    pub domain: String,
    pub role: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VehicleRecoveredKey {
    pub ecu_name: String,
    pub va: u64,
    pub key_hex: String,
    pub entropy: f64,
    pub evidence: String,
    #[serde(default)]
    pub verified_stream_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DynamicProofRecord {
    pub ecu_name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_va: Option<u64>,
    #[serde(default)]
    pub steps_executed: u64,
    #[serde(default)]
    pub mmio_models: usize,
    #[serde(default)]
    pub fuzz_iterations: usize,
    #[serde(default)]
    pub unique_crashes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_kinds: Vec<String>,
    #[serde(default)]
    pub negative_control_crashes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ttd_backslice_offsets: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized_input_hex: Option<String>,
    #[serde(default)]
    pub c11_closure_functions: usize,
    #[serde(default)]
    pub c11_compile_ok: bool,
    #[serde(default)]
    pub c11_bit_exact: bool,
    #[serde(default)]
    pub c11_verified_vectors: usize,
    #[serde(default)]
    pub c11_execs_per_sec: f64,
    #[serde(default)]
    pub actuator_mmio_deltas: usize,
    #[serde(default)]
    pub calibration_ram_mutations: usize,
    #[serde(default)]
    pub summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusCaptureSummary {
    pub format: String,
    pub can_frames_count: usize,
    pub canfd_frames_count: usize,
    pub canxl_frames_count: usize,
    pub flexray_frames_count: usize,
    pub someip_packets_count: usize,
    pub doip_packets_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_sessions: Vec<TlsSessionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub someip_sd_report: Option<SomeIpSdReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flexray_schedule: Option<FlexRayScheduleReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secoc_audit: Option<SecOcAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_audit: Option<E2eAuditReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doip_uds_sids: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canxl_someip_services: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub can_ids_seen: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub someip_services_seen: Vec<u16>,
}

impl BusCaptureSummary {
    pub fn from_capture(cap: &BusCapture) -> Self {
        let mut can_count = 0usize;
        let mut canfd_count = 0usize;
        let mut can_ids = BTreeSet::new();
        for f in &cap.frames {
            can_ids.insert(f.id);
            if f.fd {
                canfd_count += 1;
            } else {
                can_count += 1;
            }
        }
        let mut doip_sids = BTreeSet::new();
        for d in &cap.doip_packets {
            if let Some(&sid) = d.uds_payload.first() {
                doip_sids.insert(sid);
            }
        }
        for u in &cap.uds_transactions {
            doip_sids.insert(u.sid);
        }
        let mut someip_svcs = BTreeSet::new();
        for p in &cap.someip_packets {
            someip_svcs.insert(p.service_id);
        }
        let mut canxl_svcs = BTreeSet::new();
        for xl in &cap.canxl_frames {
            canxl_svcs.insert(xl.priority_id);
        }
        Self {
            format: cap.format.clone(),
            can_frames_count: can_count,
            canfd_frames_count: canfd_count,
            canxl_frames_count: cap.canxl_frames.len(),
            flexray_frames_count: cap.flexray_frames.len(),
            someip_packets_count: cap.someip_packets.len(),
            doip_packets_count: cap.doip_packets.len(),
            tls_sessions: cap.tls_sessions.clone(),
            someip_sd_report: cap.someip_sd_report.clone(),
            flexray_schedule: cap.flexray_schedule.clone(),
            secoc_audit: cap.secoc_audit.clone(),
            e2e_audit: cap.e2e_audit.clone(),
            doip_uds_sids: doip_sids.into_iter().collect(),
            canxl_someip_services: canxl_svcs.into_iter().collect(),
            can_ids_seen: can_ids.into_iter().collect(),
            someip_services_seen: someip_svcs.into_iter().collect(),
        }
    }

    pub fn from_streaming(rep: &StreamingBusAuditReport) -> Self {
        let mut doip_sids = BTreeSet::new();
        for d in &rep.sample_doip {
            if let Some(&sid) = d.uds_payload.first() {
                doip_sids.insert(sid);
            }
        }
        for u in &rep.sample_uds {
            doip_sids.insert(u.sid);
        }
        let mut someip_svcs = BTreeSet::new();
        for s in &rep.sample_someip {
            someip_svcs.insert(s.service_id);
        }
        let mut canxl_svcs = BTreeSet::new();
        for xl in &rep.sample_canxl {
            canxl_svcs.insert(xl.priority_id);
        }
        Self {
            format: rep.format.clone(),
            can_frames_count: rep.can_frames_count,
            canfd_frames_count: rep.canfd_frames_count,
            canxl_frames_count: rep.canxl_frames_count,
            flexray_frames_count: rep.flexray_frames_count,
            someip_packets_count: rep.someip_packets_count,
            doip_packets_count: rep.doip_packets_count,
            tls_sessions: rep.tls_sessions.clone(),
            someip_sd_report: rep.someip_sd_report.clone(),
            flexray_schedule: rep.flexray_schedule.clone(),
            secoc_audit: rep.secoc_audit.clone(),
            e2e_audit: rep.e2e_audit.clone(),
            doip_uds_sids: doip_sids.into_iter().collect(),
            canxl_someip_services: canxl_svcs.into_iter().collect(),
            can_ids_seen: Vec::new(),
            someip_services_seen: someip_svcs.into_iter().collect(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VehicleEcuInput {
    pub name: String,
    pub isa: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_hint: Option<String>,
    pub binary_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<EcuTriageReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash: Option<FlashInspectionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsm: Option<HsmAuditReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovered_keys: Vec<RecoveredSecOcKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2l_migration: Option<A2lMigrationReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_graph: Option<IpcGraph>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mpu_regions: Vec<CortexRMpuRegion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_proofs: Vec<DynamicProofRecord>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VehicleGraphInput {
    pub vehicle_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<VehicleArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaos: Option<AaosReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qnx: Option<QnxReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<AdaptiveAutosarReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus_capture: Option<BusCaptureSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdf4_capture: Option<BusCaptureSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus_correlations: Option<BusFirmwareCorrelationReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecus: Vec<VehicleEcuInput>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleGraphSummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub attack_path_count: usize,
    pub dynamically_proven_paths: usize,
    pub finding_count: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
    pub hardened_controls_count: usize,
    pub domains_present: Vec<String>,
    pub recovered_key_count: usize,
    pub ecu_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VehicleGraph {
    pub schema_version: u32,
    pub vehicle_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<VehicleArtifactRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<VehicleNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<VehicleEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<VehicleFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_paths: Vec<VehicleAttackPath>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovered_keys: Vec<VehicleRecoveredKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_proofs: Vec<DynamicProofRecord>,
    pub summary: VehicleGraphSummary,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub start_node_id: String,
    pub max_depth: usize,
    pub reachable_node_ids: Vec<String>,
    pub reachable_domains: Vec<String>,
    pub reachable_sinks: Vec<String>,
    pub blocked_hardened_nodes: Vec<String>,
    pub dynamically_proven_sinks: Vec<String>,
}

fn push_unique_node(
    nodes: &mut Vec<VehicleNode>,
    index: &mut BTreeMap<String, usize>,
    node: VehicleNode,
) {
    if let Some(&pos) = index.get(&node.id) {
        let existing = &mut nodes[pos];
        if existing.va.is_none() {
            existing.va = node.va;
        }
        if existing.binary.is_none() {
            existing.binary = node.binary;
        }
        if existing.sha256.is_none() {
            existing.sha256 = node.sha256;
        }
        for (k, v) in node.metadata {
            existing.metadata.entry(k).or_insert(v);
        }
        return;
    }
    let idx = nodes.len();
    index.insert(node.id.clone(), idx);
    nodes.push(node);
}

fn push_unique_edge(
    edges: &mut Vec<VehicleEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
    edge: VehicleEdge,
) {
    let key = (
        edge.from_id.clone(),
        edge.to_id.clone(),
        edge.relation.clone(),
    );
    if seen.insert(key) {
        edges.push(edge);
    }
}

fn severity_bonus(sev: &str) -> u32 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 35,
        "high" => 25,
        "medium" => 12,
        "low" => 5,
        _ => 2,
    }
}

fn is_privileged_uds_sid(sid: u8) -> bool {
    matches!(
        sid,
        0x10 | 0x27 | 0x28 | 0x2E | 0x31 | 0x34 | 0x35 | 0x36 | 0x37 | 0x3D
    )
}

fn is_hardened_readonly_sid(sid: u8) -> bool {
    matches!(sid, 0x22 | 0x3E)
}

fn sanitize_slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn build_vehicle_graph(input: VehicleGraphInput) -> VehicleGraph {
    let mut nodes = Vec::new();
    let mut node_index = BTreeMap::new();
    let mut edges = Vec::new();
    let mut edge_seen = BTreeSet::new();
    let mut findings = Vec::new();
    let mut recovered_keys = Vec::new();
    let mut dynamic_proofs = Vec::new();
    let mut domains_set = BTreeSet::new();

    // Track cross-domain anchors for stitching
    let mut ara_service_nodes: Vec<(u16, String, bool)> = Vec::new();
    let mut qnx_mount_nodes: Vec<(String, String, bool)> = Vec::new();
    let mut ecu_node_ids: Vec<(String, String, bool)> = Vec::new(); // (ecu_name, node_id, is_sink_target)
    let mut ecu_dcm_nodes: Vec<(String, u8, String, bool)> = Vec::new(); // (ecu_name, sid, node_id, hardened)
    let mut ecu_can_nodes: Vec<(String, String)> = Vec::new(); // (ecu_name, handler_node_id)
    let mut ecu_cal_nodes: Vec<(String, String)> = Vec::new(); // (ecu_name, cal_node_id)

    // ------------------------------------------------------------------------
    // 1. AAOS (`super.img` / `EROFS` / `VAB COW` / `VHAL`)
    // ------------------------------------------------------------------------
    let mut aaos_bridges_to_stitch: Vec<(String, String, String, bool, bool)> = Vec::new();
    if let Some(a) = &input.aaos {
        domains_set.insert("aaos".to_owned());
        if let Some(delta) = &a.vab_delta {
            for fd in &delta.file_deltas {
                let is_modified = fd.status == "modified" || fd.status == "added";
                if !is_modified {
                    continue;
                }
                let vab_id = format!("aaos:vab:{}", fd.path);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: vab_id.clone(),
                        domain: "aaos".into(),
                        kind: VehicleNodeKind::SdvArtifact,
                        role: VehicleNodeRole::Ingress,
                        label: format!("AAOS VAB COW Delta {} ({})", fd.path, fd.status),
                        hardened: false,
                        binary: Some(fd.path.clone()),
                        va: None,
                        sha256: fd.new_sha256.clone(),
                        metadata: BTreeMap::from([
                            ("status".into(), fd.status.clone()),
                            ("changed_ranges".into(), fd.changed_ranges.len().to_string()),
                        ]),
                    },
                );
                for h in a
                    .handlers
                    .iter()
                    .filter(|h| h.binary_name == fd.path && h.vab_modified)
                {
                    let h_id = format!("aaos:vhal:{}:0x{:x}", h.property_name, h.handler_va);
                    let blocked = h.has_caller_auth && !h.vab_modified;
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: vab_id.clone(),
                            to_id: h_id,
                            relation: "vab_patches_vhal".into(),
                            protocol: "vab_cow".into(),
                            label: format!("VAB delta weakens {}", h.property_name),
                            evidence_score: 35,
                            anomalous: true,
                            blocked_by_hardening: blocked,
                        },
                    );
                }
            }
        }
        for h in &a.handlers {
            let hardened = h.has_caller_auth && !h.vab_modified;
            let h_id = format!("aaos:vhal:{}:0x{:x}", h.property_name, h.handler_va);
            let role = if hardened {
                VehicleNodeRole::HardenedControl
            } else if h.vab_modified {
                VehicleNodeRole::Pivot
            } else {
                VehicleNodeRole::Ingress
            };
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: h_id.clone(),
                    domain: "aaos".into(),
                    kind: VehicleNodeKind::SdvService,
                    role,
                    label: format!(
                        "VHAL {}::{} @ 0x{:x}",
                        h.property_name, h.operation, h.handler_va
                    ),
                    hardened,
                    binary: Some(h.binary_name.clone()),
                    va: Some(h.handler_va),
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("property_id".into(), format!("0x{:08X}", h.property_id)),
                        ("has_caller_auth".into(), h.has_caller_auth.to_string()),
                        ("vab_modified".into(), h.vab_modified.to_string()),
                        ("safety_critical".into(), h.safety_critical.to_string()),
                    ]),
                },
            );
            for b in a
                .bridges
                .iter()
                .filter(|b| b.handler_va == h.handler_va && b.property_id == h.property_id)
            {
                aaos_bridges_to_stitch.push((
                    h_id.clone(),
                    b.bridge_kind.clone(),
                    b.target.clone(),
                    !hardened,
                    hardened,
                ));
            }
        }
        for (idx, f) in a.findings.iter().enumerate() {
            let node_id = f
                .property_name
                .as_ref()
                .zip(f.handler_va)
                .map(|(p, va)| format!("aaos:vhal:{p}:0x{va:x}"));
            findings.push(VehicleFinding {
                id: format!("aaos_finding_{idx}"),
                domain: "aaos".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                node_id,
                binary: f.binary_name.clone(),
                va: f.handler_va,
                detail: f.detail.clone(),
                evidence: f.selinux_context.clone().into_iter().collect(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // 2. QNX Neutrino (`IFS` / `QNX6FS` / `resmgr_attach` / `io_devctl` / `/pps`)
    // ------------------------------------------------------------------------
    let mut qnx_forwards: Vec<(String, String, bool)> = Vec::new();
    if let Some(q) = &input.qnx {
        domains_set.insert("qnx".to_owned());
        for m in &q.mounts {
            let mount_findings: Vec<_> = q
                .findings
                .iter()
                .filter(|f| f.mount_path.as_deref() == Some(m.mount_path.as_str()))
                .collect();
            let mount_dcmds: Vec<_> = q
                .devctl_commands
                .iter()
                .filter(|d| {
                    d.mount_path.as_deref() == Some(m.mount_path.as_str())
                        || (d.mount_path.is_none() && d.binary_name == m.binary_name)
                })
                .collect();
            let all_dcmds_checked = !mount_dcmds.is_empty()
                && mount_dcmds
                    .iter()
                    .all(|d| d.has_client_info_check || d.has_uid_or_ability_check);
            let hardened = mount_findings.is_empty()
                && (all_dcmds_checked
                    || m.mount_path.contains("safe") && mount_findings.is_empty());
            let m_id = format!("qnx:mount:{}", m.mount_path);
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: m_id.clone(),
                    domain: "qnx".into(),
                    kind: VehicleNodeKind::SdvService,
                    role: if hardened {
                        VehicleNodeRole::HardenedControl
                    } else {
                        VehicleNodeRole::Pivot
                    },
                    label: format!("QNX {} ({})", m.mount_path, m.binary_name),
                    hardened,
                    binary: Some(m.binary_name.clone()),
                    va: Some(m.attach_site_va),
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("attach_kind".into(), m.attach_kind.clone()),
                        ("hardened".into(), hardened.to_string()),
                    ]),
                },
            );
            qnx_mount_nodes.push((m.mount_path.clone(), m_id.clone(), hardened));
            for slot in &m.handlers {
                let s_id = format!(
                    "qnx:handler:{}:{}:0x{:x}",
                    m.mount_path, slot.slot_name, slot.handler_va
                );
                let slot_has_finding = q.findings.iter().any(|f| f.handler_va == slot.handler_va);
                let slot_hardened = hardened && !slot_has_finding;
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: s_id.clone(),
                        domain: "qnx".into(),
                        kind: VehicleNodeKind::SdvService,
                        role: if slot_hardened {
                            VehicleNodeRole::HardenedControl
                        } else {
                            VehicleNodeRole::Pivot
                        },
                        label: format!(
                            "QNX {}::{} @ 0x{:x}",
                            m.mount_path, slot.slot_name, slot.handler_va
                        ),
                        hardened: slot_hardened,
                        binary: Some(m.binary_name.clone()),
                        va: Some(slot.handler_va),
                        sha256: None,
                        metadata: BTreeMap::new(),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: m_id.clone(),
                        to_id: s_id.clone(),
                        relation: "resmgr_dispatch".into(),
                        protocol: "qnx_devctl".into(),
                        label: slot.slot_name.clone(),
                        evidence_score: if slot_hardened { 0 } else { 25 },
                        anomalous: !slot_hardened,
                        blocked_by_hardening: slot_hardened,
                    },
                );
                for dcmd in mount_dcmds
                    .iter()
                    .filter(|d| d.handler_va == slot.handler_va)
                {
                    if let Some(fwd) = &dcmd.forwards_to {
                        let d_hard = dcmd.has_client_info_check || dcmd.has_uid_or_ability_check;
                        qnx_forwards.push((s_id.clone(), fwd.clone(), d_hard || slot_hardened));
                    }
                }
            }
        }
        for pps in &q.pps_endpoints {
            let p_id = format!("qnx:pps:{}", pps.pps_path);
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: p_id.clone(),
                    domain: "qnx".into(),
                    kind: VehicleNodeKind::SdvService,
                    role: VehicleNodeRole::Pivot,
                    label: format!("QNX PPS {} ({})", pps.pps_path, pps.role),
                    hardened: false,
                    binary: Some(pps.binary_name.clone()),
                    va: Some(pps.ref_va),
                    sha256: None,
                    metadata: BTreeMap::from([("role".into(), pps.role.clone())]),
                },
            );
            if let Some((_, m_id, m_hard)) = qnx_mount_nodes.iter().find(|(_, id, _)| {
                nodes
                    .get(*node_index.get(id).unwrap_or(&0))
                    .and_then(|n| n.binary.as_deref())
                    == Some(pps.binary_name.as_str())
            }) {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: m_id.clone(),
                        to_id: p_id,
                        relation: "pps_state".into(),
                        protocol: "qnx_pps".into(),
                        label: format!("PPS {}", pps.role),
                        evidence_score: 12,
                        anomalous: !*m_hard,
                        blocked_by_hardening: *m_hard,
                    },
                );
            }
        }
        for (idx, f) in q.findings.iter().enumerate() {
            let nid = f
                .mount_path
                .as_ref()
                .map(|mp| format!("qnx:mount:{mp}"))
                .or_else(|| Some(format!("qnx:finding_node:{idx}")));
            findings.push(VehicleFinding {
                id: format!("qnx_finding_{idx}"),
                domain: "qnx".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                node_id: nid,
                binary: f.binary_name.clone(),
                va: Some(f.handler_va),
                detail: f.detail.clone(),
                evidence: f.dcmd_codes.iter().map(|c| format!("0x{c:08x}")).collect(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // 3. Adaptive AUTOSAR (`ara::com` / `ara::diag` / `-fno-rtti` C++ skeletons)
    // ------------------------------------------------------------------------
    let mut adaptive_classic_targets: Vec<(String, u16, u64, bool)> = Vec::new();
    if let Some(ad) = &input.adaptive {
        domains_set.insert("adaptive_autosar".to_owned());
        for svc in &ad.services {
            let any_unauth = svc
                .methods
                .iter()
                .chain(svc.events.iter())
                .any(|m| !m.has_iam_check)
                || ad
                    .iam_findings
                    .iter()
                    .any(|f| f.service_id == svc.service_id);
            let hardened = !any_unauth && !svc.methods.is_empty();
            let svc_id = format!("ara:svc:0x{:04x}:{}", svc.service_id, svc.instance_id);
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: svc_id.clone(),
                    domain: "adaptive_autosar".into(),
                    kind: VehicleNodeKind::SdvService,
                    role: if hardened {
                        VehicleNodeRole::HardenedControl
                    } else {
                        VehicleNodeRole::Pivot
                    },
                    label: svc.manifest_name.clone().unwrap_or_else(|| {
                        format!("ara::com 0x{:04X}:{}", svc.service_id, svc.instance_id)
                    }),
                    hardened,
                    binary: Some(ad.binary_name.clone()),
                    va: Some(svc.dispatcher_va),
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("service_id".into(), format!("0x{:04x}", svc.service_id)),
                        (
                            "decoy_vtables_filtered".into(),
                            ad.decoy_vtables_filtered.to_string(),
                        ),
                    ]),
                },
            );
            ara_service_nodes.push((svc.service_id, svc_id.clone(), hardened));
            for m in svc.methods.iter().chain(svc.events.iter()) {
                let m_hard = m.has_iam_check && !any_unauth;
                let m_id = format!("ara:method:0x{:04x}:0x{:04x}", svc.service_id, m.method_id);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: m_id.clone(),
                        domain: "adaptive_autosar".into(),
                        kind: VehicleNodeKind::SdvService,
                        role: if m_hard {
                            VehicleNodeRole::HardenedControl
                        } else {
                            VehicleNodeRole::Pivot
                        },
                        label: format!(
                            "ara::com 0x{:04X}:0x{:04X} @ 0x{:x}",
                            svc.service_id, m.method_id, m.handler_va
                        ),
                        hardened: m_hard,
                        binary: Some(ad.binary_name.clone()),
                        va: Some(m.handler_va),
                        sha256: None,
                        metadata: BTreeMap::from([(
                            "has_iam_check".into(),
                            m.has_iam_check.to_string(),
                        )]),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: svc_id.clone(),
                        to_id: m_id.clone(),
                        relation: "ara_com_dispatch".into(),
                        protocol: "someip".into(),
                        label: m.kind.clone(),
                        evidence_score: if m_hard { 0 } else { 25 },
                        anomalous: !m_hard,
                        blocked_by_hardening: m_hard,
                    },
                );
                if let Some(gw_va) = m.forwards_to_classic {
                    adaptive_classic_targets.push((m_id, svc.service_id, gw_va, m_hard));
                }
            }
        }
        for (idx, f) in ad.iam_findings.iter().enumerate() {
            findings.push(VehicleFinding {
                id: format!("ara_finding_{idx}"),
                domain: "adaptive_autosar".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                node_id: Some(format!("ara:svc:0x{:04x}:{}", f.service_id, f.instance_id)),
                binary: ad.binary_name.clone(),
                va: f.handler_va,
                detail: f.detail.clone(),
                evidence: Vec::new(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // 4. ECUs, Flash Containers, Boot Headers, BSW, Calibration, HSM, Dynamic Proofs
    // ------------------------------------------------------------------------
    for ecu in &input.ecus {
        let slug = sanitize_slug(&ecu.name);
        let ecu_id = format!("ecu:{slug}");
        let role_low = ecu.role_hint.as_deref().unwrap_or("").to_ascii_lowercase();
        let isa_low = ecu.isa.to_ascii_lowercase();
        let is_sink_ecu = role_low.contains("inverter")
            || role_low.contains("safety")
            || role_low.contains("actuator")
            || role_low.contains("hsm")
            || isa_low.contains("c28")
            || isa_low.contains("cortex-r")
            || !ecu.dynamic_proofs.is_empty();

        if let Some(triage) = &ecu.triage {
            domains_set.insert("classic_ecu".to_owned());
            if !triage.calibration.maps.is_empty() {
                domains_set.insert("calibration".to_owned());
            }
        }
        if ecu.flash.is_some() {
            domains_set.insert("flash_security".to_owned());
        }
        if ecu.hsm.is_some() || !ecu.recovered_keys.is_empty() {
            domains_set.insert("hsm_security".to_owned());
        }
        if !ecu.dynamic_proofs.is_empty() {
            domains_set.insert("dynamic_proof".to_owned());
        }

        push_unique_node(
            &mut nodes,
            &mut node_index,
            VehicleNode {
                id: ecu_id.clone(),
                domain: "classic_ecu".into(),
                kind: VehicleNodeKind::EcuNode,
                role: if is_sink_ecu {
                    VehicleNodeRole::Sink
                } else {
                    VehicleNodeRole::Pivot
                },
                label: format!("ECU {} ({})", ecu.name, ecu.isa),
                hardened: false,
                binary: Some(ecu.binary_path.clone()),
                va: None,
                sha256: Some(ecu.sha256.clone()),
                metadata: BTreeMap::from([
                    ("isa".into(), ecu.isa.clone()),
                    ("size_bytes".into(), ecu.size_bytes.to_string()),
                ]),
            },
        );
        ecu_node_ids.push((ecu.name.clone(), ecu_id.clone(), is_sink_ecu));

        // Flash containers & boot headers
        if let Some(flash) = &ecu.flash {
            let f_id = format!("flash:{slug}:container");
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: f_id.clone(),
                    domain: "flash_security".into(),
                    kind: VehicleNodeKind::FlashContainer,
                    role: VehicleNodeRole::Pivot,
                    label: format!("Flash {} ({})", ecu.name, flash.container_kind),
                    hardened: false,
                    binary: Some(ecu.binary_path.clone()),
                    va: None,
                    sha256: Some(ecu.sha256.clone()),
                    metadata: BTreeMap::from([
                        ("blocks".into(), flash.blocks.len().to_string()),
                        (
                            "ucbs".into(),
                            flash.boot_security.aurix_ucbs.len().to_string(),
                        ),
                    ]),
                },
            );
            push_unique_edge(
                &mut edges,
                &mut edge_seen,
                VehicleEdge {
                    from_id: f_id.clone(),
                    to_id: ecu_id.clone(),
                    relation: "flash_provisions".into(),
                    protocol: flash.container_kind.clone(),
                    label: "Provisions MCU flash".into(),
                    evidence_score: 10,
                    anomalous: false,
                    blocked_by_hardening: false,
                },
            );
            for (idx, issue) in flash.boot_security.issues.iter().enumerate() {
                let bh_id = format!("flash:{slug}:boot:{idx}");
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: bh_id.clone(),
                        domain: "flash_security".into(),
                        kind: VehicleNodeKind::BootHeader,
                        role: VehicleNodeRole::Pivot,
                        label: format!("Boot Issue: {} @ 0x{:x}", issue.title, issue.address),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(issue.address),
                        sha256: None,
                        metadata: BTreeMap::from([("severity".into(), issue.severity.clone())]),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: bh_id.clone(),
                        to_id: ecu_id.clone(),
                        relation: "boot_posture".into(),
                        protocol: "boot_header".into(),
                        label: issue.title.clone(),
                        evidence_score: severity_bonus(&issue.severity),
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
                findings.push(VehicleFinding {
                    id: format!("flash_{slug}_{idx}"),
                    domain: "flash_security".into(),
                    severity: issue.severity.clone(),
                    category: issue.id.clone(),
                    node_id: Some(bh_id),
                    binary: ecu.name.clone(),
                    va: Some(issue.address),
                    detail: issue.detail.clone(),
                    evidence: Vec::new(),
                });
            }
        }

        // Recovered SecOC keys
        for k in &ecu.recovered_keys {
            let k_id = format!("hsm:{slug}:key:0x{:x}", k.va);
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: k_id.clone(),
                    domain: "hsm_security".into(),
                    kind: VehicleNodeKind::HsmAsset,
                    role: VehicleNodeRole::Sink,
                    label: format!("Leaked SecOC Key @ 0x{:x} ({})", k.va, ecu.name),
                    hardened: false,
                    binary: Some(ecu.binary_path.clone()),
                    va: Some(k.va),
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("key_hex".into(), k.key_hex.clone()),
                        ("entropy".into(), format!("{:.2}", k.entropy)),
                    ]),
                },
            );
            push_unique_edge(
                &mut edges,
                &mut edge_seen,
                VehicleEdge {
                    from_id: ecu_id.clone(),
                    to_id: k_id.clone(),
                    relation: "exposes_secoc_key".into(),
                    protocol: "flash_rodata".into(),
                    label: format!("AES-128 key 0x{:x}", k.va),
                    evidence_score: 40,
                    anomalous: true,
                    blocked_by_hardening: false,
                },
            );
            recovered_keys.push(VehicleRecoveredKey {
                ecu_name: ecu.name.clone(),
                va: k.va,
                key_hex: k.key_hex.clone(),
                entropy: k.entropy,
                evidence: k.evidence.clone(),
                verified_stream_count: 0,
            });
            findings.push(VehicleFinding {
                id: format!("secoc_key_{slug}_{:x}", k.va),
                domain: "hsm_security".into(),
                severity: "high".into(),
                category: "leaked_secoc_key_in_flash".into(),
                node_id: Some(k_id),
                binary: ecu.name.clone(),
                va: Some(k.va),
                detail: format!(
                    "Static 16-byte SecOC key recovered blindly from {} @ 0x{:x} ({})",
                    ecu.name, k.va, k.evidence
                ),
                evidence: vec![k.key_hex.clone()],
            });
        }

        // AUTOSAR BSW & UDS handlers + Calibration
        if let Some(triage) = &ecu.triage {
            let fault_sids_from_proofs: BTreeSet<u8> = ecu
                .dynamic_proofs
                .iter()
                .flat_map(|p| {
                    let mut sids = BTreeSet::new();
                    let lower =
                        format!("{} {}", p.summary, p.fault_kinds.join(" ")).to_ascii_lowercase();
                    for sid in [0x27u8, 0x2Eu8, 0x31u8, 0x34u8, 0x36u8] {
                        let needle = format!("0x{sid:02x}");
                        if lower.contains(&needle) {
                            sids.insert(sid);
                        }
                    }
                    sids
                })
                .collect();

            for dcm in &triage.autosar.dcm_sids {
                let has_hsm_finding = ecu.hsm.as_ref().is_some_and(|h| {
                    h.findings
                        .iter()
                        .any(|f| f.function_va == Some(dcm.handler_va))
                });
                let has_fuzz_crash = fault_sids_from_proofs.contains(&dcm.sid);
                let hardened =
                    is_hardened_readonly_sid(dcm.sid) && !has_hsm_finding && !has_fuzz_crash;
                let d_id = format!("ecu:{slug}:dcm:0x{:02x}", dcm.sid);
                let role = if hardened {
                    VehicleNodeRole::HardenedControl
                } else if has_fuzz_crash || matches!(dcm.sid, 0x2E | 0x36) {
                    VehicleNodeRole::Sink
                } else {
                    VehicleNodeRole::Pivot
                };
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: d_id.clone(),
                        domain: "classic_ecu".into(),
                        kind: VehicleNodeKind::BswHandler,
                        role,
                        label: format!(
                            "{} Dcm 0x{:02X} ({}) @ 0x{:x}",
                            ecu.name, dcm.sid, dcm.service_name, dcm.handler_va
                        ),
                        hardened,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(dcm.handler_va),
                        sha256: None,
                        metadata: BTreeMap::from([
                            ("sid".into(), format!("0x{:02x}", dcm.sid)),
                            ("sec_mask".into(), format!("0x{:x}", dcm.sec_mask)),
                        ]),
                    },
                );
                ecu_dcm_nodes.push((ecu.name.clone(), dcm.sid, d_id.clone(), hardened));
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: d_id,
                        to_id: ecu_id.clone(),
                        relation: "dcm_executes_on_ecu".into(),
                        protocol: "uds".into(),
                        label: format!("UDS 0x{:02X}", dcm.sid),
                        evidence_score: if hardened { 0 } else { 20 },
                        anomalous: !hardened
                            && (has_hsm_finding
                                || has_fuzz_crash
                                || is_privileged_uds_sid(dcm.sid)),
                        blocked_by_hardening: hardened,
                    },
                );
            }
            for canif in &triage.autosar.canif_routes {
                let c_id = format!("ecu:{slug}:canif:0x{:x}", canif.can_id);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: c_id.clone(),
                        domain: "classic_ecu".into(),
                        kind: VehicleNodeKind::BswHandler,
                        role: VehicleNodeRole::Pivot,
                        label: format!(
                            "{} CanIf 0x{:X} @ 0x{:x}",
                            ecu.name, canif.can_id, canif.rx_handler_va
                        ),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(canif.rx_handler_va),
                        sha256: None,
                        metadata: BTreeMap::from([(
                            "can_id".into(),
                            format!("0x{:x}", canif.can_id),
                        )]),
                    },
                );
                ecu_can_nodes.push((ecu.name.clone(), c_id.clone()));
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: c_id,
                        to_id: ecu_id.clone(),
                        relation: "canif_delivers_pdu".into(),
                        protocol: "can".into(),
                        label: format!("PDU {}", canif.pdu_id),
                        evidence_score: 18,
                        anomalous: false,
                        blocked_by_hardening: false,
                    },
                );
            }
            for map in &triage.calibration.maps {
                let m_id = format!("cal:{slug}:0x{:x}", map.address);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: m_id.clone(),
                        domain: "calibration".into(),
                        kind: VehicleNodeKind::CalibrationAsset,
                        role: VehicleNodeRole::Sink,
                        label: format!(
                            "{} Map {:?} {}x{} @ 0x{:x}",
                            ecu.name, map.kind, map.nx, map.ny, map.address
                        ),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(map.address),
                        sha256: None,
                        metadata: BTreeMap::from([
                            ("nx".into(), map.nx.to_string()),
                            ("ny".into(), map.ny.to_string()),
                        ]),
                    },
                );
                ecu_cal_nodes.push((ecu.name.clone(), m_id.clone()));
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: ecu_id.clone(),
                        to_id: m_id,
                        relation: "controls_calibration_map".into(),
                        protocol: "calibration".into(),
                        label: format!("Map 0x{:x}", map.address),
                        evidence_score: 25,
                        anomalous: false,
                        blocked_by_hardening: false,
                    },
                );
            }
        }

        if let Some(mig) = &ecu.a2l_migration {
            domains_set.insert("calibration".to_owned());
            for entry in mig.entries.iter().take(16) {
                if let Some(v2_va) = entry.new_addr {
                    let m_id = format!("cal:{slug}:a2l:{}", sanitize_slug(&entry.name));
                    push_unique_node(
                        &mut nodes,
                        &mut node_index,
                        VehicleNode {
                            id: m_id.clone(),
                            domain: "calibration".into(),
                            kind: VehicleNodeKind::CalibrationAsset,
                            role: VehicleNodeRole::Sink,
                            label: format!("A2L Migrated {} -> 0x{:x}", entry.name, v2_va),
                            hardened: false,
                            binary: Some(ecu.binary_path.clone()),
                            va: Some(v2_va),
                            sha256: None,
                            metadata: BTreeMap::from([(
                                "v1_address".into(),
                                format!("0x{:x}", entry.old_addr),
                            )]),
                        },
                    );
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: ecu_id.clone(),
                            to_id: m_id,
                            relation: "a2l_migrated_asset".into(),
                            protocol: "a2l".into(),
                            label: entry.name.clone(),
                            evidence_score: 20,
                            anomalous: false,
                            blocked_by_hardening: false,
                        },
                    );
                }
            }
        }

        // HSM mailbox & audit findings
        if let Some(hsm) = &ecu.hsm {
            for edge in &hsm.mailbox_edges {
                let h_id = format!("hsm:{slug}:mailbox:{}", sanitize_slug(&edge.channel));
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: h_id.clone(),
                        domain: "hsm_security".into(),
                        kind: VehicleNodeKind::HsmAsset,
                        role: VehicleNodeRole::Sink,
                        label: format!(
                            "HSM Mailbox {} ({} -> {})",
                            edge.channel, edge.writer_core, edge.reader_core
                        ),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(edge.writer_function_va),
                        sha256: None,
                        metadata: BTreeMap::from([("family".into(), edge.family.clone())]),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: ecu_id.clone(),
                        to_id: h_id,
                        relation: "hsm_mailbox_ipc".into(),
                        protocol: edge.family.clone(),
                        label: edge.channel.clone(),
                        evidence_score: 30,
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
            }
            for (idx, f) in hsm.findings.iter().enumerate() {
                let sev = format!("{:?}", f.severity).to_ascii_lowercase();
                let f_id = format!("hsm:{slug}:finding:{idx}");
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: f_id.clone(),
                        domain: "hsm_security".into(),
                        kind: VehicleNodeKind::HsmAsset,
                        role: VehicleNodeRole::Sink,
                        label: format!("HSM Finding: {}", f.title),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: f.function_va,
                        sha256: None,
                        metadata: BTreeMap::from([("category".into(), f.category.clone())]),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: ecu_id.clone(),
                        to_id: f_id.clone(),
                        relation: "hsm_security_weakness".into(),
                        protocol: "hsm".into(),
                        label: f.title.clone(),
                        evidence_score: severity_bonus(&sev),
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
                findings.push(VehicleFinding {
                    id: format!("hsm_{slug}_{idx}"),
                    domain: "hsm_security".into(),
                    severity: sev,
                    category: f.category.clone(),
                    node_id: Some(f_id),
                    binary: ecu.name.clone(),
                    va: f.function_va,
                    detail: f.detail.clone(),
                    evidence: f.evidence.clone(),
                });
            }
        }

        // SoC / Co-Processor IPC (e.g. GTM MCS shared RAM)
        if let Some(ipc) = &ecu.ipc_graph {
            for region in &ipc.regions {
                let base_va = region.views.values().copied().next().unwrap_or(0);
                let r_id = format!("ecu:{slug}:ipc:0x{base_va:x}");
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: r_id.clone(),
                        domain: "classic_ecu".into(),
                        kind: VehicleNodeKind::EcuNode,
                        role: VehicleNodeRole::Sink,
                        label: format!("{} Shared IPC {} @ 0x{base_va:x}", ecu.name, region.name),
                        hardened: false,
                        binary: Some(ecu.binary_path.clone()),
                        va: Some(base_va),
                        sha256: None,
                        metadata: BTreeMap::from([("size".into(), region.size.to_string())]),
                    },
                );
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: ecu_id.clone(),
                        to_id: r_id,
                        relation: "shared_ram_ipc".into(),
                        protocol: "gtm_mcs_ipc".into(),
                        label: region.name.clone(),
                        evidence_score: 25,
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
            }
        }

        // Dynamic Proofs (Rehosting, Fuzzing + TTD, C11 Twins, Closed-Loop Replay)
        for (idx, dp) in ecu.dynamic_proofs.iter().enumerate() {
            dynamic_proofs.push(dp.clone());
            let has_impact = dp.unique_crashes > 0
                || dp.actuator_mmio_deltas > 0
                || dp.calibration_ram_mutations > 0
                || dp.c11_bit_exact;
            let p_id = format!("dyn:{slug}:{}:{idx}", sanitize_slug(&dp.kind));
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: p_id.clone(),
                    domain: "dynamic_proof".into(),
                    kind: VehicleNodeKind::DynamicProof,
                    role: if has_impact {
                        VehicleNodeRole::Sink
                    } else {
                        VehicleNodeRole::Control
                    },
                    label: format!(
                        "{} {} (crashes={}, c11_exact={}, mmio_deltas={}, cal_muts={})",
                        ecu.name,
                        dp.kind,
                        dp.unique_crashes,
                        dp.c11_bit_exact,
                        dp.actuator_mmio_deltas,
                        dp.calibration_ram_mutations
                    ),
                    hardened: false,
                    binary: Some(ecu.binary_path.clone()),
                    va: dp.entry_va,
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("unique_crashes".into(), dp.unique_crashes.to_string()),
                        ("c11_bit_exact".into(), dp.c11_bit_exact.to_string()),
                        (
                            "negative_control_crashes".into(),
                            dp.negative_control_crashes.to_string(),
                        ),
                    ]),
                },
            );
            push_unique_edge(
                &mut edges,
                &mut edge_seen,
                VehicleEdge {
                    from_id: ecu_id.clone(),
                    to_id: p_id.clone(),
                    relation: "dynamically_verified_by".into(),
                    protocol: dp.kind.clone(),
                    label: dp.summary.clone(),
                    evidence_score: if dp.unique_crashes > 0 || dp.actuator_mmio_deltas > 0 {
                        45
                    } else {
                        20
                    },
                    anomalous: dp.unique_crashes > 0
                        || dp.actuator_mmio_deltas > 0
                        || dp.calibration_ram_mutations > 0,
                    blocked_by_hardening: false,
                },
            );
            if dp.unique_crashes > 0 {
                findings.push(VehicleFinding {
                    id: format!("dyn_{slug}_{idx}"),
                    domain: "dynamic_proof".into(),
                    severity: "critical".into(),
                    category: format!("fuzz_proven_{}", sanitize_slug(&dp.kind)),
                    node_id: Some(p_id),
                    binary: ecu.name.clone(),
                    va: dp.entry_va,
                    detail: dp.summary.clone(),
                    evidence: dp.fault_kinds.clone(),
                });
            }
        }
    }

    // ------------------------------------------------------------------------
    // 5. Bus Security & MDF4 Telemetry (`TLS DoIP`, `SOME/IP-SD`, `CAN XL`, `SecOC`, `FlexRay`, `E2E`)
    // ------------------------------------------------------------------------
    for (bus_label, cap_opt) in [("bus", &input.bus_capture), ("mdf4", &input.mdf4_capture)] {
        let Some(cap) = cap_opt else {
            continue;
        };
        domains_set.insert("bus_security".to_owned());

        // TLS DoIP sessions -> DoIP UDS SIDs / Gateway / ECU Dcm
        for sess in &cap.tls_sessions {
            let t_id = format!("bus:{bus_label}:tls:{}", sess.session_id);
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: t_id.clone(),
                    domain: "bus_security".into(),
                    kind: VehicleNodeKind::BusEndpoint,
                    role: VehicleNodeRole::Ingress,
                    label: format!(
                        "{} DoIP {}:{} -> {}:{}",
                        sess.tls_version, sess.src_ip, sess.src_port, sess.dst_ip, sess.dst_port
                    ),
                    hardened: false,
                    binary: None,
                    va: None,
                    sha256: None,
                    metadata: BTreeMap::from([
                        ("cipher_suite".into(), sess.cipher_suite_name.clone()),
                        ("decrypted_bytes".into(), sess.decrypted_bytes.to_string()),
                    ]),
                },
            );
            for &sid in &cap.doip_uds_sids {
                if !is_privileged_uds_sid(sid) {
                    continue;
                }
                for (ecu_name, d_sid, d_id, hardened) in &ecu_dcm_nodes {
                    if *d_sid == sid && !*hardened {
                        push_unique_edge(
                            &mut edges,
                            &mut edge_seen,
                            VehicleEdge {
                                from_id: t_id.clone(),
                                to_id: d_id.clone(),
                                relation: "doip_tls_to_dcm".into(),
                                protocol: "doip_tls".into(),
                                label: format!("Decrypted DoIP UDS 0x{sid:02X} -> {ecu_name}"),
                                evidence_score: 35,
                                anomalous: true,
                                blocked_by_hardening: false,
                            },
                        );
                    }
                }
            }
        }

        // SOME/IP-SD rogue offers -> Adaptive ara::com service
        if let Some(sd) = &cap.someip_sd_report {
            for (idx, anom) in sd.anomalies.iter().enumerate() {
                let s_id = format!("bus:{bus_label}:sd_rogue:0x{:04x}:{idx}", anom.service_id);
                let is_rogue = anom.kind == "rogue_offer_service";
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: s_id.clone(),
                        domain: "bus_security".into(),
                        kind: VehicleNodeKind::CaptureEvent,
                        role: if is_rogue {
                            VehicleNodeRole::Ingress
                        } else {
                            VehicleNodeRole::Pivot
                        },
                        label: format!(
                            "SOME/IP-SD {} 0x{:04X} ({})",
                            anom.kind, anom.service_id, anom.src_ip
                        ),
                        hardened: false,
                        binary: None,
                        va: None,
                        sha256: None,
                        metadata: BTreeMap::from([("src_ip".into(), anom.src_ip.clone())]),
                    },
                );
                findings.push(VehicleFinding {
                    id: format!("bus_{bus_label}_sd_{idx}"),
                    domain: "bus_security".into(),
                    severity: anom.severity.clone(),
                    category: anom.kind.clone(),
                    node_id: Some(s_id.clone()),
                    binary: cap.format.clone(),
                    va: None,
                    detail: anom.detail.clone(),
                    evidence: anom.endpoint.clone().into_iter().collect(),
                });
                for (svc_id, ara_node_id, ara_hardened) in &ara_service_nodes {
                    if *svc_id == anom.service_id {
                        push_unique_edge(
                            &mut edges,
                            &mut edge_seen,
                            VehicleEdge {
                                from_id: s_id.clone(),
                                to_id: ara_node_id.clone(),
                                relation: "rogue_offer_hijack".into(),
                                protocol: "someip_sd".into(),
                                label: format!("Hijacks SOME/IP 0x{:04X}", anom.service_id),
                                evidence_score: 40,
                                anomalous: true,
                                blocked_by_hardening: *ara_hardened,
                            },
                        );
                    }
                }
            }
        }

        // CAN XL tunneled Ethernet/SOME/IP -> target ECU
        if cap.canxl_frames_count > 0 {
            let xl_id = format!("bus:{bus_label}:canxl");
            push_unique_node(
                &mut nodes,
                &mut node_index,
                VehicleNode {
                    id: xl_id.clone(),
                    domain: "bus_security".into(),
                    kind: VehicleNodeKind::BusEndpoint,
                    role: VehicleNodeRole::Pivot,
                    label: format!(
                        "CAN XL Tunneled Ethernet ({} frames)",
                        cap.canxl_frames_count
                    ),
                    hardened: false,
                    binary: None,
                    va: None,
                    sha256: None,
                    metadata: BTreeMap::from([(
                        "frames".into(),
                        cap.canxl_frames_count.to_string(),
                    )]),
                },
            );
            for (_svc_id, ara_node_id, ara_hardened) in &ara_service_nodes {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: ara_node_id.clone(),
                        to_id: xl_id.clone(),
                        relation: "ara_to_canxl".into(),
                        protocol: "canxl".into(),
                        label: "Forwards over CAN XL".into(),
                        evidence_score: 25,
                        anomalous: !*ara_hardened,
                        blocked_by_hardening: *ara_hardened,
                    },
                );
            }
            for (_ename, c_id) in &ecu_can_nodes {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: xl_id.clone(),
                        to_id: c_id.clone(),
                        relation: "canxl_to_ecu".into(),
                        protocol: "canxl".into(),
                        label: "CAN XL RX".into(),
                        evidence_score: 22,
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
            }
            for (_ename, e_id, is_sink) in &ecu_node_ids {
                if *is_sink {
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: xl_id.clone(),
                            to_id: e_id.clone(),
                            relation: "canxl_to_target_ecu".into(),
                            protocol: "canxl".into(),
                            label: "CAN XL command delivery".into(),
                            evidence_score: 22,
                            anomalous: true,
                            blocked_by_hardening: false,
                        },
                    );
                }
            }
        }

        // SecOC CAN-FD streams -> Leaked key correlation & ECU delivery
        if let Some(secoc) = &cap.secoc_audit {
            for stream in &secoc.streams {
                let has_alerts = stream.mac_mismatches > 0
                    || stream.freshness_replays > 0
                    || stream.freshness_jumps > 0
                    || stream.missing_key_frames > 0;
                let key_compromised =
                    !recovered_keys.is_empty() && stream.key_source.starts_with("firmware");
                let hardened = !has_alerts && !key_compromised && stream.valid_frames > 0;
                let st_id = format!("bus:{bus_label}:secoc:{}:0x{:x}", stream.bus, stream.id);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: st_id.clone(),
                        domain: "bus_security".into(),
                        kind: VehicleNodeKind::BusEndpoint,
                        role: if hardened {
                            VehicleNodeRole::HardenedControl
                        } else {
                            VehicleNodeRole::Pivot
                        },
                        label: format!(
                            "SecOC {} 0x{:X} (valid={}, forged={}, replay={}, rollovers={})",
                            stream.bus,
                            stream.id,
                            stream.valid_frames,
                            stream.mac_mismatches,
                            stream.freshness_replays,
                            stream.rollovers_handled
                        ),
                        hardened,
                        binary: None,
                        va: None,
                        sha256: None,
                        metadata: BTreeMap::from([(
                            "key_source".into(),
                            stream.key_source.clone(),
                        )]),
                    },
                );
                if key_compromised {
                    let single_key = recovered_keys.len() == 1;
                    for rk in &mut recovered_keys {
                        if stream.key_source.contains(&format!("0x{:x}", rk.va)) || single_key {
                            rk.verified_stream_count += 1;
                            let k_id =
                                format!("hsm:{}:key:0x{:x}", sanitize_slug(&rk.ecu_name), rk.va);
                            push_unique_edge(
                                &mut edges,
                                &mut edge_seen,
                                VehicleEdge {
                                    from_id: st_id.clone(),
                                    to_id: k_id,
                                    relation: "verified_with_leaked_key".into(),
                                    protocol: "secoc".into(),
                                    label: format!(
                                        "SecOC stream verified via flash key 0x{:x}",
                                        rk.va
                                    ),
                                    evidence_score: 35,
                                    anomalous: true,
                                    blocked_by_hardening: false,
                                },
                            );
                        }
                    }
                }
                for (_ename, c_id) in &ecu_can_nodes {
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: st_id.clone(),
                            to_id: c_id.clone(),
                            relation: "secoc_to_canif".into(),
                            protocol: "secoc".into(),
                            label: format!("SecOC 0x{:X}", stream.id),
                            evidence_score: if hardened { 0 } else { 25 },
                            anomalous: has_alerts || key_compromised,
                            blocked_by_hardening: hardened,
                        },
                    );
                }
            }
            for (idx, alert) in secoc.alerts.iter().enumerate() {
                findings.push(VehicleFinding {
                    id: format!("secoc_{bus_label}_alert_{idx}"),
                    domain: "bus_security".into(),
                    severity: "high".into(),
                    category: format!("secoc_{:?}", alert.verdict).to_ascii_lowercase(),
                    node_id: Some(format!(
                        "bus:{bus_label}:secoc:{}:0x{:x}",
                        alert.bus, alert.id
                    )),
                    binary: cap.format.clone(),
                    va: None,
                    detail: alert.detail.clone(),
                    evidence: vec![alert.observed_mac_hex.clone()],
                });
            }
        }

        // FlexRay header/frame CRC faults & E2E faults (ignoring clean decoy noise IDs!)
        if let Some(fr) = &cap.flexray_schedule {
            for (idx, diag) in fr.diagnostics.iter().enumerate() {
                let fr_id = format!("bus:{bus_label}:flexray:slot_{}", diag.slot_id);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: fr_id.clone(),
                        domain: "bus_security".into(),
                        kind: VehicleNodeKind::CaptureEvent,
                        role: VehicleNodeRole::Pivot,
                        label: format!("FlexRay Slot {} Fault ({})", diag.slot_id, diag.kind),
                        hardened: false,
                        binary: None,
                        va: None,
                        sha256: None,
                        metadata: BTreeMap::from([("cycle".into(), diag.cycle.to_string())]),
                    },
                );
                findings.push(VehicleFinding {
                    id: format!("flexray_{bus_label}_{idx}"),
                    domain: "bus_security".into(),
                    severity: "high".into(),
                    category: diag.kind.clone(),
                    node_id: Some(fr_id.clone()),
                    binary: cap.format.clone(),
                    va: None,
                    detail: diag.detail.clone(),
                    evidence: Vec::new(),
                });
                for (_ename, e_id, is_sink) in &ecu_node_ids {
                    if *is_sink {
                        push_unique_edge(
                            &mut edges,
                            &mut edge_seen,
                            VehicleEdge {
                                from_id: fr_id.clone(),
                                to_id: e_id.clone(),
                                relation: "flexray_fault_reaches_ecu".into(),
                                protocol: "flexray".into(),
                                label: diag.kind.clone(),
                                evidence_score: 25,
                                anomalous: true,
                                blocked_by_hardening: false,
                            },
                        );
                    }
                }
            }
        }
        if let Some(e2e) = &cap.e2e_audit {
            for (idx, fault) in e2e.faults.iter().enumerate() {
                let e_node = format!("bus:{bus_label}:e2e:0x{:x}", fault.id);
                push_unique_node(
                    &mut nodes,
                    &mut node_index,
                    VehicleNode {
                        id: e_node.clone(),
                        domain: "bus_security".into(),
                        kind: VehicleNodeKind::CaptureEvent,
                        role: VehicleNodeRole::Pivot,
                        label: format!("E2E {} 0x{:X} ({})", fault.profile, fault.id, fault.kind),
                        hardened: false,
                        binary: None,
                        va: None,
                        sha256: None,
                        metadata: BTreeMap::new(),
                    },
                );
                findings.push(VehicleFinding {
                    id: format!("e2e_{bus_label}_{idx}"),
                    domain: "bus_security".into(),
                    severity: "high".into(),
                    category: format!("e2e_{}", fault.kind),
                    node_id: Some(e_node.clone()),
                    binary: cap.format.clone(),
                    va: None,
                    detail: fault.detail.clone(),
                    evidence: Vec::new(),
                });
                for (_ename, cal_id) in &ecu_cal_nodes {
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: e_node.clone(),
                            to_id: cal_id.clone(),
                            relation: "e2e_fault_affects_cal".into(),
                            protocol: fault.profile.clone(),
                            label: fault.kind.clone(),
                            evidence_score: 22,
                            anomalous: true,
                            blocked_by_hardening: false,
                        },
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // 6. Cross-Domain Stitching (AAOS <-> QNX <-> Adaptive <-> Classic ECUs <-> Inverter/Safety)
    // ------------------------------------------------------------------------
    for (vhal_id, bkind, target, anomalous, blocked) in &aaos_bridges_to_stitch {
        let mut linked = false;
        for (mpath, q_id, q_hard) in &qnx_mount_nodes {
            if target.contains(mpath.as_str()) || bkind == "qnx_gateway" || bkind == "vsock" {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: vhal_id.clone(),
                        to_id: q_id.clone(),
                        relation: "aaos_bridges_to_qnx".into(),
                        protocol: bkind.clone(),
                        label: format!("AAOS -> {target}"),
                        evidence_score: if *blocked || *q_hard { 0 } else { 32 },
                        anomalous: *anomalous,
                        blocked_by_hardening: *blocked || *q_hard,
                    },
                );
                linked = true;
            }
        }
        if bkind == "someip" || !linked {
            for (svc_id, ara_id, ara_hard) in &ara_service_nodes {
                let svc_hex = format!("0x{svc_id:04x}");
                if bkind == "someip" || target.to_ascii_lowercase().contains(&svc_hex) {
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: vhal_id.clone(),
                            to_id: ara_id.clone(),
                            relation: "aaos_bridges_to_adaptive".into(),
                            protocol: bkind.clone(),
                            label: format!("AAOS -> SOME/IP {svc_hex}"),
                            evidence_score: if *blocked || *ara_hard { 0 } else { 32 },
                            anomalous: *anomalous,
                            blocked_by_hardening: *blocked || *ara_hard,
                        },
                    );
                }
            }
        }
    }

    // QNX unchecked devctl forwards -> Adaptive AUTOSAR / SecOC / ECUs
    for (q_handler_id, fwd_target, blocked) in &qnx_forwards {
        let fwd_low = fwd_target.to_ascii_lowercase();
        let mut matched = false;
        for (_svc_id, ara_id, ara_hard) in &ara_service_nodes {
            if fwd_low.contains("ara")
                || fwd_low.contains("someip")
                || fwd_low.contains("zonal")
                || fwd_low.contains("can")
            {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: q_handler_id.clone(),
                        to_id: ara_id.clone(),
                        relation: "qnx_forwards_to_adaptive".into(),
                        protocol: "qnx_ipc".into(),
                        label: format!("Forwards to {fwd_target}"),
                        evidence_score: if *blocked || *ara_hard { 0 } else { 28 },
                        anomalous: !*blocked,
                        blocked_by_hardening: *blocked || *ara_hard,
                    },
                );
                matched = true;
            }
        }
        if !matched {
            for (ecu_name, ecu_id, _) in &ecu_node_ids {
                if fwd_low.contains("hsm")
                    || fwd_low.contains("ecu")
                    || fwd_low.contains("can")
                    || fwd_low.contains(&ecu_name.to_ascii_lowercase())
                {
                    push_unique_edge(
                        &mut edges,
                        &mut edge_seen,
                        VehicleEdge {
                            from_id: q_handler_id.clone(),
                            to_id: ecu_id.clone(),
                            relation: "qnx_forwards_to_ecu".into(),
                            protocol: "qnx_can_bridge".into(),
                            label: format!("Forwards to {fwd_target}"),
                            evidence_score: if *blocked { 0 } else { 28 },
                            anomalous: !*blocked,
                            blocked_by_hardening: *blocked,
                        },
                    );
                }
            }
        }
    }

    // Adaptive AUTOSAR classic gateway edges -> Classic ECUs (never to hardened Dcm handlers!)
    for (ara_method_id, _svc_id, gw_va, blocked) in &adaptive_classic_targets {
        for (ecu_name, ecu_id, _) in &ecu_node_ids {
            push_unique_edge(
                &mut edges,
                &mut edge_seen,
                VehicleEdge {
                    from_id: ara_method_id.clone(),
                    to_id: ecu_id.clone(),
                    relation: "adaptive_to_classic_ecu".into(),
                    protocol: "can_gateway".into(),
                    label: format!("Gateway 0x{gw_va:x} -> {ecu_name}"),
                    evidence_score: if *blocked { 0 } else { 26 },
                    anomalous: !*blocked,
                    blocked_by_hardening: *blocked,
                },
            );
        }
    }

    // Master ECU -> Co-Processor / Inverter / Safety Monitor ECU links
    let master_ecus: Vec<String> = ecu_node_ids
        .iter()
        .filter(|(name, _, is_sink)| {
            let l = name.to_ascii_lowercase();
            !*is_sink
                || l.contains("powertrain")
                || l.contains("master")
                || l.contains("bms")
                || l.contains("chassis")
        })
        .map(|(_, id, _)| id.clone())
        .collect();
    let sink_ecus: Vec<String> = ecu_node_ids
        .iter()
        .filter(|(_, _, is_sink)| *is_sink)
        .map(|(_, id, _)| id.clone())
        .collect();
    for m_id in &master_ecus {
        for s_id in &sink_ecus {
            if m_id != s_id {
                push_unique_edge(
                    &mut edges,
                    &mut edge_seen,
                    VehicleEdge {
                        from_id: m_id.clone(),
                        to_id: s_id.clone(),
                        relation: "ecu_controls_coproc".into(),
                        protocol: "can_fd_inverter".into(),
                        label: "Torque / safety command".into(),
                        evidence_score: 24,
                        anomalous: true,
                        blocked_by_hardening: false,
                    },
                );
            }
        }
    }

    // Also link bus_correlations explicitly if provided
    if let Some(corr) = &input.bus_correlations {
        for sc in &corr.secoc_correlations {
            let st_id = format!("bus:bus:secoc:{}:0x{:x}", sc.bus, sc.id);
            if node_index.contains_key(&st_id) {
                for (ecu_name, _c_id) in &ecu_can_nodes {
                    if let Some((_, ecu_id, _)) =
                        ecu_node_ids.iter().find(|(n, _, _)| n == ecu_name)
                    {
                        push_unique_edge(
                            &mut edges,
                            &mut edge_seen,
                            VehicleEdge {
                                from_id: st_id.clone(),
                                to_id: ecu_id.clone(),
                                relation: "secoc_correlated_ecu".into(),
                                protocol: "secoc".into(),
                                label: format!("SecOC 0x{:X} -> {ecu_name}", sc.id),
                                evidence_score: 22,
                                anomalous: sc.mac_mismatches > 0 || sc.freshness_replays > 0,
                                blocked_by_hardening: false,
                            },
                        );
                    }
                }
            }
        }
    }

    let mut graph = VehicleGraph {
        schema_version: VEHICLE_GRAPH_SCHEMA_VERSION,
        vehicle_name: input.vehicle_name,
        artifacts: input.artifacts,
        nodes,
        edges,
        findings,
        attack_paths: Vec::new(),
        recovered_keys,
        dynamic_proofs,
        summary: VehicleGraphSummary::default(),
    };
    recompute_attack_paths(&mut graph);
    graph
}

pub fn recompute_attack_paths(graph: &mut VehicleGraph) {
    let node_map: BTreeMap<&str, &VehicleNode> =
        graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut adj: BTreeMap<&str, Vec<&VehicleEdge>> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.blocked_by_hardening {
            continue;
        }
        let Some(from_node) = node_map.get(edge.from_id.as_str()) else {
            continue;
        };
        let Some(to_node) = node_map.get(edge.to_id.as_str()) else {
            continue;
        };
        if from_node.hardened || to_node.hardened {
            continue;
        }
        adj.entry(edge.from_id.as_str()).or_default().push(edge);
    }
    for list in adj.values_mut() {
        list.sort_by(|a, b| {
            b.evidence_score
                .cmp(&a.evidence_score)
                .then_with(|| a.to_id.cmp(&b.to_id))
        });
    }

    let mut finding_bonus_by_node: BTreeMap<&str, u32> = BTreeMap::new();
    for f in &graph.findings {
        if let Some(nid) = f.node_id.as_deref() {
            *finding_bonus_by_node.entry(nid).or_insert(0) += severity_bonus(&f.severity);
        }
    }

    let mut ingresses: Vec<&VehicleNode> = graph
        .nodes
        .iter()
        .filter(|n| n.role == VehicleNodeRole::Ingress && !n.hardened)
        .collect();
    ingresses.sort_by(|a, b| a.id.cmp(&b.id));

    let mut best_by_pair: BTreeMap<(String, String), VehicleAttackPath> = BTreeMap::new();

    for ing in ingresses {
        let mut path_nodes: Vec<&str> = vec![ing.id.as_str()];
        let mut visited: BTreeSet<&str> = BTreeSet::from([ing.id.as_str()]);
        let mut path_edges: Vec<&VehicleEdge> = Vec::new();
        dfs_attack_paths(
            ing.id.as_str(),
            ing.id.as_str(),
            &node_map,
            &adj,
            &finding_bonus_by_node,
            &mut visited,
            &mut path_nodes,
            &mut path_edges,
            &mut best_by_pair,
            9,
        );
    }

    let mut ranked: Vec<VehicleAttackPath> = best_by_pair.into_values().collect();
    ranked.sort_by(|a, b| {
        b.dynamically_proven
            .cmp(&a.dynamically_proven)
            .then_with(|| b.domains_crossed.len().cmp(&a.domains_crossed.len()))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked.truncate(64);
    for (idx, p) in ranked.iter_mut().enumerate() {
        p.id = format!("attack_path_{}", idx + 1);
    }
    graph.attack_paths = ranked;

    let domains: BTreeSet<String> = graph.nodes.iter().map(|n| n.domain.clone()).collect();
    graph.summary = VehicleGraphSummary {
        node_count: graph.nodes.len(),
        edge_count: graph.edges.len(),
        attack_path_count: graph.attack_paths.len(),
        dynamically_proven_paths: graph
            .attack_paths
            .iter()
            .filter(|p| p.dynamically_proven)
            .count(),
        finding_count: graph.findings.len(),
        critical_findings: graph
            .findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("critical"))
            .count(),
        high_findings: graph
            .findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("high"))
            .count(),
        hardened_controls_count: graph.nodes.iter().filter(|n| n.hardened).count(),
        domains_present: domains.into_iter().collect(),
        recovered_key_count: graph.recovered_keys.len(),
        ecu_count: graph
            .nodes
            .iter()
            .filter(|n| n.kind == VehicleNodeKind::EcuNode && !n.id.contains(":ipc:"))
            .count(),
    };
}

#[allow(clippy::too_many_arguments)]
fn dfs_attack_paths<'a>(
    ingress_id: &'a str,
    curr_id: &'a str,
    node_map: &BTreeMap<&'a str, &'a VehicleNode>,
    adj: &BTreeMap<&'a str, Vec<&'a VehicleEdge>>,
    finding_bonus_by_node: &BTreeMap<&'a str, u32>,
    visited: &mut BTreeSet<&'a str>,
    path_nodes: &mut Vec<&'a str>,
    path_edges: &mut Vec<&'a VehicleEdge>,
    best_by_pair: &mut BTreeMap<(String, String), VehicleAttackPath>,
    max_depth: usize,
) {
    if !path_edges.is_empty()
        && let Some(curr) = node_map.get(curr_id)
        && curr.role == VehicleNodeRole::Sink
        && !curr.hardened
    {
        let mut domains = Vec::new();
        let mut domain_seen = BTreeSet::new();
        let mut hop_labels = Vec::with_capacity(path_nodes.len());
        let mut score: u32 = 0;
        let mut dynamically_proven = false;
        let mut evidence_tags = BTreeSet::new();

        for &nid in path_nodes.iter() {
            if let Some(n) = node_map.get(nid) {
                if domain_seen.insert(n.domain.clone()) {
                    domains.push(n.domain.clone());
                }
                hop_labels.push(n.label.clone());
                if n.kind == VehicleNodeKind::DynamicProof {
                    dynamically_proven = true;
                    evidence_tags.insert("dynamic_proof".to_owned());
                }
                if let Some(&b) = finding_bonus_by_node.get(nid) {
                    score = score.saturating_add(b);
                }
            }
        }
        for e in path_edges.iter() {
            score = score.saturating_add(e.evidence_score);
            evidence_tags.insert(e.protocol.clone());
        }
        if dynamically_proven {
            score = score.saturating_add(40);
        }
        score = score.saturating_add((domains.len() as u32) * 15);

        let severity = if dynamically_proven || score >= 120 || domains.len() >= 3 {
            "critical"
        } else if score >= 60 {
            "high"
        } else {
            "medium"
        };

        let first_label = hop_labels.first().cloned().unwrap_or_default();
        let last_label = hop_labels.last().cloned().unwrap_or_default();
        let candidate = VehicleAttackPath {
            id: String::new(),
            severity: severity.to_owned(),
            score,
            title: format!("{first_label} -> {last_label}"),
            ingress_id: ingress_id.to_owned(),
            sink_id: curr_id.to_owned(),
            hop_ids: path_nodes.iter().map(|s| (*s).to_owned()).collect(),
            hop_labels,
            domains_crossed: domains,
            evidence_tags: evidence_tags.into_iter().collect(),
            dynamically_proven,
            summary: path_edges
                .iter()
                .map(|e| format!("{}[{}]", e.label, e.protocol))
                .collect::<Vec<_>>()
                .join(" -> "),
        };
        let key = (ingress_id.to_owned(), curr_id.to_owned());
        let replace = best_by_pair
            .get(&key)
            .is_none_or(|prev| candidate.score > prev.score);
        if replace {
            best_by_pair.insert(key, candidate);
        }
    }

    if path_edges.len() >= max_depth {
        return;
    }
    let Some(next_edges) = adj.get(curr_id) else {
        return;
    };
    for &edge in next_edges.iter().take(12) {
        let next = edge.to_id.as_str();
        if !visited.insert(next) {
            continue;
        }
        path_nodes.push(next);
        path_edges.push(edge);
        dfs_attack_paths(
            ingress_id,
            next,
            node_map,
            adj,
            finding_bonus_by_node,
            visited,
            path_nodes,
            path_edges,
            best_by_pair,
            max_depth,
        );
        path_edges.pop();
        path_nodes.pop();
        visited.remove(next);
    }
}

pub fn blast_radius_from(
    graph: &VehicleGraph,
    start_node_id: &str,
    max_depth: usize,
) -> BlastRadiusReport {
    let node_map: BTreeMap<&str, &VehicleNode> =
        graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    if !node_map.contains_key(start_node_id) {
        return BlastRadiusReport {
            start_node_id: start_node_id.to_owned(),
            max_depth,
            ..Default::default()
        };
    }
    let mut visited = BTreeSet::from([start_node_id.to_owned()]);
    let mut queue = VecDeque::from([(start_node_id.to_owned(), 0usize)]);
    let mut blocked = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut sinks = BTreeSet::new();
    let mut dyn_sinks = BTreeSet::new();

    while let Some((curr, depth)) = queue.pop_front() {
        if let Some(node) = node_map.get(curr.as_str()) {
            domains.insert(node.domain.clone());
            if node.role == VehicleNodeRole::Sink {
                sinks.insert(node.id.clone());
                if node.kind == VehicleNodeKind::DynamicProof {
                    dyn_sinks.insert(node.id.clone());
                }
            }
        }
        if depth >= max_depth {
            continue;
        }
        for edge in &graph.edges {
            if edge.from_id != curr {
                continue;
            }
            let target_hardened = node_map
                .get(edge.to_id.as_str())
                .is_some_and(|n| n.hardened);
            if edge.blocked_by_hardening || target_hardened {
                blocked.insert(edge.to_id.clone());
                continue;
            }
            if visited.insert(edge.to_id.clone()) {
                queue.push_back((edge.to_id.clone(), depth + 1));
            }
        }
    }

    BlastRadiusReport {
        start_node_id: start_node_id.to_owned(),
        max_depth,
        reachable_node_ids: visited.into_iter().collect(),
        reachable_domains: domains.into_iter().collect(),
        reachable_sinks: sinks.into_iter().collect(),
        blocked_hardened_nodes: blocked.into_iter().collect(),
        dynamically_proven_sinks: dyn_sinks.into_iter().collect(),
    }
}

pub fn save_vehicle_graph_to_project(path: &Path, graph: &VehicleGraph) -> Result<(), String> {
    let db = ZeusDb::open_or_create(path)?;
    let raw =
        serde_json::to_string(graph).map_err(|e| format!("Serialize vehicle graph failed: {e}"))?;
    db.set_kv(VEHICLE_GRAPH_PROJECT_KEY, Some(&raw))?;
    Ok(())
}

pub fn load_vehicle_graph_from_project(path: &Path) -> Result<VehicleGraph, String> {
    let db = ZeusDb::open(path)?;
    let raw = db.get_kv(VEHICLE_GRAPH_PROJECT_KEY)?.ok_or_else(|| {
        "Project database does not contain a whole-vehicle graph (`vehicle_graph_v1`).".to_owned()
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("Deserialize vehicle graph failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aaos::{AaosBridgeEdge, AaosSecurityFinding, VhalPropertyHandler};
    use crate::ecu::{
        AuditSeverity, AutosarReport, CalibrationReport, DcmSidEntry, DiscoveredMap,
        HsmAuditFinding,
    };
    use crate::qnx::{QnxDevctlCommand, QnxHandlerSlot, QnxMountPoint, QnxSecurityFinding};
    use zeus_firmware::android_images::{
        CowHeaderInfo, VabDeltaAuditReport, VabFileDelta, VabModifiedByteRange,
    };
    use zeus_firmware::automotive::{
        SecOcAuditReport, SecOcStreamSummary, SomeIpSdAnomaly, SomeIpSdReport,
    };

    #[test]
    fn builds_cross_domain_attack_paths_excludes_hardened_and_persists_zeusdb() {
        let aaos = AaosReport {
            source_kind: "super_erofs".into(),
            vab_delta: Some(VabDeltaAuditReport {
                header: CowHeaderInfo {
                    major_version: 3,
                    minor_version: 0,
                    header_size: 48,
                    footer_size: 0,
                    op_size: 16,
                    block_size: 4096,
                    num_ops: 1,
                    cluster_ops: 0,
                    num_merge_ops: 0,
                    compression_algorithm: Some("lz4".into()),
                },
                total_ops: 1,
                copy_ops: 0,
                replace_ops: 1,
                zero_ops: 0,
                xor_ops: 0,
                modified_blocks: vec![1],
                base_sha256: "aa".into(),
                reconstructed_sha256: "bb".into(),
                filesystem_kind: Some("EROFS".into()),
                file_deltas: vec![VabFileDelta {
                    path: "bin/vhal".into(),
                    status: "modified".into(),
                    base_sha256: Some("aa".into()),
                    new_sha256: Some("bb".into()),
                    base_size: Some(256),
                    new_size: Some(256),
                    selinux_before: None,
                    selinux_after: None,
                    is_elf: true,
                    changed_ranges: vec![VabModifiedByteRange {
                        start: 0x10,
                        end: 0x14,
                    }],
                }],
            }),
            handlers: vec![
                VhalPropertyHandler {
                    binary_name: "bin/vhal".into(),
                    property_id: 0x2100_0042,
                    property_name: "TORQUE_OVERRIDE".into(),
                    safety_critical: true,
                    operation: "set".into(),
                    handler_va: 0x400200,
                    discovery_source: "vhal_table".into(),
                    has_caller_auth: false,
                    vab_modified: true,
                    bridges: vec!["someip".into()],
                    target_paths: vec!["0x4201".into()],
                },
                VhalPropertyHandler {
                    binary_name: "bin/vhal".into(),
                    property_id: 0x1160_0207,
                    property_name: "PERF_VEHICLE_SPEED".into(),
                    safety_critical: false,
                    operation: "get".into(),
                    handler_va: 0x400300,
                    discovery_source: "vhal_table".into(),
                    has_caller_auth: true,
                    vab_modified: false,
                    bridges: vec!["vsock".into()],
                    target_paths: vec!["/dev/diag_safe".into()],
                },
            ],
            bridges: vec![
                AaosBridgeEdge {
                    binary_name: "bin/vhal".into(),
                    property_id: 0x2100_0042,
                    property_name: "TORQUE_OVERRIDE".into(),
                    handler_va: 0x400200,
                    bridge_kind: "someip".into(),
                    target: "someip://0x4201".into(),
                },
                AaosBridgeEdge {
                    binary_name: "bin/vhal".into(),
                    property_id: 0x1160_0207,
                    property_name: "PERF_VEHICLE_SPEED".into(),
                    handler_va: 0x400300,
                    bridge_kind: "vsock".into(),
                    target: "/dev/diag_safe".into(),
                },
            ],
            findings: vec![AaosSecurityFinding {
                severity: "critical".into(),
                category: "vab_injected_vhal_bypass".into(),
                binary_name: "bin/vhal".into(),
                property_id: Some(0x2100_0042),
                property_name: Some("TORQUE_OVERRIDE".into()),
                handler_va: Some(0x400200),
                selinux_context: None,
                detail: "VAB bypass".into(),
            }],
            ..Default::default()
        };

        let qnx = QnxReport {
            source_kind: "ifs".into(),
            mounts: vec![
                QnxMountPoint {
                    binary_name: "zonal_gw".into(),
                    mount_path: "/dev/zonal_gw".into(),
                    attach_site_va: 0x401000,
                    attach_kind: "resmgr_attach".into(),
                    io_funcs_va: None,
                    connect_funcs_va: None,
                    handlers: vec![QnxHandlerSlot {
                        slot_name: "io_devctl".into(),
                        slot_index: 5,
                        handler_va: 0x401100,
                    }],
                },
                QnxMountPoint {
                    binary_name: "diag_safe".into(),
                    mount_path: "/dev/diag_safe".into(),
                    attach_site_va: 0x402000,
                    attach_kind: "resmgr_attach".into(),
                    io_funcs_va: None,
                    connect_funcs_va: None,
                    handlers: vec![QnxHandlerSlot {
                        slot_name: "io_devctl".into(),
                        slot_index: 5,
                        handler_va: 0x402100,
                    }],
                },
            ],
            devctl_commands: vec![
                QnxDevctlCommand {
                    binary_name: "zonal_gw".into(),
                    handler_va: 0x401100,
                    mount_path: Some("/dev/zonal_gw".into()),
                    dcmd_code: 0xC004_7701,
                    compare_va: 0x401110,
                    has_client_info_check: false,
                    has_uid_or_ability_check: false,
                    forwards_to: Some("ara::com/0x4201".into()),
                },
                QnxDevctlCommand {
                    binary_name: "diag_safe".into(),
                    handler_va: 0x402100,
                    mount_path: Some("/dev/diag_safe".into()),
                    dcmd_code: 0xC004_1001,
                    compare_va: 0x402110,
                    has_client_info_check: true,
                    has_uid_or_ability_check: true,
                    forwards_to: None,
                },
            ],
            findings: vec![QnxSecurityFinding {
                severity: "critical".into(),
                category: "unchecked_io_devctl".into(),
                binary_name: "zonal_gw".into(),
                mount_path: Some("/dev/zonal_gw".into()),
                handler_va: 0x401100,
                dcmd_codes: vec![0xC004_7701],
                detail: "Missing ConnectClientInfo".into(),
            }],
            ..Default::default()
        };

        let adaptive = AdaptiveAutosarReport {
            binary_name: "zonal_ara".into(),
            architecture: "AArch64".into(),
            decoy_vtables_filtered: 8,
            services: vec![crate::ecu::adaptive::AraComService {
                service_id: 0x4201,
                instance_id: 1,
                role: "skeleton".into(),
                vtable_va: None,
                dispatcher_va: 0x403000,
                manifest_name: Some("TorqueGateway".into()),
                methods: vec![crate::ecu::adaptive::AraComMethodBinding {
                    service_id: 0x4201,
                    instance_id: 1,
                    method_id: 0x0001,
                    kind: "method".into(),
                    handler_va: 0x403100,
                    vtable_va: None,
                    vtable_slot: None,
                    dispatcher_va: 0x403000,
                    has_iam_check: false,
                    forwards_to_classic: Some(0x403200),
                    manifest_name: None,
                    confidence: "high".into(),
                }],
                events: Vec::new(),
                classic_gateway_targets: vec![0x403200],
            }],
            ..Default::default()
        };

        let bus = BusCaptureSummary {
            format: "pcapng".into(),
            canxl_frames_count: 4,
            someip_sd_report: Some(SomeIpSdReport {
                anomalies: vec![SomeIpSdAnomaly {
                    timestamp_s: 1.0,
                    kind: "rogue_offer_service".into(),
                    severity: "critical".into(),
                    service_id: 0x4201,
                    instance_id: 1,
                    src_ip: "10.0.0.99".into(),
                    endpoint: Some("10.0.0.99:30501".into()),
                    detail: "Rogue OfferService".into(),
                }],
                ..Default::default()
            }),
            secoc_audit: Some(SecOcAuditReport {
                streams: vec![SecOcStreamSummary {
                    bus: "canfd".into(),
                    id: 0x210,
                    data_id: Some(0x210),
                    key_source: "firmware:0x8001000".into(),
                    total_frames: 10,
                    valid_frames: 6,
                    mac_mismatches: 2,
                    freshness_replays: 2,
                    freshness_jumps: 0,
                    missing_key_frames: 0,
                    rollovers_handled: 1,
                    min_freshness: Some(0xFFFE),
                    max_freshness: Some(0x10003),
                }],
                ..Default::default()
            }),
            doip_uds_sids: vec![0x22, 0x27, 0x36],
            ..Default::default()
        };

        let ecu_cm7 = VehicleEcuInput {
            name: "chassis_bms_cm7".into(),
            isa: "Thumb2".into(),
            role_hint: Some("bms".into()),
            binary_path: "cm7.elf".into(),
            sha256: "1111".into(),
            size_bytes: 4096,
            triage: Some(EcuTriageReport {
                architecture: "ARM".into(),
                format: "ELF".into(),
                section_count: 2,
                function_count: 4,
                sda: Default::default(),
                calibration: CalibrationReport {
                    maps: vec![DiscoveredMap {
                        address: 0x0800_4000,
                        name: "TorqueLimitMap".into(),
                        kind: "2d_map".into(),
                        nx: 4,
                        ny: 4,
                        nz: 1,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                autosar: AutosarReport {
                    dcm_sids: vec![
                        DcmSidEntry {
                            table_va: 0x0800_2000,
                            sid: 0x36,
                            service_name: "TransferData".into(),
                            session_mask: 2,
                            sec_mask: 0,
                            handler_va: 0x0800_0400,
                            arxml_name: None,
                        },
                        DcmSidEntry {
                            table_va: 0x0800_2000,
                            sid: 0x22,
                            service_name: "ReadDataByIdentifier".into(),
                            session_mask: 1,
                            sec_mask: 0,
                            handler_va: 0x0800_0500,
                            arxml_name: None,
                        },
                    ],
                    ..Default::default()
                },
                security: Default::default(),
                mpu_regions: Vec::new(),
            }),
            recovered_keys: vec![RecoveredSecOcKey {
                va: 0x0800_1000,
                key_hex: "00112233445566778899aabbccddeeff".into(),
                entropy: 4.0,
                referenced_by: Vec::new(),
                evidence: "rodata".into(),
            }],
            hsm: Some(HsmAuditReport {
                findings: vec![HsmAuditFinding {
                    id: "weak_27".into(),
                    severity: AuditSeverity::Critical,
                    core: "chassis_bms_cm7".into(),
                    category: "weak_prng".into(),
                    title: "Weak 0x27 seed".into(),
                    detail: "Predictable seed".into(),
                    function_va: Some(0x0800_0600),
                    instruction_va: None,
                    evidence: Vec::new(),
                }],
                ..Default::default()
            }),
            dynamic_proofs: vec![DynamicProofRecord {
                ecu_name: "chassis_bms_cm7".into(),
                kind: "uds_fuzz".into(),
                entry_va: Some(0x0800_0400),
                unique_crashes: 2,
                fault_kinds: vec!["OutOfBoundsRamWrite".into()],
                c11_bit_exact: true,
                summary: "UDS 0x36 stack overflow".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let graph = build_vehicle_graph(VehicleGraphInput {
            vehicle_name: "Operation Blackbox EV".into(),
            aaos: Some(aaos),
            qnx: Some(qnx),
            adaptive: Some(adaptive),
            bus_capture: Some(bus),
            ecus: vec![ecu_cm7],
            ..Default::default()
        });

        assert!(graph.summary.attack_path_count >= 1);
        assert!(graph.summary.dynamically_proven_paths >= 1);
        // Zero false-positive paths through hardened controls!
        for path in &graph.attack_paths {
            assert!(
                !path.hop_ids.iter().any(|h| h.contains("diag_safe")
                    || h.contains("PERF_VEHICLE_SPEED")
                    || h.contains("dcm:0x22")),
                "Hardened node leaked into attack path: {:?}",
                path
            );
        }
        let br = blast_radius_from(&graph, "aaos:vab:bin/vhal", 8);
        assert!(br.reachable_domains.contains(&"dynamic_proof".to_owned()));
        assert!(
            !br.reachable_node_ids
                .iter()
                .any(|id| id.contains("diag_safe"))
        );

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let db_path = tmp.path().with_extension("zeusdb");
        save_vehicle_graph_to_project(&db_path, &graph).unwrap();
        let loaded = load_vehicle_graph_from_project(&db_path).unwrap();
        assert_eq!(loaded, graph);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn corrupt_zeusdb_returns_err_without_panic() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"not-a-valid-redb").unwrap();
        assert!(load_vehicle_graph_from_project(tmp.path()).is_err());
    }
}
