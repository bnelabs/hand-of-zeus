#![forbid(unsafe_code)]

use crate::aaos::AaosReport;
use crate::ecu::{AdaptiveAutosarReport, BusFirmwareCorrelationReport};
use crate::qnx::QnxReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use zeus_core::db::ZeusDb;
use zeus_firmware::automotive::{
    BusCapture, E2eAuditReport, FlexRayScheduleReport, SecOcAuditReport, SomeIpSdReport,
    TlsSessionSummary,
};

const SDV_PROJECT_KEY: &str = "sdv_graph_v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdvNode {
    pub id: String,
    pub domain: String,
    pub kind: String,
    pub label: String,
    pub binary: Option<String>,
    pub va: Option<u64>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdvEdge {
    pub from_id: String,
    pub to_id: String,
    pub protocol: String,
    pub label: String,
    pub anomalous: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdvAttackChain {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub hops: Vec<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdvFinding {
    pub domain: String,
    pub severity: String,
    pub category: String,
    pub binary: String,
    pub va: Option<u64>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdvSummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub attack_chain_count: usize,
    pub finding_count: usize,
    pub critical_findings: usize,
    pub domains_present: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusSecurityGraphSummary {
    pub capture_format: String,
    pub tls_sessions: Vec<TlsSessionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub someip_sd_report: Option<SomeIpSdReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flexray_schedule: Option<FlexRayScheduleReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secoc_audit: Option<SecOcAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_audit: Option<E2eAuditReport>,
    pub canxl_frames_count: usize,
    pub flexray_frames_count: usize,
    pub correlations: BusFirmwareCorrelationReport,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SdvGraphReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qnx: Option<QnxReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaos: Option<AaosReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<AdaptiveAutosarReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus_security: Option<BusSecurityGraphSummary>,
    pub nodes: Vec<SdvNode>,
    pub edges: Vec<SdvEdge>,
    pub attack_chains: Vec<SdvAttackChain>,
    pub findings: Vec<SdvFinding>,
    pub summary: SdvSummary,
}

/// Stitch QNX Neutrino, AAOS (`EROFS` + `VAB` + `VHAL`), Adaptive AUTOSAR (`ara::*`), and
/// Classic ECU gateway targets into one unified cross-domain SDV graph & attack-chain report.
pub fn build_sdv_graph(
    qnx: Option<QnxReport>,
    aaos: Option<AaosReport>,
    adaptive: Option<AdaptiveAutosarReport>,
) -> SdvGraphReport {
    build_sdv_graph_with_bus(qnx, aaos, adaptive, None, None)
}

/// Stitch QNX, AAOS, Adaptive AUTOSAR, and bus security (`TLS DoIP`, `SOME/IP-SD`, `CAN XL`,
/// `FlexRay`, `SecOC`, `E2E`) + Classic ECU firmware correlations into one `.zeusdb` SDV graph.
pub fn build_sdv_graph_with_bus(
    qnx: Option<QnxReport>,
    aaos: Option<AaosReport>,
    adaptive: Option<AdaptiveAutosarReport>,
    capture: Option<&BusCapture>,
    bus_correlations: Option<BusFirmwareCorrelationReport>,
) -> SdvGraphReport {
    let mut nodes: Vec<SdvNode> = Vec::new();
    let mut edges: Vec<SdvEdge> = Vec::new();
    let mut attack_chains: Vec<SdvAttackChain> = Vec::new();
    let mut findings: Vec<SdvFinding> = Vec::new();
    let mut domains_present = Vec::new();

    // 1. AAOS nodes, VAB deltas, VHAL handlers, and bridges
    let mut aaos_bridge_nodes: Vec<(String, String, String, bool)> = Vec::new(); // (node_id, bridge_kind, target, anomalous)
    if let Some(a) = &aaos {
        domains_present.push("aaos".to_owned());
        if let Some(delta) = &a.vab_delta {
            for fd in &delta.file_deltas {
                let delta_id = format!("aaos:vab:{}", fd.path);
                nodes.push(SdvNode {
                    id: delta_id.clone(),
                    domain: "aaos".into(),
                    kind: "vab_cow_delta".into(),
                    label: format!("VAB COW {} ({})", fd.path, fd.status),
                    binary: Some(fd.path.clone()),
                    va: None,
                    metadata: BTreeMap::from([
                        ("status".into(), fd.status.clone()),
                        ("ranges".into(), fd.changed_ranges.len().to_string()),
                    ]),
                });
                for h in a
                    .handlers
                    .iter()
                    .filter(|h| h.binary_name == fd.path && h.vab_modified)
                {
                    let h_id = format!("aaos:vhal:{}:0x{:x}", h.property_name, h.handler_va);
                    edges.push(SdvEdge {
                        from_id: delta_id.clone(),
                        to_id: h_id,
                        protocol: "vab_cow_delta".into(),
                        label: format!("VAB snapshot patches {}", h.property_name),
                        anomalous: !h.has_caller_auth,
                    });
                }
            }
        }
        for h in &a.handlers {
            let h_id = format!("aaos:vhal:{}:0x{:x}", h.property_name, h.handler_va);
            nodes.push(SdvNode {
                id: h_id.clone(),
                domain: "aaos".into(),
                kind: "vhal_handler".into(),
                label: format!(
                    "VHAL {}::{} @ 0x{:x}",
                    h.property_name, h.operation, h.handler_va
                ),
                binary: Some(h.binary_name.clone()),
                va: Some(h.handler_va),
                metadata: BTreeMap::from([
                    ("property_id".into(), format!("0x{:08X}", h.property_id)),
                    ("has_caller_auth".into(), h.has_caller_auth.to_string()),
                    ("vab_modified".into(), h.vab_modified.to_string()),
                ]),
            });
            for b in a
                .bridges
                .iter()
                .filter(|b| b.handler_va == h.handler_va && b.property_id == h.property_id)
            {
                aaos_bridge_nodes.push((
                    h_id.clone(),
                    b.bridge_kind.clone(),
                    b.target.clone(),
                    !h.has_caller_auth || h.vab_modified,
                ));
            }
        }
        for f in &a.findings {
            findings.push(SdvFinding {
                domain: "aaos".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                binary: f.binary_name.clone(),
                va: f.handler_va,
                detail: f.detail.clone(),
            });
        }
    }

    // 2. QNX nodes: mounts, io_devctl handlers, MsgSend IPC, /pps endpoints
    let mut qnx_mount_nodes: BTreeMap<String, String> = BTreeMap::new();
    if let Some(q) = &qnx {
        domains_present.push("qnx".to_owned());
        for m in &q.mounts {
            let m_id = format!("qnx:mount:{}", m.mount_path);
            qnx_mount_nodes.insert(m.mount_path.clone(), m_id.clone());
            nodes.push(SdvNode {
                id: m_id.clone(),
                domain: "qnx".into(),
                kind: "resmgr_mount".into(),
                label: format!("{} ({})", m.mount_path, m.binary_name),
                binary: Some(m.binary_name.clone()),
                va: Some(m.attach_site_va),
                metadata: BTreeMap::from([("attach_kind".into(), m.attach_kind.clone())]),
            });
            for slot in &m.handlers {
                let s_id = format!("qnx:handler:{}:0x{:x}", slot.slot_name, slot.handler_va);
                nodes.push(SdvNode {
                    id: s_id.clone(),
                    domain: "qnx".into(),
                    kind: "qnx_handler".into(),
                    label: format!("{} @ 0x{:x}", slot.slot_name, slot.handler_va),
                    binary: Some(m.binary_name.clone()),
                    va: Some(slot.handler_va),
                    metadata: BTreeMap::new(),
                });
                edges.push(SdvEdge {
                    from_id: m_id.clone(),
                    to_id: s_id,
                    protocol: "qnx_devctl".into(),
                    label: slot.slot_name.clone(),
                    anomalous: false,
                });
            }
        }
        for pps in &q.pps_endpoints {
            let p_id = format!("qnx:pps:{}", pps.pps_path);
            if !nodes.iter().any(|n| n.id == p_id) {
                nodes.push(SdvNode {
                    id: p_id.clone(),
                    domain: "qnx".into(),
                    kind: "pps_object".into(),
                    label: format!("PPS {} ({})", pps.pps_path, pps.role),
                    binary: Some(pps.binary_name.clone()),
                    va: Some(pps.ref_va),
                    metadata: BTreeMap::from([("role".into(), pps.role.clone())]),
                });
            }
        }
        for e in &q.ipc_edges {
            if let Some(target) = &e.target_path {
                let to_id = qnx_mount_nodes
                    .get(target)
                    .cloned()
                    .unwrap_or_else(|| format!("qnx:target:{target}"));
                if !nodes.iter().any(|n| n.id == to_id) {
                    nodes.push(SdvNode {
                        id: to_id.clone(),
                        domain: "qnx".into(),
                        kind: "qnx_endpoint".into(),
                        label: target.clone(),
                        binary: e.target_binary.clone(),
                        va: e.target_va,
                        metadata: BTreeMap::new(),
                    });
                }
                let from_id = q
                    .mounts
                    .iter()
                    .find(|m| m.binary_name == e.source_binary)
                    .map(|m| format!("qnx:mount:{}", m.mount_path))
                    .unwrap_or_else(|| format!("qnx:bin:{}", e.source_binary));
                edges.push(SdvEdge {
                    from_id,
                    to_id,
                    protocol: if e.kind.starts_with("pps") {
                        "pps".into()
                    } else {
                        "qnx_ipc".into()
                    },
                    label: e.kind.clone(),
                    anomalous: false,
                });
            }
        }
        for f in &q.findings {
            findings.push(SdvFinding {
                domain: "qnx".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                binary: f.binary_name.clone(),
                va: Some(f.handler_va),
                detail: f.detail.clone(),
            });
        }
    }

    // 3. Adaptive AUTOSAR + Classic ECU gateway nodes
    if let Some(ad) = &adaptive {
        domains_present.push("adaptive_autosar".to_owned());
        for svc in &ad.services {
            let svc_id = format!("ara:svc:0x{:04X}:{}", svc.service_id, svc.instance_id);
            nodes.push(SdvNode {
                id: svc_id.clone(),
                domain: "adaptive_autosar".into(),
                kind: "ara_com_service".into(),
                label: svc.manifest_name.clone().unwrap_or_else(|| {
                    format!("SOME/IP 0x{:04X}:{}", svc.service_id, svc.instance_id)
                }),
                binary: Some(ad.binary_name.clone()),
                va: Some(svc.dispatcher_va),
                metadata: BTreeMap::new(),
            });
            for m in svc.methods.iter().chain(svc.events.iter()) {
                let m_id = format!("ara:method:0x{:04X}:0x{:04X}", svc.service_id, m.method_id);
                nodes.push(SdvNode {
                    id: m_id.clone(),
                    domain: "adaptive_autosar".into(),
                    kind: "ara_com_handler".into(),
                    label: format!(
                        "0x{:04X}:0x{:04X} @ 0x{:x}",
                        svc.service_id, m.method_id, m.handler_va
                    ),
                    binary: Some(ad.binary_name.clone()),
                    va: Some(m.handler_va),
                    metadata: BTreeMap::from([(
                        "has_iam_check".into(),
                        m.has_iam_check.to_string(),
                    )]),
                });
                edges.push(SdvEdge {
                    from_id: svc_id.clone(),
                    to_id: m_id.clone(),
                    protocol: "someip".into(),
                    label: m.kind.clone(),
                    anomalous: !m.has_iam_check,
                });
                if let Some(gw_va) = m.forwards_to_classic {
                    let gw_id = format!("classic:gw:0x{:x}", gw_va);
                    if !nodes.iter().any(|n| n.id == gw_id) {
                        nodes.push(SdvNode {
                            id: gw_id.clone(),
                            domain: "classic_ecu".into(),
                            kind: "classic_gateway".into(),
                            label: format!("Classic ECU Gateway @ 0x{gw_va:x}"),
                            binary: Some(ad.binary_name.clone()),
                            va: Some(gw_va),
                            metadata: BTreeMap::new(),
                        });
                    }
                    edges.push(SdvEdge {
                        from_id: m_id,
                        to_id: gw_id,
                        protocol: "can_gateway".into(),
                        label: "forwards_to_classic".into(),
                        anomalous: !m.has_iam_check,
                    });
                }
            }
        }
        for f in &ad.iam_findings {
            findings.push(SdvFinding {
                domain: "adaptive_autosar".into(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                binary: ad.binary_name.clone(),
                va: f.handler_va,
                detail: f.detail.clone(),
            });
        }
    }

    // 4. Cross-domain stitching: AAOS VHAL bridges -> QNX mounts / Adaptive SOME/IP services
    for (vhal_node_id, bkind, target, anomalous) in &aaos_bridge_nodes {
        let mut matched_to = None;
        for (mpath, q_id) in &qnx_mount_nodes {
            if target.contains(mpath.as_str()) || bkind == "qnx_gateway" || bkind == "vsock" {
                matched_to = Some(q_id.clone());
                break;
            }
        }
        if matched_to.is_none() && bkind == "someip" {
            matched_to = nodes
                .iter()
                .find(|n| n.domain == "adaptive_autosar" && n.kind == "ara_com_service")
                .map(|n| n.id.clone());
        }
        if let Some(to_id) = matched_to {
            edges.push(SdvEdge {
                from_id: vhal_node_id.clone(),
                to_id,
                protocol: bkind.clone(),
                label: format!("AAOS -> {target}"),
                anomalous: *anomalous,
            });
        }
    }

    // 5. Synthesize ranked end-to-end attack chains
    if let (Some(a), Some(q)) = (&aaos, &qnx) {
        let vab_bypass = a.findings.iter().find(|f| {
            f.category == "vab_injected_vhal_bypass" || f.category == "vhal_missing_caller_auth"
        });
        let qnx_bypass = q.findings.iter().find(|f| {
            f.category == "privileged_devctl_bridge" || f.category == "unchecked_io_devctl"
        });
        if let (Some(vb), Some(qb)) = (vab_bypass, qnx_bypass) {
            let mut hops = Vec::new();
            if a.vab_delta.is_some() {
                hops.push(format!("VAB COW Snapshot ({})", vb.binary_name));
            }
            hops.push(format!(
                "AAOS VHAL {} @ 0x{:x}",
                vb.property_name.as_deref().unwrap_or("property"),
                vb.handler_va.unwrap_or(0)
            ));
            hops.push("vsock / SOME/IP Hypervisor Bridge".into());
            hops.push(format!(
                "QNX {} io_devctl @ 0x{:x}",
                qb.mount_path.as_deref().unwrap_or(&qb.binary_name),
                qb.handler_va
            ));
            if let Some(fwd) = q
                .devctl_commands
                .iter()
                .find(|d| d.handler_va == qb.handler_va)
                .and_then(|d| d.forwards_to.clone())
            {
                hops.push(format!("Privileged Target ({fwd})"));
            }
            attack_chains.push(SdvAttackChain {
                id: "chain_aaos_vab_to_qnx_hsm".into(),
                severity: "critical".into(),
                title:
                    "AAOS VAB-Injected VHAL Bypass -> QNX Resource Manager -> Privileged Gateway"
                        .into(),
                hops,
                summary: format!("{} -> {}", vb.detail, qb.detail),
            });
        }
    }
    if let Some(ad) = &adaptive {
        for corr in &ad.pcap_correlations {
            if corr.anomalous && corr.classic_gateway_va.is_some() {
                attack_chains.push(SdvAttackChain {
                    id: format!("chain_someip_0x{:04x}_0x{:04x}", corr.service_id, corr.method_id),
                    severity: "critical".into(),
                    title: format!(
                        "Anomalous SOME/IP Request (client 0x{:04X}) -> Stripped Skeleton 0x{:x} -> Classic ECU Gateway 0x{:x}",
                        corr.client_id,
                        corr.handler_va.unwrap_or(0),
                        corr.classic_gateway_va.unwrap_or(0)
                    ),
                    hops: vec![
                        format!("PCAPNG SOME/IP 0x{:04X}:0x{:04X}", corr.service_id, corr.method_id),
                        format!("Adaptive Skeleton @ 0x{:x}", corr.handler_va.unwrap_or(0)),
                        format!("Classic ECU Gateway @ 0x{:x}", corr.classic_gateway_va.unwrap_or(0)),
                    ],
                    summary: corr.anomaly_reason.clone().unwrap_or_default(),
                });
            }
        }
    }

    let bus_security = if let Some(cap) = capture {
        domains_present.push("bus_security".to_owned());
        let corr = bus_correlations.unwrap_or_default();

        for sess in &cap.tls_sessions {
            let tid = format!("bus:tls:{}", sess.session_id);
            nodes.push(SdvNode {
                id: tid.clone(),
                domain: "bus_security".into(),
                kind: "tls_session".into(),
                label: format!(
                    "{} ({}) {}:{} -> {}:{}",
                    sess.tls_version,
                    sess.cipher_suite_name,
                    sess.src_ip,
                    sess.src_port,
                    sess.dst_ip,
                    sess.dst_port
                ),
                binary: None,
                va: None,
                metadata: BTreeMap::from([
                    ("protocols".into(), sess.recovered_protocols.join(",")),
                    ("bytes".into(), sess.decrypted_bytes.to_string()),
                ]),
            });
        }
        for td in &corr.tls_doip_correlations {
            if let Some(sid) = td.uds_sid {
                let is_priv = matches!(sid, 0x23 | 0x2E | 0x31 | 0x34 | 0x36 | 0x3D);
                let tid = format!("bus:tls:{}", td.session_id);
                let gw_id = format!("gateway:doip:0x{:x}", td.gateway_handler_va.unwrap_or(0));
                if td.gateway_handler_va.is_some() {
                    nodes.push(SdvNode {
                        id: gw_id.clone(),
                        domain: "adaptive_autosar".into(),
                        kind: "gateway_doip_router".into(),
                        label: format!(
                            "Gateway DoIP Router @ 0x{:x}",
                            td.gateway_handler_va.unwrap_or(0)
                        ),
                        binary: Some("gateway".into()),
                        va: td.gateway_handler_va,
                        metadata: BTreeMap::new(),
                    });
                    edges.push(SdvEdge {
                        from_id: tid.clone(),
                        to_id: gw_id.clone(),
                        protocol: "doip_tls".into(),
                        label: format!("TLS DoIP UDS 0x{sid:02X}"),
                        anomalous: is_priv,
                    });
                }
                if let Some(ecu_va) = td.ecu_dcm_handler_va {
                    let ecu_id = format!("ecu:dcm:0x{ecu_va:x}");
                    nodes.push(SdvNode {
                        id: ecu_id.clone(),
                        domain: "classic_ecu".into(),
                        kind: "ecu_dcm_handler".into(),
                        label: format!("ECU Dcm UDS 0x{sid:02X} @ 0x{ecu_va:x}"),
                        binary: Some("ecu".into()),
                        va: Some(ecu_va),
                        metadata: BTreeMap::new(),
                    });
                    edges.push(SdvEdge {
                        from_id: if td.gateway_handler_va.is_some() {
                            gw_id
                        } else {
                            tid
                        },
                        to_id: ecu_id,
                        protocol: "uds".into(),
                        label: format!("UDS 0x{sid:02X}"),
                        anomalous: is_priv,
                    });
                    if is_priv {
                        findings.push(SdvFinding {
                            domain: "bus_security".into(),
                            severity: "critical".into(),
                            category: "tls_doip_privileged_uds".into(),
                            binary: "ecu".into(),
                            va: Some(ecu_va),
                            detail: format!(
                                "Decrypted {} DoIP session #{} issued privileged UDS 0x{sid:02X} targeting ECU handler 0x{ecu_va:x}",
                                td.tls_version, td.session_id
                            ),
                        });
                        attack_chains.push(SdvAttackChain {
                            id: format!("chain_tls_doip_uds_0x{sid:02x}_{}", td.session_id),
                            severity: "critical".into(),
                            title: format!(
                                "Encrypted {} DoIP -> Gateway Router -> ECU Privileged UDS 0x{sid:02X}",
                                td.tls_version
                            ),
                            hops: vec![
                                format!("{} Session #{} ({}:{})", td.tls_version, td.session_id, td.src_ip, td.dst_port),
                                format!("Gateway DoIP Handler @ 0x{:x}", td.gateway_handler_va.unwrap_or(0)),
                                format!("Stripped ECU Dcm 0x{sid:02X} @ 0x{ecu_va:x}"),
                            ],
                            summary: format!("Decrypted DoIP UDS 0x{sid:02X} routed to stripped ECU handler 0x{ecu_va:x}"),
                        });
                    }
                }
            }
        }
        if let Some(sd) = &cap.someip_sd_report {
            for anom in &sd.anomalies {
                findings.push(SdvFinding {
                    domain: "bus_security".into(),
                    severity: anom.severity.clone(),
                    category: anom.kind.clone(),
                    binary: "pcapng".into(),
                    va: None,
                    detail: anom.detail.clone(),
                });
                if anom.kind == "rogue_offer_service" {
                    let r_id = format!("bus:sd_rogue:0x{:04x}:{}", anom.service_id, anom.src_ip);
                    nodes.push(SdvNode {
                        id: r_id.clone(),
                        domain: "bus_security".into(),
                        kind: "someip_sd_rogue_offer".into(),
                        label: format!(
                            "Rogue SOME/IP-SD Offer 0x{:04X} from {}",
                            anom.service_id, anom.src_ip
                        ),
                        binary: None,
                        va: None,
                        metadata: BTreeMap::new(),
                    });
                    if let Some(gw_va) = corr
                        .someip_sd_correlations
                        .iter()
                        .find(|c| c.service_id == anom.service_id && c.gateway_handler_va.is_some())
                        .and_then(|c| c.gateway_handler_va)
                    {
                        let gw_node = format!("adaptive:svc:0x{:04x}:0x{gw_va:x}", anom.service_id);
                        edges.push(SdvEdge {
                            from_id: r_id,
                            to_id: gw_node,
                            protocol: "someip_sd".into(),
                            label: "Rogue OfferService collision".into(),
                            anomalous: true,
                        });
                        attack_chains.push(SdvAttackChain {
                            id: format!("chain_sd_rogue_0x{:04x}", anom.service_id),
                            severity: "critical".into(),
                            title: format!("Rogue SOME/IP-SD OfferService 0x{:04X} Hijack -> Gateway Skeleton 0x{gw_va:x}", anom.service_id),
                            hops: vec![
                                format!("Attacker {} SOME/IP-SD OfferService 0x{:04X}", anom.src_ip, anom.service_id),
                                format!("Gateway ara::com Handler @ 0x{gw_va:x}"),
                            ],
                            summary: anom.detail.clone(),
                        });
                    }
                }
            }
        }
        if let Some(secoc) = &cap.secoc_audit {
            for sc in &corr.secoc_correlations {
                let s_id = format!("bus:secoc:{}:0x{:x}", sc.bus, sc.id);
                nodes.push(SdvNode {
                    id: s_id.clone(),
                    domain: "bus_security".into(),
                    kind: "secoc_stream".into(),
                    label: format!(
                        "SecOC {} 0x{:X} ({} valid, {} forged, {} replay)",
                        sc.bus, sc.id, sc.valid_frames, sc.mac_mismatches, sc.freshness_replays
                    ),
                    binary: None,
                    va: sc.recovered_key_va,
                    metadata: BTreeMap::from([("key_source".into(), sc.key_source.clone())]),
                });
                if let Some(ecu_va) = sc.ecu_canif_or_secoc_va {
                    let ecu_id = format!("ecu:secoc:0x{ecu_va:x}");
                    nodes.push(SdvNode {
                        id: ecu_id.clone(),
                        domain: "classic_ecu".into(),
                        kind: "ecu_secoc_handler".into(),
                        label: format!("ECU CanIf/SecOC @ 0x{ecu_va:x}"),
                        binary: Some("ecu".into()),
                        va: Some(ecu_va),
                        metadata: BTreeMap::new(),
                    });
                    edges.push(SdvEdge {
                        from_id: s_id,
                        to_id: ecu_id,
                        protocol: "secoc_aes_cmac".into(),
                        label: format!("SecOC ({})", sc.key_source),
                        anomalous: sc.mac_mismatches > 0 || sc.freshness_replays > 0,
                    });
                }
                if sc.mac_mismatches > 0 || sc.freshness_replays > 0 {
                    findings.push(SdvFinding {
                        domain: "bus_security".into(),
                        severity: "critical".into(),
                        category: "secoc_authentication_attack".into(),
                        binary: "ecu".into(),
                        va: sc.ecu_canif_or_secoc_va.or(sc.recovered_key_va),
                        detail: format!(
                            "SecOC attack on {} 0x{:X}: {} MAC mismatches, {} freshness replays (key={})",
                            sc.bus, sc.id, sc.mac_mismatches, sc.freshness_replays, sc.key_source
                        ),
                    });
                }
            }
            if secoc.mac_mismatches > 0 || secoc.freshness_replays > 0 {
                attack_chains.push(SdvAttackChain {
                    id: "chain_secoc_spoof_replay".into(),
                    severity: "critical".into(),
                    title: "CAN-FD SecOC Forgery & Replay Verified Against Stripped ECU Key".into(),
                    hops: vec![
                        format!(
                            "CAN-FD Capture ({} forged MACs, {} replays)",
                            secoc.mac_mismatches, secoc.freshness_replays
                        ),
                        format!(
                            "Stripped ECU .rodata AES-128 Key @ 0x{:x}",
                            corr.secoc_correlations
                                .first()
                                .and_then(|c| c.recovered_key_va)
                                .unwrap_or(0)
                        ),
                        format!(
                            "ECU CanIf/SecOC Handler @ 0x{:x}",
                            corr.secoc_correlations
                                .first()
                                .and_then(|c| c.ecu_canif_or_secoc_va)
                                .unwrap_or(0)
                        ),
                    ],
                    summary: format!(
                        "{} valid frames across rollover, {} forged MACs, {} replays",
                        secoc.valid_frames, secoc.mac_mismatches, secoc.freshness_replays
                    ),
                });
            }
        }

        Some(BusSecurityGraphSummary {
            capture_format: cap.format.clone(),
            tls_sessions: cap.tls_sessions.clone(),
            someip_sd_report: cap.someip_sd_report.clone(),
            flexray_schedule: cap.flexray_schedule.clone(),
            secoc_audit: cap.secoc_audit.clone(),
            e2e_audit: cap.e2e_audit.clone(),
            canxl_frames_count: cap.canxl_frames.len(),
            flexray_frames_count: cap.flexray_frames.len(),
            correlations: corr,
        })
    } else {
        None
    };

    let critical_findings = findings.iter().filter(|f| f.severity == "critical").count();
    let summary = SdvSummary {
        node_count: nodes.len(),
        edge_count: edges.len(),
        attack_chain_count: attack_chains.len(),
        finding_count: findings.len(),
        critical_findings,
        domains_present,
    };

    SdvGraphReport {
        qnx,
        aaos,
        adaptive,
        bus_security,
        nodes,
        edges,
        attack_chains,
        findings,
        summary,
    }
}

/// Persist a unified `SdvGraphReport` inside a `.zeusdb` project database.
pub fn save_sdv_graph_to_project(path: &Path, report: &SdvGraphReport) -> Result<(), String> {
    let db = ZeusDb::open_or_create(path)?;
    let json =
        serde_json::to_string(report).map_err(|e| format!("Serialize SDV graph failed: {e}"))?;
    db.set_kv(SDV_PROJECT_KEY, Some(&json))
}

/// Load a unified `SdvGraphReport` from an existing `.zeusdb` project database.
pub fn load_sdv_graph_from_project(path: &Path) -> Result<SdvGraphReport, String> {
    let db = ZeusDb::open(path)?;
    let raw = db.get_kv(SDV_PROJECT_KEY)?.ok_or_else(|| {
        "Project database does not contain an SDV graph (`sdv_graph_v1`).".to_string()
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("Deserialize SDV graph failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aaos::{AaosBridgeEdge, AaosSecurityFinding, VhalPropertyHandler};
    use crate::qnx::{QnxDevctlCommand, QnxHandlerSlot, QnxMountPoint, QnxSecurityFinding};
    use zeus_firmware::android_images::{
        CowHeaderInfo, VabDeltaAuditReport, VabFileDelta, VabModifiedByteRange,
    };

    #[test]
    fn stitches_cross_domain_sdv_attack_chain_and_persists_zeusdb() {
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
                modified_blocks: vec![2],
                base_sha256: "a".into(),
                reconstructed_sha256: "b".into(),
                filesystem_kind: Some("EROFS".into()),
                file_deltas: vec![VabFileDelta {
                    path: "bin/vhal".into(),
                    status: "modified".into(),
                    base_sha256: Some("a".into()),
                    new_sha256: Some("b".into()),
                    base_size: Some(256),
                    new_size: Some(256),
                    selinux_before: None,
                    selinux_after: None,
                    is_elf: true,
                    changed_ranges: vec![VabModifiedByteRange {
                        start: 0x40,
                        end: 0x48,
                    }],
                }],
            }),
            handlers: vec![VhalPropertyHandler {
                binary_name: "bin/vhal".into(),
                property_id: 0x1620_0B02,
                property_name: "DOOR_LOCK".into(),
                safety_critical: true,
                operation: "set".into(),
                handler_va: 0x400140,
                discovery_source: "vhal_table_24B".into(),
                has_caller_auth: false,
                vab_modified: true,
                bridges: vec!["vsock".into()],
                target_paths: vec!["/dev/veh_gateway".into()],
            }],
            bridges: vec![AaosBridgeEdge {
                binary_name: "bin/vhal".into(),
                property_id: 0x1620_0B02,
                property_name: "DOOR_LOCK".into(),
                handler_va: 0x400140,
                bridge_kind: "vsock".into(),
                target: "/dev/veh_gateway".into(),
            }],
            findings: vec![AaosSecurityFinding {
                severity: "critical".into(),
                category: "vab_injected_vhal_bypass".into(),
                binary_name: "bin/vhal".into(),
                property_id: Some(0x1620_0B02),
                property_name: Some("DOOR_LOCK".into()),
                handler_va: Some(0x400140),
                selinux_context: None,
                detail: "VAB bypass".into(),
            }],
            ..Default::default()
        };

        let qnx = QnxReport {
            source_kind: "ifs".into(),
            mounts: vec![QnxMountPoint {
                binary_name: "bin/veh_gateway".into(),
                mount_path: "/dev/veh_gateway".into(),
                attach_site_va: 0x400010,
                attach_kind: "resmgr_attach".into(),
                io_funcs_va: Some(0x410060),
                connect_funcs_va: None,
                handlers: vec![QnxHandlerSlot {
                    slot_name: "io_devctl".into(),
                    slot_index: 5,
                    handler_va: 0x400100,
                }],
            }],
            devctl_commands: vec![QnxDevctlCommand {
                binary_name: "bin/veh_gateway".into(),
                handler_va: 0x400100,
                mount_path: Some("/dev/veh_gateway".into()),
                dcmd_code: 0xC004_5601,
                compare_va: 0x400108,
                has_client_info_check: false,
                has_uid_or_ability_check: false,
                forwards_to: Some("/dev/hsm_gate".into()),
            }],
            findings: vec![QnxSecurityFinding {
                severity: "critical".into(),
                category: "privileged_devctl_bridge".into(),
                binary_name: "bin/veh_gateway".into(),
                mount_path: Some("/dev/veh_gateway".into()),
                handler_va: 0x400100,
                dcmd_codes: vec![0xC004_5601],
                detail: "Unchecked devctl bridge".into(),
            }],
            ..Default::default()
        };

        let graph = build_sdv_graph(Some(qnx), Some(aaos), None);
        assert_eq!(graph.attack_chains.len(), 1);
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.protocol == "vsock" && e.anomalous)
        );

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let db_path = tmp.path().with_extension("zeusdb");
        save_sdv_graph_to_project(&db_path, &graph).unwrap();
        let loaded = load_sdv_graph_from_project(&db_path).unwrap();
        assert_eq!(loaded.summary.attack_chain_count, 1);
        let _ = std::fs::remove_file(db_path);
    }
}
