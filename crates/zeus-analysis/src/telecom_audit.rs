#![forbid(unsafe_code)]

//! Defensive 3GPP cellular & VoLTE/IMS/SS7 signaling compliance auditor.
//!
//! Operates on `TelecomDissectReport` produced by `zeus_firmware::telecom` and flags
//! bidding-down rejects, null cipher/integrity selection, SUCI null protection scheme,
//! GTP/PFCP session anomalies, SS7 MAP location queries, and ASN.1/SIP framing errors
//! with zero false positives on clean standard 5G/4G/IMS captures.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_firmware::telecom::TelecomDissectReport;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelecomComplianceFinding {
    pub rule_id: String,
    pub severity: String,
    pub protocol: String,
    pub packet_index: usize,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TelecomAuditReport {
    pub capture_path: String,
    pub total_packets: usize,
    pub finding_count: usize,
    pub rule_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub rrc_messages: BTreeMap<String, usize>,
    #[serde(default)]
    pub rrc_cipher_algs: BTreeMap<u8, usize>,
    #[serde(default)]
    pub rrc_integrity_algs: BTreeMap<u8, usize>,
    #[serde(default)]
    pub nas_5gs_mm_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub nas_eps_emm_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub ngap_procedure_codes: BTreeMap<u8, usize>,
    #[serde(default)]
    pub s1ap_procedure_codes: BTreeMap<u8, usize>,
    pub findings: Vec<TelecomComplianceFinding>,
}

/// Audit a dissected 3GPP/IMS/SS7 capture for signaling compliance anomalies.
pub fn audit_telecom_capture(dissect: &TelecomDissectReport) -> TelecomAuditReport {
    let mut findings = Vec::new();
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();

    let mut push = |rule: &str, sev: &str, proto: &str, pkt_idx: usize, detail: String| {
        *rule_counts.entry(rule.to_string()).or_default() += 1;
        findings.push(TelecomComplianceFinding {
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            protocol: proto.to_string(),
            packet_index: pkt_idx,
            detail,
        });
    };

    for ev in &dissect.events {
        // 1. Bidding-down / anomalous EMM/5GMM/MM reject causes (#7, #11, #15)
        if matches!(ev.cause_code, Some(7 | 11 | 15)) {
            push(
                "CELL_BIDDING_DOWN_REJECT",
                "High",
                &ev.protocol,
                ev.packet_index,
                format!(
                    "Bidding-down / roaming-denial reject cause #{} ({})",
                    ev.cause_code.unwrap_or(0),
                    ev.detail
                ),
            );
        }

        // 2. Null-cipher / null-integrity (`EEA0`/`EIA0`/`NEA0`/`NIA0`/`A5/0`)
        if ev.cipher_alg == Some(0) || ev.integrity_alg == Some(0) {
            push(
                "CELL_NULL_CIPHER_INTEGRITY",
                "Critical",
                &ev.protocol,
                ev.packet_index,
                format!(
                    "Null security algorithm selected (cipher={:?}, integrity={:?}) in {}",
                    ev.cipher_alg, ev.integrity_alg, ev.detail
                ),
            );
        }

        // 3. 5G SUCI null protection scheme (`scheme == 0`: cleartext SUPI/IMSI)
        if ev.suci_scheme == Some(0) {
            push(
                "CELL_SUCI_NULL_SCHEME",
                "High",
                &ev.protocol,
                ev.packet_index,
                format!(
                    "5G NAS SUCI null-scheme (scheme=0) cleartext SUPI exposure ({})",
                    ev.detail
                ),
            );
        }

        // 4. GTP / PFCP session metadata anomaly
        if (ev.protocol == "GTPv2" || ev.protocol == "GTPv1" || ev.protocol == "PFCP")
            && (ev.malformed
                || (ev.protocol == "PFCP" && ev.msg_type == Some(52) && !ev.s_flag)
                || ev.teid_zero)
        {
            push(
                "CELL_GTP_PFCP_ANOMALY",
                "High",
                &ev.protocol,
                ev.packet_index,
                format!("Anomalous {} session metadata: {}", ev.protocol, ev.detail),
            );
        }

        // 5. SS7 MAP location-tracking / roaming query opcodes (`SRI`=22, `SRI-SM`=45, `ATI`=71, `PSI`=83)
        if ev.protocol == "SS7-MAP"
            && let Some(op) = ev.map_opcode
            && matches!(op, 22 | 45 | 71 | 83)
        {
            let op_name = match op {
                22 => "SendRoutingInfo",
                45 => "SendRoutingInfoForSM",
                71 => "AnyTimeInterrogation",
                83 => "ProvideSubscriberInfo",
                _ => "MAP-Query",
            };
            push(
                "CELL_ROAMING_LOCATION_QUERY",
                "Medium",
                "SS7-MAP",
                ev.packet_index,
                format!("SS7 MAP location/subscriber query {op_name} (opCode={op})"),
            );
        }

        // 6. Malformed ASN.1 / SIP / SDP framing & bounds violations
        if ev.malformed {
            push(
                "CELL_MALFORMED_SIGNALING",
                "Medium",
                &ev.protocol,
                ev.packet_index,
                ev.detail.clone(),
            );
        }
    }

    TelecomAuditReport {
        capture_path: dissect.capture_path.clone(),
        total_packets: dissect.total_packets,
        finding_count: findings.len(),
        rule_counts,
        rrc_messages: dissect.rrc_messages.clone(),
        rrc_cipher_algs: dissect.rrc_cipher_algs.clone(),
        rrc_integrity_algs: dissect.rrc_integrity_algs.clone(),
        nas_5gs_mm_types: dissect.nas_5gs_mm_types.clone(),
        nas_eps_emm_types: dissect.nas_eps_emm_types.clone(),
        ngap_procedure_codes: dissect.ngap_procedure_codes.clone(),
        s1ap_procedure_codes: dissect.s1ap_procedure_codes.clone(),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_firmware::telecom::SignalingEvent;

    #[test]
    fn clean_capture_produces_zero_fps_and_audits_all_six_rules() {
        let clean = TelecomDissectReport {
            capture_path: "clean.pcap".into(),
            total_packets: 15,
            ..Default::default()
        };
        assert_eq!(audit_telecom_capture(&clean).finding_count, 0);

        let dirty = TelecomDissectReport {
            capture_path: "dirty.pcap".into(),
            total_packets: 6,
            events: vec![
                SignalingEvent {
                    packet_index: 0,
                    protocol: "5G-NAS".into(),
                    msg_type: Some(0x44),
                    cause_code: Some(15),
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: false,
                    detail: "RegistrationReject #15".into(),
                },
                SignalingEvent {
                    packet_index: 1,
                    protocol: "5G-NAS".into(),
                    msg_type: Some(0x5D),
                    cause_code: None,
                    cipher_alg: Some(0),
                    integrity_alg: Some(0),
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: false,
                    detail: "SecurityModeCommand NEA0/NIA0".into(),
                },
                SignalingEvent {
                    packet_index: 2,
                    protocol: "5G-NAS".into(),
                    msg_type: Some(0x41),
                    cause_code: None,
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: Some(0),
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: false,
                    detail: "SUCI null scheme".into(),
                },
                SignalingEvent {
                    packet_index: 3,
                    protocol: "PFCP".into(),
                    msg_type: Some(52),
                    cause_code: None,
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: false,
                    detail: "PFCP SessionModification missing S flag".into(),
                },
                SignalingEvent {
                    packet_index: 4,
                    protocol: "SS7-MAP".into(),
                    msg_type: None,
                    cause_code: None,
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: Some(71),
                    diameter_cmd: None,
                    malformed: false,
                    detail: "ATI".into(),
                },
                SignalingEvent {
                    packet_index: 5,
                    protocol: "SIP".into(),
                    msg_type: None,
                    cause_code: None,
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: true,
                    detail: "SIP Content-Length mismatch".into(),
                },
            ],
            ..Default::default()
        };
        let audit = audit_telecom_capture(&dirty);
        assert_eq!(audit.finding_count, 6);
        assert_eq!(audit.rule_counts.len(), 6);
    }

    #[test]
    fn exposes_field_level_rrc_nas_and_ranap_metadata_and_detects_lte_rrc_null_smc() {
        let mut rpt = TelecomDissectReport::default();
        rpt.rrc_messages
            .insert("NR-RRC:SecurityModeCommand".into(), 1);
        rpt.rrc_cipher_algs.insert(0, 1);
        rpt.nas_5gs_mm_types.insert("0x43".into(), 1);
        rpt.ngap_procedure_codes.insert(15, 1);
        rpt.events.push(SignalingEvent {
            packet_index: 0,
            protocol: "LTE-RRC".into(),
            msg_type: Some(6),
            cause_code: None,
            cipher_alg: Some(0),
            integrity_alg: Some(0),
            suci_scheme: None,
            teid_zero: false,
            s_flag: false,
            map_opcode: None,
            diameter_cmd: None,
            malformed: false,
            detail: "LTE-RRC SecurityModeCommand cipher=Some(0) integrity=Some(0)".into(),
        });
        let audit = audit_telecom_capture(&rpt);
        assert_eq!(
            audit.rule_counts.get("CELL_NULL_CIPHER_INTEGRITY"),
            Some(&1)
        );
        assert_eq!(
            audit.rrc_messages.get("NR-RRC:SecurityModeCommand"),
            Some(&1)
        );
        assert_eq!(audit.nas_5gs_mm_types.get("0x43"), Some(&1));
        assert_eq!(audit.ngap_procedure_codes.get(&15), Some(&1));
    }
}
