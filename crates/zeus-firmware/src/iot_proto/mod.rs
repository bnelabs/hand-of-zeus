#![forbid(unsafe_code)]

//! Pure-Rust IoT & industrial capture dissector and defensive compliance auditor
//! (`PCAP`, `PCAPNG`, `btsnoop`, `btmon`, BLE, 802.15.4/Zigbee/Thread, MQTT,
//! CoAP+DTLS, Matter, Modbus, DNP3, BACnet/IP, S7comm).

pub mod ble;
pub mod capture;
pub mod iot_industrial;
pub mod zigbee_thread;

use crate::automotive::SslKeyLog;
use ble::{BleSummary, BleTracker, is_ble_link_type};
use capture::{CaptureEvent, stream_capture_file_with_events};
pub use iot_industrial::{
    IoTIndustrialSummary, IoTIndustrialTracker, parse_matter_key_spec, parse_matter_keyfile_text,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zigbee_thread::{ZigbeeSummary, ZigbeeTracker, is_wpan_link_type};

#[derive(Clone, Debug, Default)]
pub struct DissectOptions {
    pub keylog_path: Option<PathBuf>,
    pub zigbee_keys: Vec<([u8; 16], String)>,
    pub matter_keys: Vec<[u8; 16]>,
    pub matter_keyfile: Option<PathBuf>,
    pub max_sample_packets: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceFinding {
    pub id: String,
    pub protocol: String,
    pub severity: String,
    pub packet_index: usize,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DissectedPacketSample {
    pub index: usize,
    pub timestamp_us: u64,
    pub length: usize,
    pub protocol: String,
    pub summary: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureDissectReport {
    pub capture_path: String,
    pub format: String,
    pub gzip_compressed: bool,
    pub link_types: Vec<u32>,
    pub total_packets: usize,
    pub protocol_counts: BTreeMap<String, usize>,
    pub ble: BleSummary,
    pub zigbee_thread: ZigbeeSummary,
    pub iot_industrial: IoTIndustrialSummary,
    pub compliance_finding_count: usize,
    pub compliance_findings: Vec<ComplianceFinding>,
    pub sample_packets: Vec<DissectedPacketSample>,
}

/// Stream and dissect a capture file into a structured protocol & compliance report.
pub fn dissect_capture_file(
    path: &Path,
    opts: &DissectOptions,
) -> Result<CaptureDissectReport, String> {
    let keylog = if let Some(kp) = &opts.keylog_path {
        let text =
            fs::read_to_string(kp).map_err(|e| format!("read keylog {}: {e}", kp.display()))?;
        Some(SslKeyLog::parse(&text)?)
    } else {
        None
    };

    let mut matter_keys = opts.matter_keys.clone();
    if let Some(mkp) = &opts.matter_keyfile {
        let text = fs::read_to_string(mkp)
            .map_err(|e| format!("read matter keyfile {}: {e}", mkp.display()))?;
        for k in parse_matter_keyfile_text(&text) {
            if !matter_keys.contains(&k) {
                matter_keys.push(k);
            }
        }
    }

    let sample_cap = if opts.max_sample_packets == 0 {
        64
    } else {
        opts.max_sample_packets.min(256)
    };

    let mut ble = BleTracker::default();
    let mut zigbee = ZigbeeTracker::with_keys(opts.zigbee_keys.clone());
    let mut iot_ind = IoTIndustrialTracker::with_keys(keylog, matter_keys);
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings: Vec<ComplianceFinding> = Vec::new();
    let mut samples: Vec<DissectedPacketSample> = Vec::new();

    let meta = stream_capture_file_with_events(path, |ev| match ev {
        CaptureEvent::Packet(pkt) => {
            let (proto, summary) = if is_ble_link_type(pkt.link_type) {
                ble.process_packet(&pkt, &mut findings)
                    .unwrap_or_else(|| ("BLE".into(), format!("BLE len={}", pkt.data.len())))
            } else if is_wpan_link_type(pkt.link_type) {
                let res =
                    zigbee.process_wpan_packet(pkt.link_type, &pkt.data, pkt.index, &mut findings);
                iot_ind.dispatch_reassembled_udp(zigbee.take_pending_udp(), &mut findings);
                res
            } else {
                iot_ind.process_packet(&pkt, &mut zigbee, &mut findings)
            };

            *protocol_counts.entry(proto.clone()).or_default() += 1;
            if samples.len() < sample_cap {
                samples.push(DissectedPacketSample {
                    index: pkt.index,
                    timestamp_us: pkt.timestamp_us,
                    length: pkt.data.len(),
                    protocol: proto,
                    summary,
                });
            }
        }
        CaptureEvent::TlsKeyLog(keylog_text) => {
            if let Ok(parsed) = SslKeyLog::parse(keylog_text) {
                iot_ind.merge_keylog(parsed);
            }
            let mk = parse_matter_keyfile_text(keylog_text);
            if !mk.is_empty() {
                iot_ind.merge_matter_keys(mk);
            }
        }
        CaptureEvent::MatterKeyLog(text) => {
            let mk = parse_matter_keyfile_text(text);
            if !mk.is_empty() {
                iot_ind.merge_matter_keys(mk);
            }
        }
    })?;

    Ok(CaptureDissectReport {
        capture_path: path.display().to_string(),
        format: meta.format,
        gzip_compressed: meta.gzip_compressed,
        link_types: meta.link_types,
        total_packets: meta.packet_count,
        protocol_counts,
        ble: ble.finalize(),
        zigbee_thread: zigbee.finalize(),
        iot_industrial: iot_ind.finalize(),
        compliance_finding_count: findings.len(),
        compliance_findings: findings,
        sample_packets: samples,
    })
}
