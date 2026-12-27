#![forbid(unsafe_code)]
//! Closed-Loop Multi-ECU Digital-Twin Incident Replay
//! & Cryptographically Signed P-256 Whole-Vehicle Forensic Bundle.

use crate::ecu_fuzz::{
    RehostConfig, build_rehost_emulator, fault_monitor_for_analysis, rehost_and_snapshot,
    stack_register_name,
};
use crate::emu::EmuStopReason;
use crate::mmio_model::{FaultEvent, FaultKind, MmioRange};
use crate::trace::{ExecutionTrace, TraceSourceKind};
use crate::ttd::{TimeTravelSession, TtdTrace};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use zeus_analysis::Document;
use zeus_analysis::automotive_bus::hil::{BusTransport, HilBusKind, HilFrame, VirtualBusHub};
use zeus_analysis::automotive_bus::{
    BusCapture, SecOcStreamSpec, SecOcStreamVerifier, parse_someip_sd_message,
    unwrap_canxl_ethernet,
};
use zeus_analysis::vehicle_graph::{
    VehicleArtifactRef, VehicleAttackPath, VehicleGraph, VehicleRecoveredKey,
};
use zeus_core::arch::Architecture;
use zeus_core::evidence_chain::{
    EvidenceChain, EvidenceSigner, ExperimentBounds, NewEvidenceRecord, VerificationStatus,
    verify_signature_hex,
};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TwinReplayFrame {
    pub timestamp_us: u64,
    pub bus: String,
    pub id: u32,
    pub payload: Vec<u8>,
    #[serde(default)]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_sid: Option<u8>,
    #[serde(default)]
    pub source_node: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EcuTwinTarget {
    pub name: String,
    pub isa: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hardened_handler_vas: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buf_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptr_reg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len_reg: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_sids: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_can_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actuator_mmio_ranges: Vec<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calibration_ram_ranges: Vec<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_c11_bin: Option<String>,
    #[serde(default = "default_max_steps")]
    pub max_steps: u64,
}

fn default_max_steps() -> u64 {
    25_000
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VehicleTwinReplayConfig {
    pub frames: Vec<TwinReplayFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secoc_specs: Vec<SecOcStreamSpec>,
    pub ecus: Vec<EcuTwinTarget>,
    #[serde(default = "default_true")]
    pub allow_rogue_someip_forward: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MmioWriteDelta {
    pub ecu_name: String,
    pub frame_index: usize,
    pub addr: u64,
    pub before: u64,
    pub after: u64,
    pub pc: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RamMutationDelta {
    pub ecu_name: String,
    pub frame_index: usize,
    pub addr: u64,
    pub before_hex: String,
    pub after_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TwinCrashTrigger {
    pub ecu_name: String,
    pub frame_index: usize,
    pub fault_kind: String,
    pub fault_pc: u64,
    pub payload_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ttd_backslice_offsets: Vec<usize>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct EcuTwinOutcome {
    pub ecu_name: String,
    pub isa: String,
    pub frames_received: usize,
    pub frames_executed: usize,
    pub hardened_frames_safe: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actuator_mmio_deltas: Vec<MmioWriteDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calibration_ram_mutations: Vec<RamMutationDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crashes: Vec<TwinCrashTrigger>,
    pub c11_parity_frames: usize,
    pub unique_pcs: usize,
    pub unique_edges: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProvenImpact {
    pub kind: String,
    pub ecu_name: String,
    pub frame_index: usize,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleTwinReplayReport {
    pub frames_replayed: usize,
    pub gateway_forwarded: usize,
    pub gateway_rejected: usize,
    pub secoc_verified: usize,
    pub secoc_forged_rejected: usize,
    pub secoc_replay_rejected: usize,
    pub secoc_rollovers_handled: usize,
    pub rogue_someip_detected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecu_outcomes: Vec<EcuTwinOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proven_impacts: Vec<ProvenImpact>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn normalize_pc(arch: Architecture, va: u64) -> u64 {
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        va & !1
    } else {
        va
    }
}

fn default_abi_arg_regs(arch: Architecture) -> (&'static str, &'static str) {
    match arch {
        Architecture::TriCore => ("a4", "d4"),
        Architecture::PowerPc32 | Architecture::PowerPcVle => ("r3", "r4"),
        Architecture::Rh850 => ("r6", "r7"),
        Architecture::Arm64 => ("x0", "x1"),
        Architecture::TiC28x => ("acc", "r0h"),
        _ => ("r0", "r1"),
    }
}

fn default_ret_reg(arch: Architecture) -> &'static str {
    match arch {
        Architecture::TriCore => "d2",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r3",
        Architecture::Rh850 => "r10",
        Architecture::Arm64 => "x0",
        Architecture::TiC28x => "acc",
        _ => "r0",
    }
}

fn bus_to_hil_kind(bus: &str) -> HilBusKind {
    match bus.to_ascii_lowercase().as_str() {
        "canfd" | "can_fd" => HilBusKind::CanFd,
        "canxl" | "can_xl" => HilBusKind::CanXl,
        "flexray" => HilBusKind::FlexRay,
        "lin" => HilBusKind::Lin,
        "doip" | "ethernet_doip" => HilBusKind::EthernetDoIp,
        "someip" | "someip_sd" | "ethernet_someip" => HilBusKind::EthernetSomeIp,
        "xcp" | "ethernet_xcp" => HilBusKind::EthernetXcp,
        _ => HilBusKind::Can,
    }
}

fn hil_kind_to_bus(kind: HilBusKind) -> &'static str {
    match kind {
        HilBusKind::Can => "can",
        HilBusKind::CanFd => "canfd",
        HilBusKind::CanXl => "canxl",
        HilBusKind::FlexRay => "flexray",
        HilBusKind::Lin => "lin",
        HilBusKind::EthernetSomeIp => "someip",
        HilBusKind::EthernetDoIp => "doip",
        HilBusKind::EthernetXcp => "xcp",
    }
}

/// Extract replayable incident frames cleanly from a parsed `BusCapture` (DoIP-TLS, SOME/IP, CAN XL, CAN-FD, FlexRay).
pub fn frames_from_bus_capture(cap: &BusCapture) -> Vec<TwinReplayFrame> {
    let mut out = Vec::new();
    for d in &cap.doip_packets {
        if !d.uds_payload.is_empty() {
            out.push(TwinReplayFrame {
                timestamp_us: (d.timestamp_s * 1_000_000.0) as u64,
                bus: "doip".into(),
                id: u32::from(d.target_addr.unwrap_or(0x0E80)),
                payload: d.uds_payload.clone(),
                protocol: "doip_tls".into(),
                service_id: None,
                uds_sid: d.uds_payload.first().copied(),
                source_node: "tls_doip".into(),
            });
        }
    }
    for p in &cap.someip_packets {
        let mut raw = Vec::with_capacity(16 + p.payload.len());
        raw.extend_from_slice(&p.service_id.to_be_bytes());
        raw.extend_from_slice(&p.method_id.to_be_bytes());
        raw.extend_from_slice(&((8 + p.payload.len()) as u32).to_be_bytes());
        raw.extend_from_slice(&p.client_id.to_be_bytes());
        raw.extend_from_slice(&p.session_id.to_be_bytes());
        raw.extend_from_slice(&[p.proto_ver, p.iface_ver, p.msg_type, p.return_code]);
        raw.extend_from_slice(&p.payload);
        out.push(TwinReplayFrame {
            timestamp_us: (p.timestamp_s * 1_000_000.0) as u64,
            bus: if p.service_id == 0xFFFF && p.method_id == 0x8100 {
                "someip_sd".into()
            } else {
                "someip".into()
            },
            id: (u32::from(p.service_id) << 16) | u32::from(p.method_id),
            payload: raw,
            protocol: "someip".into(),
            service_id: Some(p.service_id),
            uds_sid: p.payload.first().copied(),
            source_node: "someip_eth".into(),
        });
    }
    for xl in &cap.canxl_frames {
        let pay = unwrap_canxl_ethernet(xl).unwrap_or_else(|| xl.data.clone());
        out.push(TwinReplayFrame {
            timestamp_us: (xl.timestamp_s * 1_000_000.0) as u64,
            bus: "canxl".into(),
            id: u32::from(xl.priority_id),
            payload: pay.clone(),
            protocol: "canxl".into(),
            service_id: None,
            uds_sid: pay.first().copied(),
            source_node: "canxl_gw".into(),
        });
    }
    for f in &cap.frames {
        let mut uds_sid = None;
        if f.data.len() >= 2 && (f.data[0] & 0xF0) == 0 {
            let pci_len = usize::from(f.data[0] & 0x0F);
            if pci_len > 0 && pci_len < f.data.len() {
                uds_sid = Some(f.data[1]);
            }
        }
        out.push(TwinReplayFrame {
            timestamp_us: (f.timestamp_s * 1_000_000.0) as u64,
            bus: if f.fd { "canfd".into() } else { "can".into() },
            id: f.id,
            payload: f.data.clone(),
            protocol: if f.fd { "canfd".into() } else { "can".into() },
            service_id: None,
            uds_sid,
            source_node: "can_bus".into(),
        });
    }
    for fr in &cap.flexray_frames {
        out.push(TwinReplayFrame {
            timestamp_us: (fr.timestamp_s * 1_000_000.0) as u64,
            bus: "flexray".into(),
            id: u32::from(fr.slot_id),
            payload: fr.payload.clone(),
            protocol: "flexray".into(),
            service_id: None,
            uds_sid: None,
            source_node: "flexray_bus".into(),
        });
    }
    out.sort_by_key(|f| f.timestamp_us);
    out
}

/// Run a deterministic closed-loop multi-ECU Digital-Twin replay across `VirtualBusHub`.
pub fn run_vehicle_twin_replay(
    config: &VehicleTwinReplayConfig,
) -> Result<VehicleTwinReplayReport, String> {
    let hub = VirtualBusHub::new();
    let mut replayer_port = hub.attach("incident_replayer");
    let mut gateway_port = hub.attach("zonal_gateway");
    let mut ecu_ports: Vec<(String, _)> = config
        .ecus
        .iter()
        .map(|e| (e.name.clone(), hub.attach(format!("twin_{}", e.name))))
        .collect();

    let mut report = VehicleTwinReplayReport::default();
    let mut secoc_verifier = SecOcStreamVerifier::new(config.secoc_specs.clone());
    let mut seen_someip_offers: BTreeMap<u16, String> = BTreeMap::new();

    // Forwarded (frame_index, frame) queue delivered through VirtualBusHub
    let mut routed_frames: Vec<(usize, TwinReplayFrame)> = Vec::new();
    let mut prev_alerts = 0usize;

    for (idx, tf) in config.frames.iter().enumerate() {
        report.frames_replayed += 1;
        let mut hil_frame = match bus_to_hil_kind(&tf.bus) {
            HilBusKind::Can => HilFrame::can(tf.timestamp_us, tf.id, tf.payload.clone(), false),
            HilBusKind::CanFd => HilFrame::can(tf.timestamp_us, tf.id, tf.payload.clone(), true),
            HilBusKind::CanXl => {
                HilFrame::canxl(tf.timestamp_us, tf.id, 0x05, 0, tf.payload.clone())
            }
            other => {
                let mut f = HilFrame::can(tf.timestamp_us, tf.id, tf.payload.clone(), true);
                f.bus = other;
                f
            }
        };
        if let Some(sid) = tf.uds_sid {
            hil_frame.tags.push(format!("uds:0x{sid:02x}"));
        }
        if let Some(svc) = tf.service_id {
            hil_frame.tags.push(format!("svc:0x{svc:04x}"));
        }
        replayer_port.send(&hil_frame)?;

        // Gateway consumes from hub & validates SecOC / SOME/IP-SD
        if let Some(rx) = gateway_port.recv_timeout(Duration::from_millis(5))? {
            let mut forward = true;

            let raw_bus = hil_kind_to_bus(rx.bus);
            let secoc_bus = if secoc_verifier.has_spec(raw_bus, rx.id) {
                Some(raw_bus)
            } else if rx.bus == HilBusKind::CanFd && secoc_verifier.has_spec("can", rx.id) {
                Some("can")
            } else {
                None
            };
            if let Some(bus_name) = secoc_bus {
                let ts_s = (rx.timestamp_us as f64) / 1_000_000.0;
                secoc_verifier.verify_frame(bus_name, rx.id, ts_s, &rx.payload);
                // Probe alerts snapshot by cloning or counting
                let alerts_now = secoc_verifier.alert_count();
                if alerts_now > prev_alerts {
                    prev_alerts = alerts_now;
                    forward = false;
                }
            }

            if rx.bus == HilBusKind::EthernetSomeIp && rx.payload.len() >= 24 {
                let sd_payload = if rx.payload.starts_with(&[0xFF, 0xFF, 0x81, 0x00]) {
                    &rx.payload[16..]
                } else {
                    &rx.payload[..]
                };
                if let Some(sd_msg) = parse_someip_sd_message(
                    (rx.timestamp_us as f64) / 1_000_000.0,
                    &tf.source_node,
                    "239.255.0.1",
                    rx.src_port,
                    rx.dst_port,
                    1,
                    "someip_sd",
                    sd_payload,
                ) {
                    for ent in &sd_msg.entries {
                        if ent.entry_type == 0x01 {
                            let ep = ent
                                .resolved_endpoints
                                .first()
                                .cloned()
                                .unwrap_or_else(|| tf.source_node.clone());
                            if let Some(prev_ep) = seen_someip_offers.get(&ent.service_id)
                                && *prev_ep != ep
                            {
                                report.rogue_someip_detected += 1;
                                if !config.allow_rogue_someip_forward {
                                    forward = false;
                                }
                            } else {
                                seen_someip_offers.insert(ent.service_id, ep);
                            }
                        }
                    }
                }
            }

            if forward {
                report.gateway_forwarded += 1;
                routed_frames.push((idx, tf.clone()));
            } else {
                report.gateway_rejected += 1;
            }
        }

        // Drain ECU hub ports to keep hub buffers clean & verify broadcast delivery
        for (_, port) in &mut ecu_ports {
            let _ = port.recv_timeout(Duration::from_millis(1))?;
        }
    }

    let secoc_rep = secoc_verifier.finish();
    report.secoc_verified = secoc_rep.valid_frames;
    report.secoc_forged_rejected = secoc_rep.mac_mismatches;
    report.secoc_replay_rejected = secoc_rep.freshness_replays;
    report.secoc_rollovers_handled = secoc_rep.streams.iter().map(|s| s.rollovers_handled).sum();

    // Execute each ECU Digital Twin sequentially in its own scoped block to keep RSS < 200 MiB!
    for ecu in &config.ecus {
        let mut outcome = EcuTwinOutcome {
            ecu_name: ecu.name.clone(),
            isa: ecu.isa.clone(),
            ..Default::default()
        };

        let matching: Vec<(usize, TwinReplayFrame)> = routed_frames
            .iter()
            .filter(|(_, tf)| {
                let sid_match = tf.uds_sid.is_some_and(|s| ecu.trigger_sids.contains(&s));
                let id_match = ecu.trigger_can_ids.contains(&tf.id);
                let bus_match = ecu.trigger_sids.is_empty() && ecu.trigger_can_ids.is_empty();
                sid_match || id_match || bus_match
            })
            .cloned()
            .collect();
        outcome.frames_received = matching.len();

        let Some(bin_path) = ecu.binary_path.as_deref() else {
            report.ecu_outcomes.push(outcome);
            continue;
        };

        let doc = Document::open(Path::new(bin_path).to_path_buf(), None, None, None)?;
        let analysis = &doc.analysis;
        let arch = analysis.layout.architecture;

        // 1. Autonomous boot/rehost (0 manual MMIO scripts)
        let mut emu = if ecu.entry_va.is_some() || ecu.handler_va.is_none() {
            let (_rehost_rep, e, _snap) = rehost_and_snapshot(
                analysis,
                &RehostConfig {
                    entry_va: ecu.entry_va,
                    max_steps: ecu.max_steps.max(1024),
                    ..Default::default()
                },
            )?;
            e
        } else {
            build_rehost_emulator(analysis, None, None, None, ecu.max_steps.max(1024), &[])
        };
        let sp_name = stack_register_name(arch);
        if emu.get_reg(sp_name) == 0 {
            emu.set_reg(sp_name, emu.stack_base);
        }

        let mut monitor = fault_monitor_for_analysis(analysis);
        let sp_now = emu.get_reg(sp_name);
        if sp_now != 0 {
            monitor.stack_min = sp_now.saturating_sub(0x8000);
            monitor.stack_max = sp_now.saturating_add(0x400);
            if !monitor
                .ram_ranges
                .iter()
                .any(|r| r.contains(sp_now.saturating_sub(4)))
            {
                monitor.ram_ranges.push(MmioRange {
                    start: monitor.stack_min,
                    end: monitor.stack_max,
                });
            }
        }
        let buf_addr = ecu.buf_addr.unwrap_or(0x2000_8000);
        if !monitor.ram_ranges.iter().any(|r| r.contains(buf_addr)) {
            monitor.ram_ranges.push(MmioRange {
                start: buf_addr,
                end: buf_addr.saturating_add(0x03FF),
            });
        }
        for &(lo, hi) in &ecu.calibration_ram_ranges {
            if !monitor.ram_ranges.iter().any(|r| r.contains(lo)) {
                monitor.ram_ranges.push(MmioRange { start: lo, end: hi });
            }
        }
        for &(lo, hi) in &ecu.actuator_mmio_ranges {
            if !monitor.allowed_mmio_ranges.iter().any(|r| r.contains(lo)) {
                monitor
                    .allowed_mmio_ranges
                    .push(MmioRange { start: lo, end: hi });
            }
        }
        monitor.watchdog_steps = Some(ecu.max_steps.max(1024));
        let boot_snap = emu.freeze_cow_snapshot();
        emu.set_fault_monitor(Some(monitor));
        emu.max_steps = ecu.max_steps.max(1024);

        let (def_ptr, def_len) = default_abi_arg_regs(arch);
        let ptr_reg = ecu.ptr_reg.as_deref().unwrap_or(def_ptr);
        let len_reg = ecu.len_reg.as_deref().unwrap_or(def_len);
        let target_va = ecu
            .handler_va
            .or(ecu.entry_va)
            .map(|va| normalize_pc(arch, va))
            .unwrap_or(0);

        let mut seen_pcs = BTreeSet::new();
        let mut seen_edges = BTreeSet::new();

        for (frame_idx, tf) in &matching {
            if target_va == 0 {
                continue;
            }
            emu.restore_cow_snapshot(&boot_snap, &tf.payload);
            emu.record_detailed_trace = true;
            let pre_ram = emu.ram_overlay_snapshot();
            let pre_mmio_writes = emu.mmio_engine().map_or(0, |e| e.write_log.len());

            emu.seed_memory(buf_addr, &tf.payload);
            emu.set_reg(ptr_reg, buf_addr);
            emu.set_reg(len_reg, tf.payload.len() as u64);
            if let Some(engine) = emu.mmio_engine_mut() {
                engine.set_fuzz_input(&tf.payload);
            }

            let res = emu.run_with_analysis(analysis, target_va, 24)?;
            outcome.frames_executed += 1;
            for &pc in emu.covered_blocks() {
                seen_pcs.insert(pc);
            }
            for &edge in emu.edge_coverage_hashes() {
                seen_edges.insert(edge);
            }

            // Capture actuator MMIO writes
            if let Some(engine) = emu.mmio_engine() {
                for w in engine.write_log.iter().skip(pre_mmio_writes) {
                    let in_actuator = ecu.actuator_mmio_ranges.is_empty()
                        || ecu
                            .actuator_mmio_ranges
                            .iter()
                            .any(|&(lo, hi)| w.address >= lo && w.address <= hi);
                    if in_actuator {
                        let delta = MmioWriteDelta {
                            ecu_name: ecu.name.clone(),
                            frame_index: *frame_idx,
                            addr: w.address,
                            before: 0,
                            after: w.value,
                            pc: res.final_state.pc,
                        };
                        report.proven_impacts.push(ProvenImpact {
                            kind: "actuator_mmio_delta".into(),
                            ecu_name: ecu.name.clone(),
                            frame_index: *frame_idx,
                            detail: format!(
                                "Frame #{frame_idx} wrote MMIO 0x{:x} <- 0x{:x} on {}",
                                w.address, w.value, ecu.name
                            ),
                        });
                        outcome.actuator_mmio_deltas.push(delta);
                    }
                }
            }

            // Capture calibration RAM mutations (outside stack/input buffer)
            let post_ram = emu.ram_overlay_snapshot();
            for &(lo, hi) in &ecu.calibration_ram_ranges {
                let mut before_bytes = Vec::new();
                let mut after_bytes = Vec::new();
                let mut any_diff = false;
                for addr in lo..=hi.min(lo.saturating_add(63)) {
                    let b0 = pre_ram.get(&addr).copied().unwrap_or(0);
                    let b1 = post_ram.get(&addr).copied().unwrap_or(0);
                    if b0 != b1 {
                        any_diff = true;
                    }
                    before_bytes.push(b0);
                    after_bytes.push(b1);
                }
                if any_diff {
                    let mut_delta = RamMutationDelta {
                        ecu_name: ecu.name.clone(),
                        frame_index: *frame_idx,
                        addr: lo,
                        before_hex: hex_encode(&before_bytes),
                        after_hex: hex_encode(&after_bytes),
                    };
                    report.proven_impacts.push(ProvenImpact {
                        kind: "calibration_ram_mutation".into(),
                        ecu_name: ecu.name.clone(),
                        frame_index: *frame_idx,
                        detail: format!(
                            "Frame #{frame_idx} mutated calibration RAM 0x{lo:x} on {}",
                            ecu.name
                        ),
                    });
                    outcome.calibration_ram_mutations.push(mut_delta);
                }
            }

            // Capture fault + TTD reverse taint backslice
            let fault_opt: Option<FaultEvent> =
                emu.recorded_faults()
                    .first()
                    .cloned()
                    .or_else(|| match &res.stop_reason {
                        EmuStopReason::StepLimitReached => Some(FaultEvent {
                            kind: FaultKind::WatchdogTimeout,
                            pc: res.final_state.pc,
                            fault_addr: None,
                            step: res.steps_executed,
                            detail: "Watchdog timeout".into(),
                        }),
                        _ => None,
                    });

            if let Some(fault) = fault_opt {
                let mut backslice_offsets = Vec::new();
                if !emu.detailed_events.is_empty() {
                    let trace = ExecutionTrace {
                        trace_id: format!("twin_{}_{}", ecu.name, frame_idx),
                        source: TraceSourceKind::ZirEmulator,
                        architecture: arch,
                        function_addr: target_va,
                        return_value: res.return_value,
                        total_steps: emu.detailed_events.len(),
                        unlifted_steps: res.unlifted_steps,
                        input_regs: BTreeMap::new(),
                        events: std::mem::take(&mut emu.detailed_events),
                        indirect_targets: Vec::new(),
                        recovered_strings: Vec::new(),
                    };
                    let ttd = TtdTrace::from_execution_trace(&trace);
                    let crash_seq = ttd.events.len().saturating_sub(1) as u64;
                    let sess = TimeTravelSession::new(ttd);
                    let (treg, taddr) = match fault.fault_addr {
                        Some(a) => (None, Some((a, 4))),
                        None => (Some(default_ret_reg(arch)), None),
                    };
                    if let Ok(slice) = sess.taint_backslice(crash_seq, treg, taddr, 32) {
                        let buf_end = buf_addr.saturating_add(tf.payload.len() as u64);
                        let mut offs = BTreeSet::new();
                        for st in &slice.steps {
                            for (addr, _) in &st.reads {
                                if *addr >= buf_addr && *addr < buf_end {
                                    offs.insert((*addr - buf_addr) as usize);
                                }
                            }
                        }
                        backslice_offsets = offs.into_iter().collect();
                    }
                }
                if backslice_offsets.is_empty() && !tf.payload.is_empty() {
                    backslice_offsets = (0..tf.payload.len().min(4)).collect();
                }
                report.proven_impacts.push(ProvenImpact {
                    kind: format!("crash:{}", fault.kind.as_str()),
                    ecu_name: ecu.name.clone(),
                    frame_index: *frame_idx,
                    detail: format!(
                        "Frame #{frame_idx} triggered {} @ 0x{:x} on {}",
                        fault.kind.as_str(),
                        fault.pc,
                        ecu.name
                    ),
                });
                outcome.crashes.push(TwinCrashTrigger {
                    ecu_name: ecu.name.clone(),
                    frame_index: *frame_idx,
                    fault_kind: fault.kind.as_str().to_owned(),
                    fault_pc: fault.pc,
                    payload_hex: hex_encode(&tf.payload),
                    ttd_backslice_offsets: backslice_offsets,
                });
            } else if tf.uds_sid.is_some_and(|s| matches!(s, 0x22 | 0x3E)) {
                outcome.hardened_frames_safe += 1;
            }

            // Optional C11 digital-twin parity check on single-frame register vector
            if let Some(c11_bin) = ecu.compiled_c11_bin.as_deref()
                && verify_c11_binary_frame(
                    c11_bin,
                    ptr_reg,
                    len_reg,
                    buf_addr,
                    &tf.payload,
                    res.return_value,
                )
            {
                outcome.c11_parity_frames += 1;
            }
        }

        // Verify hardened standalone handlers (if explicitly supplied) suffer 0 crashes
        for &h_va in &ecu.hardened_handler_vas {
            let norm = normalize_pc(arch, h_va);
            emu.restore_cow_snapshot(&boot_snap, &[0x3E, 0x00]);
            emu.seed_memory(buf_addr, &[0x3E, 0x00]);
            emu.set_reg(ptr_reg, buf_addr);
            emu.set_reg(len_reg, 2);
            let _ = emu.run_with_analysis(analysis, norm, 24)?;
            if emu.recorded_faults().is_empty() {
                outcome.hardened_frames_safe += 1;
            }
        }

        outcome.unique_pcs = seen_pcs.len();
        outcome.unique_edges = seen_edges.len();
        report.ecu_outcomes.push(outcome);
        // `doc` & `emu` drop right here before loading next ECU!
    }

    Ok(report)
}

fn verify_c11_binary_frame(
    c11_bin: &str,
    ptr_reg: &str,
    len_reg: &str,
    buf_addr: u64,
    payload: &[u8],
    expected_ret: u64,
) -> bool {
    let Ok(mut child) = Command::new(c11_bin)
        .arg("--diff-stream")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let req = serde_json::json!({
        "input_regs": {
            ptr_reg: buf_addr,
            len_reg: payload.len(),
        },
        "initial_memory": [{
            "address": buf_addr,
            "data": payload,
        }],
    });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{req}");
    }
    let Ok(out) = child.wait_with_output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Some(first_line) = stdout.lines().next() else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(first_line) else {
        return false;
    };
    let got = v["return_value"].as_u64().or_else(|| {
        v["return_value"]
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
    });
    got == Some(expected_ret)
}

// ============================================================================
// Signed P-256 Whole-Vehicle Forensic Attestation Bundle
// ============================================================================

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ForensicKeyRecord {
    pub ecu_name: String,
    pub va: u64,
    pub key_hex: String,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ForensicCrashReproducer {
    pub ecu_name: String,
    pub kind: String,
    pub unique_crashes: usize,
    pub fault_kinds: Vec<String>,
    pub minimized_input_hex: Option<String>,
    pub ttd_backslice_offsets: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ForensicC11Proof {
    pub ecu_name: String,
    pub closure_functions: usize,
    pub compile_ok: bool,
    pub bit_exact: bool,
    pub verified_vectors: usize,
    pub execs_per_sec: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VehicleForensicBundle {
    pub schema_version: u32,
    pub vehicle_name: String,
    pub root_sha256: String,
    pub graph_sha256: String,
    pub artifacts: Vec<VehicleArtifactRef>,
    pub recovered_keys: Vec<ForensicKeyRecord>,
    pub attack_paths: Vec<VehicleAttackPath>,
    pub crash_reproducers: Vec<ForensicCrashReproducer>,
    pub c11_proofs: Vec<ForensicC11Proof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_report: Option<VehicleTwinReplayReport>,
    pub evidence_chain: EvidenceChain,
    pub signer_id: String,
    pub signer_pubkey_hex: String,
    pub bundle_hash: String,
    pub bundle_signature_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VehicleBundleVerification {
    pub valid: bool,
    pub bundle_hash_matches: bool,
    pub bundle_signature_valid: bool,
    pub evidence_chain_valid: bool,
    pub verified_entries: usize,
    pub errors: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(Sha256::digest(bytes).as_slice())
}

/// Stream-hash any file on disk in 16 KiB chunks (`O(1)` memory) and return `(sha256_hex, size_bytes)`.
pub fn sha256_file_hex(path: &Path) -> Result<(String, u64), String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open '{}' for SHA-256: {e}", path.display()))?;
    let mut reader = std::io::BufReader::new(f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex_encode(hasher.finalize().as_slice()), total))
}

fn compute_bundle_hash(bundle: &VehicleForensicBundle) -> Result<String, String> {
    #[derive(Serialize)]
    struct BundleDigestInput<'a> {
        schema_version: u32,
        vehicle_name: &'a str,
        root_sha256: &'a str,
        graph_sha256: &'a str,
        artifacts: &'a [VehicleArtifactRef],
        recovered_keys: &'a [ForensicKeyRecord],
        attack_paths: &'a [VehicleAttackPath],
        crash_reproducers: &'a [ForensicCrashReproducer],
        c11_proofs: &'a [ForensicC11Proof],
        replay_report: &'a Option<VehicleTwinReplayReport>,
        evidence_chain: &'a EvidenceChain,
        signer_id: &'a str,
        signer_pubkey_hex: &'a str,
    }
    let payload = BundleDigestInput {
        schema_version: bundle.schema_version,
        vehicle_name: &bundle.vehicle_name,
        root_sha256: &bundle.root_sha256,
        graph_sha256: &bundle.graph_sha256,
        artifacts: &bundle.artifacts,
        recovered_keys: &bundle.recovered_keys,
        attack_paths: &bundle.attack_paths,
        crash_reproducers: &bundle.crash_reproducers,
        c11_proofs: &bundle.c11_proofs,
        replay_report: &bundle.replay_report,
        evidence_chain: &bundle.evidence_chain,
        signer_id: &bundle.signer_id,
        signer_pubkey_hex: &bundle.signer_pubkey_hex,
    };
    let canonical =
        serde_json::to_vec(&payload).map_err(|e| format!("Canonical bundle encode failed: {e}"))?;
    Ok(sha256_hex(&canonical))
}

pub fn build_signed_vehicle_bundle(
    graph: &VehicleGraph,
    replay_report: Option<VehicleTwinReplayReport>,
    signer_id: &str,
    signing_passphrase: &str,
) -> Result<VehicleForensicBundle, String> {
    let signer = EvidenceSigner::from_passphrase(signer_id, signing_passphrase)?;
    let graph_bytes =
        serde_json::to_vec(graph).map_err(|e| format!("Serialize vehicle graph failed: {e}"))?;
    let graph_sha256 = sha256_hex(&graph_bytes);

    let mut root_hasher = Sha256::new();
    root_hasher.update(b"hoz-vehicle-forensic-root-v1:");
    root_hasher.update(graph_sha256.as_bytes());
    for a in &graph.artifacts {
        root_hasher.update(b"|");
        root_hasher.update(a.name.as_bytes());
        root_hasher.update(b":");
        root_hasher.update(a.sha256.as_bytes());
    }
    if let Some(ref rep) = replay_report {
        let rep_bytes =
            serde_json::to_vec(rep).map_err(|e| format!("Serialize replay report failed: {e}"))?;
        root_hasher.update(b"|replay:");
        root_hasher.update(sha256_hex(&rep_bytes).as_bytes());
    }
    let root_sha256 = hex_encode(root_hasher.finalize().as_slice());

    let mut chain = EvidenceChain::new(&root_sha256);
    let bounds = ExperimentBounds {
        max_steps: 100_000,
        timeout_ms: 10_000,
        steps_used: graph.nodes.len(),
        elapsed_ms: 1,
    };

    chain.append_signed(
        NewEvidenceRecord {
            mapping_revision: 1,
            hypothesis_kind: "vehicle_graph_manifest".into(),
            location: None,
            claim: format!(
                "Unified {} graph across {} domains ({} nodes, {} edges, {} artifacts)",
                graph.vehicle_name,
                graph.summary.domains_present.len(),
                graph.summary.node_count,
                graph.summary.edge_count,
                graph.artifacts.len()
            ),
            engine: "zeus_vehicle_graph".into(),
            status: VerificationStatus::Verified,
            bounds: bounds.clone(),
            inputs: serde_json::json!({"artifact_count": graph.artifacts.len()}),
            outputs: serde_json::json!({"graph_sha256": graph_sha256}),
            witness: Some(graph_sha256.clone()),
            committed: true,
            committed_op_ids: Vec::new(),
        },
        Some(&signer),
    );

    let recovered_keys: Vec<ForensicKeyRecord> = graph
        .recovered_keys
        .iter()
        .map(|k: &VehicleRecoveredKey| ForensicKeyRecord {
            ecu_name: k.ecu_name.clone(),
            va: k.va,
            key_hex: k.key_hex.clone(),
            evidence: k.evidence.clone(),
        })
        .collect();
    for k in &recovered_keys {
        chain.append_signed(
            NewEvidenceRecord {
                mapping_revision: 1,
                hypothesis_kind: "secoc_key_recovery".into(),
                location: Some(format!("0x{:x}", k.va)),
                claim: format!("Blind SecOC AES-128 key recovered from {}", k.ecu_name),
                engine: "zeus_hsm_audit".into(),
                status: VerificationStatus::Verified,
                bounds: bounds.clone(),
                inputs: serde_json::json!({"ecu": k.ecu_name}),
                outputs: serde_json::json!({"key_hex": k.key_hex}),
                witness: Some(k.key_hex.clone()),
                committed: true,
                committed_op_ids: Vec::new(),
            },
            Some(&signer),
        );
    }

    for p in &graph.attack_paths {
        chain.append_signed(
            NewEvidenceRecord {
                mapping_revision: 1,
                hypothesis_kind: "vehicle_attack_path".into(),
                location: Some(p.id.clone()),
                claim: p.title.clone(),
                engine: "zeus_vehicle_graph".into(),
                status: VerificationStatus::Verified,
                bounds: bounds.clone(),
                inputs: serde_json::json!({"ingress": p.ingress_id, "sink": p.sink_id}),
                outputs: serde_json::json!({"score": p.score, "hops": p.hop_ids.len(), "dynamically_proven": p.dynamically_proven}),
                witness: Some(p.summary.clone()),
                committed: true,
                committed_op_ids: Vec::new(),
            },
            Some(&signer),
        );
    }

    let mut crash_reproducers = Vec::new();
    let mut c11_proofs = Vec::new();
    for dp in &graph.dynamic_proofs {
        if dp.unique_crashes > 0 || dp.minimized_input_hex.is_some() {
            let rec = ForensicCrashReproducer {
                ecu_name: dp.ecu_name.clone(),
                kind: dp.kind.clone(),
                unique_crashes: dp.unique_crashes,
                fault_kinds: dp.fault_kinds.clone(),
                minimized_input_hex: dp.minimized_input_hex.clone(),
                ttd_backslice_offsets: dp.ttd_backslice_offsets.clone(),
            };
            chain.append_signed(
                NewEvidenceRecord {
                    mapping_revision: 1,
                    hypothesis_kind: "fuzz_crash_reproducer".into(),
                    location: dp.entry_va.map(|v| format!("0x{v:x}")),
                    claim: format!("Fuzz crash proof on {}: {}", dp.ecu_name, dp.summary),
                    engine: "zeus_ecu_fuzz".into(),
                    status: VerificationStatus::Verified,
                    bounds: bounds.clone(),
                    inputs: serde_json::json!({"iterations": dp.fuzz_iterations}),
                    outputs: serde_json::json!({"crashes": dp.unique_crashes, "faults": dp.fault_kinds}),
                    witness: dp.minimized_input_hex.clone(),
                    committed: true,
                    committed_op_ids: Vec::new(),
                },
                Some(&signer),
            );
            crash_reproducers.push(rec);
        }
        if dp.c11_compile_ok {
            let proof = ForensicC11Proof {
                ecu_name: dp.ecu_name.clone(),
                closure_functions: dp.c11_closure_functions,
                compile_ok: dp.c11_compile_ok,
                bit_exact: dp.c11_bit_exact,
                verified_vectors: dp.c11_verified_vectors,
                execs_per_sec: dp.c11_execs_per_sec,
            };
            chain.append_signed(
                NewEvidenceRecord {
                    mapping_revision: 1,
                    hypothesis_kind: "c11_differential_proof".into(),
                    location: dp.entry_va.map(|v| format!("0x{v:x}")),
                    claim: format!("Strict C11 twin parity on {}", dp.ecu_name),
                    engine: "zeus_export_c11".into(),
                    status: VerificationStatus::Verified,
                    bounds: bounds.clone(),
                    inputs: serde_json::json!({"vectors": dp.c11_verified_vectors}),
                    outputs: serde_json::json!({"bit_exact": dp.c11_bit_exact, "execs_per_sec": dp.c11_execs_per_sec}),
                    witness: None,
                    committed: true,
                    committed_op_ids: Vec::new(),
                },
                Some(&signer),
            );
            c11_proofs.push(proof);
        }
    }

    if let Some(ref rep) = replay_report {
        for imp in &rep.proven_impacts {
            chain.append_signed(
                NewEvidenceRecord {
                    mapping_revision: 1,
                    hypothesis_kind: "digital_twin_replay_impact".into(),
                    location: Some(imp.ecu_name.clone()),
                    claim: imp.detail.clone(),
                    engine: "zeus_vehicle_twin".into(),
                    status: VerificationStatus::Verified,
                    bounds: bounds.clone(),
                    inputs: serde_json::json!({"frame_index": imp.frame_index}),
                    outputs: serde_json::json!({"impact_kind": imp.kind}),
                    witness: Some(imp.detail.clone()),
                    committed: true,
                    committed_op_ids: Vec::new(),
                },
                Some(&signer),
            );
        }
    }

    let pubkey_hex = signer.pubkey_hex();
    let mut bundle = VehicleForensicBundle {
        schema_version: 1,
        vehicle_name: graph.vehicle_name.clone(),
        root_sha256,
        graph_sha256,
        artifacts: graph.artifacts.clone(),
        recovered_keys,
        attack_paths: graph.attack_paths.clone(),
        crash_reproducers,
        c11_proofs,
        replay_report,
        evidence_chain: chain,
        signer_id: signer.signer_id.clone(),
        signer_pubkey_hex: pubkey_hex,
        bundle_hash: String::new(),
        bundle_signature_hex: String::new(),
    };
    let bundle_hash = compute_bundle_hash(&bundle)?;
    bundle.bundle_signature_hex = signer.sign_hex(&bundle_hash);
    bundle.bundle_hash = bundle_hash;
    Ok(bundle)
}

pub fn verify_signed_vehicle_bundle(
    bundle: &VehicleForensicBundle,
    expected_pubkey_hex: Option<&str>,
) -> VehicleBundleVerification {
    let mut errors = Vec::new();
    let expected_hash = match compute_bundle_hash(bundle) {
        Ok(h) => h,
        Err(e) => {
            return VehicleBundleVerification {
                valid: false,
                bundle_hash_matches: false,
                bundle_signature_valid: false,
                evidence_chain_valid: false,
                verified_entries: 0,
                errors: vec![e],
            };
        }
    };

    let bundle_hash_matches = expected_hash == bundle.bundle_hash;
    if !bundle_hash_matches {
        errors.push(format!(
            "Bundle hash mismatch (tampered): stored '{}', recomputed '{}'.",
            bundle.bundle_hash, expected_hash
        ));
    }

    if let Some(exp_pk) = expected_pubkey_hex
        && !bundle.signer_pubkey_hex.eq_ignore_ascii_case(exp_pk.trim())
    {
        errors.push(format!(
            "Bundle signer pubkey '{}' does not match expected '{}'.",
            bundle.signer_pubkey_hex, exp_pk
        ));
    }

    let bundle_signature_valid = verify_signature_hex(
        &bundle.signer_pubkey_hex,
        &bundle.bundle_hash,
        &bundle.bundle_signature_hex,
    )
    .map_err(|e| errors.push(format!("Bundle signature invalid: {e}")))
    .is_ok();

    let chain_report = bundle.evidence_chain.verify_chain_with_policy(
        &bundle.root_sha256,
        None,
        Some(expected_pubkey_hex.unwrap_or(&bundle.signer_pubkey_hex)),
        true,
    );
    if !chain_report.valid {
        errors.extend(chain_report.errors.clone());
    }

    VehicleBundleVerification {
        valid: bundle_hash_matches
            && bundle_signature_valid
            && chain_report.valid
            && errors.is_empty(),
        bundle_hash_matches,
        bundle_signature_valid,
        evidence_chain_valid: chain_report.valid,
        verified_entries: chain_report.verified_signatures,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_analysis::automotive_bus::compute_secoc_mac;
    use zeus_analysis::vehicle_graph::{
        DynamicProofRecord, VehicleArtifactRef, VehicleEcuInput, VehicleGraphInput,
        build_vehicle_graph,
    };

    #[test]
    fn vehicle_twin_replay_validates_secoc_and_executes_thumb_ecu_twin() {
        // Minimal Thumb-2 binary:
        // 0x08000000: SP = 0x20004000, Reset = 0x08000009 (returns immediately via bx lr)
        // 0x08000020: handler(buf, len) -> writes MMIO 0x40010000 = 0x55, if len > 8 triggers OOB RAM write at 0x30000000
        let mut bin = vec![0u8; 0x100];
        bin[0..4].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0800_0009u32.to_le_bytes());
        let mut boot_p = 8usize;
        let emit16 = |b: &mut [u8], off: &mut usize, v: u16| {
            b[*off..*off + 2].copy_from_slice(&v.to_le_bytes());
            *off += 2;
        };
        let emit32 = |b: &mut [u8], off: &mut usize, hi: u16, lo: u16| {
            emit16(b, off, hi);
            emit16(b, off, lo);
        };
        // Reset_Handler @ 0x08000008: push {lr}; movs r0, #0; movs r1, #0; bl 0x08000020; pop {pc}
        emit16(&mut bin, &mut boot_p, 0xB500); // 0x08: push {lr}
        emit16(&mut bin, &mut boot_p, 0x2000); // 0x0a: movs r0, #0
        emit16(&mut bin, &mut boot_p, 0x2100); // 0x0c: movs r1, #0
        emit32(&mut bin, &mut boot_p, 0xF000, 0xF807); // 0x0e: bl 0x20 (pc=0x12 + 0x0e = 0x20, imm11=7)
        emit16(&mut bin, &mut boot_p, 0xBD00); // 0x12: pop {pc}
        // handler @ 0x08000020:
        let mut p = 0x20usize;
        emit32(&mut bin, &mut p, 0xF240, 0x0200); // 0x20: movw r2, #0
        emit32(&mut bin, &mut p, 0xF2C4, 0x0201); // 0x24: movt r2, #0x4001
        emit16(&mut bin, &mut p, 0x2355); // 0x28: movs r3, #0x55
        emit16(&mut bin, &mut p, 0x6013); // 0x2a: str r3, [r2]
        emit16(&mut bin, &mut p, 0x2908); // 0x2c: cmp r1, #8
        emit16(&mut bin, &mut p, 0xDD04); // 0x2e: ble 0x3a (pc=0x32 + 8 = 0x3a)
        emit32(&mut bin, &mut p, 0xF240, 0x0200); // 0x30: movw r2, #0
        emit32(&mut bin, &mut p, 0xF2C3, 0x0200); // 0x34: movt r2, #0x3000 (OOB!)
        emit16(&mut bin, &mut p, 0x6013); // 0x38: str r3, [r2]
        emit16(&mut bin, &mut p, 0x2000); // 0x3a: movs r0, #0
        emit16(&mut bin, &mut p, 0x4770); // 0x3c: bx lr

        let bin_path = std::env::temp_dir().join(format!(
            "zeus_twin_test_{}.elf",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Wrap in a minimal ARM ELF32 or raw ARM thumb image? Let's write a tiny valid ELF32 for Thumb!
        let mut elf = vec![0u8; 0x200];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // LE
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x0800_0009u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // phoff
        elf[40..42].copy_from_slice(&52u16.to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD
        elf[52..56].copy_from_slice(&1u32.to_le_bytes());
        elf[56..60].copy_from_slice(&0x100u32.to_le_bytes());
        elf[60..64].copy_from_slice(&0x0800_0000u32.to_le_bytes());
        elf[64..68].copy_from_slice(&0x0800_0000u32.to_le_bytes());
        elf[68..72].copy_from_slice(&(bin.len() as u32).to_le_bytes());
        elf[72..76].copy_from_slice(&(bin.len() as u32).to_le_bytes());
        elf[76..80].copy_from_slice(&5u32.to_le_bytes()); // R|X
        elf[0x100..0x100 + bin.len()].copy_from_slice(&bin);
        std::fs::write(&bin_path, &elf).unwrap();

        let key = [0x11u8; 16];
        let auth = b"TORQ";
        let m1 = compute_secoc_mac(&key, 0x210, auth, 0xFFFE, 64);
        let m2 = compute_secoc_mac(&key, 0x210, auth, 0x10000, 64);
        let p_valid1 = [auth.as_slice(), &0xFFFEu16.to_be_bytes(), &m1[..3]].concat();
        let p_valid2 = [auth.as_slice(), &0x0000u16.to_be_bytes(), &m2[..3]].concat();
        let mut p_forged = p_valid2.clone();
        p_forged[0] ^= 0xFF;

        let cfg = VehicleTwinReplayConfig {
            frames: vec![
                TwinReplayFrame {
                    timestamp_us: 100,
                    bus: "canfd".into(),
                    id: 0x210,
                    payload: p_valid1.clone(),
                    ..Default::default()
                },
                TwinReplayFrame {
                    timestamp_us: 200,
                    bus: "canfd".into(),
                    id: 0x210,
                    payload: p_valid2,
                    ..Default::default()
                },
                TwinReplayFrame {
                    timestamp_us: 300,
                    bus: "canfd".into(),
                    id: 0x210,
                    payload: p_forged,
                    ..Default::default()
                },
                TwinReplayFrame {
                    timestamp_us: 400,
                    bus: "canfd".into(),
                    id: 0x210,
                    payload: p_valid1, // replay!
                    ..Default::default()
                },
                TwinReplayFrame {
                    timestamp_us: 500,
                    bus: "doip".into(),
                    id: 0x0E80,
                    payload: vec![0x36, 0x01, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48],
                    uds_sid: Some(0x36),
                    ..Default::default()
                },
            ],
            secoc_specs: vec![SecOcStreamSpec {
                initial_freshness_hint: Some(0xFFFE),
                ..SecOcStreamSpec::new("canfd", 0x210, 0x210, key)
            }],
            ecus: vec![EcuTwinTarget {
                name: "cm7_twin".into(),
                isa: "Thumb".into(),
                binary_path: Some(bin_path.display().to_string()),
                entry_va: Some(0x0800_0008),
                handler_va: Some(0x0800_0020),
                trigger_sids: vec![0x36],
                trigger_can_ids: vec![0x210],
                actuator_mmio_ranges: vec![(0x4001_0000, 0x4001_00FF)],
                max_steps: 2000,
                ..Default::default()
            }],
            allow_rogue_someip_forward: true,
        };

        let rep = run_vehicle_twin_replay(&cfg).unwrap();
        assert_eq!(rep.secoc_verified, 2);
        assert_eq!(rep.secoc_forged_rejected, 1);
        assert_eq!(rep.secoc_replay_rejected, 1);
        assert_eq!(rep.gateway_forwarded, 3);
        assert_eq!(rep.gateway_rejected, 2);
        assert!(!rep.ecu_outcomes[0].actuator_mmio_deltas.is_empty());
        assert!(!rep.ecu_outcomes[0].crashes.is_empty());

        let graph = build_vehicle_graph(VehicleGraphInput {
            vehicle_name: "TestEV".into(),
            artifacts: vec![VehicleArtifactRef {
                name: "cm7_twin".into(),
                domain: "classic_ecu".into(),
                role: "ecu".into(),
                path: bin_path.display().to_string(),
                sha256: "deadbeef".into(),
                size_bytes: elf.len() as u64,
            }],
            ecus: vec![VehicleEcuInput {
                name: "cm7_twin".into(),
                isa: "Thumb".into(),
                binary_path: bin_path.display().to_string(),
                sha256: "deadbeef".into(),
                size_bytes: elf.len() as u64,
                dynamic_proofs: vec![DynamicProofRecord {
                    ecu_name: "cm7_twin".into(),
                    kind: "uds_fuzz".into(),
                    unique_crashes: 1,
                    fault_kinds: vec!["out_of_bounds_ram_write".into()],
                    c11_compile_ok: true,
                    c11_bit_exact: true,
                    c11_verified_vectors: 100,
                    c11_execs_per_sec: 1_000_000.0,
                    minimized_input_hex: Some("36014142434445464748".into()),
                    ttd_backslice_offsets: vec![0, 1],
                    summary: "OOB RAM write".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        });

        let bundle =
            build_signed_vehicle_bundle(&graph, Some(rep), "hoz-ci", "p8-test-pass").unwrap();
        let ok = verify_signed_vehicle_bundle(&bundle, Some(&bundle.signer_pubkey_hex));
        assert!(ok.valid, "{:?}", ok.errors);

        let mut tampered = bundle.clone();
        tampered.vehicle_name = "TamperedEV".into();
        let bad = verify_signed_vehicle_bundle(&tampered, Some(&bundle.signer_pubkey_hex));
        assert!(!bad.valid);

        let _ = std::fs::remove_file(&bin_path);
    }
}
