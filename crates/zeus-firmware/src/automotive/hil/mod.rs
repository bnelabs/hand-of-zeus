#![forbid(unsafe_code)]

pub mod mitm;
pub mod restbus;
pub mod transports;
pub mod tx_sign;

pub use mitm::{FaultRule, MitmBridge, MitmRunReport};
pub use restbus::{JitterStats, RestbusEngine, RestbusRunReport, RestbusScheduleItem};
pub use transports::{
    BusTransport, LivePcapngRecorder, SlcanTcpTransport, SocketCanDTransport, TcpDoIpTransport,
    UdpEthBusTransport, UdpWireMode, VirtualBusHub, VirtualBusPort,
};
pub use tx_sign::{
    E2eTxSigner, SecOcTxSigner, decode_zeus_probe_packet, encode_dbc_signals, encode_doip_diag,
    encode_eth_ipv4_udp, encode_fibex_signals, encode_flexray_linktype_210, encode_slcan_line,
    encode_socketcan_can_or_fd, encode_socketcan_canxl, encode_socketcand_send, encode_someip,
    encode_someip_sd_offer, encode_zeus_probe_packet, parse_slcan_line, parse_socketcand_frame,
    patch_dbc_signals_in_place,
};

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HilBusKind {
    Can,
    CanFd,
    CanXl,
    FlexRay,
    Lin,
    EthernetSomeIp,
    EthernetDoIp,
    EthernetXcp,
}

impl HilBusKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Can => "can",
            Self::CanFd => "canfd",
            Self::CanXl => "canxl",
            Self::FlexRay => "flexray",
            Self::Lin => "lin",
            Self::EthernetSomeIp => "ethernet_someip",
            Self::EthernetDoIp => "ethernet_doip",
            Self::EthernetXcp => "ethernet_xcp",
        }
    }

    pub fn to_wire_u8(self) -> u8 {
        match self {
            Self::Can => 1,
            Self::CanFd => 2,
            Self::CanXl => 3,
            Self::FlexRay => 4,
            Self::Lin => 5,
            Self::EthernetSomeIp => 6,
            Self::EthernetDoIp => 7,
            Self::EthernetXcp => 8,
        }
    }

    pub fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Can),
            2 => Some(Self::CanFd),
            3 => Some(Self::CanXl),
            4 => Some(Self::FlexRay),
            5 => Some(Self::Lin),
            6 => Some(Self::EthernetSomeIp),
            7 => Some(Self::EthernetDoIp),
            8 => Some(Self::EthernetXcp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HilFrame {
    pub timestamp_us: u64,
    pub bus: HilBusKind,
    pub channel: u8,
    pub id: u32,
    #[serde(default)]
    pub extended: bool,
    #[serde(default)]
    pub fd: bool,
    #[serde(default)]
    pub brs: bool,
    #[serde(default)]
    pub vcid: u8,
    #[serde(default)]
    pub sdt: u8,
    #[serde(default)]
    pub cycle: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<[u8; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<[u8; 4]>,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl HilFrame {
    pub fn can(timestamp_us: u64, id: u32, payload: Vec<u8>, fd: bool) -> Self {
        Self {
            timestamp_us,
            bus: if fd {
                HilBusKind::CanFd
            } else {
                HilBusKind::Can
            },
            channel: 0,
            id,
            extended: id > 0x7FF,
            fd,
            brs: fd,
            vcid: 0,
            sdt: 0,
            cycle: 0,
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            payload,
            tags: Vec::new(),
        }
    }

    pub fn canxl(timestamp_us: u64, priority_id: u32, sdt: u8, vcid: u8, payload: Vec<u8>) -> Self {
        Self {
            timestamp_us,
            bus: HilBusKind::CanXl,
            channel: 0,
            id: priority_id & 0x7FF,
            extended: false,
            fd: true,
            brs: true,
            vcid,
            sdt,
            cycle: 0,
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            payload,
            tags: Vec::new(),
        }
    }

    pub fn flexray(
        timestamp_us: u64,
        slot_id: u16,
        cycle: u8,
        channel: u8,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            timestamp_us,
            bus: HilBusKind::FlexRay,
            channel,
            id: u32::from(slot_id),
            extended: false,
            fd: false,
            brs: false,
            vcid: 0,
            sdt: 0,
            cycle: cycle & 0x3F,
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            payload,
            tags: Vec::new(),
        }
    }

    pub fn push_tag(&mut self, tag: &str) {
        if !self.tags.iter().any(|t| t == tag) {
            self.tags.push(tag.to_owned());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    #[serde(default)]
    pub allow_live_tx: bool,
    #[serde(default)]
    pub allowed_ids: BTreeSet<u32>,
    #[serde(default)]
    pub blocked_ids: BTreeSet<u32>,
    #[serde(default = "default_max_fps")]
    pub max_frames_per_sec: u32,
    #[serde(default)]
    pub signal_clamps: BTreeMap<String, (f64, f64)>,
    #[serde(default)]
    pub watchdog_timeout_ms: u64,
}

fn default_max_fps() -> u32 {
    20_000
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            allow_live_tx: false,
            allowed_ids: BTreeSet::new(),
            blocked_ids: BTreeSet::new(),
            max_frames_per_sec: default_max_fps(),
            signal_clamps: BTreeMap::new(),
            watchdog_timeout_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SafetyAuditEvent {
    pub timestamp_us: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SafetyInterlock {
    pub policy: SafetyPolicy,
    kill_switch: Arc<AtomicBool>,
    last_kick_ms: u64,
    window_start_us: u64,
    window_count: u32,
    pub events: Vec<SafetyAuditEvent>,
}

impl SafetyInterlock {
    pub fn new(policy: SafetyPolicy) -> Self {
        Self {
            policy,
            kill_switch: Arc::new(AtomicBool::new(false)),
            last_kick_ms: 0,
            window_start_us: 0,
            window_count: 0,
            events: Vec::new(),
        }
    }

    pub fn kill_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.kill_switch)
    }

    pub fn is_killed(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst)
    }

    pub fn trip_kill_switch(&mut self, now_us: u64, reason: &str) {
        self.kill_switch.store(true, Ordering::SeqCst);
        self.events.push(SafetyAuditEvent {
            timestamp_us: now_us,
            kind: "kill_switch_tripped".into(),
            id: None,
            detail: reason.to_owned(),
        });
    }

    pub fn reset_kill_switch(&mut self) {
        self.kill_switch.store(false, Ordering::SeqCst);
    }

    pub fn kick_watchdog(&mut self, now_ms: u64) {
        self.last_kick_ms = now_ms;
    }

    pub fn check_watchdog(&mut self, now_ms: u64) -> Result<(), String> {
        if self.policy.watchdog_timeout_ms > 0
            && now_ms.saturating_sub(self.last_kick_ms) > self.policy.watchdog_timeout_ms
        {
            self.trip_kill_switch(
                now_ms.saturating_mul(1000),
                "HIL safety watchdog timeout expired",
            );
            return Err("HIL safety watchdog timeout expired; kill switch tripped.".into());
        }
        Ok(())
    }

    pub fn clamp_signal(&mut self, now_us: u64, signal_name: &str, value: f64) -> f64 {
        if let Some(&(lo, hi)) = self.policy.signal_clamps.get(signal_name) {
            let min_v = lo.min(hi);
            let max_v = lo.max(hi);
            if value < min_v || value > max_v {
                let clamped = value.clamp(min_v, max_v);
                self.events.push(SafetyAuditEvent {
                    timestamp_us: now_us,
                    kind: "signal_clamped".into(),
                    id: None,
                    detail: format!(
                        "{signal_name} clamped from {value:.4} to {clamped:.4} [{min_v:.4}, {max_v:.4}]"
                    ),
                });
                return clamped;
            }
        }
        value
    }

    pub fn authorize_tx(
        &mut self,
        frame: &HilFrame,
        is_external_tx: bool,
        now_us: u64,
    ) -> Result<(), String> {
        if self.is_killed() {
            self.events.push(SafetyAuditEvent {
                timestamp_us: now_us,
                kind: "blocked_by_kill_switch".into(),
                id: Some(frame.id),
                detail: format!("TX blocked on ID 0x{:X}: kill switch active", frame.id),
            });
            return Err("HIL TX blocked: kill switch is active.".into());
        }
        if is_external_tx && !self.policy.allow_live_tx {
            self.events.push(SafetyAuditEvent {
                timestamp_us: now_us,
                kind: "live_tx_opt_in_required".into(),
                id: Some(frame.id),
                detail: format!(
                    "External TX rejected for ID 0x{:X}: allow_live_tx is false",
                    frame.id
                ),
            });
            return Err(
                "External hardware/network TX requires explicit allow_live_tx=true opt-in.".into(),
            );
        }
        if self.policy.blocked_ids.contains(&frame.id) {
            self.events.push(SafetyAuditEvent {
                timestamp_us: now_us,
                kind: "blocked_id".into(),
                id: Some(frame.id),
                detail: format!("ID 0x{:X} is on safety blocked_ids list", frame.id),
            });
            return Err(format!(
                "HIL TX blocked: ID 0x{:X} is explicitly blocked.",
                frame.id
            ));
        }
        if !self.policy.allowed_ids.is_empty() && !self.policy.allowed_ids.contains(&frame.id) {
            self.events.push(SafetyAuditEvent {
                timestamp_us: now_us,
                kind: "not_in_allowlist".into(),
                id: Some(frame.id),
                detail: format!("ID 0x{:X} missing from allowed_ids", frame.id),
            });
            return Err(format!(
                "HIL TX blocked: ID 0x{:X} is not in safety allowed_ids allowlist.",
                frame.id
            ));
        }
        if self.policy.max_frames_per_sec > 0 {
            if now_us.saturating_sub(self.window_start_us) >= 1_000_000 {
                self.window_start_us = now_us;
                self.window_count = 0;
            }
            if self.window_count >= self.policy.max_frames_per_sec {
                self.events.push(SafetyAuditEvent {
                    timestamp_us: now_us,
                    kind: "rate_limited".into(),
                    id: Some(frame.id),
                    detail: format!(
                        "Rate limit {} fps exceeded for ID 0x{:X}",
                        self.policy.max_frames_per_sec, frame.id
                    ),
                });
                return Err(format!(
                    "HIL TX rate limited ({} fps max).",
                    self.policy.max_frames_per_sec
                ));
            }
            self.window_count += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automotive::{
        E2eProfileKind, SecOcStreamSpec, SecOcStreamVerifier, StreamingE2eAuditor,
        decode_flexray_frame_signals, decode_frame_signals, parse_capture_p6, parse_dbc,
        parse_fibex,
    };

    #[test]
    fn safety_interlock_enforces_opt_in_allowlist_blocklist_clamp_rate_and_kill_switch() {
        let mut policy = SafetyPolicy {
            allow_live_tx: false,
            max_frames_per_sec: 2,
            ..Default::default()
        };
        policy.allowed_ids.insert(0x100);
        policy.blocked_ids.insert(0x666);
        policy
            .signal_clamps
            .insert("TorqueNm".into(), (-50.0, 50.0));
        let mut il = SafetyInterlock::new(policy);

        let f_ok = HilFrame::can(100, 0x100, vec![0; 8], false);
        assert!(il.authorize_tx(&f_ok, true, 100).is_err());
        assert!(il.authorize_tx(&f_ok, false, 100).is_ok());
        assert!(il.authorize_tx(&f_ok, false, 200).is_ok());
        assert!(il.authorize_tx(&f_ok, false, 300).is_err());

        let f_other = HilFrame::can(1_200_000, 0x200, vec![0; 8], false);
        assert!(il.authorize_tx(&f_other, false, 1_200_000).is_err());
        let f_blocked = HilFrame::can(1_200_000, 0x666, vec![0; 8], false);
        assert!(il.authorize_tx(&f_blocked, false, 1_200_000).is_err());

        assert!((il.clamp_signal(1_200_000, "TorqueNm", 120.0) - 50.0).abs() < 1e-6);
        il.trip_kill_switch(1_300_000, "test");
        assert!(il.is_killed());
        assert!(il.authorize_tx(&f_ok, false, 1_300_000).is_err());
    }

    #[test]
    fn dbc_and_fibex_signal_encoding_roundtrips_with_clamping() {
        let dbc = parse_dbc(
            r#"
BO_ 256 EngineData: 8 EMS
 SG_ EngineSpeed : 0|16@1+ (0.25,0) [0|8000] "rpm" Vector__XXX
 SG_ CoolantTemp : 23|8@0- (1,-40) [-40|215] "C" Vector__XXX
"#,
        )
        .expect("dbc");
        let mut policy = SafetyPolicy::default();
        policy
            .signal_clamps
            .insert("EngineSpeed".into(), (0.0, 2500.0));
        let mut il = SafetyInterlock::new(policy);
        let mut vals = BTreeMap::new();
        vals.insert("EngineSpeed".into(), 9000.0);
        vals.insert("CoolantTemp".into(), 35.0);
        let (pay, evs) = encode_dbc_signals(&dbc.messages[0], &vals, 100, Some(&mut il)).unwrap();
        assert_eq!(evs.len(), 1);
        let decoded = decode_frame_signals(&dbc.messages[0], &pay);
        assert!((decoded["EngineSpeed"] - 2500.0).abs() < 1e-6);
        assert!((decoded["CoolantTemp"] - 35.0).abs() < 1e-6);

        let fibex = parse_fibex(
            r#"<fx:FIBEX xmlns:fx="http://www.asam.net/xml/fbx">
  <fx:ELEMENTS>
    <fx:CLUSTERS><fx:CLUSTER ID="c1"><fx:SHORT-NAME>Ch</fx:SHORT-NAME><fx:PROTOCOL>FlexRay</fx:PROTOCOL></fx:CLUSTER></fx:CLUSTERS>
    <fx:CHANNELS><fx:CHANNEL ID="chA"><fx:SHORT-NAME>A</fx:SHORT-NAME>
      <fx:FRAME-TRIGGERINGS><fx:FRAME-TRIGGERING ID="ft1">
        <fx:TIMINGS><fx:CYCLICALLY-TIMING><fx:CYCLE-COUNTER>0</fx:CYCLE-COUNTER><fx:REPETITION-CYCLE>1</fx:REPETITION-CYCLE></fx:CYCLICALLY-TIMING></fx:TIMINGS>
        <fx:IDENTIFIER><fx:IDENTIFIER-VALUE>10</fx:IDENTIFIER-VALUE></fx:IDENTIFIER>
        <fx:FRAME-REF ID-REF="fr1"/>
      </fx:FRAME-TRIGGERING></fx:FRAME-TRIGGERINGS>
    </fx:CHANNEL></fx:CHANNELS>
    <fx:FRAMES><fx:FRAME ID="fr1"><fx:SHORT-NAME>Chassis</fx:SHORT-NAME><fx:BYTE-LENGTH>8</fx:BYTE-LENGTH>
      <fx:PDU-INSTANCES><fx:PDU-INSTANCE ID="pi1"><fx:PDU-REF ID-REF="p1"/><fx:BYTE-OFFSET>0</fx:BYTE-OFFSET></fx:PDU-INSTANCE></fx:PDU-INSTANCES>
    </fx:FRAME></fx:FRAMES>
    <fx:PDUS><fx:PDU ID="p1"><fx:SHORT-NAME>SteerPdu</fx:SHORT-NAME><fx:BYTE-LENGTH>8</fx:BYTE-LENGTH>
      <fx:SIGNAL-INSTANCES><fx:SIGNAL-INSTANCE ID="si1"><fx:SIGNAL-REF ID-REF="s1"/><fx:BIT-POSITION>0</fx:BIT-POSITION></fx:SIGNAL-INSTANCE></fx:SIGNAL-INSTANCES>
    </fx:PDU></fx:PDUS>
    <fx:SIGNALS><fx:SIGNAL ID="s1"><fx:SHORT-NAME>SteeringAngle</fx:SHORT-NAME><fx:CODING-REF ID-REF="cd1"/></fx:SIGNAL></fx:SIGNALS>
    <fx:CODINGS><fx:CODING ID="cd1"><fx:CODED-TYPE fx:BASE-DATA-TYPE="A_INT16"><fx:BIT-LENGTH>16</fx:BIT-LENGTH></fx:CODED-TYPE>
      <fx:COMPU-METHODS><fx:COMPU-METHOD><fx:COMPU-INTERNAL-TO-PHYS><fx:COMPU-SCALES><fx:COMPU-SCALE>
        <fx:COMPU-RATIONAL-COEFFS><fx:COMPU-NUMERATOR><fx:V>0</fx:V><fx:V>0.1</fx:V></fx:COMPU-NUMERATOR></fx:COMPU-RATIONAL-COEFFS>
      </fx:COMPU-SCALE></fx:COMPU-SCALES></fx:COMPU-INTERNAL-TO-PHYS></fx:COMPU-METHOD></fx:COMPU-METHODS>
    </fx:CODING></fx:CODINGS>
  </fx:ELEMENTS>
</fx:FIBEX>"#,
        )
        .expect("fibex");
        let pdu = &fibex.triggerings[0].pdus[0].1;
        let mut fvals = BTreeMap::new();
        fvals.insert("SteeringAngle".into(), -15.0);
        let (fpay, _) = encode_fibex_signals(pdu, &fvals, 0, None).unwrap();
        let fr_frame = crate::automotive::FlexRayFrame {
            timestamp_s: 0.0,
            slot_id: 10,
            cycle: 0,
            channel: crate::automotive::FlexRayChannel::A,
            segment: crate::automotive::FlexRaySegment::Static,
            payload_preamble: false,
            null_frame: false,
            sync_frame: false,
            startup_frame: false,
            payload_length: fpay.len() as u8,
            header_crc: 0,
            header_crc_valid: true,
            frame_crc: None,
            frame_crc_valid: None,
            payload: fpay,
        };
        let dec = decode_flexray_frame_signals(&fibex, &fr_frame);
        assert_eq!(dec.len(), 1);
        assert!((dec[0].physical - (-15.0)).abs() < 1e-6);
    }

    #[test]
    fn all_six_e2e_tx_signers_verify_in_streaming_auditor() {
        let configs = [
            (0x101u32, E2eProfileKind::Profile1, 0x0101u32, 8usize),
            (0x102, E2eProfileKind::Profile2, 0x42, 8),
            (0x104, E2eProfileKind::Profile4, 0x0000_1004, 16),
            (0x105, E2eProfileKind::Profile5, 0x0505, 8),
            (0x106, E2eProfileKind::Profile6, 0x0606, 12),
            (0x107, E2eProfileKind::Profile7, 0x0000_0707, 24),
        ];
        let mut auditor = StreamingE2eAuditor::default();
        for (id, prof, did, len) in configs {
            let mut signer = E2eTxSigner::new(prof, did);
            for i in 0..8 {
                let mut pay = vec![0xAA; len];
                signer.sign_in_place(&mut pay);
                auditor.ingest("canfd", id, i as f64 * 0.01, &pay);
            }
        }
        let rep = auditor.finish();
        assert_eq!(rep.protected_streams, 6);
        assert_eq!(rep.total_protected_frames, 48);
        assert_eq!(rep.total_valid_frames, 48);
        assert_eq!(rep.total_crc_errors, 0);
        assert_eq!(rep.total_counter_jumps, 0);
    }

    #[test]
    fn secoc_tx_signer_verifies_across_rollover_in_secoc_verifier() {
        let mut spec = SecOcStreamSpec::new(
            "canfd",
            0x210,
            0x0210,
            [
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ],
        );
        spec.initial_freshness_hint = Some(0xFFFE);
        let mut tx = SecOcTxSigner::new(spec.clone());
        let mut rx = SecOcStreamVerifier::new(vec![spec]);
        for i in 0..6 {
            let (pay, _fv) = tx.sign_authentic(b"TRQ_OK!!");
            rx.verify_frame("canfd", 0x210, i as f64 * 0.01, &pay);
        }
        let rep = rx.finish();
        assert_eq!(rep.valid_frames, 6);
        assert_eq!(rep.mac_mismatches, 0);
        assert_eq!(rep.freshness_replays, 0);
        assert_eq!(rep.streams[0].rollovers_handled, 1);
    }

    #[test]
    fn restbus_and_mitm_with_live_pcapng_recording_and_replay() {
        let td = tempfile::tempdir().unwrap();
        let pcap_path = td.path().join("hil_mitm.pcapng");
        let dbc = parse_dbc(
            r#"
BO_ 528 TorqueCmd: 8 GW
 SG_ TorqueNm : 0|16@1- (0.1,0) [-100|100] "Nm" ECU
"#,
        )
        .unwrap();
        let mut secoc_spec = SecOcStreamSpec::new("can", 0x210, 0x0210, [0x42; 16]);
        secoc_spec.initial_freshness_hint = Some(1);
        let hub_in = VirtualBusHub::new();
        let hub_out = VirtualBusHub::new();
        let mut port_tx = hub_in.attach("restbus_tx");
        let mut port_mitm_a = hub_in.attach("mitm_a");
        let mut port_mitm_b = hub_out.attach("mitm_b");
        let mut port_ecu = hub_out.attach("ecu_rx");

        let mut engine = RestbusEngine::from_databases(
            Some(&dbc),
            None,
            None,
            None,
            std::slice::from_ref(&secoc_spec),
            &[],
            SafetyInterlock::new(SafetyPolicy::default()),
        );
        engine.override_signal(0x210, "TorqueNm", 12.0);
        let rb_rep = engine
            .run_deterministic(100, 20, &mut port_tx, None)
            .expect("restbus run");
        assert_eq!(rb_rep.frames_sent, 5);
        assert_eq!(rb_rep.secoc_signed_frames, 5);

        let mut secoc_map = BTreeMap::new();
        secoc_map.insert(0x210, SecOcTxSigner::new(secoc_spec.clone()));
        let mut mitm = MitmBridge::new(
            vec![
                FaultRule::SignalOverride {
                    id: 0x210,
                    signal_name: "TorqueNm".into(),
                    value: 95.0,
                    resign_e2e: false,
                    resign_secoc: true,
                },
                FaultRule::SecOcReplay {
                    id: 0x210,
                    capture_index: 1,
                    replay_after: 3,
                },
            ],
            Some(dbc.clone()),
            BTreeMap::new(),
            secoc_map,
            SafetyInterlock::new(SafetyPolicy {
                signal_clamps: [("TorqueNm".into(), (-40.0, 40.0))].into_iter().collect(),
                ..Default::default()
            }),
        );
        let mut rec = LivePcapngRecorder::create(&pcap_path).unwrap();
        let mut mitm_rep = MitmRunReport::default();
        while let Some(f) = port_mitm_a
            .recv_timeout(std::time::Duration::from_millis(1))
            .unwrap()
        {
            mitm.process_frame(f, &mut port_mitm_b, Some(&mut rec), &mut mitm_rep)
                .unwrap();
        }
        rec.flush().unwrap();
        assert_eq!(mitm_rep.forwarded_a_to_b, 5);
        assert_eq!(mitm_rep.re_signed_secoc, 5);
        assert_eq!(mitm_rep.replayed, 1);

        let mut received = Vec::new();
        while let Some(f) = port_ecu
            .recv_timeout(std::time::Duration::from_millis(1))
            .unwrap()
        {
            received.push(f);
        }
        assert_eq!(received.len(), 6);
        let last_vals = decode_frame_signals(&dbc.messages[0], &received[0].payload);
        assert!((last_vals["TorqueNm"] - 40.0).abs() < 1e-5);

        let pcap_bytes = std::fs::read(&pcap_path).unwrap();
        let cap = parse_capture_p6(
            &pcap_bytes,
            Some("pcapng"),
            &crate::automotive::BusSecurityOptions {
                secoc_specs: vec![secoc_spec],
                ..Default::default()
            },
        )
        .unwrap();
        let sa = cap.secoc_audit.expect("secoc audit");
        assert_eq!(sa.valid_frames, 5);
        assert_eq!(sa.freshness_replays, 1);
    }
}
