#![forbid(unsafe_code)]

use super::transports::{BusTransport, LivePcapngRecorder};
use super::tx_sign::{
    E2eTxSigner, SecOcTxSigner, encode_someip_sd_offer, patch_dbc_signals_in_place,
};
use super::{HilBusKind, HilFrame, SafetyAuditEvent, SafetyInterlock};
use crate::automotive::BusDatabase;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultRule {
    Drop {
        id: u32,
        #[serde(default = "default_one_usize")]
        every_n: usize,
    },
    DelayMs {
        id: u32,
        delay_ms: u64,
    },
    BitFlip {
        id: u32,
        byte_offset: usize,
        xor_mask: u8,
        #[serde(default)]
        on_frame_index: Option<usize>,
    },
    SignalOverride {
        id: u32,
        signal_name: String,
        value: f64,
        #[serde(default = "default_true")]
        resign_e2e: bool,
        #[serde(default = "default_true")]
        resign_secoc: bool,
    },
    SecOcReplay {
        id: u32,
        #[serde(default)]
        capture_index: usize,
        #[serde(default = "default_one_usize")]
        replay_after: usize,
    },
    SecOcDesync {
        id: u32,
        #[serde(default)]
        on_frame_index: usize,
        #[serde(default = "default_desync_delta")]
        delta_freshness: u64,
    },
    SomeIpSdRogueOffer {
        service_id: u16,
        instance_id: u16,
        rogue_ip: [u8; 4],
        rogue_port: u16,
    },
}

fn default_one_usize() -> usize {
    1
}
fn default_true() -> bool {
    true
}
fn default_desync_delta() -> u64 {
    2000
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MitmRunReport {
    pub forwarded_a_to_b: usize,
    pub forwarded_b_to_a: usize,
    pub dropped: usize,
    pub blocked_by_safety: usize,
    pub modified: usize,
    pub re_signed_e2e: usize,
    pub re_signed_secoc: usize,
    pub replayed: usize,
    pub fault_hits: BTreeMap<String, usize>,
    pub safety_events: Vec<SafetyAuditEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_pcapng: Option<String>,
}

/// Inline MitM & Fault-Injection bridge with SafetyInterlock + live E2E / SecOC re-signing.
pub struct MitmBridge {
    pub rules: Vec<FaultRule>,
    pub dbc: Option<BusDatabase>,
    pub e2e_signers: BTreeMap<u32, E2eTxSigner>,
    pub secoc_signers: BTreeMap<u32, SecOcTxSigner>,
    pub interlock: SafetyInterlock,
    per_id_seen: BTreeMap<u32, usize>,
    captured_for_replay: BTreeMap<(u32, usize), HilFrame>,
    replayed_keys: BTreeMap<(u32, usize), bool>,
}

impl MitmBridge {
    pub fn new(
        rules: Vec<FaultRule>,
        dbc: Option<BusDatabase>,
        e2e_signers: BTreeMap<u32, E2eTxSigner>,
        secoc_signers: BTreeMap<u32, SecOcTxSigner>,
        interlock: SafetyInterlock,
    ) -> Self {
        Self {
            rules,
            dbc,
            e2e_signers,
            secoc_signers,
            interlock,
            per_id_seen: BTreeMap::new(),
            captured_for_replay: BTreeMap::new(),
            replayed_keys: BTreeMap::new(),
        }
    }

    pub fn process_frame(
        &mut self,
        incoming: HilFrame,
        port_b: &mut dyn BusTransport,
        mut recorder: Option<&mut LivePcapngRecorder>,
        report: &mut MitmRunReport,
    ) -> Result<(), String> {
        let mut frame = incoming;
        let seen_idx = {
            let e = self.per_id_seen.entry(frame.id).or_default();
            let cur = *e;
            *e += 1;
            cur
        };

        let mut should_drop = false;
        let mut queued_replays: Vec<HilFrame> = Vec::new();
        let mut rogue_offer: Option<HilFrame> = None;

        for rule in &self.rules {
            match rule {
                FaultRule::Drop { id, every_n } if *id == frame.id => {
                    if *every_n > 0 && (seen_idx + 1).is_multiple_of(*every_n) {
                        should_drop = true;
                        *report.fault_hits.entry("drop".into()).or_default() += 1;
                    }
                }
                FaultRule::DelayMs { id, delay_ms } if *id == frame.id => {
                    std::thread::sleep(Duration::from_millis(*delay_ms));
                    frame.timestamp_us = frame.timestamp_us.saturating_add(delay_ms * 1000);
                    *report.fault_hits.entry("delay_ms".into()).or_default() += 1;
                }
                FaultRule::BitFlip {
                    id,
                    byte_offset,
                    xor_mask,
                    on_frame_index,
                } if *id == frame.id => {
                    if on_frame_index.is_none_or(|target| target == seen_idx)
                        && let Some(slot) = frame.payload.get_mut(*byte_offset)
                    {
                        *slot ^= *xor_mask;
                        frame.push_tag("mitm_bitflip");
                        report.modified += 1;
                        *report.fault_hits.entry("bit_flip".into()).or_default() += 1;
                    }
                }
                FaultRule::SignalOverride {
                    id,
                    signal_name,
                    value,
                    resign_e2e,
                    resign_secoc,
                } if *id == frame.id => {
                    let mut override_map = BTreeMap::new();
                    override_map.insert(signal_name.clone(), *value);

                    // Split authentic payload if SecOC is active on this ID
                    let secoc_layout = self.secoc_signers.get(&frame.id).map(|s| {
                        let fv_b = usize::from(s.spec.freshness_tx_bits.div_ceil(8)).clamp(1, 8);
                        let mac_b = usize::from(s.spec.auth_info_tx_bits.div_ceil(8)).clamp(1, 16);
                        fv_b + mac_b
                    });
                    let mut auth_buf = if let Some(trailer) = secoc_layout
                        && frame.payload.len() > trailer
                    {
                        frame.payload[..frame.payload.len() - trailer].to_vec()
                    } else {
                        frame.payload.clone()
                    };

                    if let Some(ref db) = self.dbc
                        && let Some(msg) = db.messages.iter().find(|m| m.id == frame.id)
                    {
                        let events = patch_dbc_signals_in_place(
                            msg,
                            &mut auth_buf,
                            &override_map,
                            frame.timestamp_us,
                            Some(&mut self.interlock),
                        )?;
                        if !events.is_empty() {
                            frame.push_tag("safety_clamped");
                        }
                    }

                    if *resign_e2e && let Some(e2e) = self.e2e_signers.get_mut(&frame.id) {
                        e2e.sign_in_place(&mut auth_buf);
                        frame.push_tag("e2e_signed");
                        report.re_signed_e2e += 1;
                    }

                    if let Some(secoc) = self.secoc_signers.get_mut(&frame.id)
                        && let Some(trailer) = secoc_layout
                        && frame.payload.len() > trailer
                    {
                        if *resign_secoc {
                            let (re_signed, _) = secoc.sign_authentic(&auth_buf);
                            frame.payload = re_signed;
                            frame.push_tag("secoc_signed");
                            report.re_signed_secoc += 1;
                        } else {
                            let tail = frame.payload[frame.payload.len() - trailer..].to_vec();
                            frame.payload = auth_buf;
                            frame.payload.extend_from_slice(&tail);
                        }
                    } else {
                        frame.payload = auth_buf;
                    }

                    frame.push_tag("mitm_modified");
                    report.modified += 1;
                    *report
                        .fault_hits
                        .entry("signal_override".into())
                        .or_default() += 1;
                }
                FaultRule::SecOcReplay {
                    id,
                    capture_index,
                    replay_after,
                } if *id == frame.id => {
                    if seen_idx == *capture_index {
                        self.captured_for_replay
                            .insert((*id, *capture_index), frame.clone());
                    } else if seen_idx >= *replay_after
                        && !self
                            .replayed_keys
                            .get(&(*id, *capture_index))
                            .copied()
                            .unwrap_or(false)
                        && let Some(mut rep) = self
                            .captured_for_replay
                            .get(&(*id, *capture_index))
                            .cloned()
                    {
                        rep.timestamp_us = frame.timestamp_us.saturating_add(100);
                        rep.push_tag("replayed");
                        self.replayed_keys.insert((*id, *capture_index), true);
                        queued_replays.push(rep);
                    }
                }
                FaultRule::SecOcDesync {
                    id,
                    on_frame_index,
                    delta_freshness,
                } if *id == frame.id && seen_idx == *on_frame_index => {
                    if let Some(secoc) = self.secoc_signers.get_mut(&frame.id) {
                        let fv_b =
                            usize::from(secoc.spec.freshness_tx_bits.div_ceil(8)).clamp(1, 8);
                        let mac_b =
                            usize::from(secoc.spec.auth_info_tx_bits.div_ceil(8)).clamp(1, 16);
                        let trailer = fv_b + mac_b;
                        if frame.payload.len() > trailer {
                            let auth = &frame.payload[..frame.payload.len() - trailer];
                            let bad_fv = secoc.freshness.saturating_add(*delta_freshness);
                            frame.payload = secoc.sign_with_freshness(auth, bad_fv);
                            frame.push_tag("secoc_desynced");
                            report.modified += 1;
                            *report.fault_hits.entry("secoc_desync".into()).or_default() += 1;
                        }
                    }
                }
                FaultRule::SomeIpSdRogueOffer {
                    service_id,
                    instance_id,
                    rogue_ip,
                    rogue_port,
                } if matches!(frame.bus, HilBusKind::EthernetSomeIp) && seen_idx == 0 => {
                    let sd = encode_someip_sd_offer(
                        0xC0,
                        1,
                        *service_id,
                        *instance_id,
                        1,
                        10,
                        1,
                        *rogue_ip,
                        0x06,
                        *rogue_port,
                    );
                    rogue_offer = Some(HilFrame {
                        timestamp_us: frame.timestamp_us.saturating_add(50),
                        bus: HilBusKind::EthernetSomeIp,
                        channel: 0,
                        id: (u32::from(*service_id) << 16) | 0x8100,
                        extended: false,
                        fd: false,
                        brs: false,
                        vcid: 0,
                        sdt: 0,
                        cycle: 0,
                        src_ip: Some(*rogue_ip),
                        dst_ip: Some([239, 255, 0, 1]),
                        src_port: 30490,
                        dst_port: 30490,
                        payload: sd,
                        tags: vec!["someip_sd_rogue_offer".into()],
                    });
                    *report
                        .fault_hits
                        .entry("someip_sd_rogue_offer".into())
                        .or_default() += 1;
                }
                _ => {}
            }
        }

        if should_drop {
            report.dropped += 1;
        } else if self
            .interlock
            .authorize_tx(&frame, port_b.is_external_tx(), frame.timestamp_us)
            .is_ok()
        {
            port_b.send(&frame)?;
            if let Some(rec) = recorder.as_deref_mut() {
                rec.record(&frame)?;
            }
            report.forwarded_a_to_b += 1;
        } else {
            report.blocked_by_safety += 1;
        }

        for rep in queued_replays {
            if self
                .interlock
                .authorize_tx(&rep, port_b.is_external_tx(), rep.timestamp_us)
                .is_ok()
            {
                port_b.send(&rep)?;
                if let Some(rec) = recorder.as_deref_mut() {
                    rec.record(&rep)?;
                }
                report.replayed += 1;
                *report.fault_hits.entry("secoc_replay".into()).or_default() += 1;
            }
        }

        if let Some(rogue) = rogue_offer
            && self
                .interlock
                .authorize_tx(&rogue, port_b.is_external_tx(), rogue.timestamp_us)
                .is_ok()
        {
            port_b.send(&rogue)?;
            if let Some(rec) = recorder {
                rec.record(&rogue)?;
            }
            report.forwarded_a_to_b += 1;
        }

        Ok(())
    }

    pub fn run_for(
        &mut self,
        port_a: &mut dyn BusTransport,
        port_b: &mut dyn BusTransport,
        duration: Duration,
        mut recorder: Option<&mut LivePcapngRecorder>,
    ) -> Result<MitmRunReport, String> {
        let mut report = MitmRunReport::default();
        let t0 = Instant::now();
        self.interlock.kick_watchdog(0);

        while t0.elapsed() < duration {
            let now_ms = t0.elapsed().as_millis() as u64;
            self.interlock.kick_watchdog(now_ms);
            if let Some(frame_a) = port_a.recv_timeout(Duration::from_millis(2))? {
                self.process_frame(frame_a, port_b, recorder.as_deref_mut(), &mut report)?;
            }
            if let Some(frame_b) = port_b.recv_timeout(Duration::from_millis(2))? {
                if self
                    .interlock
                    .authorize_tx(&frame_b, port_a.is_external_tx(), frame_b.timestamp_us)
                    .is_ok()
                {
                    port_a.send(&frame_b)?;
                    if let Some(rec) = recorder.as_deref_mut() {
                        rec.record(&frame_b)?;
                    }
                    report.forwarded_b_to_a += 1;
                } else {
                    report.blocked_by_safety += 1;
                }
            }
        }

        if let Some(rec) = recorder {
            rec.flush()?;
        }
        report.safety_events = self.interlock.events.clone();
        Ok(report)
    }
}
