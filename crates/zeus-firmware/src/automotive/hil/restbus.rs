#![forbid(unsafe_code)]

use super::transports::{BusTransport, LivePcapngRecorder};
use super::tx_sign::{
    E2eTxSigner, SecOcTxSigner, encode_dbc_signals, encode_fibex_signals, encode_someip_sd_offer,
};
use super::{HilBusKind, HilFrame, SafetyAuditEvent, SafetyInterlock};
use crate::automotive::frame_re::E2eProfileKind;
use crate::automotive::{
    AdaptiveManifest, BusDatabase, FibexDatabase, FibexPduDef, FlexRayChannel, LinDatabase,
    MessageDef, SecOcStreamSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct RestbusScheduleItem {
    pub bus: HilBusKind,
    pub id: u32,
    pub extended: bool,
    pub fd: bool,
    pub period_ms: u32,
    pub vcid: u8,
    pub sdt: u8,
    pub flexray_channel: u8,
    pub flexray_base_cycle: u8,
    pub flexray_cycle_rep: u8,
    pub payload_len: usize,
    pub dbc_message: Option<MessageDef>,
    pub fibex_pdu: Option<FibexPduDef>,
    pub base_signals: BTreeMap<String, f64>,
    pub e2e_signer: Option<E2eTxSigner>,
    pub secoc_signer: Option<SecOcTxSigner>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct JitterStats {
    pub min_us: u64,
    pub avg_us: f64,
    pub p99_us: u64,
    pub max_us: u64,
    pub samples: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RestbusRunReport {
    pub frames_sent: usize,
    pub frames_blocked: usize,
    pub e2e_signed_frames: usize,
    pub secoc_signed_frames: usize,
    pub per_id_counts: BTreeMap<u32, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_us: Option<JitterStats>,
    pub safety_events: Vec<SafetyAuditEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_pcapng: Option<String>,
}

/// Zero-CAPL deterministic/realtime cyclic restbus generator driven directly from DBC/FIBEX/LDF/Adaptive manifests.
pub struct RestbusEngine {
    pub items: Vec<RestbusScheduleItem>,
    pub signal_overrides: BTreeMap<(u32, String), f64>,
    pub extra_frames: Vec<HilFrame>,
    pub interlock: SafetyInterlock,
}

impl RestbusEngine {
    pub fn from_databases(
        dbc: Option<&BusDatabase>,
        fibex: Option<&FibexDatabase>,
        ldf: Option<&LinDatabase>,
        manifest: Option<&AdaptiveManifest>,
        secoc_specs: &[SecOcStreamSpec],
        e2e_configs: &[(u32, E2eProfileKind, u32)],
        interlock: SafetyInterlock,
    ) -> Self {
        let mut items = Vec::new();
        let find_secoc = |id: u32, bus_matches: &[&str]| -> Option<SecOcTxSigner> {
            secoc_specs
                .iter()
                .find(|s| {
                    s.id == id
                        && (bus_matches.is_empty()
                            || bus_matches.iter().any(|b| s.bus.eq_ignore_ascii_case(b)))
                })
                .cloned()
                .map(SecOcTxSigner::new)
        };
        let find_e2e = |id: u32| -> Option<E2eTxSigner> {
            e2e_configs
                .iter()
                .find(|(eid, _, _)| *eid == id)
                .map(|(_, p, did)| E2eTxSigner::new(p.clone(), *did))
        };

        if let Some(db) = dbc {
            for msg in &db.messages {
                let fd = msg.dlc > 8
                    || find_secoc(msg.id, &["can", "canfd"]).is_some()
                    || find_e2e(msg.id).as_ref().is_some_and(|e| {
                        matches!(
                            e.profile,
                            E2eProfileKind::Profile4 | E2eProfileKind::Profile7
                        )
                    });
                let mut base_signals = BTreeMap::new();
                for sig in &msg.signals {
                    let init_val = if 0.0 >= sig.min && 0.0 <= sig.max {
                        0.0
                    } else if sig.min <= sig.max {
                        sig.min
                    } else {
                        sig.offset
                    };
                    base_signals.insert(sig.name.clone(), init_val);
                }
                let payload_len = if fd {
                    usize::from(msg.dlc).max(16)
                } else {
                    usize::from(msg.dlc).max(8)
                };
                items.push(RestbusScheduleItem {
                    bus: if fd {
                        HilBusKind::CanFd
                    } else {
                        HilBusKind::Can
                    },
                    id: msg.id,
                    extended: msg.extended,
                    fd,
                    period_ms: 20,
                    vcid: 0,
                    sdt: 0,
                    flexray_channel: 0,
                    flexray_base_cycle: 0,
                    flexray_cycle_rep: 1,
                    payload_len,
                    dbc_message: Some(msg.clone()),
                    fibex_pdu: None,
                    base_signals,
                    e2e_signer: find_e2e(msg.id),
                    secoc_signer: find_secoc(msg.id, &["can", "canfd"]),
                });
            }
        }

        if let Some(fx) = fibex {
            for trig in &fx.triggerings {
                let pdu = trig.pdus.first().map(|(_, p)| p.clone());
                let mut base_signals = BTreeMap::new();
                if let Some(ref p) = pdu {
                    for sig in &p.signals {
                        base_signals.insert(sig.name.clone(), sig.offset);
                    }
                }
                let ch = match trig.channel {
                    FlexRayChannel::B => 2,
                    _ => 1,
                };
                let slot = u32::from(trig.slot_id);
                items.push(RestbusScheduleItem {
                    bus: HilBusKind::FlexRay,
                    id: slot,
                    extended: false,
                    fd: false,
                    period_ms: 10,
                    vcid: 0,
                    sdt: 0,
                    flexray_channel: ch,
                    flexray_base_cycle: trig.base_cycle,
                    flexray_cycle_rep: trig.cycle_repetition.max(1),
                    payload_len: usize::from(trig.byte_length).max(8),
                    dbc_message: None,
                    fibex_pdu: pdu,
                    base_signals,
                    e2e_signer: find_e2e(slot),
                    secoc_signer: find_secoc(slot, &["flexray"]),
                });
            }
        }

        if let Some(lin_db) = ldf {
            for (&lin_id, f) in &lin_db.frames {
                let mut base_signals = BTreeMap::new();
                for sname in f.signals.keys() {
                    base_signals.insert(sname.clone(), 0.0);
                }
                items.push(RestbusScheduleItem {
                    bus: HilBusKind::Lin,
                    id: u32::from(lin_id),
                    extended: false,
                    fd: false,
                    period_ms: 20,
                    vcid: 0,
                    sdt: 0,
                    flexray_channel: 0,
                    flexray_base_cycle: 0,
                    flexray_cycle_rep: 1,
                    payload_len: usize::from(f.size).clamp(1, 8),
                    dbc_message: None,
                    fibex_pdu: None,
                    base_signals,
                    e2e_signer: None,
                    secoc_signer: None,
                });
            }
        }

        let mut extra_frames = Vec::new();
        if let Some(m) = manifest {
            for (idx, svc) in m.services.iter().enumerate() {
                let port = svc.port.unwrap_or(30501);
                let l4 = 0x11u8;
                let sd = encode_someip_sd_offer(
                    0xC0,
                    (idx + 1) as u16,
                    svc.service_id,
                    svc.instance_id,
                    svc.major_version,
                    10,
                    svc.minor_version,
                    [10, 0, 1, 10],
                    l4,
                    port,
                );
                extra_frames.push(HilFrame {
                    timestamp_us: 0,
                    bus: HilBusKind::EthernetSomeIp,
                    channel: 0,
                    id: (u32::from(svc.service_id) << 16) | 0x8100,
                    extended: false,
                    fd: false,
                    brs: false,
                    vcid: 0,
                    sdt: 0,
                    cycle: 0,
                    src_ip: Some([10, 0, 1, 10]),
                    dst_ip: Some([239, 255, 0, 1]),
                    src_port: 30490,
                    dst_port: 30490,
                    payload: sd,
                    tags: vec!["someip_sd_offer".into()],
                });
            }
        }

        Self {
            items,
            signal_overrides: BTreeMap::new(),
            extra_frames,
            interlock,
        }
    }

    pub fn override_signal(&mut self, id: u32, signal: impl Into<String>, value: f64) {
        self.signal_overrides.insert((id, signal.into()), value);
    }

    fn build_item_frame(
        item: &mut RestbusScheduleItem,
        overrides: &BTreeMap<(u32, String), f64>,
        interlock: &mut SafetyInterlock,
        timestamp_us: u64,
        cycle: u8,
    ) -> Result<(HilFrame, bool, bool), String> {
        let mut vals = item.base_signals.clone();
        for ((oid, sname), &val) in overrides {
            if *oid == item.id {
                vals.insert(sname.clone(), val);
            }
        }
        let mut payload = if let Some(ref msg) = item.dbc_message {
            let (buf, _) = encode_dbc_signals(msg, &vals, timestamp_us, Some(interlock))?;
            buf
        } else if let Some(ref pdu) = item.fibex_pdu {
            let (buf, _) = encode_fibex_signals(pdu, &vals, timestamp_us, Some(interlock))?;
            buf
        } else {
            vec![0u8; item.payload_len.max(1)]
        };

        let mut tags = Vec::new();
        let mut did_e2e = false;
        let mut did_secoc = false;

        if let Some(ref mut e2e) = item.e2e_signer {
            e2e.sign_in_place(&mut payload);
            tags.push("e2e_signed".into());
            did_e2e = true;
        }
        if let Some(ref mut secoc) = item.secoc_signer {
            let fv_bytes = usize::from(secoc.spec.freshness_tx_bits.div_ceil(8)).clamp(1, 8);
            let mac_bytes = usize::from(secoc.spec.auth_info_tx_bits.div_ceil(8)).clamp(1, 16);
            let trailer = fv_bytes + mac_bytes;
            let auth_len = if payload.len() > trailer {
                payload.len() - trailer
            } else {
                payload.len()
            };
            let (signed, _) = secoc.sign_authentic(&payload[..auth_len]);
            payload = signed;
            tags.push("secoc_signed".into());
            did_secoc = true;
        }

        let mut frame = HilFrame {
            timestamp_us,
            bus: item.bus,
            channel: item.flexray_channel,
            id: item.id,
            extended: item.extended,
            fd: item.fd || payload.len() > 8,
            brs: item.fd || payload.len() > 8,
            vcid: item.vcid,
            sdt: item.sdt,
            cycle: cycle & 0x3F,
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            payload,
            tags,
        };
        if matches!(item.bus, HilBusKind::FlexRay) {
            frame.cycle = cycle & 0x3F;
        }
        Ok((frame, did_e2e, did_secoc))
    }

    pub fn run_deterministic(
        &mut self,
        duration_ms: u64,
        step_ms: u64,
        transport: &mut dyn BusTransport,
        mut recorder: Option<&mut LivePcapngRecorder>,
    ) -> Result<RestbusRunReport, String> {
        let step = step_ms.max(1);
        let mut report = RestbusRunReport::default();
        self.interlock.kick_watchdog(0);

        for f in &self.extra_frames {
            if self
                .interlock
                .authorize_tx(f, transport.is_external_tx(), 0)
                .is_ok()
            {
                transport.send(f)?;
                if let Some(rec) = recorder.as_deref_mut() {
                    rec.record(f)?;
                }
                report.frames_sent += 1;
                *report.per_id_counts.entry(f.id).or_default() += 1;
            } else {
                report.frames_blocked += 1;
            }
        }

        let mut next_due: Vec<u64> = vec![0; self.items.len()];
        let mut fr_cycles: Vec<u8> = self.items.iter().map(|i| i.flexray_base_cycle).collect();
        let mut now_ms = 0u64;
        while now_ms < duration_ms {
            self.interlock.kick_watchdog(now_ms);
            self.interlock.check_watchdog(now_ms)?;
            let now_us = now_ms.saturating_mul(1000);
            for (idx, item) in self.items.iter_mut().enumerate() {
                if now_ms >= next_due[idx] {
                    next_due[idx] = now_ms.saturating_add(u64::from(item.period_ms.max(1)));
                    let cyc = fr_cycles[idx];
                    fr_cycles[idx] = cyc.wrapping_add(item.flexray_cycle_rep.max(1)) & 0x3F;
                    let (frame, did_e2e, did_secoc) = Self::build_item_frame(
                        item,
                        &self.signal_overrides,
                        &mut self.interlock,
                        now_us,
                        cyc,
                    )?;
                    if self
                        .interlock
                        .authorize_tx(&frame, transport.is_external_tx(), now_us)
                        .is_ok()
                    {
                        transport.send(&frame)?;
                        if let Some(rec) = recorder.as_deref_mut() {
                            rec.record(&frame)?;
                        }
                        report.frames_sent += 1;
                        if did_e2e {
                            report.e2e_signed_frames += 1;
                        }
                        if did_secoc {
                            report.secoc_signed_frames += 1;
                        }
                        *report.per_id_counts.entry(frame.id).or_default() += 1;
                    } else {
                        report.frames_blocked += 1;
                    }
                }
            }
            now_ms = now_ms.saturating_add(step);
        }

        if let Some(rec) = recorder {
            rec.flush()?;
        }
        report.safety_events = self.interlock.events.clone();
        Ok(report)
    }

    pub fn run_realtime(
        &mut self,
        duration_ms: u64,
        transport: &mut dyn BusTransport,
        mut recorder: Option<&mut LivePcapngRecorder>,
    ) -> Result<RestbusRunReport, String> {
        let mut report = RestbusRunReport::default();
        let t0 = Instant::now();
        self.interlock.kick_watchdog(0);

        for f in &self.extra_frames {
            if self
                .interlock
                .authorize_tx(f, transport.is_external_tx(), 0)
                .is_ok()
            {
                transport.send(f)?;
                if let Some(rec) = recorder.as_deref_mut() {
                    rec.record(f)?;
                }
                report.frames_sent += 1;
                *report.per_id_counts.entry(f.id).or_default() += 1;
            } else {
                report.frames_blocked += 1;
            }
        }

        let mut next_due_ms: Vec<u64> = vec![0; self.items.len()];
        let mut fr_cycles: Vec<u8> = self.items.iter().map(|i| i.flexray_base_cycle).collect();
        let mut jitters: Vec<u64> = Vec::new();

        loop {
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            if elapsed_ms >= duration_ms {
                break;
            }
            self.interlock.kick_watchdog(elapsed_ms);
            let mut min_next = duration_ms;
            for (idx, item) in self.items.iter_mut().enumerate() {
                if elapsed_ms >= next_due_ms[idx] {
                    let target_us = next_due_ms[idx].saturating_mul(1000);
                    let actual_us = t0.elapsed().as_micros() as u64;
                    jitters.push(actual_us.abs_diff(target_us));
                    next_due_ms[idx] = elapsed_ms.saturating_add(u64::from(item.period_ms.max(1)));
                    let cyc = fr_cycles[idx];
                    fr_cycles[idx] = cyc.wrapping_add(item.flexray_cycle_rep.max(1)) & 0x3F;
                    let (frame, did_e2e, did_secoc) = Self::build_item_frame(
                        item,
                        &self.signal_overrides,
                        &mut self.interlock,
                        actual_us,
                        cyc,
                    )?;
                    if self
                        .interlock
                        .authorize_tx(&frame, transport.is_external_tx(), actual_us)
                        .is_ok()
                    {
                        transport.send(&frame)?;
                        if let Some(rec) = recorder.as_deref_mut() {
                            rec.record(&frame)?;
                        }
                        report.frames_sent += 1;
                        if did_e2e {
                            report.e2e_signed_frames += 1;
                        }
                        if did_secoc {
                            report.secoc_signed_frames += 1;
                        }
                        *report.per_id_counts.entry(frame.id).or_default() += 1;
                    } else {
                        report.frames_blocked += 1;
                    }
                }
                min_next = min_next.min(next_due_ms[idx]);
            }
            let now_ms = t0.elapsed().as_millis() as u64;
            if min_next > now_ms {
                let wait = (min_next - now_ms).min(10);
                std::thread::sleep(Duration::from_millis(wait));
            }
        }

        if let Some(rec) = recorder {
            rec.flush()?;
        }
        if !jitters.is_empty() {
            jitters.sort_unstable();
            let sum: u128 = jitters.iter().map(|v| u128::from(*v)).sum();
            let p99_idx = ((jitters.len() * 99) / 100).min(jitters.len() - 1);
            report.jitter_us = Some(JitterStats {
                min_us: jitters[0],
                avg_us: sum as f64 / jitters.len() as f64,
                p99_us: jitters[p99_idx],
                max_us: *jitters.last().unwrap(),
                samples: jitters.len(),
            });
        }
        report.safety_events = self.interlock.events.clone();
        Ok(report)
    }
}
