#![forbid(unsafe_code)]

use super::crypto::{aes128_cmac, constant_time_eq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecOcStreamSpec {
    pub bus: String,
    pub id: u32,
    pub data_id: u16,
    pub key: [u8; 16],
    pub key_source: String,
    pub freshness_tx_bits: u8,
    pub freshness_total_bits: u8,
    pub auth_info_tx_bits: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_freshness_hint: Option<u64>,
    #[serde(default = "default_max_jump")]
    pub max_freshness_jump: u64,
    #[serde(default)]
    pub little_endian_fv: bool,
}

fn default_max_jump() -> u64 {
    1024
}

impl SecOcStreamSpec {
    pub fn new(bus: impl Into<String>, id: u32, data_id: u16, key: [u8; 16]) -> Self {
        Self {
            bus: bus.into(),
            id,
            data_id,
            key,
            key_source: "analyst".into(),
            freshness_tx_bits: 16,
            freshness_total_bits: 64,
            auth_info_tx_bits: 24,
            initial_freshness_hint: None,
            max_freshness_jump: 1024,
            little_endian_fv: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecOcVerdict {
    Valid,
    MacMismatch,
    FreshnessReplay,
    FreshnessJump,
    MissingKey,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecOcAlert {
    pub timestamp_s: f64,
    pub frame_index: usize,
    pub bus: String,
    pub id: u32,
    pub verdict: SecOcVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconstructed_freshness: Option<u64>,
    pub truncated_freshness: u64,
    pub observed_mac_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mac_hex: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecOcStreamSummary {
    pub bus: String,
    pub id: u32,
    pub data_id: Option<u16>,
    pub key_source: String,
    pub total_frames: usize,
    pub valid_frames: usize,
    pub mac_mismatches: usize,
    pub freshness_replays: usize,
    pub freshness_jumps: usize,
    pub missing_key_frames: usize,
    pub rollovers_handled: usize,
    pub min_freshness: Option<u64>,
    pub max_freshness: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SecOcAuditReport {
    pub total_authenticated_frames: usize,
    pub valid_frames: usize,
    pub mac_mismatches: usize,
    pub freshness_replays: usize,
    pub freshness_jumps: usize,
    pub missing_key_frames: usize,
    pub streams: Vec<SecOcStreamSummary>,
    pub alerts: Vec<SecOcAlert>,
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode_hex_16(s: &str) -> Result<[u8; 16], String> {
    let clean: String = s
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if clean.len() != 32 {
        return Err(format!(
            "SecOC AES-128 key must be 32 hex characters (got {}).",
            clean.len()
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[2 * i..2 * i + 2], 16)
            .map_err(|_| "Invalid hex byte in SecOC key.".to_string())?;
    }
    Ok(out)
}

/// Compute AUTOSAR SecOC AES-128-CMAC over `DataId (BE16) || AuthenticPayload || FullFreshnessValue`.
pub fn compute_secoc_mac(
    key: &[u8; 16],
    data_id: u16,
    authentic_payload: &[u8],
    full_freshness: u64,
    freshness_total_bits: u8,
) -> [u8; 16] {
    let fv_bytes = usize::from(freshness_total_bits.div_ceil(8)).clamp(1, 8);
    let mut msg = Vec::with_capacity(2 + authentic_payload.len() + fv_bytes);
    msg.extend_from_slice(&data_id.to_be_bytes());
    msg.extend_from_slice(authentic_payload);
    let fv_be = full_freshness.to_be_bytes();
    msg.extend_from_slice(&fv_be[8 - fv_bytes..]);
    aes128_cmac(key, &msg)
}

fn read_trunc_fv(bytes: &[u8], little_endian: bool) -> u64 {
    let mut val = 0u64;
    if little_endian {
        for (i, &b) in bytes.iter().enumerate() {
            val |= u64::from(b) << (i * 8);
        }
    } else {
        for &b in bytes {
            val = (val << 8) | u64::from(b);
        }
    }
    val
}

#[derive(Default)]
struct StreamRuntime {
    spec: Option<SecOcStreamSpec>,
    total_frames: usize,
    valid_frames: usize,
    mac_mismatches: usize,
    freshness_replays: usize,
    freshness_jumps: usize,
    missing_key_frames: usize,
    rollovers_handled: usize,
    last_valid_fv: Option<u64>,
    min_freshness: Option<u64>,
    max_freshness: Option<u64>,
}

pub struct SecOcStreamVerifier {
    streams: BTreeMap<(String, u32), StreamRuntime>,
    missing_key_ids: BTreeSet<(String, u32)>,
    alerts: Vec<SecOcAlert>,
    frame_counter: usize,
}

impl Default for SecOcStreamVerifier {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl SecOcStreamVerifier {
    pub fn new(specs: Vec<SecOcStreamSpec>) -> Self {
        let mut streams = BTreeMap::new();
        for spec in specs {
            let key = (spec.bus.clone(), spec.id);
            streams.insert(
                key,
                StreamRuntime {
                    spec: Some(spec),
                    ..Default::default()
                },
            );
        }
        Self {
            streams,
            missing_key_ids: BTreeSet::new(),
            alerts: Vec::new(),
            frame_counter: 0,
        }
    }

    pub fn add_missing_key_target(&mut self, bus: &str, id: u32) {
        let k = (bus.to_owned(), id);
        if !self.streams.contains_key(&k) {
            self.missing_key_ids.insert(k);
        }
    }

    pub fn has_spec(&self, bus: &str, id: u32) -> bool {
        self.streams
            .get(&(bus.to_owned(), id))
            .is_some_and(|rt| rt.spec.is_some())
    }

    pub fn alert_count(&self) -> usize {
        self.alerts.len()
    }

    pub fn add_spec(&mut self, spec: SecOcStreamSpec) {
        let key = (spec.bus.clone(), spec.id);
        let rt = self.streams.entry(key).or_default();
        if rt.spec.is_none() {
            rt.spec = Some(spec);
        }
    }

    pub fn verify_frame(&mut self, bus: &str, id: u32, timestamp_s: f64, payload: &[u8]) {
        let frame_idx = self.frame_counter;
        self.frame_counter += 1;
        let key = (bus.to_owned(), id);

        if let Some(rt) = self.streams.get_mut(&key)
            && let Some(spec) = rt.spec.clone()
        {
            rt.total_frames += 1;
            let fv_bytes = usize::from(spec.freshness_tx_bits.div_ceil(8));
            let mac_bytes = usize::from(spec.auth_info_tx_bits.div_ceil(8)).clamp(1, 16);
            if payload.len() < fv_bytes + mac_bytes {
                rt.mac_mismatches += 1;
                self.push_alert(SecOcAlert {
                    timestamp_s,
                    frame_index: frame_idx,
                    bus: bus.to_owned(),
                    id,
                    verdict: SecOcVerdict::MacMismatch,
                    reconstructed_freshness: None,
                    truncated_freshness: 0,
                    observed_mac_hex: hex_string(payload),
                    expected_mac_hex: None,
                    detail: format!(
                        "SecOC PDU shorter than freshness+MAC footer ({} < {} bytes)",
                        payload.len(),
                        fv_bytes + mac_bytes
                    ),
                });
                return;
            }
            let split_at = payload.len() - fv_bytes - mac_bytes;
            let auth_payload = &payload[..split_at];
            let fv_slice = &payload[split_at..split_at + fv_bytes];
            let rx_mac = &payload[split_at + fv_bytes..];

            let shift_bits = u32::from(spec.freshness_tx_bits.min(63));
            let modulus = if shift_bits == 0 {
                1u64
            } else {
                1u64 << shift_bits
            };
            let mask = modulus - 1;
            let rx_fv = read_trunc_fv(fv_slice, spec.little_endian_fv) & mask;

            let check_mac = |fv: u64| -> (bool, [u8; 16]) {
                let full_mac = compute_secoc_mac(
                    &spec.key,
                    spec.data_id,
                    auth_payload,
                    fv,
                    spec.freshness_total_bits,
                );
                (constant_time_eq(&full_mac[..mac_bytes], rx_mac), full_mac)
            };

            if let Some(prev) = rt.last_valid_fv {
                let prev_upper = prev & !mask;
                let prev_low = prev & mask;
                let start_epoch = if rx_fv > prev_low { 0u64 } else { 1u64 };

                let mut matched_fwd: Option<u64> = None;
                for epoch in start_epoch..=start_epoch + 4 {
                    let cand = (prev_upper + epoch * modulus) | rx_fv;
                    if cand > prev && check_mac(cand).0 {
                        matched_fwd = Some(cand);
                        break;
                    }
                }
                if let Some(fv) = matched_fwd {
                    if fv - prev > spec.max_freshness_jump {
                        rt.freshness_jumps += 1;
                        self.push_alert(SecOcAlert {
                            timestamp_s,
                            frame_index: frame_idx,
                            bus: bus.to_owned(),
                            id,
                            verdict: SecOcVerdict::FreshnessJump,
                            reconstructed_freshness: Some(fv),
                            truncated_freshness: rx_fv,
                            observed_mac_hex: hex_string(rx_mac),
                            expected_mac_hex: None,
                            detail: format!(
                                "SecOC freshness jump on 0x{id:X}: {prev} -> {fv} (delta {} > max {})",
                                fv - prev,
                                spec.max_freshness_jump
                            ),
                        });
                    } else {
                        if shift_bits > 0 && (fv >> shift_bits) > (prev >> shift_bits) {
                            rt.rollovers_handled += 1;
                        }
                        rt.valid_frames += 1;
                        rt.last_valid_fv = Some(fv);
                        rt.min_freshness = Some(rt.min_freshness.map_or(fv, |m| m.min(fv)));
                        rt.max_freshness = Some(rt.max_freshness.map_or(fv, |m| m.max(fv)));
                    }
                    return;
                }

                // Check for freshness replay (valid MAC for an older/equal freshness value)
                let mut replay_cands = vec![prev_upper | rx_fv];
                if prev_upper >= modulus {
                    replay_cands.push((prev_upper - modulus) | rx_fv);
                }
                if let Some(replayed_fv) = replay_cands
                    .into_iter()
                    .find(|&cand| cand <= prev && check_mac(cand).0)
                {
                    rt.freshness_replays += 1;
                    self.push_alert(SecOcAlert {
                        timestamp_s,
                        frame_index: frame_idx,
                        bus: bus.to_owned(),
                        id,
                        verdict: SecOcVerdict::FreshnessReplay,
                        reconstructed_freshness: Some(replayed_fv),
                        truncated_freshness: rx_fv,
                        observed_mac_hex: hex_string(rx_mac),
                        expected_mac_hex: None,
                        detail: format!(
                            "SecOC freshness replay on 0x{id:X}: replayed FV {replayed_fv} <= last valid {prev}"
                        ),
                    });
                    return;
                }

                // Forged MAC or payload tampering
                let exp_fv = (prev_upper + start_epoch * modulus) | rx_fv;
                let (_, exp_full) = check_mac(exp_fv);
                rt.mac_mismatches += 1;
                self.push_alert(SecOcAlert {
                    timestamp_s,
                    frame_index: frame_idx,
                    bus: bus.to_owned(),
                    id,
                    verdict: SecOcVerdict::MacMismatch,
                    reconstructed_freshness: Some(exp_fv),
                    truncated_freshness: rx_fv,
                    observed_mac_hex: hex_string(rx_mac),
                    expected_mac_hex: Some(hex_string(&exp_full[..mac_bytes])),
                    detail: format!(
                        "SecOC AES-128-CMAC mismatch on {bus} 0x{id:X} (FV~{exp_fv}): obs={} exp={}",
                        hex_string(rx_mac),
                        hex_string(&exp_full[..mac_bytes])
                    ),
                });
            } else {
                let base_upper = spec.initial_freshness_hint.unwrap_or(0) & !mask;
                for epoch in 0..=4 {
                    let cand = (base_upper + epoch * modulus) | rx_fv;
                    if check_mac(cand).0 {
                        rt.valid_frames += 1;
                        rt.last_valid_fv = Some(cand);
                        rt.min_freshness = Some(cand);
                        rt.max_freshness = Some(cand);
                        return;
                    }
                }
                let (_, exp_full) = check_mac(base_upper | rx_fv);
                rt.mac_mismatches += 1;
                self.push_alert(SecOcAlert {
                    timestamp_s,
                    frame_index: frame_idx,
                    bus: bus.to_owned(),
                    id,
                    verdict: SecOcVerdict::MacMismatch,
                    reconstructed_freshness: Some(base_upper | rx_fv),
                    truncated_freshness: rx_fv,
                    observed_mac_hex: hex_string(rx_mac),
                    expected_mac_hex: Some(hex_string(&exp_full[..mac_bytes])),
                    detail: format!(
                        "SecOC initial AES-128-CMAC mismatch on {bus} 0x{id:X}: obs={} exp={}",
                        hex_string(rx_mac),
                        hex_string(&exp_full[..mac_bytes])
                    ),
                });
            }
        } else if self.missing_key_ids.contains(&key) {
            let rt = self.streams.entry(key).or_default();
            rt.total_frames += 1;
            rt.missing_key_frames += 1;
            if rt.missing_key_frames == 1 {
                self.push_alert(SecOcAlert {
                    timestamp_s,
                    frame_index: frame_idx,
                    bus: bus.to_owned(),
                    id,
                    verdict: SecOcVerdict::MissingKey,
                    reconstructed_freshness: None,
                    truncated_freshness: 0,
                    observed_mac_hex: String::new(),
                    expected_mac_hex: None,
                    detail: format!("No SecOC key available for {bus} 0x{id:X}"),
                });
            }
        }
    }

    fn push_alert(&mut self, alert: SecOcAlert) {
        if self.alerts.len() < 256 {
            self.alerts.push(alert);
        }
    }

    pub fn finish(self) -> SecOcAuditReport {
        let mut report = SecOcAuditReport {
            alerts: self.alerts,
            ..Default::default()
        };
        for ((bus, id), rt) in self.streams {
            report.total_authenticated_frames += rt.total_frames;
            report.valid_frames += rt.valid_frames;
            report.mac_mismatches += rt.mac_mismatches;
            report.freshness_replays += rt.freshness_replays;
            report.freshness_jumps += rt.freshness_jumps;
            report.missing_key_frames += rt.missing_key_frames;
            report.streams.push(SecOcStreamSummary {
                bus,
                id,
                data_id: rt.spec.as_ref().map(|s| s.data_id),
                key_source: rt
                    .spec
                    .as_ref()
                    .map_or_else(|| "missing".into(), |s| s.key_source.clone()),
                total_frames: rt.total_frames,
                valid_frames: rt.valid_frames,
                mac_mismatches: rt.mac_mismatches,
                freshness_replays: rt.freshness_replays,
                freshness_jumps: rt.freshness_jumps,
                missing_key_frames: rt.missing_key_frames,
                rollovers_handled: rt.rollovers_handled,
                min_freshness: rt.min_freshness,
                max_freshness: rt.max_freshness,
            });
        }
        report
    }
}

/// Blindly match candidate 16-byte firmware keys against observed frames for an authenticated ID.
/// Requires `>= 2` valid MAC matches to prevent false positives (`p <= 2^-48`).
pub fn try_match_candidate_keys(
    bus: &str,
    id: u32,
    frames: &[&[u8]],
    candidate_keys: &[([u8; 16], String)],
    data_id_hints: &[u16],
) -> Option<SecOcStreamSpec> {
    if frames.len() < 2 || candidate_keys.is_empty() {
        return None;
    }
    let sample = &frames[..frames.len().min(12)];
    let mut data_ids: Vec<u16> = data_id_hints.to_vec();
    let id16 = (id & 0xFFFF) as u16;
    if !data_ids.contains(&id16) {
        data_ids.push(id16);
    }
    if !data_ids.contains(&0) {
        data_ids.push(0);
    }

    for (key, source) in candidate_keys {
        for &(fv_bits, mac_bits) in &[
            (16u8, 24u8),
            (16, 32),
            (8, 24),
            (24, 32),
            (16, 64),
            (32, 64),
        ] {
            let fv_bytes = usize::from(fv_bits / 8);
            let mac_bytes = usize::from(mac_bits / 8);
            if sample[0].len() <= fv_bytes + mac_bytes {
                continue;
            }
            for &did in &data_ids {
                let mut valid = 0usize;
                for &pdu in sample {
                    if pdu.len() <= fv_bytes + mac_bytes {
                        continue;
                    }
                    let split = pdu.len() - fv_bytes - mac_bytes;
                    let auth = &pdu[..split];
                    let rx_fv = read_trunc_fv(&pdu[split..split + fv_bytes], false);
                    let rx_mac = &pdu[split + fv_bytes..];
                    for epoch in 0..=1u64 {
                        let fv = (epoch << fv_bits) | rx_fv;
                        let mac = compute_secoc_mac(key, did, auth, fv, 64);
                        if constant_time_eq(&mac[..mac_bytes], rx_mac) {
                            valid += 1;
                            break;
                        }
                    }
                }
                if valid >= 2 {
                    return Some(SecOcStreamSpec {
                        bus: bus.to_owned(),
                        id,
                        data_id: did,
                        key: *key,
                        key_source: source.clone(),
                        freshness_tx_bits: fv_bits,
                        freshness_total_bits: 64,
                        auth_info_tx_bits: mac_bits,
                        initial_freshness_hint: None,
                        max_freshness_jump: 1024,
                        little_endian_fv: false,
                    });
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_secoc_across_rollover_and_catches_forgery_and_replay() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let spec = SecOcStreamSpec::new("can", 0x120, 0x0120, key);
        let mut verifier = SecOcStreamVerifier::new(vec![spec]);

        let make_frame = |payload: &[u8], full_fv: u64| -> Vec<u8> {
            let mac = compute_secoc_mac(&key, 0x0120, payload, full_fv, 64);
            let mut out = payload.to_vec();
            out.extend_from_slice(&((full_fv & 0xFFFF) as u16).to_be_bytes());
            out.extend_from_slice(&mac[..3]);
            out
        };

        let f1 = make_frame(&[0x10, 0x20, 0x30], 0xFFFE);
        let f2 = make_frame(&[0x11, 0x21, 0x31], 0xFFFF);
        let f3 = make_frame(&[0x12, 0x22, 0x32], 0x1_0000); // rollover!
        let f4 = make_frame(&[0x13, 0x23, 0x33], 0x1_0001);
        let mut forged = make_frame(&[0x14, 0x24, 0x34], 0x1_0002);
        forged[0] ^= 0xFF; // tamper payload

        verifier.verify_frame("can", 0x120, 0.1, &f1);
        verifier.verify_frame("can", 0x120, 0.2, &f2);
        verifier.verify_frame("can", 0x120, 0.3, &f3);
        verifier.verify_frame("can", 0x120, 0.4, &f4);
        verifier.verify_frame("can", 0x120, 0.5, &forged);
        verifier.verify_frame("can", 0x120, 0.6, &f2); // replay!

        let report = verifier.finish();
        assert_eq!(report.valid_frames, 4);
        assert_eq!(report.mac_mismatches, 1);
        assert_eq!(report.freshness_replays, 1);
        assert_eq!(report.streams[0].rollovers_handled, 1);
        assert_eq!(report.streams[0].max_freshness, Some(0x1_0001));
    }
}
