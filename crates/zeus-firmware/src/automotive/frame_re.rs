#![forbid(unsafe_code)]

use super::BusCapture;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RollingCounterCandidate {
    pub byte_index: usize,
    pub bit_offset: u8,
    pub bit_width: u8,
    pub modulus: u16,
    pub match_ratio: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChecksumCandidate {
    pub byte_range: (usize, usize),
    pub algorithm: String,
    pub endian: String,
    pub data_id: Option<u16>,
    pub match_ratio: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MuxCandidate {
    pub selector_byte: usize,
    pub distinct_values: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthKind {
    None,
    AutosarE2e {
        profile_hint: String,
        algorithm: String,
        data_id: Option<u16>,
        counter_byte: Option<usize>,
        crc_byte_range: (usize, usize),
    },
    SecOcCmacCandidate {
        mac_byte_range: (usize, usize),
        freshness_byte: Option<usize>,
        avg_tail_entropy: f64,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FrameReEntry {
    pub can_id: u32,
    pub extended: bool,
    pub frame_count: usize,
    pub dlc: usize,
    pub changing_byte_mask: u64,
    pub byte_entropy: Vec<f64>,
    pub bit_flip_counts: Vec<u32>,
    pub rolling_counters: Vec<RollingCounterCandidate>,
    pub checksums: Vec<ChecksumCandidate>,
    pub mux: Option<MuxCandidate>,
    pub auth_classification: AuthKind,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FrameReReport {
    pub total_frames: usize,
    pub unique_ids: usize,
    pub entries: Vec<FrameReEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IdDiffEntry {
    pub can_id: u32,
    pub baseline_count: usize,
    pub action_count: usize,
    pub status: String,
    pub newly_mutated_bytes: Vec<usize>,
    pub newly_mutated_bits: Vec<(usize, u8)>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CaptureDiffReport {
    pub baseline_frames: usize,
    pub action_frames: usize,
    pub new_ids: Vec<u32>,
    pub missing_ids: Vec<u32>,
    pub diffs: Vec<IdDiffEntry>,
}

fn shannon_entropy_bytes(vals: &[u8]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in vals {
        counts[usize::from(b)] += 1;
    }
    let total = vals.len() as f64;
    counts
        .into_iter()
        .filter(|&c| c > 0)
        .map(|c| {
            let p = f64::from(c) / total;
            -p * p.log2()
        })
        .sum()
}

pub fn crc8_step(poly: u8, mut crc: u8, byte: u8) -> u8 {
    crc ^= byte;
    for _ in 0..8 {
        crc = if crc & 0x80 != 0 {
            (crc << 1) ^ poly
        } else {
            crc << 1
        };
    }
    crc
}

pub fn crc8_compute(poly: u8, init: u8, xorout: u8, data: &[u8]) -> u8 {
    let mut crc = init;
    for &b in data {
        crc = crc8_step(poly, crc, b);
    }
    crc ^ xorout
}

pub fn crc16_ccitt_compute(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn detect_rolling_counters(frames: &[&[u8]], dlc: usize) -> Vec<RollingCounterCandidate> {
    if frames.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let pairs = (frames.len() - 1) as f64;

    for byte_idx in 0..dlc {
        // 8-bit counter
        let mut matches_256 = 0usize;
        for w in frames.windows(2) {
            if w[1][byte_idx] == w[0][byte_idx].wrapping_add(1) {
                matches_256 += 1;
            }
        }
        let r256 = (matches_256 as f64) / pairs;
        if r256 >= 0.85 {
            out.push(RollingCounterCandidate {
                byte_index: byte_idx,
                bit_offset: 0,
                bit_width: 8,
                modulus: 256,
                match_ratio: r256,
            });
            continue;
        }
        // 4-bit low nibble & high nibble (mod 16 and AUTOSAR Profile 1 mod 15)
        for (bit_offset, shift) in [(0u8, 0u8), (4u8, 4u8)] {
            for modulus in [16u8, 15u8] {
                let mut matches = 0usize;
                for w in frames.windows(2) {
                    let a = (w[0][byte_idx] >> shift) & 0x0F;
                    let b = (w[1][byte_idx] >> shift) & 0x0F;
                    if a < modulus && b < modulus && (a + 1) % modulus == b {
                        matches += 1;
                    }
                }
                let ratio = (matches as f64) / pairs;
                if ratio >= 0.85 {
                    out.push(RollingCounterCandidate {
                        byte_index: byte_idx,
                        bit_offset,
                        bit_width: 4,
                        modulus: u16::from(modulus),
                        match_ratio: ratio,
                    });
                    break;
                }
            }
        }
    }
    out
}

fn detect_checksums(frames: &[&[u8]], dlc: usize) -> Vec<ChecksumCandidate> {
    if frames.len() < 3 || dlc < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let n = frames.len() as f64;

    // Candidate 1-byte checksum positions: first byte (0) or last byte (dlc - 1)
    let mut pos_candidates = vec![dlc - 1];
    if dlc > 2 {
        pos_candidates.push(0);
    }

    for pos in pos_candidates {
        let slice_without = |f: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(dlc - 1);
            v.extend_from_slice(&f[..pos]);
            v.extend_from_slice(&f[pos + 1..dlc]);
            v
        };

        // Simple checksums (XOR8, SUM8, SUM8 two's complement)
        let mut xor_hits = 0usize;
        let mut sum_hits = 0usize;
        let mut neg_sum_hits = 0usize;
        for f in frames {
            let body = slice_without(f);
            let xor_v = body.iter().fold(0u8, |a, &b| a ^ b);
            let sum_v = body.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            if xor_v == f[pos] {
                xor_hits += 1;
            }
            if sum_v == f[pos] {
                sum_hits += 1;
            }
            if (0u8.wrapping_sub(sum_v)) == f[pos] {
                neg_sum_hits += 1;
            }
        }
        for (alg, hits) in [
            ("XOR8", xor_hits),
            ("SUM8", sum_hits),
            ("SUM8_TWOS_COMP", neg_sum_hits),
        ] {
            let ratio = (hits as f64) / n;
            if ratio >= 0.9 {
                out.push(ChecksumCandidate {
                    byte_range: (pos, pos + 1),
                    algorithm: alg.into(),
                    endian: "none".into(),
                    data_id: None,
                    match_ratio: ratio,
                });
            }
        }

        // CRC-8 variants + algebraic DataID check (both raw and trailing 1-byte / 2-byte DataID)
        for (alg_name, poly, init, xorout) in [
            ("CRC8_SAE_J1850", 0x1Du8, 0xFFu8, 0xFFu8),
            ("CRC8_AUTOSAR_H2F", 0x2Fu8, 0xFFu8, 0xFFu8),
            ("CRC8_STD_07", 0x07u8, 0x00u8, 0x00u8),
        ] {
            // Without DataID
            let plain_hits = frames
                .iter()
                .filter(|f| crc8_compute(poly, init, xorout, &slice_without(f)) == f[pos])
                .count();
            let plain_ratio = (plain_hits as f64) / n;
            if plain_ratio >= 0.9 {
                out.push(ChecksumCandidate {
                    byte_range: (pos, pos + 1),
                    algorithm: alg_name.into(),
                    endian: "none".into(),
                    data_id: None,
                    match_ratio: plain_ratio,
                });
                continue;
            }
            // AUTOSAR E2E Profile 1/2/11 appends DataID bytes to CRC input.
            // Invert the final CRC step for frame[0] directly, or test DataID inferred from frame[0].
            let body0 = slice_without(frames[0]);
            let mut state0 = init;
            for &b in &body0 {
                state0 = crc8_step(poly, state0, b);
            }
            let target_pre_xorout = frames[0][pos] ^ xorout;
            let mut found_did: Option<u16> = None;
            // O(256) exact check for 1-byte trailing DataID (e.g., Profile 2 / 11 low byte):
            for cand in 0..=255u8 {
                if crc8_step(poly, state0, cand) == target_pre_xorout {
                    let all_ok = frames
                        .iter()
                        .filter(|f| {
                            let mut b = slice_without(f);
                            b.push(cand);
                            crc8_compute(poly, init, xorout, &b) == f[pos]
                        })
                        .count();
                    if (all_ok as f64) / n >= 0.95 {
                        found_did = Some(u16::from(cand));
                        out.push(ChecksumCandidate {
                            byte_range: (pos, pos + 1),
                            algorithm: alg_name.into(),
                            endian: "none".into(),
                            data_id: found_did,
                            match_ratio: (all_ok as f64) / n,
                        });
                        break;
                    }
                }
            }
            // If not 1-byte DataID, try 2-byte DataID (Profile 1 / 11 16-bit DataID) if needed.
            if found_did.is_none() {
                // Notice: for fixed CRC state after body0, we only check candidates matching frame[0] & frame[1]
                let body1 = slice_without(frames[1]);
                let mut state1 = init;
                for &b in &body1 {
                    state1 = crc8_step(poly, state1, b);
                }
                let t1 = frames[1][pos] ^ xorout;
                'did16: for hi in 0..=255u8 {
                    let s0_hi = crc8_step(poly, state0, hi);
                    let s1_hi = crc8_step(poly, state1, hi);
                    for lo in 0..=255u8 {
                        if crc8_step(poly, s0_hi, lo) == target_pre_xorout
                            && crc8_step(poly, s1_hi, lo) == t1
                        {
                            let did = u16::from_be_bytes([hi, lo]);
                            let all_ok = frames
                                .iter()
                                .filter(|f| {
                                    let mut b = slice_without(f);
                                    b.push(hi);
                                    b.push(lo);
                                    crc8_compute(poly, init, xorout, &b) == f[pos]
                                })
                                .count();
                            if (all_ok as f64) / n >= 0.95 {
                                out.push(ChecksumCandidate {
                                    byte_range: (pos, pos + 1),
                                    algorithm: alg_name.into(),
                                    endian: "big".into(),
                                    data_id: Some(did),
                                    match_ratio: (all_ok as f64) / n,
                                });
                                break 'did16;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2-byte CRC-16 CCITT at start or end
    if dlc >= 4 {
        for pos in [dlc - 2, 0] {
            let (be_hits, le_hits) = frames.iter().fold((0usize, 0usize), |(be, le), f| {
                let mut body = Vec::with_capacity(dlc - 2);
                body.extend_from_slice(&f[..pos]);
                body.extend_from_slice(&f[pos + 2..dlc]);
                let c = crc16_ccitt_compute(&body);
                let obs_be = u16::from_be_bytes([f[pos], f[pos + 1]]);
                let obs_le = u16::from_le_bytes([f[pos], f[pos + 1]]);
                (be + usize::from(c == obs_be), le + usize::from(c == obs_le))
            });
            for (endian, hits) in [("big", be_hits), ("little", le_hits)] {
                let ratio = (hits as f64) / n;
                if ratio >= 0.9 {
                    out.push(ChecksumCandidate {
                        byte_range: (pos, pos + 2),
                        algorithm: "CRC16_CCITT".into(),
                        endian: endian.into(),
                        data_id: None,
                        match_ratio: ratio,
                    });
                }
            }
        }
    }
    out
}

fn detect_multiplexer(frames: &[&[u8]], dlc: usize) -> Option<MuxCandidate> {
    if frames.len() < 4 || dlc < 2 {
        return None;
    }
    for byte_idx in 0..dlc {
        let mut distinct = BTreeSet::new();
        for f in frames {
            distinct.insert(f[byte_idx]);
        }
        if (2..=16).contains(&distinct.len()) && distinct.len() * 2 <= frames.len() {
            // Confirm other bytes vary cleanly across distinct selector values
            let mut varies = false;
            for other in 0..dlc {
                if other == byte_idx {
                    continue;
                }
                let first = frames[0][other];
                if frames.iter().any(|f| f[other] != first) {
                    varies = true;
                    break;
                }
            }
            if varies {
                return Some(MuxCandidate {
                    selector_byte: byte_idx,
                    distinct_values: distinct.into_iter().collect(),
                });
            }
        }
    }
    None
}

/// Automated unknown-frame reverse engineering: byte/bit entropy, rolling counters,
/// CRC/DataID recovery, E2E vs. SecOC classification, and multiplexer discovery.
pub fn analyze_unknown_frames(capture: &BusCapture) -> FrameReReport {
    let mut by_id: BTreeMap<u32, (bool, Vec<&[u8]>)> = BTreeMap::new();
    for f in &capture.frames {
        let entry = by_id.entry(f.id).or_insert((f.extended, Vec::new()));
        entry.1.push(&f.data);
    }

    let mut entries = Vec::with_capacity(by_id.len());
    for (can_id, (extended, payloads)) in &by_id {
        let dlc = payloads.iter().map(|p| p.len()).min().unwrap_or(0);
        let mut changing_byte_mask = 0u64;
        let mut byte_entropy = Vec::with_capacity(dlc);
        let mut bit_flip_counts = vec![0u32; dlc * 8];

        for b_idx in 0..dlc {
            let col: Vec<u8> = payloads.iter().map(|p| p[b_idx]).collect();
            let ent = shannon_entropy_bytes(&col);
            byte_entropy.push(ent);
            if col.windows(2).any(|w| w[0] != w[1]) {
                changing_byte_mask |= 1u64 << (b_idx.min(63));
            }
            for w in col.windows(2) {
                let diff = w[0] ^ w[1];
                for bit in 0..8usize {
                    if (diff >> bit) & 1 != 0 {
                        bit_flip_counts[b_idx * 8 + bit] += 1;
                    }
                }
            }
        }

        let rolling_counters = detect_rolling_counters(payloads, dlc);
        let checksums = detect_checksums(payloads, dlc);
        let mux = detect_multiplexer(payloads, dlc);

        let auth_classification = if let Some(chk) = checksums
            .iter()
            .find(|c| c.algorithm.starts_with("CRC") && c.match_ratio >= 0.95)
        {
            let counter_byte = rolling_counters.first().map(|r| r.byte_index);
            let profile_hint = match (chk.algorithm.as_str(), counter_byte, chk.data_id) {
                ("CRC8_SAE_J1850", Some(_), _) => "AUTOSAR_E2E_Profile1_or_11".into(),
                ("CRC8_AUTOSAR_H2F", Some(_), _) => "AUTOSAR_E2E_Profile2".into(),
                ("CRC16_CCITT", Some(_), _) => "AUTOSAR_E2E_Profile5".into(),
                _ => "CRC_Protected_Frame".into(),
            };
            AuthKind::AutosarE2e {
                profile_hint,
                algorithm: chk.algorithm.clone(),
                data_id: chk.data_id,
                counter_byte,
                crc_byte_range: chk.byte_range,
            }
        } else if dlc >= 5 && payloads.len() >= 4 {
            // Check high-entropy trailing MAC candidate (last 3..=4 bytes) + freshness counter
            let tail_start = dlc - 3;
            let avg_tail_entropy =
                byte_entropy[tail_start..dlc].iter().sum::<f64>() / ((dlc - tail_start) as f64);
            let max_possible = (payloads.len() as f64).log2().min(8.0);
            let freshness = rolling_counters
                .iter()
                .find(|r| r.byte_index < tail_start)
                .map(|r| r.byte_index);
            if avg_tail_entropy >= (max_possible * 0.75).max(1.8) && freshness.is_some() {
                AuthKind::SecOcCmacCandidate {
                    mac_byte_range: (tail_start, dlc),
                    freshness_byte: freshness,
                    avg_tail_entropy,
                }
            } else {
                AuthKind::None
            }
        } else {
            AuthKind::None
        };

        entries.push(FrameReEntry {
            can_id: *can_id,
            extended: *extended,
            frame_count: payloads.len(),
            dlc,
            changing_byte_mask,
            byte_entropy,
            bit_flip_counts,
            rolling_counters,
            checksums,
            mux,
            auth_classification,
        });
    }

    FrameReReport {
        total_frames: capture.frames.len(),
        unique_ids: entries.len(),
        entries,
    }
}

/// Differential capture analysis: compares an action capture against a baseline capture
/// to isolate newly appearing arbitration IDs and exact mutated byte/bit positions.
pub fn diff_captures(baseline: &BusCapture, action: &BusCapture) -> CaptureDiffReport {
    let mut base_map: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
    let mut act_map: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
    for f in &baseline.frames {
        base_map.entry(f.id).or_default().push(&f.data);
    }
    for f in &action.frames {
        act_map.entry(f.id).or_default().push(&f.data);
    }

    let mut all_ids = BTreeSet::new();
    all_ids.extend(base_map.keys().copied());
    all_ids.extend(act_map.keys().copied());

    let mut new_ids = Vec::new();
    let mut missing_ids = Vec::new();
    let mut diffs = Vec::new();

    for id in all_ids {
        let base_frames = base_map.get(&id).map(Vec::as_slice).unwrap_or(&[]);
        let act_frames = act_map.get(&id).map(Vec::as_slice).unwrap_or(&[]);
        if base_frames.is_empty() {
            new_ids.push(id);
            diffs.push(IdDiffEntry {
                can_id: id,
                baseline_count: 0,
                action_count: act_frames.len(),
                status: "new_in_action".into(),
                newly_mutated_bytes: Vec::new(),
                newly_mutated_bits: Vec::new(),
            });
            continue;
        }
        if act_frames.is_empty() {
            missing_ids.push(id);
            diffs.push(IdDiffEntry {
                can_id: id,
                baseline_count: base_frames.len(),
                action_count: 0,
                status: "missing_in_action".into(),
                newly_mutated_bytes: Vec::new(),
                newly_mutated_bits: Vec::new(),
            });
            continue;
        }
        let dlc = base_frames
            .iter()
            .chain(act_frames.iter())
            .map(|p| p.len())
            .min()
            .unwrap_or(0);
        let mut newly_mutated_bytes = Vec::new();
        let mut newly_mutated_bits = Vec::new();
        for b in 0..dlc {
            let base_ref = base_frames[0][b];
            let base_const = base_frames.iter().all(|p| p[b] == base_ref);
            let act_differs_from_base = act_frames.iter().any(|p| p[b] != base_ref);
            if base_const && act_differs_from_base {
                newly_mutated_bytes.push(b);
                for bit in 0..8u8 {
                    let ref_bit = (base_ref >> bit) & 1;
                    if act_frames.iter().any(|p| ((p[b] >> bit) & 1) != ref_bit) {
                        newly_mutated_bits.push((b, bit));
                    }
                }
            }
        }
        let status = if newly_mutated_bytes.is_empty() {
            "unchanged_constant_bytes".into()
        } else {
            "mutated".into()
        };
        diffs.push(IdDiffEntry {
            can_id: id,
            baseline_count: base_frames.len(),
            action_count: act_frames.len(),
            status,
            newly_mutated_bytes,
            newly_mutated_bits,
        });
    }

    CaptureDiffReport {
        baseline_frames: baseline.frames.len(),
        action_frames: action.frames.len(),
        new_ids,
        missing_ids,
        diffs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automotive::CanFrame;

    #[test]
    fn frame_re_recovers_e2e_crc8_dataid_and_separates_secoc() {
        let mut frames = Vec::new();
        let data_id = 0x1234u16;
        for seq in 0..8u8 {
            // ID 0x100: AUTOSAR E2E Profile 1-like (byte 0 = CRC8 J1850 w/ DataID, byte 1 low nibble = counter)
            let mut body = [
                seq & 0x0F,
                0x10,
                seq.wrapping_mul(3),
                0x44,
                0x55,
                0x66,
                0x77,
            ];
            let mut crc_in = body.to_vec();
            crc_in.extend_from_slice(&data_id.to_be_bytes());
            let crc = crc8_compute(0x1D, 0xFF, 0xFF, &crc_in);
            let mut d = vec![crc];
            d.extend_from_slice(&body);
            let _ = &mut body;
            frames.push(CanFrame {
                timestamp_s: f64::from(seq) * 0.01,
                channel: 1,
                id: 0x100,
                extended: false,
                fd: false,
                is_tx: false,
                data: d,
            });

            // ID 0x200: SecOC-like (freshness counter + pseudo-random 3-byte truncated MAC)
            let mut h = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seq);
            h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
            h ^= h >> 27;
            let mac = h.to_be_bytes();
            frames.push(CanFrame {
                timestamp_s: f64::from(seq) * 0.01,
                channel: 1,
                id: 0x200,
                extended: false,
                fd: false,
                is_tx: false,
                data: vec![0xAA, 0xBB, 0xCC, 0xDD, seq, mac[0], mac[1], mac[2]],
            });
        }
        let cap = BusCapture {
            format: "test".into(),
            frames,
            ..Default::default()
        };
        let report = analyze_unknown_frames(&cap);
        assert_eq!(report.unique_ids, 2);
        let e2e = report.entries.iter().find(|e| e.can_id == 0x100).unwrap();
        match &e2e.auth_classification {
            AuthKind::AutosarE2e {
                algorithm,
                data_id: got_did,
                ..
            } => {
                assert_eq!(algorithm, "CRC8_SAE_J1850");
                let recovered = got_did.expect("recovered DataID");
                // Verify recovered DataID reproduces every observed frame's CRC-8 100%
                for f in cap.frames.iter().filter(|f| f.id == 0x100) {
                    let mut check_in = f.data[1..].to_vec();
                    check_in.extend_from_slice(&recovered.to_be_bytes());
                    assert_eq!(crc8_compute(0x1D, 0xFF, 0xFF, &check_in), f.data[0]);
                }
            }
            other => panic!("expected E2E, got {other:?}"),
        }
        let secoc = report.entries.iter().find(|e| e.can_id == 0x200).unwrap();
        assert!(
            matches!(
                secoc.auth_classification,
                AuthKind::SecOcCmacCandidate { .. }
            ),
            "expected SecOC candidate, got {:?}",
            secoc.auth_classification
        );
    }
}
