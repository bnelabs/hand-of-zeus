#![forbid(unsafe_code)]

use super::{
    BusCapture, BusDatabase, CanopenDictionary, CanopenEvent, J1939Event, LinDatabase,
    canopen::{CanopenMessage, SdoStatus},
    decode_canopen, decode_j1939,
    j1939::J1939TransferStatus,
    lin::{LIN_MASTER_REQUEST, LIN_SLAVE_RESPONSE},
};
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub j1939: Vec<J1939Stream>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lin: Vec<LinStream>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canopen_pdos: Vec<CanopenPdoStream>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canopen_sdos: Vec<CanopenSdoStream>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct J1939Stream {
    pub channel: u8,
    pub pgn: u32,
    pub sa: u8,
    pub frames: usize,
    pub completed_transfers: usize,
    pub incomplete_transfers: usize,
    pub aborted_transfers: usize,
    pub name: Option<String>,
    pub proprietary: bool,
    pub payload_analysis: Option<FrameReEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LinStream {
    pub channel: u16,
    pub frame_id: u8,
    pub nad: Option<u8>,
    pub frames: usize,
    pub parity_failures: usize,
    pub checksum_failures: usize,
    pub unknown_signal_bytes: BTreeSet<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CanopenPdoStream {
    pub channel: u8,
    pub cob_id: u16,
    pub node_id: u8,
    pub number: u16,
    pub transmit: bool,
    pub frames: usize,
    pub payload_lengths: BTreeSet<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CanopenSdoStream {
    pub channel: u8,
    pub node_id: u8,
    pub index: u16,
    pub subindex: u8,
    pub name: Option<String>,
    pub documented: Option<bool>,
    pub completed: usize,
    pub aborted: usize,
    pub errors: usize,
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

#[inline]
fn crc8_inv_step(poly: u8, mut crc: u8, byte: u8) -> u8 {
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            ((crc ^ poly) >> 1) | 0x80
        } else {
            crc >> 1
        };
    }
    crc ^ byte
}

#[inline]
fn crc16_ccitt_step(mut crc: u16, byte: u8) -> u16 {
    crc ^= u16::from(byte) << 8;
    for _ in 0..8 {
        crc = if crc & 0x8000 != 0 {
            (crc << 1) ^ 0x1021
        } else {
            crc << 1
        };
    }
    crc
}

#[inline]
fn crc16_ccitt_inv_step(mut crc: u16, byte: u8) -> u16 {
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            ((crc ^ 0x1021) >> 1) | 0x8000
        } else {
            crc >> 1
        };
    }
    crc ^ (u16::from(byte) << 8)
}

/// AUTOSAR CRC-8 SAE J1850 (`poly=0x1D, init=0xFF, xorout=0xFF`).
pub fn crc8_sae_j1850(data: &[u8]) -> u8 {
    crc8_compute(0x1D, 0xFF, 0xFF, data)
}

/// AUTOSAR CRC-8H2F (`poly=0x2F, init=0xFF, xorout=0xFF`).
pub fn crc8_h2f(data: &[u8]) -> u8 {
    crc8_compute(0x2F, 0xFF, 0xFF, data)
}

/// AUTOSAR Profile 4 CRC-32P4 (`poly=0xF4ACFB13` reflected `0xC8DF352F`, init/xorout `0xFFFFFFFF`).
pub fn crc32_p4_compute(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xC8DF_352F
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// AUTOSAR Profile 7 CRC-64-ECMA-182 (`poly=0x42F0E1EBA9EA3693` reflected `0xC96C5795D7870F42`).
pub fn crc64_ecma_compute(data: &[u8]) -> u64 {
    let mut crc = 0xFFFF_FFFF_FFFF_FFFFu64;
    for &b in data {
        crc ^= u64::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xC96C_5795_D787_0F42
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF_FFFF_FFFF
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
    analyze_unknown_frames_with_databases(capture, None, None, None)
}

fn analyze_payloads(can_id: u32, extended: bool, payloads: &[&[u8]]) -> FrameReEntry {
    let dlc = payloads.iter().map(|p| p.len()).min().unwrap_or(0).min(64);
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

    FrameReEntry {
        can_id,
        extended,
        frame_count: payloads.len(),
        dlc,
        changing_byte_mask,
        byte_entropy,
        bit_flip_counts,
        rolling_counters,
        checksums,
        mux,
        auth_classification,
    }
}

pub fn analyze_unknown_frames_with_databases(
    capture: &BusCapture,
    dbc: Option<&BusDatabase>,
    ldf: Option<&LinDatabase>,
    eds: Option<&CanopenDictionary>,
) -> FrameReReport {
    let mut by_id: BTreeMap<(u32, bool), Vec<&[u8]>> = BTreeMap::new();
    for frame in &capture.frames {
        by_id
            .entry((frame.id, frame.extended))
            .or_default()
            .push(&frame.data);
    }
    let entries: Vec<_> = by_id
        .into_iter()
        .map(|((id, extended), payloads)| analyze_payloads(id, extended, &payloads))
        .collect();

    let j1939_events = decode_j1939(&capture.frames, dbc);
    let mut streams = BTreeMap::<_, (J1939Stream, Vec<&[u8]>)>::new();
    for event in &j1939_events {
        let (channel, pgn, sa, name) = match event {
            J1939Event::Frame(row) => (
                row.channel,
                row.identifier.pgn,
                row.identifier.sa,
                &row.name,
            ),
            J1939Event::Transfer(row) => {
                let Some(pgn) = row.pgn else { continue };
                (row.channel, pgn, row.sa, &row.name)
            }
        };
        let (stream, payloads) = streams.entry((channel, pgn, sa)).or_insert_with(|| {
            let proprietary = matches!(pgn, 0xef00 | 0x1ef00 | 0xff00..=0xffff);
            (
                J1939Stream {
                    channel,
                    pgn,
                    sa,
                    proprietary,
                    ..Default::default()
                },
                Vec::new(),
            )
        });
        if stream.name.is_none() {
            stream.name.clone_from(name);
        }
        match event {
            J1939Event::Frame(row) => {
                stream.frames += 1;
                payloads.push(&row.data);
            }
            J1939Event::Transfer(row) => match row.status {
                J1939TransferStatus::Complete => {
                    stream.completed_transfers += 1;
                    payloads.push(&row.data);
                }
                J1939TransferStatus::Aborted => stream.aborted_transfers += 1,
                _ => stream.incomplete_transfers += 1,
            },
        }
    }
    let j1939 = streams
        .into_values()
        .map(|(mut stream, payloads)| {
            if !payloads.is_empty() && (stream.proprietary || stream.name.is_none()) {
                stream.payload_analysis = Some(analyze_payloads(stream.pgn, true, &payloads));
            }
            stream
        })
        .collect();

    let mut lin = BTreeMap::<_, LinStream>::new();
    for frame in &capture.lin_frames {
        let nad = if matches!(frame.frame_id, LIN_MASTER_REQUEST | LIN_SLAVE_RESPONSE) {
            frame.data.first().copied()
        } else {
            None
        };
        let entry = lin
            .entry((frame.bus_scope(), frame.frame_id, nad))
            .or_insert_with(|| LinStream {
                channel: frame.channel,
                frame_id: frame.frame_id,
                nad,
                ..Default::default()
            });
        entry.frames += 1;
        entry.parity_failures += usize::from(frame.parity_valid == Some(false));
        entry.checksum_failures += usize::from(frame.checksum_valid == Some(false));
        let mut known = 0u64;
        if let Some((db, layout)) =
            ldf.and_then(|db| db.frames.get(&frame.frame_id).map(|layout| (db, layout)))
        {
            for (name, &pos) in &layout.signals {
                if let Some(signal) = db.signals.get(name) {
                    let last = pos.saturating_add(signal.width).min(64);
                    for bit in pos..last {
                        known |= 1 << bit;
                    }
                }
            }
        }
        entry.unknown_signal_bytes.extend(
            (0..frame.data.len().min(8)).filter(|byte| (known >> (8 * byte)) as u8 != 0xff),
        );
    }

    let mut pdos = BTreeMap::<_, CanopenPdoStream>::new();
    let mut sdos = BTreeMap::<_, CanopenSdoStream>::new();
    for event in decode_canopen(&capture.frames, eds) {
        match event {
            CanopenEvent::Frame(frame) => {
                if let (CanopenMessage::Pdo { number, transmit }, Some(node_id)) =
                    (frame.message, frame.node_id)
                {
                    let entry = pdos
                        .entry((frame.channel, frame.cob_id, node_id, number, transmit))
                        .or_insert_with(|| CanopenPdoStream {
                            channel: frame.channel,
                            cob_id: frame.cob_id,
                            node_id,
                            number,
                            transmit,
                            ..Default::default()
                        });
                    entry.frames += 1;
                    entry.payload_lengths.insert(frame.data.len());
                }
            }
            CanopenEvent::Transfer(row) => {
                let entry = sdos
                    .entry((row.channel, row.node_id, row.index, row.subindex))
                    .or_insert_with(|| CanopenSdoStream {
                        channel: row.channel,
                        node_id: row.node_id,
                        index: row.index,
                        subindex: row.subindex,
                        name: row.parameter_name,
                        documented: row.documented,
                        ..Default::default()
                    });
                match row.status {
                    SdoStatus::Complete => entry.completed += 1,
                    SdoStatus::Aborted => entry.aborted += 1,
                    _ => entry.errors += 1,
                }
            }
        }
    }
    FrameReReport {
        total_frames: capture.frames.len(),
        unique_ids: entries.len(),
        entries,
        j1939,
        lin: lin.into_values().collect(),
        canopen_pdos: pdos.into_values().collect(),
        canopen_sdos: sdos.into_values().collect(),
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum E2eProfileKind {
    Profile1,
    Profile2,
    Profile4,
    Profile5,
    Profile6,
    Profile7,
}

impl E2eProfileKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Profile1 => "AUTOSAR_E2E_Profile1",
            Self::Profile2 => "AUTOSAR_E2E_Profile2",
            Self::Profile4 => "AUTOSAR_E2E_Profile4",
            Self::Profile5 => "AUTOSAR_E2E_Profile5",
            Self::Profile6 => "AUTOSAR_E2E_Profile6",
            Self::Profile7 => "AUTOSAR_E2E_Profile7",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum LockedE2eSpec {
    Profile1 {
        crc_pos: usize,
        counter_pos: usize,
        counter_shift: u8,
        data_id: u16,
        prepend_did: bool,
        did_big_endian: bool,
    },
    Profile2 {
        crc_pos: usize,
        counter_pos: usize,
        counter_shift: u8,
        data_id: Option<u8>,
    },
    Profile4 {
        data_id: u32,
    },
    Profile5 {
        data_id: u16,
        did_little_endian: bool,
    },
    Profile6 {
        data_id: u16,
    },
    Profile7 {
        data_id: u32,
    },
}

impl LockedE2eSpec {
    fn profile(&self) -> E2eProfileKind {
        match self {
            Self::Profile1 { .. } => E2eProfileKind::Profile1,
            Self::Profile2 { .. } => E2eProfileKind::Profile2,
            Self::Profile4 { .. } => E2eProfileKind::Profile4,
            Self::Profile5 { .. } => E2eProfileKind::Profile5,
            Self::Profile6 { .. } => E2eProfileKind::Profile6,
            Self::Profile7 { .. } => E2eProfileKind::Profile7,
        }
    }

    fn modulus(&self) -> u64 {
        match self {
            Self::Profile1 { .. } => 15,
            Self::Profile2 { .. } => 16,
            Self::Profile4 { .. } => 65_536,
            Self::Profile5 { .. } | Self::Profile6 { .. } => 256,
            Self::Profile7 { .. } => 1u64 << 32,
        }
    }

    fn data_id_opt(&self) -> Option<u32> {
        match self {
            Self::Profile1 { data_id, .. }
            | Self::Profile5 { data_id, .. }
            | Self::Profile6 { data_id } => Some(u32::from(*data_id)),
            Self::Profile2 { data_id, .. } => data_id.map(u32::from),
            Self::Profile4 { data_id } | Self::Profile7 { data_id } => Some(*data_id),
        }
    }

    fn verify(&self, data: &[u8]) -> Option<(bool, u64)> {
        match *self {
            Self::Profile1 {
                crc_pos,
                counter_pos,
                counter_shift,
                data_id,
                prepend_did,
                did_big_endian,
            } => {
                if data.len() <= crc_pos.max(counter_pos) {
                    return None;
                }
                let ctr = u64::from((data[counter_pos] >> counter_shift) & 0x0F);
                let did_bytes = if did_big_endian {
                    data_id.to_be_bytes()
                } else {
                    data_id.to_le_bytes()
                };
                let mut input = Vec::with_capacity(data.len() + 1);
                if prepend_did {
                    input.extend_from_slice(&did_bytes);
                }
                input.extend_from_slice(&data[..crc_pos]);
                input.extend_from_slice(&data[crc_pos + 1..]);
                if !prepend_did {
                    input.extend_from_slice(&did_bytes);
                }
                Some((crc8_sae_j1850(&input) == data[crc_pos], ctr))
            }
            Self::Profile2 {
                crc_pos,
                counter_pos,
                counter_shift,
                data_id,
            } => {
                if data.len() <= crc_pos.max(counter_pos) {
                    return None;
                }
                let ctr = u64::from((data[counter_pos] >> counter_shift) & 0x0F);
                let mut input = Vec::with_capacity(data.len());
                input.extend_from_slice(&data[..crc_pos]);
                input.extend_from_slice(&data[crc_pos + 1..]);
                if let Some(did) = data_id {
                    input.push(did);
                }
                Some((crc8_h2f(&input) == data[crc_pos], ctr))
            }
            Self::Profile4 { .. } => {
                if data.len() < 12 {
                    return None;
                }
                let ctr = u64::from(u16::from_be_bytes([data[2], data[3]]));
                let obs = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                let mut input = Vec::with_capacity(data.len() - 4);
                input.extend_from_slice(&data[0..8]);
                input.extend_from_slice(&data[12..]);
                Some((crc32_p4_compute(&input) == obs, ctr))
            }
            Self::Profile5 {
                data_id,
                did_little_endian,
            } => {
                if data.len() < 3 {
                    return None;
                }
                let ctr = u64::from(data[2]);
                let obs = u16::from_le_bytes([data[0], data[1]]);
                let mut input = Vec::with_capacity(data.len());
                input.extend_from_slice(&data[2..]);
                if did_little_endian {
                    input.extend_from_slice(&data_id.to_le_bytes());
                } else {
                    input.extend_from_slice(&data_id.to_be_bytes());
                }
                Some((crc16_ccitt_compute(&input) == obs, ctr))
            }
            Self::Profile6 { data_id } => {
                if data.len() < 5 {
                    return None;
                }
                let ctr = u64::from(data[4]);
                let obs = u16::from_be_bytes([data[0], data[1]]);
                let mut input = Vec::with_capacity(data.len());
                input.extend_from_slice(&data[2..]);
                input.extend_from_slice(&data_id.to_be_bytes());
                Some((crc16_ccitt_compute(&input) == obs, ctr))
            }
            Self::Profile7 { .. } => {
                if data.len() < 20 {
                    return None;
                }
                let ctr = u64::from(u32::from_be_bytes([data[12], data[13], data[14], data[15]]));
                let obs = u64::from_be_bytes(data[0..8].try_into().unwrap());
                Some((crc64_ecma_compute(&data[8..]) == obs, ctr))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct E2eFault {
    pub timestamp_s: f64,
    pub bus: String,
    pub id: u32,
    pub profile: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct E2eStreamSummary {
    pub bus: String,
    pub id: u32,
    pub profile: String,
    pub data_id: Option<u32>,
    pub total_frames: usize,
    pub valid_frames: usize,
    pub crc_errors: usize,
    pub counter_jumps: usize,
    pub counter_repeats: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct E2eAuditReport {
    pub protected_streams: usize,
    pub decoy_or_unprotected_streams: usize,
    pub total_protected_frames: usize,
    pub total_valid_frames: usize,
    pub total_crc_errors: usize,
    pub total_counter_jumps: usize,
    pub total_counter_repeats: usize,
    pub streams: Vec<E2eStreamSummary>,
    pub faults: Vec<E2eFault>,
}

fn counter_progression_ok(vals: impl Iterator<Item = u64>, modulus: u64) -> bool {
    let mut seq: Vec<u64> = vals.collect();
    if seq.len() < 4 {
        return false;
    }
    let distinct: BTreeSet<u64> = seq.iter().copied().collect();
    if distinct.len() < 3 {
        return false;
    }
    let mut ok = 0usize;
    let total = seq.len() - 1;
    for w in seq.windows(2) {
        if (w[0] + 1) % modulus == w[1] {
            ok += 1;
        }
    }
    let _ = &mut seq;
    (ok as f64) / (total as f64) >= 0.70
}

fn find_counter_nibble(
    sample: &[&(f64, Vec<u8>)],
    crc_pos: usize,
    modulus: u64,
) -> Option<(usize, u8)> {
    let dlc = sample.iter().map(|s| s.1.len()).min().unwrap_or(0);
    for pos in 0..dlc {
        if pos == crc_pos {
            continue;
        }
        for shift in [0u8, 4u8] {
            if counter_progression_ok(
                sample.iter().map(|s| u64::from((s.1[pos] >> shift) & 0x0F)),
                modulus,
            ) {
                return Some((pos, shift));
            }
        }
    }
    None
}

fn detect_e2e_spec(sample: &[&(f64, Vec<u8>)]) -> Option<LockedE2eSpec> {
    if sample.len() < 4 {
        return None;
    }
    let min_len = sample.iter().map(|s| s.1.len()).min().unwrap_or(0);
    let n = sample.len() as f64;

    // Profile 7 (20-byte header)
    if min_len >= 20 {
        let len_ok = sample
            .iter()
            .filter(|s| {
                u32::from_be_bytes([s.1[8], s.1[9], s.1[10], s.1[11]]) as usize == s.1.len()
            })
            .count();
        let ctr_ok = counter_progression_ok(
            sample
                .iter()
                .map(|s| u64::from(u32::from_be_bytes([s.1[12], s.1[13], s.1[14], s.1[15]]))),
            1u64 << 32,
        );
        if len_ok as f64 / n >= 0.85 && ctr_ok {
            let did = u32::from_be_bytes([
                sample[0].1[16],
                sample[0].1[17],
                sample[0].1[18],
                sample[0].1[19],
            ]);
            let spec = LockedE2eSpec::Profile7 { data_id: did };
            let crc_ok = sample
                .iter()
                .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                .count();
            if crc_ok as f64 / n >= 0.75 {
                return Some(spec);
            }
        }
    }

    // Profile 4 (12-byte header)
    if min_len >= 12 {
        let len_ok = sample
            .iter()
            .filter(|s| usize::from(u16::from_be_bytes([s.1[0], s.1[1]])) == s.1.len())
            .count();
        let ctr_ok = counter_progression_ok(
            sample
                .iter()
                .map(|s| u64::from(u16::from_be_bytes([s.1[2], s.1[3]]))),
            65_536,
        );
        if len_ok as f64 / n >= 0.85 && ctr_ok {
            let did = u32::from_be_bytes([
                sample[0].1[4],
                sample[0].1[5],
                sample[0].1[6],
                sample[0].1[7],
            ]);
            let spec = LockedE2eSpec::Profile4 { data_id: did };
            let crc_ok = sample
                .iter()
                .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                .count();
            if crc_ok as f64 / n >= 0.75 {
                return Some(spec);
            }
        }
    }

    // Profile 6 (5-byte header: crc16_be, len_be, ctr_u8)
    if min_len >= 5 {
        let len_ok = sample
            .iter()
            .filter(|s| usize::from(u16::from_be_bytes([s.1[2], s.1[3]])) == s.1.len())
            .count();
        let ctr_ok = counter_progression_ok(sample.iter().map(|s| u64::from(s.1[4])), 256);
        if len_ok as f64 / n >= 0.85 && ctr_ok {
            // Solve 16-bit BE DataID in 256 steps from sample[0] or sample[1]
            for anchor in 0..2 {
                let d = &sample[anchor].1;
                let obs = u16::from_be_bytes([d[0], d[1]]);
                let s0 = crc16_ccitt_compute(&d[2..]);
                let pre_hi = crc16_ccitt_inv_step(obs, 0);
                for b0 in 0..=255u8 {
                    let s1 = crc16_ccitt_step(s0, b0);
                    if (s1 & 0xFF) == (pre_hi & 0xFF) {
                        let b1 = ((s1 ^ pre_hi) >> 8) as u8;
                        let did = u16::from_be_bytes([b0, b1]);
                        let spec = LockedE2eSpec::Profile6 { data_id: did };
                        let crc_ok = sample
                            .iter()
                            .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                            .count();
                        if crc_ok as f64 / n >= 0.75 {
                            return Some(spec);
                        }
                    }
                }
            }
        }
    }

    // Profile 5 (3-byte header: crc16_le, ctr_u8)
    if min_len >= 3 && counter_progression_ok(sample.iter().map(|s| u64::from(s.1[2])), 256) {
        for anchor in 0..2 {
            let d = &sample[anchor].1;
            let obs = u16::from_le_bytes([d[0], d[1]]);
            let s0 = crc16_ccitt_compute(&d[2..]);
            let pre_hi = crc16_ccitt_inv_step(obs, 0);
            for b0 in 0..=255u8 {
                let s1 = crc16_ccitt_step(s0, b0);
                if (s1 & 0xFF) == (pre_hi & 0xFF) {
                    let b1 = ((s1 ^ pre_hi) >> 8) as u8;
                    for (did, did_le) in [
                        (u16::from_le_bytes([b0, b1]), true),
                        (u16::from_be_bytes([b0, b1]), false),
                    ] {
                        let spec = LockedE2eSpec::Profile5 {
                            data_id: did,
                            did_little_endian: did_le,
                        };
                        let crc_ok = sample
                            .iter()
                            .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                            .count();
                        if crc_ok as f64 / n >= 0.75 {
                            return Some(spec);
                        }
                    }
                }
            }
        }
    }

    // Profile 1 (CRC8 SAE J1850 + mod-15 nibble counter) & Profile 2 (CRC8 H2F + mod-16 nibble counter)
    if min_len >= 2 {
        let mut crc_positions = vec![0usize];
        if min_len > 2 {
            crc_positions.push(min_len - 1);
        }
        // Check Profile 2 (mod 16) and Profile 1 (mod 15)
        for &crc_pos in &crc_positions {
            if let Some((ctr_pos, ctr_shift)) = find_counter_nibble(sample, crc_pos, 16) {
                // Check CRC-8H2F (no DataID or 1-byte DataID)
                let no_did = LockedE2eSpec::Profile2 {
                    crc_pos,
                    counter_pos: ctr_pos,
                    counter_shift: ctr_shift,
                    data_id: None,
                };
                if sample
                    .iter()
                    .filter(|s| no_did.verify(&s.1).is_some_and(|r| r.0))
                    .count() as f64
                    / n
                    >= 0.75
                {
                    return Some(no_did);
                }
                for anchor in 0..2 {
                    let d = &sample[anchor].1;
                    let mut st = 0xFFu8;
                    for &b in d[..crc_pos].iter().chain(d[crc_pos + 1..].iter()) {
                        st = crc8_step(0x2F, st, b);
                    }
                    let target = d[crc_pos] ^ 0xFF;
                    for cand in 0..=255u8 {
                        if crc8_step(0x2F, st, cand) == target {
                            let spec = LockedE2eSpec::Profile2 {
                                crc_pos,
                                counter_pos: ctr_pos,
                                counter_shift: ctr_shift,
                                data_id: Some(cand),
                            };
                            if sample
                                .iter()
                                .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                                .count() as f64
                                / n
                                >= 0.75
                            {
                                return Some(spec);
                            }
                        }
                    }
                }
            }
            if let Some((ctr_pos, ctr_shift)) = find_counter_nibble(sample, crc_pos, 15) {
                for anchor in 0..2 {
                    let d = &sample[anchor].1;
                    // 1) Prepend DataID (official AUTOSAR Profile 1): invert backward through body in O(L)
                    let mut req_after_did = d[crc_pos] ^ 0xFF;
                    for &b in d[..crc_pos].iter().chain(d[crc_pos + 1..].iter()).rev() {
                        req_after_did = crc8_inv_step(0x1D, req_after_did, b);
                    }
                    for b0 in 0..=255u8 {
                        let s_after_b0 = crc8_step(0x1D, 0xFF, b0);
                        let b1 =
                            (0..=255u8).find(|&x| crc8_step(0x1D, s_after_b0, x) == req_after_did);
                        if let Some(b1) = b1 {
                            let did = u16::from_le_bytes([b0, b1]);
                            let spec = LockedE2eSpec::Profile1 {
                                crc_pos,
                                counter_pos: ctr_pos,
                                counter_shift: ctr_shift,
                                data_id: did,
                                prepend_did: true,
                                did_big_endian: false,
                            };
                            if sample
                                .iter()
                                .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                                .count() as f64
                                / n
                                >= 0.75
                            {
                                return Some(spec);
                            }
                        }
                    }
                    // 2) Append DataID (legacy HoZ variant)
                    let mut st = 0xFFu8;
                    for &b in d[..crc_pos].iter().chain(d[crc_pos + 1..].iter()) {
                        st = crc8_step(0x1D, st, b);
                    }
                    let target = d[crc_pos] ^ 0xFF;
                    for b0 in 0..=255u8 {
                        let s_hi = crc8_step(0x1D, st, b0);
                        if let Some(b1) = (0..=255u8).find(|&x| crc8_step(0x1D, s_hi, x) == target)
                        {
                            let did = u16::from_be_bytes([b0, b1]);
                            let spec = LockedE2eSpec::Profile1 {
                                crc_pos,
                                counter_pos: ctr_pos,
                                counter_shift: ctr_shift,
                                data_id: did,
                                prepend_did: false,
                                did_big_endian: true,
                            };
                            if sample
                                .iter()
                                .filter(|s| spec.verify(&s.1).is_some_and(|r| r.0))
                                .count() as f64
                                / n
                                >= 0.75
                            {
                                return Some(spec);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

enum E2eStreamState {
    Sampling(Vec<(f64, Vec<u8>)>),
    Locked {
        spec: LockedE2eSpec,
        total: usize,
        valid: usize,
        crc_errors: usize,
        counter_jumps: usize,
        counter_repeats: usize,
        last_ctr: Option<u64>,
    },
    Unprotected(usize),
}

/// Constant-memory streaming AUTOSAR E2E Profiles `1, 2, 4, 5, 6, 7` detector and auditor.
#[derive(Default)]
pub struct StreamingE2eAuditor {
    streams: BTreeMap<(String, u32), E2eStreamState>,
    faults: Vec<E2eFault>,
}

impl StreamingE2eAuditor {
    fn push_fault(&mut self, fault: E2eFault) {
        if self.faults.len() < 256 {
            self.faults.push(fault);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_locked(
        spec: &LockedE2eSpec,
        bus: &str,
        id: u32,
        ts: f64,
        data: &[u8],
        total: &mut usize,
        valid: &mut usize,
        crc_errors: &mut usize,
        counter_jumps: &mut usize,
        counter_repeats: &mut usize,
        last_ctr: &mut Option<u64>,
        faults: &mut Vec<E2eFault>,
    ) {
        *total += 1;
        let Some((crc_ok, ctr)) = spec.verify(data) else {
            *crc_errors += 1;
            return;
        };
        let mut ok = true;
        if !crc_ok {
            ok = false;
            *crc_errors += 1;
            if faults.len() < 256 {
                faults.push(E2eFault {
                    timestamp_s: ts,
                    bus: bus.to_owned(),
                    id,
                    profile: spec.profile().label().into(),
                    kind: "crc_error".into(),
                    detail: format!(
                        "{} CRC error on {bus} 0x{id:X} (ctr={ctr})",
                        spec.profile().label()
                    ),
                });
            }
        }
        if let Some(prev) = *last_ctr {
            let m = spec.modulus();
            let delta = (ctr + m - (prev % m)) % m;
            if delta == 0 {
                ok = false;
                *counter_repeats += 1;
                if faults.len() < 256 {
                    faults.push(E2eFault {
                        timestamp_s: ts,
                        bus: bus.to_owned(),
                        id,
                        profile: spec.profile().label().into(),
                        kind: "counter_repeat".into(),
                        detail: format!(
                            "{} repeated counter {ctr} on {bus} 0x{id:X}",
                            spec.profile().label()
                        ),
                    });
                }
            } else if delta > 1 {
                ok = false;
                *counter_jumps += 1;
                if faults.len() < 256 {
                    faults.push(E2eFault {
                        timestamp_s: ts,
                        bus: bus.to_owned(),
                        id,
                        profile: spec.profile().label().into(),
                        kind: "counter_jump".into(),
                        detail: format!(
                            "{} counter jump {prev} -> {ctr} (delta={delta}) on {bus} 0x{id:X}",
                            spec.profile().label()
                        ),
                    });
                }
            }
        }
        *last_ctr = Some(ctr);
        if ok {
            *valid += 1;
        }
    }

    pub fn ingest(&mut self, bus: &str, id: u32, timestamp_s: f64, data: &[u8]) {
        let key = (bus.to_owned(), id);
        let state = self
            .streams
            .entry(key)
            .or_insert_with(|| E2eStreamState::Sampling(Vec::with_capacity(64)));
        match state {
            E2eStreamState::Unprotected(cnt) => {
                *cnt += 1;
            }
            E2eStreamState::Locked {
                spec,
                total,
                valid,
                crc_errors,
                counter_jumps,
                counter_repeats,
                last_ctr,
            } => {
                Self::apply_locked(
                    spec,
                    bus,
                    id,
                    timestamp_s,
                    data,
                    total,
                    valid,
                    crc_errors,
                    counter_jumps,
                    counter_repeats,
                    last_ctr,
                    &mut self.faults,
                );
            }
            E2eStreamState::Sampling(buf) => {
                buf.push((timestamp_s, data.to_vec()));
                if buf.len() >= 64 {
                    let refs: Vec<&(f64, Vec<u8>)> = buf.iter().collect();
                    if let Some(spec) = detect_e2e_spec(&refs) {
                        let mut total = 0usize;
                        let mut valid = 0usize;
                        let mut crc_errors = 0usize;
                        let mut counter_jumps = 0usize;
                        let mut counter_repeats = 0usize;
                        let mut last_ctr = None;
                        for (ts, d) in buf.iter() {
                            Self::apply_locked(
                                &spec,
                                bus,
                                id,
                                *ts,
                                d,
                                &mut total,
                                &mut valid,
                                &mut crc_errors,
                                &mut counter_jumps,
                                &mut counter_repeats,
                                &mut last_ctr,
                                &mut self.faults,
                            );
                        }
                        *state = E2eStreamState::Locked {
                            spec,
                            total,
                            valid,
                            crc_errors,
                            counter_jumps,
                            counter_repeats,
                            last_ctr,
                        };
                    } else {
                        *state = E2eStreamState::Unprotected(buf.len());
                    }
                }
            }
        }
    }

    pub fn finish(mut self) -> E2eAuditReport {
        let mut report = E2eAuditReport::default();
        let streams = std::mem::take(&mut self.streams);
        for ((bus, id), state) in streams {
            let locked = match state {
                E2eStreamState::Unprotected(_) => {
                    report.decoy_or_unprotected_streams += 1;
                    continue;
                }
                E2eStreamState::Locked {
                    spec,
                    total,
                    valid,
                    crc_errors,
                    counter_jumps,
                    counter_repeats,
                    ..
                } => Some((
                    spec,
                    total,
                    valid,
                    crc_errors,
                    counter_jumps,
                    counter_repeats,
                )),
                E2eStreamState::Sampling(buf) => {
                    let refs: Vec<&(f64, Vec<u8>)> = buf.iter().collect();
                    if let Some(spec) = detect_e2e_spec(&refs) {
                        let mut total = 0usize;
                        let mut valid = 0usize;
                        let mut crc_errors = 0usize;
                        let mut counter_jumps = 0usize;
                        let mut counter_repeats = 0usize;
                        let mut last_ctr = None;
                        for (ts, d) in &buf {
                            Self::apply_locked(
                                &spec,
                                &bus,
                                id,
                                *ts,
                                d,
                                &mut total,
                                &mut valid,
                                &mut crc_errors,
                                &mut counter_jumps,
                                &mut counter_repeats,
                                &mut last_ctr,
                                &mut self.faults,
                            );
                        }
                        Some((
                            spec,
                            total,
                            valid,
                            crc_errors,
                            counter_jumps,
                            counter_repeats,
                        ))
                    } else {
                        report.decoy_or_unprotected_streams += 1;
                        None
                    }
                }
            };
            if let Some((spec, total, valid, crc_errors, counter_jumps, counter_repeats)) = locked {
                report.protected_streams += 1;
                report.total_protected_frames += total;
                report.total_valid_frames += valid;
                report.total_crc_errors += crc_errors;
                report.total_counter_jumps += counter_jumps;
                report.total_counter_repeats += counter_repeats;
                report.streams.push(E2eStreamSummary {
                    bus,
                    id,
                    profile: spec.profile().label().into(),
                    data_id: spec.data_id_opt(),
                    total_frames: total,
                    valid_frames: valid,
                    crc_errors,
                    counter_jumps,
                    counter_repeats,
                });
            }
        }
        report.faults = self.faults;
        let _ = Self::push_fault;
        report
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
                message_name: None,
                decoded_signals: Vec::new(),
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
                message_name: None,
                decoded_signals: Vec::new(),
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

    #[test]
    fn crc_check_values_and_streaming_e2e_profiles_1_2_4_5_6_7_with_decoys() {
        // Official AUTOSAR CRC check values on b"123456789"
        assert_eq!(crc8_sae_j1850(b"123456789"), 0x4B);
        assert_eq!(crc8_h2f(b"123456789"), 0xDF);
        assert_eq!(crc32_p4_compute(b"123456789"), 0x1697_D06A);
        assert_eq!(crc64_ecma_compute(b"123456789"), 0x995D_C9BB_DF19_39FA);

        let mut aud = StreamingE2eAuditor::default();
        for i in 0..16u32 {
            let ts = f64::from(i) * 0.01;
            // Profile 1 (id=0x101, DataID=0x1234 LE prepended, mod 15)
            let ctr1 = (i % 15) as u8;
            let did1 = 0x1234u16;
            let mut p1_body = vec![ctr1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
            let mut p1_in = did1.to_le_bytes().to_vec();
            p1_in.extend_from_slice(&p1_body);
            let mut p1 = vec![crc8_sae_j1850(&p1_in)];
            p1.append(&mut p1_body);
            if i == 10 {
                p1[0] ^= 0xFF; // bad CRC
            }
            aud.ingest("can", 0x101, ts, &p1);

            // Profile 2 (id=0x102, DataID=0x5A, mod 16)
            let ctr2 = (i % 16) as u8;
            let p2_body = vec![ctr2, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76];
            let mut p2_in = p2_body.clone();
            p2_in.push(0x5A);
            let mut p2 = vec![crc8_h2f(&p2_in)];
            p2.extend_from_slice(&p2_body);
            aud.ingest("can", 0x102, ts, &p2);

            // Profile 4 (id=0x104, 16-byte PDU)
            let mut p4 = vec![0u8; 16];
            p4[0..2].copy_from_slice(&16u16.to_be_bytes());
            p4[2..4].copy_from_slice(&(i as u16).to_be_bytes());
            p4[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
            p4[12..16].copy_from_slice(&[0xA1, 0xB2, 0xC3, i as u8]);
            let mut p4_in = p4[0..8].to_vec();
            p4_in.extend_from_slice(&p4[12..16]);
            p4[8..12].copy_from_slice(&crc32_p4_compute(&p4_in).to_be_bytes());
            aud.ingest("canfd", 0x104, ts, &p4);

            // Profile 5 (id=0x105, 8-byte PDU, DataID=0x4567 LE)
            let mut p5_body = vec![i as u8, 0x10, 0x20, 0x30, 0x40, 0x50];
            let mut p5_in = p5_body.clone();
            p5_in.extend_from_slice(&0x4567u16.to_le_bytes());
            let mut p5 = crc16_ccitt_compute(&p5_in).to_le_bytes().to_vec();
            p5.append(&mut p5_body);
            aud.ingest("can", 0x105, ts, &p5);

            // Profile 6 (id=0x106, 12-byte PDU, DataID=0x89AB BE)
            let mut p6_body = vec![0u8; 10];
            p6_body[0..2].copy_from_slice(&12u16.to_be_bytes());
            p6_body[2] = i as u8;
            p6_body[3] = 0x77;
            let mut p6_in = p6_body.clone();
            p6_in.extend_from_slice(&0x89ABu16.to_be_bytes());
            let mut p6 = crc16_ccitt_compute(&p6_in).to_be_bytes().to_vec();
            p6.extend_from_slice(&p6_body);
            aud.ingest("canfd", 0x106, ts, &p6);

            // Profile 7 (id=0x107, 28-byte PDU)
            let mut p7 = vec![0u8; 28];
            p7[8..12].copy_from_slice(&28u32.to_be_bytes());
            p7[12..16].copy_from_slice(&i.to_be_bytes());
            p7[16..20].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
            p7[20..28].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, i as u8]);
            let crc7 = crc64_ecma_compute(&p7[8..]).to_be_bytes();
            p7[0..8].copy_from_slice(&crc7);
            aud.ingest("canxl", 0x107, ts, &p7);

            // Decoy: constant counter, high entropy bytes (must NOT trigger false positive!)
            let decoy = vec![
                (i.wrapping_mul(73) ^ 0x5A) as u8,
                (i.wrapping_mul(19) ^ 0xA5) as u8,
                0x03, // constant counter
                0xFE,
                0xDC,
                0xBA,
                0x98,
                0x76,
            ];
            aud.ingest("can", 0x700, ts, &decoy);
        }

        let report = aud.finish();
        assert_eq!(report.protected_streams, 6);
        assert_eq!(report.decoy_or_unprotected_streams, 1);
        assert_eq!(report.total_crc_errors, 1);
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x101)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile1"
        );
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x102)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile2"
        );
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x104)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile4"
        );
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x105)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile5"
        );
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x106)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile6"
        );
        assert_eq!(
            report
                .streams
                .iter()
                .find(|s| s.id == 0x107)
                .unwrap()
                .profile,
            "AUTOSAR_E2E_Profile7"
        );
    }
}
