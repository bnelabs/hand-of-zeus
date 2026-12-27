#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlexRayChannel {
    #[default]
    A,
    B,
    Ab,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlexRaySegment {
    #[default]
    Static,
    Dynamic,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlexRayFrame {
    pub timestamp_s: f64,
    pub slot_id: u16,
    pub cycle: u8,
    pub channel: FlexRayChannel,
    pub segment: FlexRaySegment,
    pub payload_preamble: bool,
    pub null_frame: bool,
    pub sync_frame: bool,
    pub startup_frame: bool,
    pub payload_length: u8,
    pub header_crc: u16,
    pub header_crc_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_crc: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_crc_valid: Option<bool>,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlexRaySlotSchedule {
    pub slot_id: u16,
    pub channel: FlexRayChannel,
    pub segment: FlexRaySegment,
    pub frame_count: usize,
    pub null_frame_count: usize,
    pub base_cycle: u8,
    pub cycle_repetition: u8,
    pub is_sync: bool,
    pub is_startup: bool,
    pub payload_length_bytes: u8,
    pub avg_interval_s: Option<f64>,
    pub max_jitter_s: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlexRayDiagnostic {
    pub timestamp_s: f64,
    pub slot_id: u16,
    pub cycle: u8,
    pub channel: FlexRayChannel,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FlexRayScheduleReport {
    pub total_frames: usize,
    pub valid_frames: usize,
    pub null_frames: usize,
    pub header_crc_errors: usize,
    pub frame_crc_errors: usize,
    pub sync_slots: Vec<u16>,
    pub startup_slots: Vec<u16>,
    pub cycles_observed: usize,
    pub inferred_static_slot_limit: Option<u16>,
    pub slots: Vec<FlexRaySlotSchedule>,
    pub diagnostics: Vec<FlexRayDiagnostic>,
}

/// FlexRay 11-bit Header CRC (poly `0x385`, init `0x01A` over `[sync, startup, slot_id(11), payload_words(7)]`).
pub fn flexray_header_crc(sync: bool, startup: bool, slot_id: u16, payload_words: u8) -> u16 {
    let mut crc: u16 = 0x01A;
    let data: u32 = ((u32::from(sync)) << 19)
        | ((u32::from(startup)) << 18)
        | (u32::from(slot_id & 0x7FF) << 7)
        | u32::from(payload_words & 0x7F);
    for i in (0..20).rev() {
        let bit = ((data >> i) & 1) as u16;
        let msb = (crc >> 10) & 1;
        crc = (crc << 1) & 0x7FF;
        if (bit ^ msb) != 0 {
            crc ^= 0x385;
        }
    }
    crc & 0x7FF
}

/// FlexRay 24-bit Frame CRC (poly `0x5D6DCB`, init `0xFEDCBA` on Ch A / `0xABCDEF` on Ch B).
pub fn flexray_frame_crc(channel: FlexRayChannel, header5: &[u8; 5], payload: &[u8]) -> u32 {
    let mut crc: u32 = match channel {
        FlexRayChannel::B => 0xABCDEF,
        FlexRayChannel::A | FlexRayChannel::Ab => 0xFEDCBA,
    };
    for &byte in header5.iter().chain(payload.iter()) {
        for bit_idx in (0..8).rev() {
            let bit = u32::from((byte >> bit_idx) & 1);
            let msb = (crc >> 23) & 1;
            crc = (crc << 1) & 0xFF_FFFF;
            if (bit ^ msb) != 0 {
                crc ^= 0x5D_6DCB;
            }
        }
    }
    crc & 0xFF_FFFF
}

/// Parse a raw 5-byte FlexRay header plus payload (and optional 3-byte frame CRC).
pub fn parse_flexray_raw(
    timestamp_s: f64,
    channel: FlexRayChannel,
    raw: &[u8],
    static_slot_limit: Option<u16>,
) -> Option<FlexRayFrame> {
    if raw.len() < 5 {
        return None;
    }
    let h: [u8; 5] = raw[..5].try_into().ok()?;
    let payload_preamble = (h[0] & 0x40) != 0;
    // FlexRay NFI bit: 1 = non-null data frame, 0 = null frame.
    let null_frame = (h[0] & 0x20) == 0;
    let sync_frame = (h[0] & 0x10) != 0;
    let startup_frame = (h[0] & 0x08) != 0;
    let slot_id = (u16::from(h[0] & 0x07) << 8) | u16::from(h[1]);
    if slot_id == 0 {
        return None;
    }
    let payload_words = (h[2] >> 1) & 0x7F;
    let payload_len = usize::from(payload_words) * 2;
    let header_crc = (u16::from(h[2] & 0x01) << 10) | (u16::from(h[3]) << 2) | u16::from(h[4] >> 6);
    let cycle = h[4] & 0x3F;
    let expected_hcrc = flexray_header_crc(sync_frame, startup_frame, slot_id, payload_words);
    let header_crc_valid = header_crc == expected_hcrc;

    let body = &raw[5..];
    let take_len = payload_len.min(body.len());
    let payload = body[..take_len].to_vec();
    let (frame_crc, frame_crc_valid) = if body.len() >= payload_len + 3 {
        let f_off = payload_len;
        let obs = (u32::from(body[f_off]) << 16)
            | (u32::from(body[f_off + 1]) << 8)
            | u32::from(body[f_off + 2]);
        let exp = flexray_frame_crc(channel, &h, &payload);
        (Some(obs), Some(obs == exp))
    } else {
        (None, None)
    };
    let segment = match static_slot_limit {
        Some(limit) if slot_id > limit => FlexRaySegment::Dynamic,
        _ => FlexRaySegment::Static,
    };

    Some(FlexRayFrame {
        timestamp_s,
        slot_id,
        cycle,
        channel,
        segment,
        payload_preamble,
        null_frame,
        sync_frame,
        startup_frame,
        payload_length: take_len as u8,
        header_crc,
        header_crc_valid,
        frame_crc,
        frame_crc_valid,
        payload,
    })
}

/// Parse PCAPNG `LINKTYPE_FLEXRAY = 210` packet.
pub fn parse_flexray_linktype_210(
    timestamp_s: f64,
    packet: &[u8],
    static_slot_limit: Option<u16>,
) -> Option<FlexRayFrame> {
    if packet.len() < 7 {
        return None;
    }
    let meas_hdr = packet[0];
    let frame_type = meas_hdr & 0x7F;
    if frame_type != 0x01 {
        return None;
    }
    let channel = if (meas_hdr & 0x80) != 0 {
        FlexRayChannel::B
    } else {
        FlexRayChannel::A
    };
    let _err_flags = packet[1];
    parse_flexray_raw(timestamp_s, channel, &packet[2..], static_slot_limit)
}

/// Parse ASC FlexRay line (e.g. `0.010000 Fr 1 A 10 0 8 01 02 ...` or `0.010 FlexRay ...`).
pub fn parse_asc_flexray_line(line: &str) -> Option<FlexRayFrame> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 7 {
        return None;
    }
    let ts = toks[0].parse::<f64>().ok()?;
    let bus_tok = toks[1];
    if !bus_tok.eq_ignore_ascii_case("fr") && !bus_tok.eq_ignore_ascii_case("flexray") {
        return None;
    }
    // Common Vector ASC FlexRay forms:
    // "0.0100 Fr <ch> <slot> <cycle> <len> <b0> <b1> ..." or "0.0100 Fr <cluster> <ch> <slot> <cycle> ..."
    let (ch_tok, slot_idx) = if matches!(toks[2], "A" | "B" | "AB" | "a" | "b" | "ab") {
        (toks[2], 3usize)
    } else if toks.len() >= 8 && matches!(toks[3], "A" | "B" | "AB" | "a" | "b" | "ab") {
        (toks[3], 4usize)
    } else {
        ("A", 3usize)
    };
    let channel = match ch_tok.to_ascii_uppercase().as_str() {
        "B" => FlexRayChannel::B,
        "AB" => FlexRayChannel::Ab,
        _ => FlexRayChannel::A,
    };
    let slot_id = toks.get(slot_idx)?.parse::<u16>().ok()?;
    if slot_id == 0 || slot_id > 2047 {
        return None;
    }
    let cycle = toks.get(slot_idx + 1)?.parse::<u8>().ok()? & 0x3F;
    let len = toks.get(slot_idx + 2)?.parse::<usize>().ok()?.min(254);
    let mut payload = Vec::with_capacity(len);
    for tok in toks.iter().skip(slot_idx + 3).take(len) {
        if let Ok(b) = u8::from_str_radix(tok.trim_start_matches("0x"), 16) {
            payload.push(b);
        } else {
            break;
        }
    }
    let payload_words = (payload.len().div_ceil(2)) as u8;
    let header_crc = flexray_header_crc(false, false, slot_id, payload_words);
    Some(FlexRayFrame {
        timestamp_s: ts,
        slot_id,
        cycle,
        channel,
        segment: FlexRaySegment::Static,
        payload_preamble: false,
        null_frame: payload.is_empty(),
        sync_frame: false,
        startup_frame: false,
        payload_length: payload.len() as u8,
        header_crc,
        header_crc_valid: true,
        frame_crc: None,
        frame_crc_valid: None,
        payload,
    })
}

#[derive(Default)]
struct SlotAccumulator {
    frame_count: usize,
    null_frame_count: usize,
    cycles_mask: u64,
    is_sync: bool,
    is_startup: bool,
    payload_length_bytes: u8,
    last_ts: Option<f64>,
    intervals_sum: f64,
    intervals_count: usize,
    min_interval: Option<f64>,
    max_interval: Option<f64>,
    observed_dynamic: bool,
}

#[derive(Default)]
pub struct FlexRayScheduleTracker {
    total_frames: usize,
    valid_frames: usize,
    null_frames: usize,
    header_crc_errors: usize,
    frame_crc_errors: usize,
    cycles_mask: u64,
    static_slot_limit: Option<u16>,
    slots: BTreeMap<(u16, FlexRayChannel), SlotAccumulator>,
    diagnostics: Vec<FlexRayDiagnostic>,
}

impl FlexRayScheduleTracker {
    pub fn with_static_slot_limit(static_slot_limit: Option<u16>) -> Self {
        Self {
            static_slot_limit,
            ..Default::default()
        }
    }

    pub fn ingest(&mut self, frame: &FlexRayFrame) {
        self.total_frames += 1;
        if frame.cycle < 64 {
            self.cycles_mask |= 1u64 << frame.cycle;
        }
        if frame.null_frame {
            self.null_frames += 1;
        } else if frame.header_crc_valid && frame.frame_crc_valid != Some(false) {
            self.valid_frames += 1;
        }
        if !frame.header_crc_valid {
            self.header_crc_errors += 1;
            if self.diagnostics.len() < 128 {
                self.diagnostics.push(FlexRayDiagnostic {
                    timestamp_s: frame.timestamp_s,
                    slot_id: frame.slot_id,
                    cycle: frame.cycle,
                    channel: frame.channel,
                    kind: "header_crc_error".into(),
                    detail: format!(
                        "FlexRay slot {} cycle {} invalid 11-bit header CRC 0x{:03X}",
                        frame.slot_id, frame.cycle, frame.header_crc
                    ),
                });
            }
        }
        if frame.frame_crc_valid == Some(false) {
            self.frame_crc_errors += 1;
            if self.diagnostics.len() < 128 {
                self.diagnostics.push(FlexRayDiagnostic {
                    timestamp_s: frame.timestamp_s,
                    slot_id: frame.slot_id,
                    cycle: frame.cycle,
                    channel: frame.channel,
                    kind: "frame_crc_error".into(),
                    detail: format!(
                        "FlexRay slot {} cycle {} invalid 24-bit frame CRC",
                        frame.slot_id, frame.cycle
                    ),
                });
            }
        }
        let acc = self
            .slots
            .entry((frame.slot_id, frame.channel))
            .or_default();
        acc.frame_count += 1;
        if frame.null_frame {
            acc.null_frame_count += 1;
        }
        if frame.cycle < 64 {
            acc.cycles_mask |= 1u64 << frame.cycle;
        }
        acc.is_sync |= frame.sync_frame;
        acc.is_startup |= frame.startup_frame;
        acc.payload_length_bytes = acc.payload_length_bytes.max(frame.payload_length);
        if frame.segment == FlexRaySegment::Dynamic {
            acc.observed_dynamic = true;
        }
        if let Some(prev) = acc.last_ts {
            let dt = (frame.timestamp_s - prev).max(0.0);
            if dt > 0.0 {
                acc.intervals_sum += dt;
                acc.intervals_count += 1;
                acc.min_interval = Some(acc.min_interval.map_or(dt, |m| m.min(dt)));
                acc.max_interval = Some(acc.max_interval.map_or(dt, |m| m.max(dt)));
            }
        }
        acc.last_ts = Some(frame.timestamp_s);
    }

    pub fn finish(&self) -> FlexRayScheduleReport {
        let mut sync_slots = BTreeSet::new();
        let mut startup_slots = BTreeSet::new();
        let mut max_sync_slot = 0u16;
        let mut max_periodic_slot = 0u16;

        for (&(slot_id, _), acc) in &self.slots {
            if acc.is_sync {
                sync_slots.insert(slot_id);
                max_sync_slot = max_sync_slot.max(slot_id);
            }
            if acc.is_startup {
                startup_slots.insert(slot_id);
            }
            if acc.cycles_mask.count_ones() >= 4 && !acc.observed_dynamic {
                let (base, rep) = infer_cycle_multiplexing(acc.cycles_mask);
                if rep <= 8 && base < 8 && acc.null_frame_count == 0 {
                    // Regular periodic static slot candidate
                    max_periodic_slot = max_periodic_slot.max(slot_id);
                }
            }
        }

        let inferred_limit = self.static_slot_limit.or_else(|| {
            if max_sync_slot > 0 {
                Some(max_sync_slot.max(max_periodic_slot.min(max_sync_slot + 64)))
            } else if max_periodic_slot > 0 {
                Some(max_periodic_slot)
            } else {
                None
            }
        });

        let mut slots = Vec::with_capacity(self.slots.len());
        for (&(slot_id, channel), acc) in &self.slots {
            let (base_cycle, cycle_repetition) = infer_cycle_multiplexing(acc.cycles_mask);
            let segment = if acc.observed_dynamic || inferred_limit.is_some_and(|lim| slot_id > lim)
            {
                FlexRaySegment::Dynamic
            } else {
                FlexRaySegment::Static
            };
            let avg_interval_s =
                (acc.intervals_count > 0).then(|| acc.intervals_sum / acc.intervals_count as f64);
            let max_jitter_s = match (acc.min_interval, acc.max_interval) {
                (Some(mn), Some(mx)) if acc.intervals_count >= 2 => Some((mx - mn) * 0.5),
                _ => None,
            };
            slots.push(FlexRaySlotSchedule {
                slot_id,
                channel,
                segment,
                frame_count: acc.frame_count,
                null_frame_count: acc.null_frame_count,
                base_cycle,
                cycle_repetition,
                is_sync: acc.is_sync,
                is_startup: acc.is_startup,
                payload_length_bytes: acc.payload_length_bytes,
                avg_interval_s,
                max_jitter_s,
            });
        }

        FlexRayScheduleReport {
            total_frames: self.total_frames,
            valid_frames: self.valid_frames,
            null_frames: self.null_frames,
            header_crc_errors: self.header_crc_errors,
            frame_crc_errors: self.frame_crc_errors,
            sync_slots: sync_slots.into_iter().collect(),
            startup_slots: startup_slots.into_iter().collect(),
            cycles_observed: self.cycles_mask.count_ones() as usize,
            inferred_static_slot_limit: inferred_limit,
            slots,
            diagnostics: self.diagnostics.clone(),
        }
    }
}

fn infer_cycle_multiplexing(mask: u64) -> (u8, u8) {
    if mask == 0 {
        return (0, 1);
    }
    let base = mask.trailing_zeros() as u8;
    for rep in [1u8, 2, 4, 8, 16, 32, 64] {
        let mut expected = 0u64;
        let mut c = base;
        while c < 64 {
            expected |= 1u64 << c;
            c = c.saturating_add(rep);
        }
        if (mask & !expected) == 0 && (mask & expected) == mask {
            // Ensure repetition isn't unnecessarily small if multiple cycles are missing
            if rep == 64 || (mask.count_ones() >= 2 && (mask & !(1u64 << base)) != 0) {
                let mut exact = true;
                for c_idx in base..64 {
                    if (c_idx - base).is_multiple_of(rep) {
                        // Only check up to highest observed cycle
                        if c_idx <= (63 - mask.leading_zeros() as u8)
                            && (mask & (1u64 << c_idx)) == 0
                        {
                            exact = false;
                            break;
                        }
                    }
                }
                if exact {
                    return (base % rep, rep);
                }
            }
        }
    }
    (base, 64)
}

pub fn analyze_flexray_frames(
    frames: &[FlexRayFrame],
    static_slot_limit: Option<u16>,
) -> FlexRayScheduleReport {
    let mut tracker = FlexRayScheduleTracker::with_static_slot_limit(static_slot_limit);
    for frame in frames {
        tracker.ingest(frame);
    }
    tracker.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_flexray_header_and_frame_crc_and_linktype_210() {
        let slot = 12u16;
        let words = 4u8; // 8 bytes payload
        let sync = true;
        let startup = true;
        let hcrc = flexray_header_crc(sync, startup, slot, words);

        let mut raw = vec![0u8; 5 + 8 + 3];
        raw[0] = 0x20 | 0x10 | 0x08 | ((slot >> 8) as u8 & 0x07); // NFI=1, SFI=1, SuFI=1
        raw[1] = (slot & 0xFF) as u8;
        raw[2] = (words << 1) | (((hcrc >> 10) & 1) as u8);
        raw[3] = ((hcrc >> 2) & 0xFF) as u8;
        raw[4] = (((hcrc & 0x03) as u8) << 6) | 5; // cycle 5
        raw[5..13].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let fcrc = flexray_frame_crc(
            FlexRayChannel::A,
            &raw[..5].try_into().unwrap(),
            &raw[5..13],
        );
        raw[13] = ((fcrc >> 16) & 0xFF) as u8;
        raw[14] = ((fcrc >> 8) & 0xFF) as u8;
        raw[15] = (fcrc & 0xFF) as u8;

        let mut pkt = vec![0x01u8, 0x00u8]; // Ch A, frame type 1, no error
        pkt.extend_from_slice(&raw);
        let f = parse_flexray_linktype_210(0.125, &pkt, Some(20)).unwrap();
        assert_eq!(f.slot_id, 12);
        assert_eq!(f.cycle, 5);
        assert_eq!(f.channel, FlexRayChannel::A);
        assert!(f.sync_frame && f.startup_frame && !f.null_frame);
        assert!(f.header_crc_valid);
        assert_eq!(f.frame_crc_valid, Some(true));
        assert_eq!(
            f.payload,
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );

        // Corrupt header CRC and ensure detection
        let mut bad_pkt = pkt.clone();
        bad_pkt[5] ^= 0x01;
        let bad = parse_flexray_linktype_210(0.25, &bad_pkt, Some(20)).unwrap();
        assert!(!bad.header_crc_valid);
        let report = analyze_flexray_frames(&[f, bad], Some(20));
        assert_eq!(report.header_crc_errors, 1);
        assert_eq!(report.sync_slots, vec![12]);
    }
}
