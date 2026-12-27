#![forbid(unsafe_code)]

pub use super::a2l::{parse_a2l, synthesize_a2l};
pub use super::canopen::parse_eds;
use super::j1939::J1939Id;
pub use super::lin::parse_ldf;
use super::{
    BusDatabase, CanFrame, CanSignalRaw, DecodedCanSignal, DiagCompuMethod, DiagCompuScale,
    DiagDatabase, DiagDid, DiagParam, DiagRid, DiagService, MessageDef, SignalDef,
    SignalMuxSelector, SignalValueType,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    io::Read,
};

const VECTOR_INDEPENDENT_MSG_ID: u32 = 0xC000_0000;
const VECTOR_INDEPENDENT_MSG_NAME: &str = "VECTOR__INDEPENDENT_SIG_MSG";

pub(super) fn parse_num_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn split_quoted_or_ws(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            if !in_quotes || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if !in_quotes && ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn dbc_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(keyword)?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

/// Parse a Vector `.dbc` CAN database into messages, signals, value tables, and comments.
pub fn parse_dbc(text: &str) -> Result<BusDatabase, String> {
    let mut messages: Vec<MessageDef> = Vec::new();
    let mut cur_msg_idx: Option<usize> = None;
    let mut j1939_format = None;
    let mut default_format = None;
    let mut protocol_j1939 = false;
    let mut frame_formats = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = dbc_keyword(line, "BO_") {
            let Some((left, right)) = rest.split_once(':') else {
                continue;
            };
            let mut lparts = left.split_whitespace();
            let Some(id_raw) = lparts.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let name = lparts.next().unwrap_or("MSG").to_owned();
            let mut rparts = right.split_whitespace();
            let dlc = rparts
                .next()
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(8);
            let transmitter = rparts.next().unwrap_or("Vector__XXX").to_owned();
            if id_raw == VECTOR_INDEPENDENT_MSG_ID || name == VECTOR_INDEPENDENT_MSG_NAME {
                cur_msg_idx = None;
                continue;
            }
            let id = id_raw & 0x1FFF_FFFF;
            let extended = (id_raw & 0x8000_0000) != 0 || id > 0x7FF;
            messages.push(MessageDef {
                id,
                extended,
                name,
                dlc,
                transmitter,
                signals: Vec::new(),
                comment: None,
                j1939: false,
            });
            cur_msg_idx = Some(messages.len() - 1);
        } else if let Some(rest) = dbc_keyword(line, "SG_") {
            let Some(msg_idx) = cur_msg_idx else {
                continue;
            };
            let Some((lhs, rhs)) = rest.split_once(':') else {
                continue;
            };
            let ltokens: Vec<&str> = lhs.split_whitespace().collect();
            let Some(&sig_name) = ltokens.first() else {
                continue;
            };
            let mut is_multiplexor = false;
            let mut multiplex_group = None;
            if let Some(&mux) = ltokens.get(1) {
                if mux == "M" {
                    is_multiplexor = true;
                } else if let Some(rest) = mux.strip_prefix('m') {
                    if let Some(num) = rest.strip_suffix('M') {
                        is_multiplexor = true;
                        multiplex_group = num.parse::<i32>().ok();
                    } else {
                        multiplex_group = rest.parse::<i32>().ok();
                    }
                }
            }
            if let Some(sig) =
                parse_dbc_signal_rhs(sig_name, is_multiplexor, multiplex_group, rhs.trim())
            {
                messages[msg_idx].signals.push(sig);
            }
        } else if let Some(rest) = dbc_keyword(line, "VAL_") {
            let tokens = split_quoted_or_ws(rest.trim_end_matches(';'));
            if tokens.len() >= 4
                && let Ok(id_raw) = tokens[0].parse::<u32>()
            {
                if id_raw == VECTOR_INDEPENDENT_MSG_ID {
                    continue;
                }
                let id = id_raw & 0x1FFF_FFFF;
                let extended = (id_raw & 0x8000_0000) != 0 || id > 0x7FF;
                let sig_name = &tokens[1];
                if let Some(sig) = messages
                    .iter_mut()
                    .find(|m| m.id == id && m.extended == extended)
                    .and_then(|m| m.signals.iter_mut().find(|s| &s.name == sig_name))
                {
                    let mut i = 2;
                    while i + 1 < tokens.len() {
                        if let Ok(v) = tokens[i].parse::<i64>() {
                            sig.values.insert(v, tokens[i + 1].clone());
                        }
                        i += 2;
                    }
                }
            }
        } else if let Some(rest) = dbc_keyword(line, "SIG_VALTYPE_") {
            if let Some((lhs, rhs)) = rest.split_once(':') {
                let ltokens: Vec<&str> = lhs.split_whitespace().collect();
                if ltokens.len() >= 2
                    && let Ok(id_raw) = ltokens[0].parse::<u32>()
                    && id_raw != VECTOR_INDEPENDENT_MSG_ID
                {
                    let vtype = match rhs.trim_end_matches(';').trim() {
                        "0" => Some(SignalValueType::Integer),
                        "1" => Some(SignalValueType::Float32),
                        "2" => Some(SignalValueType::Float64),
                        _ => None,
                    };
                    if let Some(vtype) = vtype {
                        let id = id_raw & 0x1FFF_FFFF;
                        let extended = (id_raw & 0x8000_0000) != 0 || id > 0x7FF;
                        let sig_name = ltokens[1];
                        if let Some(sig) = messages
                            .iter_mut()
                            .find(|m| m.id == id && m.extended == extended)
                            .and_then(|m| m.signals.iter_mut().find(|s| s.name == sig_name))
                        {
                            sig.value_type = vtype;
                        }
                    }
                }
            }
        } else if let Some(rest) = dbc_keyword(line, "SG_MUL_VAL_") {
            let trimmed = rest.trim_end_matches(';').trim();
            let mut parts = trimmed.split_whitespace();
            if let Some(id_s) = parts.next()
                && let Ok(id_raw) = id_s.parse::<u32>()
                && id_raw != VECTOR_INDEPENDENT_MSG_ID
                && let Some(sig_name) = parts.next()
                && let Some(mux_name) = parts.next()
            {
                let range_text = parts.collect::<Vec<_>>().join(" ");
                let ranges = parse_dbc_mux_ranges(&range_text);
                if !ranges.is_empty() {
                    let id = id_raw & 0x1FFF_FFFF;
                    let extended = (id_raw & 0x8000_0000) != 0 || id > 0x7FF;
                    if let Some(sig) = messages
                        .iter_mut()
                        .find(|m| m.id == id && m.extended == extended)
                        .and_then(|m| m.signals.iter_mut().find(|s| s.name == sig_name))
                    {
                        if let Some(sel) = &mut sig.multiplex_selector
                            && sel.multiplexor == mux_name
                        {
                            sel.ranges.extend(ranges);
                        } else {
                            sig.multiplex_selector = Some(SignalMuxSelector {
                                multiplexor: mux_name.to_owned(),
                                ranges,
                            });
                        }
                    }
                }
            }
        } else if let Some(rest) = dbc_keyword(line, "BA_DEF_")
            .and_then(|rest| dbc_keyword(rest, "BO_"))
            .and_then(|rest| dbc_keyword(rest, r#""VFrameFormat""#))
            .and_then(|rest| dbc_keyword(rest, "ENUM"))
        {
            j1939_format = rest
                .split('"')
                .skip(1)
                .step_by(2)
                .position(|name| name == "J1939PG");
        } else if let Some(rest) =
            dbc_keyword(line, "BA_DEF_DEF_").and_then(|rest| dbc_keyword(rest, r#""VFrameFormat""#))
        {
            default_format = Some(rest.trim_end_matches(';').trim().trim_matches('"'));
        } else if let Some(rest) = dbc_keyword(line, "BA_")
            .and_then(|rest| dbc_keyword(rest, r#""VFrameFormat""#))
            .and_then(|rest| dbc_keyword(rest, "BO_"))
        {
            let mut parts = rest.trim_end_matches(';').split_whitespace();
            if let Some(id) = parts.next().and_then(|id| id.parse::<u32>().ok())
                && let Some(value) = parts.next()
            {
                frame_formats.insert(id, value.trim_matches('"'));
            }
        } else if let Some(rest) =
            dbc_keyword(line, "BA_").and_then(|rest| dbc_keyword(rest, r#""ProtocolType""#))
        {
            if rest.trim_end_matches(';').trim().trim_matches('"') == "J1939" {
                protocol_j1939 = true;
            }
        } else if let Some(rest) =
            dbc_keyword(line, "CM_").and_then(|rest| dbc_keyword(rest, "BO_"))
        {
            let tokens = split_quoted_or_ws(rest.trim_end_matches(';'));
            if tokens.len() >= 2
                && let Ok(id_raw) = tokens[0].parse::<u32>()
            {
                if id_raw == VECTOR_INDEPENDENT_MSG_ID {
                    continue;
                }
                let id = id_raw & 0x1FFF_FFFF;
                let extended = (id_raw & 0x8000_0000) != 0 || id > 0x7FF;
                if let Some(msg) = messages
                    .iter_mut()
                    .find(|m| m.id == id && m.extended == extended)
                {
                    msg.comment = Some(tokens[1].clone());
                }
            }
        }
    }
    for message in &mut messages {
        if !message.extended {
            continue;
        }
        if let Some(value) = frame_formats
            .get(&(message.id | 0x8000_0000))
            .or_else(|| frame_formats.get(&message.id))
            .copied()
            .or(default_format)
            .filter(|v| !v.is_empty())
        {
            message.j1939 = value == "J1939PG"
                || value
                    .parse::<usize>()
                    .ok()
                    .zip(j1939_format)
                    .is_some_and(|(actual, expected)| actual == expected);
        } else if protocol_j1939 {
            message.j1939 = true;
        }
    }
    if messages.is_empty() {
        return Err("No CAN message definitions (BO_) found in DBC.".into());
    }
    Ok(BusDatabase {
        source_format: "DBC".into(),
        messages,
    })
}

fn parse_dbc_signal_rhs(
    name: &str,
    is_multiplexor: bool,
    multiplex_group: Option<i32>,
    rhs: &str,
) -> Option<SignalDef> {
    // Format: <start>|<len>@<0|1><+|-> (<scale>,<offset>) [<min>|<max>] "<unit>" <rx>
    let at_pos = rhs.find('@')?;
    let bit_part = rhs[..at_pos].trim();
    let (start_s, len_s) = bit_part.split_once('|')?;
    let start_bit = start_s.trim().parse::<u16>().ok()?;
    let length_bits = len_s.trim().parse::<u16>().ok()?;
    let after_at = &rhs.as_bytes()[at_pos + 1..];
    if after_at.len() < 2 {
        return None;
    }
    let is_little_endian = after_at[0] == b'1';
    let is_signed = after_at[1] == b'-';

    let mut scale = 1.0;
    let mut offset = 0.0;
    if let Some(lp) = rhs.find('(')
        && let Some(rp) = rhs[lp..].find(')')
        && let Some((sc, of)) = rhs[lp + 1..lp + rp].split_once(',')
    {
        scale = sc.trim().parse::<f64>().unwrap_or(1.0);
        offset = of.trim().parse::<f64>().unwrap_or(0.0);
    }

    let mut min = 0.0;
    let mut max = 0.0;
    if let Some(lb) = rhs.find('[')
        && let Some(rb) = rhs[lb..].find(']')
        && let Some((mn, mx)) = rhs[lb + 1..lb + rb].split_once('|')
    {
        min = mn.trim().parse::<f64>().unwrap_or(0.0);
        max = mx.trim().parse::<f64>().unwrap_or(0.0);
    }

    let unit = if let Some(q1) = rhs.find('"')
        && let Some(q2) = rhs[q1 + 1..].find('"')
    {
        rhs[q1 + 1..q1 + 1 + q2].to_owned()
    } else {
        String::new()
    };

    Some(SignalDef {
        name: name.to_owned(),
        start_bit,
        length_bits,
        is_little_endian,
        is_signed,
        scale,
        offset,
        min,
        max,
        unit,
        multiplex_group,
        is_multiplexor,
        values: BTreeMap::new(),
        value_type: SignalValueType::Integer,
        multiplex_selector: None,
    })
}

fn parse_dbc_mux_ranges(text: &str) -> Vec<(i64, i64)> {
    let mut out = Vec::new();
    for item in text.split(',') {
        let tok = item.trim();
        if tok.is_empty() {
            continue;
        }
        // Skip a possible leading minus sign so negative bounds like "-5--2" parse cleanly.
        if let Some(dash_rel) = tok[1..].find('-') {
            let dash = dash_rel + 1;
            if let (Ok(lo), Ok(hi)) = (
                tok[..dash].trim().parse::<i64>(),
                tok[dash + 1..].trim().parse::<i64>(),
            ) && lo <= hi
            {
                out.push((lo, hi));
            }
        } else if let Ok(v) = tok.parse::<i64>() {
            out.push((v, v));
        }
    }
    out
}

fn parse_decimal_str(s: &str) -> Option<(i128, i32)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, unsigned) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    let (mant, mut exp) = if let Some((m, e)) = unsigned.split_once(['e', 'E']) {
        (m, e.parse::<i32>().ok()?)
    } else {
        (unsigned, 0i32)
    };
    let mut digits = String::with_capacity(mant.len());
    if let Some((int_part, frac_part)) = mant.split_once('.') {
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        digits.push_str(int_part);
        digits.push_str(frac_part);
        exp = exp.checked_sub(i32::try_from(frac_part.len()).ok()?)?;
    } else {
        if !mant.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.push_str(mant);
    }
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some((0, 0));
    }
    let stripped = trimmed.trim_end_matches('0');
    let trailing = i32::try_from(trimmed.len() - stripped.len()).ok()?;
    exp = exp.checked_add(trailing)?;
    let mag = stripped.parse::<i128>().ok()?;
    let signed = if neg { mag.checked_neg()? } else { mag };
    Some((signed, exp))
}

fn exact_decimal_linear(raw: i128, scale: f64, offset: f64) -> Option<f64> {
    let (sm, se) = parse_decimal_str(&format!("{scale}"))?;
    let (om, oe) = parse_decimal_str(&format!("{offset}"))?;
    let prod_m = raw.checked_mul(sm)?;
    let prod_e = se;
    if prod_m == 0 {
        return Some(if om == 0 { 0.0 } else { offset });
    }
    if om == 0 {
        return format!("{prod_m}e{prod_e}").parse::<f64>().ok();
    }
    let (m1, e1, m2, e2) = if prod_e >= oe {
        (prod_m, prod_e, om, oe)
    } else {
        (om, oe, prod_m, prod_e)
    };
    let diff = e1.checked_sub(e2)?;
    if diff > 38 {
        return None;
    }
    let pow10 = 10i128.checked_pow(diff as u32)?;
    let total_m = m1.checked_mul(pow10)?.checked_add(m2)?;
    if total_m == 0 {
        return Some(0.0);
    }
    format!("{total_m}e{e2}").parse::<f64>().ok()
}

fn scale_integer_to_f64(raw: i128, scale: f64, offset: f64) -> f64 {
    if !scale.is_finite() || !offset.is_finite() {
        return (raw as f64) * scale + offset;
    }
    if scale == 1.0 && offset == 0.0 {
        return raw as f64;
    }
    exact_decimal_linear(raw, scale, offset).unwrap_or((raw as f64) * scale + offset)
}

pub(super) fn extract_raw_bits(
    payload: &[u8],
    start_bit: u16,
    len: u16,
    little_endian: bool,
) -> Option<u64> {
    if len == 0 || len > 64 {
        return None;
    }
    if little_endian {
        let mut raw = 0u64;
        for i in 0..len {
            let bit_idx = usize::from(start_bit) + usize::from(i);
            let byte_idx = bit_idx / 8;
            let bit_in_byte = bit_idx % 8;
            let b = *payload.get(byte_idx)?;
            let bit = u64::from((b >> bit_in_byte) & 1);
            raw |= bit << i;
        }
        Some(raw)
    } else {
        // Motorola (big-endian sawtooth): start_bit is MSB in DBC convention.
        let mut raw = 0u64;
        let mut cur_bit = start_bit as isize;
        for _ in 0..len {
            if cur_bit < 0 {
                return None;
            }
            let byte_idx = (cur_bit as usize) / 8;
            let bit_in_byte = (cur_bit as usize) % 8;
            let b = *payload.get(byte_idx)?;
            let bit = u64::from((b >> bit_in_byte) & 1);
            raw = (raw << 1) | bit;
            if bit_in_byte == 0 {
                cur_bit += 15;
            } else {
                cur_bit -= 1;
            }
        }
        Some(raw)
    }
}

fn decode_signal_int(sig: &SignalDef, payload: &[u8]) -> Option<i64> {
    if sig.value_type != SignalValueType::Integer {
        return None;
    }
    let raw_bits = extract_raw_bits(
        payload,
        sig.start_bit,
        sig.length_bits,
        sig.is_little_endian,
    )?;
    if sig.is_signed && sig.length_bits > 0 && sig.length_bits <= 64 {
        let shift = 64 - sig.length_bits;
        Some(((raw_bits << shift) as i64) >> shift)
    } else {
        i64::try_from(raw_bits).ok()
    }
}

fn is_signal_active(
    msg: &MessageDef,
    payload: &[u8],
    idx: usize,
    name_to_idx: &BTreeMap<&str, usize>,
    root_mux: Option<usize>,
    visited: &mut BTreeSet<usize>,
) -> bool {
    if !visited.insert(idx) {
        return false;
    }
    let sig = &msg.signals[idx];
    let active = if let Some(sel) = &sig.multiplex_selector {
        let Some(&parent_idx) = name_to_idx.get(sel.multiplexor.as_str()) else {
            visited.remove(&idx);
            return false;
        };
        if !is_signal_active(msg, payload, parent_idx, name_to_idx, root_mux, visited) {
            visited.remove(&idx);
            return false;
        }
        decode_signal_int(&msg.signals[parent_idx], payload).is_some_and(|mux_val| {
            sel.ranges
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&mux_val))
        })
    } else if let Some(group) = sig.multiplex_group {
        let Some(parent_idx) = root_mux else {
            visited.remove(&idx);
            return false;
        };
        if parent_idx == idx {
            visited.remove(&idx);
            return false;
        }
        decode_signal_int(&msg.signals[parent_idx], payload)
            .is_some_and(|mux_val| mux_val == i64::from(group))
    } else {
        true
    };
    visited.remove(&idx);
    active
}

/// Decode signals (raw integer/bits, physical value, unit, and optional `VAL_` label)
/// from a raw CAN/CAN-FD payload using a `MessageDef`.
pub fn decode_can_signals(msg: &MessageDef, payload: &[u8]) -> Vec<DecodedCanSignal> {
    let mut out = Vec::new();
    let name_to_idx: BTreeMap<&str, usize> = msg
        .signals
        .iter()
        .enumerate()
        .map(|(i, s)| (s.name.as_str(), i))
        .collect();
    let root_mux = msg
        .signals
        .iter()
        .position(|s| {
            s.is_multiplexor && s.multiplex_group.is_none() && s.multiplex_selector.is_none()
        })
        .or_else(|| msg.signals.iter().position(|s| s.is_multiplexor));
    let mut visited = BTreeSet::new();

    for (idx, sig) in msg.signals.iter().enumerate() {
        if !is_signal_active(msg, payload, idx, &name_to_idx, root_mux, &mut visited) {
            continue;
        }
        let Some(raw_bits) = extract_raw_bits(
            payload,
            sig.start_bit,
            sig.length_bits,
            sig.is_little_endian,
        ) else {
            continue;
        };
        let (raw, value, label) = match sig.value_type {
            SignalValueType::Float32 => {
                if sig.length_bits != 32 {
                    continue;
                }
                let raw_f = f64::from(f32::from_bits(raw_bits as u32));
                if !raw_f.is_finite() {
                    continue;
                }
                let val = raw_f * sig.scale + sig.offset;
                if !val.is_finite() {
                    continue;
                }
                (CanSignalRaw::Unsigned(raw_bits), val, None)
            }
            SignalValueType::Float64 => {
                if sig.length_bits != 64 {
                    continue;
                }
                let raw_f = f64::from_bits(raw_bits);
                if !raw_f.is_finite() {
                    continue;
                }
                let val = raw_f * sig.scale + sig.offset;
                if !val.is_finite() {
                    continue;
                }
                (CanSignalRaw::Unsigned(raw_bits), val, None)
            }
            SignalValueType::Integer => {
                if sig.is_signed && sig.length_bits > 0 && sig.length_bits <= 64 {
                    let shift = 64 - sig.length_bits;
                    let signed = ((raw_bits << shift) as i64) >> shift;
                    let val = scale_integer_to_f64(i128::from(signed), sig.scale, sig.offset);
                    let lbl = sig.values.get(&signed).cloned();
                    (CanSignalRaw::Signed(signed), val, lbl)
                } else {
                    let val = scale_integer_to_f64(i128::from(raw_bits), sig.scale, sig.offset);
                    let lbl = i64::try_from(raw_bits)
                        .ok()
                        .and_then(|k| sig.values.get(&k).cloned());
                    (CanSignalRaw::Unsigned(raw_bits), val, lbl)
                }
            }
        };
        out.push(DecodedCanSignal {
            name: sig.name.clone(),
            raw,
            value,
            unit: sig.unit.clone(),
            label,
        });
    }
    out
}

/// Decode physical signal values from a raw CAN/CAN-FD payload using a `MessageDef`.
pub fn decode_frame_signals(msg: &MessageDef, payload: &[u8]) -> BTreeMap<String, f64> {
    decode_can_signals(msg, payload)
        .into_iter()
        .map(|sig| (sig.name, sig.value))
        .collect()
}

/// Attach DBC/ARXML message names and decoded signal values to CAN frames in place.
///
/// Matches exact `(id, extended)` pairs first so standard 11-bit and extended 29-bit
/// IDs never collide, and falls back to unambiguous SAE J1939 PGN matching for
/// extended frames tagged as J1939 in the database.
pub fn enrich_can_frames(frames: &mut [CanFrame], db: &BusDatabase) {
    let mut exact: BTreeMap<(u32, bool), &MessageDef> = BTreeMap::new();
    let mut by_pgn: BTreeMap<u32, Option<&MessageDef>> = BTreeMap::new();
    for msg in &db.messages {
        if msg.name == VECTOR_INDEPENDENT_MSG_NAME {
            continue;
        }
        exact.entry((msg.id, msg.extended)).or_insert(msg);
        if msg.extended
            && msg.j1939
            && let Some(j_id) = J1939Id::from_extended_id(msg.id)
        {
            match by_pgn.entry(j_id.pgn) {
                Entry::Vacant(entry) => {
                    entry.insert(Some(msg));
                }
                Entry::Occupied(mut entry) => {
                    entry.insert(None);
                }
            }
        }
    }

    for frame in frames {
        let matched = exact.get(&(frame.id, frame.extended)).copied().or_else(|| {
            if !frame.extended {
                return None;
            }
            let j_id = J1939Id::from_extended_id(frame.id)?;
            by_pgn.get(&j_id.pgn).copied().flatten()
        });
        let Some(msg) = matched else {
            continue;
        };
        frame.message_name = Some(msg.name.clone());
        frame.decoded_signals = decode_can_signals(msg, &frame.data);
    }
}

fn child_text<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn last_ref_segment(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s).trim()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlPduRRoute {
    pub short_name: String,
    pub src_pdu_id: Option<u16>,
    pub dest_pdu_id: Option<u16>,
    pub dest_module: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlComSignal {
    pub short_name: String,
    pub signal_id: Option<u16>,
    pub ipdu_id: Option<u16>,
    pub bit_position: Option<u16>,
    pub bit_length: Option<u16>,
    pub is_little_endian: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlSecOcPdu {
    pub short_name: String,
    pub pdu_id: Option<u16>,
    pub freshness_value_id: Option<u16>,
    pub auth_info_tx_length: Option<u16>,
    pub key_id: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlOsTask {
    pub short_name: String,
    pub task_id: Option<u16>,
    pub priority: Option<u16>,
    pub stack_size: Option<u32>,
    pub kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlRteRunnable {
    pub short_name: String,
    pub symbol: Option<String>,
    pub period_ms: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlDcmDid {
    pub short_name: String,
    pub did: u16,
    pub data_len: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlNvMBlock {
    pub short_name: String,
    pub block_id: u16,
    pub block_length: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlDemEvent {
    pub short_name: String,
    pub event_id: Option<u16>,
    pub dtc_code: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlCryIfJob {
    pub short_name: String,
    pub job_id: Option<u32>,
    pub key_id: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlFeeBlock {
    pub short_name: String,
    pub block_number: u16,
    pub block_size: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlCanIfPdu {
    pub short_name: String,
    pub can_id: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlDcmSid {
    pub short_name: String,
    pub sid: u8,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArxmlBswExtract {
    pub pdur_routes: Vec<ArxmlPduRRoute>,
    pub com_signals: Vec<ArxmlComSignal>,
    pub secoc_pdus: Vec<ArxmlSecOcPdu>,
    pub os_tasks: Vec<ArxmlOsTask>,
    pub rte_runnables: Vec<ArxmlRteRunnable>,
    pub dcm_dids: Vec<ArxmlDcmDid>,
    #[serde(default)]
    pub canif_pdus: Vec<ArxmlCanIfPdu>,
    #[serde(default)]
    pub dcm_sids: Vec<ArxmlDcmSid>,
    pub nvm_blocks: Vec<ArxmlNvMBlock>,
    pub dem_events: Vec<ArxmlDemEvent>,
    pub cryif_jobs: Vec<ArxmlCryIfJob>,
    pub fee_blocks: Vec<ArxmlFeeBlock>,
}

fn ecuc_params(node: roxmltree::Node<'_, '_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pv in node.descendants().filter(|n| {
        matches!(
            n.tag_name().name(),
            "ECUC-NUMERICAL-PARAM-VALUE" | "ECUC-TEXTUAL-PARAM-VALUE" | "ECUC-REFERENCE-VALUE"
        )
    }) {
        let Some(def) = child_text(pv, "DEFINITION-REF").map(last_ref_segment) else {
            continue;
        };
        if let Some(val) =
            child_text(pv, "VALUE").or_else(|| child_text(pv, "VALUE-REF").map(last_ref_segment))
        {
            map.insert(def.to_owned(), val.to_owned());
        }
    }
    map
}

fn ecuc_num(params: &BTreeMap<String, String>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| params.get(*k))
        .and_then(|v| parse_num_u64(v))
}

fn ecuc_str<'a>(params: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| params.get(*k).map(String::as_str))
}

/// Extract AUTOSAR Classic BSW (`PduR`, `Com`, `SecOC`, `Os`, `Rte`, `Dcm`, `NvM`, `Dem`, `CryIf`, `Fee`)
/// descriptors and `ShortName`s from an `.arxml` ECUC / System extract.
pub fn parse_arxml_bsw(text: &str) -> Result<ArxmlBswExtract, String> {
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid ARXML: {e}"))?;
    let mut out = ArxmlBswExtract::default();

    for container in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "ECUC-CONTAINER-VALUE")
    {
        let Some(short_name) = child_text(container, "SHORT-NAME") else {
            continue;
        };
        let params = ecuc_params(container);
        let mut def = child_text(container, "DEFINITION-REF")
            .map(last_ref_segment)
            .unwrap_or("");
        if def.is_empty() {
            let parent_mod = container
                .ancestors()
                .find(|a| a.tag_name().name() == "ECUC-MODULE-CONFIGURATION-VALUES")
                .and_then(|m| child_text(m, "SHORT-NAME"))
                .unwrap_or("");
            def = match parent_mod {
                "PduR" => "PduRRoutingPath",
                "Com" => "ComSignal",
                "SecOC" => "SecOCRxPduProcessing",
                "Os" => "OsTask",
                "Rte" => "RteRunnable",
                "Dcm" => "DcmDspDid",
                "NvM" => "NvMBlockDescriptor",
                "Dem" => "DemEventParameter",
                "CryIf" | "Csm" => "CryIfJob",
                "Fee" | "Ea" => "FeeBlockConfiguration",
                "CanIf" => "CanIfRxPduCfg",
                _ => {
                    if params.keys().any(|k| k.contains("CanIf")) {
                        "CanIfRxPduCfg"
                    } else if params.keys().any(|k| k.contains("PduR")) {
                        "PduRRoutingPath"
                    } else if params.keys().any(|k| k.contains("SecOC")) {
                        "SecOCRxPduProcessing"
                    } else if params
                        .keys()
                        .any(|k| k.contains("OsTask") || k.contains("OsIsr"))
                    {
                        "OsTask"
                    } else if params
                        .keys()
                        .any(|k| k.contains("ComSignal") || k.contains("ComBit"))
                    {
                        "ComSignal"
                    } else if params.keys().any(|k| k.contains("FeeBlock")) {
                        "FeeBlockConfiguration"
                    } else {
                        ""
                    }
                }
            };
        }
        match def {
            "CanIfRxPduCfg" | "CanIfTxPduCfg" => {
                if let Some(can_id) = ecuc_num(
                    &params,
                    &["CanIfRxPduCanId", "CanIfTxPduCanId", "CanIfCanId", "CanId"],
                )
                .and_then(|v| u32::try_from(v).ok())
                {
                    out.canif_pdus.push(ArxmlCanIfPdu {
                        short_name: short_name.to_owned(),
                        can_id,
                    });
                }
            }
            "DcmDspSecurity" | "DcmDsdService" | "DcmDspSecurityRow" => {
                if let Some(sid) = ecuc_num(&params, &["DcmDspSid", "DcmDsdSidTabServiceId", "Sid"])
                    .and_then(|v| u8::try_from(v).ok())
                {
                    out.dcm_sids.push(ArxmlDcmSid {
                        short_name: short_name.to_owned(),
                        sid,
                    });
                } else if def == "DcmDspSecurity" {
                    out.dcm_sids.push(ArxmlDcmSid {
                        short_name: short_name.to_owned(),
                        sid: 0x27,
                    });
                }
            }
            "PduRRoutingPath" | "PduRDestPdu" => {
                out.pdur_routes.push(ArxmlPduRRoute {
                    short_name: short_name.to_owned(),
                    src_pdu_id: ecuc_num(
                        &params,
                        &["PduRSourcePduHandleId", "PduRSrcPduId", "SrcPduId"],
                    )
                    .and_then(|v| u16::try_from(v).ok()),
                    dest_pdu_id: ecuc_num(
                        &params,
                        &["PduRDestPduHandleId", "PduRDestPduId", "DestPduId"],
                    )
                    .and_then(|v| u16::try_from(v).ok()),
                    dest_module: ecuc_str(
                        &params,
                        &["PduRDestModule", "DestModule", "PduRDestPduRef"],
                    )
                    .map(str::to_owned),
                });
            }
            "ComSignal" => {
                let ipdu_from_ref = ecuc_str(&params, &["ComSignalIPduRef"]).and_then(|s| {
                    s.split(|c: char| !c.is_ascii_digit())
                        .find(|p| !p.is_empty())
                        .and_then(|d| d.parse::<u16>().ok())
                });
                out.com_signals.push(ArxmlComSignal {
                    short_name: short_name.to_owned(),
                    signal_id: ecuc_num(&params, &["ComHandleId", "ComSignalId", "SignalId"])
                        .and_then(|v| u16::try_from(v).ok()),
                    ipdu_id: ecuc_num(&params, &["ComIPduHandleId", "IPduId"])
                        .and_then(|v| u16::try_from(v).ok())
                        .or(ipdu_from_ref),
                    bit_position: ecuc_num(&params, &["ComBitPosition", "StartBit"])
                        .and_then(|v| u16::try_from(v).ok()),
                    bit_length: ecuc_num(&params, &["ComBitSize", "BitLength"])
                        .and_then(|v| u16::try_from(v).ok()),
                    is_little_endian: ecuc_str(&params, &["ComSignalEndianness"])
                        .map(|e| !e.contains("BIG")),
                });
            }
            "SecOCRxPduProcessing" | "SecOCTxPduProcessing" => {
                out.secoc_pdus.push(ArxmlSecOcPdu {
                    short_name: short_name.to_owned(),
                    pdu_id: ecuc_num(
                        &params,
                        &[
                            "SecOCRxAuthServicePduId",
                            "SecOCTxAuthServicePduId",
                            "SecOCRxPduId",
                            "SecOCTxPduId",
                            "SecOCPduId",
                        ],
                    )
                    .and_then(|v| u16::try_from(v).ok()),
                    freshness_value_id: ecuc_num(&params, &["SecOCFreshnessValueId"])
                        .and_then(|v| u16::try_from(v).ok()),
                    auth_info_tx_length: ecuc_num(
                        &params,
                        &["SecOCAuthInfoTxLength", "SecOCAuthInfoTruncLength"],
                    )
                    .and_then(|v| u16::try_from(v).ok()),
                    key_id: ecuc_num(&params, &["SecOCKeyId", "CryIfKeyId"])
                        .and_then(|v| u32::try_from(v).ok()),
                });
            }
            "OsTask" | "OsIsr" | "OsAlarm" | "OsScheduleTable" => {
                out.os_tasks.push(ArxmlOsTask {
                    short_name: short_name.to_owned(),
                    task_id: ecuc_num(&params, &["OsTaskId", "OsIsrId", "OsAlarmId"])
                        .and_then(|v| u16::try_from(v).ok()),
                    priority: ecuc_num(&params, &["OsTaskPriority", "OsIsrInterruptPriority"])
                        .and_then(|v| u16::try_from(v).ok()),
                    stack_size: ecuc_num(&params, &["OsTaskStackSize"])
                        .and_then(|v| u32::try_from(v).ok()),
                    kind: def.trim_start_matches("Os").to_ascii_lowercase(),
                });
            }
            "RteRunnable" | "RteEventToTaskMapping" => {
                out.rte_runnables.push(ArxmlRteRunnable {
                    short_name: short_name.to_owned(),
                    symbol: ecuc_str(&params, &["RteRunnableSymbol", "Symbol"]).map(str::to_owned),
                    period_ms: ecuc_num(&params, &["RtePeriodMs", "PeriodMs"])
                        .and_then(|v| u32::try_from(v).ok()),
                });
            }
            "DcmDspDid" => {
                if let Some(did) = ecuc_num(&params, &["DcmDspDidIdentifier", "Did"])
                    .and_then(|v| u16::try_from(v).ok())
                {
                    out.dcm_dids.push(ArxmlDcmDid {
                        short_name: short_name.to_owned(),
                        did,
                        data_len: ecuc_num(&params, &["DcmDspDidSize", "DataLength"])
                            .and_then(|v| u16::try_from(v).ok()),
                    });
                }
            }
            "NvMBlockDescriptor" => {
                if let Some(block_id) =
                    ecuc_num(&params, &["NvMNvramBlockIdentifier", "NvMBlockId"])
                        .and_then(|v| u16::try_from(v).ok())
                {
                    out.nvm_blocks.push(ArxmlNvMBlock {
                        short_name: short_name.to_owned(),
                        block_id,
                        block_length: ecuc_num(&params, &["NvMNvBlockLength", "BlockLength"])
                            .and_then(|v| u16::try_from(v).ok()),
                    });
                }
            }
            "DemEventParameter" => {
                out.dem_events.push(ArxmlDemEvent {
                    short_name: short_name.to_owned(),
                    event_id: ecuc_num(&params, &["DemEventId"])
                        .and_then(|v| u16::try_from(v).ok()),
                    dtc_code: ecuc_num(&params, &["DemDtcValue", "DemUdsDtcValue"])
                        .and_then(|v| u32::try_from(v).ok()),
                });
            }
            "CryIfJob" | "CsmJob" => {
                out.cryif_jobs.push(ArxmlCryIfJob {
                    short_name: short_name.to_owned(),
                    job_id: ecuc_num(&params, &["CsmJobId", "CryIfJobId"])
                        .and_then(|v| u32::try_from(v).ok()),
                    key_id: ecuc_num(&params, &["CryIfKeyId", "CsmJobKeyRef"])
                        .and_then(|v| u32::try_from(v).ok()),
                });
            }
            "FeeBlockConfiguration" | "EaBlockConfiguration" => {
                if let Some(block_number) = ecuc_num(&params, &["FeeBlockNumber", "EaBlockNumber"])
                    .and_then(|v| u16::try_from(v).ok())
                {
                    out.fee_blocks.push(ArxmlFeeBlock {
                        short_name: short_name.to_owned(),
                        block_number,
                        block_size: ecuc_num(&params, &["FeeBlockSize", "EaBlockSize"])
                            .and_then(|v| u16::try_from(v).ok()),
                    });
                }
            }
            _ => {}
        }
    }

    // Also harvest system-description RUNNABLE-ENTITY and I-SIGNAL-TO-I-PDU-MAPPING if present
    for node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "RUNNABLE-ENTITY")
    {
        if let Some(name) = child_text(node, "SHORT-NAME")
            && !out.rte_runnables.iter().any(|r| r.short_name == name)
        {
            out.rte_runnables.push(ArxmlRteRunnable {
                short_name: name.to_owned(),
                symbol: child_text(node, "SYMBOL").map(str::to_owned),
                period_ms: None,
            });
        }
    }
    for mapping in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "I-SIGNAL-TO-I-PDU-MAPPING")
    {
        let Some(name) = child_text(mapping, "SHORT-NAME") else {
            continue;
        };
        if out.com_signals.iter().any(|c| c.short_name == name) {
            continue;
        }
        let sig_id = child_text(mapping, "I-SIGNAL-ID")
            .and_then(parse_num_u64)
            .and_then(|v| u16::try_from(v).ok());
        let bit_pos = child_text(mapping, "START-POSITION")
            .and_then(parse_num_u64)
            .and_then(|v| u16::try_from(v).ok());
        let bit_len = child_text(mapping, "BIT-LENGTH")
            .and_then(parse_num_u64)
            .and_then(|v| u16::try_from(v).ok());
        let endian = child_text(mapping, "PACKING-BYTE-ORDER").map(|s| !s.contains("BIG"));
        if sig_id.is_some() || (bit_pos.is_some() && bit_len.is_some()) {
            out.com_signals.push(ArxmlComSignal {
                short_name: name.to_owned(),
                signal_id: sig_id,
                ipdu_id: None,
                bit_position: bit_pos,
                bit_length: bit_len,
                is_little_endian: endian,
            });
        }
    }

    if out.pdur_routes.is_empty()
        && out.com_signals.is_empty()
        && out.secoc_pdus.is_empty()
        && out.os_tasks.is_empty()
        && out.rte_runnables.is_empty()
        && out.dcm_dids.is_empty()
        && out.nvm_blocks.is_empty()
        && out.dem_events.is_empty()
        && out.cryif_jobs.is_empty()
        && out.fee_blocks.is_empty()
        && let Ok(bus) = parse_arxml(text)
    {
        for msg in bus.messages {
            for sig in msg.signals {
                out.com_signals.push(ArxmlComSignal {
                    short_name: sig.name,
                    signal_id: None,
                    ipdu_id: None,
                    bit_position: Some(sig.start_bit),
                    bit_length: Some(sig.length_bits),
                    is_little_endian: Some(sig.is_little_endian),
                });
            }
        }
    }
    Ok(out)
}

/// Parse an AUTOSAR `.arxml` system description for CAN frames, identifiers, PDUs, and signals.
pub fn parse_arxml(text: &str) -> Result<BusDatabase, String> {
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid ARXML: {e}"))?;

    // Map I-SIGNAL short-name -> length_bits
    let mut signals_len: BTreeMap<String, u16> = BTreeMap::new();
    for node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "I-SIGNAL")
    {
        if let Some(name) = child_text(node, "SHORT-NAME") {
            let len = child_text(node, "LENGTH")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8);
            signals_len.insert(name.to_owned(), len);
        }
    }

    // Map I-SIGNAL-I-PDU short-name -> Vec<SignalDef>
    let mut pdu_signals: BTreeMap<String, Vec<SignalDef>> = BTreeMap::new();
    for node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "I-SIGNAL-I-PDU")
    {
        let Some(pdu_name) = child_text(node, "SHORT-NAME") else {
            continue;
        };
        let mut sigs = Vec::new();
        for mapping in node
            .descendants()
            .filter(|n| n.tag_name().name() == "I-SIGNAL-TO-I-PDU-MAPPING")
        {
            let sig_name = child_text(mapping, "I-SIGNAL-REF")
                .map(last_ref_segment)
                .or_else(|| child_text(mapping, "SHORT-NAME"))
                .unwrap_or("Signal")
                .to_owned();
            let start_bit = child_text(mapping, "START-POSITION")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let is_little = child_text(mapping, "PACKING-BYTE-ORDER")
                .is_none_or(|b| !b.contains("MOST-SIGNIFICANT-BYTE-FIRST"));
            let length_bits = signals_len.get(&sig_name).copied().unwrap_or(8);
            sigs.push(SignalDef {
                name: sig_name,
                start_bit,
                length_bits,
                is_little_endian: is_little,
                is_signed: false,
                scale: 1.0,
                offset: 0.0,
                min: 0.0,
                max: 0.0,
                unit: String::new(),
                multiplex_group: None,
                is_multiplexor: false,
                values: BTreeMap::new(),
                value_type: SignalValueType::Integer,
                multiplex_selector: None,
            });
        }
        pdu_signals.insert(pdu_name.to_owned(), sigs);
    }

    // Map CAN-FRAME short-name -> (dlc, pdu_name)
    let mut frames: BTreeMap<String, (u8, String)> = BTreeMap::new();
    for node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "CAN-FRAME")
    {
        let Some(name) = child_text(node, "SHORT-NAME") else {
            continue;
        };
        let dlc = child_text(node, "FRAME-LENGTH")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(8);
        let pdu = node
            .descendants()
            .find(|n| n.tag_name().name() == "PDU-REF")
            .and_then(|n| n.text())
            .map(last_ref_segment)
            .unwrap_or("")
            .to_owned();
        frames.insert(name.to_owned(), (dlc, pdu));
    }

    let mut messages = Vec::new();
    for trig in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "CAN-FRAME-TRIGGERING")
    {
        let Some(id_str) = child_text(trig, "IDENTIFIER") else {
            continue;
        };
        let Some(id) = parse_num_u64(id_str).map(|v| v as u32) else {
            continue;
        };
        let extended = child_text(trig, "CAN-ADDRESSING-MODE")
            .is_some_and(|m| m.eq_ignore_ascii_case("EXTENDED"));
        let frame_name = child_text(trig, "FRAME-REF")
            .map(last_ref_segment)
            .or_else(|| child_text(trig, "SHORT-NAME"))
            .unwrap_or("CAN_FRAME")
            .to_owned();
        let (dlc, pdu_name) = frames
            .get(&frame_name)
            .cloned()
            .unwrap_or((8, String::new()));
        let signals = pdu_signals.get(&pdu_name).cloned().unwrap_or_default();
        messages.push(MessageDef {
            id,
            extended,
            name: frame_name,
            dlc,
            transmitter: "AUTOSAR".into(),
            signals,
            comment: None,
            j1939: false,
        });
    }
    if messages.is_empty() {
        return Err("No CAN-FRAME-TRIGGERING entries found in ARXML.".into());
    }
    Ok(BusDatabase {
        source_format: "ARXML".into(),
        messages,
    })
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct OdxDopDef {
    short_name: String,
    layer_id: Option<String>,
    bit_length: Option<u32>,
    is_signed: bool,
    is_big_endian: bool,
    unit: Option<String>,
    compu_method: Option<DiagCompuMethod>,
}

#[derive(Clone, Debug)]
struct OdxRawParam {
    short_name: String,
    semantic: Option<String>,
    byte_position: Option<u32>,
    bit_position: Option<u8>,
    bit_length: Option<u32>,
    coded_value: Option<u64>,
    dop_ref_id: Option<String>,
    dop_snref: Option<String>,
    is_signed: bool,
    is_big_endian: bool,
    compu_method: Option<DiagCompuMethod>,
    unit: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct OdxRawMessage {
    short_name: String,
    layer_id: Option<String>,
    params: Vec<OdxRawParam>,
}

#[derive(Clone, Debug)]
struct OdxRawService {
    id: Option<String>,
    short_name: String,
    semantic: Option<String>,
    layer_id: Option<String>,
    req_ref_id: Option<String>,
    req_snref: Option<String>,
    inline_req: Option<OdxRawMessage>,
    pos_resp_ref_ids: Vec<String>,
    pos_resp_snrefs: Vec<String>,
    inline_pos_resps: Vec<OdxRawMessage>,
}

#[derive(Clone, Debug, Default)]
struct OdxLayer {
    id: String,
    short_name: String,
    kind: String,
    parent_ids: Vec<String>,
    parent_snrefs: Vec<String>,
    not_inherited_comms_ids: BTreeSet<String>,
    not_inherited_comms_names: BTreeSet<String>,
    not_inherited_dops_ids: BTreeSet<String>,
    not_inherited_dops_names: BTreeSet<String>,
    service_indices: Vec<usize>,
}

#[derive(Default)]
struct OdxIndex {
    units_by_id: BTreeMap<String, String>,
    units_by_name: BTreeMap<String, String>,
    compu_by_id: BTreeMap<String, DiagCompuMethod>,
    compu_by_name: BTreeMap<String, DiagCompuMethod>,
    dops_by_id: BTreeMap<String, OdxDopDef>,
    dops_by_layer_name: BTreeMap<(String, String), OdxDopDef>,
    dops_by_name: BTreeMap<String, OdxDopDef>,
    reqs_by_id: BTreeMap<String, OdxRawMessage>,
    reqs_by_layer_name: BTreeMap<(String, String), OdxRawMessage>,
    reqs_by_name: BTreeMap<String, OdxRawMessage>,
    resps_by_id: BTreeMap<String, OdxRawMessage>,
    resps_by_layer_name: BTreeMap<(String, String), OdxRawMessage>,
    resps_by_name: BTreeMap<String, OdxRawMessage>,
    services: Vec<OdxRawService>,
    layers: BTreeMap<String, OdxLayer>,
    layers_by_name: BTreeMap<String, String>,
    layer_order: Vec<String>,
}

fn parse_compu_method_node(node: roxmltree::Node<'_, '_>) -> DiagCompuMethod {
    let category = child_text(node, "CATEGORY")
        .unwrap_or("IDENTICAL")
        .to_owned();
    let mut scales = Vec::new();
    for sc_node in node
        .descendants()
        .filter(|n| n.tag_name().name() == "COMPU-SCALE")
    {
        let lower_limit =
            child_text(sc_node, "LOWER-LIMIT").and_then(|s| s.trim().parse::<f64>().ok());
        let upper_limit =
            child_text(sc_node, "UPPER-LIMIT").and_then(|s| s.trim().parse::<f64>().ok());
        let text_value = sc_node
            .children()
            .find(|c| c.tag_name().name() == "COMPU-CONST")
            .and_then(|cc| child_text(cc, "VT").or_else(|| child_text(cc, "V")))
            .map(str::to_owned);
        let mut offset = 0.0f64;
        let mut numerator = 1.0f64;
        let mut denominator = 1.0f64;
        if let Some(coeffs) = sc_node
            .descendants()
            .find(|n| n.tag_name().name() == "COMPU-RATIONAL-COEFFS")
        {
            if let Some(num_node) = coeffs
                .children()
                .find(|c| c.tag_name().name() == "COMPU-NUMERATOR")
            {
                let vs: Vec<f64> = num_node
                    .children()
                    .filter(|c| c.tag_name().name() == "V")
                    .filter_map(|v| v.text().and_then(|t| t.trim().parse::<f64>().ok()))
                    .collect();
                if let Some(&v0) = vs.first() {
                    offset = v0;
                }
                if let Some(&v1) = vs.get(1) {
                    numerator = v1;
                }
            }
            if let Some(den_node) = coeffs
                .children()
                .find(|c| c.tag_name().name() == "COMPU-DENOMINATOR")
                && let Some(d0) = den_node
                    .children()
                    .filter(|c| c.tag_name().name() == "V")
                    .find_map(|v| v.text().and_then(|t| t.trim().parse::<f64>().ok()))
            {
                denominator = d0;
            }
        }
        scales.push(DiagCompuScale {
            lower_limit,
            upper_limit,
            offset,
            numerator,
            denominator,
            text_value,
        });
    }
    DiagCompuMethod { category, scales }
}

fn find_ref_id(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|c| c.tag_name().name() == tag)
        .and_then(|r| r.attribute("ID-REF").or_else(|| r.attribute("IDREF")))
        .map(str::to_owned)
}

fn find_snref(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|c| c.tag_name().name() == tag)
        .and_then(|r| r.attribute("SHORT-NAME").or_else(|| r.attribute("SNREF")))
        .map(str::to_owned)
}

fn parse_raw_param(param: roxmltree::Node<'_, '_>) -> OdxRawParam {
    let short_name = child_text(param, "SHORT-NAME")
        .unwrap_or("Param")
        .to_owned();
    let semantic = param.attribute("SEMANTIC").map(str::to_owned);
    let byte_position = child_text(param, "BYTE-POSITION")
        .and_then(parse_num_u64)
        .and_then(|v| u32::try_from(v).ok());
    let bit_position = child_text(param, "BIT-POSITION")
        .and_then(parse_num_u64)
        .and_then(|v| u8::try_from(v).ok());
    let coded_value = child_text(param, "CODED-VALUE").and_then(parse_num_u64);

    let mut bit_length = child_text(param, "BIT-LENGTH")
        .and_then(parse_num_u64)
        .and_then(|v| u32::try_from(v).ok());
    let mut is_signed = false;
    let mut is_big_endian = true;

    if let Some(dct) = param
        .children()
        .find(|c| c.tag_name().name() == "DIAG-CODED-TYPE")
    {
        if bit_length.is_none() {
            bit_length = child_text(dct, "BIT-LENGTH")
                .or_else(|| dct.attribute("BIT-LENGTH"))
                .and_then(parse_num_u64)
                .and_then(|v| u32::try_from(v).ok());
        }
        if let Some(base_ty) = dct.attribute("BASE-DATA-TYPE") {
            is_signed = base_ty.contains("INT") && !base_ty.contains("UINT");
        }
        if let Some(hl) = dct.attribute("IS-HIGHLOW-BYTE-ORDER") {
            is_big_endian = !hl.eq_ignore_ascii_case("false");
        }
    }

    let dop_ref_id = find_ref_id(param, "DOP-REF");
    let dop_snref = find_snref(param, "DOP-SNREF");
    let compu_method = param
        .children()
        .find(|c| c.tag_name().name() == "COMPU-METHOD")
        .map(parse_compu_method_node);
    let unit = param
        .children()
        .find(|c| c.tag_name().name() == "UNIT")
        .and_then(|u| child_text(u, "DISPLAY-NAME").or_else(|| child_text(u, "SHORT-NAME")))
        .map(str::to_owned);

    OdxRawParam {
        short_name,
        semantic,
        byte_position,
        bit_position,
        bit_length,
        coded_value,
        dop_ref_id,
        dop_snref,
        is_signed,
        is_big_endian,
        compu_method,
        unit,
    }
}

fn parse_raw_message(node: roxmltree::Node<'_, '_>, layer_id: Option<&str>) -> OdxRawMessage {
    let short_name = child_text(node, "SHORT-NAME")
        .unwrap_or("Message")
        .to_owned();
    let params = node
        .descendants()
        .filter(|n| matches!(n.tag_name().name(), "PARAM" | "CODED-CONST"))
        .map(parse_raw_param)
        .collect();
    OdxRawMessage {
        short_name,
        layer_id: layer_id.map(str::to_owned),
        params,
    }
}

fn enclosing_layer_id(node: roxmltree::Node<'_, '_>) -> Option<String> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.tag_name().name(),
            "ECU-VARIANT" | "BASE-VARIANT" | "FUNCTIONAL-GROUP" | "PROTOCOL"
        ) {
            return p
                .attribute("ID")
                .or_else(|| child_text(p, "SHORT-NAME"))
                .map(str::to_owned);
        }
        cur = p.parent();
    }
    None
}

fn ingest_odx_doc(doc: &roxmltree::Document<'_>, index: &mut OdxIndex) {
    for unit_node in doc.descendants().filter(|n| n.tag_name().name() == "UNIT") {
        let label = child_text(unit_node, "DISPLAY-NAME")
            .or_else(|| child_text(unit_node, "SHORT-NAME"))
            .unwrap_or("")
            .to_owned();
        if label.is_empty() {
            continue;
        }
        if let Some(id) = unit_node.attribute("ID") {
            index.units_by_id.insert(id.to_owned(), label.clone());
        }
        if let Some(sn) = child_text(unit_node, "SHORT-NAME") {
            index.units_by_name.insert(sn.to_owned(), label);
        }
    }

    for cm_node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "COMPU-METHOD")
    {
        let cm = parse_compu_method_node(cm_node);
        if let Some(id) = cm_node.attribute("ID") {
            index.compu_by_id.insert(id.to_owned(), cm.clone());
        }
        if let Some(sn) = child_text(cm_node, "SHORT-NAME") {
            index.compu_by_name.insert(sn.to_owned(), cm);
        }
    }

    for dop_node in doc.descendants().filter(|n| {
        matches!(
            n.tag_name().name(),
            "DATA-OBJECT-PROP" | "STRUCTURE" | "END-OF-PDU-FIELD"
        )
    }) {
        let Some(short_name) = child_text(dop_node, "SHORT-NAME").map(str::to_owned) else {
            continue;
        };
        let layer_id = enclosing_layer_id(dop_node);
        let mut bit_length = child_text(dop_node, "BIT-LENGTH")
            .and_then(parse_num_u64)
            .and_then(|v| u32::try_from(v).ok());
        let mut is_signed = false;
        let mut is_big_endian = true;
        if let Some(dct) = dop_node
            .children()
            .find(|c| c.tag_name().name() == "DIAG-CODED-TYPE")
        {
            if bit_length.is_none() {
                bit_length = child_text(dct, "BIT-LENGTH")
                    .or_else(|| dct.attribute("BIT-LENGTH"))
                    .and_then(parse_num_u64)
                    .and_then(|v| u32::try_from(v).ok());
            }
            if let Some(base_ty) = dct.attribute("BASE-DATA-TYPE") {
                is_signed = base_ty.contains("INT") && !base_ty.contains("UINT");
            }
            if let Some(hl) = dct.attribute("IS-HIGHLOW-BYTE-ORDER") {
                is_big_endian = !hl.eq_ignore_ascii_case("false");
            }
        }
        if bit_length.is_none() && dop_node.tag_name().name() == "STRUCTURE" {
            bit_length = child_text(dop_node, "BYTE-SIZE")
                .and_then(parse_num_u64)
                .map(|b| (b * 8) as u32);
        }

        let compu_method = dop_node
            .children()
            .find(|c| c.tag_name().name() == "COMPU-METHOD")
            .map(parse_compu_method_node)
            .or_else(|| {
                find_ref_id(dop_node, "COMPU-METHOD-REF")
                    .and_then(|id| index.compu_by_id.get(&id).cloned())
            })
            .or_else(|| {
                find_snref(dop_node, "COMPU-METHOD-SNREF")
                    .and_then(|sn| index.compu_by_name.get(&sn).cloned())
            });
        let unit = find_ref_id(dop_node, "UNIT-REF")
            .and_then(|id| index.units_by_id.get(&id).cloned())
            .or_else(|| {
                find_snref(dop_node, "UNIT-SNREF")
                    .and_then(|sn| index.units_by_name.get(&sn).cloned())
            })
            .or_else(|| {
                dop_node
                    .children()
                    .find(|c| c.tag_name().name() == "UNIT")
                    .and_then(|u| {
                        child_text(u, "DISPLAY-NAME").or_else(|| child_text(u, "SHORT-NAME"))
                    })
                    .map(str::to_owned)
            });

        let def = OdxDopDef {
            short_name: short_name.clone(),
            layer_id: layer_id.clone(),
            bit_length,
            is_signed,
            is_big_endian,
            unit,
            compu_method,
        };
        if let Some(id) = dop_node.attribute("ID") {
            index.dops_by_id.insert(id.to_owned(), def.clone());
        }
        if let Some(ref lid) = layer_id {
            index
                .dops_by_layer_name
                .insert((lid.clone(), short_name.clone()), def.clone());
        }
        index.dops_by_name.insert(short_name, def);
    }

    for req_node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "REQUEST")
    {
        let lid = enclosing_layer_id(req_node);
        let msg = parse_raw_message(req_node, lid.as_deref());
        if let Some(id) = req_node.attribute("ID") {
            index.reqs_by_id.insert(id.to_owned(), msg.clone());
        }
        if let Some(ref l) = lid {
            index
                .reqs_by_layer_name
                .insert((l.clone(), msg.short_name.clone()), msg.clone());
        }
        index.reqs_by_name.insert(msg.short_name.clone(), msg);
    }

    for resp_node in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "POS-RESPONSE")
    {
        let lid = enclosing_layer_id(resp_node);
        let msg = parse_raw_message(resp_node, lid.as_deref());
        if let Some(id) = resp_node.attribute("ID") {
            index.resps_by_id.insert(id.to_owned(), msg.clone());
        }
        if let Some(ref l) = lid {
            index
                .resps_by_layer_name
                .insert((l.clone(), msg.short_name.clone()), msg.clone());
        }
        index.resps_by_name.insert(msg.short_name.clone(), msg);
    }

    for layer_node in doc.descendants().filter(|n| {
        matches!(
            n.tag_name().name(),
            "ECU-VARIANT" | "BASE-VARIANT" | "FUNCTIONAL-GROUP" | "PROTOCOL"
        )
    }) {
        let short_name = child_text(layer_node, "SHORT-NAME")
            .unwrap_or("Layer")
            .to_owned();
        let id = layer_node
            .attribute("ID")
            .map(str::to_owned)
            .unwrap_or_else(|| short_name.clone());
        let mut layer = index.layers.remove(&id).unwrap_or_default();
        layer.id = id.clone();
        layer.short_name = short_name.clone();
        layer.kind = layer_node.tag_name().name().to_owned();

        for pref in layer_node
            .descendants()
            .filter(|n| n.tag_name().name() == "PARENT-REF")
        {
            if let Some(pid) = pref.attribute("ID-REF").or_else(|| pref.attribute("IDREF"))
                && !layer.parent_ids.contains(&pid.to_owned())
            {
                layer.parent_ids.push(pid.to_owned());
            }
            if let Some(psn) = pref
                .attribute("SHORT-NAME")
                .or_else(|| pref.attribute("SNREF"))
                && !layer.parent_snrefs.contains(&psn.to_owned())
            {
                layer.parent_snrefs.push(psn.to_owned());
            }
        }
        for ni in layer_node
            .descendants()
            .filter(|n| n.tag_name().name() == "NOT-INHERITED-DIAG-COMM")
        {
            if let Some(r) = ni
                .children()
                .find(|c| c.tag_name().name() == "DIAG-COMM-IF-REF")
                .and_then(|c| c.attribute("ID-REF"))
            {
                layer.not_inherited_comms_ids.insert(r.to_owned());
            }
            if let Some(sn) = find_snref(ni, "DIAG-COMM-SNREF") {
                layer.not_inherited_comms_names.insert(sn);
            }
        }
        for ni in layer_node
            .descendants()
            .filter(|n| n.tag_name().name() == "NOT-INHERITED-DOP")
        {
            if let Some(id) = find_ref_id(ni, "DOP-BASE-REF").or_else(|| find_ref_id(ni, "DOP-REF"))
            {
                layer.not_inherited_dops_ids.insert(id);
            }
            if let Some(sn) =
                find_snref(ni, "DOP-BASE-SNREF").or_else(|| find_snref(ni, "DOP-SNREF"))
            {
                layer.not_inherited_dops_names.insert(sn);
            }
        }
        index.layers_by_name.insert(short_name, id.clone());
        if !index.layer_order.contains(&id) {
            index.layer_order.push(id.clone());
        }
        index.layers.insert(id, layer);
    }

    for svc in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "DIAG-SERVICE")
    {
        let short_name = child_text(svc, "SHORT-NAME")
            .unwrap_or("Service")
            .to_owned();
        let semantic = svc.attribute("SEMANTIC").map(str::to_owned);
        let layer_id = enclosing_layer_id(svc);
        let req_ref_id = find_ref_id(svc, "REQUEST-REF");
        let req_snref = find_snref(svc, "REQUEST-SNREF");
        let inline_req = svc
            .children()
            .find(|c| c.tag_name().name() == "REQUEST")
            .map(|r| parse_raw_message(r, layer_id.as_deref()));
        let mut pos_resp_ref_ids = Vec::new();
        let mut pos_resp_snrefs = Vec::new();
        let mut inline_pos_resps = Vec::new();
        for pr in svc
            .descendants()
            .filter(|n| n.tag_name().name() == "POS-RESPONSE-REF")
        {
            if let Some(id) = pr.attribute("ID-REF").or_else(|| pr.attribute("IDREF")) {
                pos_resp_ref_ids.push(id.to_owned());
            }
        }
        for pr in svc
            .descendants()
            .filter(|n| n.tag_name().name() == "POS-RESPONSE-SNREF")
        {
            if let Some(sn) = pr.attribute("SHORT-NAME").or_else(|| pr.attribute("SNREF")) {
                pos_resp_snrefs.push(sn.to_owned());
            }
        }
        for pr in svc
            .children()
            .filter(|c| c.tag_name().name() == "POS-RESPONSE")
        {
            inline_pos_resps.push(parse_raw_message(pr, layer_id.as_deref()));
        }

        let svc_idx = index.services.len();
        index.services.push(OdxRawService {
            id: svc.attribute("ID").map(str::to_owned),
            short_name,
            semantic,
            layer_id: layer_id.clone(),
            req_ref_id,
            req_snref,
            inline_req,
            pos_resp_ref_ids,
            pos_resp_snrefs,
            inline_pos_resps,
        });
        if let Some(ref lid) = layer_id
            && let Some(layer) = index.layers.get_mut(lid)
        {
            layer.service_indices.push(svc_idx);
        }
    }
}

fn collect_layer_ancestors(index: &OdxIndex, layer_id: &str) -> Vec<String> {
    let mut order = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![layer_id.to_owned()];
    while let Some(lid) = stack.pop() {
        if !visited.insert(lid.clone()) || visited.len() > 64 {
            continue;
        }
        order.push(lid.clone());
        if let Some(layer) = index.layers.get(&lid) {
            for pid in &layer.parent_ids {
                stack.push(pid.clone());
            }
            for psn in &layer.parent_snrefs {
                if let Some(pid) = index.layers_by_name.get(psn) {
                    stack.push(pid.clone());
                }
            }
        }
    }
    order
}

fn resolve_dop_in_chain(
    index: &OdxIndex,
    id_ref: Option<&str>,
    sn_ref: Option<&str>,
    layer_chain: &[String],
) -> Option<OdxDopDef> {
    if let Some(id) = id_ref
        && let Some(d) = index.dops_by_id.get(id)
    {
        let blocked_id = layer_chain
            .first()
            .and_then(|lid| index.layers.get(lid))
            .is_some_and(|l| l.not_inherited_dops_ids.contains(id));
        if !blocked_id {
            return Some(d.clone());
        }
    }
    if let Some(sn) = sn_ref {
        for lid in layer_chain {
            if let Some(layer) = index.layers.get(lid)
                && layer.not_inherited_dops_names.contains(sn)
                && lid == layer_chain[0].as_str()
            {
                return None;
            }
            if let Some(d) = index.dops_by_layer_name.get(&(lid.clone(), sn.to_owned())) {
                return Some(d.clone());
            }
        }
        return index.dops_by_name.get(sn).cloned();
    }
    None
}

fn resolve_raw_params(
    index: &OdxIndex,
    raw_params: &[OdxRawParam],
    layer_chain: &[String],
) -> Vec<DiagParam> {
    raw_params
        .iter()
        .map(|p| {
            let dop = resolve_dop_in_chain(
                index,
                p.dop_ref_id.as_deref(),
                p.dop_snref.as_deref(),
                layer_chain,
            );
            DiagParam {
                short_name: p.short_name.clone(),
                semantic: p.semantic.clone(),
                byte_position: p.byte_position,
                bit_position: p.bit_position,
                bit_length: p
                    .bit_length
                    .or_else(|| dop.as_ref().and_then(|d| d.bit_length)),
                coded_value: p.coded_value,
                dop_name: dop.as_ref().map(|d| d.short_name.clone()),
                unit: p
                    .unit
                    .clone()
                    .or_else(|| dop.as_ref().and_then(|d| d.unit.clone())),
                compu_method: p
                    .compu_method
                    .clone()
                    .or_else(|| dop.as_ref().and_then(|d| d.compu_method.clone())),
                is_signed: p.is_signed || dop.as_ref().is_some_and(|d| d.is_signed),
                is_big_endian: dop.as_ref().map_or(p.is_big_endian, |d| d.is_big_endian),
            }
        })
        .collect()
}

fn resolve_layer_services<'a>(
    index: &'a OdxIndex,
    layer_id: &str,
    visited: &mut BTreeSet<String>,
) -> Vec<&'a OdxRawService> {
    if !visited.insert(layer_id.to_owned()) || visited.len() > 64 {
        return Vec::new();
    }
    let Some(layer) = index.layers.get(layer_id) else {
        return Vec::new();
    };
    let mut by_name: BTreeMap<String, &'a OdxRawService> = BTreeMap::new();
    let mut parent_ids = layer.parent_ids.clone();
    for psn in &layer.parent_snrefs {
        if let Some(pid) = index.layers_by_name.get(psn)
            && !parent_ids.contains(pid)
        {
            parent_ids.push(pid.clone());
        }
    }
    for pid in parent_ids {
        for psvc in resolve_layer_services(index, &pid, visited) {
            let blocked_id = psvc
                .id
                .as_deref()
                .is_some_and(|id| layer.not_inherited_comms_ids.contains(id));
            let blocked_name = layer.not_inherited_comms_names.contains(&psvc.short_name);
            if !blocked_id && !blocked_name {
                by_name.insert(psvc.short_name.clone(), psvc);
            }
        }
    }
    for &idx in &layer.service_indices {
        if let Some(svc) = index.services.get(idx) {
            by_name.insert(svc.short_name.clone(), svc);
        }
    }
    by_name.into_values().collect()
}

/// Parse ASAM `.odx` / `.odx-d` XML diagnostic description with full symbol resolution (`ID-REF` / `SNREF`),
/// `DATA-OBJECT-PROP`, `COMPU-METHOD`, bitfield PDUs, and `BASE-VARIANT` -> `ECU-VARIANT` inheritance.
pub fn parse_odx_xml(text: &str) -> Result<DiagDatabase, String> {
    parse_odx_xml_bundle(&[text])
}

/// Parse a bundle of related ODX XML documents (such as a `.pdx` container), resolving cross-document
/// `ID-REF`, `SNREF`, `DATA-OBJECT-PROP`, `COMPU-METHOD`, and `BASE-VARIANT` -> `ECU-VARIANT` inheritance.
pub fn parse_odx_xml_bundle(docs: &[&str]) -> Result<DiagDatabase, String> {
    let mut parsed_docs = Vec::with_capacity(docs.len());
    for text in docs {
        let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid ODX XML: {e}"))?;
        parsed_docs.push(doc);
    }

    let mut index = OdxIndex::default();
    for doc in &parsed_docs {
        ingest_odx_doc(doc, &mut index);
    }

    let mut db = DiagDatabase {
        source_format: "ODX".into(),
        ..Default::default()
    };
    let mut sec_levels = BTreeSet::new();
    let mut did_map: BTreeMap<u16, DiagDid> = BTreeMap::new();
    let mut seen_rids = BTreeSet::new();

    // Collect variant names and resolve effective services per leaf/all layers, or flat if no layers exist.
    let mut emit_list: Vec<(Option<String>, &OdxRawService)> = Vec::new();
    if index.layer_order.is_empty() {
        for svc in &index.services {
            emit_list.push((None, svc));
        }
    } else {
        // Record variant names cleanly in deterministic declaration order.
        for lid in &index.layer_order {
            if let Some(layer) = index.layers.get(lid) {
                db.variants.push(layer.short_name.clone());
            }
        }
        // Prefer ECU-VARIANT layers when present (which inherit BASE-VARIANT); also emit standalone layers
        // that have no child variants referencing them.
        let referenced_parents: BTreeSet<String> = index
            .layers
            .values()
            .flat_map(|l| {
                l.parent_ids.iter().cloned().chain(
                    l.parent_snrefs
                        .iter()
                        .filter_map(|sn| index.layers_by_name.get(sn).cloned()),
                )
            })
            .collect();
        for lid in &index.layer_order {
            if let Some(layer) = index.layers.get(lid) {
                let is_leaf_or_ecu =
                    layer.kind == "ECU-VARIANT" || !referenced_parents.contains(lid);
                if is_leaf_or_ecu {
                    let mut visited = BTreeSet::new();
                    for svc in resolve_layer_services(&index, lid, &mut visited) {
                        emit_list.push((Some(lid.clone()), svc));
                    }
                }
            }
        }
    }

    for (ctx_layer_id, svc) in emit_list {
        let anchor_layer = ctx_layer_id.as_deref().or(svc.layer_id.as_deref());
        let layer_chain = anchor_layer
            .map(|lid| collect_layer_ancestors(&index, lid))
            .unwrap_or_default();

        // Resolve request message
        let req_msg = svc
            .req_ref_id
            .as_deref()
            .and_then(|id| index.reqs_by_id.get(id))
            .or_else(|| {
                svc.req_snref.as_deref().and_then(|sn| {
                    layer_chain
                        .iter()
                        .find_map(|lid| index.reqs_by_layer_name.get(&(lid.clone(), sn.to_owned())))
                        .or_else(|| index.reqs_by_name.get(sn))
                })
            })
            .or(svc.inline_req.as_ref());

        // Resolve positive response message(s)
        let mut resp_msgs: Vec<&OdxRawMessage> = Vec::new();
        for id in &svc.pos_resp_ref_ids {
            if let Some(rm) = index.resps_by_id.get(id) {
                resp_msgs.push(rm);
            }
        }
        for sn in &svc.pos_resp_snrefs {
            if let Some(rm) = layer_chain
                .iter()
                .find_map(|lid| index.resps_by_layer_name.get(&(lid.clone(), sn.to_owned())))
                .or_else(|| index.resps_by_name.get(sn))
            {
                resp_msgs.push(rm);
            }
        }
        for rm in &svc.inline_pos_resps {
            resp_msgs.push(rm);
        }

        let request_params = req_msg
            .map(|m| resolve_raw_params(&index, &m.params, &layer_chain))
            .unwrap_or_default();
        let mut response_params = Vec::new();
        for rm in resp_msgs {
            response_params.extend(resolve_raw_params(&index, &rm.params, &layer_chain));
        }

        let mut sid: Option<u8> = None;
        let mut did: Option<u16> = None;
        let mut rid: Option<u16> = None;

        for p in request_params.iter().chain(response_params.iter()) {
            let p_sem = p.semantic.as_deref().unwrap_or("");
            let p_name = p.short_name.as_str();
            if let Some(v) = p.coded_value {
                if (p_sem.eq_ignore_ascii_case("SERVICE-ID")
                    || p_name.eq_ignore_ascii_case("SID_RQ")
                    || p_name.eq_ignore_ascii_case("SID"))
                    || (p_sem.eq_ignore_ascii_case("ID")
                        && sid.is_none()
                        && p.byte_position.is_none_or(|bp| bp == 0)
                        && v <= 0xFF)
                {
                    if sid.is_none() {
                        sid = Some(v as u8);
                    }
                } else if (p_sem.contains("DATA-ID")
                    || p_name.contains("DID")
                    || p_name.contains("Identifier"))
                    && v <= 0xFFFF
                {
                    if did.is_none() {
                        did = Some(v as u16);
                    }
                } else if (p_sem.contains("ROUTINE") || p_name.contains("RID")) && v <= 0xFFFF {
                    if rid.is_none() {
                        rid = Some(v as u16);
                    }
                } else if sid == Some(0x27)
                    && (p_name.to_ascii_lowercase().contains("level")
                        || p_sem.eq_ignore_ascii_case("SUBFUNCTION"))
                {
                    sec_levels.insert(v as u8);
                }
            }
        }

        if let Some(d) = did {
            // Find payload value param(s) in response (non-SID, non-echo-DID)
            let payload_params: Vec<DiagParam> = response_params
                .iter()
                .filter(|p| {
                    p.coded_value.is_none()
                        || p.byte_position.is_some_and(|bp| bp >= 3)
                        || p.semantic
                            .as_deref()
                            .is_some_and(|s| s == "DATA" || s == "VALUE")
                })
                .cloned()
                .collect();
            let first_payload = payload_params
                .first()
                .or_else(|| request_params.iter().find(|p| p.dop_name.is_some()));
            let bit_length = first_payload.and_then(|p| p.bit_length);
            let compu_method = first_payload.and_then(|p| p.compu_method.clone());
            let unit = first_payload.and_then(|p| p.unit.clone());

            let entry = DiagDid {
                did: d,
                name: svc.short_name.clone(),
                bit_length,
                params: payload_params,
                compu_method,
                unit,
            };
            did_map.insert(d, entry);
        }
        if let Some(r) = rid
            && seen_rids.insert(r)
        {
            db.rids.push(DiagRid {
                rid: r,
                name: svc.short_name.clone(),
            });
        }
        let variant_name = anchor_layer
            .and_then(|lid| index.layers.get(lid))
            .map(|l| l.short_name.clone());
        db.services.push(DiagService {
            short_name: svc.short_name.clone(),
            sid,
            semantic: svc.semantic.clone(),
            request_params,
            response_params,
            variant: variant_name,
        });
    }

    // Standalone DATA-OBJECT-PROP / DID / DATA-IDENTIFIER declarations
    for doc in &parsed_docs {
        for node in doc
            .descendants()
            .filter(|n| matches!(n.tag_name().name(), "DID" | "DATA-IDENTIFIER"))
        {
            if let Some(did_val) = child_text(node, "ID")
                .or_else(|| child_text(node, "CODED-VALUE"))
                .or_else(|| node.attribute("ID"))
                .and_then(parse_num_u64)
                .filter(|&v| v <= 0xFFFF)
                .map(|v| v as u16)
                && !did_map.contains_key(&did_val)
            {
                let name = child_text(node, "SHORT-NAME")
                    .or_else(|| child_text(node, "LONG-NAME"))
                    .unwrap_or("DID")
                    .to_owned();
                let bit_length = child_text(node, "BIT-LENGTH").and_then(|s| s.parse::<u32>().ok());
                let dop = find_ref_id(node, "DOP-REF")
                    .and_then(|id| index.dops_by_id.get(&id).cloned())
                    .or_else(|| {
                        find_snref(node, "DOP-SNREF")
                            .and_then(|sn| index.dops_by_name.get(&sn).cloned())
                    });
                did_map.insert(
                    did_val,
                    DiagDid {
                        did: did_val,
                        name,
                        bit_length: bit_length.or_else(|| dop.as_ref().and_then(|d| d.bit_length)),
                        params: Vec::new(),
                        compu_method: dop.as_ref().and_then(|d| d.compu_method.clone()),
                        unit: dop.as_ref().and_then(|d| d.unit.clone()),
                    },
                );
            }
        }
    }

    db.dids = did_map.into_values().collect();
    db.security_levels = sec_levels.into_iter().collect();
    if db.services.is_empty() && db.dids.is_empty() && db.rids.is_empty() {
        return Err("No diagnostic services or DIDs found in ODX XML.".into());
    }
    Ok(db)
}

/// Parse Vector CANdelaStudio `.cdd` XML diagnostic database (with DATATYPE / COMPUMETHOD reference resolution).
pub fn parse_cdd_xml(text: &str) -> Result<DiagDatabase, String> {
    type CddDatatypeMeta = (Option<u32>, Option<String>, Option<DiagCompuMethod>);
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid CDD XML: {e}"))?;
    let mut dt_by_id: BTreeMap<String, CddDatatypeMeta> = BTreeMap::new();
    for dt in doc
        .descendants()
        .filter(|n| matches!(n.tag_name().name(), "DATATYPE" | "SIMPLEPROXYDATATYPE"))
    {
        if let Some(id) = dt.attribute("id").or_else(|| dt.attribute("ID")) {
            let bits = child_text(dt, "BITLEN")
                .or_else(|| dt.attribute("bitlen"))
                .and_then(parse_num_u64)
                .and_then(|v| u32::try_from(v).ok());
            let unit = child_text(dt, "UNIT").map(str::to_owned);
            let cm = dt
                .children()
                .find(|c| {
                    matches!(
                        c.tag_name().name(),
                        "COMPUMETHOD" | "COMPU-METHOD" | "LINEAR"
                    )
                })
                .map(|c| {
                    if c.tag_name().name() == "LINEAR" {
                        let off = c
                            .attribute("o")
                            .or_else(|| child_text(c, "OFFSET"))
                            .and_then(|s| s.parse::<f64>().ok())
                            .unwrap_or(0.0);
                        let fac = c
                            .attribute("f")
                            .or_else(|| child_text(c, "FACTOR"))
                            .and_then(|s| s.parse::<f64>().ok())
                            .unwrap_or(1.0);
                        DiagCompuMethod {
                            category: "LINEAR".into(),
                            scales: vec![DiagCompuScale {
                                lower_limit: None,
                                upper_limit: None,
                                offset: off,
                                numerator: fac,
                                denominator: 1.0,
                                text_value: None,
                            }],
                        }
                    } else {
                        parse_compu_method_node(c)
                    }
                });
            dt_by_id.insert(id.to_owned(), (bits, unit, cm));
        }
    }

    let mut db = DiagDatabase {
        source_format: "CDD".into(),
        ..Default::default()
    };
    let mut seen_dids = BTreeSet::new();
    for node in doc
        .descendants()
        .filter(|n| matches!(n.tag_name().name(), "DID" | "DIDF" | "DIAGINST"))
    {
        let name = child_text(node, "QUAL")
            .or_else(|| child_text(node, "NAME"))
            .or_else(|| node.attribute("qual"))
            .unwrap_or("CDD_Entry")
            .to_owned();
        if let Some(did_val) = node
            .attribute("did")
            .or_else(|| child_text(node, "DIDVAL"))
            .or_else(|| child_text(node, "NUM"))
            .and_then(parse_num_u64)
            .filter(|&v| v <= 0xFFFF)
            .map(|v| v as u16)
            && seen_dids.insert(did_val)
        {
            let dt_meta = node
                .descendants()
                .find_map(|c| {
                    c.attribute("dtref")
                        .or_else(|| c.attribute("IDREF"))
                        .or_else(|| c.attribute("idref"))
                })
                .and_then(|id| dt_by_id.get(id))
                .cloned();
            let (bit_length, unit, compu_method) = dt_meta.unwrap_or((None, None, None));
            db.dids.push(DiagDid {
                did: did_val,
                name,
                bit_length,
                params: Vec::new(),
                compu_method,
                unit,
            });
        }
    }
    if db.dids.is_empty() {
        return parse_odx_xml(text).map(|mut odx| {
            odx.source_format = "CDD".into();
            odx
        });
    }
    Ok(db)
}

/// Pure-Rust `.pdx` (ZIP-packaged ODX archive) parser using local file headers + `flate2` DEFLATE,
/// resolving cross-file `BASE-VARIANT` / `ECU-VARIANT` / `DOP` references across archive entries.
pub fn parse_pdx_zip(bytes: &[u8]) -> Result<DiagDatabase, String> {
    let mut xml_docs: Vec<String> = Vec::new();
    let mut offset = 0usize;
    while offset + 30 <= bytes.len() {
        if bytes[offset..offset + 4] != [0x50, 0x4B, 0x03, 0x04] {
            break;
        }
        let method = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
        let comp_sz =
            u32::from_le_bytes(bytes[offset + 18..offset + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;
        let name_start = offset + 30;
        let data_start = name_start + name_len + extra_len;
        let Some(data_end) = data_start.checked_add(comp_sz) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_start + name_len]).to_string();
        let raw = &bytes[data_start..data_end];
        if name.ends_with(".odx") || name.ends_with(".odx-d") || name.ends_with(".xml") {
            let xml_bytes = match method {
                0 => raw.to_vec(),
                8 => {
                    let mut dec = flate2::read::DeflateDecoder::new(raw);
                    let mut out = Vec::new();
                    if dec.read_to_end(&mut out).is_ok() {
                        out
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            };
            if let Ok(xml) = std::str::from_utf8(&xml_bytes) {
                xml_docs.push(xml.to_owned());
            }
        }
        offset = data_end;
    }
    if xml_docs.is_empty() {
        return Err("No valid ODX XML entries found inside PDX archive.".into());
    }
    let refs: Vec<&str> = xml_docs.iter().map(String::as_str).collect();
    if let Ok(mut db) = parse_odx_xml_bundle(&refs) {
        db.source_format = "PDX".into();
        return Ok(db);
    }
    let mut merged = DiagDatabase {
        source_format: "PDX".into(),
        ..Default::default()
    };
    let mut entries = 0usize;
    for doc in &refs {
        if let Ok(part) = parse_odx_xml(doc) {
            entries += 1;
            merged.services.extend(part.services);
            merged.dids.extend(part.dids);
            merged.rids.extend(part.rids);
            for lvl in part.security_levels {
                if !merged.security_levels.contains(&lvl) {
                    merged.security_levels.push(lvl);
                }
            }
            for v in part.variants {
                if !merged.variants.contains(&v) {
                    merged.variants.push(v);
                }
            }
        }
    }
    if entries == 0 {
        return Err("No valid ODX XML entries found inside PDX archive.".into());
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbc_parses_intel_and_motorola_signals() {
        let dbc = r#"
BO_ 256 EngineData: 8 EMS
 SG_ EngineSpeed : 0|16@1+ (0.25,0) [0|8000] "rpm" Vector__XXX
 SG_ CoolantTemp : 23|8@0- (1,-40) [-40|215] "C" Vector__XXX
VAL_ 256 EngineSpeed 0 "Stopped" ;
"#;
        let db = parse_dbc(dbc).expect("parse dbc");
        assert_eq!(db.messages.len(), 1);
        let msg = &db.messages[0];
        assert_eq!(msg.id, 256);
        let payload = [0x40, 0x1F, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00];
        let vals = decode_frame_signals(msg, &payload);
        assert!((vals["EngineSpeed"] - 2000.0).abs() < 1e-6);
        assert!((vals["CoolantTemp"] - 40.0).abs() < 1e-6);
    }

    fn make_frame(id: u32, extended: bool, data: &[u8]) -> CanFrame {
        CanFrame {
            timestamp_s: 0.0,
            channel: 0,
            id,
            extended,
            fd: false,
            is_tx: false,
            data: data.to_vec(),
            message_name: None,
            decoded_signals: Vec::new(),
        }
    }

    #[test]
    fn enrich_can_frames_handles_endianness_signed_mux_val_and_bounds() {
        let dbc = r#"
BO_ 3221225472 VECTOR__INDEPENDENT_SIG_MSG: 0 Vector__XXX
 SG_ OrphanSig : 0|8@1+ (1,0) [0|255] "" Vector__XXX

BO_ 256 StdMsg: 8 ECU1
 SG_ IntelU18 : 1|18@1+ (0.1,-6000) [-6000|20000] "m" ECU1
 SG_ IntelS12 : 32|12@1- (0.5,0) [-1024|1023.5] "deg" ECU1
 SG_ Mode : 48|2@1+ (1,0) [0|3] "" ECU1

BO_ 2147483904 ExtSameId: 8 ECU2
 SG_ MotoU12 : 7|12@0+ (1,0) [0|4095] "" ECU2
 SG_ MotoS12 : 23|12@0- (0.25,0) [-512|511.75] "A" ECU2

BO_ 33551624 DoorNoBit31: 8 ECU2
 SG_ DoorFL : 0|1@1+ (1,0) [0|1] "" ECU2
 SG_ LockState : 8|4@1+ (1,0) [0|15] "" ECU2

BO_ 512 MuxMsg: 8 ECU1
 SG_ Selector M : 0|4@1+ (1,0) [0|15] "" ECU1
 SG_ AlwaysOn : 4|4@1+ (1,0) [0|15] "" ECU1
 SG_ MuxA m0 : 8|8@1+ (1,0) [0|255] "u0" ECU1
 SG_ MuxB m1 : 8|16@1- (0.1,0) [-3276.8|3276.7] "u1" ECU1

BO_ 768 ShortMsg: 4 ECU1
 SG_ First16 : 0|16@1+ (1,0) [0|65535] "" ECU1
 SG_ Second16 : 16|16@1+ (1,0) [0|65535] "" ECU1

VAL_ 256 Mode 2 "StdMode" ;
VAL_ 2147483904 MotoU12 291 "ExtLabel" ;
VAL_ 33551624 LockState 2 "Locked" ;
VAL_ 3221225472 OrphanSig 1 "Ignored" ;
"#;
        let db = parse_dbc(dbc).expect("parse dbc");
        assert!(
            db.messages
                .iter()
                .all(|m| m.name != VECTOR_INDEPENDENT_MSG_NAME)
        );
        assert!(
            db.messages
                .iter()
                .find(|m| m.name == "DoorNoBit31")
                .expect("DoorNoBit31")
                .extended
        );

        let mut frames = vec![
            // Standard 0x100: IntelU18 raw=0x2_0001 (131073) shifted left by 1 => bits 1..18 -> bytes 0..2: [0x02, 0x00, 0x04]
            // IntelS12 raw=0xFF0 (-16) at bit 32 => byte 4=0xF0, byte 5=0x0F
            // Mode raw=2 at bit 48 => byte 6=0x02
            make_frame(
                0x100,
                false,
                &[0x02, 0x00, 0x04, 0x00, 0xF0, 0x0F, 0x02, 0x00],
            ),
            // Extended 0x100: MotoU12 (7|12@0+) = 0x123 -> byte0=0x12, byte1 upper nibble=0x30
            // MotoS12 (23|12@0-) = -50 (0xFCE) -> byte2=0xFC, byte3 upper nibble=0xE0
            make_frame(
                0x100,
                true,
                &[0x12, 0x30, 0xFC, 0xE0, 0x00, 0x00, 0x00, 0x00],
            ),
            // Extended without bit-31 in DBC: 33551624 = 0x01FF_F508
            make_frame(0x01FF_F508, true, &[0x18, 0x02, 0x00, 0x00, 0x00, 0x00]),
            // Mux m0
            make_frame(0x200, false, &[0x50, 0x2A, 0x00, 0x00]),
            // Mux m1 with negative 16-bit signed (-1000 = 0xFC18)
            make_frame(0x200, false, &[0x51, 0x18, 0xFC, 0x00]),
            // Short DLC frame (only 2 bytes, Second16 must be skipped)
            make_frame(0x300, false, &[0x34, 0x12]),
            // Standard ID 0 must never match ignored VECTOR__INDEPENDENT_SIG_MSG
            make_frame(0x0, false, &[0x01, 0x00]),
            make_frame(0x0, true, &[0x01, 0x00]),
        ];
        enrich_can_frames(&mut frames, &db);

        // Standard 0x100
        assert_eq!(frames[0].message_name.as_deref(), Some("StdMsg"));
        let s0 = &frames[0].decoded_signals;
        assert_eq!(s0[0].name, "IntelU18");
        assert_eq!(s0[0].raw, CanSignalRaw::Unsigned(131073));
        assert_eq!(s0[0].value, 7107.3);
        assert_eq!(s0[1].name, "IntelS12");
        assert_eq!(s0[1].raw, CanSignalRaw::Signed(-16));
        assert_eq!(s0[1].value, -8.0);
        assert_eq!(s0[2].name, "Mode");
        assert_eq!(s0[2].label.as_deref(), Some("StdMode"));

        // Extended 0x100 (zero collision with standard 0x100)
        assert_eq!(frames[1].message_name.as_deref(), Some("ExtSameId"));
        let s1 = &frames[1].decoded_signals;
        assert_eq!(s1[0].name, "MotoU12");
        assert_eq!(s1[0].raw, CanSignalRaw::Unsigned(0x123));
        assert_eq!(s1[0].label.as_deref(), Some("ExtLabel"));
        assert_eq!(s1[1].name, "MotoS12");
        assert_eq!(s1[1].raw, CanSignalRaw::Signed(-50));
        assert_eq!(s1[1].value, -12.5);

        // Extended without bit-31
        assert_eq!(frames[2].message_name.as_deref(), Some("DoorNoBit31"));
        assert_eq!(frames[2].decoded_signals[0].raw, CanSignalRaw::Unsigned(0));
        assert_eq!(frames[2].decoded_signals[1].raw, CanSignalRaw::Unsigned(2));
        assert_eq!(
            frames[2].decoded_signals[1].label.as_deref(),
            Some("Locked")
        );

        // Mux m0
        let s3 = &frames[3].decoded_signals;
        assert_eq!(s3.len(), 3);
        assert_eq!(s3[0].name, "Selector");
        assert_eq!(s3[0].raw, CanSignalRaw::Unsigned(0));
        assert_eq!(s3[1].name, "AlwaysOn");
        assert_eq!(s3[1].raw, CanSignalRaw::Unsigned(5));
        assert_eq!(s3[2].name, "MuxA");
        assert_eq!(s3[2].raw, CanSignalRaw::Unsigned(0x2A));

        // Mux m1
        let s4 = &frames[4].decoded_signals;
        assert_eq!(s4.len(), 3);
        assert_eq!(s4[2].name, "MuxB");
        assert_eq!(s4[2].raw, CanSignalRaw::Signed(-1000));
        assert_eq!(s4[2].value, -100.0);

        // Short DLC
        let s5 = &frames[5].decoded_signals;
        assert_eq!(s5.len(), 1);
        assert_eq!(s5[0].name, "First16");
        assert_eq!(s5[0].raw, CanSignalRaw::Unsigned(0x1234));

        // VECTOR__INDEPENDENT_SIG_MSG never matches
        assert!(frames[6].message_name.is_none());
        assert!(frames[6].decoded_signals.is_empty());
        assert!(frames[7].message_name.is_none());
        assert!(frames[7].decoded_signals.is_empty());

        // Compact serialization omits decoded fields when empty
        let json_val = serde_json::to_value(&frames[6]).expect("serialize frame");
        assert!(json_val.get("message_name").is_none());
        assert!(json_val.get("decoded_signals").is_none());
    }

    #[test]
    fn enrich_can_frames_matches_j1939_pgn_only_when_tagged() {
        let dbc = r#"
BO_ 2364540158 EEC1: 8 Vector__XXX
 SG_ EngineSpeed : 24|16@1+ (0.125,0) [0|8031.875] "rpm" Vector__XXX

BO_ 2364544254 NonJ1939Ext: 8 Vector__XXX
 SG_ RawVal : 0|8@1+ (1,0) [0|255] "" Vector__XXX

BA_DEF_ BO_ "VFrameFormat" ENUM "StandardCAN","ExtendedCAN","reserved","J1939PG";
BA_DEF_DEF_ "VFrameFormat" "ExtendedCAN";
BA_ "VFrameFormat" BO_ 2364540158 3;
"#;
        let db = parse_dbc(dbc).expect("parse j1939 dbc");
        let mut frames = vec![
            // Same PGN 0xF004, different source address 0x00 instead of 0xFE
            make_frame(0x0CF0_0400, true, &[0, 0, 0, 0x40, 0x1F, 0, 0, 0]),
            // Non-J1939 extended message with different source address must NOT PGN-match
            make_frame(0x0CF0_1400, true, &[0x42, 0, 0, 0, 0, 0, 0, 0]),
        ];
        enrich_can_frames(&mut frames, &db);
        assert_eq!(frames[0].message_name.as_deref(), Some("EEC1"));
        assert!((frames[0].decoded_signals[0].value - 1000.0).abs() < 1e-6);
        assert!(frames[1].message_name.is_none());
        assert!(frames[1].decoded_signals.is_empty());
    }

    #[test]
    fn enrich_can_frames_handles_non_byte_aligned_intel_signals() {
        let dbc = r#"
BO_ 4 gnss_altitude: 4 Vector__XXX
 SG_ AltitudeValid : 0|1@1+ (1,0) [0|1] "" Vector__XXX
 SG_ Altitude : 1|18@1+ (0.1,-6000) [-6000|20000] "m" Vector__XXX
 SG_ AltitudeAccuracy : 19|13@1+ (1,0) [0|8000] "m" Vector__XXX

BO_ 9 gnss_imu: 8 Vector__XXX
 SG_ AngularRateX : 31|11@1+ (0.25,-256) [-256|255.75] "deg/s" Vector__XXX
"#;
        let db = parse_dbc(dbc).expect("parse dbc");
        // Altitude raw = 60500 (0x0EC54) -> (60500 << 1) | 1 = 0x1D8A9 -> bytes 0..2: [0xA9, 0xD8, 0x01]
        // AltitudeAccuracy raw = 5 (0x0005) -> << 19 -> 0x0028_0000 -> byte 2 |= 0x28, byte 3 = 0x00
        let alt_word: u32 = 1 | (60_500 << 1) | (5 << 19);
        // AngularRateX raw = 1024 -> (1024u64 << 31)
        let imu_word: u64 = 1024u64 << 31;
        let mut frames = vec![
            make_frame(4, false, &alt_word.to_le_bytes()),
            make_frame(9, false, &imu_word.to_le_bytes()),
        ];
        enrich_can_frames(&mut frames, &db);
        assert_eq!(frames[0].decoded_signals[0].raw, CanSignalRaw::Unsigned(1));
        assert_eq!(
            frames[0].decoded_signals[1].raw,
            CanSignalRaw::Unsigned(60_500)
        );
        assert_eq!(frames[0].decoded_signals[1].value, 50.0);
        assert_eq!(frames[0].decoded_signals[2].raw, CanSignalRaw::Unsigned(5));
        assert_eq!(
            frames[1].decoded_signals[0].raw,
            CanSignalRaw::Unsigned(1024)
        );
        assert_eq!(frames[1].decoded_signals[0].value, 0.0);
    }

    #[test]
    fn sig_valtype_decodes_ieee754_float32_and_float64_and_skips_non_finite() {
        let dbc = r#"
BO_ 257 Float32Msg: 8 ECU1
 SG_ IntelF32 : 0|32@1- (1,0) [0|0] "V" ECU1
 SG_ MotoF32 : 39|32@0- (2,1) [0|0] "A" ECU1

BO_ 258 Float64Msg: 8 ECU1
 SG_ IntelF64 : 0|64@1- (1,0) [0|0] "rad" ECU1

BO_ 259 MotoFloat64Msg: 8 ECU1
 SG_ MotoF64 : 7|64@0- (1,0) [0|0] "rad" ECU1

BO_ 260 BadWidthFloat: 8 ECU1
 SG_ BadF32 : 0|16@1- (1,0) [0|0] "" ECU1

SIG_VALTYPE_ 257 IntelF32 : 1;
SIG_VALTYPE_ 257 MotoF32 : 1;
SIG_VALTYPE_ 258 IntelF64 : 2;
SIG_VALTYPE_ 259 MotoF64 : 2;
SIG_VALTYPE_ 260 BadF32 : 1;
"#;
        let db = parse_dbc(dbc).expect("parse float dbc");
        let mut p257 = [0u8; 8];
        p257[..4].copy_from_slice(&(-12.5_f32).to_le_bytes());
        p257[4..].copy_from_slice(&(3.25_f32).to_be_bytes());
        let mut p257_nan = [0u8; 8];
        p257_nan[..4].copy_from_slice(&f32::NAN.to_le_bytes());
        p257_nan[4..].copy_from_slice(&(3.25_f32).to_be_bytes());

        let pi = std::f64::consts::PI;
        let mut frames = vec![
            make_frame(257, false, &p257),
            make_frame(257, false, &p257_nan),
            make_frame(258, false, &pi.to_le_bytes()),
            make_frame(259, false, &pi.to_be_bytes()),
            make_frame(260, false, &[1, 2, 3, 4, 5, 6, 7, 8]),
        ];
        enrich_can_frames(&mut frames, &db);

        let f0 = &frames[0].decoded_signals;
        assert_eq!(f0.len(), 2);
        assert_eq!(f0[0].value, -12.5);
        assert_eq!(f0[1].value, 7.5); // 3.25 * 2 + 1

        // NaN signal skipped cleanly; remaining finite signal still decodes.
        let f1 = &frames[1].decoded_signals;
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].name, "MotoF32");
        assert_eq!(f1[0].value, 7.5);
        assert!(serde_json::to_string(&frames[1]).is_ok());

        assert_eq!(frames[2].decoded_signals[0].value, pi);
        assert_eq!(frames[3].decoded_signals[0].value, pi);
        assert!(frames[4].decoded_signals.is_empty());
    }

    #[test]
    fn extended_multiplexing_sg_mul_val_ranges_nested_and_cycle_safe() {
        let dbc = r#"
BO_ 512 ExtMux: 8 ECU1
 SG_ RootMux M : 0|4@1+ (1,0) [0|15] "" ECU1
 SG_ SubMux m0M : 4|4@1+ (1,0) [0|15] "" ECU1
 SG_ RangeSig : 8|8@1+ (1,0) [0|255] "" ECU1
 SG_ SubLeaf : 16|8@1+ (1,0) [0|255] "" ECU1

BO_ 513 CyclicMux: 8 ECU1
 SG_ MuxA : 0|4@1+ (1,0) [0|15] "" ECU1
 SG_ MuxB : 4|4@1+ (1,0) [0|15] "" ECU1

SG_MUL_VAL_ 512 RangeSig RootMux 1-3, 5-7;
SG_MUL_VAL_ 512 SubLeaf SubMux 2-2;
SG_MUL_VAL_ 513 MuxA MuxB 0-15;
SG_MUL_VAL_ 513 MuxB MuxA 0-15;
"#;
        let db = parse_dbc(dbc).expect("parse ext mux dbc");
        fn names(f: &CanFrame) -> Vec<&str> {
            f.decoded_signals.iter().map(|s| s.name.as_str()).collect()
        }
        let mut frames = vec![
            // RootMux=2 => RangeSig active, SubMux inactive, SubLeaf inactive
            make_frame(512, false, &[0x22, 0xAA, 0xBB]),
            // RootMux=4 => neither RangeSig nor SubMux active
            make_frame(512, false, &[0x24, 0xAA, 0xBB]),
            // RootMux=6 => RangeSig active
            make_frame(512, false, &[0x26, 0xAA, 0xBB]),
            // RootMux=0, SubMux=2 => SubMux + SubLeaf active
            make_frame(512, false, &[0x20, 0xAA, 0xBB]),
            // RootMux=0, SubMux=1 => SubMux active, SubLeaf inactive
            make_frame(512, false, &[0x10, 0xAA, 0xBB]),
            // RootMux=1, SubMux=2 => SubMux inactive so SubLeaf MUST be inactive
            make_frame(512, false, &[0x21, 0xAA, 0xBB]),
            // Cyclic mux terminates cleanly with neither active
            make_frame(513, false, &[0x11]),
            // Truncated frame (empty payload) skips mux-dependent children safely
            make_frame(512, false, &[]),
        ];
        enrich_can_frames(&mut frames, &db);

        assert_eq!(names(&frames[0]), vec!["RootMux", "RangeSig"]);
        assert_eq!(names(&frames[1]), vec!["RootMux"]);
        assert_eq!(names(&frames[2]), vec!["RootMux", "RangeSig"]);
        assert_eq!(names(&frames[3]), vec!["RootMux", "SubMux", "SubLeaf"]);
        assert_eq!(names(&frames[4]), vec!["RootMux", "SubMux"]);
        assert_eq!(names(&frames[5]), vec!["RootMux", "RangeSig"]);
        assert!(frames[6].decoded_signals.is_empty());
        assert!(frames[7].decoded_signals.is_empty());
    }

    #[test]
    fn unsigned_64bit_raw_and_exact_decimal_scaling() {
        let dbc = r#"
BO_ 261 FullU64: 8 ECU1
 SG_ Counter64 : 0|64@1+ (1,0) [0|0] "" ECU1

BO_ 262 DecimalExact: 8 ECU1
 SG_ Altitude : 1|18@1+ (0.1,-6000) [-6000|20000] "m" ECU1
 SG_ Roll : 19|12@1+ (0.1,-180) [-180|180] "deg" ECU1
 SG_ Pitch : 31|12@1+ (0.1,-90) [-90|90] "deg" ECU1

BO_ 263 LatExact: 8 ECU1
 SG_ Latitude : 1|28@1+ (1E-006,-90) [-90|90] "deg" ECU1
"#;
        let db = parse_dbc(dbc).expect("parse dbc");
        let w262: u64 = (60_922u64 << 1) | (1_801u64 << 19) | (898u64 << 31);
        let w263: u64 = 146_070_428u64 << 1;
        let mut frames = vec![
            make_frame(261, false, &u64::MAX.to_le_bytes()),
            make_frame(262, false, &w262.to_le_bytes()),
            make_frame(263, false, &w263.to_le_bytes()),
        ];
        enrich_can_frames(&mut frames, &db);

        assert_eq!(
            frames[0].decoded_signals[0].raw,
            CanSignalRaw::Unsigned(u64::MAX)
        );
        let j = serde_json::to_value(&frames[0].decoded_signals[0]).expect("json");
        assert_eq!(j["raw"].as_u64(), Some(u64::MAX));

        assert_eq!(frames[1].decoded_signals[0].value, 92.2);
        assert_eq!(frames[1].decoded_signals[1].value, 0.1);
        assert_eq!(frames[1].decoded_signals[2].value, -0.2);
        assert_eq!(frames[2].decoded_signals[0].value, 56.070428);
    }

    #[test]
    fn a2l_roundtrip_parses_synthesized_output() {
        let synth = synthesize_a2l(
            "MED17",
            &[("FuelMap_2D".into(), 0x801C_4200, "map_2d".into(), 8, 8)],
        );
        let parsed = parse_a2l(&synth).expect("parse synthesized a2l");
        assert_eq!(parsed.project_name, "MED17");
        assert_eq!(parsed.characteristics.len(), 1);
        assert_eq!(parsed.characteristics[0].address, 0x801C_4200);
    }

    #[test]
    fn parses_arxml_bsw_without_container_defref_and_with_isignal_mapping() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<AUTOSAR xmlns="http://autosar.org/schema/r4.0">
  <AR-PACKAGES><AR-PACKAGE><ELEMENTS>
    <ECUC-MODULE-CONFIGURATION-VALUES>
      <SHORT-NAME>PduR</SHORT-NAME>
      <CONTAINERS>
        <ECUC-CONTAINER-VALUE><SHORT-NAME>PduR_Path_One</SHORT-NAME>
          <PARAMETER-VALUES>
            <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>/AUTOSAR/PduRSrcPduId</DEFINITION-REF><VALUE>1</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
            <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>/AUTOSAR/PduRDestPduId</DEFINITION-REF><VALUE>10</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
          </PARAMETER-VALUES>
        </ECUC-CONTAINER-VALUE>
      </CONTAINERS>
    </ECUC-MODULE-CONFIGURATION-VALUES>
    <I-SIGNAL-I-PDU><SHORT-NAME>IPDU_St</SHORT-NAME>
      <I-SIGNAL-TO-I-PDU-MAPPINGS>
        <I-SIGNAL-TO-I-PDU-MAPPING>
          <SHORT-NAME>Sig_Torque</SHORT-NAME>
          <START-POSITION>0</START-POSITION>
          <BIT-LENGTH>16</BIT-LENGTH>
          <I-SIGNAL-ID>1</I-SIGNAL-ID>
        </I-SIGNAL-TO-I-PDU-MAPPING>
      </I-SIGNAL-TO-I-PDU-MAPPINGS>
    </I-SIGNAL-I-PDU>
  </ELEMENTS></AR-PACKAGE></AR-PACKAGES>
</AUTOSAR>"#;
        let ext = parse_arxml_bsw(xml).expect("parse arxml");
        assert_eq!(ext.pdur_routes.len(), 1);
        assert_eq!(ext.pdur_routes[0].short_name, "PduR_Path_One");
        assert_eq!(ext.com_signals.len(), 1);
        assert_eq!(ext.com_signals[0].short_name, "Sig_Torque");
        assert_eq!(ext.com_signals[0].signal_id, Some(1));
    }
}
