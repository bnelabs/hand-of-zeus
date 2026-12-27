#![forbid(unsafe_code)]

use super::{
    BusCapture, UdsTransaction,
    captures::pair_uds_messages,
    databases::{extract_raw_bits, parse_num_u64},
    eth_automotive::EthernetTimestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LIN_MASTER_REQUEST: u8 = 0x3c;
pub const LIN_SLAVE_RESPONSE: u8 = 0x3d;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LinDatabase {
    pub protocol_version: String,
    pub language_version: String,
    pub speed_kbps: f64,
    pub master: String,
    pub master_time_base_ms: Option<f64>,
    pub master_jitter_ms: Option<f64>,
    pub slaves: Vec<String>,
    pub signals: BTreeMap<String, LinSignal>,
    pub frames: BTreeMap<u8, LinFrameDef>,
    pub encoding_types: BTreeMap<String, Vec<LinEncoding>>,
    pub signal_representation: BTreeMap<String, String>,
    pub schedules: BTreeMap<String, Vec<LinScheduleSlot>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinSignal {
    pub width: u16,
    pub initial: String,
    pub publisher: Option<String>,
    pub subscribers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinFrameDef {
    pub name: String,
    pub publisher: Option<String>,
    pub size: u8,
    pub diagnostic: bool,
    pub signals: BTreeMap<String, u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LinEncoding {
    Physical {
        min: u64,
        max: u64,
        scale: f64,
        offset: f64,
        unit: String,
    },
    Logical {
        value: u64,
        name: String,
    },
    Bcd,
    Ascii,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinScheduleSlot {
    pub frame: String,
    pub arguments: Vec<String>,
    pub delay_ms: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinSignalValue {
    pub raw: u64,
    pub physical: Option<f64>,
    pub text: Option<String>,
    pub unit: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinChecksumModel {
    Classic,
    Enhanced,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinFrame {
    pub timestamp_s: f64,
    pub channel: u16,
    pub frame_id: u8,
    pub pid: Option<u8>,
    pub expected_pid: u8,
    pub parity_valid: Option<bool>,
    pub checksum: Option<u8>,
    pub checksum_model: Option<LinChecksumModel>,
    pub checksum_valid: Option<bool>,
    pub is_tx: bool,
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signals: BTreeMap<String, LinSignalValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tecmp: Option<LinTecmp>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinTecmp {
    pub device_id: u16,
    pub interface_id: u32,
    pub capture_interface: u64,
    pub capture_timestamp: EthernetTimestamp,
    pub timestamp_ns: u64,
    pub unsynchronized: bool,
    pub data_flags: u16,
    pub no_response: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinUdsTransaction {
    pub channel: u16,
    pub nad: u8,
    #[serde(flatten)]
    pub transaction: UdsTransaction,
}

fn tokens(mut input: &str) -> Result<Vec<&str>, String> {
    let mut tokens = Vec::new();
    while !input.is_empty() {
        input = input.trim_start();
        let Some(first) = input.as_bytes().first().copied() else {
            break;
        };
        let length = if let Some(comment) = input.strip_prefix("//") {
            input = comment.find('\n').map_or("", |end| &comment[end..]);
            continue;
        } else if let Some(comment) = input.strip_prefix("/*") {
            let end = comment.find("*/").ok_or("Unterminated LDF comment.")?;
            input = &comment[end + 2..];
            continue;
        } else if b"{}:;,=".contains(&first) {
            1
        } else if first == b'"' {
            let mut escaped = false;
            let end = input[1..]
                .char_indices()
                .find(|&(_, ch)| {
                    if escaped {
                        escaped = false;
                        false
                    } else if ch == '\\' {
                        escaped = true;
                        false
                    } else {
                        ch == '"'
                    }
                })
                .ok_or("Unterminated LDF string.")?
                .0;
            end + 2
        } else {
            input
                .char_indices()
                .skip(1)
                .find(|&(_, ch)| ch.is_whitespace() || "{}:;,=\"".contains(ch))
                .map_or(input.len(), |(end, _)| end)
        };
        tokens.push(&input[..length]);
        input = &input[length..];
        if tokens.len() > 250_000 {
            return Err("LDF exceeds the token limit.".into());
        }
    }
    Ok(tokens)
}

// Split a scope into declarations, preserving nested sections as token slices.
type Declaration<'a, 's> = (&'s [&'a str], Option<&'s [&'a str]>);

fn declarations<'a, 's>(mut scope: &'s [&'a str]) -> Result<Vec<Declaration<'a, 's>>, String> {
    let mut result = Vec::new();
    while !scope.is_empty() {
        let i = scope
            .iter()
            .position(|&tok| matches!(tok, ";" | "{" | "}"))
            .ok_or("Unterminated LDF declaration.")?;
        match scope[i] {
            ";" => {
                if i != 0 {
                    result.push((&scope[..i], None));
                }
                scope = &scope[i + 1..];
            }
            "{" => {
                let mut depth = 1usize;
                let end = scope[i + 1..]
                    .iter()
                    .position(|&tok| {
                        if tok == "{" {
                            depth += 1;
                        } else if tok == "}" {
                            depth -= 1;
                        }
                        depth == 0
                    })
                    .ok_or("Unterminated LDF section.")?
                    + i
                    + 1;
                result.push((&scope[..i], Some(&scope[i + 1..end])));
                scope = &scope[end + 1..];
            }
            _ => return Err("Unexpected closing brace in LDF.".into()),
        }
    }
    Ok(result)
}

fn fields<'a>(declaration: &[&'a str]) -> Vec<&'a str> {
    declaration
        .iter()
        .copied()
        .filter(|tok| !matches!(*tok, ":" | "," | "="))
        .collect()
}

fn integer(token: &str) -> Result<u64, String> {
    parse_num_u64(token).ok_or_else(|| format!("Invalid LDF integer '{token}'."))
}

fn real(token: &str) -> Result<f64, String> {
    token
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .ok_or_else(|| format!("Invalid LDF numeric value '{token}'."))
}

fn quoted(token: &str) -> String {
    token
        .trim_matches('"')
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
}

pub fn parse_ldf_bytes(bytes: &[u8]) -> Result<LinDatabase, String> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return parse_ldf(text);
    }
    // Older LDF editors commonly write Windows-1252, including unit symbols and labels.
    const EXTENDED: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    let text: String = bytes
        .iter()
        .map(|&byte| match byte {
            0x80..=0x9f => EXTENDED[usize::from(byte - 0x80)],
            _ => char::from(byte),
        })
        .collect();
    parse_ldf(&text)
}

pub fn parse_ldf(text: &str) -> Result<LinDatabase, String> {
    let tokens = tokens(text)?;
    let mut db = LinDatabase::default();
    let mut signature = false;
    for (head, body) in declarations(&tokens)? {
        let parts = fields(head);
        let Some((&kind, args)) = parts.split_first() else {
            continue;
        };
        match (kind, args, body) {
            ("LIN_description_file", [], None) => signature = true,
            ("LIN_protocol_version", [value], None) => db.protocol_version = quoted(value),
            ("LIN_language_version", [value], None) => db.language_version = quoted(value),
            ("LIN_speed", [value, "kbps"], None) => db.speed_kbps = real(value)?,
            ("Nodes", _, Some(body)) => {
                for (decl, _) in declarations(body)? {
                    match fields(decl).as_slice() {
                        ["Master", name, base, "ms", jitter, "ms"] => {
                            db.master = (*name).into();
                            db.master_time_base_ms = Some(real(base)?);
                            db.master_jitter_ms = Some(real(jitter)?);
                        }
                        ["Slaves", names @ ..] => {
                            db.slaves = names.iter().map(|name| (*name).into()).collect()
                        }
                        _ => return Err("Invalid LDF Nodes declaration.".into()),
                    }
                }
            }
            ("Signals" | "Diagnostic_signals", _, Some(body)) => {
                for decl in body
                    .split(|token| *token == ";")
                    .filter(|decl| !decl.is_empty())
                {
                    let values = fields(decl);
                    let [name, width, initial @ ..] = values.as_slice() else {
                        return Err("Invalid LDF signal declaration.".into());
                    };
                    let width = u16::try_from(integer(width)?)
                        .ok()
                        .filter(|n| (1..=64).contains(n))
                        .ok_or("LDF signal width must be between 1 and 64 bits.")?;
                    let (initial, nodes) = if initial.first() == Some(&"{") {
                        let end = initial
                            .iter()
                            .position(|tok| *tok == "}")
                            .ok_or("Unterminated LDF signal initial value.")?;
                        (initial[..=end].join(" "), &initial[end + 1..])
                    } else {
                        let (value, nodes) =
                            initial.split_first().ok_or("Missing LDF initial value.")?;
                        ((*value).to_owned(), nodes)
                    };
                    db.signals.insert(
                        (*name).into(),
                        LinSignal {
                            width,
                            initial,
                            publisher: nodes.first().map(|node| (*node).into()),
                            subscribers: nodes.iter().skip(1).map(|node| (*node).into()).collect(),
                        },
                    );
                }
            }
            ("Frames" | "Diagnostic_frames", _, Some(body)) => {
                let diagnostic = kind == "Diagnostic_frames";
                for (decl, layout) in declarations(body)? {
                    let parts = fields(decl);
                    let (name, id, publisher, size) = match parts.as_slice() {
                        [name, id, publisher, size] if !diagnostic => {
                            (*name, *id, Some((*publisher).into()), integer(size)?)
                        }
                        [name, id] if diagnostic => (*name, *id, None, 8),
                        _ => return Err("Invalid LDF frame declaration.".into()),
                    };
                    let id = u8::try_from(integer(id)?)
                        .ok()
                        .filter(|id| *id < 64)
                        .ok_or("LDF frame ID must be a 6-bit identifier.")?;
                    if !(1..=8).contains(&size)
                        || (diagnostic && !matches!(id, LIN_MASTER_REQUEST | LIN_SLAVE_RESPONSE))
                    {
                        return Err("Invalid LDF frame size or diagnostic ID.".into());
                    }
                    let mut signals = BTreeMap::new();
                    for (signal, _) in declarations(layout.ok_or("Missing LDF frame layout.")?)? {
                        let parts = fields(signal);
                        let [name, pos] = parts.as_slice() else {
                            return Err("Invalid LDF signal offset.".into());
                        };
                        let pos = integer(pos)?;
                        if pos >= size * 8 {
                            return Err("LDF signal offset is outside its frame.".into());
                        }
                        signals.insert((*name).into(), pos as u16);
                    }
                    if db
                        .frames
                        .insert(
                            id,
                            LinFrameDef {
                                name: name.into(),
                                publisher,
                                size: size as u8,
                                diagnostic,
                                signals,
                            },
                        )
                        .is_some()
                    {
                        return Err(format!("Repeated LDF frame ID {id:#04x}."));
                    }
                }
            }
            ("Signal_encoding_types", _, Some(body)) => {
                for (name, values) in declarations(body)? {
                    let mut encoding = Vec::new();
                    for (value, _) in declarations(values.ok_or("Missing LDF encoding entries.")?)?
                    {
                        encoding.push(match fields(value).as_slice() {
                            ["physical_value", lo, hi, scale, offset, unit @ ..]
                                if unit.len() <= 1 =>
                            {
                                LinEncoding::Physical {
                                    min: integer(lo)?,
                                    max: integer(hi)?,
                                    scale: real(scale)?,
                                    offset: real(offset)?,
                                    unit: unit
                                        .first()
                                        .map_or_else(String::new, |unit| quoted(unit)),
                                }
                            }
                            ["logical_value", value, label] => LinEncoding::Logical {
                                value: integer(value)?,
                                name: quoted(label),
                            },
                            ["bcd_value"] => LinEncoding::Bcd,
                            ["ascii_value"] => LinEncoding::Ascii,
                            _ => return Err("Invalid LDF encoding entry.".into()),
                        });
                    }
                    db.encoding_types.insert(
                        name.first().ok_or("Unnamed LDF encoding.")?.to_string(),
                        encoding,
                    );
                }
            }
            ("Signal_representation", _, Some(body)) => {
                for (decl, _) in declarations(body)? {
                    if let [encoding, names @ ..] = fields(decl).as_slice() {
                        db.signal_representation.extend(
                            names
                                .iter()
                                .map(|name| ((*name).into(), (*encoding).into())),
                        );
                    }
                }
            }
            ("Schedule_tables", _, Some(body)) => {
                for (name, slots) in declarations(body)? {
                    let mut schedule = Vec::new();
                    let slots = slots.ok_or("Missing LDF schedule slots.")?;
                    for decl in slots
                        .split(|token| *token == ";")
                        .filter(|decl| !decl.is_empty())
                    {
                        match fields(decl).as_slice() {
                            [frame, args @ .., "delay", delay, "ms"] => {
                                schedule.push(LinScheduleSlot {
                                    frame: (*frame).into(),
                                    arguments: args.iter().map(|arg| (*arg).into()).collect(),
                                    delay_ms: real(delay)?,
                                })
                            }
                            _ => return Err("Invalid LDF schedule slot.".into()),
                        }
                    }
                    db.schedules.insert(
                        name.first().ok_or("Unnamed LDF schedule.")?.to_string(),
                        schedule,
                    );
                }
            }
            _ => {}
        }
    }
    if !signature || db.protocol_version.is_empty() {
        return Err("Missing LIN LDF signature or protocol version.".into());
    }
    Ok(db)
}

pub fn lin_pid(frame_id: u8) -> u8 {
    let id = frame_id & 0x3f;
    let p0 = (id ^ (id >> 1) ^ (id >> 2) ^ (id >> 4)) & 1;
    let p1 = (!(id >> 1 ^ id >> 3 ^ id >> 4 ^ id >> 5)) & 1;
    id | (p0 << 6) | (p1 << 7)
}

pub fn lin_checksum(payload: &[u8], enhanced_pid: Option<u8>) -> u8 {
    let mut sum = u16::from(enhanced_pid.unwrap_or(0));
    for byte in payload {
        sum += u16::from(*byte);
        if sum > 255 {
            sum -= 255;
        }
    }
    !(sum as u8)
}

impl LinFrame {
    pub(crate) fn bus_scope(&self) -> (u16, Option<(u64, u16, u32)>) {
        (
            self.channel,
            self.tecmp.as_ref().map(|source| {
                (
                    source.capture_interface,
                    source.device_id,
                    source.interface_id,
                )
            }),
        )
    }

    pub(crate) fn captured(
        timestamp_s: f64,
        channel: u16,
        identifier: (u8, Option<u8>),
        is_tx: bool,
        data: Vec<u8>,
        checksum: Option<u8>,
        model: Option<LinChecksumModel>,
    ) -> Self {
        let (frame_id, pid) = identifier;
        let frame_id = frame_id & 0x3f;
        let expected_pid = lin_pid(frame_id);
        let classic = lin_checksum(&data, None);
        let enhanced = lin_checksum(&data, Some(pid.unwrap_or(expected_pid)));
        let checksum_model = if matches!(frame_id, LIN_MASTER_REQUEST | LIN_SLAVE_RESPONSE) {
            Some(LinChecksumModel::Classic)
        } else {
            model.or(match checksum {
                Some(c) if c == classic && c != enhanced => Some(LinChecksumModel::Classic),
                Some(c) if c == enhanced && c != classic => Some(LinChecksumModel::Enhanced),
                _ => None,
            })
        };
        let checksum_valid = checksum.map(|observed| match checksum_model {
            Some(LinChecksumModel::Classic) => observed == classic,
            Some(LinChecksumModel::Enhanced) => observed == enhanced,
            None => observed == classic || observed == enhanced,
        });
        Self {
            timestamp_s,
            channel,
            frame_id,
            pid,
            expected_pid,
            parity_valid: pid.map(|pid| pid == expected_pid),
            checksum,
            checksum_model,
            checksum_valid,
            is_tx,
            data,
            name: None,
            signals: BTreeMap::new(),
            tecmp: None,
        }
    }
}

fn parse_asc_byte(token: &str, hex: bool) -> Option<u8> {
    let token = token.trim_matches(|ch| matches!(ch, '(' | ')' | '[' | ']' | ',' | ';'));
    if let Some(digits) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        u8::from_str_radix(digits, 16).ok()
    } else if hex {
        u8::from_str_radix(token, 16).ok()
    } else {
        token.parse().ok()
    }
}

pub(crate) fn asc_frame(ts: f64, tokens: &[&str], hex: bool) -> Option<LinFrame> {
    let (prefix, tail) = tokens.split_first()?;
    let prefix = prefix.to_ascii_uppercase();
    let channel_suffix = prefix
        .strip_prefix("LI")
        .and_then(|s| s.parse::<u16>().ok());
    if !matches!(prefix.as_str(), "LI" | "LIN" | "LDF") && channel_suffix.is_none() {
        return None;
    }
    let direction = tail
        .iter()
        .position(|s| s.eq_ignore_ascii_case("Rx") || s.eq_ignore_ascii_case("Tx"))?;
    let before = &tail[..direction];
    let (first, rest) = before.split_first()?;
    let (channel, id) = if let Some((channel, id)) = first.split_once(':') {
        (channel.parse().ok()?, parse_asc_byte(id, hex)?)
    } else if let Some(id) = rest.first().and_then(|id| parse_asc_byte(id, hex)) {
        (first.parse().ok()?, id)
    } else {
        (channel_suffix.unwrap_or(1), parse_asc_byte(first, hex)?)
    };
    let data = &tail[direction + 1..];
    let data = if data.first().is_some_and(|s| s.eq_ignore_ascii_case("d")) {
        &data[1..]
    } else {
        data
    };
    let count = data.first()?.parse::<usize>().ok()?;
    if !(1..=8).contains(&count) || data.len() <= count {
        return None;
    }
    let mut bytes = Vec::with_capacity(count);
    for token in &data[1..=count] {
        bytes.push(parse_asc_byte(token, hex)?);
    }
    let options = data[count + 1..].join(" ");
    let normalized = options.replace('=', " ");
    let mut pairs = normalized.split_whitespace();
    let mut pid = (id > 63).then_some(id);
    let mut checksum = None;
    let mut model = None;
    while let Some(key) = pairs.next() {
        match key.to_ascii_lowercase().as_str() {
            "checksum" => checksum = pairs.next().and_then(|s| parse_asc_byte(s, hex)),
            "csm" => {
                model = match pairs.next()?.to_ascii_lowercase().as_str() {
                    "classic" => Some(LinChecksumModel::Classic),
                    "enhanced" => Some(LinChecksumModel::Enhanced),
                    _ => None,
                }
            }
            "pid" => {
                pid = Some(parse_asc_byte(pairs.next()?, hex)?);
            }
            _ => {}
        }
    }
    Some(LinFrame::captured(
        ts,
        channel,
        (id, pid),
        tail[direction].eq_ignore_ascii_case("Tx"),
        bytes,
        checksum,
        model,
    ))
}

pub(crate) fn blf_frame(kind: u32, version: u16, ts: f64, body: &[u8]) -> Option<LinFrame> {
    let (channel, id, dlc, data, checksum, dir, model) = match kind {
        11 | 12 if body.len() >= 20 => (0, body[2], body[3], 4, 16, 18, None),
        57 if body.len() >= 132 => {
            let model = match (version, body[39]) {
                (1.., 0) => Some(LinChecksumModel::Classic),
                (1.., 1) => Some(LinChecksumModel::Enhanced),
                _ => None,
            };
            (12, body[37], body[38], 112, 120, 122, model)
        }
        _ => return None,
    };
    if dlc > 8 || body[dir] > 1 {
        return None;
    }
    Some(LinFrame::captured(
        ts,
        u16::from_le_bytes(body[channel..channel + 2].try_into().ok()?),
        (id, (id > 63).then_some(id)),
        body[dir] == 1,
        body[data..data + usize::from(dlc)].to_vec(),
        Some(body[checksum]),
        model,
    ))
}

pub(crate) fn tecmp_lin_frames(
    data: &[u8],
    capture_timestamp: EthernetTimestamp,
    capture_interface: u64,
    frames: &mut Vec<LinFrame>,
) -> Result<(), String> {
    // The EtherType is shared with ASAM CMP. TECMP's header identifies a LIN log or replay.
    let Some((header, mut entries)) = data.split_first_chunk::<12>() else {
        return Ok(());
    };
    if !matches!(header[4], 1..=3) || !matches!(header[5], 0x03 | 0x0a) || header[6..8] != [0, 4] {
        return Ok(());
    }
    let device_id = u16::from_be_bytes([header[0], header[1]]);
    while let Some((header, payload)) = entries.split_first_chunk::<16>() {
        let (interface_id, clock, length, data_flags) = (
            u32::from_be_bytes(header[..4].try_into().unwrap()),
            u64::from_be_bytes(header[4..12].try_into().unwrap()),
            usize::from(u16::from_be_bytes([header[12], header[13]])),
            u16::from_be_bytes([header[14], header[15]]),
        );
        if interface_id == 0 && clock == 0 && length == 0 {
            break; // Ethernet padding.
        }
        let Some((body, rest)) = payload.split_at_checked(length) else {
            return Err("Truncated TECMP LIN entry.".into());
        };
        entries = rest;
        let [pid, length, body @ ..] = body else {
            continue;
        };
        let length = usize::from(*length);
        let Some(payload) = body.get(..length).filter(|_| length <= 8) else {
            return Err("Invalid TECMP LIN payload length.".into());
        };
        let checksum = if length == 0 {
            None
        } else {
            Some(*body.get(length).ok_or("Missing TECMP LIN checksum.")?)
        };
        if frames.len() >= 65_536 {
            return Err("TECMP LIN event count exceeds the capture limit.".into());
        }
        let timestamp_ns = clock & ((1 << 62) - 1);
        let mut frame = LinFrame::captured(
            timestamp_ns as f64 * 1e-9,
            u16::try_from(interface_id).unwrap_or(0),
            (*pid, Some(*pid)),
            data_flags & 0x4000 != 0,
            payload.to_vec(),
            checksum,
            None,
        );
        frame.tecmp = Some(LinTecmp {
            device_id,
            interface_id,
            capture_interface,
            capture_timestamp,
            timestamp_ns,
            unsynchronized: clock & (1 << 63) != 0,
            data_flags,
            no_response: data_flags & 0x0004 != 0,
        });
        frames.push(frame);
    }
    Ok(())
}

pub fn enrich_lin_frames(frames: &mut [LinFrame], db: &LinDatabase) {
    for frame in frames {
        let Some(definition) = db.frames.get(&frame.frame_id) else {
            continue;
        };
        frame.name = Some(definition.name.clone());
        for (name, &pos) in &definition.signals {
            let Some(signal) = db.signals.get(name) else {
                continue;
            };
            let Some(raw) = extract_raw_bits(&frame.data, pos, signal.width, true) else {
                continue;
            };
            let mut value = LinSignalValue {
                raw,
                physical: None,
                text: None,
                unit: None,
            };
            if let Some(encodings) = db
                .signal_representation
                .get(name)
                .and_then(|name| db.encoding_types.get(name))
            {
                for encoding in encodings {
                    match encoding {
                        LinEncoding::Logical {
                            value: encoded,
                            name,
                        } if *encoded == raw => {
                            value.text = Some(name.clone());
                        }
                        LinEncoding::Physical {
                            min,
                            max,
                            scale,
                            offset,
                            unit,
                        } if (*min..=*max).contains(&raw) => {
                            value.physical = Some(raw as f64 * scale + offset);
                            value.unit = Some(unit.clone());
                        }
                        _ => {}
                    }
                }
            }
            frame.signals.insert(name.clone(), value);
        }
    }
}

struct Pending {
    time: f64,
    size: usize,
    next: u8,
    data: Vec<u8>,
}

pub(crate) fn decode_lin_diagnostics(capture: &mut BusCapture) {
    let mut pending = BTreeMap::<_, Pending>::new();
    let mut requests = BTreeMap::<_, usize>::new();
    let mut transactions: Vec<LinUdsTransaction> = Vec::new();
    for frame in &capture.lin_frames {
        let id = frame.frame_id;
        if !matches!(id, LIN_MASTER_REQUEST | LIN_SLAVE_RESPONSE) || frame.data.len() != 8 {
            continue;
        }
        let nad = frame.data[0];
        let pci = frame.data[1];
        let bus = frame.bus_scope();
        let key = (bus, nad, id);
        if frame.parity_valid == Some(false) || frame.checksum_valid == Some(false) {
            pending.remove(&key);
            continue;
        }
        let (timestamp, payload) = match pci >> 4 {
            0 if (1..=6).contains(&pci) => {
                pending.remove(&key);
                (
                    frame.timestamp_s,
                    frame.data[2..2 + usize::from(pci)].to_vec(),
                )
            }
            1 => {
                let size = (usize::from(pci & 0xf) << 8) | usize::from(frame.data[2]);
                pending.remove(&key);
                if size >= 7 && pending.len() < 4096 {
                    pending.insert(
                        key,
                        Pending {
                            time: frame.timestamp_s,
                            size,
                            next: 1,
                            data: frame.data[3..].to_vec(),
                        },
                    );
                }
                continue;
            }
            2 => {
                let Some(state) = pending.get_mut(&key) else {
                    continue;
                };
                if pci & 0xf != state.next {
                    pending.remove(&key);
                    continue;
                }
                let needed = state.size - state.data.len();
                state
                    .data
                    .extend_from_slice(&frame.data[2..2 + needed.min(6)]);
                state.next = (state.next + 1) & 0xf;
                if state.data.len() != state.size {
                    continue;
                }
                let state = pending.remove(&key).unwrap();
                (state.time, state.data)
            }
            _ => continue,
        };
        let node = (bus, nad);
        if id == LIN_MASTER_REQUEST {
            if let Some(transaction) =
                pair_uds_messages(&[(timestamp, u32::from(id), 0, payload)]).pop()
            {
                requests.insert(node, transactions.len());
                transactions.push(LinUdsTransaction {
                    channel: frame.channel,
                    nad,
                    transaction,
                });
            }
        } else if let Some(&index) = requests.get(&node) {
            let request = &transactions[index].transaction;
            let matching = matches!(payload.as_slice(), [0x7f, sid, ..] if *sid == request.sid)
                || payload.first() == request.sid.checked_add(0x40).as_ref();
            if matching {
                let messages = [
                    (
                        request.timestamp_s,
                        request.req_id,
                        0,
                        request.request_payload.clone(),
                    ),
                    (timestamp, u32::from(id), 0, payload),
                ];
                let mut decoded = pair_uds_messages(&messages);
                if decoded
                    .first()
                    .is_some_and(|tx| tx.response_payload.is_some())
                {
                    transactions[index].transaction = decoded.remove(0);
                    if transactions[index].transaction.nrc != Some(0x78) {
                        requests.remove(&node);
                    }
                }
            }
        }
    }
    capture
        .uds_transactions
        .extend(transactions.iter().map(|row| row.transaction.clone()));
    capture.lin_uds_transactions = transactions;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_checksum_and_explicit_parity() {
        assert_eq!(lin_pid(0x3c), 0x3c);
        assert_eq!(lin_pid(0x3d), 0x7d);
        let line = [
            "Li",
            "3d",
            "Rx",
            "2",
            "ff",
            "00",
            "checksum=00",
            "CSM=enhanced",
            "PID=3d",
        ];
        let frame = asc_frame(1.0, &line, true).unwrap();
        assert_eq!(frame.parity_valid, Some(false));
        assert_eq!(frame.checksum_model, Some(LinChecksumModel::Classic));
        assert_eq!(frame.checksum_valid, Some(true));
    }
}
