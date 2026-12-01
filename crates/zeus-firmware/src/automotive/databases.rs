#![forbid(unsafe_code)]

use super::{
    A2lAxisPts, A2lCharacteristic, A2lCompuMethod, A2lDatabase, A2lMeasurement, BusDatabase,
    DiagDatabase, DiagDid, DiagRid, DiagService, MessageDef, SignalDef,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

fn parse_num_u64(s: &str) -> Option<u64> {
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

/// Parse a Vector `.dbc` CAN database into messages, signals, value tables, and comments.
pub fn parse_dbc(text: &str) -> Result<BusDatabase, String> {
    let mut messages: Vec<MessageDef> = Vec::new();
    let mut cur_msg_idx: Option<usize> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("BO_ ") {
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
            let extended = (id_raw & 0x8000_0000) != 0;
            let id = id_raw & 0x1FFF_FFFF;
            messages.push(MessageDef {
                id,
                extended,
                name,
                dlc,
                transmitter,
                signals: Vec::new(),
                comment: None,
            });
            cur_msg_idx = Some(messages.len() - 1);
        } else if let Some(rest) = line.strip_prefix("SG_ ") {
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
                } else if let Some(num) = mux.strip_prefix('m') {
                    multiplex_group = num.parse::<i32>().ok();
                }
            }
            if let Some(sig) =
                parse_dbc_signal_rhs(sig_name, is_multiplexor, multiplex_group, rhs.trim())
            {
                messages[msg_idx].signals.push(sig);
            }
        } else if let Some(rest) = line.strip_prefix("VAL_ ") {
            let tokens = split_quoted_or_ws(rest.trim_end_matches(';'));
            if tokens.len() >= 4
                && let Ok(id_raw) = tokens[0].parse::<u32>()
            {
                let id = id_raw & 0x1FFF_FFFF;
                let sig_name = &tokens[1];
                if let Some(sig) = messages
                    .iter_mut()
                    .find(|m| m.id == id)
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
        } else if let Some(rest) = line.strip_prefix("CM_ BO_ ") {
            let tokens = split_quoted_or_ws(rest.trim_end_matches(';'));
            if tokens.len() >= 2
                && let Ok(id_raw) = tokens[0].parse::<u32>()
            {
                let id = id_raw & 0x1FFF_FFFF;
                if let Some(msg) = messages.iter_mut().find(|m| m.id == id) {
                    msg.comment = Some(tokens[1].clone());
                }
            }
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
    })
}

fn extract_raw_bits(payload: &[u8], start_bit: u16, len: u16, little_endian: bool) -> Option<u64> {
    if len == 0 || len > 64 {
        return None;
    }
    if little_endian {
        let mut raw = 0u64;
        for i in 0..len {
            let bit_idx = usize::from(start_bit + i);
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

/// Decode physical signal values from a raw CAN/CAN-FD payload using a `MessageDef`.
pub fn decode_frame_signals(msg: &MessageDef, payload: &[u8]) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    let mut active_mux: Option<i32> = None;

    for sig in &msg.signals {
        if sig.is_multiplexor
            && let Some(raw) = extract_raw_bits(
                payload,
                sig.start_bit,
                sig.length_bits,
                sig.is_little_endian,
            )
        {
            active_mux = i32::try_from(raw).ok();
        }
    }

    for sig in &msg.signals {
        if let Some(group) = sig.multiplex_group
            && active_mux != Some(group)
        {
            continue;
        }
        let Some(raw) = extract_raw_bits(
            payload,
            sig.start_bit,
            sig.length_bits,
            sig.is_little_endian,
        ) else {
            continue;
        };
        let val_f64 = if sig.is_signed && sig.length_bits > 0 && sig.length_bits <= 64 {
            let shift = 64 - sig.length_bits;
            let signed = ((raw << shift) as i64) >> shift;
            (signed as f64) * sig.scale + sig.offset
        } else {
            (raw as f64) * sig.scale + sig.offset
        };
        out.insert(sig.name.clone(), val_f64);
    }
    out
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

/// Parse ASAM `.odx` / `.odx-d` XML diagnostic description.
pub fn parse_odx_xml(text: &str) -> Result<DiagDatabase, String> {
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid ODX XML: {e}"))?;
    let mut db = DiagDatabase {
        source_format: "ODX".into(),
        ..Default::default()
    };
    let mut sec_levels = BTreeSet::new();
    let mut seen_dids = BTreeSet::new();
    let mut seen_rids = BTreeSet::new();

    for svc in doc
        .descendants()
        .filter(|n| n.tag_name().name() == "DIAG-SERVICE")
    {
        let short_name = child_text(svc, "SHORT-NAME")
            .unwrap_or("Service")
            .to_owned();
        let semantic = svc.attribute("SEMANTIC").map(str::to_owned);
        let mut sid: Option<u8> = None;
        let mut did: Option<u16> = None;
        let mut rid: Option<u16> = None;

        for cc in svc
            .descendants()
            .filter(|n| n.tag_name().name() == "CODED-CONST" || n.tag_name().name() == "PARAM")
        {
            let p_name = child_text(cc, "SHORT-NAME").unwrap_or("");
            let p_sem = cc.attribute("SEMANTIC").unwrap_or("");
            let val_opt = child_text(cc, "CODED-VALUE").and_then(parse_num_u64);
            if let Some(v) = val_opt {
                if (p_sem.eq_ignore_ascii_case("SERVICE-ID")
                    || p_name.eq_ignore_ascii_case("SID_RQ")
                    || p_name.eq_ignore_ascii_case("SID"))
                    || (p_sem.eq_ignore_ascii_case("ID") && sid.is_none() && v <= 0xFF)
                {
                    sid = Some(v as u8);
                } else if (p_sem.contains("DATA-ID")
                    || p_name.contains("DID")
                    || p_name.contains("Identifier"))
                    && v <= 0xFFFF
                {
                    did = Some(v as u16);
                } else if (p_sem.contains("ROUTINE") || p_name.contains("RID")) && v <= 0xFFFF {
                    rid = Some(v as u16);
                } else if sid == Some(0x27) && p_name.to_ascii_lowercase().contains("level") {
                    sec_levels.insert(v as u8);
                }
            }
        }
        if let Some(d) = did
            && seen_dids.insert(d)
        {
            db.dids.push(DiagDid {
                did: d,
                name: short_name.clone(),
                bit_length: None,
            });
        }
        if let Some(r) = rid
            && seen_rids.insert(r)
        {
            db.rids.push(DiagRid {
                rid: r,
                name: short_name.clone(),
            });
        }
        db.services.push(DiagService {
            short_name,
            sid,
            semantic,
        });
    }

    // Also inspect DATA-OBJECT-PROP / DID elements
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
            && seen_dids.insert(did_val)
        {
            let name = child_text(node, "SHORT-NAME")
                .or_else(|| child_text(node, "LONG-NAME"))
                .unwrap_or("DID")
                .to_owned();
            let bit_length = child_text(node, "BIT-LENGTH").and_then(|s| s.parse::<u32>().ok());
            db.dids.push(DiagDid {
                did: did_val,
                name,
                bit_length,
            });
        }
    }

    db.security_levels = sec_levels.into_iter().collect();
    if db.services.is_empty() && db.dids.is_empty() && db.rids.is_empty() {
        return Err("No diagnostic services or DIDs found in ODX XML.".into());
    }
    Ok(db)
}

/// Parse Vector CANdelaStudio `.cdd` XML diagnostic database.
pub fn parse_cdd_xml(text: &str) -> Result<DiagDatabase, String> {
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("Invalid CDD XML: {e}"))?;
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
            db.dids.push(DiagDid {
                did: did_val,
                name,
                bit_length: None,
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

/// Pure-Rust `.pdx` (ZIP-packaged ODX archive) parser using local file headers + `flate2` DEFLATE.
pub fn parse_pdx_zip(bytes: &[u8]) -> Result<DiagDatabase, String> {
    let mut merged = DiagDatabase {
        source_format: "PDX".into(),
        ..Default::default()
    };
    let mut offset = 0usize;
    let mut entries = 0usize;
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
            if let Ok(xml) = std::str::from_utf8(&xml_bytes)
                && let Ok(part) = parse_odx_xml(xml)
            {
                entries += 1;
                merged.services.extend(part.services);
                merged.dids.extend(part.dids);
                merged.rids.extend(part.rids);
                for lvl in part.security_levels {
                    if !merged.security_levels.contains(&lvl) {
                        merged.security_levels.push(lvl);
                    }
                }
            }
        }
        offset = data_end;
    }
    if entries == 0 {
        return Err("No valid ODX XML entries found inside PDX archive.".into());
    }
    Ok(merged)
}

/// Parse ASAM ASAP2 `.a2l` calibration database (`CHARACTERISTIC`, `AXIS_PTS`, `MEASUREMENT`, `COMPU_METHOD`).
pub fn parse_a2l(text: &str) -> Result<A2lDatabase, String> {
    let mut db = A2lDatabase::default();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.starts_with("/begin PROJECT ") {
            let parts = split_quoted_or_ws(line);
            if let Some(name) = parts.get(2) {
                db.project_name = name.clone();
            }
        } else if line.starts_with("/begin CHARACTERISTIC") {
            let mut block = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim();
                block.push(l);
                if l.contains("/end CHARACTERISTIC") {
                    break;
                }
                i += 1;
            }
            let joined = block.join(" ");
            let toks = split_quoted_or_ws(&joined);
            // /begin CHARACTERISTIC <name> "<desc>" <type> <addr> <record_layout> <maxdiff> <compu> <lower> <upper>
            if toks.len() >= 11
                && let Some(addr) = parse_num_u64(&toks[5])
            {
                let mut axis_refs = Vec::new();
                for w in toks.windows(2) {
                    if w[0] == "AXIS_PTS_REF" {
                        axis_refs.push(w[1].clone());
                    }
                }
                db.characteristics.push(A2lCharacteristic {
                    name: toks[2].clone(),
                    description: toks[3].clone(),
                    kind: toks[4].clone(),
                    address: addr,
                    record_layout: toks[6].clone(),
                    compu_method: toks[8].clone(),
                    lower_limit: toks[9].parse::<f64>().unwrap_or(0.0),
                    upper_limit: toks[10].parse::<f64>().unwrap_or(0.0),
                    axis_refs,
                });
            }
        } else if line.starts_with("/begin AXIS_PTS") {
            let mut block = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim();
                block.push(l);
                if l.contains("/end AXIS_PTS") {
                    break;
                }
                i += 1;
            }
            let toks = split_quoted_or_ws(&block.join(" "));
            if toks.len() >= 9
                && let Some(addr) = parse_num_u64(&toks[4])
            {
                db.axis_pts.push(A2lAxisPts {
                    name: toks[2].clone(),
                    address: addr,
                    max_pts: toks[8].parse::<u32>().unwrap_or(0),
                    compu_method: toks[7].clone(),
                });
            }
        } else if line.starts_with("/begin MEASUREMENT") {
            let mut block = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim();
                block.push(l);
                if l.contains("/end MEASUREMENT") {
                    break;
                }
                i += 1;
            }
            let toks = split_quoted_or_ws(&block.join(" "));
            if toks.len() >= 6 {
                let addr = toks
                    .iter()
                    .position(|t| t == "ECU_ADDRESS")
                    .and_then(|pos| toks.get(pos + 1))
                    .and_then(|s| parse_num_u64(s))
                    .unwrap_or(0);
                db.measurements.push(A2lMeasurement {
                    name: toks[2].clone(),
                    datatype: toks[4].clone(),
                    address: addr,
                    compu_method: toks[5].clone(),
                });
            }
        } else if line.starts_with("/begin COMPU_METHOD") {
            let mut block = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim();
                block.push(l);
                if l.contains("/end COMPU_METHOD") {
                    break;
                }
                i += 1;
            }
            let toks = split_quoted_or_ws(&block.join(" "));
            if toks.len() >= 6 {
                let coeffs = toks
                    .iter()
                    .position(|t| t == "COEFFS")
                    .and_then(|p| toks.get(p + 1..p + 7))
                    .map(|slice| {
                        [
                            slice[0].parse::<f64>().unwrap_or(0.0),
                            slice[1].parse::<f64>().unwrap_or(1.0),
                            slice[2].parse::<f64>().unwrap_or(0.0),
                            slice[3].parse::<f64>().unwrap_or(0.0),
                            slice[4].parse::<f64>().unwrap_or(0.0),
                            slice[5].parse::<f64>().unwrap_or(1.0),
                        ]
                    });
                db.compu_methods.push(A2lCompuMethod {
                    name: toks[2].clone(),
                    unit: toks[5].clone(),
                    coeffs,
                    vtab: BTreeMap::new(),
                });
            }
        }
        i += 1;
    }
    if db.characteristics.is_empty() && db.axis_pts.is_empty() && db.measurements.is_empty() {
        return Err("No A2L CHARACTERISTIC, AXIS_PTS, or MEASUREMENT records found.".into());
    }
    Ok(db)
}

/// Synthesize a valid ASAM ASAP2 `.a2l` skeleton from discovered calibration maps.
pub fn synthesize_a2l(
    project_name: &str,
    entries: &[(String, u64, String, usize, usize)],
) -> String {
    let mut out = format!(
        "ASAP2_VERSION 1 71\n/begin PROJECT {project_name} \"Hand-of-Zeus Auto-Synthesized A2L\"\n  /begin MODULE ECU \"\"\n"
    );
    out.push_str(
        "    /begin COMPU_METHOD CM_RAW \"Raw scaling\" IDENTICAL \"%6.2\" \"raw\" /end COMPU_METHOD\n",
    );
    for (name, addr, kind, nx, ny) in entries {
        let a2l_kind = match kind.as_str() {
            "map_2d" | "MAP" => "MAP",
            "curve_1d" | "CURVE" => "CURVE",
            _ => "VAL_BLK",
        };
        out.push_str(&format!(
            "    /begin CHARACTERISTIC {name} \"Auto-discovered {a2l_kind} ({nx}x{ny})\" {a2l_kind} 0x{addr:08X} RL_UWORD 0 CM_RAW 0 65535\n"
        ));
        if *nx > 0 {
            out.push_str(&format!(
                "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_RAW {nx} 0 65535 /end AXIS_DESCR\n"
            ));
        }
        if *ny > 0 && a2l_kind == "MAP" {
            out.push_str(&format!(
                "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_RAW {ny} 0 65535 /end AXIS_DESCR\n"
            ));
        }
        out.push_str("    /end CHARACTERISTIC\n");
    }
    out.push_str("  /end MODULE\n/end PROJECT\n");
    out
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
}
