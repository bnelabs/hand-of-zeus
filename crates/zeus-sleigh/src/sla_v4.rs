#![forbid(unsafe_code)]
//! Pure-Rust SLEIGH `.sla` v4 (`b"sla\x04"` zlib + `PackedDecode` bytecode) decoder.
//!
//! Translates compiled SLEIGH `.sla` v4 binary files into standard SLEIGH XML
//! ready for [`crate::sla_xml::parse_sla_xml`]. Element IDs and Attribute IDs follow
//! the SLEIGH v4 `SlaFormat` / `PackedDecode` wire specification.

use flate2::read::ZlibDecoder;
use std::io::Read;

const SLA_V4_MAGIC: &[u8; 4] = b"sla\x04";
const MAX_SLA_UNPACKED_BYTES: usize = 32 * 1024 * 1024;

const HEADER_MASK: u8 = 0xC0;
const ELEMENT_START: u8 = 0x40;
const ELEMENT_END: u8 = 0x80;
const ATTRIBUTE: u8 = 0xC0;
const HEADEREXTEND_MASK: u8 = 0x20;
const ELEMENTID_MASK: u8 = 0x1F;
const RAWDATA_MASK: u8 = 0x7F;
const RAWDATA_BITS: u32 = 7;

const TYPECODE_SHIFT: u8 = 4;
const LENGTHCODE_MASK: u8 = 0x0F;
const TYPECODE_BOOLEAN: u8 = 1;
const TYPECODE_SIGNED_POS: u8 = 2;
const TYPECODE_SIGNED_NEG: u8 = 3;
const TYPECODE_UNSIGNED: u8 = 4;
const TYPECODE_ADDRSPACE: u8 = 5;
const TYPECODE_SPECIALSPACE: u8 = 6;
const TYPECODE_STRING: u8 = 7;

fn element_name(id: u16) -> Option<&'static str> {
    Some(match id {
        1 => "const_real",
        2 => "varnode_tpl",
        3 => "const_spaceid",
        4 => "const_handle",
        5 => "op_tpl",
        6 => "mask_word",
        7 => "pat_block",
        8 => "print",
        9 => "pair",
        10 => "context_pat",
        11 => "null",
        12 => "operand_exp",
        13 => "operand_sym",
        14 => "operand_sym_head",
        15 => "oper",
        16 => "decision",
        17 => "opprint",
        18 => "instruct_pat",
        19 => "combine_pat",
        20 => "constructor",
        21 => "construct_tpl",
        22 => "scope",
        23 => "varnode_sym",
        24 => "varnode_sym_head",
        25 => "userop",
        26 => "userop_head",
        27 => "tokenfield",
        28 => "var",
        29 => "contextfield",
        30 => "handle_tpl",
        31 => "const_relative",
        32 => "context_op",
        33 => "sleigh",
        34 => "spaces",
        35 => "sourcefiles",
        36 => "sourcefile",
        37 => "space",
        38 => "symbol_table",
        39 => "value_sym",
        40 => "value_sym_head",
        41 => "context_sym",
        42 => "context_sym_head",
        43 => "end_sym",
        44 => "end_sym_head",
        45 => "space_other",
        46 => "space_unique",
        47 => "and_exp",
        48 => "div_exp",
        49 => "lshift_exp",
        50 => "minus_exp",
        51 => "mult_exp",
        52 => "not_exp",
        53 => "or_exp",
        54 => "plus_exp",
        55 => "rshift_exp",
        56 => "sub_exp",
        57 => "xor_exp",
        58 => "intb",
        59 => "end_exp",
        60 => "next2_exp",
        61 => "start_exp",
        62 => "epsilon_sym",
        63 => "epsilon_sym_head",
        64 => "name_sym",
        65 => "name_sym_head",
        66 => "nametab",
        67 => "next2_sym",
        68 => "next2_sym_head",
        69 => "start_sym",
        70 => "start_sym_head",
        71 => "subtable_sym",
        72 => "subtable_sym_head",
        73 => "valuemap_sym",
        74 => "valuemap_sym_head",
        75 => "valuetab",
        76 => "varlist_sym",
        77 => "varlist_sym_head",
        78 => "or_pat",
        79 => "commit",
        80 => "const_start",
        81 => "const_next",
        82 => "const_next2",
        83 => "const_curspace",
        84 => "const_curspace_size",
        85 => "const_flowref",
        86 => "const_flowref_size",
        87 => "const_flowdest",
        88 => "const_flowdest_size",
        _ => return None,
    })
}

fn attribute_name(id: u16) -> Option<&'static str> {
    Some(match id {
        2 => "val",
        3 => "id",
        4 => "space",
        5 => "s",
        6 => "off",
        7 => "code",
        8 => "mask",
        9 => "index",
        10 => "nonzero",
        11 => "piece",
        12 => "name",
        13 => "scope",
        14 => "startbit",
        15 => "size",
        16 => "table",
        17 => "ct",
        18 => "minlen",
        19 => "base",
        20 => "number",
        21 => "context",
        22 => "parent",
        23 => "subsym",
        24 => "line",
        25 => "source",
        26 => "length",
        27 => "first",
        28 => "plus",
        29 => "shift",
        30 => "endbit",
        31 => "signbit",
        32 => "endbyte",
        33 => "startbyte",
        34 => "version",
        35 => "bigendian",
        36 => "align",
        37 => "uniqbase",
        38 => "maxdelay",
        39 => "uniqmask",
        40 => "numsections",
        41 => "defaultspace",
        42 => "delay",
        43 => "wordsize",
        44 => "physical",
        45 => "scopesize",
        46 => "symbolsize",
        47 => "varnode",
        48 => "low",
        49 => "high",
        50 => "flow",
        51 => "contain",
        52 => "i",
        53 => "numct",
        54 => "section",
        55 => "labels",
        _ => return None,
    })
}

/// Returns `true` if `bytes` begins with the SLEIGH `.sla` v4 magic (`sla\x04`).
#[must_use]
pub fn is_sla_v4(bytes: &[u8]) -> bool {
    bytes.starts_with(SLA_V4_MAGIC)
}

/// Decode a SLEIGH `.sla` v4 binary stream into well-formed SLEIGH XML.
pub fn decode_sla_v4_to_xml(bytes: &[u8]) -> Result<String, String> {
    if !is_sla_v4(bytes) {
        return Err("Missing SLEIGH `.sla` v4 `sla\\x04` header.".into());
    }
    let mut dec = ZlibDecoder::new(&bytes[4..]);
    let mut raw = Vec::new();
    dec.by_ref()
        .take((MAX_SLA_UNPACKED_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("Failed decompressing .sla v4 zlib payload: {e}"))?;
    if raw.len() > MAX_SLA_UNPACKED_BYTES {
        return Err("Decompressed .sla v4 payload exceeds 32 MiB limit.".into());
    }
    decode_packed_stream_to_xml(&raw)
}

fn read_ext_id(data: &[u8], pos: &mut usize, first_byte: u8) -> Result<u16, String> {
    let mut id = u16::from(first_byte & ELEMENTID_MASK);
    if (first_byte & HEADEREXTEND_MASK) != 0 {
        let next = *data
            .get(*pos)
            .ok_or_else(|| "Truncated extended ID in .sla v4 stream.".to_string())?;
        *pos += 1;
        id = (id << RAWDATA_BITS) | u16::from(next & RAWDATA_MASK);
    }
    Ok(id)
}

fn read_packed_u64(data: &[u8], pos: &mut usize, len_code: u8) -> Result<u64, String> {
    let count = usize::from(len_code);
    let slice = data
        .get(*pos..(*pos).saturating_add(count))
        .ok_or_else(|| "Truncated integer in .sla v4 stream.".to_string())?;
    *pos += count;
    let mut v = 0u64;
    for &b in slice {
        v = (v << RAWDATA_BITS) | u64::from(b & RAWDATA_MASK);
    }
    Ok(v)
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => {}
            c => out.push(c),
        }
    }
}

fn decode_packed_stream_to_xml(raw: &[u8]) -> Result<String, String> {
    let mut pos = 0usize;
    let mut xml = String::with_capacity(raw.len().saturating_mul(2));
    // Index 0 is the implicit constant address space (`const`).
    let mut spaces = vec!["const".to_string()];
    let mut open_tag_pending_close = false;
    let mut stack: Vec<u16> = Vec::with_capacity(32);

    while pos < raw.len() {
        let b0 = raw[pos];
        pos += 1;
        match b0 & HEADER_MASK {
            ELEMENT_START => {
                if open_tag_pending_close {
                    xml.push('>');
                }
                let eid = read_ext_id(raw, &mut pos, b0)?;
                let ename = element_name(eid).unwrap_or("unknown");
                xml.push('<');
                xml.push_str(ename);
                stack.push(eid);

                let mut space_name: Option<String> = None;
                let mut space_idx: Option<usize> = None;

                while pos < raw.len() && (raw[pos] & HEADER_MASK) == ATTRIBUTE {
                    let ab = raw[pos];
                    pos += 1;
                    let aid = read_ext_id(raw, &mut pos, ab)?;
                    let aname = attribute_name(aid).unwrap_or("unknown");
                    let tb = *raw
                        .get(pos)
                        .ok_or_else(|| "Missing type byte in .sla v4 attribute.".to_string())?;
                    pos += 1;
                    let tc = tb >> TYPECODE_SHIFT;
                    let lc = tb & LENGTHCODE_MASK;

                    xml.push(' ');
                    xml.push_str(aname);
                    xml.push_str("=\"");

                    match tc {
                        TYPECODE_BOOLEAN => {
                            xml.push_str(if lc != 0 { "true" } else { "false" });
                        }
                        TYPECODE_SIGNED_POS => {
                            let val = read_packed_u64(raw, &mut pos, lc)?;
                            use std::fmt::Write;
                            let _ = write!(xml, "{val}");
                            if aid == 9 {
                                space_idx = Some(val as usize);
                            }
                        }
                        TYPECODE_SIGNED_NEG => {
                            let val = read_packed_u64(raw, &mut pos, lc)?;
                            let signed = -(val as i64);
                            use std::fmt::Write;
                            let _ = write!(xml, "{signed}");
                            if aid == 9 {
                                space_idx = Some(signed as isize as usize);
                            }
                        }
                        TYPECODE_UNSIGNED => {
                            let val = read_packed_u64(raw, &mut pos, lc)?;
                            use std::fmt::Write;
                            let _ = write!(xml, "0x{val:x}");
                        }
                        TYPECODE_ADDRSPACE => {
                            let idx = read_packed_u64(raw, &mut pos, lc)? as usize;
                            let sp = spaces.get(idx).map(String::as_str).unwrap_or("ram");
                            push_xml_escaped(&mut xml, sp);
                        }
                        TYPECODE_SPECIALSPACE => {
                            let sp = match lc {
                                0 => "stack",
                                1 => "join",
                                2 => "fspec",
                                3 => "iop",
                                4 => "spacebase",
                                _ => "other",
                            };
                            xml.push_str(sp);
                        }
                        TYPECODE_STRING => {
                            let slen = read_packed_u64(raw, &mut pos, lc)? as usize;
                            let sbytes = raw
                                .get(pos..pos.saturating_add(slen))
                                .ok_or_else(|| "Truncated string in .sla v4 stream.".to_string())?;
                            pos += slen;
                            let s = std::str::from_utf8(sbytes).unwrap_or("");
                            if aid == 12 && matches!(eid, 37 | 45 | 46) {
                                space_name = Some(s.to_string());
                            }
                            if sbytes.is_empty() {
                                // nothing to escape
                            } else if let Ok(valid) = std::str::from_utf8(sbytes) {
                                push_xml_escaped(&mut xml, valid);
                            } else {
                                let lossy = String::from_utf8_lossy(sbytes);
                                push_xml_escaped(&mut xml, &lossy);
                                if aid == 12 && matches!(eid, 37 | 45 | 46) {
                                    space_name = Some(lossy.into_owned());
                                }
                                let _ = s;
                            }
                        }
                        other => {
                            return Err(format!("Unknown .sla v4 attribute typecode {other}."));
                        }
                    }
                    xml.push('"');
                }

                if matches!(eid, 37 | 45 | 46)
                    && let (Some(idx), Some(name)) = (space_idx, space_name)
                {
                    if spaces.len() <= idx {
                        spaces.resize(idx + 1, String::new());
                    }
                    spaces[idx] = name;
                }
                open_tag_pending_close = true;
            }
            ELEMENT_END => {
                let eid = read_ext_id(raw, &mut pos, b0)?;
                let popped = stack.pop();
                if popped != Some(eid) {
                    return Err(format!(
                        "Mismatched closing element id {eid} in .sla v4 stream."
                    ));
                }
                if open_tag_pending_close {
                    xml.push_str("/>");
                    open_tag_pending_close = false;
                } else {
                    let ename = element_name(eid).unwrap_or("unknown");
                    xml.push_str("</");
                    xml.push_str(ename);
                    xml.push('>');
                }
            }
            other => {
                return Err(format!(
                    "Unexpected PackedDecode header byte 0x{other:02x} at offset {pos}."
                ));
            }
        }
    }

    if open_tag_pending_close {
        xml.push('>');
    }
    if !stack.is_empty() {
        return Err("Unclosed elements at end of .sla v4 stream.".into());
    }
    Ok(xml)
}
