#![forbid(unsafe_code)]

use super::flexray::{FlexRayChannel, FlexRayFrame};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FibexCluster {
    pub id: String,
    pub short_name: String,
    pub protocol: String,
    pub static_slots: Option<u16>,
    pub cycle_count: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FibexSignalDef {
    pub name: String,
    pub start_bit: u16,
    pub length_bits: u16,
    pub is_big_endian: bool,
    pub is_signed: bool,
    pub scale: f64,
    pub offset: f64,
    pub unit: String,
    pub values: BTreeMap<i64, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FibexPduDef {
    pub id: String,
    pub short_name: String,
    pub byte_length: u16,
    pub signals: Vec<FibexSignalDef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FibexTriggering {
    pub slot_id: u16,
    pub base_cycle: u8,
    pub cycle_repetition: u8,
    pub channel: FlexRayChannel,
    pub frame_name: String,
    pub byte_length: u16,
    pub pdus: Vec<(u16, FibexPduDef)>, // (byte_offset, pdu)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FibexDatabase {
    pub clusters: Vec<FibexCluster>,
    pub triggerings: Vec<FibexTriggering>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecodedFibexSignal {
    pub frame_name: String,
    pub pdu_name: String,
    pub signal_name: String,
    pub raw: u64,
    pub physical: f64,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_value: Option<String>,
}

fn child_text<'a>(node: Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn desc_text<'a>(node: Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn ref_attr<'a>(node: Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .and_then(|n| n.attribute("ID-REF"))
}

struct CodingInfo {
    bit_length: u16,
    is_signed: bool,
    scale: f64,
    offset: f64,
    unit: String,
    values: BTreeMap<i64, String>,
}

impl Default for CodingInfo {
    fn default() -> Self {
        Self {
            bit_length: 8,
            is_signed: false,
            scale: 1.0,
            offset: 0.0,
            unit: String::new(),
            values: BTreeMap::new(),
        }
    }
}

/// Pure-Rust ASAM FIBEX 3.x / 4.x XML parser via `roxmltree`.
pub fn parse_fibex(xml: &str) -> Result<FibexDatabase, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Invalid FIBEX XML: {e}"))?;
    let root = doc.root_element();

    let mut units: BTreeMap<String, String> = BTreeMap::new();
    for u in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "UNIT")
    {
        if let Some(id) = u.attribute("ID") {
            let sym = desc_text(u, "DISPLAY-NAME")
                .or_else(|| desc_text(u, "SHORT-NAME"))
                .unwrap_or("");
            units.insert(id.to_owned(), sym.to_owned());
        }
    }

    #[derive(Clone, Default)]
    struct CompuInfo {
        scale: f64,
        offset: f64,
        unit_ref: Option<String>,
        values: BTreeMap<i64, String>,
    }
    let mut compus: BTreeMap<String, CompuInfo> = BTreeMap::new();
    for cm in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "COMPU-METHOD")
    {
        let Some(id) = cm.attribute("ID") else {
            continue;
        };
        let mut info = CompuInfo {
            scale: 1.0,
            offset: 0.0,
            unit_ref: ref_attr(cm, "UNIT-REF").map(str::to_owned),
            values: BTreeMap::new(),
        };
        for cs in cm
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "COMPU-SCALE")
        {
            let lower = desc_text(cs, "LOWER-LIMIT").and_then(|s| s.parse::<i64>().ok());
            if let Some(vt) = desc_text(cs, "VT")
                && let Some(lo) = lower
            {
                info.values.insert(lo, vt.to_owned());
            }
            if let Some(rc) = cs
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "COMPU-RATIONAL-COEFFS")
            {
                let mut nums = Vec::new();
                if let Some(cn) = rc
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "COMPU-NUMERATOR")
                {
                    for v in cn
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "V")
                    {
                        if let Some(f) = v.text().and_then(|t| t.trim().parse::<f64>().ok()) {
                            nums.push(f);
                        }
                    }
                }
                let mut dens = Vec::new();
                if let Some(cd) = rc
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "COMPU-DENOMINATOR")
                {
                    for v in cd
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "V")
                    {
                        if let Some(f) = v.text().and_then(|t| t.trim().parse::<f64>().ok()) {
                            dens.push(f);
                        }
                    }
                }
                let denom = dens.first().copied().filter(|&d| d != 0.0).unwrap_or(1.0);
                let c0 = nums.first().copied().unwrap_or(0.0);
                let c1 = nums.get(1).copied().unwrap_or(1.0);
                info.offset = c0 / denom;
                info.scale = c1 / denom;
            }
        }
        compus.insert(id.to_owned(), info);
    }

    let mut codings: BTreeMap<String, CodingInfo> = BTreeMap::new();
    for c in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CODING")
    {
        let Some(id) = c.attribute("ID") else {
            continue;
        };
        let bit_length = desc_text(c, "BIT-LENGTH")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8);
        let is_signed = c
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "CODED-TYPE")
            .and_then(|n| {
                n.attributes()
                    .find(|a| a.name() == "BASE-DATA-TYPE")
                    .map(|a| a.value())
            })
            .is_some_and(|t| {
                let u = t.to_ascii_uppercase();
                (u.contains("SIGNED") && !u.contains("UNSIGNED"))
                    || matches!(u.as_str(), "A_INT8" | "A_INT16" | "A_INT32" | "A_INT64")
            });
        let compu = ref_attr(c, "COMPU-METHOD-REF")
            .and_then(|cid| compus.get(cid))
            .or_else(|| {
                c.descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "COMPU-METHOD")
                    .and_then(|cm| cm.attribute("ID"))
                    .and_then(|cid| compus.get(cid))
            })
            .cloned()
            .unwrap_or_else(|| CompuInfo {
                scale: 1.0,
                offset: 0.0,
                unit_ref: None,
                values: BTreeMap::new(),
            });
        let unit = compu
            .unit_ref
            .as_deref()
            .and_then(|uid| units.get(uid))
            .cloned()
            .unwrap_or_default();
        codings.insert(
            id.to_owned(),
            CodingInfo {
                bit_length,
                is_signed,
                scale: compu.scale,
                offset: compu.offset,
                unit,
                values: compu.values,
            },
        );
    }

    // Signals: ID -> (name, CodingInfo)
    let mut signals: BTreeMap<String, (String, CodingInfo)> = BTreeMap::new();
    for s in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "SIGNAL")
    {
        let Some(id) = s.attribute("ID") else {
            continue;
        };
        let name = desc_text(s, "SHORT-NAME").unwrap_or(id).to_owned();
        let coding = ref_attr(s, "CODING-REF")
            .and_then(|cid| codings.get(cid))
            .map(|ci| CodingInfo {
                bit_length: ci.bit_length,
                is_signed: ci.is_signed,
                scale: ci.scale,
                offset: ci.offset,
                unit: ci.unit.clone(),
                values: ci.values.clone(),
            })
            .unwrap_or_default();
        signals.insert(id.to_owned(), (name, coding));
    }

    let parse_sig_instance = |si: Node<'_, '_>| -> Option<FibexSignalDef> {
        let sig_ref = ref_attr(si, "SIGNAL-REF")?;
        let (sig_name, coding) = signals.get(sig_ref)?;
        let start_bit = desc_text(si, "BIT-POSITION")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let is_big_endian = desc_text(si, "IS-HIGH-LOW-BYTE-ORDER")
            .is_some_and(|s| s.eq_ignore_ascii_case("true") || s == "1");
        Some(FibexSignalDef {
            name: sig_name.clone(),
            start_bit,
            length_bits: coding.bit_length,
            is_big_endian,
            is_signed: coding.is_signed,
            scale: coding.scale,
            offset: coding.offset,
            unit: coding.unit.clone(),
            values: coding.values.clone(),
        })
    };

    // PDUs
    let mut pdus: BTreeMap<String, FibexPduDef> = BTreeMap::new();
    for pdu in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PDU")
    {
        let Some(id) = pdu.attribute("ID") else {
            continue;
        };
        let short_name = child_text(pdu, "SHORT-NAME").unwrap_or(id).to_owned();
        let byte_length = desc_text(pdu, "BYTE-LENGTH")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8);
        let mut pdu_signals = Vec::new();
        for si in pdu
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "SIGNAL-INSTANCE")
        {
            if let Some(sdef) = parse_sig_instance(si) {
                pdu_signals.push(sdef);
            }
        }
        pdus.insert(
            id.to_owned(),
            FibexPduDef {
                id: id.to_owned(),
                short_name,
                byte_length,
                signals: pdu_signals,
            },
        );
    }

    // Frames
    struct RawFrame {
        name: String,
        byte_length: u16,
        pdus: Vec<(u16, FibexPduDef)>,
    }
    let mut frames: BTreeMap<String, RawFrame> = BTreeMap::new();
    for fr in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "FRAME")
    {
        let Some(id) = fr.attribute("ID") else {
            continue;
        };
        let name = child_text(fr, "SHORT-NAME").unwrap_or(id).to_owned();
        let byte_length = desc_text(fr, "BYTE-LENGTH")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8);
        let mut frame_pdus = Vec::new();
        for pi in fr
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "PDU-INSTANCE")
        {
            if let Some(pref) = ref_attr(pi, "PDU-REF")
                && let Some(pdu) = pdus.get(pref)
            {
                let bit_pos = desc_text(pi, "BIT-POSITION")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                frame_pdus.push((bit_pos / 8, pdu.clone()));
            }
        }
        if frame_pdus.is_empty() {
            // FIBEX 2/3 sometimes puts SIGNAL-INSTANCE directly inside FRAME
            let mut direct_signals = Vec::new();
            for si in fr
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "SIGNAL-INSTANCE")
            {
                if let Some(sdef) = parse_sig_instance(si) {
                    direct_signals.push(sdef);
                }
            }
            if !direct_signals.is_empty() {
                frame_pdus.push((
                    0,
                    FibexPduDef {
                        id: format!("{id}_direct"),
                        short_name: name.clone(),
                        byte_length,
                        signals: direct_signals,
                    },
                ));
            }
        }
        frames.insert(
            id.to_owned(),
            RawFrame {
                name,
                byte_length,
                pdus: frame_pdus,
            },
        );
    }

    // Clusters
    let mut clusters = Vec::new();
    for cl in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CLUSTER")
    {
        let id = cl.attribute("ID").unwrap_or("").to_owned();
        let short_name = child_text(cl, "SHORT-NAME").unwrap_or("cluster").to_owned();
        let protocol = desc_text(cl, "PROTOCOL").unwrap_or("FlexRay").to_owned();
        let static_slots =
            desc_text(cl, "NUMBER-OF-STATIC-SLOTS").and_then(|s| s.parse::<u16>().ok());
        let cycle_count = desc_text(cl, "NUMBER-OF-CYCLES").and_then(|s| s.parse::<u8>().ok());
        clusters.push(FibexCluster {
            id,
            short_name,
            protocol,
            static_slots,
            cycle_count,
        });
    }

    // Channels -> map channel ID to FlexRayChannel
    let mut channel_map: BTreeMap<String, FlexRayChannel> = BTreeMap::new();
    for ch in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CHANNEL")
    {
        if let Some(id) = ch.attribute("ID") {
            let name = desc_text(ch, "FLEXRAY-CHANNEL-NAME")
                .or_else(|| child_text(ch, "SHORT-NAME"))
                .unwrap_or("A")
                .to_ascii_uppercase();
            let val = if name.ends_with('B') && !name.ends_with("AB") {
                FlexRayChannel::B
            } else if name.contains("AB") {
                FlexRayChannel::Ab
            } else {
                FlexRayChannel::A
            };
            channel_map.insert(id.to_owned(), val);
        }
    }

    // Frame triggerings (both nested in CHANNEL and global)
    let mut triggerings = Vec::new();
    for ch in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CHANNEL")
    {
        let ch_enum = ch
            .attribute("ID")
            .and_then(|id| channel_map.get(id).copied())
            .unwrap_or(FlexRayChannel::A);
        for ft in ch
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "FRAME-TRIGGERING")
        {
            let slot_id = desc_text(ft, "SLOT-ID")
                .or_else(|| desc_text(ft, "IDENTIFIER-VALUE"))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if slot_id == 0 {
                continue;
            }
            let base_cycle = desc_text(ft, "BASE-CYCLE")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(0);
            let cycle_repetition = desc_text(ft, "CYCLE-REPETITION")
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&r| r > 0)
                .unwrap_or(1);
            let Some(frame_ref) = ref_attr(ft, "FRAME-REF") else {
                continue;
            };
            let Some(rf) = frames.get(frame_ref) else {
                continue;
            };
            triggerings.push(FibexTriggering {
                slot_id,
                base_cycle,
                cycle_repetition,
                channel: ch_enum,
                frame_name: rf.name.clone(),
                byte_length: rf.byte_length,
                pdus: rf.pdus.clone(),
            });
        }
    }

    if clusters.is_empty() && triggerings.is_empty() {
        return Err("FIBEX XML contained no clusters or frame triggerings.".into());
    }
    Ok(FibexDatabase {
        clusters,
        triggerings,
    })
}

fn extract_signal_raw(data: &[u8], start_bit: u16, len_bits: u16, is_big_endian: bool) -> u64 {
    let len = usize::from(len_bits.min(64));
    let mut raw = 0u64;
    if is_big_endian {
        for (bit_pos, i) in (usize::from(start_bit)..).zip(0..len) {
            let byte_idx = bit_pos / 8;
            let bit_in_byte = 7 - (bit_pos % 8);
            if let Some(&b) = data.get(byte_idx) {
                let bit = u64::from((b >> bit_in_byte) & 1);
                raw |= bit << (len - 1 - i);
            }
        }
    } else {
        for i in 0..len {
            let bit_pos = usize::from(start_bit) + i;
            let byte_idx = bit_pos / 8;
            let bit_in_byte = bit_pos % 8;
            if let Some(&b) = data.get(byte_idx) {
                let bit = u64::from((b >> bit_in_byte) & 1);
                raw |= bit << i;
            }
        }
    }
    raw
}

pub fn decode_flexray_frame_signals(
    db: &FibexDatabase,
    frame: &FlexRayFrame,
) -> Vec<DecodedFibexSignal> {
    if frame.null_frame || frame.payload.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for trig in &db.triggerings {
        if trig.slot_id != frame.slot_id {
            continue;
        }
        if trig.channel != FlexRayChannel::Ab
            && frame.channel != FlexRayChannel::Ab
            && trig.channel != frame.channel
        {
            continue;
        }
        if frame.cycle < trig.base_cycle
            || !(frame.cycle - trig.base_cycle).is_multiple_of(trig.cycle_repetition.max(1))
        {
            continue;
        }
        for (pdu_byte_off, pdu) in &trig.pdus {
            let slice = frame
                .payload
                .get(usize::from(*pdu_byte_off)..)
                .unwrap_or(&[]);
            for sig in &pdu.signals {
                let raw =
                    extract_signal_raw(slice, sig.start_bit, sig.length_bits, sig.is_big_endian);
                let signed_val = if sig.is_signed && sig.length_bits > 0 && sig.length_bits < 64 {
                    let shift = 64 - sig.length_bits;
                    ((raw << shift) as i64) >> shift
                } else {
                    raw as i64
                };
                let numeric = if sig.is_signed {
                    signed_val as f64
                } else {
                    raw as f64
                };
                let physical = numeric * sig.scale + sig.offset;
                let text_value = sig.values.get(&signed_val).cloned();
                out.push(DecodedFibexSignal {
                    frame_name: trig.frame_name.clone(),
                    pdu_name: pdu.short_name.clone(),
                    signal_name: sig.name.clone(),
                    raw,
                    physical,
                    unit: sig.unit.clone(),
                    text_value,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fibex_and_decodes_flexray_signals() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<fx:FIBEX xmlns:fx="http://www.asam.net/xml/fbx" xmlns:ho="http://www.asam.net/xml/fbx/ho" xmlns:flexray="http://www.asam.net/xml/fbx/flexray">
  <fx:ELEMENTS>
    <fx:CLUSTERS>
      <fx:CLUSTER ID="cl_1">
        <ho:SHORT-NAME>ChassisFlexRay</ho:SHORT-NAME>
        <fx:PROTOCOL>FlexRay</fx:PROTOCOL>
        <flexray:NUMBER-OF-STATIC-SLOTS>40</flexray:NUMBER-OF-STATIC-SLOTS>
        <flexray:NUMBER-OF-CYCLES>64</flexray:NUMBER-OF-CYCLES>
      </fx:CLUSTER>
    </fx:CLUSTERS>
    <fx:CHANNELS>
      <fx:CHANNEL ID="ch_a">
        <ho:SHORT-NAME>Channel_A</ho:SHORT-NAME>
        <fx:FLEXRAY-CHANNEL-NAME>A</fx:FLEXRAY-CHANNEL-NAME>
        <fx:FRAME-TRIGGERINGS>
          <fx:FRAME-TRIGGERING ID="ft_1">
            <fx:TIMINGS>
              <fx:CYCLIC-TIMING>
                <fx:REPEATING-TIME-RANGE>
                  <fx:VALUE>PT0.005S</fx:VALUE>
                </fx:REPEATING-TIME-RANGE>
              </fx:CYCLIC-TIMING>
            </fx:TIMINGS>
            <fx:SLOT-ID>15</fx:SLOT-ID>
            <fx:BASE-CYCLE>1</fx:BASE-CYCLE>
            <fx:CYCLE-REPETITION>2</fx:CYCLE-REPETITION>
            <fx:FRAME-REF ID-REF="fr_1"/>
          </fx:FRAME-TRIGGERING>
        </fx:FRAME-TRIGGERINGS>
      </fx:CHANNEL>
    </fx:CHANNELS>
    <fx:FRAMES>
      <fx:FRAME ID="fr_1">
        <ho:SHORT-NAME>BrakeTorque_Fr</ho:SHORT-NAME>
        <fx:BYTE-LENGTH>8</fx:BYTE-LENGTH>
        <fx:PDU-INSTANCES>
          <fx:PDU-INSTANCE ID="pi_1">
            <fx:PDU-REF ID-REF="pdu_1"/>
            <fx:BIT-POSITION>0</fx:BIT-POSITION>
          </fx:PDU-INSTANCE>
        </fx:PDU-INSTANCES>
      </fx:FRAME>
    </fx:FRAMES>
    <fx:PDUS>
      <fx:PDU ID="pdu_1">
        <ho:SHORT-NAME>BrakeTorque_Pdu</ho:SHORT-NAME>
        <fx:BYTE-LENGTH>8</fx:BYTE-LENGTH>
        <fx:SIGNAL-INSTANCES>
          <fx:SIGNAL-INSTANCE ID="si_1">
            <fx:BIT-POSITION>0</fx:BIT-POSITION>
            <fx:IS-HIGH-LOW-BYTE-ORDER>false</fx:IS-HIGH-LOW-BYTE-ORDER>
            <fx:SIGNAL-REF ID-REF="sig_1"/>
          </fx:SIGNAL-INSTANCE>
        </fx:SIGNAL-INSTANCES>
      </fx:PDU>
    </fx:PDUS>
    <fx:SIGNALS>
      <fx:SIGNAL ID="sig_1">
        <ho:SHORT-NAME>ReqBrakeTorqueNm</ho:SHORT-NAME>
        <fx:CODING-REF ID-REF="cod_1"/>
      </fx:SIGNAL>
    </fx:SIGNALS>
  </fx:ELEMENTS>
  <fx:PROCESSING-INFORMATION>
    <fx:UNITS>
      <fx:UNIT ID="u_nm"><ho:SHORT-NAME>Nm</ho:SHORT-NAME><ho:DISPLAY-NAME>Nm</ho:DISPLAY-NAME></fx:UNIT>
    </fx:UNITS>
    <fx:CODINGS>
      <fx:CODING ID="cod_1">
        <ho:CODED-TYPE BASE-DATA-TYPE="A_UINT16"><ho:BIT-LENGTH>16</ho:BIT-LENGTH></ho:CODED-TYPE>
        <fx:COMPU-METHODS>
          <fx:COMPU-METHOD ID="cm_1">
            <fx:UNIT-REF ID-REF="u_nm"/>
            <fx:COMPU-INTERNAL-TO-PHYS>
              <fx:COMPU-SCALES>
                <fx:COMPU-SCALE>
                  <fx:COMPU-RATIONAL-COEFFS>
                    <fx:COMPU-NUMERATOR><fx:V>-100</fx:V><fx:V>0.5</fx:V></fx:COMPU-NUMERATOR>
                    <fx:COMPU-DENOMINATOR><fx:V>1</fx:V></fx:COMPU-DENOMINATOR>
                  </fx:COMPU-RATIONAL-COEFFS>
                </fx:COMPU-SCALE>
              </fx:COMPU-SCALES>
            </fx:COMPU-INTERNAL-TO-PHYS>
          </fx:COMPU-METHOD>
        </fx:COMPU-METHODS>
      </fx:CODING>
    </fx:CODINGS>
  </fx:PROCESSING-INFORMATION>
</fx:FIBEX>"#;
        let db = parse_fibex(xml).unwrap();
        assert_eq!(db.clusters[0].static_slots, Some(40));
        assert_eq!(db.triggerings.len(), 1);
        let fr = FlexRayFrame {
            timestamp_s: 0.1,
            slot_id: 15,
            cycle: 3,
            channel: FlexRayChannel::A,
            segment: super::super::flexray::FlexRaySegment::Static,
            payload_preamble: false,
            null_frame: false,
            sync_frame: false,
            startup_frame: false,
            payload_length: 8,
            header_crc: 0,
            header_crc_valid: true,
            frame_crc: None,
            frame_crc_valid: None,
            payload: vec![0x90, 0x01, 0, 0, 0, 0, 0, 0], // raw 400 -> 400*0.5 - 100 = 100.0 Nm
        };
        let decoded = decode_flexray_frame_signals(&db, &fr);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].signal_name, "ReqBrakeTorqueNm");
        assert!((decoded[0].physical - 100.0).abs() < 1e-6);
        assert_eq!(decoded[0].unit, "Nm");
    }
}
