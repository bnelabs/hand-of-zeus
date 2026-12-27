#![forbid(unsafe_code)]

//! Protocol-to-firmware handler correlation engine (`GATT` UUIDs, `Zigbee` clusters,
//! `MQTT` topics, `CoAP` paths, `Modbus` function codes, and industrial/IoT tags).

use crate::analysis::{Analysis, ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zeus_core::arch::{Architecture, Endian};
use zeus_core::memory::AddressSpace;
use zeus_firmware::iot_proto::CaptureDissectReport;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProtocolHandlerMatch {
    pub protocol: String,
    pub indicator: String,
    pub function_name: String,
    pub function_va: String,
    pub evidence: String,
    pub confidence: f32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProtocolCorrelationReport {
    pub capture_path: String,
    pub firmware_arch: String,
    pub indicators_extracted: usize,
    pub match_count: usize,
    pub matches: Vec<ProtocolHandlerMatch>,
}

fn hex_u16_value(s: &str) -> Option<u16> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() <= 4 && !clean.is_empty() {
        u16::from_str_radix(clean, 16).ok()
    } else {
        None
    }
}

/// Extract protocol indicators (`GATT`, `Zigbee`, `MQTT`, `CoAP`, `Modbus`, `BACnet`, `S7`)
/// from a capture report and correlate them to candidate firmware handler functions.
pub fn correlate_protocol_to_firmware(
    capture: &CaptureDissectReport,
    analysis: &Analysis,
) -> ProtocolCorrelationReport {
    let mut indicators: Vec<(String, String, Option<u16>)> = Vec::new();
    let mut seen_ind = BTreeSet::new();
    let mut push_ind = |proto: &str, ind: String, val16: Option<u16>| {
        if !ind.is_empty() && seen_ind.insert((proto.to_string(), ind.clone())) {
            indicators.push((proto.to_string(), ind, val16));
        }
    };

    for uuid in &capture.ble.att_uuids {
        push_ind("BLE_GATT", uuid.clone(), hex_u16_value(uuid));
    }
    for attr in &capture.ble.gatt_attributes {
        push_ind("BLE_GATT", attr.uuid.clone(), hex_u16_value(&attr.uuid));
    }
    if capture.ble.att_packets > 0 || capture.ble.hci_packets > 0 {
        for kw in ["gatt", "bt_gatt", "ble_", "att_"] {
            push_ind("BLE_GATT", kw.into(), None);
        }
    }
    for cid in &capture.zigbee_thread.cluster_ids {
        push_ind("Zigbee", cid.clone(), hex_u16_value(cid));
    }
    if capture.zigbee_thread.sixlowpan_packets > 0 {
        for kw in ["6lowpan", "ipv6", "802154"] {
            push_ind("6LoWPAN", kw.into(), None);
        }
    }
    if capture.zigbee_thread.zigbee_aps_packets > 0 {
        for kw in ["zcl", "aps", "zigbee", "zb_"] {
            push_ind("Zigbee", kw.into(), None);
        }
    }
    for topic in &capture.iot_industrial.mqtt_topics {
        push_ind("MQTT", topic.clone(), None);
        for seg in topic.split('/') {
            let s = seg.trim();
            if s.len() >= 4 && !matches!(s, "home" | "test" | "data" | "true" | "empty") {
                push_ind("MQTT", s.to_string(), None);
            }
        }
    }
    if capture.iot_industrial.mqtt_packets > 0 {
        for kw in ["mqtt", "cmnd/", "tele/", "stat/", "MqttPublish", "publish"] {
            push_ind("MQTT", kw.into(), None);
        }
    }
    for path in &capture.iot_industrial.coap_paths {
        push_ind("CoAP", path.clone(), None);
        for seg in path.split('/') {
            if seg.len() >= 4 {
                push_ind("CoAP", seg.to_string(), None);
            }
        }
    }
    if capture.iot_industrial.coap_packets > 0 {
        for kw in ["coap", ".well-known", "cbor"] {
            push_ind("CoAP", kw.into(), None);
        }
    }
    for &fc in &capture.iot_industrial.modbus_function_codes {
        push_ind("Modbus", format!("fc=0x{fc:02x}"), Some(u16::from(fc)));
    }
    if capture.iot_industrial.modbus_packets > 0 {
        for kw in ["modbus", "mb_tcp", "coil", "holding"] {
            push_ind("Modbus", kw.into(), None);
        }
    }
    if capture.iot_industrial.bacnet_packets > 0 {
        push_ind("BACnet", "bacnet".into(), None);
    }
    if capture.iot_industrial.s7comm_packets > 0 {
        push_ind("S7comm", "s7comm".into(), None);
    }

    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut matches: Vec<ProtocolHandlerMatch> = Vec::new();
    let mut dedup: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut add_match =
        |proto: &str, ind: &str, fn_name: String, fn_va: u64, evidence: String, conf: f32| {
            let va_hex = format!("0x{fn_va:x}");
            if dedup.insert((proto.into(), ind.into(), va_hex.clone())) {
                matches.push(ProtocolHandlerMatch {
                    protocol: proto.into(),
                    indicator: ind.into(),
                    function_name: fn_name,
                    function_va: va_hex,
                    evidence,
                    confidence: conf,
                });
            }
        };

    // Helper to query incoming Data references by target VA via Analysis
    let data_callers = |va: u64| -> Vec<u64> {
        let mut out = Vec::new();
        if let Ok(refs) = analysis.query_references(true, va..=va) {
            for r in refs.iter() {
                if r.kind == ReferenceKind::Data {
                    out.push(r.from);
                }
            }
        }
        out
    };

    let func_for_va = |va: u64| -> Option<(String, u64)> {
        analysis.function(va).map(|f| (f.name.clone(), f.start))
    };

    let sym_candidates: Vec<(String, u64)> = analysis
        .functions
        .iter()
        .filter(|f| !f.name.starts_with("sub_"))
        .map(|f| (f.name.clone(), f.start))
        .chain(
            analysis
                .layout
                .symbols
                .iter()
                .filter_map(|s| s.address.map(|a| (s.name.clone(), a))),
        )
        .collect();

    // Pre-collect matched string & constant VAs so a single fast ISA xref pass resolves
    // Xtensa l32r, RISC-V lui/auipc+addi, and ARM/Thumb ldr/adr literal-pool callers.
    struct StringHit<'a> {
        proto: &'a str,
        ind: &'a str,
        address: u64,
        text: &'a str,
    }
    struct ConstHit<'a> {
        proto: &'a str,
        ind: &'a str,
        val: u16,
        va: u64,
        sec_name: &'a str,
    }

    let mut target_vas: BTreeSet<u64> = BTreeSet::new();
    let mut string_hits: Vec<StringHit<'_>> = Vec::new();
    let mut const_hits: Vec<ConstHit<'_>> = Vec::new();

    for (proto, ind, opt_u16) in &indicators {
        let ind_low = ind.to_ascii_lowercase();

        // 1. Direct symbol / function name correlation
        for (sname, sva) in &sym_candidates {
            if ind_low.len() >= 3 && sname.to_ascii_lowercase().contains(&ind_low) {
                let (fname, fva) = func_for_va(*sva).unwrap_or_else(|| (sname.clone(), *sva));
                add_match(
                    proto,
                    ind,
                    fname,
                    fva,
                    format!("Symbol/function '{sname}' matches indicator '{ind}'"),
                    0.95,
                );
            }
        }

        // 2. Collect firmware string table hits
        if ind_low.len() >= 4 {
            for st in &analysis.strings {
                if st.text.to_ascii_lowercase().contains(&ind_low) {
                    target_vas.insert(st.address);
                    string_hits.push(StringHit {
                        proto,
                        ind,
                        address: st.address,
                        text: &st.text,
                    });
                }
            }
        }

        // 3. Collect 16-bit GATT Service/Char UUID or Zigbee Cluster ID constants (>= 0x1800)
        if let Some(val) = opt_u16
            && *val >= 0x1800
        {
            let target_bytes = match analysis.layout.endian {
                Endian::Little => val.to_le_bytes(),
                Endian::Big => val.to_be_bytes(),
            };
            for sec in &analysis.layout.sections {
                if sec.executable && !sec.name.contains("rodata") {
                    continue;
                }
                if let Some(sec_data) = section_slice_data(
                    &analysis.bytes,
                    &analysis.layout,
                    &space,
                    sec,
                    2 * 1024 * 1024,
                ) {
                    for (off, w) in sec_data.windows(2).enumerate() {
                        if w == target_bytes && (off % 2 == 0) {
                            let va = sec.address + off as u64;
                            target_vas.insert(va);
                            const_hits.push(ConstHit {
                                proto,
                                ind,
                                val: *val,
                                va,
                                sec_name: &sec.name,
                            });
                        }
                    }
                }
            }
        }
    }

    let isa_xrefs = resolve_isa_xrefs(analysis, &space, &target_vas);

    let mut fallback_matches = 0usize;
    for hit in string_hits {
        let mut callers = data_callers(hit.address);
        let mut via = "xref";
        if let Some(ix) = isa_xrefs.get(&hit.address) {
            for &(pc, kind) in ix {
                callers.push(pc);
                via = kind;
            }
        }
        let mut emitted_fn = false;
        for &caller in callers.iter().take(6) {
            if let Some((fname, fva)) = func_for_va(caller) {
                emitted_fn = true;
                add_match(
                    hit.proto,
                    hit.ind,
                    fname,
                    fva,
                    format!(
                        "String '{}' @ 0x{:x} ({via} @ 0x{:x})",
                        hit.text.chars().take(48).collect::<String>(),
                        hit.address,
                        caller
                    ),
                    0.85,
                );
            }
        }
        if !emitted_fn && fallback_matches < 256 {
            fallback_matches += 1;
            add_match(
                hit.proto,
                hit.ind,
                format!("rodata_str@0x{:x}", hit.address),
                hit.address,
                format!(
                    "Firmware string '{}'",
                    hit.text.chars().take(48).collect::<String>()
                ),
                0.60,
            );
        }
    }

    for hit in const_hits {
        let mut callers = data_callers(hit.va);
        let mut via = "xref";
        if let Some(ix) = isa_xrefs.get(&hit.va) {
            for &(pc, kind) in ix {
                callers.push(pc);
                via = kind;
            }
        }
        for &caller in callers.iter().take(4) {
            if let Some((fname, fva)) = func_for_va(caller) {
                add_match(
                    hit.proto,
                    hit.ind,
                    fname,
                    fva,
                    format!(
                        "Constant 0x{:04x} in {} @ 0x{:x} ({via} @ 0x{:x})",
                        hit.val, hit.sec_name, hit.va, caller
                    ),
                    0.85,
                );
            }
        }
    }

    matches.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.indicator.cmp(&b.indicator))
    });
    matches.truncate(256);

    ProtocolCorrelationReport {
        capture_path: capture.capture_path.clone(),
        firmware_arch: analysis.layout.architecture.label().to_string(),
        indicators_extracted: indicators.len(),
        match_count: matches.len(),
        matches,
    }
}

fn section_slice_data<'a>(
    bytes: &'a [u8],
    layout: &zeus_core::arch::Layout,
    space: &AddressSpace,
    sec: &'a zeus_core::arch::Section,
    cap: usize,
) -> Option<std::borrow::Cow<'a, [u8]>> {
    let backed = sec.backed_size().min(cap);
    if backed == 0 {
        return None;
    }
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    let raw = sec.bytes(payload);
    if !raw.is_empty() {
        Some(std::borrow::Cow::Borrowed(&raw[..raw.len().min(cap)]))
    } else {
        space
            .read_virtual(sec.address, backed)
            .map(std::borrow::Cow::Owned)
    }
}

/// Single-pass architecture-aware reverse xref resolution from `.rodata`/constant VAs
/// back to calling code VAs across Xtensa (`l32r`), RISC-V (`lui`/`auipc+addi`),
/// and ARM/Thumb (`ldr [pc]`, `adr`, `movw+movt`), with 1-hop pointer expansion.
fn resolve_isa_xrefs(
    analysis: &Analysis,
    space: &AddressSpace,
    targets: &BTreeSet<u64>,
) -> BTreeMap<u64, Vec<(u64, &'static str)>> {
    let mut out: BTreeMap<u64, Vec<(u64, &'static str)>> = BTreeMap::new();
    if targets.is_empty() {
        return out;
    }
    let arch = analysis.layout.architecture;
    if !matches!(
        arch,
        Architecture::Xtensa
            | Architecture::RiscV32
            | Architecture::RiscV64
            | Architecture::Arm
            | Architecture::Thumb
    ) {
        return out;
    }

    let is_be = analysis.layout.endian == Endian::Big;
    let is_rv64 = arch == Architecture::RiscV64;
    let mask_va = |v: u64| -> u64 { if is_rv64 { v } else { u64::from(v as u32) } };

    // Expand 1-hop pointers from non-executable data sections back to original targets
    let mut wanted: BTreeSet<u64> = targets.clone();
    let mut ptr_to_orig: HashMap<u64, u64> = HashMap::new();
    for sec in &analysis.layout.sections {
        if sec.executable {
            continue;
        }
        let Some(data) = section_slice_data(
            &analysis.bytes,
            &analysis.layout,
            space,
            sec,
            4 * 1024 * 1024,
        ) else {
            continue;
        };
        for off in (0..data.len().saturating_sub(3)).step_by(4) {
            let word = u64::from(if is_be {
                u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
            } else {
                u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
            });
            if targets.contains(&word) {
                let ptr_va = sec.address + off as u64;
                wanted.insert(ptr_va);
                ptr_to_orig.insert(ptr_va, word);
            }
        }
    }

    let orig_of = |va: u64| -> u64 { ptr_to_orig.get(&va).copied().unwrap_or(va) };
    let mut push_hit = |orig_va: u64, pc: u64, kind: &'static str| {
        if analysis.function(pc).is_some() {
            let list = out.entry(orig_va).or_default();
            if list.len() < 6 && !list.iter().any(|&(c, _)| c == pc) {
                list.push((pc, kind));
            }
        }
    };

    match arch {
        Architecture::Xtensa | Architecture::Arm | Architecture::Thumb => {
            // Stream executable sections without retaining multi-MiB cloned code vectors
            let mut lit_to_orig: HashMap<u64, u64> = HashMap::new();
            for sec in &analysis.layout.sections {
                if !sec.executable {
                    continue;
                }
                let Some(data) = section_slice_data(
                    &analysis.bytes,
                    &analysis.layout,
                    space,
                    sec,
                    6 * 1024 * 1024,
                ) else {
                    continue;
                };
                for off in (0..data.len().saturating_sub(3)).step_by(4) {
                    let word = u64::from(if is_be {
                        u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                    } else {
                        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                    });
                    if wanted.contains(&word) {
                        lit_to_orig.insert(sec.address + off as u64, orig_of(word));
                    }
                }
            }

            if arch == Architecture::Xtensa && !lit_to_orig.is_empty() {
                for sec in &analysis.layout.sections {
                    if !sec.executable {
                        continue;
                    }
                    let Some(data) = section_slice_data(
                        &analysis.bytes,
                        &analysis.layout,
                        space,
                        sec,
                        6 * 1024 * 1024,
                    ) else {
                        continue;
                    };
                    let base = sec.address;
                    for pos in 0..data.len().saturating_sub(2) {
                        if (data[pos] & 0x0F) == 0x01 {
                            let imm16 = u16::from_le_bytes([data[pos + 1], data[pos + 2]]);
                            let pc = base + pos as u64;
                            let lit_va = ((pc + 3) & !3)
                                .wrapping_add_signed((i64::from(imm16) - 0x1_0000) << 2);
                            if let Some(&orig) = lit_to_orig.get(&lit_va) {
                                push_hit(orig, pc, "xtensa l32r");
                            }
                        }
                    }
                }
            } else if matches!(arch, Architecture::Thumb | Architecture::Arm) {
                for sec in &analysis.layout.sections {
                    if !sec.executable {
                        continue;
                    }
                    let Some(data) = section_slice_data(
                        &analysis.bytes,
                        &analysis.layout,
                        space,
                        sec,
                        6 * 1024 * 1024,
                    ) else {
                        continue;
                    };
                    let base = sec.address;
                    if arch == Architecture::Arm {
                        for off in (0..data.len().saturating_sub(3)).step_by(4) {
                            let w = u32::from_le_bytes([
                                data[off],
                                data[off + 1],
                                data[off + 2],
                                data[off + 3],
                            ]);
                            if (w & 0x0F7F_0000) == 0x051F_0000 {
                                let pc = base + off as u64;
                                let imm = u64::from(w & 0x0FFF);
                                let lit_va = if (w & 0x0080_0000) != 0 {
                                    pc + 8 + imm
                                } else {
                                    (pc + 8).wrapping_sub(imm)
                                };
                                if let Some(&orig) = lit_to_orig.get(&lit_va) {
                                    push_hit(orig, pc, "arm ldr");
                                }
                            }
                        }
                    } else {
                        for off in (0..data.len().saturating_sub(1)).step_by(2) {
                            let hw = u16::from_le_bytes([data[off], data[off + 1]]);
                            let pc = base + off as u64;
                            if (hw & 0xF800) == 0x4800 {
                                let lit_va = ((pc + 4) & !3) + u64::from(hw & 0xFF) * 4;
                                if let Some(&orig) = lit_to_orig.get(&lit_va) {
                                    push_hit(orig, pc, "thumb ldr");
                                }
                            } else if (hw & 0xF800) == 0xA000 {
                                let tgt = ((pc + 4) & !3) + u64::from(hw & 0xFF) * 4;
                                if wanted.contains(&tgt) {
                                    push_hit(orig_of(tgt), pc, "thumb adr");
                                }
                            } else if (hw & 0xFF7F) == 0xF85F && off + 3 < data.len() {
                                let hw2 = u16::from_le_bytes([data[off + 2], data[off + 3]]);
                                let imm12 = u64::from(hw2 & 0x0FFF);
                                let align_pc = (pc + 4) & !3;
                                let lit_va = if (hw & 0x0080) != 0 {
                                    align_pc + imm12
                                } else {
                                    align_pc.wrapping_sub(imm12)
                                };
                                if let Some(&orig) = lit_to_orig.get(&lit_va) {
                                    push_hit(orig, pc, "thumb ldr.w");
                                }
                            } else if (hw & 0xFBF0) == 0xF240 && off + 3 < data.len() {
                                // Thumb-2 movw + movt pair
                                let hw2 = u16::from_le_bytes([data[off + 2], data[off + 3]]);
                                let rd = (hw2 >> 8) & 0x0F;
                                let lo16 = (((u32::from(hw) & 0x0F) << 12)
                                    | (((u32::from(hw) >> 10) & 1) << 11)
                                    | (((u32::from(hw2) >> 12) & 7) << 8)
                                    | (u32::from(hw2) & 0xFF))
                                    as u64;
                                for q in ((off + 4)..data.len().saturating_sub(3).min(off + 24))
                                    .step_by(2)
                                {
                                    let mh1 = u16::from_le_bytes([data[q], data[q + 1]]);
                                    if (mh1 & 0xFBF0) == 0xF2C0 {
                                        let mh2 = u16::from_le_bytes([data[q + 2], data[q + 3]]);
                                        if ((mh2 >> 8) & 0x0F) == rd {
                                            let hi16 = (((u32::from(mh1) & 0x0F) << 12)
                                                | (((u32::from(mh1) >> 10) & 1) << 11)
                                                | (((u32::from(mh2) >> 12) & 7) << 8)
                                                | (u32::from(mh2) & 0xFF))
                                                as u64;
                                            let combined = (hi16 << 16) | lo16;
                                            if wanted.contains(&combined) {
                                                push_hit(orig_of(combined), pc, "thumb movw+movt");
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            let hi_pages: HashSet<u32> = wanted
                .iter()
                .map(|&va| (va.wrapping_add(0x800) & !0xFFF) as u32)
                .collect();
            for sec in &analysis.layout.sections {
                if !sec.executable {
                    continue;
                }
                let Some(data) = section_slice_data(
                    &analysis.bytes,
                    &analysis.layout,
                    space,
                    sec,
                    6 * 1024 * 1024,
                ) else {
                    continue;
                };
                for pos in (0..data.len().saturating_sub(3)).step_by(2) {
                    let w = u32::from_le_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]);
                    let op = w & 0x7F;
                    let pc = sec.address + pos as u64;
                    let (rd, base, kind) = if op == 0x37 && hi_pages.contains(&(w & 0xFFFF_F000)) {
                        let rd = (w >> 7) & 0x1F;
                        let base = mask_va(i64::from((w & 0xFFFF_F000) as i32) as u64);
                        (rd, base, "riscv lui+addi")
                    } else if op == 0x17 {
                        let rd = (w >> 7) & 0x1F;
                        let off_hi = i64::from((w & 0xFFFF_F000) as i32);
                        let base = mask_va(pc.wrapping_add_signed(off_hi));
                        if wanted
                            .range(base.saturating_sub(0x800)..=base.saturating_add(0x7FF))
                            .next()
                            .is_none()
                        {
                            continue;
                        }
                        (rd, base, "riscv auipc+addi")
                    } else {
                        continue;
                    };

                    for q in ((pos + 4)..data.len().saturating_sub(3).min(pos + 36)).step_by(2) {
                        let w2 =
                            u32::from_le_bytes([data[q], data[q + 1], data[q + 2], data[q + 3]]);
                        let op2 = w2 & 0x7F;
                        if ((op2 == 0x13 && ((w2 >> 12) & 7) == 0) || op2 == 0x03)
                            && ((w2 >> 15) & 0x1F) == rd
                        {
                            let simm12 = i64::from((w2 as i32) >> 20);
                            let eff = mask_va(base.wrapping_add_signed(simm12));
                            if wanted.contains(&eff) {
                                push_hit(orig_of(eff), pc, kind);
                                break;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Layout, Section, Symbol, SymbolKind};

    #[test]
    fn correlates_mqtt_topic_and_gatt_uuid_to_firmware_symbols_and_strings() {
        let mut bytes = vec![0xC3u8; 0x3000];
        let topic = b"tele/sensor/STATE\0";
        bytes[0x1000..0x1000 + topic.len()].copy_from_slice(topic);
        bytes[0x1100..0x1102].copy_from_slice(&0x180Fu16.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: 0x10000,
            offset: 0,
            size: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: Some(Arc::from(&bytes[0..0x1000])),
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x11000,
            offset: 0x1000,
            size: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: Some(Arc::from(&bytes[0x1000..0x2000])),
        });
        layout.symbols.push(Symbol {
            name: "MqttPublishTelemetry".into(),
            address: Some(0x10100),
            size: 0,
            kind: SymbolKind::Function,
        });
        layout.symbols.push(Symbol {
            name: "bt_gatt_battery_service".into(),
            address: Some(0x10200),
            size: 0,
            kind: SymbolKind::Function,
        });
        let analysis = Analysis::with_layout(bytes.into(), layout, &mut |_| {});

        let mut cap = CaptureDissectReport::default();
        cap.ble.att_packets = 2;
        cap.ble.att_uuids = vec!["0x180f".into()];
        cap.iot_industrial.mqtt_packets = 2;
        cap.iot_industrial.mqtt_topics = vec!["tele/sensor/STATE".into()];

        let rep = correlate_protocol_to_firmware(&cap, &analysis);
        assert!(rep.match_count >= 2);
        assert!(
            rep.matches
                .iter()
                .any(|m| m.function_name == "MqttPublishTelemetry")
        );
        assert!(
            rep.matches
                .iter()
                .any(|m| m.function_name == "bt_gatt_battery_service")
        );
    }

    #[test]
    fn correlates_stripped_xtensa_riscv_and_thumb_via_isa_xrefs() {
        // 1. Stripped Xtensa l32r -> literal pool -> .rodata MQTT topic
        let mut xt = vec![0u8; 0x3000];
        let xt_fn_va = 0x400d_0010u64;
        let xt_str_va = 0x3f40_0100u64;
        xt[0x1008..0x100c].copy_from_slice(&(xt_str_va as u32).to_le_bytes());
        // Entry at 0x400d_0010, then l32r a3, [0x400d_0008] at 0x400d_0013:
        // pc = 0x400d_0013 -> ((pc+3)&!3) = 0x400d_0014 -> offset = -12 -> (-3 << 2) -> imm16 = 0xfffd
        xt[0x1010..0x1013].copy_from_slice(&[0x36, 0x11, 0x00]); // entry a1, 16
        xt[0x1013..0x1016].copy_from_slice(&[0x31, 0xfd, 0xff]); // l32r a3, 0x400d0008
        xt[0x1016..0x1018].copy_from_slice(&[0x1d, 0xf0]); // retw.n
        let topic = b"cmnd/sensor/POWER\0";
        xt[0x2100..0x2100 + topic.len()].copy_from_slice(topic);

        let mut xt_layout = Layout::new("ESP32", Architecture::Xtensa, Endian::Little, 32);
        xt_layout.slice = 0..xt.len();
        xt_layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: 0x400d_0000,
            offset: 0x1000,
            size: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        xt_layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x3f40_0000,
            offset: 0x2000,
            size: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        xt_layout.entry = Some(xt_fn_va);
        let xt_an = Analysis::with_layout(xt.into(), xt_layout, &mut |_| {});
        let mut cap = CaptureDissectReport::default();
        cap.iot_industrial.mqtt_packets = 1;
        cap.iot_industrial.mqtt_topics = vec!["cmnd/sensor/POWER".into()];
        let xt_rep = correlate_protocol_to_firmware(&cap, &xt_an);
        assert!(
            xt_rep
                .matches
                .iter()
                .any(|m| m.confidence >= 0.85 && !m.function_name.starts_with("rodata_str@")),
            "{:?}",
            xt_rep.matches
        );

        // 2. Stripped RISC-V32 lui+addi -> .rodata MQTT topic
        let mut rv = vec![0u8; 0x3000];
        let rv_fn_va = 0x4200_0000u64;
        let rv_str_va = 0x3c10_0080u64;
        // addi sp, sp, -16 (0xff01_0113), lui a0, 0x3c100 (0x3c10_0537), addi a0, a0, 0x80 (0x0805_0513), ret (0x0000_8067)
        rv[0x1000..0x1004].copy_from_slice(&0xff01_0113u32.to_le_bytes());
        rv[0x1004..0x1008]
            .copy_from_slice(&((rv_str_va as u32 & 0xFFFF_F000) | (10 << 7) | 0x37).to_le_bytes());
        rv[0x1008..0x100c]
            .copy_from_slice(&((0x80u32 << 20) | (10 << 15) | (10 << 7) | 0x13).to_le_bytes());
        rv[0x100c..0x1010].copy_from_slice(&0x0000_8067u32.to_le_bytes());
        rv[0x2080..0x2080 + topic.len()].copy_from_slice(topic);
        let mut rv_layout = Layout::new("ESP32C3", Architecture::RiscV32, Endian::Little, 32);
        rv_layout.slice = 0..rv.len();
        rv_layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: rv_fn_va,
            offset: 0x1000,
            size: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        rv_layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x3c10_0000,
            offset: 0x2000,
            size: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        rv_layout.entry = Some(rv_fn_va);
        let rv_an = Analysis::with_layout(rv.into(), rv_layout, &mut |_| {});
        let rv_rep = correlate_protocol_to_firmware(&cap, &rv_an);
        assert!(
            rv_rep
                .matches
                .iter()
                .any(|m| m.confidence >= 0.85 && !m.function_name.starts_with("rodata_str@")),
            "{:?}",
            rv_rep.matches
        );

        // 3. Stripped ARM Thumb ldr [pc, #4] -> literal pool -> .rodata 6lowpan string
        let mut th = vec![0u8; 0x3000];
        let th_fn_va = 0x0800_0000u64;
        th[0x1000..0x1002].copy_from_slice(&0xb510u16.to_le_bytes()); // push {r4, lr}
        th[0x1002..0x1004].copy_from_slice(&0x4801u16.to_le_bytes()); // ldr r0, [pc, #4] -> (0x0800_0006 & !3)+4 = 0x0800_0008
        th[0x1004..0x1006].copy_from_slice(&0xbd10u16.to_le_bytes()); // pop {r4, pc}
        th[0x1008..0x100c].copy_from_slice(&0x0800_2040u32.to_le_bytes());
        let lwp = b"6lowpan_rx_frame\0";
        th[0x2040..0x2040 + lwp.len()].copy_from_slice(lwp);
        let mut th_layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        th_layout.slice = 0..th.len();
        th_layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: th_fn_va,
            offset: 0x1000,
            size: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        th_layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x0800_2000,
            offset: 0x2000,
            size: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        th_layout.entry = Some(th_fn_va);
        let th_an = Analysis::with_layout(th.into(), th_layout, &mut |_| {});
        let mut th_cap = CaptureDissectReport::default();
        th_cap.zigbee_thread.sixlowpan_packets = 2;
        let th_rep = correlate_protocol_to_firmware(&th_cap, &th_an);
        assert!(
            th_rep
                .matches
                .iter()
                .any(|m| m.confidence >= 0.85 && !m.function_name.starts_with("rodata_str@")),
            "{:?}",
            th_rep.matches
        );
    }
}
