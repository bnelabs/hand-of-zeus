#![forbid(unsafe_code)]

use super::{
    AutosarReport, SCAN_WINDOW, SdaReport, canonical_tricore_va, normalize_ecu_va,
    read_section_window, read_u16_endian, read_u32_endian,
};
use crate::{Analysis, analysis::ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use zeus_core::arch::Endian;
use zeus_firmware::automotive::BusCapture;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NvMBlockEntry {
    pub table_va: u64,
    pub block_id: u16,
    pub ram_block_va: Option<u64>,
    pub rom_default_va: Option<u64>,
    pub block_length: u16,
    pub crc_type: String,
    pub block_management: String,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DemDtcEntry {
    pub table_va: u64,
    pub event_id: u16,
    pub dtc_code: u32,
    pub dtc_text: String,
    pub debounce_fail_threshold: Option<i16>,
    pub debounce_pass_threshold: Option<i16>,
    pub severity: Option<u8>,
    pub linked_sid_19_handler: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DtcCorrelation {
    pub timestamp_s: f64,
    pub subfunction: u8,
    pub dtc_code: u32,
    pub dtc_text: String,
    pub status: u8,
    pub event_id: Option<u16>,
    pub descriptor_table_va: Option<u64>,
    pub linked_sid_19_handler: Option<u64>,
}

fn dtc_text(code: u32) -> String {
    let class = ['P', 'C', 'B', 'U'][(code >> 22) as usize & 3];
    format!("{class}{:04X}-{:02X}", (code >> 8) & 0x3fff, code & 0xff)
}

fn data_pointer(
    analysis: &Analysis,
    pointer: u32,
    length: u16,
    writable: bool,
) -> Option<Option<u64>> {
    if pointer == 0 {
        return Some(None);
    }
    let va = normalize_ecu_va(analysis, u64::from(pointer));
    let end = va.checked_add(u64::from(length) - 1)?;
    let section = analysis.layout.section(va)?;
    if !section.contains(end)
        || section.writable != writable
        || (!writable
            && (!section.contains_file_address(end)
                || analysis
                    .function(va)
                    .is_some_and(|function| function.start == va && section.executable)))
    {
        return None;
    }
    Some(Some(canonical_tricore_va(analysis, va)))
}

#[derive(Clone, Copy)]
struct NvMLayout {
    id: usize,
    len: usize,
    ram: usize,
    rom: usize,
    flags: usize,
    padding: usize,
    stride: usize,
}

const NVM_LAYOUTS: [NvMLayout; 4] = [
    NvMLayout {
        id: 0,
        len: 2,
        ram: 4,
        rom: 8,
        flags: 12,
        padding: 14,
        stride: 16,
    },
    NvMLayout {
        id: 8,
        len: 10,
        ram: 0,
        rom: 4,
        flags: 12,
        padding: 14,
        stride: 16,
    },
    NvMLayout {
        id: 0,
        len: 2,
        ram: 8,
        rom: 12,
        flags: 4,
        padding: 6,
        stride: 16,
    },
    NvMLayout {
        id: 0,
        len: 2,
        ram: 4,
        rom: 8,
        flags: 12,
        padding: 14,
        stride: 14,
    },
];

fn nvm_entry(
    analysis: &Analysis,
    table_va: u64,
    row: &[u8],
    layout: NvMLayout,
) -> Option<NvMBlockEntry> {
    let endian = analysis.layout.endian;
    if layout.stride == 16 && row.get(layout.padding..layout.padding + 2)? != [0, 0] {
        return None;
    }
    let block_id = read_u16_endian(row, layout.id, endian)?;
    let block_length = read_u16_endian(row, layout.len, endian)?;
    if !(1..u16::MAX).contains(&block_id) || !(1..=4096).contains(&block_length) {
        return None;
    }
    let crc = ["none", "crc8", "crc16", "crc32"].get(usize::from(row[layout.flags]))?;
    let management = ["native", "redundant", "dataset"].get(usize::from(row[layout.flags + 1]))?;
    let ram = read_u32_endian(row, layout.ram, endian)?;
    let rom = read_u32_endian(row, layout.rom, endian)?;
    if ram == 0 && rom == 0 {
        return None;
    }
    let ram_block_va = data_pointer(analysis, ram, block_length, true)?;
    let rom_default_va = data_pointer(analysis, rom, block_length, false)?;
    Some(NvMBlockEntry {
        table_va,
        block_id,
        ram_block_va,
        rom_default_va,
        block_length,
        crc_type: (*crc).into(),
        block_management: (*management).into(),
        confidence: if ram_block_va.is_some() && rom_default_va.is_some() {
            0.95
        } else {
            0.90
        },
        arxml_name: None,
    })
}

#[derive(Clone, Copy)]
struct DemLayout {
    code: usize,
    severity: Option<usize>,
    thresholds: Option<usize>,
    pad: (usize, usize),
    stride: usize,
}

const DEM_LAYOUTS: [DemLayout; 3] = [
    DemLayout {
        code: 4,
        severity: Some(12),
        thresholds: Some(8),
        pad: (13, 3),
        stride: 16,
    },
    DemLayout {
        code: 4,
        severity: Some(2),
        thresholds: Some(8),
        pad: (3, 1),
        stride: 12,
    },
    DemLayout {
        code: 4,
        severity: Some(2),
        thresholds: None,
        pad: (3, 1),
        stride: 8,
    },
];

fn dem_entry(endian: Endian, table_va: u64, row: &[u8], layout: DemLayout) -> Option<DemDtcEntry> {
    let (pad, count) = layout.pad;
    if row.get(pad..pad + count)?.iter().any(|&byte| byte != 0)
        || (layout.stride == 16 && row.get(2..4)? != [0, 0])
    {
        return None;
    }
    let event_id = read_u16_endian(row, 0, endian)?;
    let dtc_code = read_u32_endian(row, layout.code, endian)?;
    if !(1..u16::MAX).contains(&event_id)
        || !(1..0x00ff_ffff).contains(&dtc_code)
        || dtc_code & 0x003f_ff00 == 0
    {
        return None;
    }
    let severity = layout.severity.map(|off| row[off]);
    if severity.is_some_and(|severity| severity & 0x1f != 0) {
        return None;
    }
    let (debounce_fail_threshold, debounce_pass_threshold) = if let Some(off) = layout.thresholds {
        let fail = read_u16_endian(row, off, endian)? as i16;
        let pass = read_u16_endian(row, off + 2, endian)? as i16;
        if fail <= 0 || pass > 0 || pass >= fail {
            return None;
        }
        (Some(fail), Some(pass))
    } else {
        (None, None)
    };
    Some(DemDtcEntry {
        table_va,
        event_id,
        dtc_code,
        dtc_text: dtc_text(dtc_code),
        debounce_fail_threshold,
        debounce_pass_threshold,
        severity,
        linked_sid_19_handler: None,
        arxml_name: None,
    })
}

const MAX_TABLE_ROWS: usize = 4096;

fn consecutive<T>(
    bytes: &[u8],
    stride: usize,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
    id: impl Fn(&T) -> u16,
) -> Vec<T> {
    let mut ids = BTreeSet::new();
    let rows: Vec<_> = bytes
        .chunks_exact(stride)
        .take(MAX_TABLE_ROWS)
        .map_while(|raw| decode(raw).filter(|row| ids.insert(id(row))))
        .collect();
    let monotonic = rows.windows(2).all(|pair| id(&pair[0]) < id(&pair[1]));
    let dense = ids
        .first()
        .zip(ids.last())
        .is_some_and(|(&first, &last)| usize::from(last - first) + 1 == rows.len());
    if rows.len() >= 3 && (monotonic || dense) {
        rows
    } else {
        Vec::new()
    }
}

fn intersects(claimed: &[(u64, u64)], start: u64, end: u64) -> bool {
    claimed.iter().any(|&(lo, hi)| start < hi && lo < end)
}

struct HandlerReferences {
    handler: u64,
    targets: BTreeSet<u64>,
}

fn sid_19_references(
    analysis: &Analysis,
    autosar: &AutosarReport,
    sda: Option<&SdaReport>,
) -> Vec<HandlerReferences> {
    let handlers: BTreeSet<_> = autosar
        .dcm_sids
        .iter()
        .filter(|row| row.sid == 0x19)
        .map(|row| row.handler_va)
        .collect();
    handlers
        .into_iter()
        .map(|handler| {
            let mut targets = BTreeSet::new();
            let mut visited = BTreeSet::new();
            let mut pending = VecDeque::from([(handler, 0)]);
            while let Some((address, depth)) = pending.pop_front() {
                if !visited.insert(address) || visited.len() > 64 {
                    continue;
                }
                let Some(f) = analysis.function(address) else {
                    continue;
                };
                for r in analysis.outgoing(f.start, f.end) {
                    if r.kind == ReferenceKind::Data {
                        targets.insert(canonical_tricore_va(analysis, r.to));
                    }
                    if r.kind == ReferenceKind::Call && depth < 3 {
                        pending.push_back((r.to, depth + 1));
                    }
                }
                if let Some(sda) = sda {
                    targets.extend(
                        sda.xrefs
                            .iter()
                            .filter(|xref| (f.start..f.end).contains(&xref.insn_address))
                            .map(|xref| xref.normalized_va),
                    );
                }
            }
            HandlerReferences { handler, targets }
        })
        .collect()
}

pub(super) fn scan_bsw(
    analysis: &Analysis,
    sda: Option<&SdaReport>,
    report: &mut AutosarReport,
    prior: &[(u64, u64)],
) {
    let handlers = sid_19_references(analysis, report, sda);
    let endian = analysis.layout.endian;
    let mut claimed = prior.to_vec();
    let lookahead = NVM_LAYOUTS
        .iter()
        .map(|layout| layout.stride)
        .chain(DEM_LAYOUTS.iter().map(|layout| layout.stride))
        .max()
        .unwrap_or_default()
        * MAX_TABLE_ROWS
        - 1;
    for section in &analysis.layout.sections {
        if section.writable || section.group.contains("Mirror") || section.backed_size() < 24 {
            continue;
        }
        let size = section.backed_size();
        let mut offset = 0;
        for window in (0..size).step_by(SCAN_WINDOW) {
            let end = window.saturating_add(SCAN_WINDOW).min(size);
            if offset >= end {
                continue;
            }
            // Keep the full candidate table visible when its first row starts
            // before the seam. The table is evaluated only in this window.
            let backed_end = end.saturating_add(lookahead).min(size);
            let Some(bytes) = read_section_window(analysis, section, window, backed_end - window)
            else {
                offset = end;
                continue;
            };
            while offset < end && size - offset >= 24 {
                let table_va = section.address + offset as u64;
                if intersects(&claimed, table_va, table_va + 1) {
                    offset += 2;
                    continue;
                }
                let remaining = &bytes[offset - window..];
                let nvm = NVM_LAYOUTS
                    .into_iter()
                    .filter_map(|layout| {
                        let rows = consecutive(
                            remaining,
                            layout.stride,
                            |raw| nvm_entry(analysis, table_va, raw, layout),
                            |row| row.block_id,
                        );
                        let count = rows.len() * layout.stride;
                        (count != 0 && !intersects(&claimed, table_va, table_va + count as u64))
                            .then_some((count, rows))
                    })
                    .max_by_key(|(_, rows)| rows.len());
                if let Some((count, rows)) = nvm {
                    claimed.push((table_va, table_va + count as u64));
                    report.nvm_blocks.extend(rows);
                    offset += count;
                    continue;
                }

                let dtcs = DEM_LAYOUTS
                    .into_iter()
                    .filter_map(|layout| {
                        if !table_va.is_multiple_of(4) {
                            return None;
                        }
                        let rows = consecutive(
                            remaining,
                            layout.stride,
                            |raw| dem_entry(endian, table_va, raw, layout),
                            |row| row.event_id,
                        );
                        let count = rows.len() * layout.stride;
                        let mut seen = BTreeSet::new();
                        if count == 0
                            || !rows.iter().all(|row| seen.insert(row.dtc_code))
                            || intersects(&claimed, table_va, table_va + count as u64)
                        {
                            return None;
                        }
                        let mut links = handlers.iter().filter(|handler| {
                            handler
                                .targets
                                .range(table_va..table_va + count as u64)
                                .next()
                                .is_some()
                        });
                        let linked_handler = links
                            .next()
                            .filter(|_| links.next().is_none())
                            .map(|handler| handler.handler);
                        // Compact rows have less structural evidence. Require a
                        // handler reference before accepting this layout.
                        if linked_handler.is_none() {
                            let min = rows.iter().map(|row| row.event_id).min()?;
                            let max = rows.iter().map(|row| row.event_id).max()?;
                            let dense = usize::from(max - min) + 1 == rows.len();
                            let debounce = rows.iter().any(|row| {
                                row.debounce_pass_threshold.is_some_and(|limit| limit < 0)
                            });
                            if !dense || !debounce {
                                return None;
                            }
                        }
                        Some((count, linked_handler, rows))
                    })
                    .max_by_key(|(_, _, rows)| rows.len());
                if let Some((count, handler, mut rows)) = dtcs {
                    for row in &mut rows {
                        row.linked_sid_19_handler = handler;
                    }
                    claimed.push((table_va, table_va + count as u64));
                    report.dem_dtcs.extend(rows);
                    offset += count;
                    continue;
                }
                offset += 2;
            }
        }
    }
    super::autosar_stack::scan_autosar_stack(analysis, report, &mut claimed);
}

pub(super) fn correlate_dtcs(report: &AutosarReport, capture: &BusCapture) -> Vec<DtcCorrelation> {
    let mut correlations = Vec::new();
    for tx in &capture.uds_transactions {
        let Some([0x59, subfunction, _, records @ ..]) = tx.response_payload.as_deref() else {
            continue;
        };
        // These subfunctions return a status availability mask followed by
        // fixed-width DTCAndStatusRecord entries.
        if tx.sid != 0x19
            || !tx.positive
            || !matches!(subfunction, 0x02 | 0x0a | 0x0f | 0x13 | 0x15)
            || !records.len().is_multiple_of(4)
        {
            continue;
        }
        for row in records.as_chunks::<4>().0 {
            let dtc_code = u32::from_be_bytes([0, row[0], row[1], row[2]]);
            let mut matches = report
                .dem_dtcs
                .iter()
                .filter(|dtc| dtc.dtc_code == dtc_code);
            let descriptor = matches.next().filter(|_| matches.next().is_none());
            correlations.push(DtcCorrelation {
                timestamp_s: tx.timestamp_s,
                subfunction: *subfunction,
                dtc_code,
                dtc_text: dtc_text(dtc_code),
                status: row[3],
                event_id: descriptor.map(|dtc| dtc.event_id),
                descriptor_table_va: descriptor.map(|dtc| dtc.table_va),
                linked_sid_19_handler: descriptor.and_then(|dtc| dtc.linked_sid_19_handler),
            });
        }
    }
    correlations
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Layout, Section};

    #[test]
    fn recovers_aligned_little_and_big_endian_bsw_records_with_mapped_pointers() {
        for endian in [Endian::Little, Endian::Big] {
            let nvm_offset = SCAN_WINDOW - 4;
            let mut bytes = vec![0xff; nvm_offset + 0x240];
            let u16_at = |n: u16, row: &mut [u8], off| {
                let value = if endian == Endian::Little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                };
                row[off..off + 2].copy_from_slice(&value);
            };
            let u32_at = |n: u32, row: &mut [u8], off| {
                let value = if endian == Endian::Little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                };
                row[off..off + 4].copy_from_slice(&value);
            };
            for i in 0..3 {
                let row = &mut bytes[nvm_offset + i * 16..][..16];
                row.fill(0);
                u16_at(6 + i as u16, row, 0);
                u16_at(7, row, 2);
                u32_at(0x20_0000 + i as u32 * 8, row, 4);
                u32_at(0x1200 + i as u32 * 8, row, 8);
                row[12] = i as u8 + 1;
                row[13] = i as u8;
                let row = &mut bytes[nvm_offset + 0x80 + i * 12..][..12];
                row.fill(0);
                u16_at(21 + i as u16, row, 0);
                row[2] = 0x40;
                u32_at(0x030000 + (i as u32) * 0x107, row, 4);
                u16_at(5, row, 8);
                u16_at((-3_i16) as u16, row, 10);
            }
            let mut decoy = bytes[nvm_offset..][..48].to_vec();
            u32_at(0x9123, &mut decoy, 16 + 4);
            bytes[nvm_offset + 0x100..][..48].copy_from_slice(&decoy);
            let mut layout = Layout::new("test", Architecture::PowerPc32, endian, 32);
            layout.slice = 0..bytes.len();
            layout.sections.extend([
                Section {
                    name: ".rodata".into(),
                    group: "ROM".into(),
                    address: 0x1000,
                    size: bytes.len() as u64,
                    offset: 0,
                    file_size: bytes.len(),
                    executable: false,
                    writable: false,
                    data: None,
                },
                Section {
                    name: ".bss".into(),
                    group: "RAM".into(),
                    address: 0x20_0000,
                    size: 64,
                    offset: bytes.len(),
                    file_size: 0,
                    executable: false,
                    writable: true,
                    data: None,
                },
            ]);
            let analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});
            let mut report = AutosarReport::default();
            scan_bsw(&analysis, None, &mut report, &[]);
            assert_eq!(report.nvm_blocks.len(), 3, "{:?}", report.nvm_blocks);
            assert_eq!(report.nvm_blocks[0].table_va, 0x1000 + nvm_offset as u64);
            assert_eq!(report.nvm_blocks[2].ram_block_va, Some(0x20_0010));
            assert_eq!(report.nvm_blocks[1].crc_type, "crc16");
            assert_eq!(report.dem_dtcs.len(), 3, "{:?}", report.dem_dtcs);
            assert_eq!(report.dem_dtcs[0].dtc_text, "P0300-00");
            assert_eq!(report.dem_dtcs[1].debounce_pass_threshold, Some(-3));
            assert_eq!(report.dem_dtcs[2].linked_sid_19_handler, None);
        }
    }
}
