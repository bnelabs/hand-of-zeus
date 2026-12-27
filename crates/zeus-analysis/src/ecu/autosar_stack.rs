#![forbid(unsafe_code)]

use super::{
    AutosarReport, CodePtrValidator, SCAN_WINDOW, canonical_tricore_va, normalize_ecu_va,
    read_section_window, read_u16_endian, read_u32_endian,
};
use crate::Analysis;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::{Endian, Symbol, SymbolKind};
use zeus_firmware::automotive::{ArxmlBswExtract, BusDatabase};

const MAX_TABLE_ROWS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PduRRouteEntry {
    pub table_va: u64,
    pub src_pdu_id: u16,
    pub dest_pdu_id: u16,
    pub dest_module_id: u16,
    pub dest_module: String,
    pub handler_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_can_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComSignalEntry {
    pub table_va: u64,
    pub signal_id: u16,
    pub ipdu_id: u16,
    pub bit_position: u16,
    pub bit_length: u16,
    pub is_little_endian: bool,
    pub byte_offset: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_callback_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_callback_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dbc_signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecOcConfigEntry {
    pub table_va: u64,
    pub pdu_id: u16,
    pub freshness_value_id: u16,
    pub auth_info_tx_length: u16,
    pub key_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_generate_fn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_verify_fn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OsObjectEntry {
    pub table_va: u64,
    pub object_id: u16,
    pub kind: String,
    pub priority: u16,
    pub entry_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_base_va: Option<u64>,
    pub stack_size: u32,
    pub period_or_offset: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RteRunnableEntry {
    pub table_va: u64,
    pub task_id: u16,
    pub period_ms: u32,
    pub runnable_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CryIfJobEntry {
    pub table_va: u64,
    pub job_id: u32,
    pub key_id: u32,
    pub primitive: String,
    pub handler_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeeBlockEntry {
    pub table_va: u64,
    pub block_number: u16,
    pub block_size: u16,
    pub immediate_data: bool,
    pub num_write_cycles: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BswRoutingEdge {
    pub src_module: String,
    pub src_id: u32,
    pub dest_module: String,
    pub dest_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BswSymbolBinding {
    pub kind: String,
    pub id: u32,
    pub arxml_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
}

fn intersects(claimed: &[(u64, u64)], start: u64, end: u64) -> bool {
    claimed.iter().any(|&(lo, hi)| start < hi && lo < end)
}

fn pdur_module_name(module_id: u16) -> Option<&'static str> {
    Some(match module_id {
        35 => "CanTp",
        49 => "LdCom",
        50 => "Com",
        52 => "IpduM",
        53 => "Dcm",
        60 => "CanIf",
        150 => "SecOC",
        173 => "DoIP",
        _ => return None,
    })
}

fn pdur_compact_module_name(module_id: u16) -> Option<&'static str> {
    Some(match module_id {
        1 => "CanIf",
        2 => "Com",
        3 => "Dcm",
        4 => "SecOC",
        5 => "CanTp",
        6 => "DoIP",
        _ => return None,
    })
}

fn cryif_primitive_name(prim_id: u16) -> Option<&'static str> {
    Some(match prim_id {
        1 => "AES_CMAC",
        2 => "AES_CBC",
        3 => "AES_GCM",
        4 => "SHA256",
        5 => "ECDSA_VERIFY",
        6 => "RSA_VERIFY",
        7 => "RANDOM_GENERATE",
        8 => "MAC_GENERATE",
        9 => "MAC_VERIFY",
        10 => "AEAD_ENCRYPT",
        11 => "AEAD_DECRYPT",
        12 => "KEY_DERIVE",
        _ => return None,
    })
}

fn optional_code_ptr(ptr_val: &mut CodePtrValidator<'_>, raw: u32) -> Option<Option<u64>> {
    if raw == 0 {
        Some(None)
    } else {
        ptr_val.check(u64::from(raw)).map(Some)
    }
}

fn writable_ram_ptr(analysis: &Analysis, raw: u32, size: u32) -> Option<Option<u64>> {
    if raw == 0 {
        return Some(None);
    }
    let va = normalize_ecu_va(analysis, u64::from(raw));
    let span = u64::from(size.max(1));
    let end = va.checked_add(span - 1)?;
    let sec = analysis.layout.section(va)?;
    if !sec.writable || sec.executable || !sec.contains(end) {
        return None;
    }
    Some(Some(canonical_tricore_va(analysis, va)))
}

fn try_secoc_table(
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<SecOcConfigEntry>)> {
    for stride in [20usize, 16usize] {
        let mut rows = Vec::new();
        let mut prev_pdu: Option<u16> = None;
        let mut both_ptrs = 0usize;
        for chunk in bytes.chunks_exact(stride).take(MAX_TABLE_ROWS) {
            let pdu_id = read_u16_endian(chunk, 0, endian)?;
            let fv_id = read_u16_endian(chunk, 2, endian)?;
            let (auth_len, flags, key_id, gen_off, ver_off) = if stride == 20 {
                (
                    read_u16_endian(chunk, 4, endian)?,
                    read_u16_endian(chunk, 6, endian)?,
                    read_u32_endian(chunk, 8, endian)?,
                    12usize,
                    16usize,
                )
            } else {
                (
                    u16::from(chunk[6]),
                    u16::from(chunk[7]),
                    u32::from(read_u16_endian(chunk, 4, endian)?),
                    8usize,
                    12usize,
                )
            };
            let gen_raw = read_u32_endian(chunk, gen_off, endian)?;
            let ver_raw = read_u32_endian(chunk, ver_off, endian)?;

            if prev_pdu.is_some_and(|p| pdu_id <= p)
                || !matches!(auth_len, 8 | 16 | 24 | 32 | 48 | 64 | 96 | 128 | 256)
                || (flags & !0x00FF) != 0
                || key_id >= 0x1_0000
                || (gen_raw == 0 && ver_raw == 0)
            {
                break;
            }
            let Some(gen_fn) = optional_code_ptr(ptr_val, gen_raw) else {
                break;
            };
            let Some(ver_fn) = optional_code_ptr(ptr_val, ver_raw) else {
                break;
            };
            if gen_fn.is_some() && ver_fn.is_some() {
                both_ptrs += 1;
            }
            prev_pdu = Some(pdu_id);
            rows.push(SecOcConfigEntry {
                table_va,
                pdu_id,
                freshness_value_id: fv_id,
                auth_info_tx_length: auth_len,
                key_id,
                mac_generate_fn: gen_fn,
                mac_verify_fn: ver_fn,
                arxml_name: None,
            });
        }
        if rows.len() >= 3 || (rows.len() >= 2 && both_ptrs == rows.len()) {
            return Some((rows.len() * stride, rows));
        }
    }
    None
}

fn plausible_sram_stack_ptr(analysis: &Analysis, raw: u32, size: u32) -> Option<Option<u64>> {
    if let Some(res) = writable_ram_ptr(analysis, raw, size) {
        return Some(res);
    }
    if size == 0 && raw.is_multiple_of(4) {
        let u = u64::from(raw);
        if (0x2000_0000..=0x2FFF_FFFF).contains(&u)
            || (0x4000_0000..=0x400F_FFFF).contains(&u)
            || (0x7000_0000..=0x7FFF_FFFF).contains(&u)
            || (0xFEB0_0000..=0xFEFF_FFFF).contains(&u)
        {
            return Some(Some(u));
        }
    }
    None
}

fn try_os_table(
    analysis: &Analysis,
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<OsObjectEntry>)> {
    for (stride, compact_stack_period) in [(20usize, false), (16usize, false), (16usize, true)] {
        let mut rows = Vec::new();
        let mut prev_id: Option<u16> = None;
        let mut has_stack = false;
        let mut entries_set = BTreeSet::new();
        for chunk in bytes.chunks_exact(stride).take(MAX_TABLE_ROWS) {
            let object_id = read_u16_endian(chunk, 0, endian)?;
            let (kind, priority, entry_off, stack_off, stack_sz_off, period_off) = if stride == 20 {
                let k = match chunk[2] {
                    0 => "task",
                    1 => "isr",
                    2 => "alarm",
                    3 => "schedule_table",
                    _ => break,
                };
                (k, u16::from(chunk[3]), 4, 8, 12, Some(16))
            } else if compact_stack_period {
                let k = match chunk[2] {
                    0 => "task",
                    1 => "isr",
                    2 => "alarm",
                    3 => "schedule_table",
                    _ => break,
                };
                (k, u16::from(chunk[3]), 12, 4, 0, Some(8))
            } else {
                let prio = read_u16_endian(chunk, 2, endian)?;
                if prio > 255 {
                    break;
                }
                ("task", prio, 4, 8, 12, None)
            };
            if object_id > 512 || prev_id.is_some_and(|p| object_id <= p) {
                break;
            }
            let entry_raw = read_u32_endian(chunk, entry_off, endian)?;
            let Some(entry_va) = ptr_val.check(u64::from(entry_raw)) else {
                break;
            };
            let stack_raw = read_u32_endian(chunk, stack_off, endian)?;
            let stack_size = if compact_stack_period {
                0
            } else {
                let sz = read_u32_endian(chunk, stack_sz_off, endian)?;
                if stack_raw == 0 {
                    if sz != 0 {
                        break;
                    }
                } else if !(64..=65_536).contains(&sz) || !sz.is_multiple_of(4) {
                    break;
                }
                sz
            };
            let Some(stack_base_va) = plausible_sram_stack_ptr(analysis, stack_raw, stack_size)
            else {
                break;
            };
            let period_or_offset = period_off
                .and_then(|o| read_u32_endian(chunk, o, endian))
                .unwrap_or(0);
            if period_or_offset > 100_000 {
                break;
            }
            if stack_base_va.is_some() {
                has_stack = true;
            }
            entries_set.insert(entry_va);
            prev_id = Some(object_id);
            rows.push(OsObjectEntry {
                table_va,
                object_id,
                kind: kind.into(),
                priority,
                entry_va,
                stack_base_va,
                stack_size,
                period_or_offset,
                arxml_name: None,
            });
        }
        if rows.len() >= 3 && (has_stack || entries_set.len() >= 2) {
            return Some((rows.len() * stride, rows));
        }
    }
    None
}

fn try_com_table(
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<ComSignalEntry>)> {
    for stride in [20usize, 16usize, 12usize] {
        let mut rows = Vec::new();
        let mut prev_sig: Option<u16> = None;
        let mut cb_count = 0usize;
        for chunk in bytes.chunks_exact(stride).take(MAX_TABLE_ROWS) {
            let (
                signal_id,
                ipdu_id,
                bit_position,
                bit_length,
                endian_flags,
                byte_offset,
                rx_raw,
                to_raw,
            ) = if stride == 12 {
                let pdu = read_u16_endian(chunk, 0, endian)?;
                let bp = read_u16_endian(chunk, 2, endian)?;
                let bl = u16::from(chunk[4]);
                let ef = chunk[5];
                if chunk[6..8] != [0, 0] {
                    break;
                }
                let rx = read_u32_endian(chunk, 8, endian)?;
                (pdu, pdu, bp, bl, ef, (bp / 8) as u8, rx, 0)
            } else {
                if chunk[10..12] != [0, 0] {
                    break;
                }
                (
                    read_u16_endian(chunk, 0, endian)?,
                    read_u16_endian(chunk, 2, endian)?,
                    read_u16_endian(chunk, 4, endian)?,
                    read_u16_endian(chunk, 6, endian)?,
                    chunk[8],
                    chunk[9],
                    read_u32_endian(chunk, 12, endian)?,
                    if stride == 20 {
                        read_u32_endian(chunk, 16, endian)?
                    } else {
                        0
                    },
                )
            };
            if prev_sig.is_some_and(|p| signal_id <= p)
                || bit_length == 0
                || bit_length > 64
                || bit_position >= 512
                || usize::from(byte_offset) != usize::from(bit_position / 8)
                || endian_flags > 0x03
            {
                break;
            }
            let Some(rx_callback_va) = optional_code_ptr(ptr_val, rx_raw) else {
                break;
            };
            let timeout_callback_va = if stride == 20 {
                let Some(ptr) = optional_code_ptr(ptr_val, to_raw) else {
                    break;
                };
                ptr
            } else {
                None
            };
            if rx_callback_va.is_some() || timeout_callback_va.is_some() {
                cb_count += 1;
            }
            prev_sig = Some(signal_id);
            rows.push(ComSignalEntry {
                table_va,
                signal_id,
                ipdu_id,
                bit_position,
                bit_length,
                is_little_endian: (endian_flags & 1) == 0,
                byte_offset,
                rx_callback_va,
                timeout_callback_va,
                dbc_signal: None,
                arxml_name: None,
            });
        }
        let dense = rows
            .first()
            .zip(rows.last())
            .is_some_and(|(a, b)| usize::from(b.signal_id - a.signal_id) + 1 == rows.len());
        if rows.len() >= 3 && (cb_count >= 2 || (stride >= 16 && dense)) {
            return Some((rows.len() * stride, rows));
        }
    }
    None
}

fn try_pdur_table(
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<PduRRouteEntry>)> {
    const STRIDE: usize = 12;
    let mut rows = Vec::new();
    let mut seen_tuples = BTreeSet::new();
    for chunk in bytes.as_chunks::<STRIDE>().0.iter().take(MAX_TABLE_ROWS) {
        let src_pdu_id = read_u16_endian(chunk, 0, endian)?;
        let dest_pdu_id = read_u16_endian(chunk, 2, endian)?;
        let dest_module_id = read_u16_endian(chunk, 4, endian)?;
        let flags = read_u16_endian(chunk, 6, endian)?;
        let handler_raw = read_u32_endian(chunk, 8, endian)?;
        if src_pdu_id > 0x3FFF
            || dest_pdu_id > 0x3FFF
            || !seen_tuples.insert((src_pdu_id, dest_pdu_id, dest_module_id))
            || (flags & !0x00FF) != 0
        {
            break;
        }
        let Some(dest_module) = pdur_module_name(dest_module_id) else {
            break;
        };
        let Some(handler_va) = ptr_val.check(u64::from(handler_raw)) else {
            break;
        };
        rows.push(PduRRouteEntry {
            table_va,
            src_pdu_id,
            dest_pdu_id,
            dest_module_id,
            dest_module: dest_module.into(),
            handler_va,
            linked_can_id: None,
            arxml_name: None,
        });
    }
    if rows.len() >= 3 {
        Some((rows.len() * STRIDE, rows))
    } else {
        None
    }
}

fn try_cryif_table(
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<CryIfJobEntry>)> {
    for stride in [20usize, 16usize] {
        let mut rows = Vec::new();
        let mut prev_job: Option<u32> = None;
        for chunk in bytes.chunks_exact(stride).take(MAX_TABLE_ROWS) {
            let job_id = read_u32_endian(chunk, 0, endian)?;
            let key_id = read_u32_endian(chunk, 4, endian)?;
            let prim_id = read_u16_endian(chunk, 8, endian)?;
            let flags = read_u16_endian(chunk, 10, endian)?;
            let handler_raw = read_u32_endian(chunk, 12, endian)?;
            if !(1..=0xFFFF).contains(&job_id)
                || prev_job.is_some_and(|p| job_id <= p)
                || key_id > 0xFFFF
                || flags != 0
            {
                break;
            }
            let Some(primitive) = cryif_primitive_name(prim_id) else {
                break;
            };
            let Some(handler_va) = ptr_val.check(u64::from(handler_raw)) else {
                break;
            };
            let callback_va = if stride == 20 {
                let cb_raw = read_u32_endian(chunk, 16, endian)?;
                let Some(cb) = optional_code_ptr(ptr_val, cb_raw) else {
                    break;
                };
                cb
            } else {
                None
            };
            prev_job = Some(job_id);
            rows.push(CryIfJobEntry {
                table_va,
                job_id,
                key_id,
                primitive: primitive.into(),
                handler_va,
                callback_va,
                arxml_name: None,
            });
        }
        if rows.len() >= 3 {
            return Some((rows.len() * stride, rows));
        }
    }
    None
}

fn try_rte_table(
    ptr_val: &mut CodePtrValidator<'_>,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<RteRunnableEntry>)> {
    const STRIDE: usize = 12;
    for runnable_first in [false, true] {
        let mut rows = Vec::new();
        let mut targets = BTreeSet::new();
        let mut non_zero_periods = 0usize;
        let mut prev_runnable: Option<u16> = None;
        for chunk in bytes.as_chunks::<STRIDE>().0.iter().take(MAX_TABLE_ROWS) {
            let w0 = read_u16_endian(chunk, 0, endian)?;
            let w1 = read_u16_endian(chunk, 2, endian)?;
            let period_ms = read_u32_endian(chunk, 4, endian)?;
            let runnable_raw = read_u32_endian(chunk, 8, endian)?;
            let task_id = if runnable_first {
                if !(1..=4096).contains(&w0)
                    || prev_runnable.is_some_and(|p| w0 <= p)
                    || !(1..=64).contains(&w1)
                    || period_ms > 60_000
                {
                    break;
                }
                prev_runnable = Some(w0);
                w1
            } else {
                if w0 > 64 || w1 > 0x000F || period_ms > 60_000 {
                    break;
                }
                w0
            };
            let Some(runnable_va) = ptr_val.check(u64::from(runnable_raw)) else {
                break;
            };
            if period_ms > 0 {
                non_zero_periods += 1;
            }
            targets.insert(runnable_va);
            rows.push(RteRunnableEntry {
                table_va,
                task_id,
                period_ms,
                runnable_va,
                arxml_name: None,
            });
        }
        if rows.len() >= 3 && targets.len() >= 2 && non_zero_periods >= 2 {
            return Some((rows.len() * STRIDE, rows));
        }
    }
    None
}

fn try_fee_table(
    analysis: &Analysis,
    table_va: u64,
    bytes: &[u8],
    endian: Endian,
) -> Option<(usize, Vec<FeeBlockEntry>)> {
    for stride in [16usize, 12usize] {
        let mut rows = Vec::new();
        let mut prev_num: Option<u16> = None;
        for chunk in bytes.chunks_exact(stride).take(MAX_TABLE_ROWS) {
            let block_number = read_u16_endian(chunk, 0, endian)?;
            let block_size = read_u16_endian(chunk, 2, endian)?;
            let flags = chunk[4];
            if chunk[5..8] != [0, 0, 0] {
                break;
            }
            let write_cycles = read_u32_endian(chunk, 8, endian)?;
            if !(1..=0xFFFE).contains(&block_number)
                || prev_num.is_some_and(|p| block_number <= p)
                || !(1..=4096).contains(&block_size)
                || flags > 0x03
                || !(100..=10_000_000).contains(&write_cycles)
                || !write_cycles.is_multiple_of(100)
            {
                break;
            }
            let backing_va = if stride == 16 {
                let ptr_raw = read_u32_endian(chunk, 12, endian)?;
                let Some(ptr) = writable_ram_ptr(analysis, ptr_raw, u32::from(block_size)) else {
                    break;
                };
                if ptr.is_none() {
                    break;
                }
                ptr
            } else {
                None
            };
            prev_num = Some(block_number);
            rows.push(FeeBlockEntry {
                table_va,
                block_number,
                block_size,
                immediate_data: (flags & 1) != 0,
                num_write_cycles: write_cycles,
                backing_va,
                arxml_name: None,
            });
        }
        if rows.len() >= 3 {
            return Some((rows.len() * stride, rows));
        }
    }
    None
}

pub(super) fn scan_autosar_stack(
    analysis: &Analysis,
    report: &mut AutosarReport,
    claimed: &mut Vec<(u64, u64)>,
) {
    let endian = analysis.layout.endian;
    let lookahead = 20 * MAX_TABLE_ROWS - 1;
    let mut ptr_val = CodePtrValidator::new(analysis);

    for section in &analysis.layout.sections {
        if section.writable || section.group.contains("Mirror") || section.backed_size() < 24 {
            continue;
        }
        let size = section.backed_size();
        let mut offset = 0usize;
        for window in (0..size).step_by(SCAN_WINDOW) {
            let end = window.saturating_add(SCAN_WINDOW).min(size);
            if offset >= end {
                continue;
            }
            let backed_end = end.saturating_add(lookahead).min(size);
            let Some(bytes) = read_section_window(analysis, section, window, backed_end - window)
            else {
                offset = end;
                continue;
            };
            while offset < end && size - offset >= 24 {
                let rem = &bytes[offset - window..];
                if rem.len() >= 16 {
                    let s16 = &rem[..16];
                    if s16.iter().all(|&b| b == 0x00) || s16.iter().all(|&b| b == 0xFF) {
                        offset += 16;
                        continue;
                    }
                }
                let table_va = section.address + offset as u64;
                if !table_va.is_multiple_of(4) || intersects(claimed, table_va, table_va + 4) {
                    offset += 4;
                    continue;
                }
                if let Some((span, rows)) = try_secoc_table(&mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.secoc_configs.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) =
                    try_os_table(analysis, &mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.os_objects.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) = try_com_table(&mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.com_signals.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) = try_cryif_table(&mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.cryif_jobs.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) = try_pdur_table(&mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.pdur_routes.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) = try_rte_table(&mut ptr_val, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.rte_runnables.extend(rows);
                    offset += span;
                    continue;
                }
                if let Some((span, rows)) = try_fee_table(analysis, table_va, rem, endian)
                    && !intersects(claimed, table_va, table_va + span as u64)
                {
                    claimed.push((table_va, table_va + span as u64));
                    report.fee_blocks.extend(rows);
                    offset += span;
                    continue;
                }
                offset += 4;
            }
        }
    }

    if report.pdur_routes.is_empty()
        && (!report.canif_routes.is_empty()
            || !report.com_signals.is_empty()
            || !report.secoc_configs.is_empty())
    {
        scan_pdur_soa(analysis, report, claimed);
    }

    // Link PduR routes to CanIf routes by PDU ID.
    let can_by_pdu: BTreeMap<u16, u32> = report
        .canif_routes
        .iter()
        .map(|c| (c.pdu_id, c.can_id))
        .collect();
    for route in &mut report.pdur_routes {
        if route.linked_can_id.is_none() {
            route.linked_can_id = can_by_pdu.get(&route.src_pdu_id).copied();
        }
    }

    report.routing_edges = build_bsw_routing_edges(report);
}

pub fn build_bsw_routing_edges(report: &AutosarReport) -> Vec<BswRoutingEdge> {
    let mut edges = Vec::new();
    let pdur_by_src: BTreeMap<u16, &PduRRouteEntry> = report
        .pdur_routes
        .iter()
        .map(|r| (r.src_pdu_id, r))
        .collect();

    for canif in &report.canif_routes {
        if let Some(route) = pdur_by_src.get(&canif.pdu_id) {
            edges.push(BswRoutingEdge {
                src_module: "CanIf".into(),
                src_id: canif.can_id,
                dest_module: "PduR".into(),
                dest_id: u32::from(route.src_pdu_id),
                target_va: Some(canif.rx_handler_va),
                label: canif.arxml_name.clone(),
            });
        }
    }
    for route in &report.pdur_routes {
        edges.push(BswRoutingEdge {
            src_module: "PduR".into(),
            src_id: u32::from(route.src_pdu_id),
            dest_module: route.dest_module.clone(),
            dest_id: u32::from(route.dest_pdu_id),
            target_va: Some(route.handler_va),
            label: route.arxml_name.clone(),
        });
    }
    for sig in &report.com_signals {
        edges.push(BswRoutingEdge {
            src_module: "ComIPdu".into(),
            src_id: u32::from(sig.ipdu_id),
            dest_module: "ComSignal".into(),
            dest_id: u32::from(sig.signal_id),
            target_va: sig.rx_callback_va,
            label: sig.arxml_name.clone().or_else(|| sig.dbc_signal.clone()),
        });
    }
    for secoc in &report.secoc_configs {
        if let Some(job) = report.cryif_jobs.iter().find(|j| j.key_id == secoc.key_id) {
            edges.push(BswRoutingEdge {
                src_module: "SecOC".into(),
                src_id: u32::from(secoc.pdu_id),
                dest_module: "CryIf".into(),
                dest_id: job.job_id,
                target_va: secoc.mac_verify_fn.or(secoc.mac_generate_fn),
                label: secoc.arxml_name.clone(),
            });
        }
    }
    for runnable in &report.rte_runnables {
        if report
            .os_objects
            .iter()
            .any(|o| o.object_id == runnable.task_id)
        {
            edges.push(BswRoutingEdge {
                src_module: "OsTask".into(),
                src_id: u32::from(runnable.task_id),
                dest_module: "RteRunnable".into(),
                dest_id: runnable.period_ms,
                target_va: Some(runnable.runnable_va),
                label: runnable.arxml_name.clone(),
            });
        }
    }
    for nvm in &report.nvm_blocks {
        if let Some(fee) = report
            .fee_blocks
            .iter()
            .find(|f| f.block_number == nvm.block_id)
        {
            edges.push(BswRoutingEdge {
                src_module: "NvM".into(),
                src_id: u32::from(nvm.block_id),
                dest_module: "Fee".into(),
                dest_id: u32::from(fee.block_number),
                target_va: fee.backing_va.or(nvm.ram_block_va),
                label: nvm.arxml_name.clone(),
            });
        }
    }
    edges
}

/// Correlate recovered `ComSignalEntry` descriptors against a DBC/ARXML `BusDatabase` by bit offset & length.
pub fn correlate_com_with_dbc(report: &mut AutosarReport, bus_db: &BusDatabase) {
    for sig in &mut report.com_signals {
        if sig.dbc_signal.is_some() {
            continue;
        }
        for msg in &bus_db.messages {
            if let Some(matched) = msg.signals.iter().find(|s| {
                s.start_bit == sig.bit_position
                    && s.length_bits == sig.bit_length
                    && s.is_little_endian == sig.is_little_endian
            }) {
                sig.dbc_signal = Some(format!("{}.{}", msg.name, matched.name));
                break;
            }
        }
    }
}

/// Bind parsed `.arxml` ECUC / System `ShortName`s onto recovered stripped binary BSW descriptors
/// and emit `BswSymbolBinding` records.
pub fn bind_arxml_to_autosar(report: &mut AutosarReport, arxml: &ArxmlBswExtract) {
    let mut bindings = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_binding = |kind: &str, id: u32, name: &str, addr: Option<u64>| {
        if seen.insert((kind.to_owned(), id, name.to_owned(), addr)) {
            bindings.push(BswSymbolBinding {
                kind: kind.into(),
                id,
                arxml_name: name.to_owned(),
                address: addr,
            });
        }
    };

    for route in &mut report.pdur_routes {
        if let Some(m) = arxml.pdur_routes.iter().find(|a| {
            a.src_pdu_id == Some(route.src_pdu_id)
                && a.dest_pdu_id.is_none_or(|d| d == route.dest_pdu_id)
        }) {
            route.arxml_name = Some(m.short_name.clone());
            push_binding(
                "PduR",
                u32::from(route.src_pdu_id),
                &m.short_name,
                Some(route.handler_va),
            );
        }
    }
    for sig in &mut report.com_signals {
        if let Some(m) = arxml.com_signals.iter().find(|a| {
            a.signal_id == Some(sig.signal_id)
                || (a.signal_id.is_none()
                    && a.bit_position == Some(sig.bit_position)
                    && a.bit_length == Some(sig.bit_length))
        }) {
            sig.arxml_name = Some(m.short_name.clone());
            push_binding(
                "ComSignal",
                u32::from(sig.signal_id),
                &m.short_name,
                sig.rx_callback_va,
            );
        }
    }
    for secoc in &mut report.secoc_configs {
        if let Some(m) = arxml.secoc_pdus.iter().find(|a| {
            a.pdu_id == Some(secoc.pdu_id)
                || (a.freshness_value_id == Some(secoc.freshness_value_id)
                    && a.key_id == Some(secoc.key_id))
        }) {
            secoc.arxml_name = Some(m.short_name.clone());
            push_binding(
                "SecOC",
                u32::from(secoc.pdu_id),
                &m.short_name,
                secoc.mac_verify_fn.or(secoc.mac_generate_fn),
            );
        }
    }
    for task in &mut report.os_objects {
        if let Some(m) = arxml.os_tasks.iter().find(|a| {
            a.task_id == Some(task.object_id)
                || (a.task_id.is_none()
                    && a.priority == Some(task.priority)
                    && a.stack_size == Some(task.stack_size))
        }) {
            task.arxml_name = Some(m.short_name.clone());
            push_binding(
                "OsObject",
                u32::from(task.object_id),
                &m.short_name,
                Some(task.entry_va),
            );
        }
    }
    for (idx, run) in report.rte_runnables.iter_mut().enumerate() {
        let matched = arxml
            .rte_runnables
            .iter()
            .find(|a| a.period_ms == Some(run.period_ms) && run.period_ms > 0)
            .or_else(|| arxml.rte_runnables.get(idx));
        if let Some(m) = matched {
            let name = m.symbol.clone().unwrap_or_else(|| m.short_name.clone());
            run.arxml_name = Some(name.clone());
            push_binding(
                "RteRunnable",
                u32::from(run.task_id),
                &name,
                Some(run.runnable_va),
            );
        }
    }
    for did in &mut report.dcm_dids {
        if let Some(m) = arxml.dcm_dids.iter().find(|a| a.did == did.did) {
            did.arxml_name = Some(m.short_name.clone());
            push_binding(
                "DcmDid",
                u32::from(did.did),
                &m.short_name,
                Some(did.read_fn),
            );
        }
    }
    for nvm in &mut report.nvm_blocks {
        if let Some(m) = arxml.nvm_blocks.iter().find(|a| a.block_id == nvm.block_id) {
            nvm.arxml_name = Some(m.short_name.clone());
            push_binding(
                "NvMBlock",
                u32::from(nvm.block_id),
                &m.short_name,
                nvm.ram_block_va.or(nvm.rom_default_va),
            );
        }
    }
    for dem in &mut report.dem_dtcs {
        if let Some(m) = arxml
            .dem_events
            .iter()
            .find(|a| a.event_id == Some(dem.event_id) || a.dtc_code == Some(dem.dtc_code))
        {
            dem.arxml_name = Some(m.short_name.clone());
            push_binding(
                "DemEvent",
                u32::from(dem.event_id),
                &m.short_name,
                dem.linked_sid_19_handler,
            );
        }
    }
    for job in &mut report.cryif_jobs {
        if let Some(m) = arxml
            .cryif_jobs
            .iter()
            .find(|a| a.job_id == Some(job.job_id))
        {
            job.arxml_name = Some(m.short_name.clone());
            push_binding("CryIfJob", job.job_id, &m.short_name, Some(job.handler_va));
        }
    }
    for fee in &mut report.fee_blocks {
        if let Some(m) = arxml
            .fee_blocks
            .iter()
            .find(|a| a.block_number == fee.block_number)
        {
            fee.arxml_name = Some(m.short_name.clone());
            push_binding(
                "FeeBlock",
                u32::from(fee.block_number),
                &m.short_name,
                fee.backing_va,
            );
        }
    }

    for canif in &mut report.canif_routes {
        if let Some(m) = arxml.canif_pdus.iter().find(|a| a.can_id == canif.can_id) {
            canif.arxml_name = Some(m.short_name.clone());
            push_binding(
                "CanIf",
                canif.can_id,
                &m.short_name,
                Some(canif.rx_handler_va),
            );
        }
    }
    for dcm in &mut report.dcm_sids {
        if let Some(m) = arxml.dcm_sids.iter().find(|a| a.sid == dcm.sid) {
            dcm.arxml_name = Some(m.short_name.clone());
            push_binding(
                "DcmSid",
                u32::from(dcm.sid),
                &m.short_name,
                Some(dcm.handler_va),
            );
        }
    }

    report.arxml_bindings = bindings;
    report.routing_edges = build_bsw_routing_edges(report);
}

fn scan_pdur_soa(analysis: &Analysis, report: &mut AutosarReport, claimed: &mut Vec<(u64, u64)>) {
    let known_pdus: BTreeSet<u16> = report
        .canif_routes
        .iter()
        .map(|c| c.pdu_id)
        .chain(report.com_signals.iter().map(|s| s.ipdu_id))
        .chain(report.secoc_configs.iter().map(|s| s.pdu_id))
        .collect();
    if known_pdus.is_empty() {
        return;
    }
    let endian = analysis.layout.endian;
    for section in &analysis.layout.sections {
        if section.writable || section.group.contains("Mirror") || section.backed_size() < 16 {
            continue;
        }
        let sec_bytes = analysis.bytes_at(section.address, section.backed_size().min(1024 * 1024));
        let mut off = 0usize;
        while off + 16 <= sec_bytes.len() {
            let va = section.address + off as u64;
            if intersects(claimed, va, va + 4) {
                off += 4;
                continue;
            }
            let mut pairs = Vec::new();
            let mut cur = off;
            let mut prev_src: Option<u16> = None;
            let mut known_hits = 0usize;
            while cur + 4 <= sec_bytes.len() && pairs.len() < MAX_TABLE_ROWS {
                let src = read_u16_endian(sec_bytes, cur, endian).unwrap_or(u16::MAX);
                let dst = read_u16_endian(sec_bytes, cur + 2, endian).unwrap_or(u16::MAX);
                if src == 0
                    || src > 0x3FFF
                    || dst > 0x3FFF
                    || src == dst
                    || prev_src.is_some_and(|p| src <= p)
                {
                    break;
                }
                if known_pdus.contains(&src) {
                    known_hits += 1;
                }
                prev_src = Some(src);
                pairs.push((src, dst));
                cur += 4;
            }
            let n = pairs.len();
            if n >= 3 && known_hits >= 2 {
                let pair_end = off + n * 4;
                let mut found_mods: Option<(usize, usize, Vec<u16>)> = None;
                for mod_off in (pair_end..sec_bytes.len().min(pair_end + 64)).step_by(4) {
                    if let Some(rest) = sec_bytes.get(mod_off..) {
                        if rest.len() >= n * 4
                            && rest[..n * 4]
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .all(|c| c[1..4] == [0, 0, 0])
                        {
                            let mods: Vec<u16> = rest[..n * 4]
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .map(|c| u16::from(c[0]))
                                .collect();
                            let distinct: BTreeSet<u16> = mods.iter().copied().collect();
                            let std_ok = mods.iter().all(|&m| pdur_module_name(m).is_some());
                            let compact_ok = distinct.len() >= 2
                                && mods.iter().all(|&m| pdur_compact_module_name(m).is_some());
                            if std_ok || compact_ok {
                                found_mods = Some((mod_off, n * 4, mods));
                                break;
                            }
                        }
                        if rest.len() >= n
                            && rest[..n]
                                .iter()
                                .all(|&m| pdur_module_name(u16::from(m)).is_some())
                        {
                            let mods = rest[..n].iter().map(|&m| u16::from(m)).collect();
                            found_mods = Some((mod_off, n, mods));
                            break;
                        }
                    }
                }
                if let Some((mod_off, mod_len, mods)) = found_mods {
                    let pair_va = section.address + off as u64;
                    let mod_va = section.address + mod_off as u64;
                    if !intersects(claimed, pair_va, pair_va + (n * 4) as u64)
                        && !intersects(claimed, mod_va, mod_va + mod_len as u64)
                    {
                        claimed.push((pair_va, pair_va + (n * 4) as u64));
                        claimed.push((mod_va, mod_va + mod_len as u64));
                        for ((src_pdu_id, dest_pdu_id), dest_module_id) in
                            pairs.into_iter().zip(mods)
                        {
                            let dest_module = pdur_module_name(dest_module_id)
                                .or_else(|| pdur_compact_module_name(dest_module_id))
                                .unwrap()
                                .into();
                            report.pdur_routes.push(PduRRouteEntry {
                                table_va: pair_va,
                                src_pdu_id,
                                dest_pdu_id,
                                dest_module_id,
                                dest_module,
                                handler_va: mod_va,
                                linked_can_id: None,
                                arxml_name: None,
                            });
                        }
                        off = mod_off + ((mod_len + 3) & !3);
                        continue;
                    }
                }
            }
            off += 4;
        }
    }
}

/// Propagate ARXML-bound BSW symbol names into `Analysis` symbols and unnamed functions.
pub fn apply_bsw_bindings_to_analysis(
    analysis: &mut Analysis,
    bindings: &[BswSymbolBinding],
) -> usize {
    let mut applied = 0usize;
    for binding in bindings {
        let Some(va) = binding.address else {
            continue;
        };
        if !analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.address == Some(va) && s.name == binding.arxml_name)
        {
            analysis.layout.symbols.push(Symbol {
                name: binding.arxml_name.clone(),
                address: Some(va),
                size: 0,
                kind: if analysis.layout.section(va).is_some_and(|s| s.executable) {
                    SymbolKind::Function
                } else {
                    SymbolKind::Data
                },
            });
            applied += 1;
        }
        if let Some(func) = analysis.functions.iter_mut().find(|f| f.start == va)
            && (func.name.starts_with("sub_") || func.name.starts_with("fn_"))
        {
            func.name = binding.arxml_name.clone();
        }
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecu::recover_autosar_tables;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Layout, Section};
    use zeus_firmware::automotive::parse_arxml_bsw;

    fn put_u16(buf: &mut [u8], off: usize, v: u16, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        buf[off..off + 2].copy_from_slice(&b);
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        buf[off..off + 4].copy_from_slice(&b);
    }

    #[test]
    fn recovers_full_autosar_bsw_stack_and_binds_arxml_in_le_and_be_with_zero_fps() {
        for endian in [Endian::Little, Endian::Big] {
            let mut text = vec![0u8; 0x200];
            // Place valid ARM/PowerPC nop+ret stubs at offsets 0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0
            let arch = if endian == Endian::Little {
                Architecture::Thumb
            } else {
                Architecture::PowerPc32
            };
            for i in 0..8 {
                let off = i * 0x20;
                if endian == Endian::Little {
                    // Thumb: movs r0, #1; bx lr (0x2001, 0x4770)
                    text[off..off + 4].copy_from_slice(&[0x01, 0x20, 0x70, 0x47]);
                } else {
                    // PPC32: li r3, 1 (0x38600001); blr (0x4E800020)
                    text[off..off + 4].copy_from_slice(&0x3860_0001u32.to_be_bytes());
                    text[off + 4..off + 8].copy_from_slice(&0x4E80_0020u32.to_be_bytes());
                }
            }
            let fn_ptr = |idx: u32| -> u32 {
                let base = 0x1000 + idx * 0x20;
                if endian == Endian::Little {
                    base | 1
                } else {
                    base
                }
            };

            let mut ro = vec![0xFFu8; 0x1000];
            // 0x000: CanIf (3 rows, stride 12)
            for i in 0..3u32 {
                let row = &mut ro[i as usize * 12..][..12];
                row.fill(0);
                put_u32(row, 0, 0x100 + i, endian);
                put_u16(row, 4, (i + 1) as u16, endian);
                put_u32(row, 8, fn_ptr(0), endian);
            }
            // 0x080: PduR (3 rows, stride 12) linking PDU 1..3 -> Com(50), Dcm(53), SecOC(150)
            let mods = [50u16, 53, 150];
            for i in 0..3usize {
                let row = &mut ro[0x80 + i * 12..][..12];
                row.fill(0);
                put_u16(row, 0, (i + 1) as u16, endian);
                put_u16(row, 2, (10 + i) as u16, endian);
                put_u16(row, 4, mods[i], endian);
                put_u16(row, 6, 0x01, endian);
                put_u32(row, 8, fn_ptr(1), endian);
            }
            // 0x100: Com (3 rows, stride 20)
            for i in 0..3u16 {
                let row = &mut ro[0x100 + usize::from(i) * 20..][..20];
                row.fill(0);
                put_u16(row, 0, i + 1, endian);
                put_u16(row, 2, 10, endian);
                put_u16(row, 4, i * 16, endian);
                put_u16(row, 6, 16, endian);
                row[8] = 0;
                row[9] = (i * 2) as u8;
                put_u32(row, 12, fn_ptr(2), endian);
                put_u32(row, 16, fn_ptr(3), endian);
            }
            // 0x180: SecOC (3 rows, stride 20)
            for i in 0..3u16 {
                let row = &mut ro[0x180 + usize::from(i) * 20..][..20];
                row.fill(0);
                put_u16(row, 0, i + 12, endian);
                put_u16(row, 2, i + 1, endian);
                put_u16(row, 4, 24, endian);
                put_u16(row, 6, 1, endian);
                put_u32(row, 8, 100 + u32::from(i), endian);
                put_u32(row, 12, fn_ptr(4), endian);
                put_u32(row, 16, fn_ptr(5), endian);
            }
            // 0x200: Os (3 rows, stride 20)
            for i in 0..3u16 {
                let row = &mut ro[0x200 + usize::from(i) * 20..][..20];
                row.fill(0);
                put_u16(row, 0, i + 1, endian);
                row[2] = 0;
                row[3] = (10 + i) as u8;
                put_u32(row, 4, fn_ptr(6), endian);
                put_u32(row, 8, 0x2000_0000 + u32::from(i) * 512, endian);
                put_u32(row, 12, 512, endian);
                put_u32(row, 16, 10, endian);
            }
            // 0x280: Rte (3 rows, stride 12)
            for (i, &period) in [10u32, 20, 100].iter().enumerate() {
                let row = &mut ro[0x280 + i * 12..][..12];
                row.fill(0);
                put_u16(row, 0, (i + 1) as u16, endian);
                put_u16(row, 2, 1, endian);
                put_u32(row, 4, period, endian);
                put_u32(row, 8, fn_ptr((i as u32) + 2), endian);
            }
            // 0x300: CryIf (3 rows, stride 16)
            for i in 0..3u32 {
                let row = &mut ro[0x300 + i as usize * 16..][..16];
                row.fill(0);
                put_u32(row, 0, i + 1, endian);
                put_u32(row, 4, 100 + i, endian);
                put_u16(row, 8, 1, endian);
                put_u16(row, 10, 0, endian);
                put_u32(row, 12, fn_ptr(5), endian);
            }
            // 0x380: Fee (3 rows, stride 16)
            for i in 0..3u16 {
                let row = &mut ro[0x380 + usize::from(i) * 16..][..16];
                row.fill(0);
                put_u16(row, 0, i + 1, endian);
                put_u16(row, 2, 32, endian);
                row[4] = 1;
                put_u32(row, 8, 100_000, endian);
                put_u32(row, 12, 0x2000_0800 + u32::from(i) * 32, endian);
            }
            // 0x500: Negative control — ASCII banner + sequential counters
            ro[0x500..0x540].copy_from_slice(
                b"BOSCH_MED17_SW_VER_1.2.3_CALIBRATION_DATA_NO_BSW_TABLE_HERE_0123",
            );

            let mut blob = Vec::new();
            blob.extend_from_slice(&text);
            blob.extend_from_slice(&ro);
            let mut layout = Layout::new("ELF", arch, endian, 32);
            layout.slice = 0..blob.len();
            layout.entry = Some(0x1000);
            layout.sections.extend([
                Section {
                    group: "LOAD".into(),
                    name: ".text".into(),
                    address: 0x1000,
                    size: text.len() as u64,
                    offset: 0,
                    file_size: text.len(),
                    executable: true,
                    writable: false,
                    data: None,
                },
                Section {
                    group: "LOAD".into(),
                    name: ".rodata".into(),
                    address: 0x2000,
                    size: ro.len() as u64,
                    offset: text.len(),
                    file_size: ro.len(),
                    executable: false,
                    writable: false,
                    data: None,
                },
                Section {
                    group: "LOAD".into(),
                    name: ".bss".into(),
                    address: 0x2000_0000,
                    size: 0x1000,
                    offset: blob.len(),
                    file_size: 0,
                    executable: false,
                    writable: true,
                    data: None,
                },
            ]);
            let mut analysis = Analysis::with_layout(Arc::from(blob), layout, &mut |_| {});
            let mut autosar = recover_autosar_tables(&analysis, None);
            assert_eq!(autosar.canif_routes.len(), 3, "{endian:?}");
            assert_eq!(autosar.pdur_routes.len(), 3, "{endian:?}");
            assert_eq!(autosar.com_signals.len(), 3, "{endian:?}");
            assert_eq!(autosar.secoc_configs.len(), 3, "{endian:?}");
            assert_eq!(autosar.os_objects.len(), 3, "{endian:?}");
            assert_eq!(autosar.rte_runnables.len(), 3, "{endian:?}");
            assert_eq!(autosar.cryif_jobs.len(), 3, "{endian:?}");
            assert_eq!(autosar.fee_blocks.len(), 3, "{endian:?}");
            assert_eq!(autosar.pdur_routes[0].linked_can_id, Some(0x100));
            assert!(
                autosar
                    .routing_edges
                    .iter()
                    .any(|e| e.src_module == "CanIf" && e.dest_module == "PduR")
            );
            assert!(
                autosar
                    .routing_edges
                    .iter()
                    .any(|e| e.src_module == "SecOC" && e.dest_module == "CryIf")
            );

            let arxml_text = r#"
<AUTOSAR>
  <AR-PACKAGES><AR-PACKAGE><ELEMENTS>
    <ECUC-CONTAINER-VALUE>
      <SHORT-NAME>PduR_EngineRx_Path</SHORT-NAME>
      <DEFINITION-REF>/AUTOSAR/EcucDefs/PduR/PduRRoutingPath</DEFINITION-REF>
      <PARAMETER-VALUES>
        <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>PduRSourcePduHandleId</DEFINITION-REF><VALUE>1</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
        <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>PduRDestPduHandleId</DEFINITION-REF><VALUE>10</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
      </PARAMETER-VALUES>
    </ECUC-CONTAINER-VALUE>
    <ECUC-CONTAINER-VALUE>
      <SHORT-NAME>ComSig_EngineRpm</SHORT-NAME>
      <DEFINITION-REF>/AUTOSAR/EcucDefs/Com/ComSignal</DEFINITION-REF>
      <PARAMETER-VALUES>
        <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>ComHandleId</DEFINITION-REF><VALUE>1</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
      </PARAMETER-VALUES>
    </ECUC-CONTAINER-VALUE>
    <ECUC-CONTAINER-VALUE>
      <SHORT-NAME>OsTask_10ms</SHORT-NAME>
      <DEFINITION-REF>/AUTOSAR/EcucDefs/Os/OsTask</DEFINITION-REF>
      <PARAMETER-VALUES>
        <ECUC-NUMERICAL-PARAM-VALUE><DEFINITION-REF>OsTaskId</DEFINITION-REF><VALUE>1</VALUE></ECUC-NUMERICAL-PARAM-VALUE>
      </PARAMETER-VALUES>
    </ECUC-CONTAINER-VALUE>
  </ELEMENTS></AR-PACKAGE></AR-PACKAGES>
</AUTOSAR>
"#;
            let extract = parse_arxml_bsw(arxml_text).expect("parse arxml bsw");
            bind_arxml_to_autosar(&mut autosar, &extract);
            assert_eq!(
                autosar.pdur_routes[0].arxml_name.as_deref(),
                Some("PduR_EngineRx_Path")
            );
            assert_eq!(
                autosar.com_signals[0].arxml_name.as_deref(),
                Some("ComSig_EngineRpm")
            );
            assert_eq!(
                autosar.os_objects[0].arxml_name.as_deref(),
                Some("OsTask_10ms")
            );
            let applied = apply_bsw_bindings_to_analysis(&mut analysis, &autosar.arxml_bindings);
            assert!(applied >= 3);
            assert!(
                analysis
                    .layout
                    .symbols
                    .iter()
                    .any(|s| s.name == "PduR_EngineRx_Path")
            );
        }
    }

    #[test]
    fn recovers_unsorted_multicast_pdur_flexible_rte_and_16b_dcm_without_rid_fp() {
        let mut text = vec![0u8; 0x100];
        for i in 0..5 {
            let off = i * 0x10;
            text[off..off + 4].copy_from_slice(&[0x01, 0x20, 0x70, 0x47]);
        }
        let fn_ptr = |i: u32| -> u32 { (0x1000 + i * 0x10) | 1 };
        let mut ro = vec![0xFFu8; 0x400];
        // 0x000: Unsorted + 1:N multicast PduR (src=40, 10, 10, 25)
        for (i, &(src, dst, m)) in [
            (40u16, 100u16, 53u16),
            (10, 200, 50),
            (10, 201, 150),
            (25, 202, 50),
        ]
        .iter()
        .enumerate()
        {
            let r = &mut ro[i * 12..][..12];
            r.fill(0);
            put_u16(r, 0, src, Endian::Little);
            put_u16(r, 2, dst, Endian::Little);
            put_u16(r, 4, m, Endian::Little);
            put_u16(r, 6, 1, Endian::Little);
            put_u32(r, 8, fn_ptr(0), Endian::Little);
        }
        // 0x080: Rte with non-standard periods (3ms, 15ms, 2000ms)
        for (i, &p) in [3u32, 15, 2000].iter().enumerate() {
            let r = &mut ro[0x80 + i * 12..][..12];
            r.fill(0);
            put_u16(r, 0, 1, Endian::Little);
            put_u16(r, 2, 1, Endian::Little);
            put_u32(r, 4, p, Endian::Little);
            put_u32(r, 8, fn_ptr((i as u32) + 1), Endian::Little);
        }
        // 0x100: 16-byte padded DcmSid including 0x3D WriteMemoryByAddress
        for (i, &sid) in [0x23u8, 0x3D, 0x31].iter().enumerate() {
            let r = &mut ro[0x100 + i * 16..][..16];
            r.fill(0);
            r[0] = sid;
            r[1] = 0x03;
            r[2] = 0x00;
            put_u32(r, 4, 2, Endian::Little);
            put_u32(r, 12, fn_ptr(2), Endian::Little);
        }
        // 0x180: Generic callback array decoy {1,0,cb0}..{4,0,cb3} — must NOT emit dcm_rids
        for i in 0..4u16 {
            let r = &mut ro[0x180 + usize::from(i) * 8..][..8];
            r.fill(0);
            put_u16(r, 0, i + 1, Endian::Little);
            put_u32(r, 4, fn_ptr(u32::from(i)), Endian::Little);
        }

        let mut blob = Vec::new();
        blob.extend_from_slice(&text);
        blob.extend_from_slice(&ro);
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..blob.len();
        layout.entry = Some(0x1000);
        layout.sections.extend([
            Section {
                group: "LOAD".into(),
                name: ".text".into(),
                address: 0x1000,
                size: text.len() as u64,
                offset: 0,
                file_size: text.len(),
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "LOAD".into(),
                name: ".rodata".into(),
                address: 0x2000,
                size: ro.len() as u64,
                offset: text.len(),
                file_size: ro.len(),
                executable: false,
                writable: false,
                data: None,
            },
        ]);
        let analysis = Analysis::with_layout(Arc::from(blob), layout, &mut |_| {});
        let rep = recover_autosar_tables(&analysis, None);
        assert_eq!(rep.pdur_routes.len(), 4);
        assert_eq!(rep.rte_runnables.len(), 3);
        assert_eq!(rep.dcm_sids.len(), 3);
        assert!(rep.dcm_sids.iter().any(|s| s.sid == 0x3D));
        assert_eq!(
            rep.dcm_rids.len(),
            0,
            "callback decoy FP: {:?}",
            rep.dcm_rids
        );
    }
}
