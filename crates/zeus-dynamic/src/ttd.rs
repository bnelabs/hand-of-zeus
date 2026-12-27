#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` Hardware Trace Decoders (Intel PT & ARM CoreSight ETMv4)
//! and Deterministic Time-Travel Debugging (`HZTT` container, `reverse-step`, `reverse-continue`,
//! memory/register history, and reverse watchpoint search).

use crate::probe::{
    DynamicFeedbackBundle, ProbeEventKind, ProbeEventRecord, aggregate_probe_feedback,
};
use crate::trace::{ExecutionTrace, TraceEvent, TraceSourceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use zeus_analysis::analysis::Analysis;
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_core::db::{
    DEFAULT_TTD_CHECKPOINT_INTERVAL, DEFAULT_TTD_CHUNK_SIZE, StreamingMemRead, StreamingMemWrite,
    StreamingTtdMeta, StreamingTtdStep, StreamingTtdStore, StreamingTtdWriter,
};

/// Intel PT PSB 16-byte synchronization pattern (`0x02 0x82` repeated 8 times).
pub const PT_PSB_PATTERN: [u8; 16] = [
    0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82,
];

/// Decoded Intel Processor Trace (PT) packet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PtPacket {
    Pad,
    Psb,
    PsbEnd,
    Overflow,
    Cbr { ratio: u8 },
    Cyc { value: u64 },
    Tsc { tsc: u64 },
    Mtc { ctc: u8 },
    Tma { ctc: u16, fast_counter: u16 },
    Pip { cr3: u64, non_root: bool },
    Vmcs { pointer: u64 },
    ModeExec { is_64bit: bool },
    ModeTsx { in_tx: bool, tx_abort: bool },
    Ptw { payload: u64, fup_on_ptw: bool },
    Tnt8 { taken: Vec<bool> },
    Tnt64 { taken: Vec<bool> },
    Tip { ip: u64 },
    TipPge { ip: u64 },
    TipPgd { ip: Option<u64> },
    Fup { ip: u64 },
}

fn decode_pt_ip(
    bytes: &[u8],
    cursor: &mut usize,
    ip_bytes: u8,
    last_ip: &mut u64,
) -> Result<Option<u64>, String> {
    let take = match ip_bytes {
        0 => return Ok(None),
        1 => 2usize, // 16-bit update
        2 => 4usize, // 32-bit update
        3 => 6usize, // 48-bit sign-extended
        4 => 6usize, // 48-bit zero-extended
        6 => 8usize, // full 64-bit
        other => return Err(format!("Unsupported Intel PT IPBytes encoding {other}")),
    };
    let slice = bytes
        .get(*cursor..*cursor + take)
        .ok_or("Truncated Intel PT IP payload")?;
    *cursor += take;
    let mut val = 0u64;
    for (i, &b) in slice.iter().enumerate() {
        val |= u64::from(b) << (i * 8);
    }
    let next = match ip_bytes {
        1 => (*last_ip & !0xFFFF) | val,
        2 => (*last_ip & !0xFFFF_FFFF) | val,
        3 => {
            if val & (1u64 << 47) != 0 {
                val | 0xFFFF_0000_0000_0000
            } else {
                val
            }
        }
        4 | 6 => val,
        _ => val,
    };
    *last_ip = next;
    Ok(Some(next))
}

fn unpack_tnt_bits(val: u64, bit_count: usize) -> Vec<bool> {
    // TNT bits are encoded MSB-first below the highest set stop-bit.
    let mut out = Vec::with_capacity(bit_count);
    for shift in (0..bit_count).rev() {
        out.push(((val >> shift) & 1) != 0);
    }
    out
}

/// Pure-Rust Intel Processor Trace (PT) packet stream decoder.
pub fn decode_intel_pt(bytes: &[u8]) -> Result<Vec<PtPacket>, String> {
    let mut packets = Vec::new();
    let mut i = 0usize;
    let mut last_ip = 0u64;

    while i < bytes.len() {
        if bytes[i..].starts_with(&PT_PSB_PATTERN) {
            packets.push(PtPacket::Psb);
            i += 16;
            continue;
        }
        let b0 = bytes[i];
        if b0 == 0x00 {
            packets.push(PtPacket::Pad);
            i += 1;
            continue;
        }
        if b0 == 0x02 && i + 1 < bytes.len() {
            let b1 = bytes[i + 1];
            match b1 {
                0x23 => {
                    packets.push(PtPacket::PsbEnd);
                    i += 2;
                    continue;
                }
                0xF3 => {
                    packets.push(PtPacket::Overflow);
                    i += 2;
                    continue;
                }
                0x03 => {
                    let ratio = *bytes.get(i + 2).ok_or("Truncated PT CBR packet")?;
                    packets.push(PtPacket::Cbr { ratio });
                    i += 4;
                    continue;
                }
                0x43 => {
                    let raw = bytes.get(i + 2..i + 8).ok_or("Truncated PT PIP packet")?;
                    let mut v = 0u64;
                    for (k, &b) in raw.iter().enumerate() {
                        v |= u64::from(b) << (k * 8);
                    }
                    packets.push(PtPacket::Pip {
                        non_root: (v & 1) != 0,
                        cr3: (v & !1u64) << 4,
                    });
                    i += 8;
                    continue;
                }
                0x73 => {
                    let raw = bytes.get(i + 2..i + 7).ok_or("Truncated PT TMA packet")?;
                    let ctc = u16::from_le_bytes([raw[0], raw[1]]);
                    let fast_counter = u16::from_le_bytes([raw[3], raw[4]]) & 0x01FF;
                    packets.push(PtPacket::Tma { ctc, fast_counter });
                    i += 7;
                    continue;
                }
                0xC8 => {
                    let raw = bytes.get(i + 2..i + 7).ok_or("Truncated PT VMCS packet")?;
                    let mut v = 0u64;
                    for (k, &b) in raw.iter().enumerate() {
                        v |= u64::from(b) << (k * 8);
                    }
                    packets.push(PtPacket::Vmcs { pointer: v << 12 });
                    i += 7;
                    continue;
                }
                0xA3 => {
                    // Long TNT-64 (2B header + 6B payload)
                    let raw = bytes
                        .get(i + 2..i + 8)
                        .ok_or("Truncated PT TNT-64 packet")?;
                    let mut v = 0u64;
                    for (k, &b) in raw.iter().enumerate() {
                        v |= u64::from(b) << (k * 8);
                    }
                    if v > 1 {
                        let msb = 63 - v.leading_zeros() as usize;
                        packets.push(PtPacket::Tnt64 {
                            taken: unpack_tnt_bits(v, msb),
                        });
                    }
                    i += 8;
                    continue;
                }
                other if (other & 0x1F) == 0x12 => {
                    let len_code = (other >> 5) & 0x03;
                    let pay_bytes = match len_code {
                        0 => 4usize,
                        1 => 8usize,
                        _ => {
                            return Err(format!(
                                "Unsupported PT PTW payload length code {len_code}"
                            ));
                        }
                    };
                    let raw = bytes
                        .get(i + 2..i + 2 + pay_bytes)
                        .ok_or("Truncated PT PTW packet")?;
                    let mut payload = 0u64;
                    for (k, &b) in raw.iter().enumerate() {
                        payload |= u64::from(b) << (k * 8);
                    }
                    packets.push(PtPacket::Ptw {
                        payload,
                        fup_on_ptw: (other & 0x80) != 0,
                    });
                    i += 2 + pay_bytes;
                    continue;
                }
                _ => {}
            }
        }
        if (b0 & 0x03) == 0x03 {
            let mut value = u64::from(b0 >> 3);
            let mut exp = (b0 & 0x04) != 0;
            let mut shift = 5u32;
            i += 1;
            while exp {
                let ext = *bytes.get(i).ok_or("Truncated PT CYC packet")?;
                i += 1;
                if shift < 64 {
                    value |= u64::from(ext >> 1) << shift;
                }
                shift += 7;
                exp = (ext & 1) != 0;
            }
            packets.push(PtPacket::Cyc { value });
            continue;
        }
        if b0 == 0x59 {
            let ctc = *bytes.get(i + 1).ok_or("Truncated PT MTC packet")?;
            packets.push(PtPacket::Mtc { ctc });
            i += 2;
            continue;
        }
        if b0 == 0x19 {
            let raw = bytes.get(i + 1..i + 8).ok_or("Truncated PT TSC packet")?;
            let mut tsc = 0u64;
            for (k, &b) in raw.iter().enumerate() {
                tsc |= u64::from(b) << (k * 8);
            }
            packets.push(PtPacket::Tsc { tsc });
            i += 8;
            continue;
        }
        if b0 == 0x99 {
            let mode = *bytes.get(i + 1).ok_or("Truncated PT MODE packet")?;
            if (mode & 0xE0) == 0x20 {
                packets.push(PtPacket::ModeTsx {
                    in_tx: (mode & 0x01) != 0,
                    tx_abort: (mode & 0x02) != 0,
                });
            } else {
                packets.push(PtPacket::ModeExec {
                    is_64bit: (mode & 0x01) != 0,
                });
            }
            i += 2;
            continue;
        }
        // Short TNT-8: bit 0 is 0, non-zero byte (MSB stop-bit)
        if (b0 & 1) == 0 && b0 != 0 {
            let v = u64::from(b0 >> 1);
            if v > 0 {
                let msb = 63 - v.leading_zeros() as usize;
                packets.push(PtPacket::Tnt8 {
                    taken: unpack_tnt_bits(v, msb),
                });
            }
            i += 1;
            continue;
        }
        // TIP / TIP.PGE / TIP.PGD / FUP: low 5 bits identify packet, top 3 bits = IPBytes
        let op = b0 & 0x1F;
        let ip_bytes = b0 >> 5;
        i += 1;
        match op {
            0x0D => {
                let ip = decode_pt_ip(bytes, &mut i, ip_bytes, &mut last_ip)?.unwrap_or(last_ip);
                packets.push(PtPacket::Tip { ip });
            }
            0x11 => {
                let ip = decode_pt_ip(bytes, &mut i, ip_bytes, &mut last_ip)?.unwrap_or(last_ip);
                packets.push(PtPacket::TipPge { ip });
            }
            0x01 => {
                let ip = decode_pt_ip(bytes, &mut i, ip_bytes, &mut last_ip)?;
                packets.push(PtPacket::TipPgd { ip });
            }
            0x1D => {
                let ip = decode_pt_ip(bytes, &mut i, ip_bytes, &mut last_ip)?.unwrap_or(last_ip);
                packets.push(PtPacket::Fup { ip });
            }
            other => {
                return Err(format!(
                    "Unsupported Intel PT packet opcode 0x{other:02X} at offset {i}"
                ));
            }
        }
    }
    Ok(packets)
}

/// Deterministic helper to encode an Intel PT sample stream (PSB + TIP.PGE + TNT + TIP + FUP + PSBEND).
pub fn encode_intel_pt_sample(entry_pc: u64, branches: &[bool], indirect_target: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PT_PSB_PATTERN);
    out.extend_from_slice(&[0x02, 0x23]); // PSBEND
    out.extend_from_slice(&[0x99, 0x01]); // MODE.Exec 64-bit
    // TIP.PGE with full 64-bit IP (ip_bytes = 6 => (6 << 5) | 0x11 = 0xD1)
    out.push(0xD1);
    out.extend_from_slice(&entry_pc.to_le_bytes());

    if !branches.is_empty() {
        // Pack up to 6 bits per TNT-8
        for chunk in branches.chunks(6) {
            let mut val: u8 = 1 << chunk.len();
            for (idx, &t) in chunk.iter().enumerate() {
                if t {
                    val |= 1 << (chunk.len() - 1 - idx);
                }
            }
            out.push(val << 1);
        }
    }
    if indirect_target != 0 {
        // TIP with full 64-bit IP (ip_bytes = 6 => (6 << 5) | 0x0D = 0xCD)
        out.push(0xCD);
        out.extend_from_slice(&indirect_target.to_le_bytes());
        // FUP ((6 << 5) | 0x1D = 0xDD)
        out.push(0xDD);
        out.extend_from_slice(&indirect_target.to_le_bytes());
    }
    out
}

/// Walk linear/unconditional static CFG edges from `pc` until stopping at the next
/// conditional branch (`Flow::Conditional`) or unresolved indirect control transfer.
fn cfg_advance_until_branch(
    an: &Analysis,
    start_pc: u64,
    ret_stack: &mut Vec<u64>,
) -> Option<(u64, Flow, Option<u64>, u64)> {
    let mut pc = start_pc;
    for _ in 0..512 {
        let idx = an
            .instruction_index(pc)
            .filter(|&i| an.instruction_address_at(i) == Some(pc))?;
        let addr = an.instruction_address_at(idx)?;
        let size = an.instruction_size_at(idx)?;
        let flow = an.instruction_flow_at(idx)?;
        let target = an.instruction_target_at(idx);
        let fallthrough = addr.wrapping_add(u64::from(size));
        match flow {
            Flow::Linear => {
                pc = fallthrough;
            }
            Flow::Call => {
                if let Some(target) = target
                    && an
                        .instruction_index(target)
                        .is_some_and(|i| an.instruction_address_at(i) == Some(target))
                {
                    if ret_stack.len() < 64 {
                        ret_stack.push(fallthrough);
                    }
                    pc = target;
                    continue;
                }
                if target.is_none() {
                    return Some((addr, Flow::Call, None, fallthrough));
                }
                pc = fallthrough;
            }
            Flow::Jump => {
                if let Some(target) = target {
                    pc = target;
                } else {
                    return Some((addr, Flow::Jump, None, fallthrough));
                }
            }
            Flow::Return => {
                if let Some(ret_pc) = ret_stack.pop() {
                    pc = ret_pc;
                } else {
                    return Some((addr, Flow::Return, None, fallthrough));
                }
            }
            Flow::Conditional => {
                return Some((addr, Flow::Conditional, target, fallthrough));
            }
        }
    }
    None
}

/// Reconstruct an [`ExecutionTrace`] from Intel PT packets using static CFG walking when
/// `analysis` covers `X86_64`, falling back to heuristic step-through otherwise.
pub fn reconstruct_pt_trace(
    packets: &[PtPacket],
    analysis: Option<&Analysis>,
    trace_id: &str,
) -> ExecutionTrace {
    let mut events = Vec::new();
    let mut indirect_targets = Vec::new();
    let mut cur_pc = 0u64;
    let mut step = 0u64;
    let mut ret_stack = Vec::new();
    let mut pending_indirect_site: Option<u64> = None;
    let cfg_an = analysis.filter(|an| {
        matches!(
            an.layout.architecture,
            Architecture::X86_64 | Architecture::X86
        ) && an.instruction_count() > 0
    });

    for pkt in packets {
        match pkt {
            PtPacket::TipPge { ip } | PtPacket::Fup { ip } => {
                cur_pc = *ip;
                pending_indirect_site = cfg_an
                    .and_then(|an| cfg_advance_until_branch(an, cur_pc, &mut ret_stack))
                    .and_then(|(bpc, flow, tgt, _)| {
                        if tgt.is_none() && flow != Flow::Conditional {
                            Some(bpc)
                        } else {
                            None
                        }
                    });
                step += 1;
                events.push(TraceEvent {
                    step,
                    pc: cur_pc,
                    op: "pt_sync".into(),
                    ..Default::default()
                });
            }
            PtPacket::Tip { ip } => {
                let src_pc = pending_indirect_site
                    .take()
                    .or_else(|| {
                        cfg_an.and_then(|an| {
                            cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                                .map(|(bpc, _, _, _)| bpc)
                        })
                    })
                    .unwrap_or(cur_pc);
                cur_pc = *ip;
                step += 1;
                if src_pc != 0 {
                    indirect_targets.push((src_pc, cur_pc));
                }
                events.push(TraceEvent {
                    step,
                    pc: src_pc,
                    op: "pt_tip".into(),
                    branch_target: Some(cur_pc),
                    branch_taken: Some(true),
                    ..Default::default()
                });
                if let Some(an) = cfg_an
                    && let Some((bpc, flow, tgt, _)) =
                        cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                    && tgt.is_none()
                    && flow != Flow::Conditional
                {
                    pending_indirect_site = Some(bpc);
                }
            }
            PtPacket::Tnt8 { taken } | PtPacket::Tnt64 { taken } => {
                for &is_taken in taken {
                    step += 1;
                    if let Some(an) = cfg_an
                        && let Some((branch_pc, Flow::Conditional, tgt, fallthrough)) =
                            cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                    {
                        let next_pc = if is_taken {
                            tgt.unwrap_or(fallthrough)
                        } else {
                            fallthrough
                        };
                        events.push(TraceEvent {
                            step,
                            pc: branch_pc,
                            op: "pt_tnt".into(),
                            branch_target: Some(next_pc),
                            branch_taken: Some(is_taken),
                            ..Default::default()
                        });
                        cur_pc = next_pc;
                        pending_indirect_site =
                            cfg_advance_until_branch(an, cur_pc, &mut ret_stack).and_then(
                                |(bpc, flow, tgt2, _)| {
                                    if tgt2.is_none() && flow != Flow::Conditional {
                                        Some(bpc)
                                    } else {
                                        None
                                    }
                                },
                            );
                    } else {
                        let next_pc = analysis
                            .filter(|an| an.layout.architecture == Architecture::X86_64)
                            .and_then(|an| {
                                let range = an.instruction_range(
                                    cur_pc.saturating_add(1),
                                    cur_pc.saturating_add(0x1001),
                                );
                                an.instruction_address_at(range.start)
                                    .filter(|&a| a <= cur_pc.saturating_add(0x1000))
                            })
                            .unwrap_or_else(|| {
                                cur_pc.wrapping_add(if is_taken { 0x10 } else { 4 })
                            });
                        events.push(TraceEvent {
                            step,
                            pc: cur_pc,
                            op: "pt_tnt".into(),
                            branch_target: Some(next_pc),
                            branch_taken: Some(is_taken),
                            ..Default::default()
                        });
                        cur_pc = next_pc;
                    }
                }
            }
            _ => {}
        }
    }

    let function_addr = events.first().map(|e| e.pc).unwrap_or(0);
    ExecutionTrace {
        trace_id: trace_id.to_owned(),
        architecture: Architecture::X86_64,
        function_addr,
        source: TraceSourceKind::JsonlImport,
        input_regs: BTreeMap::new(),
        return_value: 0,
        total_steps: events.len(),
        unlifted_steps: 0,
        events,
        indirect_targets,
        recovered_strings: Vec::new(),
    }
}

/// Mapped executable segment recorded in a Linux `perf.data` (`PERF_RECORD_MMAP`/`MMAP2`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PerfMmapRecord {
    pub pid: u32,
    pub tid: u32,
    pub addr: u64,
    pub len: u64,
    pub pgoff: u64,
    pub filename: String,
}

/// Hardware AUX trace slice from `PERF_RECORD_AUXTRACE`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PerfAuxChunk {
    pub offset: u64,
    pub reference: u64,
    pub idx: u32,
    pub tid: u32,
    pub cpu: u32,
    pub size: usize,
}

/// Sideband process/context-switch event parsed from Linux `perf.data`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PerfSidebandEvent {
    Fork {
        pid: u32,
        ppid: u32,
        tid: u32,
        ptid: u32,
        time: u64,
    },
    Exit {
        pid: u32,
        ppid: u32,
        tid: u32,
        ptid: u32,
        time: u64,
    },
    ContextSwitch {
        is_out: bool,
        next_prev_pid: Option<u32>,
        next_prev_tid: Option<u32>,
    },
}

/// Parsed Linux `perf.data` (`PERFILE2`) container with `MMAP`/`MMAP2`, sideband events, and per-CPU AUX bytes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PerfDataAux {
    pub mmaps: Vec<PerfMmapRecord>,
    pub aux_chunks: Vec<PerfAuxChunk>,
    pub aux_bytes: Vec<u8>,
    #[serde(default)]
    pub aux_by_cpu: BTreeMap<u32, Vec<u8>>,
    #[serde(default)]
    pub sideband_events: Vec<PerfSidebandEvent>,
}

const PERF_RECORD_MMAP: u32 = 1;
const PERF_RECORD_EXIT: u32 = 4;
const PERF_RECORD_FORK: u32 = 7;
const PERF_RECORD_MMAP2: u32 = 10;
const PERF_RECORD_AUXTRACE: u32 = 11;
const PERF_RECORD_SWITCH: u32 = 14;
const PERF_RECORD_SWITCH_CPU_WIDE: u32 = 15;
const PERF_RECORD_MISC_SWITCH_OUT: u16 = 0x2000;

fn read_cstr_lossy(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// Parse a real Linux `perf.data` (`PERFILE2`) stream and extract `MMAP`/`MMAP2` mappings plus
/// concatenated hardware Intel PT / CoreSight ETMv4 AUX trace buffers (`PERF_RECORD_AUXTRACE`).
pub fn parse_perf_data_aux(bytes: &[u8]) -> Result<PerfDataAux, String> {
    if bytes.len() < 104 || &bytes[0..8] != b"PERFILE2" {
        return Err("Not a valid Linux perf.data (PERFILE2) file".into());
    }
    let data_offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let data_size = u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize;
    let data_end = data_offset
        .checked_add(data_size)
        .filter(|&end| end <= bytes.len())
        .ok_or("perf.data data section exceeds file bounds")?;

    let mut out = PerfDataAux::default();
    let mut cursor = data_offset;
    while cursor + 8 <= data_end {
        let rec_type = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
        let rec_misc = u16::from_le_bytes(bytes[cursor + 4..cursor + 6].try_into().unwrap());
        let rec_size =
            u16::from_le_bytes(bytes[cursor + 6..cursor + 8].try_into().unwrap()) as usize;
        if rec_size < 8 || cursor + rec_size > data_end {
            return Err(format!("Corrupt perf.data record at offset 0x{cursor:X}"));
        }
        let body = &bytes[cursor..cursor + rec_size];
        cursor += rec_size;

        match rec_type {
            PERF_RECORD_MMAP if rec_size > 40 => {
                out.mmaps.push(PerfMmapRecord {
                    pid: u32::from_le_bytes(body[8..12].try_into().unwrap()),
                    tid: u32::from_le_bytes(body[12..16].try_into().unwrap()),
                    addr: u64::from_le_bytes(body[16..24].try_into().unwrap()),
                    len: u64::from_le_bytes(body[24..32].try_into().unwrap()),
                    pgoff: u64::from_le_bytes(body[32..40].try_into().unwrap()),
                    filename: read_cstr_lossy(&body[40..]),
                });
            }
            PERF_RECORD_FORK if rec_size >= 32 => {
                out.sideband_events.push(PerfSidebandEvent::Fork {
                    pid: u32::from_le_bytes(body[8..12].try_into().unwrap()),
                    ppid: u32::from_le_bytes(body[12..16].try_into().unwrap()),
                    tid: u32::from_le_bytes(body[16..20].try_into().unwrap()),
                    ptid: u32::from_le_bytes(body[20..24].try_into().unwrap()),
                    time: u64::from_le_bytes(body[24..32].try_into().unwrap()),
                });
            }
            PERF_RECORD_EXIT if rec_size >= 32 => {
                out.sideband_events.push(PerfSidebandEvent::Exit {
                    pid: u32::from_le_bytes(body[8..12].try_into().unwrap()),
                    ppid: u32::from_le_bytes(body[12..16].try_into().unwrap()),
                    tid: u32::from_le_bytes(body[16..20].try_into().unwrap()),
                    ptid: u32::from_le_bytes(body[20..24].try_into().unwrap()),
                    time: u64::from_le_bytes(body[24..32].try_into().unwrap()),
                });
            }
            PERF_RECORD_MMAP2 if rec_size > 72 => {
                out.mmaps.push(PerfMmapRecord {
                    pid: u32::from_le_bytes(body[8..12].try_into().unwrap()),
                    tid: u32::from_le_bytes(body[12..16].try_into().unwrap()),
                    addr: u64::from_le_bytes(body[16..24].try_into().unwrap()),
                    len: u64::from_le_bytes(body[24..32].try_into().unwrap()),
                    pgoff: u64::from_le_bytes(body[32..40].try_into().unwrap()),
                    filename: read_cstr_lossy(&body[72..]),
                });
            }
            PERF_RECORD_SWITCH => {
                out.sideband_events.push(PerfSidebandEvent::ContextSwitch {
                    is_out: (rec_misc & PERF_RECORD_MISC_SWITCH_OUT) != 0,
                    next_prev_pid: None,
                    next_prev_tid: None,
                });
            }
            PERF_RECORD_SWITCH_CPU_WIDE if rec_size >= 16 => {
                out.sideband_events.push(PerfSidebandEvent::ContextSwitch {
                    is_out: (rec_misc & PERF_RECORD_MISC_SWITCH_OUT) != 0,
                    next_prev_pid: Some(u32::from_le_bytes(body[8..12].try_into().unwrap())),
                    next_prev_tid: Some(u32::from_le_bytes(body[12..16].try_into().unwrap())),
                });
            }
            PERF_RECORD_AUXTRACE if rec_size >= 48 => {
                let aux_size = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                let aux_end = cursor
                    .checked_add(aux_size)
                    .filter(|&end| end <= data_end)
                    .ok_or("perf.data PERF_RECORD_AUXTRACE payload exceeds data section")?;
                let cpu = u32::from_le_bytes(body[40..44].try_into().unwrap());
                out.aux_chunks.push(PerfAuxChunk {
                    offset: u64::from_le_bytes(body[16..24].try_into().unwrap()),
                    reference: u64::from_le_bytes(body[24..32].try_into().unwrap()),
                    idx: u32::from_le_bytes(body[32..36].try_into().unwrap()),
                    tid: u32::from_le_bytes(body[36..40].try_into().unwrap()),
                    cpu,
                    size: aux_size,
                });
                let chunk_slice = &bytes[cursor..aux_end];
                out.aux_bytes.extend_from_slice(chunk_slice);
                out.aux_by_cpu
                    .entry(cpu)
                    .or_default()
                    .extend_from_slice(chunk_slice);
                cursor = aux_end;
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Build a deterministic Linux `perf.data` (`PERFILE2`) container wrapping `MMAP2` + `AUXTRACE` bytes.
pub fn build_synthetic_perf_data(mmaps: &[PerfMmapRecord], aux_bytes: &[u8]) -> Vec<u8> {
    let mut data_sec = Vec::new();
    for m in mmaps {
        let mut name = m.filename.as_bytes().to_vec();
        name.push(0);
        while !name.len().is_multiple_of(8) {
            name.push(0);
        }
        let rec_size = (72 + name.len()) as u16;
        data_sec.extend_from_slice(&PERF_RECORD_MMAP2.to_le_bytes());
        data_sec.extend_from_slice(&2u16.to_le_bytes()); // PERF_RECORD_MISC_USER
        data_sec.extend_from_slice(&rec_size.to_le_bytes());
        data_sec.extend_from_slice(&m.pid.to_le_bytes());
        data_sec.extend_from_slice(&m.tid.to_le_bytes());
        data_sec.extend_from_slice(&m.addr.to_le_bytes());
        data_sec.extend_from_slice(&m.len.to_le_bytes());
        data_sec.extend_from_slice(&m.pgoff.to_le_bytes());
        data_sec.extend_from_slice(&[0u8; 32]); // maj, min, ino, ino_gen, prot, flags
        data_sec.extend_from_slice(&name);
    }

    // PERF_RECORD_AUXTRACE header (48B) immediately followed by aux_bytes
    data_sec.extend_from_slice(&PERF_RECORD_AUXTRACE.to_le_bytes());
    data_sec.extend_from_slice(&0u16.to_le_bytes());
    data_sec.extend_from_slice(&48u16.to_le_bytes());
    data_sec.extend_from_slice(&(aux_bytes.len() as u64).to_le_bytes());
    data_sec.extend_from_slice(&0u64.to_le_bytes());
    data_sec.extend_from_slice(&1u64.to_le_bytes());
    data_sec.extend_from_slice(&0u32.to_le_bytes());
    data_sec.extend_from_slice(&mmaps.first().map(|m| m.tid).unwrap_or(1).to_le_bytes());
    data_sec.extend_from_slice(&0u32.to_le_bytes());
    data_sec.extend_from_slice(&0u32.to_le_bytes());
    data_sec.extend_from_slice(aux_bytes);

    let mut out = vec![0u8; 104];
    out[0..8].copy_from_slice(b"PERFILE2");
    out[8..16].copy_from_slice(&104u64.to_le_bytes()); // header size
    out[16..24].copy_from_slice(&128u64.to_le_bytes()); // attr size
    out[40..48].copy_from_slice(&104u64.to_le_bytes()); // data offset
    out[48..56].copy_from_slice(&(data_sec.len() as u64).to_le_bytes()); // data size
    out.extend_from_slice(&data_sec);
    out
}

/// Build a multi-CPU Linux `perf.data` (`PERFILE2`) container with `MMAP2`, `FORK`/`EXIT`/`SWITCH`
/// sideband records, and per-CPU `PERF_RECORD_AUXTRACE` slices `(cpu, tid, aux_bytes)`.
pub fn build_synthetic_perf_data_multicpu(
    mmaps: &[PerfMmapRecord],
    aux_by_cpu: &[(u32, u32, &[u8])],
    sideband: &[PerfSidebandEvent],
) -> Vec<u8> {
    let mut data_sec = Vec::new();
    for m in mmaps {
        let mut name = m.filename.as_bytes().to_vec();
        name.push(0);
        while !name.len().is_multiple_of(8) {
            name.push(0);
        }
        let rec_size = (72 + name.len()) as u16;
        data_sec.extend_from_slice(&PERF_RECORD_MMAP2.to_le_bytes());
        data_sec.extend_from_slice(&2u16.to_le_bytes());
        data_sec.extend_from_slice(&rec_size.to_le_bytes());
        data_sec.extend_from_slice(&m.pid.to_le_bytes());
        data_sec.extend_from_slice(&m.tid.to_le_bytes());
        data_sec.extend_from_slice(&m.addr.to_le_bytes());
        data_sec.extend_from_slice(&m.len.to_le_bytes());
        data_sec.extend_from_slice(&m.pgoff.to_le_bytes());
        data_sec.extend_from_slice(&[0u8; 32]);
        data_sec.extend_from_slice(&name);
    }

    for ev in sideband {
        match ev {
            PerfSidebandEvent::Fork {
                pid,
                ppid,
                tid,
                ptid,
                time,
            } => {
                data_sec.extend_from_slice(&PERF_RECORD_FORK.to_le_bytes());
                data_sec.extend_from_slice(&0u16.to_le_bytes());
                data_sec.extend_from_slice(&32u16.to_le_bytes());
                data_sec.extend_from_slice(&pid.to_le_bytes());
                data_sec.extend_from_slice(&ppid.to_le_bytes());
                data_sec.extend_from_slice(&tid.to_le_bytes());
                data_sec.extend_from_slice(&ptid.to_le_bytes());
                data_sec.extend_from_slice(&time.to_le_bytes());
            }
            PerfSidebandEvent::Exit {
                pid,
                ppid,
                tid,
                ptid,
                time,
            } => {
                data_sec.extend_from_slice(&PERF_RECORD_EXIT.to_le_bytes());
                data_sec.extend_from_slice(&0u16.to_le_bytes());
                data_sec.extend_from_slice(&32u16.to_le_bytes());
                data_sec.extend_from_slice(&pid.to_le_bytes());
                data_sec.extend_from_slice(&ppid.to_le_bytes());
                data_sec.extend_from_slice(&tid.to_le_bytes());
                data_sec.extend_from_slice(&ptid.to_le_bytes());
                data_sec.extend_from_slice(&time.to_le_bytes());
            }
            PerfSidebandEvent::ContextSwitch {
                is_out,
                next_prev_pid,
                next_prev_tid,
            } => {
                let misc = if *is_out {
                    PERF_RECORD_MISC_SWITCH_OUT
                } else {
                    0
                };
                if let (Some(p), Some(t)) = (next_prev_pid, next_prev_tid) {
                    data_sec.extend_from_slice(&PERF_RECORD_SWITCH_CPU_WIDE.to_le_bytes());
                    data_sec.extend_from_slice(&misc.to_le_bytes());
                    data_sec.extend_from_slice(&16u16.to_le_bytes());
                    data_sec.extend_from_slice(&p.to_le_bytes());
                    data_sec.extend_from_slice(&t.to_le_bytes());
                } else {
                    data_sec.extend_from_slice(&PERF_RECORD_SWITCH.to_le_bytes());
                    data_sec.extend_from_slice(&misc.to_le_bytes());
                    data_sec.extend_from_slice(&8u16.to_le_bytes());
                }
            }
        }
    }

    for (idx, &(cpu, tid, slice)) in aux_by_cpu.iter().enumerate() {
        data_sec.extend_from_slice(&PERF_RECORD_AUXTRACE.to_le_bytes());
        data_sec.extend_from_slice(&0u16.to_le_bytes());
        data_sec.extend_from_slice(&48u16.to_le_bytes());
        data_sec.extend_from_slice(&(slice.len() as u64).to_le_bytes());
        data_sec.extend_from_slice(&0u64.to_le_bytes());
        data_sec.extend_from_slice(&((idx as u64) + 1).to_le_bytes());
        data_sec.extend_from_slice(&(idx as u32).to_le_bytes());
        data_sec.extend_from_slice(&tid.to_le_bytes());
        data_sec.extend_from_slice(&cpu.to_le_bytes());
        data_sec.extend_from_slice(&0u32.to_le_bytes());
        data_sec.extend_from_slice(slice);
    }

    let mut out = vec![0u8; 104];
    out[0..8].copy_from_slice(b"PERFILE2");
    out[8..16].copy_from_slice(&104u64.to_le_bytes());
    out[16..24].copy_from_slice(&128u64.to_le_bytes());
    out[40..48].copy_from_slice(&104u64.to_le_bytes());
    out[48..56].copy_from_slice(&(data_sec.len() as u64).to_le_bytes());
    out.extend_from_slice(&data_sec);
    out
}

/// ARM CoreSight ETMv4 Synchronization pattern (`0x00` * 11 + `0x80`).
pub const ETMV4_ASYNC_PATTERN: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80];

/// Decoded ARM CoreSight ETMv4 packet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Etmv4Packet {
    ASync,
    TraceInfo,
    TraceOn,
    Context { el: u8, is_64bit: bool },
    Address64 { address: u64 },
    Address32 { address: u32 },
    Atom { executed: Vec<bool> },
}

fn etmv4_push_addr(regs: &mut [u64; 3], addr: u64) {
    regs[2] = regs[1];
    regs[1] = regs[0];
    regs[0] = addr;
}

fn etmv4_unpack_long32(b: &[u8], is1: bool) -> u32 {
    if is1 {
        ((u32::from(b[0] & 0x7F)) << 1)
            | (u32::from(b[1]) << 8)
            | (u32::from(b[2]) << 16)
            | (u32::from(b[3]) << 24)
    } else {
        ((u32::from(b[0] & 0x7F)) << 2)
            | ((u32::from(b[1] & 0x7F)) << 9)
            | (u32::from(b[2]) << 16)
            | (u32::from(b[3]) << 24)
    }
}

fn etmv4_pack_long64_is0(addr: u64) -> [u8; 8] {
    [
        ((addr >> 2) & 0x7F) as u8,
        ((addr >> 9) & 0x7F) as u8,
        ((addr >> 16) & 0xFF) as u8,
        ((addr >> 24) & 0xFF) as u8,
        ((addr >> 32) & 0xFF) as u8,
        ((addr >> 40) & 0xFF) as u8,
        ((addr >> 48) & 0xFF) as u8,
        ((addr >> 56) & 0xFF) as u8,
    ]
}

/// Pure-Rust ARM CoreSight ETMv4 (ARM IHI 0064) binary trace packet decoder.
pub fn decode_coresight_etmv4(bytes: &[u8]) -> Result<Vec<Etmv4Packet>, String> {
    let mut packets = Vec::new();
    let mut i = 0usize;
    let mut addr_regs = [0u64; 3];
    while i < bytes.len() {
        if bytes[i..].starts_with(&ETMV4_ASYNC_PATTERN) {
            packets.push(Etmv4Packet::ASync);
            i += 12;
            continue;
        }
        let b0 = bytes[i];
        match b0 {
            0x01 => {
                // TraceInfo (header + info byte)
                let info = *bytes.get(i + 1).ok_or("Truncated ETMv4 TraceInfo")?;
                let mut skip = 2usize;
                if (info & 0x01) != 0 {
                    skip += 4; // optional spec/cycthresh
                }
                if i + skip > bytes.len() {
                    return Err("Truncated ETMv4 TraceInfo payload".into());
                }
                packets.push(Etmv4Packet::TraceInfo);
                i += skip;
            }
            0x04 => {
                packets.push(Etmv4Packet::TraceOn);
                i += 1;
            }
            0x80 | 0x81 => {
                let ctx = *bytes.get(i + 1).ok_or("Truncated ETMv4 Context")?;
                packets.push(Etmv4Packet::Context {
                    el: ctx & 0x3,
                    is_64bit: (ctx & 0x10) != 0,
                });
                i += 2;
            }
            0x90..=0x92 => {
                // Exact Match Address (ARM IHI 0064 3-entry address register history)
                let qe = (b0 - 0x90) as usize;
                let addr = addr_regs[qe];
                if qe == 1 {
                    addr_regs.swap(0, 1);
                } else if qe == 2 {
                    addr_regs.rotate_right(1);
                }
                packets.push(Etmv4Packet::Address64 { address: addr });
                i += 1;
            }
            0x95 | 0x96 => {
                // Short Address (ARM IHI 0064 variable 1- or 2-byte continuation bit-packed)
                let is1 = b0 == 0x96;
                let pb0 = *bytes.get(i + 1).ok_or("Truncated ETMv4 ShortAddress")?;
                let next_addr = if (pb0 & 0x80) != 0 {
                    let pb1 = *bytes
                        .get(i + 2)
                        .ok_or("Truncated ETMv4 2-byte ShortAddress")?;
                    i += 3;
                    if is1 {
                        (addr_regs[0] & !0xFFFF)
                            | (u64::from(pb0 & 0x7F) << 1)
                            | (u64::from(pb1) << 8)
                    } else {
                        (addr_regs[0] & !0x1_FFFF)
                            | (u64::from(pb0 & 0x7F) << 2)
                            | (u64::from(pb1) << 9)
                    }
                } else {
                    i += 2;
                    if is1 {
                        (addr_regs[0] & !0xFF) | (u64::from(pb0 & 0x7F) << 1)
                    } else {
                        (addr_regs[0] & !0x1FF) | (u64::from(pb0 & 0x7F) << 2)
                    }
                };
                etmv4_push_addr(&mut addr_regs, next_addr);
                packets.push(Etmv4Packet::Address64 { address: next_addr });
            }
            0x9A | 0x9B => {
                // Long Address 32-bit (ARM IHI 0064 bit-packed IS0/IS1)
                let slice = bytes
                    .get(i + 1..i + 5)
                    .ok_or("Truncated ETMv4 LongAddress32")?;
                let address = etmv4_unpack_long32(slice, b0 == 0x9B);
                let full = (addr_regs[0] & !0xFFFF_FFFF) | u64::from(address);
                etmv4_push_addr(&mut addr_regs, full);
                packets.push(Etmv4Packet::Address32 { address });
                i += 5;
            }
            0x9D | 0x9E => {
                // Long Address 64-bit (ARM IHI 0064 bit-packed IS0/IS1)
                let slice = bytes
                    .get(i + 1..i + 9)
                    .ok_or("Truncated ETMv4 LongAddress64")?;
                let lo = u64::from(etmv4_unpack_long32(&slice[0..4], b0 == 0x9E));
                let hi = u64::from(u32::from_le_bytes(slice[4..8].try_into().unwrap()));
                let address = (hi << 32) | lo;
                etmv4_push_addr(&mut addr_regs, address);
                packets.push(Etmv4Packet::Address64 { address });
                i += 9;
            }
            // Atom Format 1 (0xF6..=0xF7): 1 atom (bit 0: 1=E, 0=N)
            0xF6 | 0xF7 => {
                packets.push(Etmv4Packet::Atom {
                    executed: vec![(b0 & 1) != 0],
                });
                i += 1;
            }
            // Atom Format 2 (0xD8..=0xDB): 2 atoms
            0xD8..=0xDB => {
                packets.push(Etmv4Packet::Atom {
                    executed: vec![(b0 & 1) != 0, (b0 & 2) != 0],
                });
                i += 1;
            }
            // Atom Format 3 (0xF8..=0xFF): 3 atoms
            0xF8..=0xFF => {
                packets.push(Etmv4Packet::Atom {
                    executed: vec![(b0 & 1) != 0, (b0 & 2) != 0, (b0 & 4) != 0],
                });
                i += 1;
            }
            // Atom Format 6 (0xC0..=0xD4): N E-atoms followed by 1 N/E atom
            0xC0..=0xD4 => {
                let count = ((b0 & 0x1F) as usize) + 1;
                let mut executed = vec![true; count];
                if b0 >= 0xD0 {
                    executed.push(false);
                }
                packets.push(Etmv4Packet::Atom { executed });
                i += 1;
            }
            other => {
                return Err(format!(
                    "Unsupported ETMv4 packet 0x{other:02X} at offset {i}"
                ));
            }
        }
    }
    Ok(packets)
}

/// Encode a deterministic ARM CoreSight ETMv4 sample stream (`ASync + TraceInfo + TraceOn + IHI 0064 Addr64 + Atoms`).
pub fn encode_etmv4_sample(entry_pc: u64, atoms: &[bool], branch_target: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ETMV4_ASYNC_PATTERN);
    out.extend_from_slice(&[0x01, 0x00]); // TraceInfo
    out.push(0x04); // TraceOn
    out.extend_from_slice(&[0x81, 0x10]); // Context EL0 AArch64
    out.push(0x9D);
    out.extend_from_slice(&etmv4_pack_long64_is0(entry_pc));
    for &e in atoms {
        out.push(if e { 0xF7 } else { 0xF6 });
    }
    if branch_target != 0 {
        out.push(0x9D);
        out.extend_from_slice(&etmv4_pack_long64_is0(branch_target));
    }
    out
}

/// Reconstruct an [`ExecutionTrace`] from ARM CoreSight ETMv4 packets without static CFG.
pub fn reconstruct_etmv4_trace(packets: &[Etmv4Packet], trace_id: &str) -> ExecutionTrace {
    reconstruct_etmv4_trace_with_analysis(packets, None, trace_id)
}

/// Reconstruct an [`ExecutionTrace`] from ARM CoreSight ETMv4 packets, using ARM64 static CFG
/// edges when `analysis` is provided.
pub fn reconstruct_etmv4_trace_with_analysis(
    packets: &[Etmv4Packet],
    analysis: Option<&Analysis>,
    trace_id: &str,
) -> ExecutionTrace {
    let mut events = Vec::new();
    let mut indirect_targets = Vec::new();
    let mut cur_pc = 0u64;
    let mut step = 0u64;
    let mut ret_stack = Vec::new();
    let mut pending_indirect_site: Option<u64> = None;
    let cfg_an = analysis
        .filter(|an| an.layout.architecture == Architecture::Arm64 && an.instruction_count() > 0);

    for pkt in packets {
        match pkt {
            Etmv4Packet::Address64 { address } => {
                let prev = pending_indirect_site
                    .take()
                    .or_else(|| {
                        cfg_an.and_then(|an| {
                            if cur_pc != 0 {
                                cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                                    .map(|(bpc, _, _, _)| bpc)
                            } else {
                                None
                            }
                        })
                    })
                    .unwrap_or(cur_pc);
                cur_pc = *address;
                step += 1;
                if prev != 0 {
                    indirect_targets.push((prev, cur_pc));
                }
                events.push(TraceEvent {
                    step,
                    pc: cur_pc,
                    op: "etmv4_addr".into(),
                    branch_target: if prev != 0 { Some(cur_pc) } else { None },
                    ..Default::default()
                });
                if let Some(an) = cfg_an
                    && let Some((bpc, flow, tgt, _)) =
                        cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                    && tgt.is_none()
                    && flow != Flow::Conditional
                {
                    pending_indirect_site = Some(bpc);
                }
            }
            Etmv4Packet::Address32 { address } => {
                cur_pc = u64::from(*address);
                step += 1;
                events.push(TraceEvent {
                    step,
                    pc: cur_pc,
                    op: "etmv4_addr32".into(),
                    ..Default::default()
                });
            }
            Etmv4Packet::Atom { executed } => {
                for &ex in executed {
                    step += 1;
                    if let Some(an) = cfg_an
                        && let Some((branch_pc, Flow::Conditional, tgt, fallthrough)) =
                            cfg_advance_until_branch(an, cur_pc, &mut ret_stack)
                    {
                        let next_pc = if ex {
                            tgt.unwrap_or(fallthrough)
                        } else {
                            fallthrough
                        };
                        events.push(TraceEvent {
                            step,
                            pc: branch_pc,
                            op: if ex { "etmv4_atom_e" } else { "etmv4_atom_n" }.into(),
                            branch_target: Some(next_pc),
                            branch_taken: Some(ex),
                            ..Default::default()
                        });
                        cur_pc = next_pc;
                        pending_indirect_site =
                            cfg_advance_until_branch(an, cur_pc, &mut ret_stack).and_then(
                                |(bpc, flow, tgt2, _)| {
                                    if tgt2.is_none() && flow != Flow::Conditional {
                                        Some(bpc)
                                    } else {
                                        None
                                    }
                                },
                            );
                    } else {
                        events.push(TraceEvent {
                            step,
                            pc: cur_pc,
                            op: if ex { "etmv4_atom_e" } else { "etmv4_atom_n" }.into(),
                            branch_taken: Some(ex),
                            ..Default::default()
                        });
                        cur_pc = cur_pc.wrapping_add(4);
                    }
                }
            }
            _ => {}
        }
    }

    ExecutionTrace {
        trace_id: trace_id.to_owned(),
        architecture: Architecture::Arm64,
        function_addr: events.first().map(|e| e.pc).unwrap_or(0),
        source: TraceSourceKind::JsonlImport,
        input_regs: BTreeMap::new(),
        return_value: 0,
        total_steps: events.len(),
        unlifted_steps: 0,
        events,
        indirect_targets,
        recovered_strings: Vec::new(),
    }
}

pub const HZTT_MAGIC: [u8; 4] = *b"HZTT";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TtdMemWrite {
    pub addr: u64,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TtdMemRead {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TtdStepEvent {
    pub seq: u64,
    pub tid: u64,
    pub pc: u64,
    #[serde(default)]
    pub reg_deltas: BTreeMap<String, (u64, u64)>, // reg -> (old, new)
    #[serde(default)]
    pub mem_writes: Vec<TtdMemWrite>,
    #[serde(default)]
    pub mem_reads: Vec<TtdMemRead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indirect_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TtdTrace {
    pub trace_id: String,
    pub architecture: Architecture,
    pub initial_regs: BTreeMap<String, u64>,
    pub initial_memory: BTreeMap<u64, Vec<u8>>,
    pub events: Vec<TtdStepEvent>,
}

impl TtdTrace {
    pub fn encode_hztt(&self) -> Result<Vec<u8>, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(8 + json.len());
        out.extend_from_slice(&HZTT_MAGIC);
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        Ok(out)
    }

    pub fn decode_hztt(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 8 || bytes[..4] != HZTT_MAGIC {
            return Err("Invalid HZTT time-travel container magic.".into());
        }
        let len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let payload = bytes
            .get(8..8 + len)
            .ok_or("Truncated HZTT time-travel payload.")?;
        serde_json::from_slice(payload).map_err(|e| format!("Corrupt HZTT payload: {e}"))
    }

    pub fn from_execution_trace(trace: &ExecutionTrace) -> Self {
        let mut prev_regs = trace.input_regs.clone();
        let mut events = Vec::with_capacity(trace.events.len());
        for (idx, ev) in trace.events.iter().enumerate() {
            let mut reg_deltas = BTreeMap::new();
            for (k, &new_v) in &ev.regs_snapshot {
                let old_v = prev_regs.get(k).copied().unwrap_or(0);
                if old_v != new_v || !prev_regs.contains_key(k) {
                    reg_deltas.insert(k.clone(), (old_v, new_v));
                    prev_regs.insert(k.clone(), new_v);
                }
            }
            if let (Some(reg), Some(val)) = (&ev.dst_reg, ev.dst_val) {
                let old_v = prev_regs.get(reg).copied().unwrap_or(0);
                reg_deltas.insert(reg.clone(), (old_v, val));
                prev_regs.insert(reg.clone(), val);
            }
            let mut mem_writes = Vec::new();
            let mut mem_reads = Vec::new();
            if let (Some(addr), Some(val)) = (ev.mem_addr, ev.mem_val) {
                let width = ev
                    .insn_text
                    .as_deref()
                    .and_then(|s| s.split(';').find_map(|p| p.strip_prefix("mem_w=")))
                    .and_then(|w| w.parse::<usize>().ok())
                    .unwrap_or(8)
                    .clamp(1, 8);
                let raw = val.to_le_bytes();
                if ev.is_mem_write {
                    mem_writes.push(TtdMemWrite {
                        addr,
                        old_bytes: vec![0; width],
                        new_bytes: raw[..width].to_vec(),
                    });
                } else {
                    mem_reads.push(TtdMemRead {
                        addr,
                        bytes: raw[..width].to_vec(),
                    });
                }
            }
            events.push(TtdStepEvent {
                seq: idx as u64,
                tid: 1,
                pc: ev.pc,
                reg_deltas,
                mem_writes,
                mem_reads,
                indirect_target: ev.branch_target.filter(|_| {
                    ev.op.contains("tip")
                        || ev.op.contains("ind")
                        || trace.indirect_targets.iter().any(|&(s, _)| s == ev.pc)
                }),
                note: ev.insn_text.clone(),
            });
        }
        Self {
            trace_id: trace.trace_id.clone(),
            architecture: trace.architecture,
            initial_regs: trace.input_regs.clone(),
            initial_memory: BTreeMap::new(),
            events,
        }
    }

    /// Build a [`TtdTrace`] time-travel timeline from captured `zeus-probe` `ZEUSPRB1` ring events.
    pub fn from_probe_events(
        events: &[crate::probe::ProbeEventRecord],
        architecture: Architecture,
        trace_id: &str,
    ) -> Self {
        use crate::probe::ProbeEventKind;
        let is_arm = matches!(architecture, Architecture::Arm64 | Architecture::Arm);
        let arg_names: [&str; 8] = if is_arm {
            ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
        } else {
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11"]
        };
        let ret_reg = if is_arm { "x0" } else { "rax" };
        let pc_reg = if is_arm { "pc" } else { "rip" };
        let mut last_regs_by_tid: BTreeMap<u64, BTreeMap<String, u64>> = BTreeMap::new();
        let mut ttd_events = Vec::with_capacity(events.len());
        let mut initial_regs = BTreeMap::new();

        for (idx, ev) in events.iter().enumerate() {
            let tid = if ev.tid == 0 { 1 } else { ev.tid };
            let prev_regs = last_regs_by_tid.entry(tid).or_default();
            let mut reg_deltas = BTreeMap::new();

            let old_pc = prev_regs.get(pc_reg).copied().unwrap_or(0);
            if old_pc != ev.pc || !prev_regs.contains_key(pc_reg) {
                reg_deltas.insert(pc_reg.to_string(), (old_pc, ev.pc));
                prev_regs.insert(pc_reg.to_string(), ev.pc);
            }

            match ev.event_kind {
                ProbeEventKind::Enter | ProbeEventKind::IndirectCall | ProbeEventKind::Syscall => {
                    for (slot, name) in arg_names.iter().enumerate() {
                        let new_v = ev.args[slot];
                        let old_v = prev_regs.get(*name).copied().unwrap_or(0);
                        if old_v != new_v || (idx == 0 && new_v != 0) {
                            reg_deltas.insert((*name).to_string(), (old_v, new_v));
                            prev_regs.insert((*name).to_string(), new_v);
                        }
                    }
                }
                ProbeEventKind::Leave => {
                    let old_v = prev_regs.get(ret_reg).copied().unwrap_or(0);
                    reg_deltas.insert(ret_reg.to_string(), (old_v, ev.ret_val));
                    prev_regs.insert(ret_reg.to_string(), ev.ret_val);
                }
                ProbeEventKind::HeapAlloc | ProbeEventKind::DecryptedBuffer => {
                    let old_v = prev_regs.get(ret_reg).copied().unwrap_or(0);
                    if ev.ret_val != 0 {
                        reg_deltas.insert(ret_reg.to_string(), (old_v, ev.ret_val));
                        prev_regs.insert(ret_reg.to_string(), ev.ret_val);
                    }
                }
                ProbeEventKind::MemWrite | ProbeEventKind::BasicBlock => {}
            }

            if idx == 0 {
                initial_regs.insert(pc_reg.to_string(), ev.pc);
            }

            let note = if matches!(ev.event_kind, ProbeEventKind::MemWrite) {
                Some("stalk_mem_write".to_owned())
            } else if matches!(ev.event_kind, ProbeEventKind::BasicBlock) {
                Some("stalk_bb".to_owned())
            } else if !ev.payload.is_empty() {
                Some(String::from_utf8_lossy(&ev.payload).into_owned())
            } else {
                Some(format!("{:?} hook_id={}", ev.event_kind, ev.hook_id))
            };

            let mut mem_reads = Vec::new();
            let mut mem_writes = Vec::new();
            if matches!(ev.event_kind, ProbeEventKind::MemWrite)
                && ev.args[0] != 0
                && ev.payload.len() >= 2
                && ev.payload.len().is_multiple_of(2)
            {
                let half = ev.payload.len() / 2;
                mem_writes.push(TtdMemWrite {
                    addr: ev.args[0],
                    old_bytes: ev.payload[..half].to_vec(),
                    new_bytes: ev.payload[half..].to_vec(),
                });
            } else if matches!(ev.event_kind, ProbeEventKind::DecryptedBuffer)
                && !ev.payload.is_empty()
            {
                let addr = if ev.ret_val != 0 {
                    ev.ret_val
                } else {
                    ev.args[0]
                };
                mem_writes.push(TtdMemWrite {
                    addr,
                    old_bytes: vec![0; ev.payload.len()],
                    new_bytes: ev.payload.clone(),
                });
            } else if !ev.payload.is_empty() && ev.args[0] >= 0x10000 {
                mem_reads.push(TtdMemRead {
                    addr: ev.args[0],
                    bytes: ev.payload.clone(),
                });
            }

            ttd_events.push(TtdStepEvent {
                seq: idx as u64,
                tid,
                pc: ev.pc,
                reg_deltas,
                mem_writes,
                mem_reads,
                indirect_target: if ev.indirect_target != 0 {
                    Some(ev.indirect_target)
                } else {
                    None
                },
                note,
            });
        }

        Self {
            trace_id: trace_id.to_owned(),
            architecture,
            initial_regs,
            initial_memory: BTreeMap::new(),
            events: ttd_events,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchHistoryHit {
    pub seq: u64,
    pub pc: u64,
    pub addr: u64,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterHistoryEntry {
    pub seq: u64,
    pub pc: u64,
    pub reg: String,
    pub old_value: u64,
    pub new_value: u64,
}

/// Deterministic Time-Travel Debugging session supporting forward/reverse step, continue,
/// register/memory queries at any sequence point, and reverse watchpoint search.
#[derive(Clone, Debug)]
pub struct TimeTravelSession {
    trace: TtdTrace,
    cursor: usize, // points to the next unexecuted event (0..=events.len())
    regs: BTreeMap<String, u64>,
    memory: BTreeMap<u64, u8>,
}

impl TimeTravelSession {
    pub fn new(trace: TtdTrace) -> Self {
        let regs = trace.initial_regs.clone();
        let mut memory = BTreeMap::new();
        for (&base, bytes) in &trace.initial_memory {
            for (off, &b) in bytes.iter().enumerate() {
                memory.insert(base.wrapping_add(off as u64), b);
            }
        }
        Self {
            trace,
            cursor: 0,
            regs,
            memory,
        }
    }

    pub fn trace(&self) -> &TtdTrace {
        &self.trace
    }

    pub fn current_seq(&self) -> usize {
        self.cursor
    }

    pub fn total_events(&self) -> usize {
        self.trace.events.len()
    }

    pub fn current_pc(&self) -> u64 {
        if self.cursor < self.trace.events.len() {
            self.trace.events[self.cursor].pc
        } else {
            self.trace.events.last().map(|e| e.pc).unwrap_or(0)
        }
    }

    pub fn registers(&self) -> &BTreeMap<String, u64> {
        &self.regs
    }

    pub fn read_memory(&self, addr: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|off| {
                self.memory
                    .get(&addr.wrapping_add(off as u64))
                    .copied()
                    .unwrap_or(0)
            })
            .collect()
    }

    /// Execute one event forward.
    pub fn step_forward(&mut self) -> Result<usize, String> {
        if self.cursor >= self.trace.events.len() {
            return Err("Already at end of time-travel trace.".into());
        }
        let ev = &self.trace.events[self.cursor];
        for (reg, &(_, new_val)) in &ev.reg_deltas {
            self.regs.insert(reg.clone(), new_val);
        }
        for w in &ev.mem_writes {
            for (off, &b) in w.new_bytes.iter().enumerate() {
                self.memory.insert(w.addr.wrapping_add(off as u64), b);
            }
        }
        self.cursor += 1;
        Ok(self.cursor)
    }

    /// Rewind exactly one event backward, restoring previous registers & overwritten memory bytes.
    pub fn reverse_step(&mut self) -> Result<usize, String> {
        if self.cursor == 0 {
            return Err("Already at start of time-travel trace (seq 0).".into());
        }
        self.cursor -= 1;
        let ev = &self.trace.events[self.cursor];
        for (reg, &(old_val, _)) in &ev.reg_deltas {
            self.regs.insert(reg.clone(), old_val);
        }
        for w in ev.mem_writes.iter().rev() {
            for (off, &b) in w.old_bytes.iter().enumerate() {
                self.memory.insert(w.addr.wrapping_add(off as u64), b);
            }
        }
        Ok(self.cursor)
    }

    pub fn seek(&mut self, target_seq: usize) -> Result<usize, String> {
        if target_seq > self.trace.events.len() {
            return Err(format!(
                "Target sequence {target_seq} exceeds trace length {}.",
                self.trace.events.len()
            ));
        }
        while self.cursor < target_seq {
            self.step_forward()?;
        }
        while self.cursor > target_seq {
            self.reverse_step()?;
        }
        Ok(self.cursor)
    }

    pub fn continue_forward(&mut self, breakpoints: &[u64]) -> usize {
        while self.cursor < self.trace.events.len() {
            if self.step_forward().is_err() {
                break;
            }
            if self.cursor < self.trace.events.len()
                && breakpoints.contains(&self.trace.events[self.cursor].pc)
            {
                break;
            }
        }
        self.cursor
    }

    pub fn reverse_continue(&mut self, breakpoints: &[u64]) -> usize {
        while self.cursor > 0 {
            if self.reverse_step().is_err() {
                break;
            }
            if breakpoints.contains(&self.current_pc()) {
                break;
            }
        }
        self.cursor
    }

    /// Return every write touching `[addr, addr + size)` across the entire timeline.
    pub fn watch_history(&self, addr: u64, size: u64) -> Vec<WatchHistoryHit> {
        let end = addr.saturating_add(size.max(1));
        let mut hits = Vec::new();
        for ev in &self.trace.events {
            for w in &ev.mem_writes {
                let w_end = w.addr.saturating_add(w.new_bytes.len().max(1) as u64);
                if w.addr < end && w_end > addr {
                    hits.push(WatchHistoryHit {
                        seq: ev.seq,
                        pc: ev.pc,
                        addr: w.addr,
                        old_bytes: w.old_bytes.clone(),
                        new_bytes: w.new_bytes.clone(),
                    });
                }
            }
        }
        hits
    }

    /// Jump backward to the most recent write touching `[addr, addr + size)` before `current_seq`.
    pub fn reverse_watchpoint(
        &mut self,
        addr: u64,
        size: u64,
    ) -> Result<Option<WatchHistoryHit>, String> {
        let hits = self.watch_history(addr, size);
        let target = hits.into_iter().rfind(|h| (h.seq as usize) < self.cursor);
        if let Some(hit) = target {
            self.seek(hit.seq as usize)?;
            Ok(Some(hit))
        } else {
            Ok(None)
        }
    }

    /// Return up to `limit` mutations to register `reg` (case-insensitive) across the timeline.
    pub fn register_history(&self, reg: &str, limit: usize) -> Vec<RegisterHistoryEntry> {
        let norm = reg.trim().to_ascii_lowercase();
        let max_hits = limit.clamp(1, 512);
        let mut out = Vec::new();
        for ev in &self.trace.events {
            for (name, &(old_v, new_v)) in &ev.reg_deltas {
                if name.eq_ignore_ascii_case(&norm) {
                    out.push(RegisterHistoryEntry {
                        seq: ev.seq,
                        pc: ev.pc,
                        reg: name.clone(),
                        old_value: old_v,
                        new_value: new_v,
                    });
                    if out.len() >= max_hits {
                        return out;
                    }
                }
            }
        }
        out
    }

    pub fn taint_backslice(
        &self,
        target_seq: u64,
        target_reg: Option<&str>,
        target_addr: Option<(u64, u64)>,
        max_hops: usize,
    ) -> Result<TaintBacksliceResult, String> {
        let mut state = BacksliceTracker::new(target_seq, target_reg, target_addr, max_hops)?;
        let start = (target_seq as usize).min(self.trace.events.len().saturating_sub(1));
        for idx in (0..=start).rev() {
            let ev = &self.trace.events[idx];
            let writes: Vec<(u64, &[u8])> = ev
                .mem_writes
                .iter()
                .map(|w| (w.addr, w.new_bytes.as_slice()))
                .collect();
            let reads: Vec<(u64, &[u8])> = ev
                .mem_reads
                .iter()
                .map(|r| (r.addr, r.bytes.as_slice()))
                .collect();
            let regs: Vec<(&str, u64, u64)> = ev
                .reg_deltas
                .iter()
                .map(|(k, &(old_v, new_v))| (k.as_str(), old_v, new_v))
                .collect();
            if state.process_step(ev.seq, ev.pc, &regs, &writes, &reads, ev.note.as_deref()) {
                break;
            }
        }
        Ok(state.finish(target_seq, target_reg, target_addr.map(|(a, _)| a)))
    }

    /// Project recorded indirect branch targets and written printable strings into a [`DynamicFeedbackBundle`].
    pub fn to_dynamic_feedback(&self, analysis: Option<&Analysis>) -> DynamicFeedbackBundle {
        let mut recs = Vec::new();
        for ev in &self.trace.events {
            if let Some(target) = ev.indirect_target {
                recs.push(ProbeEventRecord {
                    event_kind: ProbeEventKind::IndirectCall,
                    seq: ev.seq,
                    timestamp_ns: 0,
                    tid: ev.tid,
                    hook_id: 0,
                    pc: ev.pc,
                    ret_addr: 0,
                    indirect_target: target,
                    ret_val: 0,
                    args: [0; 8],
                    payload: Vec::new(),
                });
            }
            for w in &ev.mem_writes {
                if w.new_bytes
                    .iter()
                    .filter(|&&b| (0x20..=0x7E).contains(&b))
                    .count()
                    >= 4
                {
                    recs.push(ProbeEventRecord {
                        event_kind: ProbeEventKind::DecryptedBuffer,
                        seq: ev.seq,
                        timestamp_ns: 0,
                        tid: ev.tid,
                        hook_id: 0,
                        pc: ev.pc,
                        ret_addr: 0,
                        indirect_target: 0,
                        ret_val: 0,
                        args: [0; 8],
                        payload: w.new_bytes.clone(),
                    });
                }
            }
        }
        aggregate_probe_feedback(&recs, analysis)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintSliceStep {
    pub seq: u64,
    pub pc: u64,
    pub reason: String,
    pub writes: Vec<(u64, Vec<u8>)>,
    pub reads: Vec<(u64, Vec<u8>)>,
    pub reg_deltas: BTreeMap<String, (u64, u64)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintBacksliceResult {
    pub target_seq: u64,
    pub target_reg: Option<String>,
    pub target_addr: Option<u64>,
    pub steps: Vec<TaintSliceStep>,
    pub root_sources: Vec<String>,
}

struct BacksliceTracker {
    target_seq: u64,
    tainted_regs: BTreeSet<String>,
    tainted_mem: Vec<(u64, u64)>,
    max_hops: usize,
    steps: Vec<TaintSliceStep>,
}

impl BacksliceTracker {
    fn new(
        target_seq: u64,
        target_reg: Option<&str>,
        target_addr: Option<(u64, u64)>,
        max_hops: usize,
    ) -> Result<Self, String> {
        let mut tainted_regs = BTreeSet::new();
        if let Some(r) = target_reg.map(str::trim).filter(|s| !s.is_empty()) {
            tainted_regs.insert(r.to_owned());
        }
        let mut tainted_mem = Vec::new();
        if let Some((addr, size)) = target_addr {
            tainted_mem.push((addr, addr.saturating_add(size.max(1))));
        }
        if tainted_regs.is_empty() && tainted_mem.is_empty() {
            return Err("Specify target_reg and/or target_addr for taint_backslice.".into());
        }
        Ok(Self {
            target_seq,
            tainted_regs,
            tainted_mem,
            max_hops: max_hops.clamp(1, 512),
            steps: Vec::new(),
        })
    }

    fn process_step(
        &mut self,
        seq: u64,
        pc: u64,
        reg_deltas: &[(&str, u64, u64)],
        mem_writes: &[(u64, &[u8])],
        mem_reads: &[(u64, &[u8])],
        note: Option<&str>,
    ) -> bool {
        let mut hit_reasons = Vec::new();
        let mut reg_map = BTreeMap::new();
        let mut reg_hit = false;
        for &(rname, old_v, new_v) in reg_deltas {
            reg_map.insert(rname.to_owned(), (old_v, new_v));
            if self.tainted_regs.contains(rname) {
                hit_reasons.push(format!("reg:{rname}"));
                reg_hit = true;
            }
        }
        let mut matched_writes = Vec::new();
        let mut mem_hit = false;
        for &(w_addr, w_bytes) in mem_writes {
            let w_end = w_addr.saturating_add(w_bytes.len().max(1) as u64);
            if self
                .tainted_mem
                .iter()
                .any(|&(ts, te)| w_addr < te && w_end > ts)
            {
                hit_reasons.push(format!("mem:0x{w_addr:X}"));
                matched_writes.push((w_addr, w_bytes.to_vec()));
                mem_hit = true;
            }
        }
        if seq == self.target_seq {
            for &(r_addr, r_bytes) in mem_reads {
                let r_end = r_addr.saturating_add(r_bytes.len().max(1) as u64);
                if self
                    .tainted_mem
                    .iter()
                    .any(|&(ts, te)| r_addr < te && r_end > ts)
                {
                    hit_reasons.push(format!("mem_fault_read:0x{r_addr:X}"));
                    mem_hit = true;
                }
            }
        }
        if hit_reasons.is_empty() {
            return false;
        }

        let reads_out: Vec<(u64, Vec<u8>)> =
            mem_reads.iter().map(|&(a, b)| (a, b.to_vec())).collect();
        self.steps.push(TaintSliceStep {
            seq,
            pc,
            reason: hit_reasons.join(","),
            writes: matched_writes,
            reads: reads_out,
            reg_deltas: reg_map,
        });

        for &(r_addr, r_bytes) in mem_reads {
            let r_end = r_addr.saturating_add(r_bytes.len().max(1) as u64);
            if !self
                .tainted_mem
                .iter()
                .any(|&(s, e)| s == r_addr && e == r_end)
            {
                self.tainted_mem.push((r_addr, r_end));
            }
        }
        if reg_hit || (mem_hit && mem_reads.is_empty() && reg_deltas.len() == 1) {
            for &(rname, _, _) in reg_deltas {
                self.tainted_regs.insert(rname.to_owned());
            }
        }
        if let Some(n) = note {
            for part in n.split(';') {
                if let Some(rest) = part.strip_prefix("src_reg=") {
                    for tok in rest.split(',') {
                        let t = tok.trim();
                        if !t.is_empty() {
                            self.tainted_regs.insert(t.to_owned());
                        }
                    }
                }
            }
        }

        self.steps.len() >= self.max_hops
    }

    fn finish(
        self,
        target_seq: u64,
        target_reg: Option<&str>,
        target_addr: Option<u64>,
    ) -> TaintBacksliceResult {
        let mut root_sources = Vec::new();
        for &(a, _) in &self.tainted_mem {
            root_sources.push(format!("0x{a:X}"));
        }
        for r in &self.tainted_regs {
            root_sources.push(r.clone());
        }
        TaintBacksliceResult {
            target_seq,
            target_reg: target_reg.map(str::to_owned),
            target_addr,
            steps: self.steps,
            root_sources,
        }
    }
}

/// Disk-backed streaming Time-Travel Debugging session with bounded 4-chunk LRU cache.
pub struct StreamingTtdSession {
    store: StreamingTtdStore,
    chunk_cache: VecDeque<(u64, Vec<StreamingTtdStep>)>,
    cursor: u64,
    regs: BTreeMap<String, u64>,
    memory: BTreeMap<u64, u8>,
    last_pc: u64,
}

impl StreamingTtdSession {
    pub fn open(db_path: &Path, trace_id: &str) -> Result<Self, String> {
        let store = StreamingTtdStore::open(db_path, trace_id)?;
        let regs = store.meta().initial_regs.clone();
        Ok(Self {
            store,
            chunk_cache: VecDeque::with_capacity(4),
            cursor: 0,
            regs,
            memory: BTreeMap::new(),
            last_pc: 0,
        })
    }

    pub fn meta(&self) -> &StreamingTtdMeta {
        self.store.meta()
    }

    pub fn current_seq(&self) -> u64 {
        self.cursor
    }

    pub fn total_steps(&self) -> u64 {
        self.store.meta().total_steps
    }

    pub fn registers(&self) -> &BTreeMap<String, u64> {
        &self.regs
    }

    pub fn read_memory(&self, addr: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|off| {
                self.memory
                    .get(&addr.wrapping_add(off as u64))
                    .copied()
                    .unwrap_or(0)
            })
            .collect()
    }

    fn load_chunk(&mut self, chunk_id: u64) -> Result<Vec<StreamingTtdStep>, String> {
        if let Some(pos) = self.chunk_cache.iter().position(|(id, _)| *id == chunk_id) {
            return Ok(self.chunk_cache[pos].1.clone());
        }
        let steps = self.store.read_chunk(chunk_id)?;
        if self.chunk_cache.len() >= 4 {
            self.chunk_cache.pop_front();
        }
        self.chunk_cache.push_back((chunk_id, steps.clone()));
        Ok(steps)
    }

    fn get_step(&mut self, seq: u64) -> Result<StreamingTtdStep, String> {
        let csz = self.store.meta().chunk_size.max(1);
        let cid = seq / csz;
        let idx = (seq % csz) as usize;
        let chunk = self.load_chunk(cid)?;
        chunk
            .get(idx)
            .cloned()
            .ok_or_else(|| format!("Step {seq} missing inside chunk {cid}."))
    }

    pub fn current_pc(&mut self) -> u64 {
        let total = self.store.meta().total_steps;
        if total == 0 {
            return 0;
        }
        let target = if self.cursor < total {
            self.cursor
        } else {
            total - 1
        };
        if let Ok(step) = self.get_step(target) {
            self.last_pc = step.pc;
            step.pc
        } else {
            self.last_pc
        }
    }

    fn apply_step_forward(&mut self, step: &StreamingTtdStep) {
        let reg_names = self.store.meta().reg_names.clone();
        for &(rid, _, new_v) in &step.reg_deltas {
            if let Some(name) = reg_names.get(rid as usize) {
                self.regs.insert(name.clone(), new_v);
            }
        }
        for w in &step.mem_writes {
            for (off, &b) in w.new_bytes.iter().enumerate() {
                self.memory.insert(w.addr.wrapping_add(off as u64), b);
            }
        }
        self.last_pc = step.pc;
    }

    fn apply_step_reverse(&mut self, step: &StreamingTtdStep) {
        let reg_names = self.store.meta().reg_names.clone();
        for &(rid, old_v, _) in &step.reg_deltas {
            if let Some(name) = reg_names.get(rid as usize) {
                self.regs.insert(name.clone(), old_v);
            }
        }
        for w in step.mem_writes.iter().rev() {
            for (off, &b) in w.old_bytes.iter().enumerate() {
                self.memory.insert(w.addr.wrapping_add(off as u64), b);
            }
        }
        self.last_pc = step.pc;
    }

    pub fn step_forward(&mut self) -> Result<u64, String> {
        let total = self.store.meta().total_steps;
        if self.cursor >= total {
            return Err("Already at end of streaming TTD trace.".into());
        }
        let step = self.get_step(self.cursor)?;
        self.apply_step_forward(&step);
        self.cursor += 1;
        Ok(self.cursor)
    }

    pub fn reverse_step(&mut self) -> Result<u64, String> {
        if self.cursor == 0 {
            return Err("Already at start of streaming TTD trace (seq 0).".into());
        }
        self.cursor -= 1;
        let step = self.get_step(self.cursor)?;
        self.apply_step_reverse(&step);
        Ok(self.cursor)
    }

    pub fn seek(&mut self, target_seq: u64) -> Result<u64, String> {
        let total = self.store.meta().total_steps;
        if target_seq > total {
            return Err(format!(
                "Target sequence {target_seq} exceeds streaming trace length {total}."
            ));
        }
        let csz = self.store.meta().chunk_size.max(64);
        if target_seq.abs_diff(self.cursor) > csz {
            let cp = self.store.read_checkpoint_at_or_before(target_seq)?;
            let reg_names = self.store.meta().reg_names.clone();
            self.regs.clear();
            for &(rid, val) in &cp.regs {
                if let Some(name) = reg_names.get(rid as usize) {
                    self.regs.insert(name.clone(), val);
                }
            }
            self.memory.clear();
            for (base, bytes) in cp.memory_runs {
                for (off, &b) in bytes.iter().enumerate() {
                    self.memory.insert(base.wrapping_add(off as u64), b);
                }
            }
            self.cursor = cp.seq;
        }
        while self.cursor < target_seq {
            self.step_forward()?;
        }
        while self.cursor > target_seq {
            self.reverse_step()?;
        }
        Ok(self.cursor)
    }

    pub fn watch_history(
        &mut self,
        addr: u64,
        size: u64,
        limit: usize,
    ) -> Result<Vec<WatchHistoryHit>, String> {
        let idx_hits = self
            .store
            .query_mem_writes(addr, size, None, limit.clamp(1, 256))?;
        let mut out = Vec::with_capacity(idx_hits.len());
        for hit in idx_hits {
            let step = self.get_step(hit.seq)?;
            for w in step.mem_writes {
                let w_end = w.addr.saturating_add(w.new_bytes.len().max(1) as u64);
                let q_end = addr.saturating_add(size.max(1));
                if w.addr < q_end && w_end > addr {
                    out.push(WatchHistoryHit {
                        seq: hit.seq,
                        pc: step.pc,
                        addr: w.addr,
                        old_bytes: w.old_bytes,
                        new_bytes: w.new_bytes,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn reverse_watchpoint(
        &mut self,
        addr: u64,
        size: u64,
    ) -> Result<Option<WatchHistoryHit>, String> {
        let hits = self
            .store
            .query_mem_writes(addr, size, Some(self.cursor), 1)?;
        let Some(hit) = hits.into_iter().next() else {
            return Ok(None);
        };
        self.seek(hit.seq)?;
        let step = self.get_step(hit.seq)?;
        let q_end = addr.saturating_add(size.max(1));
        for w in step.mem_writes {
            let w_end = w.addr.saturating_add(w.new_bytes.len().max(1) as u64);
            if w.addr < q_end && w_end > addr {
                return Ok(Some(WatchHistoryHit {
                    seq: hit.seq,
                    pc: step.pc,
                    addr: w.addr,
                    old_bytes: w.old_bytes,
                    new_bytes: w.new_bytes,
                }));
            }
        }
        Ok(None)
    }

    pub fn taint_backslice(
        &self,
        target_seq: u64,
        target_reg: Option<&str>,
        target_addr: Option<(u64, u64)>,
        max_hops: usize,
    ) -> Result<TaintBacksliceResult, String> {
        let mut tracker = BacksliceTracker::new(target_seq, target_reg, target_addr, max_hops)?;
        let total = self.store.meta().total_steps;
        if total == 0 {
            return Ok(tracker.finish(target_seq, target_reg, target_addr.map(|(a, _)| a)));
        }
        let start = target_seq.min(total - 1);
        let csz = self.store.meta().chunk_size.max(1);
        let reg_names = &self.store.meta().reg_names;
        let max_cid = start / csz;

        'outer: for cid in (0..=max_cid).rev() {
            let chunk = self.store.read_chunk(cid)?;
            for step in chunk.iter().rev() {
                if step.seq > start {
                    continue;
                }
                let regs: Vec<(&str, u64, u64)> = step
                    .reg_deltas
                    .iter()
                    .filter_map(|&(rid, old_v, new_v)| {
                        reg_names
                            .get(rid as usize)
                            .map(|n| (n.as_str(), old_v, new_v))
                    })
                    .collect();
                let writes: Vec<(u64, &[u8])> = step
                    .mem_writes
                    .iter()
                    .map(|w| (w.addr, w.new_bytes.as_slice()))
                    .collect();
                let reads: Vec<(u64, &[u8])> = step
                    .mem_reads
                    .iter()
                    .map(|r| (r.addr, r.bytes.as_slice()))
                    .collect();
                if tracker.process_step(
                    step.seq,
                    step.pc,
                    &regs,
                    &writes,
                    &reads,
                    step.note.as_deref(),
                ) {
                    break 'outer;
                }
            }
        }
        Ok(tracker.finish(target_seq, target_reg, target_addr.map(|(a, _)| a)))
    }

    pub fn register_history(
        &self,
        reg: &str,
        limit: usize,
    ) -> Result<Vec<RegisterHistoryEntry>, String> {
        let norm = reg.trim().to_ascii_lowercase();
        let max_hits = limit.clamp(1, 512);
        let reg_names = &self.store.meta().reg_names;
        let target_rids: Vec<u16> = reg_names
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.eq_ignore_ascii_case(&norm).then_some(i as u16))
            .collect();
        if target_rids.is_empty() {
            return Ok(Vec::new());
        }
        let total = self.store.meta().total_steps;
        if total == 0 {
            return Ok(Vec::new());
        }
        let csz = self.store.meta().chunk_size.max(1);
        let num_chunks = total.div_ceil(csz);
        let mut out = Vec::new();
        for cid in 0..num_chunks {
            let chunk = self.store.read_chunk(cid)?;
            for step in chunk {
                for &(rid, old_v, new_v) in &step.reg_deltas {
                    if target_rids.contains(&rid) {
                        out.push(RegisterHistoryEntry {
                            seq: step.seq,
                            pc: step.pc,
                            reg: reg_names[rid as usize].clone(),
                            old_value: old_v,
                            new_value: new_v,
                        });
                        if out.len() >= max_hits {
                            return Ok(out);
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Stream an existing in-memory [`TtdTrace`] into `.zeusdb` LZ4 chunks.
pub fn stream_ingest_ttd_trace(
    db_path: &Path,
    trace: &TtdTrace,
) -> Result<StreamingTtdMeta, String> {
    let mut writer = StreamingTtdWriter::create(
        db_path,
        trace.trace_id.clone(),
        trace.architecture.label(),
        trace.initial_regs.clone(),
        &trace.initial_memory,
        DEFAULT_TTD_CHUNK_SIZE,
        DEFAULT_TTD_CHECKPOINT_INTERVAL,
    )?;
    for ev in &trace.events {
        let regs: Vec<(&str, u64, u64)> = ev
            .reg_deltas
            .iter()
            .map(|(k, &(o, n))| (k.as_str(), o, n))
            .collect();
        let writes: Vec<StreamingMemWrite> = ev
            .mem_writes
            .iter()
            .map(|w| StreamingMemWrite {
                addr: w.addr,
                old_bytes: w.old_bytes.clone(),
                new_bytes: w.new_bytes.clone(),
            })
            .collect();
        let reads: Vec<StreamingMemRead> = ev
            .mem_reads
            .iter()
            .map(|r| StreamingMemRead {
                addr: r.addr,
                bytes: r.bytes.clone(),
            })
            .collect();
        writer.push_step(
            ev.tid as u32,
            ev.pc,
            &regs,
            &writes,
            &reads,
            ev.indirect_target,
            ev.note.as_deref(),
        )?;
    }
    writer.finish()
}

/// Stream-generate a realistic multi-million-step TTD workload directly to `.zeusdb` with constant RAM,
/// embedding a multi-hop memory/register taint chain for backward watchpoint & slice verification.
pub fn stream_generate_synthetic_workload(
    db_path: &Path,
    trace_id: &str,
    architecture: Architecture,
    total_steps: u64,
) -> Result<StreamingTtdMeta, String> {
    let init_regs = BTreeMap::from([
        ("rax".to_owned(), 0u64),
        ("rbx".to_owned(), 0x1000u64),
        ("rcx".to_owned(), 0u64),
        ("rdx".to_owned(), 0u64),
    ]);
    let mut writer = StreamingTtdWriter::create(
        db_path,
        trace_id,
        architecture.label(),
        init_regs,
        &BTreeMap::new(),
        DEFAULT_TTD_CHUNK_SIZE,
        DEFAULT_TTD_CHECKPOINT_INTERVAL,
    )?;
    let rax_id = writer.intern_reg("rax");
    let rcx_id = writer.intern_reg("rcx");
    let rdx_id = writer.intern_reg("rdx");
    let total = total_steps.max(16);
    let hop1_seq = total / 4;
    let hop2_seq = total / 2;
    let hop3_seq = total - 3;

    let mut prev_rax = 0u64;
    for seq in 0..total {
        let pc = 0x40_1000 + ((seq & 0xFF) * 4);
        let next_rax = seq.wrapping_mul(3).wrapping_add(1);
        let mut reg_deltas = vec![(rax_id, prev_rax, next_rax)];
        let mut mem_writes = Vec::new();
        let mut mem_reads = Vec::new();
        let mut note = None;

        if seq == hop1_seq {
            mem_writes.push(StreamingMemWrite {
                addr: 0x70_0000,
                old_bytes: vec![0, 0, 0, 0],
                new_bytes: b"KEY1".to_vec(),
            });
            reg_deltas.push((rcx_id, 0, 0x4B45_5931));
            note = Some("taint_hop_1".to_owned());
        } else if seq == hop2_seq {
            mem_reads.push(StreamingMemRead {
                addr: 0x70_0000,
                bytes: b"KEY1".to_vec(),
            });
            mem_writes.push(StreamingMemWrite {
                addr: 0x70_1000,
                old_bytes: vec![0, 0, 0, 0],
                new_bytes: b"BUF2".to_vec(),
            });
            reg_deltas.push((rdx_id, 0, 0x4255_4632));
            note = Some("taint_hop_2".to_owned());
        } else if seq == hop3_seq {
            mem_reads.push(StreamingMemRead {
                addr: 0x70_1000,
                bytes: b"BUF2".to_vec(),
            });
            mem_writes.push(StreamingMemWrite {
                addr: 0x70_2000,
                old_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
                new_bytes: b"SINK".to_vec(),
            });
            note = Some("taint_hop_3".to_owned());
        } else if (seq & 0x3FF) == 0 {
            mem_writes.push(StreamingMemWrite {
                addr: 0x71_0000 + ((seq >> 10) & 0x3F) * 8,
                old_bytes: vec![0; 4],
                new_bytes: (seq as u32).to_le_bytes().to_vec(),
            });
        }

        writer.push_step_interned(1, pc, reg_deltas, mem_writes, mem_reads, None, note)?;
        prev_rax = next_rax;
    }
    writer.finish()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SymbolicationConfig {
    #[serde(default)]
    pub dsym_paths: Vec<PathBuf>,
    #[serde(default)]
    pub dwarf_paths: Vec<PathBuf>,
    #[serde(default)]
    pub pdb_paths: Vec<PathBuf>,
    #[serde(default)]
    pub debuginfod_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub image_base: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SymbolicatedFrame {
    pub address: u64,
    pub symbol: Option<String>,
    pub demangled: Option<String>,
    pub source_file: Option<String>,
    pub line: Option<u32>,
    pub source: String,
}

fn collect_dwarf_artifacts(cfg: &SymbolicationConfig) -> Vec<PathBuf> {
    let mut paths = cfg.dwarf_paths.clone();
    for dsym in &cfg.dsym_paths {
        let dwarf_dir = dsym.join("Contents/Resources/DWARF");
        if dwarf_dir.is_dir()
            && let Ok(entries) = std::fs::read_dir(&dwarf_dir)
        {
            for e in entries.flatten() {
                if e.path().is_file() {
                    paths.push(e.path());
                }
            }
        } else if dsym.is_file() {
            paths.push(dsym.clone());
        }
    }
    if let Some(bid) = cfg.build_id.as_deref() {
        let clean: String = bid
            .trim()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase();
        if clean.len() >= 4 {
            let (prefix, rest) = clean.split_at(2);
            for dir in &cfg.debuginfod_dirs {
                let c1 = dir
                    .join(".build-id")
                    .join(prefix)
                    .join(format!("{rest}.debug"));
                if c1.is_file() {
                    paths.push(c1);
                }
                let c2 = dir.join(&clean).join("debuginfo");
                if c2.is_file() {
                    paths.push(c2);
                }
                let c3 = dir.join(format!("{clean}.debug"));
                if c3.is_file() {
                    paths.push(c3);
                }
            }
        }
    }
    paths
}

/// Offline/local symbolication over `.dSYM`/DWARF, `.pdb`, local `debuginfod` build-id dirs, and `Analysis`.
pub fn symbolicate_addresses(
    addrs: &[u64],
    analysis: Option<&Analysis>,
    cfg: &SymbolicationConfig,
) -> Result<Vec<SymbolicatedFrame>, String> {
    let mut dwarf_funcs = Vec::new();
    let mut dwarf_lines = Vec::new();
    for p in collect_dwarf_artifacts(cfg) {
        if let Ok(bytes) = std::fs::read(&p)
            && let Ok(layout) = zeus_formats::binary::parse(&bytes, None, None)
        {
            if let Some(di) = zeus_formats::debuginfo::parse_dwarf_from_layout(&bytes, &layout) {
                dwarf_funcs.extend(di.functions);
            }
            dwarf_lines.extend(zeus_formats::debuginfo::parse_dwarf_line_rows(
                &bytes, &layout,
            ));
        }
    }
    dwarf_lines.sort_by_key(|r| r.address);

    let mut pdb_funcs = Vec::new();
    for p in &cfg.pdb_paths {
        if let Ok(bytes) = std::fs::read(p)
            && let Ok(di) = zeus_formats::debuginfo::parse_pdb(&bytes)
        {
            let base = cfg.image_base.unwrap_or(0);
            for mut f in di.functions {
                f.low_pc = f.low_pc.saturating_add(base);
                f.high_pc = f.high_pc.map(|h| h.saturating_add(base));
                pdb_funcs.push(f);
            }
        }
    }

    let mut out = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        let mut sym = None;
        let mut dem = None;
        let mut file = None;
        let mut line = None;
        let mut source = "unresolved".to_owned();

        if let Some(df) = dwarf_funcs.iter().find(|f| {
            let hi = f.high_pc.unwrap_or(f.low_pc.saturating_add(4));
            addr >= f.low_pc && addr < hi
        }) {
            sym = Some(df.name.clone());
            dem = df
                .demangled
                .clone()
                .or_else(|| zeus_formats::demangle::demangle(&df.name));
            file = df.source_file.clone();
            line = df.line.map(|l| l as u32);
            source = "dwarf".to_owned();
        }
        if let Some(lr) = dwarf_lines
            .iter()
            .rfind(|r| r.address <= addr && addr.saturating_sub(r.address) < 0x1000)
        {
            if !lr.file.is_empty() {
                file = Some(lr.file.clone());
            }
            line = Some(lr.line);
            if source == "unresolved" {
                source = "dwarf_line".to_owned();
            }
        }
        if sym.is_none()
            && let Some(pf) = pdb_funcs.iter().find(|f| {
                let hi = f.high_pc.unwrap_or(f.low_pc.saturating_add(64));
                addr >= f.low_pc && addr < hi
            })
        {
            sym = Some(pf.name.clone());
            dem = pf
                .demangled
                .clone()
                .or_else(|| zeus_formats::demangle::demangle(&pf.name));
            source = "pdb".to_owned();
        }
        if sym.is_none()
            && let Some(an) = analysis
        {
            if let Some(f) = an
                .functions
                .iter()
                .find(|f| addr >= f.start && addr < f.end)
            {
                sym = Some(f.name.clone());
                dem = zeus_formats::demangle::demangle(&f.name);
                if source == "unresolved" {
                    source = "analysis".to_owned();
                }
            } else if let Some(s) = an.display_name(addr) {
                sym = Some(s.to_owned());
                dem = zeus_formats::demangle::demangle(s);
                if source == "unresolved" {
                    source = "analysis".to_owned();
                }
            }
        }
        out.push(SymbolicatedFrame {
            address: addr,
            symbol: sym,
            demangled: dem,
            source_file: file,
            line,
            source,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intel_pt_and_coresight_etmv4_decoders_and_time_travel_playback() {
        let pt_raw = encode_intel_pt_sample(0x40_1000, &[true, false, true], 0x40_2200);
        let pt_pkts = decode_intel_pt(&pt_raw).unwrap();
        assert!(pt_pkts.iter().any(|p| matches!(p, PtPacket::Psb)));
        assert!(
            pt_pkts
                .iter()
                .any(|p| matches!(p, PtPacket::TipPge { ip: 0x40_1000 }))
        );
        assert!(
            pt_pkts
                .iter()
                .any(|p| matches!(p, PtPacket::Tip { ip: 0x40_2200 }))
        );
        let pt_trace = reconstruct_pt_trace(&pt_pkts, None, "pt_1");
        assert_eq!(pt_trace.indirect_targets, vec![(0x40_1024, 0x40_2200)]);

        let etm_raw = encode_etmv4_sample(0x80_0000, &[true, true, false], 0x80_0400);
        let etm_pkts = decode_coresight_etmv4(&etm_raw).unwrap();
        assert!(etm_pkts.iter().any(|p| matches!(p, Etmv4Packet::ASync)));
        let etm_trace = reconstruct_etmv4_trace(&etm_pkts, "etm_1");
        assert!(etm_trace.events.len() >= 5);

        // Time-travel reverse-step, reverse-continue, watchpoint history, and HZTT round-trip
        let mut init_regs = BTreeMap::new();
        init_regs.insert("rax".into(), 10);
        let mut init_mem = BTreeMap::new();
        init_mem.insert(0x50_0000u64, vec![0x11, 0x22, 0x33, 0x44]);

        let ttd = TtdTrace {
            trace_id: "ttd_demo".into(),
            architecture: Architecture::X86_64,
            initial_regs: init_regs,
            initial_memory: init_mem,
            events: vec![
                TtdStepEvent {
                    seq: 0,
                    tid: 1,
                    pc: 0x40_1000,
                    reg_deltas: BTreeMap::from([("rax".into(), (10, 20))]),
                    mem_writes: vec![],
                    mem_reads: vec![],
                    indirect_target: None,
                    note: None,
                },
                TtdStepEvent {
                    seq: 1,
                    tid: 1,
                    pc: 0x40_1004,
                    reg_deltas: BTreeMap::new(),
                    mem_writes: vec![TtdMemWrite {
                        addr: 0x50_0000,
                        old_bytes: vec![0x11, 0x22, 0x33, 0x44],
                        new_bytes: b"ZEUS".to_vec(),
                    }],
                    mem_reads: vec![],
                    indirect_target: Some(0x40_2000),
                    note: None,
                },
                TtdStepEvent {
                    seq: 2,
                    tid: 1,
                    pc: 0x40_1008,
                    reg_deltas: BTreeMap::from([("rax".into(), (20, 99))]),
                    mem_writes: vec![],
                    mem_reads: vec![],
                    indirect_target: None,
                    note: None,
                },
            ],
        };
        let hztt = ttd.encode_hztt().unwrap();
        let ttd2 = TtdTrace::decode_hztt(&hztt).unwrap();
        assert_eq!(ttd, ttd2);

        let mut sess = TimeTravelSession::new(ttd2);
        assert_eq!(sess.continue_forward(&[]), 3);
        assert_eq!(sess.registers().get("rax").copied(), Some(99));
        assert_eq!(sess.read_memory(0x50_0000, 4), b"ZEUS");

        // Reverse watchpoint jumps back to write at seq 1 and restores old memory bytes!
        let hit = sess.reverse_watchpoint(0x50_0000, 4).unwrap().unwrap();
        assert_eq!(hit.seq, 1);
        assert_eq!(sess.read_memory(0x50_0000, 4), vec![0x11, 0x22, 0x33, 0x44]);
        assert_eq!(sess.registers().get("rax").copied(), Some(20));

        // Reverse continue to breakpoint at 0x40_1000
        assert_eq!(sess.reverse_continue(&[0x40_1000]), 0);
        assert_eq!(sess.registers().get("rax").copied(), Some(10));
    }

    #[test]
    fn perf_data_aux_and_etmv4_ihi0064_history_and_cfg_walk() {
        // IHI 0064 Long64 + 1-byte Short + 2-byte Short + ExactMatch[1]
        let mut raw_etm = Vec::new();
        raw_etm.extend_from_slice(&ETMV4_ASYNC_PATTERN);
        raw_etm.push(0x9D);
        raw_etm.extend_from_slice(&etmv4_pack_long64_is0(0x0001_0000_0040_1000));
        // 1-byte Short IS0 -> bits [8:2] = 0x10 (0x40) => ...040
        raw_etm.push(0x95);
        raw_etm.push(0x10);
        // Exact Match QE=1 selects previous addr_regs[1] (...1000)
        raw_etm.push(0x91);
        // 2-byte Short IS0 (bit7 set on first payload byte) -> bits [16:2] = 0x1420 >> 2 = 0x0508
        raw_etm.push(0x95);
        raw_etm.push(0x80 | 0x08); // low bits [8:2]=0x20
        raw_etm.push(0x0A); // bits [16:9]=0x0A => 0x1400 => ...1420

        let pkts = decode_coresight_etmv4(&raw_etm).unwrap();
        let addrs: Vec<u64> = pkts
            .iter()
            .filter_map(|p| match p {
                Etmv4Packet::Address64 { address } => Some(*address),
                _ => None,
            })
            .collect();
        assert_eq!(
            addrs,
            vec![
                0x0001_0000_0040_1000,
                0x0001_0000_0040_1040,
                0x0001_0000_0040_1000,
                0x0001_0000_0040_1420,
            ]
        );

        let pt_sample = encode_intel_pt_sample(0x40_1000, &[true], 0x40_2200);
        let perf = build_synthetic_perf_data(
            &[PerfMmapRecord {
                pid: 42,
                tid: 42,
                addr: 0x40_0000,
                len: 0x10_000,
                pgoff: 0,
                filename: "/tmp/victim".into(),
            }],
            &pt_sample,
        );
        let parsed = parse_perf_data_aux(&perf).unwrap();
        assert_eq!(parsed.mmaps.len(), 1);
        assert_eq!(parsed.mmaps[0].filename, "/tmp/victim");
        assert_eq!(parsed.aux_bytes, pt_sample);
    }

    #[test]
    fn intel_pt_sdm_packets_multicpu_perf_and_probe_to_ttd() {
        // CYC (0x03 | (0x15<<3) | exp=0 => 0xAB), MTC (0x59, 0x2A), TMA (0x02, 0x73, ctc=0x0102, 0, fc=0x0155),
        // PIP (0x02, 0x43, raw=(0x1234_5000>>4)|1), VMCS (0x02, 0xC8, 0xABCD_0000>>12),
        // MODE.TSX (0x99, 0x21), PTW 4B with FUP (0x02, 0x92, 0xDEAD_BEEF)
        let mut pt = Vec::new();
        pt.push(0x03 | (0x15 << 3)); // CYC value=0x15
        pt.extend_from_slice(&[0x59, 0x2A]); // MTC ctc=0x2A
        pt.extend_from_slice(&[0x02, 0x73, 0x02, 0x01, 0x00, 0x55, 0x01]); // TMA
        let pip_raw = (0x0000_0012_3456_0000u64 >> 4) | 1;
        pt.extend_from_slice(&[0x02, 0x43]);
        pt.extend_from_slice(&pip_raw.to_le_bytes()[..6]);
        let vmcs_raw = 0x0000_ABCD_EF00_0000u64 >> 12;
        pt.extend_from_slice(&[0x02, 0xC8]);
        pt.extend_from_slice(&vmcs_raw.to_le_bytes()[..5]);
        pt.extend_from_slice(&[0x99, 0x21]); // MODE.TSX in_tx=true, tx_abort=false
        pt.extend_from_slice(&[0x02, 0x92]);
        pt.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let pkts = decode_intel_pt(&pt).unwrap();
        assert_eq!(
            pkts,
            vec![
                PtPacket::Cyc { value: 0x15 },
                PtPacket::Mtc { ctc: 0x2A },
                PtPacket::Tma {
                    ctc: 0x0102,
                    fast_counter: 0x0155
                },
                PtPacket::Pip {
                    cr3: 0x0000_0012_3456_0000,
                    non_root: true
                },
                PtPacket::Vmcs {
                    pointer: 0x0000_ABCD_EF00_0000
                },
                PtPacket::ModeTsx {
                    in_tx: true,
                    tx_abort: false
                },
                PtPacket::Ptw {
                    payload: 0xDEAD_BEEF,
                    fup_on_ptw: true
                },
            ]
        );

        let pt_cpu0 = encode_intel_pt_sample(0x40_1000, &[true], 0);
        let pt_cpu1 = encode_intel_pt_sample(0x40_2000, &[false], 0x40_3000);
        let multi = build_synthetic_perf_data_multicpu(
            &[PerfMmapRecord {
                pid: 100,
                tid: 101,
                addr: 0x40_0000,
                len: 0x20_000,
                pgoff: 0,
                filename: "/tmp/app".into(),
            }],
            &[(0, 101, &pt_cpu0), (1, 102, &pt_cpu1)],
            &[
                PerfSidebandEvent::Fork {
                    pid: 100,
                    ppid: 1,
                    tid: 102,
                    ptid: 101,
                    time: 9000,
                },
                PerfSidebandEvent::ContextSwitch {
                    is_out: true,
                    next_prev_pid: Some(200),
                    next_prev_tid: Some(201),
                },
            ],
        );
        let parsed = parse_perf_data_aux(&multi).unwrap();
        assert_eq!(
            parsed.aux_by_cpu.get(&0).map(Vec::as_slice),
            Some(pt_cpu0.as_slice())
        );
        assert_eq!(
            parsed.aux_by_cpu.get(&1).map(Vec::as_slice),
            Some(pt_cpu1.as_slice())
        );
        assert_eq!(parsed.sideband_events.len(), 2);

        let probe_events = vec![
            crate::probe::ProbeEventRecord {
                event_kind: crate::probe::ProbeEventKind::Enter,
                seq: 1,
                timestamp_ns: 10,
                tid: 77,
                hook_id: 0,
                pc: 0x0001_0000_4000,
                ret_addr: 0x0001_0000_1000,
                indirect_target: 0,
                ret_val: 0,
                args: [11, 22, 0, 0, 0, 0, 0, 0],
                payload: b"hook:fn_a".to_vec(),
            },
            crate::probe::ProbeEventRecord {
                event_kind: crate::probe::ProbeEventKind::Leave,
                seq: 2,
                timestamp_ns: 20,
                tid: 77,
                hook_id: 0,
                pc: 0x0001_0000_4000,
                ret_addr: 0x0001_0000_1000,
                indirect_target: 0,
                ret_val: 99,
                args: [0; 8],
                payload: b"stealth_ret".to_vec(),
            },
        ];
        let ttd = TtdTrace::from_probe_events(&probe_events, Architecture::Arm64, "probe-ttd");
        let mut sess = TimeTravelSession::new(ttd);
        let x0_hist = sess.register_history("x0", 16);
        assert_eq!(x0_hist.len(), 2);
        assert_eq!(x0_hist[0].new_value, 11);
        assert_eq!(x0_hist[1].new_value, 99);
        assert_eq!(sess.continue_forward(&[]), 2);
        assert_eq!(sess.registers().get("x0").copied(), Some(99));
        sess.reverse_step().unwrap();
        assert_eq!(sess.registers().get("x0").copied(), Some(11));
        assert_eq!(sess.registers().get("x1").copied(), Some(22));

        // Stalked MemWrite + BasicBlock reverse_watchpoint rollback
        let stalk_events = vec![
            crate::probe::ProbeEventRecord {
                event_kind: crate::probe::ProbeEventKind::BasicBlock,
                seq: 1,
                timestamp_ns: 100,
                tid: 1,
                hook_id: 0,
                pc: 0x0001_0000_5000,
                ret_addr: 0,
                indirect_target: 0,
                ret_val: 0,
                args: [0; 8],
                payload: Vec::new(),
            },
            crate::probe::ProbeEventRecord {
                event_kind: crate::probe::ProbeEventKind::MemWrite,
                seq: 2,
                timestamp_ns: 101,
                tid: 1,
                hook_id: 0,
                pc: 0x0001_0000_5014,
                ret_addr: 0,
                indirect_target: 0,
                ret_val: 0,
                args: [0x60_0000, 4, 0, 0, 0, 0, 0, 0],
                payload: vec![0xAA, 0xBB, 0xCC, 0xDD, b'Z', b'E', b'U', b'S'],
            },
        ];
        let st_ttd = TtdTrace::from_probe_events(&stalk_events, Architecture::Arm64, "stalk-ttd");
        let mut st_sess = TimeTravelSession::new(st_ttd);
        assert_eq!(st_sess.continue_forward(&[]), 2);
        assert_eq!(st_sess.read_memory(0x60_0000, 4), b"ZEUS");
        let wh = st_sess.reverse_watchpoint(0x60_0000, 4).unwrap().unwrap();
        assert_eq!(wh.pc, 0x0001_0000_5014);
        assert_eq!(
            st_sess.read_memory(0x60_0000, 4),
            vec![0xAA, 0xBB, 0xCC, 0xDD]
        );
    }

    #[test]
    fn streaming_ttd_session_seek_reverse_watchpoint_taint_backslice_and_symbolicate() {
        let db_path = std::env::temp_dir().join(format!(
            "zeus_stream_ttd_test_{}.zeusdb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);
        let meta =
            stream_generate_synthetic_workload(&db_path, "wk1", Architecture::X86_64, 10_000)
                .unwrap();
        assert_eq!(meta.total_steps, 10_000);

        let mut sess = StreamingTtdSession::open(&db_path, "wk1").unwrap();
        assert_eq!(sess.seek(10_000).unwrap(), 10_000);
        assert_eq!(sess.read_memory(0x70_2000, 4), b"SINK");

        let hit = sess.reverse_watchpoint(0x70_2000, 4).unwrap().unwrap();
        assert_eq!(hit.seq, 9_997);
        assert_eq!(sess.read_memory(0x70_2000, 4), vec![0xDE, 0xAD, 0xBE, 0xEF]);

        let slice = sess
            .taint_backslice(9_997, None, Some((0x70_2000, 4)), 16)
            .unwrap();
        assert_eq!(slice.steps.len(), 3);
        assert!(slice.root_sources.iter().any(|s| s == "0x700000"));

        let rax_hist = sess.register_history("RAX", 8).unwrap();
        assert_eq!(rax_hist.len(), 8);
        assert_eq!(rax_hist[0].seq, 0);
        assert_eq!(rax_hist[0].new_value, 1);
        assert_eq!(rax_hist[7].seq, 7);
        let rcx_hist = sess.register_history("rcx", 16).unwrap();
        assert!(!rcx_hist.is_empty());

        let mut an = Analysis::analyze(
            std::sync::Arc::from(&[0xC3u8; 16][..]),
            None,
            Some(zeus_core::arch::RawOptions {
                architecture: Architecture::X86_64,
                base: 0x40_1000,
                endian: None,
            }),
        )
        .unwrap();
        an.set_symbol_name(0x40_1000, "_$s4Main8decrypt1yys6UInt64VF");
        let frames =
            symbolicate_addresses(&[0x40_1000], Some(&an), &SymbolicationConfig::default())
                .unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].source, "analysis");
        assert!(frames[0].symbol.is_some());
        drop(sess);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn ttd_parses_mem_width_and_semicolon_src_reg_from_trace() {
        let trace = ExecutionTrace {
            trace_id: "mem_w_parse".into(),
            architecture: Architecture::Thumb,
            function_addr: 0x0800_0000,
            input_regs: BTreeMap::new(),
            source: TraceSourceKind::ZirEmulator,
            return_value: 0,
            total_steps: 2,
            unlifted_steps: 0,
            events: vec![
                TraceEvent {
                    step: 0,
                    pc: 0x0800_0000,
                    op: "Load".into(),
                    insn_text: Some("src_reg=R0;mem_w=1".into()),
                    dst_reg: Some("R2".into()),
                    dst_val: Some(0x42),
                    mem_addr: Some(0x2000_4005),
                    mem_val: Some(0x42),
                    is_mem_write: false,
                    ..Default::default()
                },
                TraceEvent {
                    step: 1,
                    pc: 0x0800_0002,
                    op: "Store".into(),
                    insn_text: Some("src_reg=R2,R3;mem_w=1".into()),
                    mem_addr: Some(0x0),
                    mem_val: Some(0x42),
                    is_mem_write: true,
                    ..Default::default()
                },
            ],
            indirect_targets: Vec::new(),
            recovered_strings: Vec::new(),
        };
        let ttd = TtdTrace::from_execution_trace(&trace);
        assert_eq!(ttd.events[0].mem_reads[0].bytes.len(), 1);
        assert_eq!(ttd.events[1].mem_writes[0].new_bytes.len(), 1);
        let sess = TimeTravelSession::new(ttd);
        let slice = sess
            .taint_backslice(1, Some("R2"), Some((0x0, 1)), 16)
            .expect("backslice");
        assert!(slice.root_sources.iter().any(|r| r == "0x20004005"));
    }

    #[test]
    fn ttd_backslice_matches_target_seq_mem_reads_on_crash_load() {
        let trace = ExecutionTrace {
            trace_id: "target_seq_mem_read".into(),
            architecture: Architecture::Thumb,
            function_addr: 0x0800_0000,
            input_regs: BTreeMap::new(),
            source: TraceSourceKind::ZirEmulator,
            return_value: 0,
            total_steps: 3,
            unlifted_steps: 0,
            events: vec![
                TraceEvent {
                    step: 0,
                    pc: 0x0800_0000,
                    op: "Store".into(),
                    mem_addr: Some(0x2000_4005),
                    mem_val: Some(0xAA),
                    is_mem_write: true,
                    insn_text: Some("mem_w=1".into()),
                    ..Default::default()
                },
                TraceEvent {
                    step: 1,
                    pc: 0x0800_0002,
                    op: "Load".into(),
                    dst_reg: Some("R2".into()),
                    dst_val: Some(0xAA),
                    mem_addr: Some(0x2000_4005),
                    mem_val: Some(0xAA),
                    is_mem_write: false,
                    insn_text: Some("mem_w=1".into()),
                    ..Default::default()
                },
                TraceEvent {
                    step: 2,
                    pc: 0x0800_0004,
                    op: "Load".into(),
                    mem_addr: Some(0x0),
                    mem_val: Some(0),
                    is_mem_write: false,
                    insn_text: Some("src_reg=R2;mem_w=4".into()),
                    ..Default::default()
                },
            ],
            indirect_targets: Vec::new(),
            recovered_strings: Vec::new(),
        };
        let sess = TimeTravelSession::new(TtdTrace::from_execution_trace(&trace));
        let slice = sess
            .taint_backslice(2, None, Some((0x0, 4)), 16)
            .expect("backslice on crash load");
        assert!(slice.steps.iter().any(|s| s.pc == 0x0800_0004));
        assert!(slice.steps.iter().any(|s| s.pc == 0x0800_0002));
        assert!(slice.root_sources.iter().any(|r| r == "0x20004005"));
    }
}
