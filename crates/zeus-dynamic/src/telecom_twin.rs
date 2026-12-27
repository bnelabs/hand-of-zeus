#![forbid(unsafe_code)]

//! Virtual RAN / Baseband RTOS Message-Queue Twin & Deterministic TTD Crash Backslice.
//!
//! Accepts real packet payloads extracted from PCAP/PCAPNG/GSMTAP captures,
//! dispatches them sequentially through a bounded RTOS task message queue into
//! `ZirEmulator` (using O(1) CoW snapshots, synthesized MMIO, and ABI buffer/register
//! delivery), records block/edge coverage progression, and runs deterministic TTD
//! reverse-taint backslice on any fault to pinpoint exact offending input offsets.

use crate::ecu_fuzz::{
    FuzzInputDelivery, TtdCrashAnalysis, analyze_crash_with_ttd, apply_delivery,
    build_rehost_emulator, resolve_firmware_entry, stack_register_name,
};
use crate::mmio_model::{FaultEvent, FaultMonitorConfig, MmioModelSet, MmioRange};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::time::Instant;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TwinInputPacket {
    pub packet_index: usize,
    pub protocol: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TwinReplayConfig {
    pub capture_path: String,
    pub entry_va: Option<u64>,
    pub buf_addr: u64,
    pub max_len: usize,
    pub ptr_reg: Option<String>,
    pub len_reg: Option<String>,
    pub max_steps_per_packet: u64,
    pub max_call_depth: usize,
    pub queue_depth: usize,
    pub ttd_backslice: bool,
    pub stateful: bool,
}

impl Default for TwinReplayConfig {
    fn default() -> Self {
        Self {
            capture_path: String::new(),
            entry_va: None,
            buf_addr: 0x2000_4000,
            max_len: 1024,
            ptr_reg: None,
            len_reg: None,
            max_steps_per_packet: 25_000,
            max_call_depth: 24,
            queue_depth: 64,
            ttd_backslice: true,
            stateful: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TwinPacketOutcome {
    pub packet_index: usize,
    pub protocol: String,
    pub payload_len: usize,
    pub steps_executed: u64,
    pub covered_blocks: usize,
    pub new_edges: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<FaultEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttd_analysis: Option<TtdCrashAnalysis>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TwinReplayReport {
    pub architecture: String,
    pub capture_path: String,
    pub entry_va: u64,
    pub hex_entry_va: String,
    pub queue_depth: usize,
    pub stateful: bool,
    pub packets_enqueued: usize,
    pub packets_replayed: usize,
    pub total_covered_blocks: usize,
    pub cumulative_block_progression: Vec<usize>,
    pub unique_edges: usize,
    pub crash_count: usize,
    pub elapsed_ms: u64,
    pub outcomes: Vec<TwinPacketOutcome>,
    pub mmio_models: MmioModelSet,
}

fn default_ptr_len_regs(arch: Architecture) -> (String, String) {
    match arch {
        Architecture::Arm64 => ("x0".into(), "x1".into()),
        Architecture::TriCore => ("a4".into(), "d4".into()),
        Architecture::PowerPc32
        | Architecture::PowerPcVle
        | Architecture::RiscV32
        | Architecture::RiscV64 => {
            if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
                ("a0".into(), "a1".into())
            } else {
                ("r3".into(), "r4".into())
            }
        }
        Architecture::Rh850 => ("r6".into(), "r7".into()),
        _ => ("r0".into(), "r1".into()),
    }
}

/// Replay a stream of capture packets through a bounded RTOS message queue into `ZirEmulator`.
pub fn run_virtual_telecom_twin(
    analysis: &Analysis,
    packets: &[TwinInputPacket],
    config: &TwinReplayConfig,
) -> Result<TwinReplayReport, String> {
    let start_time = Instant::now();
    let arch = analysis.layout.architecture;
    let entry_va = resolve_firmware_entry(analysis, config.entry_va)?;

    let mut emu =
        build_rehost_emulator(analysis, None, None, None, config.max_steps_per_packet, &[]);

    let sp_name = stack_register_name(arch);
    if emu.get_reg(sp_name) == 0 {
        let fallback_sp = match arch {
            Architecture::Arm64 => 0x4001_0000u64,
            _ => 0x2002_0000u64,
        };
        emu.set_reg(sp_name, fallback_sp);
        emu.stack_base = fallback_sp;
    }

    let (def_ptr, def_len) = default_ptr_len_regs(arch);
    let ptr_reg = config.ptr_reg.clone().unwrap_or(def_ptr);
    let len_reg = config.len_reg.clone().unwrap_or(def_len);
    let delivery = FuzzInputDelivery::Hybrid {
        buf_addr: config.buf_addr,
        max_len: config.max_len.max(256),
        ptr_reg: Some(ptr_reg),
        len_reg: Some(len_reg),
    };

    let mut monitor = FaultMonitorConfig {
        allowed_mmio_ranges: MmioModelSet::default_ranges_for_arch(arch),
        check_unmapped_read: true,
        ..Default::default()
    };
    let mut section_flash = Vec::new();
    for sec in &analysis.layout.sections {
        if sec.size > 0 {
            let end = sec.address.saturating_add(sec.size.saturating_sub(1));
            if sec.executable || (!sec.writable && sec.address != 0) {
                section_flash.push(MmioRange {
                    start: sec.address,
                    end,
                });
            } else if sec.writable {
                monitor.ram_ranges.push(MmioRange {
                    start: sec.address,
                    end,
                });
            }
        }
    }
    if !section_flash.is_empty() {
        monitor.flash_ranges = section_flash;
    }
    if emu.stack_base != 0 {
        monitor.stack_min = emu.stack_base.saturating_sub(0x8000);
        monitor.stack_max = emu.stack_base.saturating_add(0x400);
        if !monitor
            .ram_ranges
            .iter()
            .any(|r| r.contains(emu.stack_base.saturating_sub(4)))
        {
            monitor.ram_ranges.push(MmioRange {
                start: monitor.stack_min,
                end: monitor.stack_max,
            });
        }
    }
    let buf_end = config
        .buf_addr
        .saturating_add(config.max_len.max(256) as u64);
    if !monitor
        .ram_ranges
        .iter()
        .any(|r| r.contains(config.buf_addr))
    {
        monitor.ram_ranges.push(MmioRange {
            start: config.buf_addr,
            end: buf_end,
        });
    }
    monitor.watchdog_steps = Some(config.max_steps_per_packet);

    let boot_snap = emu.freeze_cow_snapshot();
    let mut live_snap = boot_snap.clone();
    emu.set_fault_monitor(Some(monitor));
    emu.max_steps = config.max_steps_per_packet;

    let queue_cap = config.queue_depth.max(1);
    let mut rtos_mailbox: VecDeque<&TwinInputPacket> = VecDeque::with_capacity(queue_cap);
    let mut seen_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut seen_edges: BTreeSet<u64> = BTreeSet::new();
    let mut progression = Vec::new();
    let mut outcomes = Vec::new();
    let mut crash_count = 0usize;
    let mut enqueued = 0usize;

    let mut idx = 0usize;
    while idx < packets.len() || !rtos_mailbox.is_empty() {
        while idx < packets.len() && rtos_mailbox.len() < queue_cap {
            rtos_mailbox.push_back(&packets[idx]);
            idx += 1;
            enqueued += 1;
        }
        let Some(pkt) = rtos_mailbox.pop_front() else {
            break;
        };
        let pre_pkt_snap = if config.stateful {
            crate::emu::CowEmuSnapshot {
                frozen_ram: live_snap.frozen_ram.clone(),
                mmio: live_snap.mmio.clone(),
                ..boot_snap.clone()
            }
        } else {
            boot_snap.clone()
        };
        emu.restore_cow_snapshot(&pre_pkt_snap, &pkt.payload);
        emu.clear_recorded_faults();
        emu.clear_coverage();
        if let Some(engine) = emu.mmio_engine_mut() {
            engine.set_fuzz_input(&pkt.payload);
        }
        apply_delivery(&mut emu, &delivery, &pkt.payload);
        let res = emu.run_with_analysis(analysis, entry_va, config.max_call_depth)?;

        let pkt_blocks = emu.covered_blocks().len();
        for &bb in emu.covered_blocks() {
            seen_blocks.insert(bb);
        }
        let mut new_edges = 0usize;
        for &e in emu.edge_coverage_hashes() {
            if seen_edges.insert(e) {
                new_edges += 1;
            }
        }
        progression.push(seen_blocks.len());

        let fault = emu.recorded_faults().first().cloned();
        if fault.is_none() && config.stateful {
            live_snap = emu.freeze_cow_snapshot();
        }
        let ttd_analysis = if let Some(ref f) = fault {
            crash_count += 1;
            if config.ttd_backslice {
                analyze_crash_with_ttd(
                    analysis,
                    &mut emu,
                    &pre_pkt_snap,
                    entry_va,
                    config.max_call_depth,
                    &delivery,
                    false,
                    &pkt.payload,
                    f,
                )
            } else {
                None
            }
        } else {
            None
        };

        outcomes.push(TwinPacketOutcome {
            packet_index: pkt.packet_index,
            protocol: pkt.protocol.clone(),
            payload_len: pkt.payload.len(),
            steps_executed: res.steps_executed,
            covered_blocks: pkt_blocks,
            new_edges,
            fault,
            ttd_analysis,
        });
    }

    let mmio_models = emu
        .mmio_engine()
        .map(|e| e.model_set.clone())
        .unwrap_or_else(|| MmioModelSet {
            architecture: arch.label().to_string(),
            device_name: Some("virtual-telecom-twin".into()),
            ..Default::default()
        });

    Ok(TwinReplayReport {
        architecture: arch.label().to_string(),
        capture_path: config.capture_path.clone(),
        entry_va,
        hex_entry_va: format!("0x{entry_va:x}"),
        queue_depth: queue_cap,
        stateful: config.stateful,
        packets_enqueued: enqueued,
        packets_replayed: outcomes.len(),
        total_covered_blocks: seen_blocks.len(),
        cumulative_block_progression: progression,
        unique_edges: seen_edges.len(),
        crash_count,
        elapsed_ms: start_time.elapsed().as_millis() as u64,
        outcomes,
        mmio_models,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, RawOptions};

    #[test]
    fn virtual_twin_replays_mailbox_and_backslice_tracks_offending_byte() {
        // Thumb-2 parser at 0x0800_0000:
        //   08000000: ldrb r2, [r0]
        //   08000002: cmp  r2, #0x7e      (5G NAS EPD check!)
        //   08000004: bne  +8 -> return (0x08000010)
        //   08000006: ldrb r2, [r0, #1]
        //   08000008: cmp  r2, #0xff      (boom trigger)
        //   0800000a: bne  +2 -> return (0x08000010)
        //   0800000c: movs r3, #0
        //   0800000e: str  r2, [r3, #0]   (NULL deref fault!)
        //   08000010: bx   lr
        let code: Vec<u8> = vec![
            0x02, 0x78, 0x7E, 0x2A, 0x04, 0xD1, 0x42, 0x78, 0xFF, 0x2A, 0x01, 0xD1, 0x00, 0x23,
            0x1A, 0x60, 0x70, 0x47,
        ];
        let analysis = zeus_analysis::analysis::Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");

        let pkts = vec![
            TwinInputPacket {
                packet_index: 0,
                protocol: "OTHER".into(),
                payload: vec![0x01, 0x02],
            },
            TwinInputPacket {
                packet_index: 1,
                protocol: "5G-NAS".into(),
                payload: vec![0x7E, 0x00, 0x41],
            },
            TwinInputPacket {
                packet_index: 2,
                protocol: "5G-NAS".into(),
                payload: vec![0x7E, 0xFF, 0x41],
            },
        ];
        let rep = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                ..Default::default()
            },
        )
        .expect("twin replay");

        assert_eq!(rep.packets_replayed, 3);
        assert_eq!(rep.crash_count, 1);
        assert!(rep.total_covered_blocks >= 4);
        let crash_out = &rep.outcomes[2];
        assert!(crash_out.fault.is_some());
        let ttd = crash_out.ttd_analysis.as_ref().expect("ttd");
        assert!(!ttd.slice_pcs.is_empty());
        assert!(!ttd.offending_input_offsets.is_empty());
    }

    #[test]
    fn virtual_twin_stateful_session_reaches_packet1_crash_and_stateless_does_not() {
        // Thumb-2 stateful parser at 0x0800_0000:
        // Stores state=1 at 0x2000_5000 when pkt[0]==0x10; when pkt[0]!=0x10,
        // only reads pkt[5] and derefs NULL if [0x2000_5000]==1 and pkt[5]==0x42.
        let code: Vec<u8> = vec![
            0x08, 0x4B, // ldr r3, [pc, #32] -> 0x0800_0024 (= 0x2000_5000)
            0x02, 0x78, // ldrb r2, [r0, #0]
            0x10, 0x2A, // cmp r2, #0x10
            0x02, 0xD1, // bne 0x0800_000E
            0x01, 0x22, // movs r2, #1
            0x1A, 0x70, // strb r2, [r3, #0]
            0x70, 0x47, // bx lr
            0x1A, 0x78, // 0x000E: ldrb r2, [r3, #0]
            0x01, 0x2A, // cmp r2, #1
            0x05, 0xD1, // bne 0x0800_0020
            0x42, 0x79, // ldrb r2, [r0, #5]
            0x42, 0x2A, // cmp r2, #0x42
            0x02, 0xD1, // bne 0x0800_0020
            0x00, 0x23, // movs r3, #0
            0x1A, 0x60, // str r2, [r3, #0]
            0x00, 0xBF, // nop
            0x70, 0x47, // 0x0020: bx lr
            0x00, 0xBF, // nop
            0x00, 0x50, 0x00, 0x20, // 0x0024: .word 0x20005000
        ];
        let analysis = zeus_analysis::analysis::Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");

        let pkts = vec![
            TwinInputPacket {
                packet_index: 0,
                protocol: "MQTT".into(),
                payload: vec![0x10, 0x04, b'M', b'Q', b'T', b'T'],
            },
            TwinInputPacket {
                packet_index: 1,
                protocol: "MQTT".into(),
                payload: vec![0x30, 0x06, 0x00, 0x02, b'a', 0x42, b'c', b'd'],
            },
        ];

        let stateless = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                stateful: false,
                ..Default::default()
            },
        )
        .expect("stateless replay");
        assert!(!stateless.stateful);
        assert_eq!(stateless.crash_count, 0);

        let stateful = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                stateful: true,
                ..Default::default()
            },
        )
        .expect("stateful replay");
        assert!(stateful.stateful);
        assert_eq!(stateful.crash_count, 1);
        assert!(stateful.outcomes[0].fault.is_none());
        let ttd = stateful.outcomes[1]
            .ttd_analysis
            .as_ref()
            .expect("stateful ttd");
        assert!(
            ttd.offending_input_offsets.contains(&5),
            "expected offset 5 in {:?}",
            ttd.offending_input_offsets
        );
    }

    #[test]
    fn virtual_twin_detects_unmapped_null_pointer_read_fault() {
        // Thumb-2 NULL read: movs r3, #0; ldr r2, [r3, #0]; bx lr
        let code: Vec<u8> = vec![0x00, 0x23, 0x1A, 0x68, 0x70, 0x47];
        let analysis = zeus_analysis::analysis::Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");
        let pkts = vec![TwinInputPacket {
            packet_index: 0,
            protocol: "MQTT".into(),
            payload: vec![0x30, 0x02, 0x00, 0x00],
        }];
        let rep = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                ttd_backslice: false,
                ..Default::default()
            },
        )
        .expect("replay");
        assert_eq!(rep.crash_count, 1);
        let f = rep.outcomes[0].fault.as_ref().expect("null read fault");
        assert_eq!(f.fault_addr, Some(0));
    }

    #[test]
    fn virtual_twin_backslice_recovers_exact_offset_without_fallback() {
        // Thumb-2 parser: only reads pkt[5] (ldrb r2, [r0, #5]), compares 0xAA, NULL store.
        let code: Vec<u8> = vec![
            0x42, 0x79, // ldrb r2, [r0, #5]
            0xAA, 0x2A, // cmp r2, #0xAA
            0x02, 0xD1, // bne +4 -> bx lr
            0x00, 0x23, // movs r3, #0
            0x1A, 0x60, // str r2, [r3, #0]
            0x70, 0x47, // bx lr
        ];
        let analysis = zeus_analysis::analysis::Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");
        let pkts = vec![TwinInputPacket {
            packet_index: 0,
            protocol: "MQTT".into(),
            payload: vec![1, 2, 3, 4, 5, 0xAA, 7, 8],
        }];
        let rep = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                ..Default::default()
            },
        )
        .expect("replay");
        assert_eq!(rep.crash_count, 1);
        let ttd = rep.outcomes[0].ttd_analysis.as_ref().expect("ttd");
        assert_eq!(ttd.offending_input_offsets, vec![5]);
    }

    #[test]
    fn virtual_twin_respects_queue_depth_and_rodata_reads() {
        // Thumb-2 literal pool load: ldr r2, [pc, #4] (=0x12345678); cmp r2, #0; bx lr
        let code: Vec<u8> = vec![
            0x01, 0x4A, // ldr r2, [pc, #4] -> 0x0800_0008
            0x00, 0x2A, // cmp r2, #0
            0x70, 0x47, // bx lr
            0x00, 0xBF, // nop
            0x78, 0x56, 0x34, 0x12, // 0x0800_0008 literal
        ];
        let analysis = zeus_analysis::analysis::Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");
        let pkts: Vec<_> = (0..5)
            .map(|i| TwinInputPacket {
                packet_index: i,
                protocol: "COAP".into(),
                payload: vec![0x40, 0x01, 0x00, i as u8],
            })
            .collect();
        let rep = run_virtual_telecom_twin(
            &analysis,
            &pkts,
            &TwinReplayConfig {
                entry_va: Some(0x0800_0000),
                queue_depth: 2,
                ..Default::default()
            },
        )
        .expect("replay");
        assert_eq!(rep.queue_depth, 2);
        assert_eq!(rep.packets_enqueued, 5);
        assert_eq!(rep.packets_replayed, 5);
        assert_eq!(rep.crash_count, 0);
    }
}
