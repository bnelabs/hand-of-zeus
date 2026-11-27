#![forbid(unsafe_code)]
//! Self-Modifying Code (SMC) & Multi-Stage Packer Unpacker via W^X Emulation Timelines.

use crate::emu::{EmuStopReason, ZirEmulator, emulate_analysis_with_hooks};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeus_analysis::analysis::Analysis;
use zeus_formats::rebuild::RecoveredImport;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WxTransition {
    pub stage: usize,
    pub step: u64,
    pub from_pc: u64,
    pub to_pc: u64,
    pub written_region_start: u64,
    pub written_region_size: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryTimelineSnapshot {
    pub stage: usize,
    pub step: u64,
    pub pc: u64,
    pub overlay_bytes: usize,
    pub written_ranges: Vec<(u64, usize)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UnpackConfig {
    pub start_address: Option<u64>,
    pub stop_address: Option<u64>,
    pub max_steps: u64,
    pub registers: BTreeMap<String, u64>,
    /// Optional synthetic API stubs: `(stub_va -> (library, symbol))`.
    pub api_stubs: BTreeMap<u64, (String, String)>,
    /// Optional import slot resolver address (when stub writes or resolves imports).
    pub resolver_va: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnpackResult {
    pub oep: u64,
    pub wx_transitions: Vec<WxTransition>,
    pub snapshots: Vec<MemoryTimelineSnapshot>,
    pub recovered_imports: Vec<RecoveredImport>,
    pub written_ranges: Vec<(u64, usize)>,
    pub pre_unpack_entropy: f64,
    pub post_unpack_entropy: f64,
    pub recovered_strings: Vec<(u64, String)>,
    pub steps_executed: u64,
    pub unlifted_steps: u64,
    pub stop_reason: EmuStopReason,
    pub return_value: u64,
    #[serde(skip)]
    pub memory_overlay: BTreeMap<u64, u8>,
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Emulate a packed/self-modifying binary from `start_address` (or entry point),
/// tracking W^X transitions, memory timeline snapshots, OEP, and runtime-resolved imports.
pub fn unpack_binary_via_emu(
    analysis: &Analysis,
    cfg: &UnpackConfig,
) -> Result<UnpackResult, String> {
    let entry = cfg
        .start_address
        .or(analysis.layout.entry)
        .or_else(|| analysis.functions.first().map(|f| f.start))
        .ok_or("No entry point or start_address available for unpacking.")?;

    let max_steps = if cfg.max_steps == 0 {
        150_000
    } else {
        cfg.max_steps.clamp(1, 500_000)
    };
    let stop_addr_opt = cfg.stop_address;
    let api_stubs = cfg.api_stubs.clone();
    let (emu_res, (wx_transitions, snapshots, mut recorded_imports, overlay)) =
        emulate_analysis_with_hooks(
            analysis,
            entry,
            &cfg.registers,
            &[],
            max_steps,
            true,
            |emu| {
                emu.track_wx_unpack = true;
                emu.include_stack_strings = true;
                if let Some(stop_addr) = stop_addr_opt {
                    emu.add_breakpoint(stop_addr);
                }
                for (&stub_va, (lib, sym)) in &api_stubs {
                    let lib_c = lib.clone();
                    let sym_c = sym.clone();
                    emu.register_call_stub(
                        stub_va,
                        Arc::new(move |e: &mut ZirEmulator| {
                            e.recorded_unpack_imports.push(RecoveredImport {
                                slot_va: stub_va,
                                thunk_va: Some(e.cpu.pc),
                                library: lib_c.clone(),
                                symbol: sym_c.clone(),
                                resolved_va: stub_va,
                            });
                            0
                        }),
                    );
                }
            },
            |e| {
                let wx = std::mem::take(&mut e.wx_transitions);
                let snaps = std::mem::take(&mut e.memory_snapshots);
                let imps = std::mem::take(&mut e.recorded_unpack_imports);
                let ram = e.ram_overlay_snapshot();
                (wx, snaps, imps, ram)
            },
        )?;

    // Deduplicate recovered imports by (library, symbol, slot_va)
    let mut seen_imps = std::collections::BTreeSet::new();
    recorded_imports
        .retain(|imp| seen_imps.insert((imp.library.clone(), imp.symbol.clone(), imp.slot_va)));

    // Determine OEP: explicit stop_address if breakpoint hit, else last W^X transition target
    let oep = match emu_res.stop_reason {
        EmuStopReason::BreakpointHit(addr) => addr,
        _ => wx_transitions.last().map(|t| t.to_pc).unwrap_or(entry),
    };

    let written_ranges: Vec<(u64, usize)> = emu_res
        .written_ranges
        .iter()
        .map(|(start, buf)| (*start, buf.len()))
        .collect();

    // Measure Shannon entropy before vs after unpacking on the final OEP written region
    // (or across all written overlay addresses if no W^X transition fired).
    let (sample_start, sample_len) = wx_transitions
        .last()
        .filter(|t| t.written_region_size > 0)
        .map(|t| (t.written_region_start, t.written_region_size.min(4096)))
        .or_else(|| written_ranges.last().map(|&(s, l)| (s, l.min(4096))))
        .unwrap_or((0, 0));

    let (pre_unpack_entropy, post_unpack_entropy) = if sample_len > 0 {
        let mut pre = Vec::with_capacity(sample_len);
        let mut post = Vec::with_capacity(sample_len);
        let orig = analysis.bytes_at(sample_start, sample_len);
        for off in 0..sample_len {
            let va = sample_start.wrapping_add(off as u64);
            let b_pre = orig.get(off).copied().unwrap_or(0);
            let b_post = overlay.get(&va).copied().unwrap_or(b_pre);
            pre.push(b_pre);
            post.push(b_post);
        }
        (shannon_entropy(&pre), shannon_entropy(&post))
    } else {
        (0.0, 0.0)
    };

    Ok(UnpackResult {
        oep,
        wx_transitions,
        snapshots,
        recovered_imports: recorded_imports,
        written_ranges,
        pre_unpack_entropy,
        post_unpack_entropy,
        recovered_strings: emu_res.recovered_strings,
        steps_executed: emu_res.steps_executed,
        unlifted_steps: emu_res.unlifted_steps,
        stop_reason: emu_res.stop_reason,
        return_value: emu_res.return_value,
        memory_overlay: overlay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_types_and_config_defaults() {
        let cfg = UnpackConfig::default();
        assert_eq!(cfg.max_steps, 0);
        assert!(cfg.start_address.is_none());
        let tr = WxTransition {
            stage: 1,
            step: 42,
            from_pc: 0x1000,
            to_pc: 0x2000,
            written_region_start: 0x2000,
            written_region_size: 64,
        };
        assert_eq!(tr.stage, 1);
        assert_eq!(tr.to_pc, 0x2000);
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 16]), 0.0);
        assert!(shannon_entropy(&(0u8..=255).collect::<Vec<_>>()) > 7.99);
    }
}
