#![forbid(unsafe_code)]
//! Offline execution trace recording, external trace import (JSONL / PC-list),
//! hotspot analysis, and `.zeusdb`-persistable trace overlays.

use crate::emu::{EmuResult, emulate_analysis_with_hooks};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceSourceKind {
    ZirEmulator,
    JsonlImport,
    PcListImport,
    GdbRsp,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub step: u64,
    pub pc: u64,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insn_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_reg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_val: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_val: Option<u64>,
    #[serde(default)]
    pub is_mem_write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_taken: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub regs_snapshot: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionTrace {
    pub trace_id: String,
    pub architecture: Architecture,
    pub function_addr: u64,
    pub source: TraceSourceKind,
    #[serde(default)]
    pub input_regs: BTreeMap<String, u64>,
    #[serde(default)]
    pub return_value: u64,
    pub total_steps: usize,
    #[serde(default)]
    pub unlifted_steps: u64,
    pub events: Vec<TraceEvent>,
    #[serde(default)]
    pub indirect_targets: Vec<(u64, u64)>,
    #[serde(default)]
    pub recovered_strings: Vec<(u64, String)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceHotspotSummary {
    pub total_events: usize,
    pub unique_pcs: usize,
    pub hot_pcs: Vec<(u64, usize)>,
    pub hot_indirect_branches: Vec<(u64, Vec<u64>)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedTraceOverlay {
    pub trace_id: String,
    pub input_sha256: String,
    pub mapping_revision: u64,
    pub hotspots: TraceHotspotSummary,
    pub trace: ExecutionTrace,
}

/// Emulate a function in `analysis` and capture a detailed execution trace.
pub fn record_function_trace(
    analysis: &Analysis,
    address: u64,
    trace_id: &str,
    init_regs: &BTreeMap<String, u64>,
    init_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<(ExecutionTrace, EmuResult), String> {
    let (emu_res, (events, indirect_targets)) = emulate_analysis_with_hooks(
        analysis,
        address,
        init_regs,
        init_mem,
        max_steps.clamp(1, 200_000),
        false,
        |emu| {
            emu.record_detailed_trace = true;
        },
        |emu| {
            (
                std::mem::take(&mut emu.detailed_events),
                std::mem::take(&mut emu.indirect_observations),
            )
        },
    )?;
    let trace = ExecutionTrace {
        trace_id: trace_id.to_owned(),
        architecture: analysis.layout.architecture,
        function_addr: address,
        source: TraceSourceKind::ZirEmulator,
        input_regs: init_regs.clone(),
        return_value: emu_res.return_value,
        total_steps: events.len(),
        unlifted_steps: emu_res.unlifted_steps,
        events,
        indirect_targets,
        recovered_strings: emu_res.recovered_strings.clone(),
    };
    Ok((trace, emu_res))
}

#[derive(Deserialize)]
struct RawJsonlEvent {
    #[serde(default)]
    step: Option<u64>,
    pc: serde_json::Value,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    insn: Option<String>,
    #[serde(default)]
    dst_reg: Option<String>,
    #[serde(default)]
    dst_val: Option<serde_json::Value>,
    #[serde(default)]
    mem_addr: Option<serde_json::Value>,
    #[serde(default)]
    mem_val: Option<serde_json::Value>,
    #[serde(default)]
    is_mem_write: Option<bool>,
    #[serde(default)]
    branch_target: Option<serde_json::Value>,
    #[serde(default)]
    branch_taken: Option<bool>,
    #[serde(default)]
    regs: Option<BTreeMap<String, serde_json::Value>>,
}

fn parse_u64_json(val: &serde_json::Value) -> Result<u64, String> {
    match val {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("Expected unsigned integer, got {n}")),
        serde_json::Value::String(s) => parse_hex_or_dec(s),
        other => Err(format!("Expected integer or hex string, got {other}")),
    }
}

fn parse_hex_or_dec(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("Invalid hex '{t}': {e}"))
    } else {
        t.parse::<u64>()
            .map_err(|e| format!("Invalid integer '{t}': {e}"))
    }
}

/// Import an external JSONL execution trace (compatible with Intel PT / TTD / instrumentation hooks / QEMU / GDB exports).
pub fn import_jsonl_trace(
    data: &str,
    arch: Architecture,
    trace_id: &str,
    function_addr: u64,
) -> Result<ExecutionTrace, String> {
    let mut events = Vec::new();
    let mut indirect_targets = Vec::new();
    for (idx, line) in data.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let raw: RawJsonlEvent = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid JSONL trace line {}: {e}", idx + 1))?;
        let pc = parse_u64_json(&raw.pc)?;
        let dst_val = raw.dst_val.as_ref().map(parse_u64_json).transpose()?;
        let mem_addr = raw.mem_addr.as_ref().map(parse_u64_json).transpose()?;
        let mem_val = raw.mem_val.as_ref().map(parse_u64_json).transpose()?;
        let branch_target = raw.branch_target.as_ref().map(parse_u64_json).transpose()?;
        if let Some(bt) = branch_target {
            indirect_targets.push((pc, bt));
        }
        let mut regs_snapshot = BTreeMap::new();
        if let Some(regs) = raw.regs {
            for (k, v) in regs {
                regs_snapshot.insert(k, parse_u64_json(&v)?);
            }
        }
        events.push(TraceEvent {
            step: raw.step.unwrap_or((events.len() + 1) as u64),
            pc,
            op: raw.op.unwrap_or_else(|| "exec".into()),
            insn_text: raw.insn,
            dst_reg: raw.dst_reg,
            dst_val,
            mem_addr,
            mem_val,
            is_mem_write: raw.is_mem_write.unwrap_or(false),
            branch_target,
            branch_taken: raw.branch_taken,
            regs_snapshot,
        });
    }
    if events.is_empty() {
        return Err("JSONL trace contained zero events.".into());
    }
    let fn_addr = if function_addr != 0 {
        function_addr
    } else {
        events[0].pc
    };
    let input_regs = events[0].regs_snapshot.clone();
    Ok(ExecutionTrace {
        trace_id: trace_id.to_owned(),
        architecture: arch,
        function_addr: fn_addr,
        source: TraceSourceKind::JsonlImport,
        input_regs,
        return_value: 0,
        total_steps: events.len(),
        unlifted_steps: 0,
        events,
        indirect_targets,
        recovered_strings: Vec::new(),
    })
}

/// Import a plain newline-separated PC trace (`0x1000`, `0x1004`, ...).
pub fn import_pc_list_trace(
    data: &str,
    arch: Architecture,
    trace_id: &str,
    function_addr: u64,
) -> Result<ExecutionTrace, String> {
    let mut events = Vec::new();
    for line in data.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let pc = parse_hex_or_dec(trimmed)?;
        events.push(TraceEvent {
            step: (events.len() + 1) as u64,
            pc,
            op: "pc".into(),
            ..Default::default()
        });
    }
    if events.is_empty() {
        return Err("PC-list trace contained zero entries.".into());
    }
    let fn_addr = if function_addr != 0 {
        function_addr
    } else {
        events[0].pc
    };
    Ok(ExecutionTrace {
        trace_id: trace_id.to_owned(),
        architecture: arch,
        function_addr: fn_addr,
        source: TraceSourceKind::PcListImport,
        input_regs: BTreeMap::new(),
        return_value: 0,
        total_steps: events.len(),
        unlifted_steps: 0,
        events,
        indirect_targets: Vec::new(),
        recovered_strings: Vec::new(),
    })
}

/// Summarize hot basic-block/instruction PCs and indirect branch targets in `trace`.
pub fn analyze_trace_hotspots(trace: &ExecutionTrace) -> TraceHotspotSummary {
    let mut pc_counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut indirect: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for ev in &trace.events {
        *pc_counts.entry(ev.pc).or_default() += 1;
        if let Some(bt) = ev.branch_target {
            indirect.entry(ev.pc).or_default().insert(bt);
        }
    }
    for &(src, dst) in &trace.indirect_targets {
        indirect.entry(src).or_default().insert(dst);
    }

    let mut hot_pcs: Vec<(u64, usize)> = pc_counts.iter().map(|(&p, &c)| (p, c)).collect();
    hot_pcs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hot_pcs.truncate(24);

    let hot_indirect_branches: Vec<(u64, Vec<u64>)> = indirect
        .into_iter()
        .map(|(pc, targets)| (pc, targets.into_iter().collect()))
        .collect();

    TraceHotspotSummary {
        total_events: trace.events.len(),
        unique_pcs: pc_counts.len(),
        hot_pcs,
        hot_indirect_branches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_and_pc_list_import_and_hotspots() {
        let jsonl = r#"
# comment
{"step":1,"pc":"0x1000","op":"branch_ind","branch_target":"0x1100","regs":{"x0":"0x5","sp":"0x7fff0000"}}
{"step":2,"pc":"0x1100","op":"add","dst_reg":"x0","dst_val":"0x6"}
{"step":3,"pc":"0x1000","op":"branch_ind","branch_target":"0x1200","regs":{"x0":"0x6"}}
"#;
        let tr =
            import_jsonl_trace(jsonl, Architecture::Arm64, "t1", 0x1000).expect("import jsonl");
        assert_eq!(tr.events.len(), 3);
        assert_eq!(tr.indirect_targets.len(), 2);
        let hs = analyze_trace_hotspots(&tr);
        assert_eq!(hs.total_events, 3);
        assert_eq!(hs.unique_pcs, 2);
        assert_eq!(hs.hot_pcs[0], (0x1000, 2));
        assert_eq!(hs.hot_indirect_branches.len(), 1);
        assert_eq!(hs.hot_indirect_branches[0].1, vec![0x1100, 0x1200]);

        let pcs = "0x2000\n0x2004\n0x2000\n";
        let pt = import_pc_list_trace(pcs, Architecture::X86_64, "p1", 0x2000).expect("import pcs");
        assert_eq!(pt.events.len(), 3);
        assert_eq!(analyze_trace_hotspots(&pt).hot_pcs[0], (0x2000, 2));
    }
}
