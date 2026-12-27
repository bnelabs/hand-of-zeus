#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CpuState {
    pub pc: u64,
    pub registers: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BreakpointKind {
    Software,
    HardwareExec,
    WatchRead,
    WatchWrite,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Breakpoint {
    pub id: u64,
    pub address: u64,
    pub kind: BreakpointKind,
    pub enabled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceStep {
    pub step: u64,
    pub address: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubTtdMemWrite {
    pub addr: u64,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubTtdMemRead {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubTtdStepEvent {
    pub seq: u64,
    pub tid: u64,
    pub pc: u64,
    #[serde(default)]
    pub reg_deltas: BTreeMap<String, (u64, u64)>,
    #[serde(default)]
    pub mem_writes: Vec<StubTtdMemWrite>,
    #[serde(default)]
    pub mem_reads: Vec<StubTtdMemRead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indirect_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubTtdTrace {
    pub trace_id: String,
    pub architecture: String,
    pub initial_regs: BTreeMap<String, u64>,
    pub initial_memory: BTreeMap<u64, Vec<u8>>,
    pub events: Vec<StubTtdStepEvent>,
}
