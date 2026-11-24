//! Dynamic analysis primitives: emulation state, breakpoints, and trace records.
//!
//! Phase 5 implements the pure-Rust ZIR virtual machine, taint/symbolic engine,
//! GDB Remote Serial Protocol (RSP) client, and direct OS debuggers.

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
