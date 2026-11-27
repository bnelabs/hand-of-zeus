//! Dynamic analysis, emulation, taint/interval reasoning, and pure-Rust live debugging.

pub mod emu;
pub mod gdb_rsp;
pub mod jni_probe;
pub mod native;
pub mod taint;

pub use emu::{
    EmuResult, EmuSnapshot, EmuStopReason, MAX_WINDOWS_MODULES, WindowsModule, ZirEmulator,
    emulate_analysis_function, emulate_analysis_function_with_loader,
    emulate_analysis_function_with_modules, emulate_workspace_function,
    emulate_workspace_function_with_setup, lift_analysis_function, load_windows_dependencies,
    load_windows_dependencies_with_search, load_windows_modules,
};
pub use gdb_rsp::{
    GdbRspClient, RegisterDesc, StackFrame, StopReply, decode_g_packet, eval_watch_expr,
    parse_target_xml_registers, unwind_backtrace,
};
pub use jni_probe::{RecoveredJniMethod, recover_jni_register_natives, resolve_elf_ifunc_via_emu};
pub use native::{
    EmulatedDebugSession, NativePlatformInfo, NativeProcessHandle, TraceOverlay,
    native_platform_info, validate_live_attach_consent,
};
pub use taint::{
    Interval, IntervalReport, OpaquePredicate, TaintReport, TaintSinkHit, TaintSinkKind,
    TaintSource, analyze_intervals, analyze_taint, analyze_taint_on_analysis,
};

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
