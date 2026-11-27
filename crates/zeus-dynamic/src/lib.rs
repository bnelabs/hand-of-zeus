//! Dynamic analysis, emulation, taint/interval reasoning, and pure-Rust live debugging.

pub mod devirt;
pub mod emu;
pub mod gdb_rsp;
pub mod jni_probe;
pub mod native;
pub mod taint;
pub mod trace;
pub mod unpack;

pub use devirt::{
    DevirtResult, EquivalenceCheck, VmStructureReport, devirtualize_from_traces,
    devirtualize_from_traces_verified, explore_and_devirtualize,
};
pub use emu::{
    EmuResult, EmuSnapshot, EmuStopReason, MAX_WINDOWS_MODULES, WindowsModule, ZirEmulator,
    emulate_analysis_function, emulate_analysis_function_with_loader,
    emulate_analysis_function_with_modules, emulate_analysis_with_hooks,
    emulate_workspace_function, emulate_workspace_function_with_setup, lift_analysis_function,
    load_windows_dependencies, load_windows_dependencies_with_search, load_windows_modules,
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
pub use trace::{
    ExecutionTrace, PersistedTraceOverlay, TraceEvent, TraceHotspotSummary, TraceSourceKind,
    analyze_trace_hotspots, import_jsonl_trace, import_pc_list_trace, record_function_trace,
};
pub use unpack::{
    MemoryTimelineSnapshot, UnpackConfig, UnpackResult, WxTransition, unpack_binary_via_emu,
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
