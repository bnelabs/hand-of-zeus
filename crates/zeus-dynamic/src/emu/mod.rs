//! Pure-Rust ZIR Virtual Machine (`ZirEmulator`).
//!
//! Executes lifted ZIR functions across any supported ISA (x86/x86-64, ARM64, ARM/Thumb,
//! RISC-V 32/64, MIPS, AVR) on any host CPU with CoW memory overlays, deterministic
//! snapshots & rewind, API stubs, breakpoints, and automatic decrypted-string recovery.

#[allow(unused_imports)]
mod prelude {
    pub(super) use crate::paged_mem::{DirtyPageSnapshot, PagedMemory};
    pub(super) use crate::{CpuState, TraceStep};
    pub(super) use serde::{Deserialize, Serialize};
    pub(super) use std::collections::{BTreeMap, BTreeSet};
    pub(super) use std::sync::Arc;
    pub(super) use zeus_analysis::analysis::Analysis;
    pub(super) use zeus_arch::decode::{Flow, PKT_END, immediate};
    pub(super) use zeus_core::arch::{Architecture, Endian};
    pub(super) use zeus_core::mapping::BankController;
    pub(super) use zeus_core::memory::AddressSpace;
    pub(super) use zeus_core::mmio::{MmioState, MmioWrite};
    pub(super) use zeus_ir::arm64::{UNKNOWN_NZCV, canonical_register as arm64_register};
    pub(super) use zeus_ir::simd::{VectorOp, sve_pattern_count};
    pub(super) use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};
}
use prelude::*;

#[path = "../emu_automotive.rs"]
mod automotive;
#[path = "../posix_runtime.rs"]
mod posix_runtime;
#[path = "../windows_image.rs"]
mod windows_image;
#[path = "../windows_seh.rs"]
mod windows_seh;
pub use windows_image::{
    MAX_WINDOWS_MODULES, WindowsModule, load_windows_dependencies,
    load_windows_dependencies_with_search, load_windows_modules,
};
pub use windows_seh::{WindowsExceptionEvent, WindowsExceptionPhase};

mod callother;
mod exec;
mod interproc;
mod loaded;
mod memory;
mod vector_simd;

#[cfg(test)]
mod tests;

use loaded::{CallFrame, LoadedFunction, ReturnDestination, ShadowCallFrame, chk_stub};
pub use loaded::{ChkFail, lift_analysis_function};
pub const DEFAULT_STACK_BASE: u64 = 0x7FFF_0000_0000;
pub const DEFAULT_MAX_STEPS: u64 = 100_000;

pub(super) fn tricore_csfr_register(id: u32) -> Option<&'static str> {
    match id {
        0xfe00 => Some("pcxi"),
        0xfe04 => Some("psw"),
        0xfe38 => Some("fcx"),
        0xfe3c => Some("lcx"),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EmuStopReason {
    Returned(u64),
    StepLimitReached,
    BreakpointHit(u64),
    UnresolvedBranch(u64),
    X86DivideFault {
        address: u64,
        zero_divisor: bool,
    },
    X86InvalidOpcode {
        address: u64,
    },
    X86Breakpoint {
        address: u64,
    },
    X86SingleStep {
        address: u64,
    },
    X86AccessViolation {
        address: u64,
        fault_address: u64,
        operation: u64,
    },
    X86GuardPage {
        address: u64,
        fault_address: u64,
        operation: u64,
    },
    UnhandledWindowsException {
        code: u32,
        address: u64,
    },
    UnhandledPosixSignal {
        signal: i32,
        code: i32,
        address: u64,
        fault_address: u64,
    },
    UnhandledPosixException {
        address: u64,
        type_name: Option<String>,
    },
    PosixLongJmp {
        env: u64,
        value: u64,
    },
    Exited(u32),
    Halted(String),
    /// A fortified `*__chk` libc call detected an overflow and the real
    /// binary would have died in `__chk_fail` (abort) at this call site.
    CheckFailed {
        function: String,
        address: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmuSnapshot {
    pub cpu: CpuState,
    pub temps: BTreeMap<u64, u64>,
    pub ram_overlay: BTreeMap<u64, u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmio: Option<MmioState>,
    pub step_count: u64,
    pub block_id: usize,
    pub insn_idx: usize,
    #[serde(default)]
    pub entry_sp: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub register_high_halves: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub temp_high_halves: BTreeMap<u64, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub register_upper_lanes: BTreeMap<String, [u64; 6]>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeCryptoTable {
    pub kind: String,
    pub address: u64,
    pub size: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmuResult {
    pub stop_reason: EmuStopReason,
    pub final_state: CpuState,
    pub return_value: u64,
    pub steps_executed: u64,
    #[serde(default)]
    pub unlifted_steps: u64,
    pub trace: Vec<TraceStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exception_events: Vec<WindowsExceptionEvent>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exception_events_truncated: bool,
    pub written_ranges: Vec<(u64, Vec<u8>)>,
    /// Writes that landed inside the stack window (excluded from
    /// `written_ranges`); reported so stack-buffer writes are visible
    /// to memory-diff review workflows (issue #8).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_written_ranges: Vec<(u64, Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mmio_write_log: Vec<MmioWrite>,
    pub recovered_strings: Vec<(u64, String)>,
    #[serde(default)]
    pub filtered_noise_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_crypto_tables: Vec<RuntimeCryptoTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_exit_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_value_returns: Vec<u64>,
}

pub const DEFAULT_HEAP_BASE: u64 = 0x6000_0000_0000;

pub type CallStub = Arc<dyn Fn(&mut ZirEmulator) -> u64 + Send + Sync>;

/// O(1) Copy-on-Write emulator snapshot (shares untouched 4 KiB pages via `Arc`).
#[derive(Clone, Debug)]
pub struct CowEmuSnapshot {
    pub cpu: CpuState,
    pub temps: BTreeMap<u64, u64>,
    pub frozen_ram: Arc<PagedMemory>,
    pub mmio: Option<MmioState>,
    pub step_count: u64,
    pub entry_sp: Option<u64>,
    pub register_high_halves: BTreeMap<String, u64>,
    pub temp_high_halves: BTreeMap<u64, u64>,
    pub register_upper_lanes: BTreeMap<String, [u64; 6]>,
    pub temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
    pub tricore_csfr: BTreeMap<u32, u32>,
    pub arm_cp15: BTreeMap<u32, u32>,
}

/// Fast O(dirty pages) dirty-page emulator snapshot.
#[derive(Clone, Debug)]
pub struct FastEmuSnapshot {
    pub cpu: CpuState,
    pub temps: BTreeMap<u64, u64>,
    pub dirty_ram: DirtyPageSnapshot,
    pub cow_frozen_ram: Option<Arc<PagedMemory>>,
    pub mmio: Option<MmioState>,
    pub step_count: u64,
    pub block_id: usize,
    pub insn_idx: usize,
    pub entry_sp: Option<u64>,
    pub register_high_halves: BTreeMap<String, u64>,
    pub temp_high_halves: BTreeMap<u64, u64>,
    pub register_upper_lanes: BTreeMap<String, [u64; 6]>,
    pub temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
}

pub(super) struct CodeReadPage {
    pub(super) first_pc: u64,
    pub(super) bitmap: Box<[u64; 64]>,
    pub(super) distinct_count: usize,
    pub(super) min_off: u16,
    pub(super) max_off: u16,
    pub(super) detection_idx: Option<usize>,
}

pub struct ZirEmulator {
    pub architecture: Architecture,
    pub endian: Endian,
    pub code_endian: Endian,
    pub cpu: CpuState,
    mmio: Option<MmioState>,
    mmio_engine: Option<crate::mmio_model::MmioRuntimeEngine>,
    fault_monitor: Option<crate::mmio_model::FaultMonitorConfig>,
    recorded_faults: Vec<crate::mmio_model::FaultEvent>,
    track_edge_coverage: bool,
    edge_coverage_hashes: BTreeSet<u64>,
    covered_blocks: BTreeSet<u64>,
    cow_frozen_ram: Option<Arc<PagedMemory>>,
    shadow_call_stack: Vec<ShadowCallFrame>,
    cached_functions_enabled: bool,
    cached_functions: BTreeMap<u64, LoadedFunction>,
    pub stack_base: u64,
    pub max_steps: u64,
    pub trace: Vec<TraceStep>,
    exception_events: Vec<WindowsExceptionEvent>,
    exception_events_truncated: bool,
    pub breakpoints: BTreeSet<u64>,
    pub indirect_observations: Vec<(u64, u64)>,
    entry_sp: Option<u64>,
    temps: BTreeMap<u64, u64>,
    register_high_halves: BTreeMap<String, u64>,
    temp_high_halves: BTreeMap<u64, u64>,
    register_upper_lanes: BTreeMap<String, [u64; 6]>,
    temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
    pub sve_vl_bytes: u16,
    rv_vl: Option<u64>,
    rv_vtype: u64,
    rv_sew_bytes: u16,
    rv_lmul_x8: u16,
    rv_reservation: Option<u64>,
    rh850_reservation: Option<u32>,
    xtensa_win_stack: Vec<(u8, [u64; 16], u64)>,
    xtensa_last_retw: Option<(u8, u64)>,
    tricore_csa_upper: Vec<[u64; 16]>,
    tricore_csa_lower: Vec<[u64; 16]>,
    tricore_csfr: BTreeMap<u32, u32>,
    arm_cp15: BTreeMap<u32, u32>,
    wasm_module: Option<zeus_core::arch::WasmModuleInfo>,
    wasm_globals: Vec<u64>,
    wasm_memory_pages: u32,
    wasm_memory_max_pages: Option<u32>,
    wasm_extra_memories: BTreeMap<u32, Vec<u8>>,
    wasi_stdout: Vec<u8>,
    wasi_args: Vec<String>,
    wasi_exit_code: Option<u32>,
    wasm_multi_returns: Vec<u64>,
    windows_funclet_depth: usize,
    x86_trap_flag: bool,
    x86_resume_flag: bool,
    x86_direction_flag: bool,
    x86_dr: [u64; 4],
    x86_dr6: u64,
    x86_dr7: u64,
    pending_dr6_hits: u64,
    win_memory: Option<windows_seh::WinMemoryMap>,
    posix_memory: Option<posix_runtime::PosixMemoryMap>,
    win_extra_rw: Vec<std::ops::Range<u64>>,
    ram_overlay: PagedMemory,
    backing: Option<AddressSpace>,
    code_epoch: u64,
    windows_modules: BTreeMap<u64, AddressSpace>,
    stub_redirects: BTreeMap<u64, u64>,
    call_stubs: BTreeMap<u64, CallStub>,
    chk_fail: Option<ChkFail>,
    heap_cursor: u64,
    heap_limit: Option<u64>,
    strict_memory_bounds: bool,
    unlifted_steps: u64,
    step_count: u64,
    pub record_detailed_trace: bool,
    pub detailed_events: Vec<crate::trace::TraceEvent>,
    trace_temp_regs: BTreeMap<u64, BTreeSet<String>>,
    trace_temp_reads: BTreeMap<u64, Vec<(u64, u16)>>,
    trace_last_pc: Option<u64>,
    pub record_exception_cfg: bool,
    pub exception_cfg_edges: Vec<zeus_ir::deobf::ExceptionCfgEdge>,
    pub virtual_tsc: u64,
    pub virtual_tsc_step: u64,
    pub virtual_tick_ms: u64,
    pub virtual_qpc: u64,
    pub virtual_clock_ns: u64,
    pub posix_ptrace_traceme_called: bool,
    virtual_fds: BTreeMap<u64, (Vec<u8>, usize)>,
    virtual_file_ptrs: BTreeMap<u64, u64>,
    next_virtual_fd: u64,
    pub anti_debug_virtualized_reads: u64,
    pub shadow_clean_read_enabled: bool,
    exec_code_ranges: Vec<(u64, u64)>,
    shadow_clean_addrs: BTreeSet<u64>,
    code_read_pages: std::collections::HashMap<u64, CodeReadPage>,
    pub shadow_clean_reads_served: u64,
    pub anti_tamper_detections: Vec<crate::unpack::AntiTamperDetection>,
    pub track_wx_unpack: bool,
    pub wx_transitions: Vec<crate::unpack::WxTransition>,
    pub memory_snapshots: Vec<crate::unpack::MemoryTimelineSnapshot>,
    pub recorded_unpack_imports: Vec<zeus_formats::rebuild::RecoveredImport>,
    pub include_stack_strings: bool,
    wx_executed_written: BTreeSet<u64>,
    wx_entry_pcs: BTreeSet<u64>,
    wx_last_pc: Option<u64>,
    synthetic_ro_ram: BTreeMap<u64, u8>,
    synthetic_win_modules: BTreeMap<String, u64>,
    synthetic_win_exports: BTreeMap<u64, (String, String)>,
    synthetic_win_models: BTreeMap<u64, windows_seh::Import>,
    next_synth_module_base: u64,
    next_synth_export_va: u64,
    win_tls_slots: BTreeMap<u32, u64>,
    next_win_tls_index: u32,
    win_last_error: u32,
    win_heap_cursor: u64,
    ssa_mode: bool,
    ssa_values: BTreeMap<(Space, u64, u32), u64>,
    ssa_vec_values: BTreeMap<(Space, u64, u32), [u64; 8]>,
}

pub(super) fn stack_register(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86 => "esp",
        Architecture::X86_64 => "rsp",
        Architecture::Mips32 | Architecture::Mips64 => "sp",
        Architecture::Mos6502 | Architecture::Wdc65816 | Architecture::Mcs51 => "s",
        Architecture::M68k => "a7",
        Architecture::PowerPc32
        | Architecture::PowerPc64
        | Architecture::PowerPcVle
        | Architecture::CellSpu => "r1",
        Architecture::SuperH | Architecture::S390x => "r15",
        Architecture::Xtensa => "a1",
        Architecture::TriCore => "a10",
        Architecture::Rh850 => "r3",
        Architecture::Rx => "r0",
        Architecture::Sparc32 | Architecture::Sparc64 => "o6",
        Architecture::Hexagon => "r29",
        Architecture::Ebpf => "r10",
        _ => "sp",
    }
}

pub(super) fn default_stack_for_arch(arch: Architecture) -> u64 {
    match arch {
        Architecture::Mos6502 => 0x00FF,
        Architecture::Wdc65816 => 0x01FF,
        Architecture::Sm83 => 0xDFFF,
        Architecture::Mcs51 => 0x0030,
        Architecture::Z80 | Architecture::Avr => 0xFF00,
        Architecture::CellSpu => 0x0003_FFF0,
        Architecture::Hcs12 => 0x3F00,
        Architecture::C166 => 0xFC00,
        Architecture::TiC28x => 0x0400,
        Architecture::GtmMcs => 0x3F00,
        Architecture::Rl78 => 0xFFE0,
        _ if arch.bits() <= 32 => 0x7FFF_0000,
        _ => DEFAULT_STACK_BASE,
    }
}

pub(super) fn arm_vfp_low_half(architecture: Architecture, register: &str) -> Option<u8> {
    if !matches!(architecture, Architecture::Thumb | Architecture::Arm) {
        return None;
    }
    let index: u8 = register.strip_prefix('d')?.parse().ok()?;
    (index < 16).then_some(index * 2)
}

impl ZirEmulator {
    pub fn new(architecture: Architecture, endian: Endian) -> Self {
        let mut cpu = CpuState::default();
        let stack_base = default_stack_for_arch(architecture);
        let sp_name = stack_register(architecture);
        cpu.registers.insert(sp_name.to_owned(), stack_base);
        if matches!(architecture, Architecture::X86_64) {
            cpu.registers.insert("rbp".to_owned(), stack_base);
        } else if matches!(architecture, Architecture::X86) {
            cpu.registers.insert("ebp".to_owned(), stack_base);
        } else if architecture == Architecture::C166 {
            cpu.registers.insert("cp".to_owned(), 0xFC00);
            for page in 0..4 {
                cpu.registers.insert(format!("dpp{page}"), page);
            }
        } else if architecture == Architecture::Rx {
            cpu.registers.insert("fpsw".to_owned(), 0x100);
        } else if architecture == Architecture::Rl78 {
            cpu.registers.insert("es".to_owned(), 0x0F);
            cpu.registers.insert("cs".to_owned(), 0x00);
            cpu.registers.insert("rbs".to_owned(), 0x00);
        }
        Self {
            architecture,
            endian,
            code_endian: endian,
            cpu,
            mmio: None,
            mmio_engine: None,
            fault_monitor: None,
            recorded_faults: Vec::new(),
            track_edge_coverage: false,
            edge_coverage_hashes: BTreeSet::new(),
            covered_blocks: BTreeSet::new(),
            cow_frozen_ram: None,
            shadow_call_stack: Vec::new(),
            cached_functions_enabled: false,
            cached_functions: BTreeMap::new(),
            stack_base,
            max_steps: DEFAULT_MAX_STEPS,
            trace: Vec::new(),
            exception_events: Vec::new(),
            exception_events_truncated: false,
            breakpoints: BTreeSet::new(),
            indirect_observations: Vec::new(),
            entry_sp: None,
            temps: BTreeMap::new(),
            register_high_halves: BTreeMap::new(),
            temp_high_halves: BTreeMap::new(),
            register_upper_lanes: BTreeMap::new(),
            temp_upper_lanes: BTreeMap::new(),
            sve_vl_bytes: 32,
            rv_vl: None,
            rv_vtype: 0,
            rv_sew_bytes: 4,
            rv_lmul_x8: 8,
            rv_reservation: None,
            rh850_reservation: None,
            xtensa_win_stack: Vec::new(),
            xtensa_last_retw: None,
            tricore_csa_upper: Vec::new(),
            tricore_csa_lower: Vec::new(),
            tricore_csfr: BTreeMap::from([
                (0xFE00, 0x0000_0000), // PCXI
                (0xFE04, 0x0000_0800), // PSW
                (0xFE20, 0x8000_0200), // BIV
                (0xFE24, 0x8000_0100), // BTV
                (0xFE2C, 0x0000_0000), // ICR
            ]),
            arm_cp15: BTreeMap::new(),
            wasm_module: None,
            wasm_globals: Vec::new(),
            wasm_memory_pages: 1,
            wasm_memory_max_pages: None,
            wasm_extra_memories: BTreeMap::new(),
            wasi_stdout: Vec::new(),
            wasi_args: vec!["program.wasm".to_owned()],
            wasi_exit_code: None,
            wasm_multi_returns: Vec::new(),
            windows_funclet_depth: 0,
            x86_trap_flag: false,
            x86_resume_flag: false,
            x86_direction_flag: false,
            x86_dr: [0; 4],
            x86_dr6: 0,
            x86_dr7: 0,
            pending_dr6_hits: 0,
            win_memory: None,
            posix_memory: None,
            win_extra_rw: Vec::new(),
            ram_overlay: PagedMemory::new(),
            backing: None,
            code_epoch: 1,
            windows_modules: BTreeMap::new(),
            stub_redirects: BTreeMap::new(),
            call_stubs: BTreeMap::new(),
            chk_fail: None,
            heap_cursor: DEFAULT_HEAP_BASE,
            heap_limit: None,
            strict_memory_bounds: false,
            unlifted_steps: 0,
            step_count: 0,
            record_detailed_trace: false,
            detailed_events: Vec::new(),
            trace_temp_regs: BTreeMap::new(),
            trace_temp_reads: BTreeMap::new(),
            trace_last_pc: None,
            record_exception_cfg: false,
            exception_cfg_edges: Vec::new(),
            virtual_tsc: 0x1000_0000,
            virtual_tsc_step: 12,
            virtual_tick_ms: 0x0010_0000,
            virtual_qpc: 0x0010_0000,
            virtual_clock_ns: 1_700_000_000_000_000_000,
            posix_ptrace_traceme_called: false,
            virtual_fds: BTreeMap::new(),
            virtual_file_ptrs: BTreeMap::new(),
            next_virtual_fd: 100,
            anti_debug_virtualized_reads: 0,
            shadow_clean_read_enabled: false,
            exec_code_ranges: Vec::new(),
            shadow_clean_addrs: BTreeSet::new(),
            code_read_pages: std::collections::HashMap::new(),
            shadow_clean_reads_served: 0,
            anti_tamper_detections: Vec::new(),
            track_wx_unpack: false,
            wx_transitions: Vec::new(),
            memory_snapshots: Vec::new(),
            recorded_unpack_imports: Vec::new(),
            include_stack_strings: false,
            wx_executed_written: BTreeSet::new(),
            wx_entry_pcs: BTreeSet::new(),
            wx_last_pc: None,
            synthetic_ro_ram: BTreeMap::new(),
            synthetic_win_modules: BTreeMap::new(),
            synthetic_win_exports: BTreeMap::new(),
            synthetic_win_models: BTreeMap::new(),
            next_synth_module_base: 0x7FF8_0040_0000,
            next_synth_export_va: 0x7FF9_0000_0000,
            win_tls_slots: BTreeMap::new(),
            next_win_tls_index: 0,
            win_last_error: 0,
            win_heap_cursor: 0x7FF7_2000_1000,
            ssa_mode: false,
            ssa_values: BTreeMap::new(),
            ssa_vec_values: BTreeMap::new(),
        }
    }

    pub(crate) fn reset_frame(&mut self) {
        self.entry_sp = None;
    }

    pub(super) fn take_wasm_locals(&mut self) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
        if self.architecture != Architecture::Wasm {
            return (BTreeMap::new(), BTreeMap::new());
        }
        let is_wasm_local =
            |k: &str| k.starts_with('l') && k[1..].chars().all(|c| c.is_ascii_digit());
        let keys: Vec<String> = self
            .cpu
            .registers
            .keys()
            .filter(|k| is_wasm_local(k))
            .cloned()
            .collect();
        let mut saved = BTreeMap::new();
        for k in keys {
            if let Some(v) = self.cpu.registers.remove(&k) {
                saved.insert(k, v);
            }
        }
        let hi_keys: Vec<String> = self
            .register_high_halves
            .keys()
            .filter(|k| is_wasm_local(k))
            .cloned()
            .collect();
        let mut saved_hi = BTreeMap::new();
        for k in hi_keys {
            if let Some(v) = self.register_high_halves.remove(&k) {
                saved_hi.insert(k, v);
            }
        }
        (saved, saved_hi)
    }

    pub(super) fn restore_wasm_locals(
        &mut self,
        saved: BTreeMap<String, u64>,
        saved_hi: BTreeMap<String, u64>,
    ) {
        let is_wasm_local =
            |k: &str| k.starts_with('l') && k[1..].chars().all(|c| c.is_ascii_digit());
        let keys: Vec<String> = self
            .cpu
            .registers
            .keys()
            .filter(|k| is_wasm_local(k))
            .cloned()
            .collect();
        for k in keys {
            self.cpu.registers.remove(&k);
        }
        let hi_keys: Vec<String> = self
            .register_high_halves
            .keys()
            .filter(|k| is_wasm_local(k))
            .cloned()
            .collect();
        for k in hi_keys {
            self.register_high_halves.remove(&k);
        }
        self.cpu.registers.extend(saved);
        self.register_high_halves.extend(saved_hi);
    }

    pub(super) fn wasm_check_bounds(&self, addr: u64, size: usize) -> Result<(), EmuStopReason> {
        if self.architecture == Architecture::Wasm && self.wasm_module.is_some() {
            let mem_limit = u64::from(self.wasm_memory_pages).saturating_mul(65_536);
            let end = addr.checked_add(size as u64);
            if end.is_none_or(|e| e > mem_limit) {
                return Err(EmuStopReason::Halted(format!(
                    "wasm trap: out of bounds memory access at 0x{addr:X} (size {size}, limit 0x{mem_limit:X})"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn exec_wasi_import(
        &mut self,
        module: &str,
        name: &str,
    ) -> Result<u64, EmuStopReason> {
        let _ = module;
        match name {
            "fd_write" => {
                let fd = self.get_reg("r0") as u32;
                let iovs = u64::from(self.get_reg("r1") as u32);
                let iovs_len = (self.get_reg("r2") as u32).min(1024);
                let nwritten_ptr = u64::from(self.get_reg("r3") as u32);
                if fd != 1 && fd != 2 {
                    return Ok(8); // EBADF
                }
                self.wasm_check_bounds(iovs, (iovs_len as usize) * 8)?;
                self.wasm_check_bounds(nwritten_ptr, 4)?;
                let mut total = 0u32;
                for i in 0..iovs_len {
                    let slot = iovs + u64::from(i) * 8;
                    let buf_ptr = u64::from(self.read_int(slot, 4) as u32);
                    let buf_len = self.read_int(slot + 4, 4) as u32;
                    let blen = buf_len as usize;
                    self.wasm_check_bounds(buf_ptr, blen)?;
                    if blen > 0 {
                        let data = self.read_memory(buf_ptr, blen.min(1024 * 1024));
                        if self.wasi_stdout.len() < 1024 * 1024 {
                            self.wasi_stdout.extend_from_slice(&data);
                        }
                        total = total.saturating_add(buf_len);
                    }
                }
                self.write_memory(nwritten_ptr, &total.to_le_bytes());
                Ok(0)
            }
            "fd_read" => {
                let nread_ptr = u64::from(self.get_reg("r3") as u32);
                self.wasm_check_bounds(nread_ptr, 4)?;
                self.write_memory(nread_ptr, &0u32.to_le_bytes());
                Ok(0)
            }
            "fd_close" | "fd_fdstat_get" | "fd_prestat_get" | "fd_prestat_dir_name" => Ok(0),
            "fd_seek" => {
                let newoff_ptr = u64::from(self.get_reg("r3") as u32);
                self.wasm_check_bounds(newoff_ptr, 8)?;
                self.write_memory(newoff_ptr, &0u64.to_le_bytes());
                Ok(0)
            }
            "args_sizes_get" => {
                let argc_ptr = u64::from(self.get_reg("r0") as u32);
                let buf_sz_ptr = u64::from(self.get_reg("r1") as u32);
                self.wasm_check_bounds(argc_ptr, 4)?;
                self.wasm_check_bounds(buf_sz_ptr, 4)?;
                let argc = self.wasi_args.len() as u32;
                let total_sz: u32 = self
                    .wasi_args
                    .iter()
                    .map(|a| (a.len() as u32).saturating_add(1))
                    .sum();
                self.write_memory(argc_ptr, &argc.to_le_bytes());
                self.write_memory(buf_sz_ptr, &total_sz.to_le_bytes());
                Ok(0)
            }
            "args_get" => {
                let mut argv_ptr = u64::from(self.get_reg("r0") as u32);
                let mut buf_ptr = u64::from(self.get_reg("r1") as u32);
                let args = self.wasi_args.clone();
                for arg in args {
                    self.wasm_check_bounds(argv_ptr, 4)?;
                    self.wasm_check_bounds(buf_ptr, arg.len() + 1)?;
                    self.write_memory(argv_ptr, &(buf_ptr as u32).to_le_bytes());
                    self.write_memory(buf_ptr, arg.as_bytes());
                    self.write_memory(buf_ptr + arg.len() as u64, &[0]);
                    argv_ptr += 4;
                    buf_ptr += (arg.len() + 1) as u64;
                }
                Ok(0)
            }
            "environ_sizes_get" => {
                let c_ptr = u64::from(self.get_reg("r0") as u32);
                let sz_ptr = u64::from(self.get_reg("r1") as u32);
                self.wasm_check_bounds(c_ptr, 4)?;
                self.wasm_check_bounds(sz_ptr, 4)?;
                self.write_memory(c_ptr, &0u32.to_le_bytes());
                self.write_memory(sz_ptr, &0u32.to_le_bytes());
                Ok(0)
            }
            "environ_get" => Ok(0),
            "clock_time_get" => {
                let time_ptr = u64::from(self.get_reg("r2") as u32);
                self.wasm_check_bounds(time_ptr, 8)?;
                self.write_memory(time_ptr, &1_000_000u64.to_le_bytes());
                Ok(0)
            }
            "random_get" => {
                let buf = u64::from(self.get_reg("r0") as u32);
                let len = (self.get_reg("r1") as u32).min(65_536) as usize;
                self.wasm_check_bounds(buf, len)?;
                let fill: Vec<u8> = (0..len)
                    .map(|i| ((i.wrapping_mul(17)).wrapping_add(5)) as u8)
                    .collect();
                self.write_memory(buf, &fill);
                Ok(0)
            }
            "proc_exit" => {
                let code = self.get_reg("r0") as u32;
                self.wasi_exit_code = Some(code);
                Err(EmuStopReason::Exited(code))
            }
            _ => Ok(0),
        }
    }

    pub(super) fn invalidate_flags(&mut self) {
        match self.architecture {
            Architecture::Arm64 => self.set_reg("nzcv", UNKNOWN_NZCV),
            Architecture::X86 | Architecture::X86_64 => self.set_reg("x86_flags", 0),
            _ => {}
        }
    }

    pub(super) fn enter_root_frame(&mut self) {
        let register = stack_register(self.architecture);
        let default_sp = default_stack_for_arch(self.architecture);
        let sp = self.get_reg(register);
        if sp == default_sp {
            self.set_reg(register, self.stack_base);
        } else {
            self.stack_base = sp;
        }
        self.entry_sp = Some(self.stack_base);
    }

    pub(super) fn stack_address(&self, offset: u64) -> u64 {
        self.entry_sp
            .unwrap_or(self.stack_base)
            .wrapping_add(offset)
    }

    pub fn alloc_heap(&mut self, size: u64) -> u64 {
        let addr = self.heap_cursor;
        let aligned = size.max(16).saturating_add(15) & !15;
        let next = self.heap_cursor.saturating_add(aligned);
        if self.heap_limit.is_some_and(|lim| next > lim) {
            return 0;
        }
        self.heap_cursor = next;
        addr
    }

    pub fn set_heap_bounds(&mut self, base: u64, limit: u64) {
        self.heap_cursor = base;
        self.heap_limit = Some(limit);
    }

    pub fn set_strict_memory_bounds(&mut self, enabled: bool) {
        self.strict_memory_bounds = enabled;
    }

    pub fn unlifted_steps(&self) -> u64 {
        self.unlifted_steps
    }

    pub fn with_address_space(mut self, space: AddressSpace) -> Self {
        self.backing = Some(space);
        self
    }

    pub fn with_code_endian(mut self, code_endian: Endian) -> Self {
        self.code_endian = code_endian;
        self
    }

    pub fn set_mmio(&mut self, state: Option<MmioState>) {
        self.mmio = state;
    }

    pub fn set_mmio_engine(&mut self, engine: Option<crate::mmio_model::MmioRuntimeEngine>) {
        self.mmio_engine = engine;
    }

    pub fn mmio_engine(&self) -> Option<&crate::mmio_model::MmioRuntimeEngine> {
        self.mmio_engine.as_ref()
    }

    pub fn mmio_engine_mut(&mut self) -> Option<&mut crate::mmio_model::MmioRuntimeEngine> {
        self.mmio_engine.as_mut()
    }

    pub fn take_mmio_engine(&mut self) -> Option<crate::mmio_model::MmioRuntimeEngine> {
        self.mmio_engine.take()
    }

    pub fn set_fault_monitor(&mut self, monitor: Option<crate::mmio_model::FaultMonitorConfig>) {
        self.fault_monitor = monitor;
    }

    pub fn fault_monitor(&self) -> Option<&crate::mmio_model::FaultMonitorConfig> {
        self.fault_monitor.as_ref()
    }

    pub fn recorded_faults(&self) -> &[crate::mmio_model::FaultEvent] {
        &self.recorded_faults
    }

    pub fn clear_recorded_faults(&mut self) {
        self.recorded_faults.clear();
    }

    pub fn set_track_edge_coverage(&mut self, enabled: bool) {
        self.track_edge_coverage = enabled;
    }

    pub fn edge_coverage_hashes(&self) -> &BTreeSet<u64> {
        &self.edge_coverage_hashes
    }

    pub fn covered_blocks(&self) -> &BTreeSet<u64> {
        &self.covered_blocks
    }

    pub fn clear_coverage(&mut self) {
        self.edge_coverage_hashes.clear();
        self.covered_blocks.clear();
    }

    pub fn enable_function_cache(&mut self, enabled: bool) {
        self.cached_functions_enabled = enabled;
        if !enabled {
            self.cached_functions.clear();
        }
    }

    /// Registers an extra readable/writable address range honored by Windows PE and ELF
    /// runtime memory checks during standalone function emulation.
    pub fn add_rw_region(&mut self, range: std::ops::Range<u64>) {
        self.win_extra_rw.push(range);
    }

    pub fn set_backing(&mut self, space: Option<AddressSpace>) {
        self.backing = space;
    }

    pub fn with_max_steps(mut self, max_steps: u64) -> Self {
        self.max_steps = max_steps.max(1);
        self
    }

    pub fn with_sve_vl_bytes(mut self, vl_bytes: u16) -> Self {
        self.sve_vl_bytes = match vl_bytes {
            16 | 32 | 64 => vl_bytes,
            v if v < 24 => 16,
            v if v < 48 => 32,
            _ => 64,
        };
        self
    }

    pub fn set_reg(&mut self, name: &str, value: u64) {
        let key = canonical_reg(self.architecture, name);
        if self.architecture == Architecture::Rh850 && key == "r0" {
            return;
        }
        if self.architecture == Architecture::Hcs12 && key == "d" {
            self.set_reg("a", (value >> 8) & 0xff);
            self.set_reg("b", value & 0xff);
            return;
        }
        if let Some(low) = arm_vfp_low_half(self.architecture, &key) {
            self.set_reg(&format!("s{low}"), value & 0xffff_ffff);
            self.set_reg(&format!("s{}", low + 1), value >> 32);
            return;
        }
        if self.architecture == Architecture::Hexagon
            && let Some((hi, lo)) = parse_hexagon_pair(&key)
        {
            self.set_reg(lo, value & 0xffff_ffff);
            self.set_reg(hi, (value >> 32) & 0xffff_ffff);
            return;
        }
        self.register_high_halves.remove(&key);
        self.register_upper_lanes.remove(&key);
        self.cpu.registers.insert(key, value);
    }

    pub fn get_reg(&self, name: &str) -> u64 {
        let key = canonical_reg(self.architecture, name);
        if self.architecture == Architecture::Hcs12 && key == "d" {
            return ((self.get_reg("a") & 0xff) << 8) | (self.get_reg("b") & 0xff);
        }
        if let Some(low) = arm_vfp_low_half(self.architecture, &key) {
            return (self.get_reg(&format!("s{low}")) & 0xffff_ffff)
                | (self.get_reg(&format!("s{}", low + 1)) << 32);
        }
        if self.architecture == Architecture::Hexagon
            && let Some((hi, lo)) = parse_hexagon_pair(&key)
        {
            return (self.get_reg(lo) & 0xffff_ffff) | ((self.get_reg(hi) & 0xffff_ffff) << 32);
        }
        self.cpu.registers.get(&key).copied().unwrap_or(0)
    }

    pub fn return_register_name(&self) -> &'static str {
        match self.architecture {
            Architecture::Arm64 => "x0",
            Architecture::Arm
            | Architecture::Thumb
            | Architecture::SuperH
            | Architecture::Hexagon
            | Architecture::Ebpf
            | Architecture::Wasm => "r0",
            Architecture::X86 => "eax",
            Architecture::X86_64 => "rax",
            Architecture::RiscV32 | Architecture::RiscV64 => "a0",
            Architecture::Mips32 | Architecture::Mips64 => "v0",
            Architecture::Avr => "r24",
            Architecture::Mos6502
            | Architecture::Z80
            | Architecture::Sm83
            | Architecture::Mcs51 => "a",
            Architecture::Wdc65816 => "c",
            Architecture::M68k => "d0",
            Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::PowerPcVle
            | Architecture::CellSpu => "r3",
            Architecture::Xtensa => "a2",
            Architecture::TriCore => "d2",
            Architecture::Rh850 => "r10",
            Architecture::Hcs12 => "d",
            Architecture::C166 => "r4",
            Architecture::Rx => "r1",
            Architecture::TiC28x => "acc",
            Architecture::GtmMcs => "r0",
            Architecture::Rl78 => "ax",
            Architecture::Sparc32 | Architecture::Sparc64 => "o0",
            Architecture::S390x => "r2",
            Architecture::Other(_) => "ret",
        }
    }

    pub fn switch_bank(&mut self, virtual_base: u64, bank_id: u16) -> Result<(), String> {
        let space = self
            .backing
            .as_mut()
            .ok_or_else(|| "No backing AddressSpace attached to emulator.".to_string())?;
        space.switch_bank(virtual_base, bank_id)?;
        self.code_epoch = self.code_epoch.wrapping_add(1);
        Ok(())
    }

    pub fn set_tricore_ovc(&mut self, block: u16, enabled: bool) -> Result<(), String> {
        self.backing
            .as_mut()
            .ok_or("No backing AddressSpace attached to emulator.")?
            .set_tricore_ovc(block, enabled)
    }

    pub fn set_address_space(&mut self, space: AddressSpace) {
        self.backing = Some(space);
    }

    pub(super) fn addr_unit(&self) -> u64 {
        u64::from(self.architecture.address_unit_bytes().max(1))
    }
}

pub(crate) enum StepControl {
    Next,
    JumpBlock(usize),
    Stop(EmuStopReason),
}

/// High-level "Emulate / Emulate-to-Decrypt" helper over an analyzed binary.
pub fn emulate_analysis_function(
    analysis: &Analysis,
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<EmuResult, String> {
    emulate_analysis_function_with_modules(
        analysis,
        &[],
        address,
        initial_regs,
        initial_mem,
        max_steps,
    )
}

pub fn emulate_analysis_function_with_modules(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<EmuResult, String> {
    emulate_with_images(
        analysis,
        modules,
        address,
        initial_regs,
        initial_mem,
        max_steps,
        false,
    )
}

/// Execute a function after initializing the executable and discovered dependencies.
pub fn emulate_analysis_function_with_loader(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<EmuResult, String> {
    emulate_with_images(
        analysis,
        modules,
        address,
        initial_regs,
        initial_mem,
        max_steps,
        true,
    )
}

/// Execute a function inside a multi-image workspace (macOS Mach-O/DSC, Linux/Android ELF, or Win64 PE).
#[allow(clippy::too_many_arguments)]
pub fn emulate_workspace_function(
    root: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<EmuResult, String> {
    emulate_workspace_function_with_setup(
        root,
        extra,
        slot_bindings,
        stub_redirects,
        address,
        initial_regs,
        initial_mem,
        max_steps,
        |_| {},
    )
}

/// Execute a workspace function after applying a caller-supplied setup closure to `ZirEmulator`
/// (used by synthetic JNI `RegisterNatives` probes and runtime inspectors).
#[allow(clippy::too_many_arguments)]
pub fn emulate_workspace_function_with_setup(
    root: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    setup: impl FnOnce(&mut ZirEmulator),
) -> Result<EmuResult, String> {
    let mut space = AddressSpace::from_source(root.bytes.clone(), &root.layout);
    for (idx, image) in extra.iter().enumerate() {
        space.mount_layout(idx as u32 + 1, image.bytes.clone(), &image.layout);
    }
    let mut emu = ZirEmulator::new(root.layout.architecture, root.layout.endian)
        .with_code_endian(root.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(max_steps);
    emu.stub_redirects = stub_redirects.clone();
    if root.layout.format == "PE" && root.layout.architecture == Architecture::X86_64 {
        emu.set_reg("rsp", DEFAULT_STACK_BASE - 8);
    }
    let word_bytes = usize::from(root.layout.bits / 8).clamp(4, 8);
    for (&slot_va, &target_va) in slot_bindings {
        let raw = match root.layout.endian {
            Endian::Little => target_va.to_le_bytes(),
            Endian::Big => target_va.to_be_bytes(),
        };
        let bytes = if word_bytes == 4 {
            &raw[4..8]
        } else {
            &raw[..8]
        };
        let bytes = if root.layout.endian == Endian::Little && word_bytes == 4 {
            &target_va.to_le_bytes()[..4]
        } else {
            bytes
        };
        emu.seed_memory(slot_va, bytes);
    }
    for img in std::iter::once(root).chain(extra.iter().copied()) {
        if img.layout.macho_chained_fixups.is_some() && img.layout.bits == 64 {
            for class in &img.metadata.cpp_classes {
                for table in &class.vtables {
                    for slot in &table.slots {
                        if let (Some(addr), Some(target)) =
                            (table.address_point.checked_add(slot.offset), slot.target)
                        {
                            let word = match img.layout.endian {
                                Endian::Little => target.to_le_bytes(),
                                Endian::Big => target.to_be_bytes(),
                            };
                            emu.seed_memory(addr, &word);
                        }
                    }
                }
            }
        }
    }
    emu.register_builtin_libc_stubs(root);
    for (reg, &val) in initial_regs {
        emu.set_reg(reg, val);
    }
    for (addr, data) in initial_mem {
        emu.seed_memory(*addr, data);
        if !data.is_empty() {
            let start = *addr & !0xfff;
            let end = addr
                .saturating_add(data.len() as u64)
                .next_multiple_of(0x1000)
                .max(start.saturating_add(0x1000));
            emu.win_extra_rw.push(start..end);
        }
    }
    let exec_ranges: Vec<(u64, u64)> = root
        .layout
        .sections
        .iter()
        .filter(|s| s.executable && s.size > 0)
        .map(|s| (s.address, s.address.saturating_add(s.size)))
        .collect();
    emu.set_exec_code_ranges(exec_ranges);
    setup(&mut emu);
    emu.run_with_workspace_images(root, &[], extra, address, 16, false)
}

/// Emulate a function inside `analysis` with caller-provided setup and extraction hooks.
#[allow(clippy::too_many_arguments)]
pub fn emulate_analysis_with_hooks<T>(
    analysis: &Analysis,
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    initialize_executable: bool,
    setup: impl FnOnce(&mut ZirEmulator),
    extract: impl FnOnce(&mut ZirEmulator) -> T,
) -> Result<(EmuResult, T), String> {
    let address = if (address & 1) == 1
        && analysis.layout.architecture_at(address & !1) == Architecture::Thumb
    {
        address & !1
    } else {
        address
    };
    if let Some(section) = analysis.layout.section(address) {
        if !section.executable {
            return Err(format!(
                "Entry address 0x{address:X} is in non-executable section {}.",
                section.name
            ));
        }
    } else if !analysis.functions.iter().any(|f| f.start == address) {
        return Err(format!(
            "Entry address 0x{address:X} is not mapped in any executable section."
        ));
    }
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
        .with_code_endian(analysis.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(max_steps);
    if analysis.layout.format == "PE" && analysis.layout.architecture == Architecture::X86_64 {
        emu.set_reg("rsp", DEFAULT_STACK_BASE - 8);
    }
    emu.register_builtin_libc_stubs(analysis);
    for (reg, &val) in initial_regs {
        emu.set_reg(reg, val);
    }
    for (addr, data) in initial_mem {
        emu.seed_memory(*addr, data);
        if !data.is_empty() {
            let start = *addr & !0xfff;
            let end = addr
                .saturating_add(data.len() as u64)
                .next_multiple_of(0x1000)
                .max(start.saturating_add(0x1000));
            emu.win_extra_rw.push(start..end);
        }
    }
    let exec_ranges: Vec<(u64, u64)> = analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.executable && s.size > 0)
        .map(|s| (s.address, s.address.saturating_add(s.size)))
        .collect();
    emu.set_exec_code_ranges(exec_ranges);
    setup(&mut emu);
    let res = emu.run_with_images(analysis, &[], address, 16, initialize_executable)?;
    let extra = extract(&mut emu);
    Ok((res, extra))
}

/// Execute a function after configuring optional emulator overrides (such as SVE vector length).
#[allow(clippy::too_many_arguments)]
pub fn emulate_analysis_function_with_options(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    initialize_executable: bool,
    sve_vl_bytes: Option<u16>,
) -> Result<EmuResult, String> {
    emulate_with_images_vl(
        analysis,
        modules,
        address,
        initial_regs,
        initial_mem,
        max_steps,
        initialize_executable,
        sve_vl_bytes,
    )
}

pub(super) fn emulate_with_images(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    initialize_executable: bool,
) -> Result<EmuResult, String> {
    emulate_with_images_vl(
        analysis,
        modules,
        address,
        initial_regs,
        initial_mem,
        max_steps,
        initialize_executable,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emulate_with_images_vl(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    initialize_executable: bool,
    sve_vl_bytes: Option<u16>,
) -> Result<EmuResult, String> {
    let address = if (address & 1) == 1
        && analysis.layout.architecture_at(address & !1) == Architecture::Thumb
    {
        address & !1
    } else {
        address
    };
    if let Some(section) = analysis.layout.section(address) {
        if !section.executable {
            return Err(format!(
                "Entry address 0x{address:X} is in non-executable section {}.",
                section.name
            ));
        }
    } else if !analysis.functions.iter().any(|f| f.start == address) && modules.is_empty() {
        return Err(format!(
            "Entry address 0x{address:X} is not mapped in any executable section."
        ));
    }
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
        .with_code_endian(analysis.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(max_steps);
    if let Some(vl) = sve_vl_bytes {
        emu = emu.with_sve_vl_bytes(vl);
    }
    if analysis.layout.format == "PE" && analysis.layout.architecture == Architecture::X86_64 {
        emu.set_reg("rsp", DEFAULT_STACK_BASE - 8);
    }
    if analysis.layout.macho_chained_fixups.is_some() && analysis.layout.bits == 64 {
        // A mapped Mach-O contains encoded fixup words on disk. Seed the vtable slots
        // whose local rebases were decoded and validated by RTTI recovery.
        for class in &analysis.metadata.cpp_classes {
            for table in &class.vtables {
                for slot in &table.slots {
                    if let (Some(address), Some(target)) =
                        (table.address_point.checked_add(slot.offset), slot.target)
                    {
                        let word = match analysis.layout.endian {
                            Endian::Little => target.to_le_bytes(),
                            Endian::Big => target.to_be_bytes(),
                        };
                        emu.seed_memory(address, &word);
                    }
                }
            }
        }
    }
    emu.register_builtin_libc_stubs(analysis);
    for (reg, &val) in initial_regs {
        emu.set_reg(reg, val);
    }
    for (addr, data) in initial_mem {
        emu.seed_memory(*addr, data);
        if !data.is_empty() {
            let start = *addr & !0xfff;
            let end = addr
                .saturating_add(data.len() as u64)
                .next_multiple_of(0x1000)
                .max(start.saturating_add(0x1000));
            emu.win_extra_rw.push(start..end);
        }
    }
    let gs_base = emu.get_reg("gs_base");
    if gs_base != 0 {
        let start = gs_base & !0xfff;
        let end = gs_base
            .saturating_add(0x100)
            .next_multiple_of(0x1000)
            .max(start.saturating_add(0x1000));
        emu.win_extra_rw.push(start..end);
    }
    emu.run_with_images(analysis, modules, address, 16, initialize_executable)
}

pub fn abi_arg_reg_for_layout(
    arch: Architecture,
    format: &str,
    idx: usize,
) -> Option<&'static str> {
    abi_arg_reg(arch, format, idx)
}

pub(super) fn abi_arg_reg(arch: Architecture, format: &str, idx: usize) -> Option<&'static str> {
    let regs: &[&str] = match (arch, format) {
        (Architecture::X86_64, "PE") => &["rcx", "rdx", "r8", "r9"],
        (Architecture::X86_64, _) => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        (Architecture::Arm64, _) => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        (Architecture::Arm | Architecture::Thumb, _) => &["r0", "r1", "r2", "r3"],
        (Architecture::RiscV32 | Architecture::RiscV64, _) => &["a0", "a1", "a2", "a3", "a4", "a5"],
        (Architecture::Mips32 | Architecture::Mips64, _) => &["a0", "a1", "a2", "a3"],
        (Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle, _) => {
            &["r3", "r4", "r5", "r6", "r7"]
        }
        (Architecture::SuperH, _) => &["r4", "r5", "r6", "r7"],
        (Architecture::Sparc32 | Architecture::Sparc64, _) => &["o0", "o1", "o2", "o3", "o4", "o5"],
        (Architecture::S390x, _) => &["r2", "r3", "r4", "r5", "r6"],
        (Architecture::Xtensa, _) => &["a2", "a3", "a4", "a5", "a6", "a7"],
        (Architecture::TriCore, _) => &["d4", "d5", "d6", "d7"],
        (Architecture::Rh850, _) => &["r6", "r7", "r8", "r9"],
        (Architecture::Hcs12, _) => &["d", "x"],
        (Architecture::C166, _) => &["r8", "r9", "r10", "r11", "r12"],
        (Architecture::Rx, _) => &["r1", "r2", "r3", "r4"],
        (Architecture::TiC28x, _) => &["acc", "xar4", "xar5", "r0h", "r1h"],
        (Architecture::GtmMcs, _) => &["r0", "r1", "r2", "r3"],
        (Architecture::Rl78, _) => &["ax", "bc", "de", "hl"],
        (Architecture::Hexagon, _) => &["r0", "r1", "r2", "r3", "r4", "r5"],
        (Architecture::Ebpf, _) => &["r1", "r2", "r3", "r4", "r5"],
        (Architecture::CellSpu, _) => &["r3", "r4", "r5", "r6"],
        _ => &["eax", "ecx", "edx"],
    };
    regs.get(idx).copied()
}

fn is_unusual_opcode_punct(b: u8) -> bool {
    matches!(
        b,
        b';' | b'<'
            | b'>'
            | b'\\'
            | b'^'
            | b'`'
            | b'{'
            | b'}'
            | b'|'
            | b'~'
            | b'$'
            | b'#'
            | b'&'
            | b'*'
    )
}

fn is_common_string_punct(b: u8) -> bool {
    matches!(
        b,
        b'.' | b'_'
            | b'-'
            | b'/'
            | b':'
            | b'@'
            | b'%'
            | b'+'
            | b'='
            | b','
            | b'!'
            | b'?'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'\''
            | b'"'
    )
}

/// Domain-wide quality check to reject random opcode/ModRM byte runs while preserving
/// real prose, identifiers, API/DLL names, paths, URLs, and format strings.
pub fn is_plausible_recovered_string(
    bytes: &[u8],
    nul_terminated: bool,
    in_exec_code: bool,
) -> bool {
    let len = bytes.len();
    if len < 4 {
        return false;
    }
    if in_exec_code && (!nul_terminated || len < 6) {
        return false;
    }
    if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return false;
    }

    let mut letters = 0usize;
    let mut digits = 0usize;
    let mut spaces = 0usize;
    let mut common_punct = 0usize;
    let mut unusual = 0usize;
    let mut max_unusual_run = 0usize;
    let mut cur_unusual_run = 0usize;
    let mut max_same_run = 1usize;
    let mut cur_same_run = 1usize;
    let mut distinct_bytes = [false; 128];
    let mut distinct_count = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        let idx = b as usize;
        if idx < 128 && !distinct_bytes[idx] {
            distinct_bytes[idx] = true;
            distinct_count += 1;
        }
        if i > 0 && bytes[i - 1] == b {
            cur_same_run += 1;
            if cur_same_run > max_same_run {
                max_same_run = cur_same_run;
            }
        } else {
            cur_same_run = 1;
        }
        if b.is_ascii_alphabetic() {
            letters += 1;
            cur_unusual_run = 0;
        } else if b.is_ascii_digit() {
            digits += 1;
            cur_unusual_run = 0;
        } else if b == b' ' {
            spaces += 1;
            cur_unusual_run = 0;
        } else if is_common_string_punct(b) {
            common_punct += 1;
            cur_unusual_run = 0;
        } else if is_unusual_opcode_punct(b) {
            unusual += 1;
            cur_unusual_run += 1;
            if cur_unusual_run > max_unusual_run {
                max_unusual_run = cur_unusual_run;
            }
        }
    }

    let alnum = letters + digits;
    // Reject single-char/two-char filler like "AAAAAAAA" when all bytes are identical.
    if distinct_count <= 1 && len >= 4 {
        return false;
    }
    if max_unusual_run >= 3 {
        return false;
    }
    // Reject leading backtick/dollar/caret/semicolon/pipe/tilde/angle garbage common in x86 opcodes.
    if is_unusual_opcode_punct(bytes[0]) && bytes[0] != b'*' && bytes[0] != b'#' && bytes[0] != b'&'
    {
        return false;
    }

    if len < 8 {
        if !nul_terminated && in_exec_code {
            return false;
        }
        if unusual > 0 {
            return false;
        }
        let clean = alnum
            + spaces
            + bytes
                .iter()
                .filter(|&&b| matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
                .count();
        if clean * 4 < len * 3 {
            return false;
        }
        if letters < 3 && !(bytes[0] == b'.' && letters >= 2) && digits * 2 < len {
            return false;
        }
        // Reject short opcode-like tokens inside exec sections that contain trailing/leading junk punct
        if in_exec_code && (bytes[0] == b' ' || bytes[len - 1] == b' ') {
            return false;
        }
        return true;
    }

    // len >= 8
    let plausible = alnum + spaces + common_punct;
    if plausible * 10 < len * 7 {
        return false;
    }
    if alnum * 10 < len * 4 {
        return false;
    }
    // Unusual punctuation cap: stricter for shorter strings, relaxed for long prose/usage text.
    if len < 20 {
        if unusual > 0 {
            return false;
        }
    } else if unusual * 100 > len * 10 {
        return false;
    }
    // Reject x86-64 register-spill / prologue artifacts without spaces or common delimiters
    // (e.g., "AUATUWVSH" or "AWAVAUATUWVSH") and mixed-case random opcode bursts in exec regions.
    if in_exec_code {
        let has_delim = spaces > 0
            || bytes
                .iter()
                .any(|&b| matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'(' | b'=' | b','));
        if !has_delim && (8..=16).contains(&len) && bytes.iter().all(|b| b.is_ascii_uppercase()) {
            let vowels = bytes
                .iter()
                .filter(|&&b| matches!(b, b'A' | b'E' | b'I' | b'O' | b'U'))
                .count();
            // Real short uppercase identifiers aren't dominated by save-reg prefixes ending in H
            if (bytes.starts_with(b"AUAT")
                || bytes.starts_with(b"AWAV")
                || bytes.starts_with(b"ATUW"))
                || vowels == 0
            {
                return false;
            }
        }
        if max_same_run >= len && len >= 8 {
            return false;
        }
    }
    true
}

pub(super) fn recover_strings_from_ranges_filtered(
    ranges: &[(u64, Vec<u8>)],
    exec_ranges: &[(u64, u64)],
) -> (Vec<(u64, String)>, usize) {
    let mut out = Vec::new();
    let mut filtered = 0usize;
    let in_exec = |va: u64| exec_ranges.iter().any(|&(s, e)| va >= s && va < e);

    for (base, bytes) in ranges {
        let mut start = None;
        for (i, &b) in bytes.iter().enumerate() {
            let printable = (0x20..=0x7E).contains(&b);
            if printable && start.is_none() {
                start = Some(i);
            } else if !printable
                && let Some(s) = start.take()
                && i - s >= 4
            {
                let va = base.wrapping_add(s as u64);
                let nul_term = b == 0;
                let slice = &bytes[s..i];
                if is_plausible_recovered_string(slice, nul_term, in_exec(va)) {
                    let text = String::from_utf8_lossy(slice).into_owned();
                    out.push((va, text));
                } else {
                    filtered += 1;
                }
            }
        }
        if let Some(s) = start
            && bytes.len() - s >= 4
        {
            let va = base.wrapping_add(s as u64);
            let slice = &bytes[s..];
            if is_plausible_recovered_string(slice, false, in_exec(va)) {
                let text = String::from_utf8_lossy(slice).into_owned();
                out.push((va, text));
            } else {
                filtered += 1;
            }
        }
    }
    (out, filtered)
}

/// Detect runtime-constructed crypto tables (AES forward/inverse S-boxes and RC4 256-byte
/// permutation boxes) inside emulator-written RAM and stack buffers.
pub fn detect_runtime_crypto_tables(
    written_ranges: &[(u64, Vec<u8>)],
    stack_written_ranges: &[(u64, Vec<u8>)],
) -> Vec<RuntimeCryptoTable> {
    const AES_SBOX_PREFIX: [u8; 16] = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB,
        0x76,
    ];
    const AES_INV_SBOX_PREFIX: [u8; 16] = [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7,
        0xFB,
    ];

    let mut hits = Vec::new();
    let mut seen = BTreeSet::<(String, u64)>::new();
    for (base, bytes) in written_ranges.iter().chain(stack_written_ranges.iter()) {
        if bytes.len() < 256 {
            continue;
        }
        let max_off = bytes.len() - 256;
        // Scan byte-by-byte for AES S-boxes, and align-step for RC4 permutation checks.
        let mut found_aes = false;
        for off in 0..=max_off {
            let win = &bytes[off..off + 256];
            if win[..16] == AES_SBOX_PREFIX {
                let addr = base.wrapping_add(off as u64);
                if seen.insert(("aes_forward_sbox".into(), addr)) {
                    hits.push(RuntimeCryptoTable {
                        kind: "aes_forward_sbox".into(),
                        address: addr,
                        size: 256,
                    });
                    found_aes = true;
                }
            } else if win[..16] == AES_INV_SBOX_PREFIX {
                let addr = base.wrapping_add(off as u64);
                if seen.insert(("aes_inverse_sbox".into(), addr)) {
                    hits.push(RuntimeCryptoTable {
                        kind: "aes_inverse_sbox".into(),
                        address: addr,
                        size: 256,
                    });
                    found_aes = true;
                }
            }
        }
        if !found_aes {
            for off in (0..=max_off).step_by(16) {
                let win = &bytes[off..off + 256];
                let mut present = [false; 256];
                let mut unique = 0usize;
                let mut shuffled = 0usize;
                for (i, &b) in win.iter().enumerate() {
                    if !present[b as usize] {
                        present[b as usize] = true;
                        unique += 1;
                    }
                    if b != i as u8 {
                        shuffled += 1;
                    }
                }
                if unique == 256 && shuffled >= 16 {
                    let addr = base.wrapping_add(off as u64);
                    if seen.insert(("rc4_sbox_permutation".into(), addr)) {
                        hits.push(RuntimeCryptoTable {
                            kind: "rc4_sbox_permutation".into(),
                            address: addr,
                            size: 256,
                        });
                        break;
                    }
                }
            }
        }
    }
    hits
}

#[allow(dead_code)]
pub(super) fn recover_strings_from_ranges(ranges: &[(u64, Vec<u8>)]) -> Vec<(u64, String)> {
    recover_strings_from_ranges_filtered(ranges, &[]).0
}

pub(super) fn mask_size(val: u64, size: u16) -> u64 {
    match size {
        0 => 0,
        1 => val & 0xFF,
        2 => val & 0xFFFF,
        3 => val & 0xFF_FFFF,
        4 => val & 0xFFFF_FFFF,
        _ => val,
    }
}

pub(super) fn sign_extend(val: u64, size: u16) -> i64 {
    match size {
        1 => (val as u8) as i8 as i64,
        2 => (val as u16) as i16 as i64,
        4 => (val as u32) as i32 as i64,
        _ => val as i64,
    }
}

pub(super) fn parse_hexagon_pair(reg: &str) -> Option<(&'static str, &'static str)> {
    Some(match reg {
        "r1:0" => ("r1", "r0"),
        "r3:2" => ("r3", "r2"),
        "r5:4" => ("r5", "r4"),
        "r7:6" => ("r7", "r6"),
        "r9:8" => ("r9", "r8"),
        "r11:10" => ("r11", "r10"),
        "r13:12" => ("r13", "r12"),
        "r15:14" => ("r15", "r14"),
        "r17:16" => ("r17", "r16"),
        "r19:18" => ("r19", "r18"),
        "r21:20" => ("r21", "r20"),
        "r23:22" => ("r23", "r22"),
        "r25:24" => ("r25", "r24"),
        "r27:26" => ("r27", "r26"),
        "r29:28" => ("r29", "r28"),
        "r31:30" => ("r31", "r30"),
        _ => return None,
    })
}

pub(crate) fn canonical_reg(arch: Architecture, reg: &str) -> String {
    let lower = reg.trim().to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => match lower.as_str() {
            "eax" | "ax" | "al" | "ah" => "rax".to_owned(),
            "ebx" | "bx" | "bl" | "bh" => "rbx".to_owned(),
            "ecx" | "cx" | "cl" | "ch" => "rcx".to_owned(),
            "edx" | "dx" | "dl" | "dh" => "rdx".to_owned(),
            "esi" | "si" | "sil" => "rsi".to_owned(),
            "edi" | "di" | "dil" => "rdi".to_owned(),
            "ebp" | "bp" | "bpl" => "rbp".to_owned(),
            "esp" | "sp" | "spl" => "rsp".to_owned(),
            s if s.starts_with('r')
                && (s.ends_with('d') || s.ends_with('w') || s.ends_with('b'))
                && s[1..s.len() - 1].chars().all(|c| c.is_ascii_digit()) =>
            {
                s[..s.len() - 1].to_owned()
            }
            s if s.starts_with("ymm") || s.starts_with("zmm") => {
                let rest = &s[3..];
                if rest.parse::<u8>().is_ok_and(|n| n < 32) {
                    format!("xmm{rest}")
                } else {
                    lower
                }
            }
            _ => lower,
        },
        Architecture::X86 => match lower.as_str() {
            "ax" | "al" | "ah" => "eax".to_owned(),
            "bx" | "bl" | "bh" => "ebx".to_owned(),
            "cx" | "cl" | "ch" => "ecx".to_owned(),
            "dx" | "dl" | "dh" => "edx".to_owned(),
            "si" => "esi".to_owned(),
            "di" => "edi".to_owned(),
            "bp" => "ebp".to_owned(),
            "sp" => "esp".to_owned(),
            s if s.starts_with("ymm") || s.starts_with("zmm") => {
                let rest = &s[3..];
                if rest.parse::<u8>().is_ok_and(|n| n < 8) {
                    format!("xmm{rest}")
                } else {
                    lower
                }
            }
            _ => lower,
        },
        Architecture::Arm64 => arm64_register(&lower),
        Architecture::Arm | Architecture::Thumb => zeus_core::arch::arm32_register(&lower),
        Architecture::Mips32 | Architecture::Mips64 => {
            let stripped = lower.strip_prefix('$').unwrap_or(&lower);
            if stripped == "s8" {
                "fp".to_owned()
            } else {
                stripped.to_owned()
            }
        }
        Architecture::Rx if lower == "sp" => "r0".to_owned(),
        Architecture::Hexagon => match lower.as_str() {
            "sp" => "r29".to_owned(),
            "fp" => "r30".to_owned(),
            "lr" => "r31".to_owned(),
            _ => lower,
        },
        _ => lower,
    }
}
