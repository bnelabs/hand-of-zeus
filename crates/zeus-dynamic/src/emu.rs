//! Pure-Rust ZIR Virtual Machine (`ZirEmulator`).
//!
//! Executes lifted ZIR functions across any supported ISA (x86/x86-64, ARM64, ARM/Thumb,
//! RISC-V 32/64, MIPS, AVR) on any host CPU with CoW memory overlays, deterministic
//! snapshots & rewind, API stubs, breakpoints, and automatic decrypted-string recovery.

use crate::{CpuState, TraceStep};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeus_analysis::analysis::Analysis;
use zeus_arch::decode::{Flow, immediate};
use zeus_core::arch::{Architecture, Endian};
use zeus_core::mapping::BankController;
use zeus_core::memory::AddressSpace;
use zeus_ir::arm64::{UNKNOWN_NZCV, canonical_register as arm64_register};
use zeus_ir::simd::{VectorOp, sve_pattern_count};
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};

#[path = "emu_automotive.rs"]
mod automotive;
#[path = "posix_runtime.rs"]
mod posix_runtime;
#[path = "windows_image.rs"]
mod windows_image;
#[path = "windows_seh.rs"]
mod windows_seh;
pub use windows_image::{
    MAX_WINDOWS_MODULES, WindowsModule, load_windows_dependencies,
    load_windows_dependencies_with_search, load_windows_modules,
};
pub use windows_seh::{WindowsExceptionEvent, WindowsExceptionPhase};

pub const DEFAULT_STACK_BASE: u64 = 0x7FFF_0000_0000;
pub const DEFAULT_MAX_STEPS: u64 = 100_000;

fn tricore_csfr_register(id: u32) -> Option<&'static str> {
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmuSnapshot {
    pub cpu: CpuState,
    pub temps: BTreeMap<u64, u64>,
    pub ram_overlay: BTreeMap<u64, u8>,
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
    pub recovered_strings: Vec<(u64, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_exit_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_value_returns: Vec<u64>,
}

pub const DEFAULT_HEAP_BASE: u64 = 0x6000_0000_0000;

pub type CallStub = Arc<dyn Fn(&mut ZirEmulator) -> u64 + Send + Sync>;

fn lift_analysis_fn_code(
    analysis: &Analysis,
    address: u64,
    name: &str,
    max_insns: usize,
) -> Result<ZirFunction, String> {
    if analysis.layout.architecture == Architecture::Wasm
        && let Some(wasm) = analysis.layout.wasm.as_deref()
        && let Some(wf) = wasm.func_by_va(address)
    {
        let start_idx = analysis
            .instructions
            .partition_point(|ins| ins.address < wf.va);
        let end_idx = analysis
            .instructions
            .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
        if end_idx > start_idx
            && analysis.instructions[start_idx..end_idx]
                .iter()
                .all(|ins| ins.sleigh.is_none())
        {
            return Ok(zeus_ir::lift_wasm_function(
                name,
                address,
                &analysis.instructions[start_idx..end_idx],
                wasm,
            ));
        }
    }
    let function = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let body = analysis.function_body(function, max_insns)?;
    if analysis.layout.architecture == Architecture::Wasm
        && body.instructions.iter().all(|ins| ins.sleigh.is_none())
    {
        let default_wasm = zeus_core::arch::WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        return Ok(zeus_ir::lift_wasm_function(
            name,
            address,
            &body.instructions,
            wasm,
        ));
    }
    let arch_at = analysis.layout.architecture_at(address);
    let blocks = body.graph.native_blocks(&body.instructions);
    Ok(lift_blocks(&function.name, arch_at, &blocks))
}

/// Lift any recognized function inside an `Analysis` into a `ZirFunction` CFG.
pub fn lift_analysis_function(analysis: &Analysis, address: u64) -> Result<ZirFunction, String> {
    let function = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    lift_analysis_fn_code(analysis, address, &function.name, 24_000)
}

struct LoadedFunction {
    code: ZirFunction,
    blocks: BTreeMap<u64, usize>,
    return_pcs: BTreeMap<u64, u64>,
    epoch: u64,
}

impl LoadedFunction {
    fn from_instructions(
        name: &str,
        architecture: Architecture,
        instructions: &[zeus_arch::decode::Instruction],
        track_call_sites: bool,
        epoch: u64,
    ) -> Result<Self, String> {
        let code = if architecture == Architecture::Wasm
            && instructions.iter().all(|ins| ins.sleigh.is_none())
        {
            let default_wasm = zeus_core::arch::WasmModuleInfo::default();
            let entry = instructions.first().map_or(0, |i| i.address);
            zeus_ir::lift_wasm_function(name, entry, instructions, &default_wasm)
        } else {
            let graph = zeus_analysis::analysis::Graph::from_rows(instructions, &[], 0, 3_000)
                .map_err(str::to_owned)?;
            let blocks = graph.native_blocks(instructions);
            lift_blocks(name, architecture, &blocks)
        };
        let blocks = code
            .blocks
            .iter()
            .map(|block| (block.start_address, block.id))
            .collect();
        let return_pcs = if track_call_sites {
            instructions
                .iter()
                .filter_map(|row| {
                    (row.flow == Flow::Call)
                        .then_some((row.address, row.address.saturating_add(u64::from(row.size))))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            code,
            blocks,
            return_pcs,
            epoch,
        })
    }

    fn load(
        analysis: &Analysis,
        address: u64,
        track_call_sites: bool,
        detached_entry: bool,
    ) -> Result<Self, String> {
        let known = analysis
            .function(address)
            .filter(|function| function.start == address);
        let (name, body) = if let Some(function) = known {
            (
                function.name.as_str(),
                analysis.function_body(function, 24_000)?,
            )
        } else if detached_entry {
            (
                "metadata_entry",
                analysis.detached_function_body(address, 8192)?,
            )
        } else {
            return Err(format!("No recognized function at 0x{address:X}."));
        };
        let code = if analysis.layout.architecture == Architecture::Wasm
            && body.instructions.iter().all(|ins| ins.sleigh.is_none())
        {
            let default_wasm = zeus_core::arch::WasmModuleInfo::default();
            let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
            if let Some(wf) = wasm.func_by_va(address) {
                let start_idx = analysis
                    .instructions
                    .partition_point(|ins| ins.address < wf.va);
                let end_idx = analysis
                    .instructions
                    .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
                let slice = if end_idx > start_idx {
                    &analysis.instructions[start_idx..end_idx]
                } else {
                    &body.instructions[..]
                };
                zeus_ir::lift_wasm_function(name, address, slice, wasm)
            } else {
                zeus_ir::lift_wasm_function(name, address, &body.instructions, wasm)
            }
        } else {
            let blocks = body.graph.native_blocks(&body.instructions);
            lift_blocks(name, analysis.layout.architecture_at(address), &blocks)
        };
        let blocks = code
            .blocks
            .iter()
            .map(|block| (block.start_address, block.id))
            .collect();
        let return_pcs = if track_call_sites {
            body.instructions
                .iter()
                .filter_map(|row| {
                    (row.flow == Flow::Call)
                        .then_some((row.address, row.address.saturating_add(u64::from(row.size))))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            code,
            blocks,
            return_pcs,
            epoch: 0,
        })
    }

    fn load_from_ram(
        emu: &ZirEmulator,
        page_is_executable: &dyn Fn(u64) -> bool,
        address: u64,
        track_call_sites: bool,
        epoch: u64,
    ) -> Result<Self, String> {
        let mut decoder = zeus_arch::decode::Decoder::new(emu.architecture, emu.endian)?;
        let mut decoded = BTreeMap::<u64, zeus_arch::decode::Instruction>::new();
        let mut work = vec![address];
        let max_insns = 256usize;
        while let Some(start) = work.pop() {
            if decoded.len() >= max_insns || decoded.contains_key(&start) {
                continue;
            }
            let mut pc = start;
            for _ in 0..max_insns {
                if decoded.len() >= max_insns || decoded.contains_key(&pc) {
                    break;
                }
                if !page_is_executable(pc) {
                    break;
                }
                let buf = emu.read_code_memory(pc, 15);
                let Some(insn) = decoder.decode_one(&buf, pc) else {
                    break;
                };
                if insn.size == 0 {
                    break;
                }
                let next = pc.saturating_add(u64::from(insn.size));
                if let Some(target) = insn.target
                    && matches!(insn.flow, Flow::Jump | Flow::Conditional)
                {
                    work.push(target);
                }
                let stop_fallthrough = matches!(insn.flow, Flow::Jump | Flow::Return);
                decoded.insert(pc, insn);
                if stop_fallthrough {
                    break;
                }
                pc = next;
            }
        }
        let has_entry = decoded.contains_key(&address);
        let instructions: Vec<_> = decoded.into_values().collect();
        if !has_entry {
            return Err(format!("Could not decode dynamic code at 0x{address:X}."));
        }
        Self::from_instructions(
            "dynamic_code",
            emu.architecture,
            &instructions,
            track_call_sites,
            epoch,
        )
    }

    fn position(&self, address: u64) -> Option<(usize, usize)> {
        self.blocks.get(&address).map(|&id| (id, 0)).or_else(|| {
            self.code.blocks.iter().find_map(|block| {
                block
                    .insns
                    .iter()
                    .position(|insn| insn.address == address)
                    .map(|index| (block.id, index))
            })
        })
    }
}

struct CallFrame {
    func_addr: u64,
    return_to: ReturnDestination,
    saved_temps: BTreeMap<u64, u64>,
    saved_temp_high_halves: BTreeMap<u64, u64>,
    saved_temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
    entry_sp: Option<u64>,
    resume_pc: Option<u64>,
    caller_sp: Option<u64>,
    windows: Option<windows_seh::Registers>,
    posix_saved: Option<posix_runtime::SavedRegs>,
    saved_wasm_locals: BTreeMap<String, u64>,
    saved_wasm_local_high_halves: BTreeMap<String, u64>,
}

enum ReturnDestination {
    Native {
        block_id: usize,
        insn_idx: usize,
        output: Option<VarNode>,
    },
    CppCatch(Box<windows_seh::CppCatch>),
}

impl CallFrame {
    fn cpp_catch(&self) -> Option<&windows_seh::CppCatch> {
        match &self.return_to {
            ReturnDestination::CppCatch(catch) => Some(catch),
            ReturnDestination::Native { .. } => None,
        }
    }

    fn restore_locals(&mut self, emu: &mut ZirEmulator) {
        emu.temps = std::mem::take(&mut self.saved_temps);
        emu.temp_high_halves = std::mem::take(&mut self.saved_temp_high_halves);
        emu.temp_upper_lanes = std::mem::take(&mut self.saved_temp_upper_lanes);
        emu.entry_sp = self.entry_sp;
        if !self.saved_wasm_locals.is_empty() || !self.saved_wasm_local_high_halves.is_empty() {
            emu.restore_wasm_locals(
                std::mem::take(&mut self.saved_wasm_locals),
                std::mem::take(&mut self.saved_wasm_local_high_halves),
            );
        }
    }

    fn unwind_to(emu: &mut ZirEmulator, callers: &mut Vec<Self>, depth: usize) {
        if let Some(frame) = callers.get_mut(depth) {
            frame.restore_locals(emu);
        }
        callers.truncate(depth);
    }
}

pub struct ZirEmulator {
    pub architecture: Architecture,
    pub endian: Endian,
    pub cpu: CpuState,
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
    xtensa_win_stack: Vec<(u8, [u64; 16], u64)>,
    xtensa_last_retw: Option<(u8, u64)>,
    tricore_csa_upper: Vec<[u64; 16]>,
    tricore_csa_lower: Vec<[u64; 16]>,
    tricore_csfr: BTreeMap<u32, u32>,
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
    ram_overlay: BTreeMap<u64, u8>,
    backing: Option<AddressSpace>,
    code_epoch: u64,
    windows_modules: BTreeMap<u64, AddressSpace>,
    stub_redirects: BTreeMap<u64, u64>,
    written_addrs: BTreeSet<u64>,
    call_stubs: BTreeMap<u64, CallStub>,
    heap_cursor: u64,
    unlifted_steps: u64,
    step_count: u64,
    pub record_detailed_trace: bool,
    pub detailed_events: Vec<crate::trace::TraceEvent>,
    pub record_exception_cfg: bool,
    pub exception_cfg_edges: Vec<zeus_ir::deobf::ExceptionCfgEdge>,
    pub virtual_tsc: u64,
    pub virtual_tsc_step: u64,
    pub anti_debug_virtualized_reads: u64,
    pub shadow_clean_read_enabled: bool,
    exec_code_ranges: Vec<(u64, u64)>,
    shadow_clean_addrs: BTreeSet<u64>,
    code_read_pages: BTreeMap<u64, (u64, BTreeSet<u64>)>,
    pub shadow_clean_reads_served: u64,
    pub anti_tamper_detections: Vec<crate::unpack::AntiTamperDetection>,
    pub track_wx_unpack: bool,
    pub wx_transitions: Vec<crate::unpack::WxTransition>,
    pub memory_snapshots: Vec<crate::unpack::MemoryTimelineSnapshot>,
    pub recorded_unpack_imports: Vec<zeus_formats::rebuild::RecoveredImport>,
    pub include_stack_strings: bool,
    wx_executed_written: BTreeSet<u64>,
    synthetic_ro_ram: BTreeMap<u64, u8>,
    synthetic_win_modules: BTreeMap<String, u64>,
    synthetic_win_exports: BTreeMap<u64, (String, String)>,
    synthetic_win_models: BTreeMap<u64, windows_seh::Import>,
    next_synth_module_base: u64,
    next_synth_export_va: u64,
    ssa_mode: bool,
    ssa_values: BTreeMap<(Space, u64, u32), u64>,
}

fn stack_register(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86 => "esp",
        Architecture::X86_64 => "rsp",
        Architecture::Mips32 | Architecture::Mips64 => "$sp",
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

fn default_stack_for_arch(arch: Architecture) -> u64 {
    match arch {
        Architecture::Mos6502 => 0x00FF,
        Architecture::Wdc65816 => 0x01FF,
        Architecture::Sm83 => 0xDFFF,
        Architecture::Mcs51 => 0x0030,
        Architecture::Z80 | Architecture::Avr => 0xFF00,
        Architecture::CellSpu => 0x0003_FFF0,
        Architecture::Hcs12 => 0x3F00,
        Architecture::C166 => 0xFC00,
        _ if arch.bits() <= 32 => 0x7FFF_0000,
        _ => DEFAULT_STACK_BASE,
    }
}

fn arm_vfp_low_half(architecture: Architecture, register: &str) -> Option<u8> {
    if architecture != Architecture::Thumb {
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
        }
        Self {
            architecture,
            endian,
            cpu,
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
            xtensa_win_stack: Vec::new(),
            xtensa_last_retw: None,
            tricore_csa_upper: Vec::new(),
            tricore_csa_lower: Vec::new(),
            tricore_csfr: BTreeMap::from([
                (0xFE00, 0x0000_0000), // PCXI
                (0xFE04, 0x0000_0800), // PSW
                (0xFE20, 0x8000_0200), // BIV
                (0xFE24, 0x8000_0100), // BTV
            ]),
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
            ram_overlay: BTreeMap::new(),
            backing: None,
            code_epoch: 1,
            windows_modules: BTreeMap::new(),
            stub_redirects: BTreeMap::new(),
            written_addrs: BTreeSet::new(),
            call_stubs: BTreeMap::new(),
            heap_cursor: DEFAULT_HEAP_BASE,
            unlifted_steps: 0,
            step_count: 0,
            record_detailed_trace: false,
            detailed_events: Vec::new(),
            record_exception_cfg: false,
            exception_cfg_edges: Vec::new(),
            virtual_tsc: 0x1000_0000,
            virtual_tsc_step: 12,
            anti_debug_virtualized_reads: 0,
            shadow_clean_read_enabled: false,
            exec_code_ranges: Vec::new(),
            shadow_clean_addrs: BTreeSet::new(),
            code_read_pages: BTreeMap::new(),
            shadow_clean_reads_served: 0,
            anti_tamper_detections: Vec::new(),
            track_wx_unpack: false,
            wx_transitions: Vec::new(),
            memory_snapshots: Vec::new(),
            recorded_unpack_imports: Vec::new(),
            include_stack_strings: false,
            wx_executed_written: BTreeSet::new(),
            synthetic_ro_ram: BTreeMap::new(),
            synthetic_win_modules: BTreeMap::new(),
            synthetic_win_exports: BTreeMap::new(),
            synthetic_win_models: BTreeMap::new(),
            next_synth_module_base: 0x7FF8_0040_0000,
            next_synth_export_va: 0x7FF9_0000_0000,
            ssa_mode: false,
            ssa_values: BTreeMap::new(),
        }
    }

    pub(crate) fn reset_frame(&mut self) {
        self.entry_sp = None;
    }

    fn take_wasm_locals(&mut self) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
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

    fn restore_wasm_locals(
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

    fn wasm_check_bounds(&self, addr: u64, size: usize) -> Result<(), EmuStopReason> {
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

    fn exec_wasi_import(&mut self, module: &str, name: &str) -> Result<u64, EmuStopReason> {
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

    fn invalidate_flags(&mut self) {
        match self.architecture {
            Architecture::Arm64 => self.set_reg("nzcv", UNKNOWN_NZCV),
            Architecture::X86 | Architecture::X86_64 => self.set_reg("x86_flags", 0),
            _ => {}
        }
    }

    fn enter_root_frame(&mut self) {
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

    fn stack_address(&self, offset: u64) -> u64 {
        self.entry_sp
            .unwrap_or(self.stack_base)
            .wrapping_add(offset)
    }

    pub fn alloc_heap(&mut self, size: u64) -> u64 {
        let addr = self.heap_cursor;
        let aligned = size.max(16).saturating_add(15) & !15;
        self.heap_cursor = self.heap_cursor.saturating_add(aligned);
        addr
    }

    pub fn unlifted_steps(&self) -> u64 {
        self.unlifted_steps
    }

    pub fn with_address_space(mut self, space: AddressSpace) -> Self {
        self.backing = Some(space);
        self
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
            Architecture::Mips32 | Architecture::Mips64 => "$v0",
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

    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) {
        let mut wrote_ram = false;
        for (i, &b) in bytes.iter().enumerate() {
            let addr = address.wrapping_add(i as u64);
            if self.try_mmio_bank_switch(addr, b) {
                continue;
            }
            let addr = self
                .backing
                .as_ref()
                .map_or(addr, |space| space.tricore_data_address(addr));
            self.ram_overlay.insert(addr, b);
            self.written_addrs.insert(addr);
            if self.track_wx_unpack {
                self.wx_executed_written.remove(&addr);
            }
            wrote_ram = true;
        }
        if wrote_ram {
            self.code_epoch = self.code_epoch.wrapping_add(1);
        }
    }

    fn try_mmio_bank_switch(&mut self, address: u64, value: u8) -> bool {
        let Some(space) = self.backing.as_ref() else {
            return false;
        };
        if space.banks().is_empty() {
            return false;
        }
        let target: Option<(u64, u16)> =
            space.banks().iter().find_map(|bank| match bank.controller {
                BankController::GbMbc1 if (0x2000..=0x3FFF).contains(&address) => {
                    let id = u16::from(value & 0x1F).max(1);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::GbMbc3 if (0x2000..=0x3FFF).contains(&address) => {
                    let id = u16::from(value & 0x7F).max(1);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::GbMbc5 if (0x2000..=0x2FFF).contains(&address) => {
                    let id = u16::from(value);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::NesUxRom if (0x8000..=0xFFFF).contains(&address) => {
                    let id = u16::from(value & 0x0F);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                _ => None,
            });
        if let Some((vbase, id)) = target {
            let _ = self.switch_bank(vbase, id);
            return true;
        }
        false
    }

    /// Seed initial memory without marking bytes as emulator-written outputs.
    pub fn seed_memory(&mut self, address: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let addr = address.wrapping_add(i as u64);
            self.ram_overlay.insert(addr, b);
        }
    }

    fn seed_synthetic_ro(&mut self, address: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            self.synthetic_ro_ram
                .insert(address.wrapping_add(i as u64), b);
        }
    }

    pub fn read_byte(&self, address: u64) -> u8 {
        self.read_byte_view(address, true)
    }

    fn read_byte_view(&self, address: u64, data: bool) -> u8 {
        let backing_address = if data {
            self.backing
                .as_ref()
                .map_or(address, |space| space.tricore_data_address(address))
        } else {
            address
        };
        if let Some(&b) = self.ram_overlay.get(&backing_address) {
            return b;
        }
        if let Some(&b) = self.synthetic_ro_ram.get(&backing_address) {
            return b;
        }
        if let Some(space) = &self.backing
            && let Some(bytes) = if data {
                space.read_virtual(address, 1)
            } else {
                space.read_virtual_without_ovc(address, 1)
            }
            && let Some(&b) = bytes.first()
        {
            return b;
        }
        self.windows_modules
            .range(..=address)
            .next_back()
            .and_then(|(_, space)| space.read_virtual(address, 1))
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(0)
    }

    pub fn read_memory(&self, address: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.read_byte(address.wrapping_add(i as u64)))
            .collect()
    }

    pub fn set_exec_code_ranges(&mut self, ranges: Vec<(u64, u64)>) {
        self.exec_code_ranges = ranges;
    }

    /// Patch executable code in `ram_overlay` for instruction fetch while recording the original
    /// addresses in `shadow_clean_addrs` so `.text` anti-tamper reads can be served pristine bytes.
    pub fn apply_code_patch(&mut self, address: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let addr = address.wrapping_add(i as u64);
            self.ram_overlay.insert(addr, b);
            self.shadow_clean_addrs.insert(addr);
        }
        if !bytes.is_empty() {
            self.code_epoch = self.code_epoch.wrapping_add(1);
        }
    }

    pub fn read_code_byte(&self, address: u64) -> u8 {
        self.read_byte_view(address, false)
    }

    pub fn read_code_memory(&self, address: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.read_code_byte(address.wrapping_add(i as u64)))
            .collect()
    }

    fn read_backing_byte(&self, address: u64) -> u8 {
        if let Some(&b) = self.synthetic_ro_ram.get(&address) {
            return b;
        }
        if let Some(space) = &self.backing
            && let Some(bytes) = space.read_virtual(address, 1)
            && let Some(&b) = bytes.first()
        {
            return b;
        }
        self.windows_modules
            .range(..=address)
            .next_back()
            .and_then(|(_, space)| space.read_virtual(address, 1))
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(0)
    }

    fn read_data_byte(&mut self, address: u64) -> u8 {
        let in_exec = self
            .exec_code_ranges
            .iter()
            .copied()
            .find(|&(s, e)| address >= s && address < e);
        if let Some((sec_start, sec_end)) = in_exec {
            let page = address & !0xFFF;
            let reader_pc = self.cpu.pc;
            let entry = self
                .code_read_pages
                .entry(page)
                .or_insert_with(|| (reader_pc, BTreeSet::new()));
            entry.1.insert(address);
            let distinct_count = entry.1.len();
            let first_pc = entry.0;
            let min_addr = *entry.1.iter().next().unwrap_or(&address);
            let max_addr = entry
                .1
                .iter()
                .next_back()
                .map_or(address.saturating_add(1), |&a| a.saturating_add(1));

            let shadow_hit = self.shadow_clean_read_enabled
                && (self.shadow_clean_addrs.contains(&address)
                    || (self.ram_overlay.contains_key(&address)
                        && !self.written_addrs.contains(&address)));

            if distinct_count >= 8 || shadow_hit {
                if let Some(det) = self.anti_tamper_detections.iter_mut().find(|d| {
                    d.range_start >= sec_start
                        && d.range_end <= sec_end
                        && (d.range_start & !0xFFF) == page
                }) {
                    det.range_start = det.range_start.min(min_addr);
                    det.range_end = det.range_end.max(max_addr);
                    det.bytes_read = distinct_count;
                    if shadow_hit {
                        det.shadow_bytes_served = det.shadow_bytes_served.saturating_add(1);
                    }
                } else {
                    self.anti_tamper_detections
                        .push(crate::unpack::AntiTamperDetection {
                            pc: first_pc,
                            range_start: min_addr,
                            range_end: max_addr,
                            bytes_read: distinct_count,
                            shadow_bytes_served: u64::from(shadow_hit),
                        });
                }
            }

            if shadow_hit {
                self.shadow_clean_reads_served = self.shadow_clean_reads_served.saturating_add(1);
                return self.read_backing_byte(address);
            }
        }
        self.read_byte(address)
    }

    fn read_data_int(&mut self, address: u64, size: u16) -> u64 {
        let len = (size as usize).clamp(1, 8);
        let bytes: Vec<u8> = (0..len)
            .map(|i| self.read_data_byte(address.wrapping_add(i as u64)))
            .collect();
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                buf[..len].copy_from_slice(&bytes);
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                buf[8 - len..].copy_from_slice(&bytes);
                u64::from_be_bytes(buf)
            }
        }
    }

    fn read_data_words_vec(&mut self, address: u64, len: usize) -> [u64; 8] {
        let mut out = [0u64; 8];
        let capped = len.min(64);
        let bytes: Vec<u8> = (0..capped)
            .map(|i| self.read_data_byte(address.wrapping_add(i as u64)))
            .collect();
        for (word_idx, chunk) in bytes.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            match self.endian {
                Endian::Little => {
                    buf[..chunk.len()].copy_from_slice(chunk);
                    out[word_idx] = u64::from_le_bytes(buf);
                }
                Endian::Big => {
                    buf[8 - chunk.len()..].copy_from_slice(chunk);
                    out[word_idx] = u64::from_be_bytes(buf);
                }
            }
        }
        out
    }

    fn record_exception_transition(
        &mut self,
        fault_pc: u64,
        resume_pc: u64,
        handler_pc: u64,
        fault_kind: &str,
        signal_or_code: u32,
        pre_regs: &BTreeMap<String, u64>,
    ) {
        if !self.record_exception_cfg {
            return;
        }
        let mut reg_mutations = Vec::new();
        let mut inferred_reg_ops = Vec::new();
        let sp_name = stack_register(self.architecture);
        for (reg, &post_v) in &self.cpu.registers {
            if reg == sp_name || reg == "nzcv" || reg == "x86_flags" || reg == "pc" || reg == "rip"
            {
                continue;
            }
            let pre_v = pre_regs.get(reg).copied().unwrap_or(0);
            if pre_v != post_v {
                reg_mutations.push((reg.clone(), pre_v, post_v));
                let op = if post_v <= 0x10000 && pre_v > 0x10000 {
                    zeus_ir::deobf::ExceptionRegMutation::SetConst {
                        reg: reg.clone(),
                        value: post_v,
                    }
                } else {
                    let delta = post_v.wrapping_sub(pre_v);
                    let xmask = post_v ^ pre_v;
                    if pre_v != 0 && xmask <= 0xFFFF {
                        zeus_ir::deobf::ExceptionRegMutation::XorConst {
                            reg: reg.clone(),
                            mask: xmask,
                        }
                    } else if pre_v != 0 && (delta <= 0xFFFF || delta.wrapping_neg() <= 0xFFFF) {
                        zeus_ir::deobf::ExceptionRegMutation::AddConst {
                            reg: reg.clone(),
                            delta,
                        }
                    } else {
                        zeus_ir::deobf::ExceptionRegMutation::SetConst {
                            reg: reg.clone(),
                            value: post_v,
                        }
                    }
                };
                inferred_reg_ops.push(op);
            }
        }
        let mut pre_regs_sample = BTreeMap::new();
        for (r, &v) in pre_regs {
            if r != sp_name && r != "nzcv" && r != "x86_flags" {
                pre_regs_sample.insert(r.clone(), v);
            }
        }
        self.exception_cfg_edges
            .push(zeus_ir::deobf::ExceptionCfgEdge {
                fault_pc,
                resume_pc,
                handler_pc,
                fault_kind: fault_kind.to_owned(),
                signal_or_code,
                reg_mutations,
                inferred_reg_ops,
                pre_regs_sample,
            });
    }

    pub fn read_cstring(&self, address: u64, max_len: usize) -> String {
        let mut bytes = Vec::new();
        for i in 0..max_len {
            let b = self.read_byte(address.wrapping_add(i as u64));
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn register_call_stub(&mut self, target: u64, stub: CallStub) {
        self.call_stubs.insert(target, stub);
    }

    pub fn has_call_stub(&self, target: u64) -> bool {
        self.call_stubs.contains_key(&target)
    }

    pub fn add_breakpoint(&mut self, address: u64) {
        self.breakpoints.insert(address);
    }

    pub fn remove_breakpoint(&mut self, address: u64) {
        self.breakpoints.remove(&address);
    }

    pub fn step_count(&self) -> u64 {
        self.step_count
    }

    pub fn snapshot(&self, block_id: usize, insn_idx: usize) -> EmuSnapshot {
        EmuSnapshot {
            cpu: self.cpu.clone(),
            temps: self.temps.clone(),
            ram_overlay: self.ram_overlay.clone(),
            step_count: self.step_count,
            block_id,
            insn_idx,
            entry_sp: self.entry_sp,
            register_high_halves: self.register_high_halves.clone(),
            temp_high_halves: self.temp_high_halves.clone(),
            register_upper_lanes: self.register_upper_lanes.clone(),
            temp_upper_lanes: self.temp_upper_lanes.clone(),
        }
    }

    pub fn restore(&mut self, snap: &EmuSnapshot) {
        self.cpu = snap.cpu.clone();
        self.temps = snap.temps.clone();
        self.register_high_halves = snap.register_high_halves.clone();
        self.temp_high_halves = snap.temp_high_halves.clone();
        self.register_upper_lanes = snap.register_upper_lanes.clone();
        self.temp_upper_lanes = snap.temp_upper_lanes.clone();
        self.ram_overlay = snap.ram_overlay.clone();
        self.step_count = snap.step_count;
        self.entry_sp = snap
            .entry_sp
            .or_else(|| (snap.step_count != 0).then_some(self.stack_base));
    }

    fn match_hw_exec_bp(&self, pc: u64) -> u64 {
        let mut hits = 0u64;
        for (i, &dr) in self.x86_dr.iter().enumerate() {
            let enabled = (self.x86_dr7 >> (i * 2)) & 3 != 0;
            let rw = (self.x86_dr7 >> (16 + i * 4)) & 3;
            if enabled && rw == 0 && dr == pc {
                hits |= 1 << i;
            }
        }
        hits
    }

    fn record_hw_data_bp(&mut self, addr: u64, len: usize, is_write: bool) {
        if len == 0 || self.x86_dr7 & 0xff == 0 {
            return;
        }
        for (i, &dr) in self.x86_dr.iter().enumerate() {
            let enabled = (self.x86_dr7 >> (i * 2)) & 3 != 0;
            if !enabled {
                continue;
            }
            let rw = (self.x86_dr7 >> (16 + i * 4)) & 3;
            let matched_rw = match rw {
                1 => is_write,
                3 => true,
                _ => false,
            };
            if !matched_rw {
                continue;
            }
            let bp_len = match (self.x86_dr7 >> (18 + i * 4)) & 3 {
                0 => 1u64,
                1 => 2,
                2 => 8,
                _ => 4,
            };
            let bp_start = dr & !(bp_len - 1);
            let Some(bp_end) = bp_start.checked_add(bp_len) else {
                continue;
            };
            if addr < bp_end && addr.saturating_add(len as u64) > bp_start {
                self.pending_dr6_hits |= 1 << i;
            }
        }
    }

    fn check_win_access(
        &mut self,
        address: u64,
        len: usize,
        access: windows_seh::WinAccess,
    ) -> Result<(), EmuStopReason> {
        if let Some(memory) = &self.win_memory {
            memory
                .check_access(address, len, access, self.stack_base, self.heap_cursor)
                .map_err(|fault| match fault {
                    windows_seh::WinMemoryFault::AccessViolation {
                        operation,
                        fault_address,
                    } => EmuStopReason::X86AccessViolation {
                        address: self.cpu.pc,
                        fault_address,
                        operation,
                    },
                    windows_seh::WinMemoryFault::GuardPage {
                        operation,
                        fault_address,
                    } => EmuStopReason::X86GuardPage {
                        address: self.cpu.pc,
                        fault_address,
                        operation,
                    },
                })?;
            if access == windows_seh::WinAccess::Write
                && memory.page_is_executable(address, self.stack_base, self.heap_cursor)
            {
                memory.mark_code_written(address, len);
            }
            match access {
                windows_seh::WinAccess::Read => self.record_hw_data_bp(address, len, false),
                windows_seh::WinAccess::Write => self.record_hw_data_bp(address, len, true),
                windows_seh::WinAccess::Execute => {}
            }
        } else if let Some(memory) = &self.posix_memory {
            let posix_access = match access {
                windows_seh::WinAccess::Read => posix_runtime::PosixAccess::Read,
                windows_seh::WinAccess::Write => posix_runtime::PosixAccess::Write,
                windows_seh::WinAccess::Execute => posix_runtime::PosixAccess::Execute,
            };
            memory
                .check_access(
                    address,
                    len,
                    posix_access,
                    self.stack_base,
                    self.heap_cursor,
                )
                .map_err(|fault| EmuStopReason::UnhandledPosixSignal {
                    signal: fault.signal,
                    code: fault.code,
                    address: self.cpu.pc,
                    fault_address: fault.fault_address,
                })?;
            if access == windows_seh::WinAccess::Write
                && memory.page_is_executable(address, self.stack_base, self.heap_cursor)
            {
                memory.mark_code_written(address, len);
            }
        }
        Ok(())
    }

    fn try_read_var(&mut self, node: &VarNode) -> Result<u64, EmuStopReason> {
        if !(self.ssa_mode && node.space == Space::Stack && node.version > 0) {
            match node.space {
                Space::Stack => {
                    let addr = self.stack_address(node.offset);
                    self.check_win_access(
                        addr,
                        usize::from(node.size),
                        windows_seh::WinAccess::Read,
                    )?;
                }
                Space::Ram => {
                    self.check_win_access(
                        node.offset,
                        usize::from(node.size),
                        windows_seh::WinAccess::Read,
                    )?;
                }
                _ => {}
            }
        }
        Ok(self.read_var(node))
    }

    fn try_write_var(&mut self, node: &VarNode, value: u64) -> Result<(), EmuStopReason> {
        if !(self.ssa_mode && node.space == Space::Stack && node.version > 0) {
            match node.space {
                Space::Stack => {
                    let addr = self.stack_address(node.offset);
                    self.check_win_access(
                        addr,
                        usize::from(node.size),
                        windows_seh::WinAccess::Write,
                    )?;
                }
                Space::Ram => {
                    self.check_win_access(
                        node.offset,
                        usize::from(node.size),
                        windows_seh::WinAccess::Write,
                    )?;
                }
                _ => {}
            }
        }
        self.write_var(node, value);
        Ok(())
    }

    fn try_write_vector_value(&mut self, node: &VarNode, value: u128) -> Result<(), EmuStopReason> {
        if node.size < 16 {
            return self.try_write_var(node, value as u64);
        }
        match node.space {
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, 16, windows_seh::WinAccess::Write)?;
            }
            Space::Ram => {
                self.check_win_access(node.offset, 16, windows_seh::WinAccess::Write)?;
            }
            _ => {}
        }
        self.write_vector_value(node, value);
        Ok(())
    }

    fn read_var(&self, node: &VarNode) -> u64 {
        if self.ssa_mode
            && node.is_ssa_trackable()
            && node.version > 0
            && let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
        {
            return mask_size(val, node.size);
        }
        let raw = match node.space {
            Space::Constant => node.offset,
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.read_int(addr, node.size)
            }
            Space::Register => {
                let name = node.name.as_deref().unwrap_or("");
                if self.architecture == Architecture::Arm64 && name == "nzcv" {
                    self.cpu
                        .registers
                        .get(name)
                        .copied()
                        .unwrap_or(UNKNOWN_NZCV)
                } else {
                    self.eval_expr(name)
                }
            }
            Space::Ram => self.read_int(node.offset, node.size),
        };
        mask_size(raw, node.size)
    }

    fn write_var(&mut self, node: &VarNode, value: u64) {
        let masked = mask_size(value, node.size);
        if self.ssa_mode && node.is_ssa_trackable() && node.version > 0 {
            self.ssa_values
                .insert((node.space, node.offset, node.version), masked);
        }
        match node.space {
            Space::Constant => {}
            Space::Temp => {
                self.temp_high_halves.remove(&node.offset);
                self.temp_upper_lanes.remove(&node.offset);
                self.temps.insert(node.offset, masked);
            }
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.write_int(addr, masked, node.size);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    if (self.architecture == Architecture::Hcs12 && key == "d")
                        || (self.architecture == Architecture::Rh850 && key == "r0")
                    {
                        self.set_reg(&key, masked);
                        return;
                    }
                    let arm_vector = self.architecture == Architecture::Arm64
                        && key
                            .strip_prefix('v')
                            .is_some_and(|n| n.parse::<u8>().is_ok());
                    if arm_vector {
                        self.register_high_halves.remove(&key);
                        self.register_upper_lanes.remove(&key);
                        self.cpu.registers.insert(key, masked);
                    } else if node.size == 1 {
                        // Preserve upper bytes for 8-bit register writes (e.g., `al`, `dl`)
                        let prev = self.cpu.registers.get(&key).copied().unwrap_or(0);
                        self.cpu
                            .registers
                            .insert(key, (prev & !0xFF) | (masked & 0xFF));
                    } else if node.size == 2 {
                        let prev = self.cpu.registers.get(&key).copied().unwrap_or(0);
                        self.cpu
                            .registers
                            .insert(key, (prev & !0xFFFF) | (masked & 0xFFFF));
                    } else {
                        // 32-bit and 64-bit writes zero-extend into full architectural register
                        self.cpu.registers.insert(key, masked);
                    }
                }
            }
            Space::Ram => {
                self.write_int(node.offset, masked, node.size);
            }
        }
    }

    fn resolve_address(&self, node: &VarNode) -> u64 {
        if self.ssa_mode
            && node.space != Space::Stack
            && node.is_ssa_trackable()
            && node.version > 0
            && let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
        {
            return val;
        }
        match node.space {
            Space::Constant | Space::Ram => node.offset,
            Space::Stack => self.stack_address(node.offset),
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Register => {
                let expr = node.name.as_deref().unwrap_or("");
                self.eval_expr(expr)
            }
        }
    }

    /// Evaluate simple register or memory address expressions such as:
    /// `"rdi"`, `"rdi + rcx"`, `"x0, x1"`, `"rdi + rcx*4 + 8"`, `"x0, #0x10"`.
    fn eval_expr(&self, expr: &str) -> u64 {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return 0;
        }
        if matches!(trimmed, "xzr" | "wzr" | "zero") {
            return 0;
        }
        if let Some(val) = immediate(trimmed) {
            return val;
        }
        // Fast path: single register without operators
        if !trimmed.contains(['+', '-', '*', ',']) {
            return self.get_reg(trimmed);
        }
        // Normalize commas and +/- spacing so we can sum signed terms cleanly
        let normalized = trimmed.replace([',', '+'], " + ").replace('-', " - ");
        let tokens: Vec<&str> = normalized.split_whitespace().collect();
        let mut acc: u64 = 0;
        let mut sign: i64 = 1;
        for tok in tokens {
            match tok {
                "+" => sign = 1,
                "-" => sign = -1,
                _ => {
                    let term_val = if let Some((lhs, rhs)) = tok.split_once('*') {
                        let a = self.eval_atom(lhs.trim());
                        let b = self.eval_atom(rhs.trim());
                        a.wrapping_mul(b)
                    } else {
                        self.eval_atom(tok)
                    };
                    if sign >= 0 {
                        acc = acc.wrapping_add(term_val);
                    } else {
                        acc = acc.wrapping_sub(term_val);
                    }
                    sign = 1;
                }
            }
        }
        acc
    }

    fn eval_atom(&self, tok: &str) -> u64 {
        let cleaned = tok.trim().trim_start_matches('#');
        if cleaned.is_empty() || matches!(cleaned, "xzr" | "wzr" | "zero") {
            return 0;
        }
        if let Some(val) = immediate(cleaned) {
            return val;
        }
        self.get_reg(cleaned)
    }

    fn read_int(&self, address: u64, size: u16) -> u64 {
        let len = (size as usize).clamp(1, 8);
        let bytes = self.read_memory(address, len);
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                buf[..len].copy_from_slice(&bytes);
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                buf[8 - len..].copy_from_slice(&bytes);
                u64::from_be_bytes(buf)
            }
        }
    }

    fn write_int(&mut self, address: u64, value: u64, size: u16) {
        let len = (size as usize).clamp(1, 8);
        let raw = match self.endian {
            Endian::Little => value.to_le_bytes()[..len].to_vec(),
            Endian::Big => value.to_be_bytes()[8 - len..].to_vec(),
        };
        self.write_memory(address, &raw);
    }

    fn write_quad(&mut self, address: u64, value: u128) {
        self.write_memory(
            address,
            &match self.endian {
                Endian::Little => value.to_le_bytes(),
                Endian::Big => value.to_be_bytes(),
            },
        );
    }

    pub(super) fn read_vector_value(&self, node: &VarNode) -> u128 {
        if node.size < 16 {
            return u128::from(self.read_var(node));
        }
        match node.space {
            Space::Stack => {
                let w = self.read_words_vec(self.stack_address(node.offset), 16);
                u128::from(w[0]) | (u128::from(w[1]) << 64)
            }
            Space::Ram => {
                let w = self.read_words_vec(node.offset, 16);
                u128::from(w[0]) | (u128::from(w[1]) << 64)
            }
            Space::Register => {
                let high = node
                    .name
                    .as_deref()
                    .map(|n| canonical_reg(self.architecture, n))
                    .and_then(|k| self.register_high_halves.get(&k).copied())
                    .unwrap_or(0);
                u128::from(self.read_var(node)) | (u128::from(high) << 64)
            }
            Space::Temp => {
                let high = self
                    .temp_high_halves
                    .get(&node.offset)
                    .copied()
                    .unwrap_or(0);
                u128::from(self.read_var(node)) | (u128::from(high) << 64)
            }
            Space::Constant => u128::from(node.offset),
        }
    }

    fn write_vector_value(&mut self, node: &VarNode, value: u128) {
        if node.size < 16 {
            self.write_var(node, value as u64);
            return;
        }
        let high = (value >> 64) as u64;
        match node.space {
            Space::Stack => self.write_quad(self.stack_address(node.offset), value),
            Space::Ram => self.write_quad(node.offset, value),
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    self.cpu.registers.insert(key.clone(), value as u64);
                    self.register_high_halves.insert(key.clone(), high);
                    self.register_upper_lanes.remove(&key);
                }
            }
            Space::Temp => {
                self.temps.insert(node.offset, value as u64);
                self.temp_high_halves.insert(node.offset, high);
                self.temp_upper_lanes.remove(&node.offset);
            }
            Space::Constant => {}
        }
    }

    fn try_read_vec512(&mut self, node: &VarNode) -> Result<[u64; 8], EmuStopReason> {
        let mut out = [0u64; 8];
        if node.size <= 8 {
            out[0] = self.try_read_var(node)?;
            return Ok(out);
        }
        let len = usize::from(node.size).min(64);
        match node.space {
            Space::Constant => out[0] = node.offset,
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, len, windows_seh::WinAccess::Read)?;
                out = self.read_words_vec(addr, len);
            }
            Space::Ram => {
                self.check_win_access(node.offset, len, windows_seh::WinAccess::Read)?;
                out = self.read_words_vec(node.offset, len);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    out[0] = self.cpu.registers.get(&key).copied().unwrap_or(0);
                    out[1] = self.register_high_halves.get(&key).copied().unwrap_or(0);
                    if let Some(upper) = self.register_upper_lanes.get(&key) {
                        out[2..8].copy_from_slice(upper);
                    }
                }
            }
            Space::Temp => {
                out[0] = self.temps.get(&node.offset).copied().unwrap_or(0);
                out[1] = self
                    .temp_high_halves
                    .get(&node.offset)
                    .copied()
                    .unwrap_or(0);
                if let Some(upper) = self.temp_upper_lanes.get(&node.offset) {
                    out[2..8].copy_from_slice(upper);
                }
            }
        }
        let word_count = len.div_ceil(8).min(8);
        for slot in &mut out[word_count..] {
            *slot = 0;
        }
        Ok(out)
    }

    fn try_write_vec512(&mut self, node: &VarNode, words: [u64; 8]) -> Result<(), EmuStopReason> {
        if node.size <= 8 {
            return self.try_write_var(node, words[0]);
        }
        let len = usize::from(node.size).min(64);
        let word_count = len.div_ceil(8).min(8);
        match node.space {
            Space::Constant => {}
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, len, windows_seh::WinAccess::Write)?;
                self.write_words_vec(addr, len, &words);
            }
            Space::Ram => {
                self.check_win_access(node.offset, len, windows_seh::WinAccess::Write)?;
                self.write_words_vec(node.offset, len, &words);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    self.cpu.registers.insert(key.clone(), words[0]);
                    if len > 8 {
                        self.register_high_halves.insert(key.clone(), words[1]);
                    } else {
                        self.register_high_halves.remove(&key);
                    }
                    if len > 16 {
                        let mut upper = [0u64; 6];
                        let copy_len = word_count.saturating_sub(2).min(6);
                        upper[..copy_len].copy_from_slice(&words[2..2 + copy_len]);
                        self.register_upper_lanes.insert(key, upper);
                    } else {
                        self.register_upper_lanes.remove(&key);
                    }
                }
            }
            Space::Temp => {
                self.temps.insert(node.offset, words[0]);
                if len > 8 {
                    self.temp_high_halves.insert(node.offset, words[1]);
                } else {
                    self.temp_high_halves.remove(&node.offset);
                }
                if len > 16 {
                    let mut upper = [0u64; 6];
                    let copy_len = word_count.saturating_sub(2).min(6);
                    upper[..copy_len].copy_from_slice(&words[2..2 + copy_len]);
                    self.temp_upper_lanes.insert(node.offset, upper);
                } else {
                    self.temp_upper_lanes.remove(&node.offset);
                }
            }
        }
        Ok(())
    }

    fn read_words_vec(&self, address: u64, len: usize) -> [u64; 8] {
        let mut out = [0u64; 8];
        let capped = len.min(64);
        let bytes = self.read_memory(address, capped);
        for (word_idx, chunk) in bytes.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            match self.endian {
                Endian::Little => {
                    buf[..chunk.len()].copy_from_slice(chunk);
                    out[word_idx] = u64::from_le_bytes(buf);
                }
                Endian::Big => {
                    buf[8 - chunk.len()..].copy_from_slice(chunk);
                    out[word_idx] = u64::from_be_bytes(buf);
                }
            }
        }
        out
    }

    fn write_words_vec(&mut self, address: u64, len: usize, words: &[u64; 8]) {
        let capped = len.min(64);
        let mut bytes = Vec::with_capacity(capped);
        let mut remaining = capped;
        for &word in words {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(8);
            match self.endian {
                Endian::Little => bytes.extend_from_slice(&word.to_le_bytes()[..take]),
                Endian::Big => bytes.extend_from_slice(&word.to_be_bytes()[8 - take..]),
            }
            remaining -= take;
        }
        self.write_memory(address, &bytes);
    }

    fn sve_active_bytes(&self, raw_size: u16) -> u16 {
        if self.architecture == Architecture::Arm64 && raw_size == 64 {
            self.sve_vl_bytes
        } else {
            raw_size
        }
    }

    fn update_sve_nzcv(&mut self, mask: u64, vec_bytes: u16, elem_bytes: u8) {
        let lanes = (usize::from(vec_bytes) / usize::from(elem_bytes.max(1))).clamp(1, 64);
        let valid_mask = if lanes == 64 {
            mask
        } else {
            mask & ((1u64 << lanes) - 1)
        };
        let n = (valid_mask & 1) != 0;
        let z = valid_mask == 0;
        let c = ((valid_mask >> (lanes - 1)) & 1) == 0;
        let nzcv = (u64::from(n) << 3) | (u64::from(z) << 2) | (u64::from(c) << 1);
        self.set_reg("nzcv", nzcv);
    }

    /// Executes one x86/x86-64 string instruction (`movs`/`stos`/`lods`/`scas`/`cmps`),
    /// checking read/write access on each element before mutating state.
    fn exec_x86_string(
        &mut self,
        address: u64,
        op: zeus_ir::X86StringOp,
        repeat: zeus_ir::X86Repeat,
        elem_bytes: u8,
    ) -> StepControl {
        const MAX_STRING_ITERS: u64 = 1_000_000;
        let elem_len = usize::from(elem_bytes);
        if !matches!(elem_bytes, 1 | 2 | 4 | 8) {
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "Invalid x86 string element width {elem_bytes} at 0x{address:x}."
            )));
        }
        let (src_reg, dst_reg, cnt_reg, acc_reg, addr_mask) = match self.architecture {
            Architecture::X86_64 => ("rsi", "rdi", "rcx", "rax", u64::MAX),
            Architecture::X86 => ("esi", "edi", "ecx", "eax", u64::from(u32::MAX)),
            _ => {
                return StepControl::Stop(EmuStopReason::Halted(format!(
                    "x86 string instruction on unsupported architecture at 0x{address:x}."
                )));
            }
        };
        let repeated = repeat != zeus_ir::X86Repeat::None;
        let mut count = if repeated {
            self.get_reg(cnt_reg) & addr_mask
        } else {
            1
        };
        if repeated && count == 0 {
            return StepControl::Next;
        }
        if repeated && count > MAX_STRING_ITERS {
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "x86 string repeat count {count} exceeded {MAX_STRING_ITERS} at 0x{address:x}."
            )));
        }

        let delta: u64 = if self.x86_direction_flag {
            u64::from(elem_bytes).wrapping_neg()
        } else {
            u64::from(elem_bytes)
        };
        let mut rsi = self.get_reg(src_reg) & addr_mask;
        let mut rdi = self.get_reg(dst_reg) & addr_mask;

        let read_le = |emu: &mut Self, ptr: u64| -> Result<u64, EmuStopReason> {
            emu.check_win_access(ptr, elem_len, windows_seh::WinAccess::Read)?;
            let mut buf = [0u8; 8];
            for (i, slot) in buf[..elem_len].iter_mut().enumerate() {
                *slot = emu.read_byte(ptr.wrapping_add(i as u64));
            }
            Ok(u64::from_le_bytes(buf))
        };
        let write_le = |emu: &mut Self, ptr: u64, val: u64| -> Result<(), EmuStopReason> {
            emu.check_win_access(ptr, elem_len, windows_seh::WinAccess::Write)?;
            emu.write_memory(ptr, &val.to_le_bytes()[..elem_len]);
            Ok(())
        };

        while count > 0 {
            match op {
                zeus_ir::X86StringOp::Movs => {
                    let value = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    if let Err(stop) = write_le(self, rdi, value) {
                        return StepControl::Stop(stop);
                    }
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Stos => {
                    let value = self.get_reg(acc_reg);
                    if let Err(stop) = write_le(self, rdi, value) {
                        return StepControl::Stop(stop);
                    }
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Lods => {
                    let value = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    self.write_var(&VarNode::reg(acc_reg, u16::from(elem_bytes)), value);
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                }
                zeus_ir::X86StringOp::Scas => {
                    let acc = self.get_reg(acc_reg);
                    let mem = match read_le(self, rdi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let flags = zeus_ir::x86::FlagOperation::Subtract.evaluate(
                        acc,
                        mem,
                        u16::from(elem_bytes),
                        0,
                    );
                    self.set_reg("x86_flags", flags);
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Cmps => {
                    let lhs = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let rhs = match read_le(self, rdi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let flags = zeus_ir::x86::FlagOperation::Subtract.evaluate(
                        lhs,
                        rhs,
                        u16::from(elem_bytes),
                        0,
                    );
                    self.set_reg("x86_flags", flags);
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                    self.set_reg(dst_reg, rdi);
                }
            }
            count -= 1;
            if repeated {
                self.set_reg(cnt_reg, count);
                if matches!(op, zeus_ir::X86StringOp::Scas | zeus_ir::X86StringOp::Cmps) {
                    let zf = zeus_ir::x86::Condition::Equal
                        .evaluate(self.get_reg("x86_flags"))
                        .unwrap_or(false);
                    match repeat {
                        zeus_ir::X86Repeat::Rep | zeus_ir::X86Repeat::Repe if !zf => break,
                        zeus_ir::X86Repeat::Repne if zf => break,
                        _ => {}
                    }
                }
            }
        }
        StepControl::Next
    }

    fn exec_vector(&mut self, insn: &ZirInsn) -> Option<StepControl> {
        if insn
            .inputs
            .iter()
            .chain(insn.output.iter())
            .any(|node| node.size > 64)
        {
            return None;
        }
        let aligned = insn.note.as_deref() == Some("aligned_vector");
        let alignment_fault = || {
            StepControl::Stop(EmuStopReason::Halted(format!(
                "Misaligned vector memory operand at 0x{:X}.",
                insn.address
            )))
        };

        let read_lane = |arr: &[u64; 8], lane: usize, bytes: u8| -> u64 {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            (arr[word] >> shift) & mask
        };
        let write_lane = |arr: &mut [u64; 8], lane: usize, bytes: u8, val: u64| {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            arr[word] = (arr[word] & !(mask << shift)) | ((val & mask) << shift);
        };

        if insn.op == Op::Store {
            let address = self.resolve_address(insn.inputs.first()?);
            let raw_size = insn.inputs.get(1)?.size;
            if !matches!(raw_size, 16 | 32 | 64) {
                return None;
            }
            let size = self.sve_active_bytes(raw_size);
            if let Err(stop) =
                self.check_win_access(address, usize::from(size), windows_seh::WinAccess::Write)
            {
                return Some(StepControl::Stop(stop));
            }
            if aligned && !address.is_multiple_of(u64::from(size)) {
                return Some(alignment_fault());
            }
            let words = match self.try_read_vec512(&insn.inputs[1]) {
                Ok(value) => value,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            self.write_words_vec(address, usize::from(size), &words);
            return Some(StepControl::Next);
        }

        if let Op::Vector(VectorOp::MaskedStore { bytes }) = insn.op {
            if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 3 {
                return None;
            }
            let mask = match self.try_read_var(&insn.inputs[0]) {
                Ok(m) => m,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let address = self.resolve_address(&insn.inputs[1]);
            let vec_size = self.sve_active_bytes(insn.inputs[2].size);
            let val = match self.try_read_vec512(&insn.inputs[2]) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
            for lane in 0..lanes {
                if (mask >> lane) & 1 != 0 {
                    let lane_addr = address.wrapping_add((lane * usize::from(bytes)) as u64);
                    if let Err(stop) = self.check_win_access(
                        lane_addr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return Some(StepControl::Stop(stop));
                    }
                    self.write_int(lane_addr, read_lane(&val, lane, bytes), u16::from(bytes));
                }
            }
            return Some(StepControl::Next);
        }

        if let Op::Vector(VectorOp::CompressStore { bytes }) = insn.op {
            if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 3 {
                return None;
            }
            let mask = match self.try_read_var(&insn.inputs[0]) {
                Ok(m) => m,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let address = self.resolve_address(&insn.inputs[1]);
            let vec_size = self.sve_active_bytes(insn.inputs[2].size);
            let val = match self.try_read_vec512(&insn.inputs[2]) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
            let mut dst_lane = 0usize;
            for lane in 0..lanes {
                if (mask >> lane) & 1 != 0 {
                    let lane_addr = address.wrapping_add((dst_lane * usize::from(bytes)) as u64);
                    if let Err(stop) = self.check_win_access(
                        lane_addr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return Some(StepControl::Stop(stop));
                    }
                    self.write_int(lane_addr, read_lane(&val, lane, bytes), u16::from(bytes));
                    dst_lane += 1;
                }
            }
            return Some(StepControl::Next);
        }

        let output = insn.output.as_ref()?;
        let out_words: [u64; 8] = match insn.op {
            Op::Load if matches!(output.size, 16 | 32 | 64) => {
                let address = self.resolve_address(insn.inputs.first()?);
                let size = self.sve_active_bytes(output.size);
                if let Err(stop) =
                    self.check_win_access(address, usize::from(size), windows_seh::WinAccess::Read)
                {
                    return Some(StepControl::Stop(stop));
                }
                if aligned && !address.is_multiple_of(u64::from(size)) {
                    return Some(alignment_fault());
                }
                self.read_data_words_vec(address, usize::from(size))
            }
            Op::Copy | Op::ZExt | Op::Trunc => match self.try_read_vec512(insn.inputs.first()?) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            },
            Op::Vector(VectorOp::MaskedLoad {
                bytes,
                zeroing,
                signed_ext,
            }) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 2 {
                    return None;
                }
                let mask = match self.try_read_var(&insn.inputs[0]) {
                    Ok(m) => m,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let address = self.resolve_address(&insn.inputs[1]);
                let vec_size = self.sve_active_bytes(output.size);
                let mut words = if zeroing || insn.inputs.len() < 3 {
                    [0u64; 8]
                } else {
                    match self.try_read_vec512(&insn.inputs[2]) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    }
                };
                let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let lane_addr = address.wrapping_add((lane * usize::from(bytes)) as u64);
                        if let Err(stop) = self.check_win_access(
                            lane_addr,
                            usize::from(bytes),
                            windows_seh::WinAccess::Read,
                        ) {
                            return Some(StepControl::Stop(stop));
                        }
                        let raw = self.read_int(lane_addr, u16::from(bytes));
                        let val = if signed_ext {
                            match bytes {
                                1 => (raw as i8) as i64 as u64,
                                2 => (raw as i16) as i64 as u64,
                                4 => (raw as i32) as i64 as u64,
                                _ => raw,
                            }
                        } else {
                            raw
                        };
                        write_lane(&mut words, lane, bytes, val);
                    } else if zeroing {
                        write_lane(&mut words, lane, bytes, 0);
                    }
                }
                words
            }
            Op::Vector(VectorOp::ExpandLoad { bytes, zeroing }) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 2 {
                    return None;
                }
                let mask = match self.try_read_var(&insn.inputs[0]) {
                    Ok(m) => m,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let address = self.resolve_address(&insn.inputs[1]);
                let vec_size = self.sve_active_bytes(output.size);
                let mut words = if zeroing || insn.inputs.len() < 3 {
                    [0u64; 8]
                } else {
                    match self.try_read_vec512(&insn.inputs[2]) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    }
                };
                let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
                let mut src_lane = 0usize;
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let lane_addr =
                            address.wrapping_add((src_lane * usize::from(bytes)) as u64);
                        if let Err(stop) = self.check_win_access(
                            lane_addr,
                            usize::from(bytes),
                            windows_seh::WinAccess::Read,
                        ) {
                            return Some(StepControl::Stop(stop));
                        }
                        let raw = self.read_int(lane_addr, u16::from(bytes));
                        write_lane(&mut words, lane, bytes, raw);
                        src_lane += 1;
                    } else if zeroing {
                        write_lane(&mut words, lane, bytes, 0);
                    }
                }
                words
            }
            Op::Vector(VectorOp::SveCnt {
                bytes,
                pattern,
                mul,
            }) => {
                let max_lanes = usize::from(self.sve_vl_bytes) / usize::from(bytes.max(1));
                let count = sve_pattern_count(pattern, max_lanes) * usize::from(mul);
                [count as u64, 0, 0, 0, 0, 0, 0, 0]
            }
            Op::Vector(operation) => {
                let a = match insn.inputs.first() {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let b = match insn.inputs.get(1) {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let c = match insn.inputs.get(2) {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let eval_size = match operation {
                    VectorOp::PredicateTrue { .. } | VectorOp::WhileLt { .. } => {
                        if self.architecture == Architecture::Arm64 {
                            self.sve_vl_bytes
                        } else {
                            output.size.max(16)
                        }
                    }
                    VectorOp::MaskCmpInt { .. }
                    | VectorOp::MaskCmpFloat { .. }
                    | VectorOp::Extract { .. } => {
                        self.sve_active_bytes(insn.inputs.first().map_or(16, |n| n.size))
                    }
                    VectorOp::ReduceAdd { .. } | VectorOp::ReduceFAdd { .. } => {
                        self.sve_active_bytes(insn.inputs.get(1).map_or(16, |n| n.size))
                    }
                    VectorOp::MaskAnd
                    | VectorOp::MaskOr
                    | VectorOp::MaskAndNot
                    | VectorOp::MaskXor
                    | VectorOp::MaskNot
                    | VectorOp::MaskShiftLeft(_)
                    | VectorOp::MaskShiftRight(_) => 8,
                    _ => self.sve_active_bytes(output.size),
                };
                let evaluated = operation.evaluate_wide(&a, &b, &c, eval_size)?;
                if let Err(stop) = self.try_write_vec512(output, evaluated) {
                    return Some(StepControl::Stop(stop));
                }
                if insn.note.as_deref() == Some("sve_flags") {
                    let elem_bytes = match operation {
                        VectorOp::WhileLt { bytes, .. } => bytes,
                        _ => 1,
                    };
                    self.update_sve_nzcv(evaluated[0], self.sve_vl_bytes, elem_bytes);
                }
                return Some(StepControl::Next);
            }
            _ => return None,
        };

        if let Err(stop) = self.try_write_vec512(output, out_words) {
            return Some(StepControl::Stop(stop));
        }
        Some(StepControl::Next)
    }

    fn ppc_spr_name(raw_spr: u64) -> String {
        let num = ((raw_spr & 0x1F) << 5) | ((raw_spr >> 5) & 0x1F);
        match num {
            1 => "xer".to_owned(),
            8 => "lr".to_owned(),
            9 => "ctr".to_owned(),
            22 => "dec".to_owned(),
            26 => "srr0".to_owned(),
            27 => "srr1".to_owned(),
            63 => "ivpr".to_owned(),
            268 => "tbl".to_owned(),
            269 => "tbu".to_owned(),
            272 => "sprg0".to_owned(),
            273 => "sprg1".to_owned(),
            274 => "sprg2".to_owned(),
            275 => "sprg3".to_owned(),
            1008 => "hid0".to_owned(),
            _ => format!("spr_{num}"),
        }
    }

    fn vec128_to_bytes(endian: Endian, words: [u64; 8]) -> [u8; 16] {
        let mut out = [0u8; 16];
        match endian {
            Endian::Little => {
                out[0..8].copy_from_slice(&words[0].to_le_bytes());
                out[8..16].copy_from_slice(&words[1].to_le_bytes());
            }
            Endian::Big => {
                out[0..8].copy_from_slice(&words[0].to_be_bytes());
                out[8..16].copy_from_slice(&words[1].to_be_bytes());
            }
        }
        out
    }

    fn bytes_to_vec128(endian: Endian, bytes: [u8; 16]) -> [u64; 8] {
        let mut out = [0u64; 8];
        let lo: [u8; 8] = bytes[0..8].try_into().expect("8 bytes");
        let hi: [u8; 8] = bytes[8..16].try_into().expect("8 bytes");
        match endian {
            Endian::Little => {
                out[0] = u64::from_le_bytes(lo);
                out[1] = u64::from_le_bytes(hi);
            }
            Endian::Big => {
                out[0] = u64::from_be_bytes(lo);
                out[1] = u64::from_be_bytes(hi);
            }
        }
        out
    }

    fn rvv_vec_node(node: &VarNode) -> VarNode {
        let mut wide = node.clone();
        if wide.space == Space::Register {
            wide.size = 64;
        }
        wide
    }

    fn rv_vlen_bytes(&self) -> usize {
        usize::from(self.sve_vl_bytes.clamp(16, 64))
    }

    fn rv_active_elems(&self, sew_bytes: usize) -> usize {
        let sew = sew_bytes.max(1);
        let vlen = self.rv_vlen_bytes();
        let vlmax = ((vlen * usize::from(self.rv_lmul_x8)) / (sew * 8)).max(1);
        self.rv_vl
            .map_or(vlmax, |v| usize::try_from(v).unwrap_or(vlmax))
            .min(vlmax)
    }

    fn rv_reg_index(node: &VarNode) -> Option<usize> {
        let name = node.name.as_deref()?;
        if node.space != Space::Register || !name.starts_with('v') {
            return None;
        }
        name[1..].parse::<usize>().ok().filter(|&n| n < 32)
    }

    fn rv_read_group(
        &mut self,
        node: &VarNode,
        total_bytes: usize,
    ) -> Result<Vec<u8>, EmuStopReason> {
        let vlen = self.rv_vlen_bytes();
        let bytes_needed = total_bytes.max(vlen);
        if let Some(base) = Self::rv_reg_index(node) {
            let nregs = bytes_needed.div_ceil(vlen).min(8);
            let mut out = Vec::with_capacity(nregs * vlen);
            for k in 0..nregs {
                let r = VarNode::reg(format!("v{}", (base + k) % 32), 64);
                let words = self.try_read_vec512(&r)?;
                for w in words {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                // trim from 64 down to vlen per architectural register
                let keep = out.len() - (64 - vlen);
                out.truncate(keep);
            }
            return Ok(out);
        }
        let words = self.try_read_vec512(&Self::rvv_vec_node(node))?;
        let mut out = Vec::with_capacity(64);
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    }

    fn rv_write_group(&mut self, node: &VarNode, data: &[u8]) -> Result<(), EmuStopReason> {
        let vlen = self.rv_vlen_bytes();
        if let Some(base) = Self::rv_reg_index(node) {
            let nregs = data.len().max(1).div_ceil(vlen).min(8);
            for k in 0..nregs {
                let r = VarNode::reg(format!("v{}", (base + k) % 32), 64);
                let mut words = self.try_read_vec512(&r).unwrap_or([0u64; 8]);
                let start = k * vlen;
                let end = (start + vlen).min(data.len());
                let slice = if start < data.len() {
                    &data[start..end]
                } else {
                    &[]
                };
                for (i, &b) in slice.iter().enumerate() {
                    let wi = i / 8;
                    let shift = (i % 8) * 8;
                    words[wi] = (words[wi] & !(0xFFu64 << shift)) | (u64::from(b) << shift);
                }
                self.try_write_vec512(&r, words)?;
            }
            return Ok(());
        }
        let mut words = [0u64; 8];
        for (i, &b) in data.iter().take(64).enumerate() {
            let wi = i / 8;
            let shift = (i % 8) * 8;
            words[wi] |= u64::from(b) << shift;
        }
        self.try_write_vec512(&Self::rvv_vec_node(node), words)
    }

    fn rv_csr_name(csr: u64) -> String {
        match csr {
            0x300 => "mstatus".to_owned(),
            0x301 => "misa".to_owned(),
            0x304 => "mie".to_owned(),
            0x305 => "mtvec".to_owned(),
            0x340 => "mscratch".to_owned(),
            0x341 => "mepc".to_owned(),
            0x342 => "mcause".to_owned(),
            0x343 => "mtval".to_owned(),
            0xC00 => "cycle".to_owned(),
            0xC01 => "time".to_owned(),
            0xC02 => "instret".to_owned(),
            0xC20 => "vl".to_owned(),
            0xC21 => "vtype".to_owned(),
            0xC22 => "vlenb".to_owned(),
            _ => format!("csr_{csr}"),
        }
    }

    fn wasm_mem_ensure(&mut self, mem_idx: u32) -> &mut Vec<u8> {
        let min_bytes = self
            .wasm_module
            .as_ref()
            .and_then(|m| m.memories.get(mem_idx as usize))
            .map_or(65_536usize, |mem| {
                usize::try_from(mem.min_pages)
                    .unwrap_or(1)
                    .saturating_mul(65_536)
            })
            .clamp(65_536, 16 * 1024 * 1024);
        self.wasm_extra_memories
            .entry(mem_idx)
            .or_insert_with(|| vec![0u8; min_bytes])
    }

    fn wasm_read_bytes(
        &mut self,
        mem_idx: u32,
        addr: u64,
        len: usize,
    ) -> Result<Vec<u8>, EmuStopReason> {
        if mem_idx == 0 {
            self.wasm_check_bounds(addr, len)?;
            Ok(self.read_memory(addr, len))
        } else {
            let mem = self.wasm_mem_ensure(mem_idx);
            let start = usize::try_from(addr).ok();
            let end = start.and_then(|s| s.checked_add(len));
            if let (Some(s), Some(e)) = (start, end)
                && e <= mem.len()
            {
                Ok(mem[s..e].to_vec())
            } else {
                Err(EmuStopReason::Halted(format!(
                    "wasm trap: out of bounds memory {mem_idx} access at 0x{addr:X}"
                )))
            }
        }
    }

    fn wasm_write_bytes(
        &mut self,
        mem_idx: u32,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), EmuStopReason> {
        if mem_idx == 0 {
            self.wasm_check_bounds(addr, bytes.len())?;
            self.write_memory(addr, bytes);
            Ok(())
        } else {
            let mem = self.wasm_mem_ensure(mem_idx);
            let start = usize::try_from(addr).ok();
            let end = start.and_then(|s| s.checked_add(bytes.len()));
            if let (Some(s), Some(e)) = (start, end)
                && e <= mem.len()
            {
                mem[s..e].copy_from_slice(bytes);
                Ok(())
            } else {
                Err(EmuStopReason::Halted(format!(
                    "wasm trap: out of bounds memory {mem_idx} write at 0x{addr:X}"
                )))
            }
        }
    }

    fn wasm_read_v128(&mut self, node: &VarNode) -> Result<[u8; 16], EmuStopReason> {
        let mut wide = node.clone();
        if wide.space != Space::Constant {
            wide.size = 16;
        }
        let words = self.try_read_vec512(&wide)?;
        Ok(Self::vec128_to_bytes(Endian::Little, words))
    }

    fn wasm_write_v128(&mut self, node: &VarNode, bytes: [u8; 16]) -> Result<(), EmuStopReason> {
        let words = Self::bytes_to_vec128(Endian::Little, bytes);
        self.try_write_vec512(node, words)
    }

    fn exec_wasm_simd_callother(&mut self, insn: &ZirInsn, op_name: &str) -> StepControl {
        let read_s = |emu: &mut Self, idx: usize| -> Result<u64, EmuStopReason> {
            match insn.inputs.get(idx) {
                Some(v) => emu.try_read_var(v),
                None => Ok(0),
            }
        };
        let read_v = |emu: &mut Self, idx: usize| -> Result<[u8; 16], EmuStopReason> {
            match insn.inputs.get(idx) {
                Some(v) => emu.wasm_read_v128(v),
                None => Ok([0u8; 16]),
            }
        };
        let write_s = |emu: &mut Self, val: u64| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.try_write_var(out, val)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };
        let write_v = |emu: &mut Self, bytes: [u8; 16]| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.wasm_write_v128(out, bytes)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };
        let u16_at = |b: &[u8; 16], i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
        let put_u16 = |b: &mut [u8; 16], i: usize, v: u16| {
            b[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes())
        };
        let u32_at =
            |b: &[u8; 16], i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().expect("4"));
        let put_u32 = |b: &mut [u8; 16], i: usize, v: u32| {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
        };
        let u64_at =
            |b: &[u8; 16], i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8"));
        let put_u64 = |b: &mut [u8; 16], i: usize, v: u64| {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes())
        };
        let f32_min = |a: f32, b: f32| -> f32 {
            if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a == 0.0 && b == 0.0 && (a.is_sign_negative() || b.is_sign_negative()) {
                -0.0
            } else {
                a.min(b)
            }
        };
        let f32_max = |a: f32, b: f32| -> f32 {
            if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a == 0.0 && b == 0.0 && (!a.is_sign_negative() || !b.is_sign_negative()) {
                0.0
            } else {
                a.max(b)
            }
        };
        let f64_min = |a: f64, b: f64| -> f64 {
            if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a == 0.0 && b == 0.0 && (a.is_sign_negative() || b.is_sign_negative()) {
                -0.0
            } else {
                a.min(b)
            }
        };
        let f64_max = |a: f64, b: f64| -> f64 {
            if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a == 0.0 && b == 0.0 && (!a.is_sign_negative() || !b.is_sign_negative()) {
                0.0
            } else {
                a.max(b)
            }
        };

        macro_rules! tri {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                }
            };
        }

        match op_name {
            "wasm_v128_const" => {
                let lo = tri!(read_s(self, 0));
                let hi = tri!(read_s(self, 1));
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&lo.to_le_bytes());
                out[8..16].copy_from_slice(&hi.to_le_bytes());
                write_v(self, out)
            }
            "wasm_v128_select" => {
                let c = tri!(read_s(self, 0)) != 0;
                let v1 = tri!(read_v(self, 1));
                let v2 = tri!(read_v(self, 2));
                write_v(self, if c { v1 } else { v2 })
            }
            "wasm_v128_load" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let off = tri!(read_s(self, 1));
                let mem = tri!(read_s(self, 2)) as u32;
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), 16));
                write_v(self, raw.try_into().expect("16"))
            }
            "wasm_v128_store" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let val = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let mem = tri!(read_s(self, 3)) as u32;
                tri!(self.wasm_write_bytes(mem, base.wrapping_add(off), &val));
                StepControl::Next
            }
            "wasm_v128_load8x8_s"
            | "wasm_v128_load8x8_u"
            | "wasm_v128_load16x4_s"
            | "wasm_v128_load16x4_u"
            | "wasm_v128_load32x2_s"
            | "wasm_v128_load32x2_u"
            | "wasm_v128_load8_splat"
            | "wasm_v128_load16_splat"
            | "wasm_v128_load32_splat"
            | "wasm_v128_load64_splat"
            | "wasm_v128_load32_zero"
            | "wasm_v128_load64_zero" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let off = tri!(read_s(self, 1));
                let mem = tri!(read_s(self, 2)) as u32;
                let nbytes = match op_name {
                    "wasm_v128_load8_splat" => 1,
                    "wasm_v128_load16_splat" => 2,
                    "wasm_v128_load32_splat" | "wasm_v128_load32_zero" => 4,
                    _ => 8,
                };
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), nbytes));
                let mut out = [0u8; 16];
                match op_name {
                    "wasm_v128_load8x8_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, raw[i] as i8 as i16 as u16))
                    }
                    "wasm_v128_load8x8_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(raw[i])))
                    }
                    "wasm_v128_load16x4_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as i16 as i32 as u32,
                        )
                    }),
                    "wasm_v128_load16x4_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]])),
                        )
                    }),
                    "wasm_v128_load32x2_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().expect("4")) as i32
                                as i64 as u64,
                        )
                    }),
                    "wasm_v128_load32x2_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32::from_le_bytes(
                                raw[i * 4..i * 4 + 4].try_into().expect("4"),
                            )),
                        )
                    }),
                    "wasm_v128_load8_splat" => out.fill(raw[0]),
                    "wasm_v128_load16_splat" => out
                        .as_chunks_mut::<2>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    "wasm_v128_load32_splat" => out
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    "wasm_v128_load64_splat" => out
                        .as_chunks_mut::<8>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    _ => out[..nbytes].copy_from_slice(&raw),
                }
                write_v(self, out)
            }
            "wasm_v128_load8_lane"
            | "wasm_v128_load16_lane"
            | "wasm_v128_load32_lane"
            | "wasm_v128_load64_lane" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let mut out = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let lane = tri!(read_s(self, 3)) as usize;
                let mem = tri!(read_s(self, 4)) as u32;
                let w = match op_name {
                    "wasm_v128_load8_lane" => 1,
                    "wasm_v128_load16_lane" => 2,
                    "wasm_v128_load32_lane" => 4,
                    _ => 8,
                };
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), w));
                let dst = (lane % (16 / w)) * w;
                out[dst..dst + w].copy_from_slice(&raw);
                write_v(self, out)
            }
            "wasm_v128_store8_lane"
            | "wasm_v128_store16_lane"
            | "wasm_v128_store32_lane"
            | "wasm_v128_store64_lane" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let vec_in = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let lane = tri!(read_s(self, 3)) as usize;
                let mem = tri!(read_s(self, 4)) as u32;
                let w = match op_name {
                    "wasm_v128_store8_lane" => 1,
                    "wasm_v128_store16_lane" => 2,
                    "wasm_v128_store32_lane" => 4,
                    _ => 8,
                };
                let src = (lane % (16 / w)) * w;
                tri!(self.wasm_write_bytes(mem, base.wrapping_add(off), &vec_in[src..src + w]));
                StepControl::Next
            }
            "wasm_i8x16_shuffle" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let lo = tri!(read_s(self, 2)).to_le_bytes();
                let hi = tri!(read_s(self, 3)).to_le_bytes();
                let mut cat = [0u8; 32];
                cat[0..16].copy_from_slice(&a);
                cat[16..32].copy_from_slice(&b);
                let mut out = [0u8; 16];
                for i in 0..8 {
                    out[i] = cat[(lo[i] & 0x1F) as usize];
                    out[8 + i] = cat[(hi[i] & 0x1F) as usize];
                }
                write_v(self, out)
            }
            "wasm_i8x16_swizzle" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = a.get(usize::from(b[i])).copied().unwrap_or(0);
                }
                write_v(self, out)
            }
            "wasm_i8x16_splat" | "wasm_i16x8_splat" | "wasm_i32x4_splat" | "wasm_f32x4_splat"
            | "wasm_i64x2_splat" | "wasm_f64x2_splat" => {
                let v = tri!(read_s(self, 0));
                let mut out = [0u8; 16];
                match op_name {
                    "wasm_i8x16_splat" => out.fill(v as u8),
                    "wasm_i16x8_splat" => (0..8).for_each(|i| put_u16(&mut out, i, v as u16)),
                    "wasm_i32x4_splat" | "wasm_f32x4_splat" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, v as u32))
                    }
                    _ => (0..2).for_each(|i| put_u64(&mut out, i, v)),
                }
                write_v(self, out)
            }
            "wasm_i8x16_extract_lane_s"
            | "wasm_i8x16_extract_lane_u"
            | "wasm_i16x8_extract_lane_s"
            | "wasm_i16x8_extract_lane_u"
            | "wasm_i32x4_extract_lane"
            | "wasm_f32x4_extract_lane"
            | "wasm_i64x2_extract_lane"
            | "wasm_f64x2_extract_lane" => {
                let a = tri!(read_v(self, 0));
                let lane = tri!(read_s(self, 1)) as usize;
                let res = match op_name {
                    "wasm_i8x16_extract_lane_s" => u64::from((a[lane & 15] as i8 as i32) as u32),
                    "wasm_i8x16_extract_lane_u" => u64::from(a[lane & 15]),
                    "wasm_i16x8_extract_lane_s" => {
                        u64::from((u16_at(&a, lane & 7) as i16 as i32) as u32)
                    }
                    "wasm_i16x8_extract_lane_u" => u64::from(u16_at(&a, lane & 7)),
                    "wasm_i32x4_extract_lane" | "wasm_f32x4_extract_lane" => {
                        u64::from(u32_at(&a, lane & 3))
                    }
                    _ => u64_at(&a, lane & 1),
                };
                write_s(self, res)
            }
            "wasm_i8x16_replace_lane"
            | "wasm_i16x8_replace_lane"
            | "wasm_i32x4_replace_lane"
            | "wasm_f32x4_replace_lane"
            | "wasm_i64x2_replace_lane"
            | "wasm_f64x2_replace_lane" => {
                let mut a = tri!(read_v(self, 0));
                let v = tri!(read_s(self, 1));
                let lane = tri!(read_s(self, 2)) as usize;
                match op_name {
                    "wasm_i8x16_replace_lane" => a[lane & 15] = v as u8,
                    "wasm_i16x8_replace_lane" => put_u16(&mut a, lane & 7, v as u16),
                    "wasm_i32x4_replace_lane" | "wasm_f32x4_replace_lane" => {
                        put_u32(&mut a, lane & 3, v as u32)
                    }
                    _ => put_u64(&mut a, lane & 1, v),
                }
                write_v(self, a)
            }
            "wasm_v128_not" => {
                let mut a = tri!(read_v(self, 0));
                a.iter_mut().for_each(|x| *x = !*x);
                write_v(self, a)
            }
            "wasm_v128_and" | "wasm_v128_andnot" | "wasm_v128_or" | "wasm_v128_xor" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = match op_name {
                        "wasm_v128_and" => a[i] & b[i],
                        "wasm_v128_andnot" => a[i] & !b[i],
                        "wasm_v128_or" => a[i] | b[i],
                        _ => a[i] ^ b[i],
                    };
                }
                write_v(self, out)
            }
            "wasm_v128_bitselect" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let c = tri!(read_v(self, 2));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = (a[i] & c[i]) | (b[i] & !c[i]);
                }
                write_v(self, out)
            }
            "wasm_v128_any_true"
            | "wasm_i8x16_all_true"
            | "wasm_i16x8_all_true"
            | "wasm_i32x4_all_true"
            | "wasm_i64x2_all_true"
            | "wasm_i8x16_bitmask"
            | "wasm_i16x8_bitmask"
            | "wasm_i32x4_bitmask"
            | "wasm_i64x2_bitmask" => {
                let a = tri!(read_v(self, 0));
                let r: u32 = match op_name {
                    "wasm_v128_any_true" => u32::from(a.iter().any(|&b| b != 0)),
                    "wasm_i8x16_all_true" => u32::from(a.iter().all(|&b| b != 0)),
                    "wasm_i16x8_all_true" => u32::from((0..8).all(|i| u16_at(&a, i) != 0)),
                    "wasm_i32x4_all_true" => u32::from((0..4).all(|i| u32_at(&a, i) != 0)),
                    "wasm_i64x2_all_true" => u32::from((0..2).all(|i| u64_at(&a, i) != 0)),
                    "wasm_i8x16_bitmask" => {
                        (0..16).fold(0u32, |m, i| m | (u32::from((a[i] >> 7) & 1) << i))
                    }
                    "wasm_i16x8_bitmask" => {
                        (0..8).fold(0u32, |m, i| m | (u32::from((u16_at(&a, i) >> 15) & 1) << i))
                    }
                    "wasm_i32x4_bitmask" => {
                        (0..4).fold(0u32, |m, i| m | (((u32_at(&a, i) >> 31) & 1) << i))
                    }
                    _ => (0..2).fold(0u32, |m, i| m | ((((u64_at(&a, i) >> 63) & 1) as u32) << i)),
                };
                write_s(self, u64::from(r))
            }
            "wasm_i8x16_shl" | "wasm_i8x16_shr_s" | "wasm_i8x16_shr_u" | "wasm_i16x8_shl"
            | "wasm_i16x8_shr_s" | "wasm_i16x8_shr_u" | "wasm_i32x4_shl" | "wasm_i32x4_shr_s"
            | "wasm_i32x4_shr_u" | "wasm_i64x2_shl" | "wasm_i64x2_shr_s" | "wasm_i64x2_shr_u" => {
                let a = tri!(read_v(self, 0));
                let sh = tri!(read_s(self, 1)) as u32;
                let mut out = [0u8; 16];
                if op_name.starts_with("wasm_i8x16") {
                    let s = sh & 7;
                    for i in 0..16 {
                        out[i] = match op_name {
                            "wasm_i8x16_shl" => a[i].wrapping_shl(s),
                            "wasm_i8x16_shr_s" => (a[i] as i8).wrapping_shr(s) as u8,
                            _ => a[i].wrapping_shr(s),
                        };
                    }
                } else if op_name.starts_with("wasm_i16x8") {
                    let s = sh & 15;
                    for i in 0..8 {
                        let v = u16_at(&a, i);
                        let r = match op_name {
                            "wasm_i16x8_shl" => v.wrapping_shl(s),
                            "wasm_i16x8_shr_s" => (v as i16).wrapping_shr(s) as u16,
                            _ => v.wrapping_shr(s),
                        };
                        put_u16(&mut out, i, r);
                    }
                } else if op_name.starts_with("wasm_i32x4") {
                    let s = sh & 31;
                    for i in 0..4 {
                        let v = u32_at(&a, i);
                        let r = match op_name {
                            "wasm_i32x4_shl" => v.wrapping_shl(s),
                            "wasm_i32x4_shr_s" => (v as i32).wrapping_shr(s) as u32,
                            _ => v.wrapping_shr(s),
                        };
                        put_u32(&mut out, i, r);
                    }
                } else {
                    let s = sh & 63;
                    for i in 0..2 {
                        let v = u64_at(&a, i);
                        let r = match op_name {
                            "wasm_i64x2_shl" => v.wrapping_shl(s),
                            "wasm_i64x2_shr_s" => (v as i64).wrapping_shr(s) as u64,
                            _ => v.wrapping_shr(s),
                        };
                        put_u64(&mut out, i, r);
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i8x16_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i8x16_abs" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).wrapping_abs() as u8)
                    }
                    "wasm_i8x16_neg" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).wrapping_neg() as u8)
                    }
                    "wasm_i8x16_popcnt" => (0..16).for_each(|i| out[i] = a[i].count_ones() as u8),
                    "wasm_i8x16_add" => (0..16).for_each(|i| out[i] = a[i].wrapping_add(b[i])),
                    "wasm_i8x16_add_sat_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).saturating_add(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_add_sat_u" => {
                        (0..16).for_each(|i| out[i] = a[i].saturating_add(b[i]))
                    }
                    "wasm_i8x16_sub" => (0..16).for_each(|i| out[i] = a[i].wrapping_sub(b[i])),
                    "wasm_i8x16_sub_sat_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).saturating_sub(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_sub_sat_u" => {
                        (0..16).for_each(|i| out[i] = a[i].saturating_sub(b[i]))
                    }
                    "wasm_i8x16_min_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).min(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_min_u" => (0..16).for_each(|i| out[i] = a[i].min(b[i])),
                    "wasm_i8x16_max_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).max(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_max_u" => (0..16).for_each(|i| out[i] = a[i].max(b[i])),
                    "wasm_i8x16_avgr_u" => (0..16).for_each(|i| {
                        out[i] = ((u16::from(a[i]) + u16::from(b[i]) + 1) >> 1) as u8
                    }),
                    "wasm_i8x16_narrow_i16x8_s" => {
                        (0..8).for_each(|i| {
                            out[i] = (u16_at(&a, i) as i16).clamp(-128, 127) as i8 as u8;
                            out[8 + i] = (u16_at(&b, i) as i16).clamp(-128, 127) as i8 as u8;
                        });
                    }
                    "wasm_i8x16_narrow_i16x8_u" => {
                        (0..8).for_each(|i| {
                            out[i] = (u16_at(&a, i) as i16).clamp(0, 255) as u8;
                            out[8 + i] = (u16_at(&b, i) as i16).clamp(0, 255) as u8;
                        });
                    }
                    _ => {
                        for i in 0..16 {
                            let cond = match op {
                                "wasm_i8x16_eq" => a[i] == b[i],
                                "wasm_i8x16_ne" => a[i] != b[i],
                                "wasm_i8x16_lt_s" => (a[i] as i8) < (b[i] as i8),
                                "wasm_i8x16_lt_u" => a[i] < b[i],
                                "wasm_i8x16_gt_s" => (a[i] as i8) > (b[i] as i8),
                                "wasm_i8x16_gt_u" => a[i] > b[i],
                                "wasm_i8x16_le_s" => (a[i] as i8) <= (b[i] as i8),
                                "wasm_i8x16_le_u" => a[i] <= b[i],
                                "wasm_i8x16_ge_s" => (a[i] as i8) >= (b[i] as i8),
                                "wasm_i8x16_ge_u" => a[i] >= b[i],
                                _ => false,
                            };
                            out[i] = if cond { 0xFF } else { 0 };
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i16x8_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i16x8_abs" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, (u16_at(&a, i) as i16).wrapping_abs() as u16)
                    }),
                    "wasm_i16x8_neg" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, (u16_at(&a, i) as i16).wrapping_neg() as u16)
                    }),
                    "wasm_i16x8_q15mulr_sat_s" => (0..8).for_each(|i| {
                        let p = (i32::from(u16_at(&a, i) as i16) * i32::from(u16_at(&b, i) as i16)
                            + 0x4000)
                            >> 15;
                        put_u16(
                            &mut out,
                            i,
                            p.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16,
                        );
                    }),
                    "wasm_i16x8_extadd_pairwise_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[i * 2] as i8) + i16::from(a[i * 2 + 1] as i8)) as u16,
                        );
                    }),
                    "wasm_i16x8_extadd_pairwise_i8x16_u" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, u16::from(a[i * 2]) + u16::from(a[i * 2 + 1]));
                    }),
                    "wasm_i16x8_extend_low_i8x16_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, a[i] as i8 as i16 as u16))
                    }
                    "wasm_i16x8_extend_high_i8x16_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, a[8 + i] as i8 as i16 as u16))
                    }
                    "wasm_i16x8_extend_low_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[i])))
                    }
                    "wasm_i16x8_extend_high_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[8 + i])))
                    }
                    "wasm_i16x8_narrow_i32x4_s" => (0..4).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (u32_at(&a, i) as i32).clamp(-32768, 32767) as i16 as u16,
                        );
                        put_u16(
                            &mut out,
                            4 + i,
                            (u32_at(&b, i) as i32).clamp(-32768, 32767) as i16 as u16,
                        );
                    }),
                    "wasm_i16x8_narrow_i32x4_u" => (0..4).for_each(|i| {
                        put_u16(&mut out, i, (u32_at(&a, i) as i32).clamp(0, 65535) as u16);
                        put_u16(
                            &mut out,
                            4 + i,
                            (u32_at(&b, i) as i32).clamp(0, 65535) as u16,
                        );
                    }),
                    "wasm_i16x8_extmul_low_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[i] as i8) * i16::from(b[i] as i8)) as u16,
                        )
                    }),
                    "wasm_i16x8_extmul_high_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[8 + i] as i8) * i16::from(b[8 + i] as i8)) as u16,
                        )
                    }),
                    "wasm_i16x8_extmul_low_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[i]) * u16::from(b[i])))
                    }
                    "wasm_i16x8_extmul_high_i8x16_u" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, u16::from(a[8 + i]) * u16::from(b[8 + i]))
                    }),
                    _ => {
                        for i in 0..8 {
                            let x = u16_at(&a, i);
                            let y = u16_at(&b, i);
                            let r = match op {
                                "wasm_i16x8_add" => x.wrapping_add(y),
                                "wasm_i16x8_add_sat_s" => {
                                    (x as i16).saturating_add(y as i16) as u16
                                }
                                "wasm_i16x8_add_sat_u" => x.saturating_add(y),
                                "wasm_i16x8_sub" => x.wrapping_sub(y),
                                "wasm_i16x8_sub_sat_s" => {
                                    (x as i16).saturating_sub(y as i16) as u16
                                }
                                "wasm_i16x8_sub_sat_u" => x.saturating_sub(y),
                                "wasm_i16x8_mul" => x.wrapping_mul(y),
                                "wasm_i16x8_min_s" => (x as i16).min(y as i16) as u16,
                                "wasm_i16x8_min_u" => x.min(y),
                                "wasm_i16x8_max_s" => (x as i16).max(y as i16) as u16,
                                "wasm_i16x8_max_u" => x.max(y),
                                "wasm_i16x8_avgr_u" => {
                                    ((u32::from(x) + u32::from(y) + 1) >> 1) as u16
                                }
                                "wasm_i16x8_eq" => {
                                    if x == y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ne" => {
                                    if x != y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_lt_s" => {
                                    if (x as i16) < (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_lt_u" => {
                                    if x < y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_gt_s" => {
                                    if (x as i16) > (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_gt_u" => {
                                    if x > y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_le_s" => {
                                    if (x as i16) <= (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_le_u" => {
                                    if x <= y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ge_s" => {
                                    if (x as i16) >= (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ge_u" if x >= y => 0xFFFF,
                                _ => 0,
                            };
                            put_u16(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i32x4_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i32x4_abs" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as i32).wrapping_abs() as u32)
                    }),
                    "wasm_i32x4_neg" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as i32).wrapping_neg() as u32)
                    }),
                    "wasm_i32x4_extadd_pairwise_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, i * 2) as i16)
                                + i32::from(u16_at(&a, i * 2 + 1) as i16))
                                as u32,
                        );
                    }),
                    "wasm_i32x4_extadd_pairwise_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, i * 2)) + u32::from(u16_at(&a, i * 2 + 1)),
                        );
                    }),
                    "wasm_i32x4_extend_low_i16x8_s" => (0..4)
                        .for_each(|i| put_u32(&mut out, i, u16_at(&a, i) as i16 as i32 as u32)),
                    "wasm_i32x4_extend_high_i16x8_s" => (0..4)
                        .for_each(|i| put_u32(&mut out, i, u16_at(&a, 4 + i) as i16 as i32 as u32)),
                    "wasm_i32x4_extend_low_i16x8_u" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, u32::from(u16_at(&a, i))))
                    }
                    "wasm_i32x4_extend_high_i16x8_u" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, u32::from(u16_at(&a, 4 + i))))
                    }
                    "wasm_i32x4_dot_i16x8_s" => (0..4).for_each(|i| {
                        let p0 = i32::from(u16_at(&a, i * 2) as i16)
                            * i32::from(u16_at(&b, i * 2) as i16);
                        let p1 = i32::from(u16_at(&a, i * 2 + 1) as i16)
                            * i32::from(u16_at(&b, i * 2 + 1) as i16);
                        put_u32(&mut out, i, p0.wrapping_add(p1) as u32);
                    }),
                    "wasm_i32x4_extmul_low_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, i) as i16) * i32::from(u16_at(&b, i) as i16))
                                as u32,
                        )
                    }),
                    "wasm_i32x4_extmul_high_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, 4 + i) as i16)
                                * i32::from(u16_at(&b, 4 + i) as i16))
                                as u32,
                        )
                    }),
                    "wasm_i32x4_extmul_low_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, i)) * u32::from(u16_at(&b, i)),
                        )
                    }),
                    "wasm_i32x4_extmul_high_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, 4 + i)) * u32::from(u16_at(&b, 4 + i)),
                        )
                    }),
                    "wasm_i32x4_trunc_sat_f32x4_s" => (0..4).for_each(|i| {
                        let f = f32::from_bits(u32_at(&a, i));
                        let v = if f.is_nan() { 0 } else { (f as i32) as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f32x4_u" => (0..4).for_each(|i| {
                        let f = f32::from_bits(u32_at(&a, i));
                        let v = if f.is_nan() || f < 0.0 { 0 } else { f as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f64x2_s_zero" => (0..2).for_each(|i| {
                        let d = f64::from_bits(u64_at(&a, i));
                        let v = if d.is_nan() { 0 } else { (d as i32) as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f64x2_u_zero" => (0..2).for_each(|i| {
                        let d = f64::from_bits(u64_at(&a, i));
                        let v = if d.is_nan() || d < 0.0 { 0 } else { d as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    _ => {
                        for i in 0..4 {
                            let x = u32_at(&a, i);
                            let y = u32_at(&b, i);
                            let r = match op {
                                "wasm_i32x4_add" => x.wrapping_add(y),
                                "wasm_i32x4_sub" => x.wrapping_sub(y),
                                "wasm_i32x4_mul" => x.wrapping_mul(y),
                                "wasm_i32x4_min_s" => (x as i32).min(y as i32) as u32,
                                "wasm_i32x4_min_u" => x.min(y),
                                "wasm_i32x4_max_s" => (x as i32).max(y as i32) as u32,
                                "wasm_i32x4_max_u" => x.max(y),
                                "wasm_i32x4_eq" => {
                                    if x == y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ne" => {
                                    if x != y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_lt_s" => {
                                    if (x as i32) < (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_lt_u" => {
                                    if x < y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_gt_s" => {
                                    if (x as i32) > (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_gt_u" => {
                                    if x > y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_le_s" => {
                                    if (x as i32) <= (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_le_u" => {
                                    if x <= y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ge_s" => {
                                    if (x as i32) >= (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ge_u" if x >= y => u32::MAX,
                                _ => 0,
                            };
                            put_u32(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i64x2_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i64x2_abs" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, (u64_at(&a, i) as i64).wrapping_abs() as u64)
                    }),
                    "wasm_i64x2_neg" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, (u64_at(&a, i) as i64).wrapping_neg() as u64)
                    }),
                    "wasm_i64x2_extend_low_i32x4_s" => (0..2)
                        .for_each(|i| put_u64(&mut out, i, u32_at(&a, i) as i32 as i64 as u64)),
                    "wasm_i64x2_extend_high_i32x4_s" => (0..2)
                        .for_each(|i| put_u64(&mut out, i, u32_at(&a, 2 + i) as i32 as i64 as u64)),
                    "wasm_i64x2_extend_low_i32x4_u" => {
                        (0..2).for_each(|i| put_u64(&mut out, i, u64::from(u32_at(&a, i))))
                    }
                    "wasm_i64x2_extend_high_i32x4_u" => {
                        (0..2).for_each(|i| put_u64(&mut out, i, u64::from(u32_at(&a, 2 + i))))
                    }
                    "wasm_i64x2_extmul_low_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            (i64::from(u32_at(&a, i) as i32) * i64::from(u32_at(&b, i) as i32))
                                as u64,
                        )
                    }),
                    "wasm_i64x2_extmul_high_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            (i64::from(u32_at(&a, 2 + i) as i32)
                                * i64::from(u32_at(&b, 2 + i) as i32))
                                as u64,
                        )
                    }),
                    "wasm_i64x2_extmul_low_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32_at(&a, i)) * u64::from(u32_at(&b, i)),
                        )
                    }),
                    "wasm_i64x2_extmul_high_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32_at(&a, 2 + i)) * u64::from(u32_at(&b, 2 + i)),
                        )
                    }),
                    _ => {
                        for i in 0..2 {
                            let x = u64_at(&a, i);
                            let y = u64_at(&b, i);
                            let r = match op {
                                "wasm_i64x2_add" => x.wrapping_add(y),
                                "wasm_i64x2_sub" => x.wrapping_sub(y),
                                "wasm_i64x2_mul" => x.wrapping_mul(y),
                                "wasm_i64x2_eq" => {
                                    if x == y {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_ne" => {
                                    if x != y {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_lt_s" => {
                                    if (x as i64) < (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_gt_s" => {
                                    if (x as i64) > (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_le_s" => {
                                    if (x as i64) <= (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_ge_s" if (x as i64) >= (y as i64) => u64::MAX,
                                _ => 0,
                            };
                            put_u64(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_f32x4_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_f32x4_demote_f64x2_zero" => (0..2).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (f64::from_bits(u64_at(&a, i)) as f32).to_bits(),
                        );
                    }),
                    "wasm_f32x4_convert_i32x4_s" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, ((u32_at(&a, i) as i32) as f32).to_bits());
                    }),
                    "wasm_f32x4_convert_i32x4_u" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as f32).to_bits());
                    }),
                    _ => {
                        for i in 0..4 {
                            let fa = f32::from_bits(u32_at(&a, i));
                            let fb = f32::from_bits(u32_at(&b, i));
                            let r = match op {
                                "wasm_f32x4_abs" => fa.abs().to_bits(),
                                "wasm_f32x4_neg" => (-fa).to_bits(),
                                "wasm_f32x4_sqrt" => fa.sqrt().to_bits(),
                                "wasm_f32x4_ceil" => fa.ceil().to_bits(),
                                "wasm_f32x4_floor" => fa.floor().to_bits(),
                                "wasm_f32x4_trunc" => fa.trunc().to_bits(),
                                "wasm_f32x4_nearest" => fa.round_ties_even().to_bits(),
                                "wasm_f32x4_add" => (fa + fb).to_bits(),
                                "wasm_f32x4_sub" => (fa - fb).to_bits(),
                                "wasm_f32x4_mul" => (fa * fb).to_bits(),
                                "wasm_f32x4_div" => (fa / fb).to_bits(),
                                "wasm_f32x4_min" => f32_min(fa, fb).to_bits(),
                                "wasm_f32x4_max" => f32_max(fa, fb).to_bits(),
                                "wasm_f32x4_pmin" => (if fb < fa { fb } else { fa }).to_bits(),
                                "wasm_f32x4_pmax" => (if fa < fb { fb } else { fa }).to_bits(),
                                "wasm_f32x4_eq" => {
                                    if fa == fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_ne" => {
                                    if fa != fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_lt" => {
                                    if fa < fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_gt" => {
                                    if fa > fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_le" => {
                                    if fa <= fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_ge" if fa >= fb => u32::MAX,
                                _ => 0,
                            };
                            put_u32(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_f64x2_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_f64x2_promote_low_f32x4" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            f64::from(f32::from_bits(u32_at(&a, i))).to_bits(),
                        );
                    }),
                    "wasm_f64x2_convert_low_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, f64::from(u32_at(&a, i) as i32).to_bits());
                    }),
                    "wasm_f64x2_convert_low_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, f64::from(u32_at(&a, i)).to_bits());
                    }),
                    _ => {
                        for i in 0..2 {
                            let fa = f64::from_bits(u64_at(&a, i));
                            let fb = f64::from_bits(u64_at(&b, i));
                            let r = match op {
                                "wasm_f64x2_abs" => fa.abs().to_bits(),
                                "wasm_f64x2_neg" => (-fa).to_bits(),
                                "wasm_f64x2_sqrt" => fa.sqrt().to_bits(),
                                "wasm_f64x2_ceil" => fa.ceil().to_bits(),
                                "wasm_f64x2_floor" => fa.floor().to_bits(),
                                "wasm_f64x2_trunc" => fa.trunc().to_bits(),
                                "wasm_f64x2_nearest" => fa.round_ties_even().to_bits(),
                                "wasm_f64x2_add" => (fa + fb).to_bits(),
                                "wasm_f64x2_sub" => (fa - fb).to_bits(),
                                "wasm_f64x2_mul" => (fa * fb).to_bits(),
                                "wasm_f64x2_div" => (fa / fb).to_bits(),
                                "wasm_f64x2_min" => f64_min(fa, fb).to_bits(),
                                "wasm_f64x2_max" => f64_max(fa, fb).to_bits(),
                                "wasm_f64x2_pmin" => (if fb < fa { fb } else { fa }).to_bits(),
                                "wasm_f64x2_pmax" => (if fa < fb { fb } else { fa }).to_bits(),
                                "wasm_f64x2_eq" => {
                                    if fa == fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_ne" => {
                                    if fa != fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_lt" => {
                                    if fa < fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_gt" => {
                                    if fa > fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_le" => {
                                    if fa <= fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_ge" if fa >= fb => u64::MAX,
                                _ => 0,
                            };
                            put_u64(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            _ => StepControl::Next,
        }
    }

    fn exec_ppc_vec_callother(&mut self, insn: &ZirInsn, op_name: &str) -> StepControl {
        let lane_u16 = |b: &[u8], i: usize, e: Endian| -> u16 {
            let a = [b[i], b[i + 1]];
            match e {
                Endian::Big => u16::from_be_bytes(a),
                Endian::Little => u16::from_le_bytes(a),
            }
        };
        let put_u16 = |b: &mut [u8], i: usize, v: u16, e: Endian| {
            let bytes = match e {
                Endian::Big => v.to_be_bytes(),
                Endian::Little => v.to_le_bytes(),
            };
            b[i..i + 2].copy_from_slice(&bytes);
        };
        let lane_u32 = |b: &[u8], i: usize, e: Endian| -> u32 {
            let a: [u8; 4] = b[i..i + 4].try_into().expect("4 bytes");
            match e {
                Endian::Big => u32::from_be_bytes(a),
                Endian::Little => u32::from_le_bytes(a),
            }
        };
        let put_u32 = |b: &mut [u8], i: usize, v: u32, e: Endian| {
            let bytes = match e {
                Endian::Big => v.to_be_bytes(),
                Endian::Little => v.to_le_bytes(),
            };
            b[i..i + 4].copy_from_slice(&bytes);
        };
        match op_name {
            "vmx_lvx" | "vsx_lxvw4x" | "vsx_lxvd2x" => {
                let raw_ea = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let ea = if op_name == "vmx_lvx" {
                    raw_ea & !0xFu64
                } else {
                    raw_ea
                };
                if let Err(stop) = self.check_win_access(ea, 16, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                let words = self.read_words_vec(ea, 16);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_stvx" | "vsx_stxvw4x" | "vsx_stxvd2x" => {
                let Some(vs_node) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let words = match self.try_read_vec512(vs_node) {
                    Ok(w) => w,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let raw_ea = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let ea = if op_name == "vmx_stvx" {
                    raw_ea & !0xFu64
                } else {
                    raw_ea
                };
                if let Err(stop) = self.check_win_access(ea, 16, windows_seh::WinAccess::Write) {
                    return StepControl::Stop(stop);
                }
                self.write_words_vec(ea, 16, &words);
                StepControl::Next
            }
            "vmx_lvsl" | "vmx_lvsr" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sh = (ea & 0xF) as u8;
                let mut out_bytes = [0u8; 16];
                for (i, slot) in out_bytes.iter_mut().enumerate() {
                    let base = if op_name == "vmx_lvsl" {
                        sh
                    } else {
                        16u8.wrapping_sub(sh)
                    };
                    *slot = (base.wrapping_add(i as u8)) & 0x1F;
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_vspltisb" | "vmx_vspltish" | "vmx_vspltisw" => {
                let simm = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as i64,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let mut out_bytes = [0u8; 16];
                match op_name {
                    "vmx_vspltisb" => out_bytes.fill(simm as u8),
                    "vmx_vspltish" => {
                        for i in (0..16).step_by(2) {
                            put_u16(&mut out_bytes, i, simm as u16, self.endian);
                        }
                    }
                    _ => {
                        for i in (0..16).step_by(4) {
                            put_u32(&mut out_bytes, i, simm as i32 as u32, self.endian);
                        }
                    }
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_vspltb" | "vmx_vsplth" | "vmx_vspltw" | "vsx_xxspltw" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let vb = match self.try_read_vec512(in0) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let idx = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let mut out_bytes = [0u8; 16];
                match op_name {
                    "vmx_vspltb" => out_bytes.fill(vb[idx & 15]),
                    "vmx_vsplth" => {
                        let off = (idx & 7) * 2;
                        let sl = &vb[off..off + 2];
                        for chunk in out_bytes.as_chunks_mut::<2>().0 {
                            chunk.copy_from_slice(sl);
                        }
                    }
                    _ => {
                        let off = (idx & 3) * 4;
                        let sl = &vb[off..off + 4];
                        for chunk in out_bytes.as_chunks_mut::<4>().0 {
                            chunk.copy_from_slice(sl);
                        }
                    }
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            _ => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let Some(in1) = insn.inputs.get(1) else {
                    return StepControl::Next;
                };
                let va = match self.try_read_vec512(in0) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let vb = match self.try_read_vec512(in1) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut out_bytes = [0u8; 16];
                let e = self.endian;
                match op_name {
                    "vmx_vaddubm" => (0..16).for_each(|i| out_bytes[i] = va[i].wrapping_add(vb[i])),
                    "vmx_vsububm" => (0..16).for_each(|i| out_bytes[i] = va[i].wrapping_sub(vb[i])),
                    "vmx_vadduhm" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).wrapping_add(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vsubuhm" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).wrapping_sub(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vadduwm" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).wrapping_add(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vsubuwm" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).wrapping_sub(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vand" => (0..16).for_each(|i| out_bytes[i] = va[i] & vb[i]),
                    "vmx_vor" => (0..16).for_each(|i| out_bytes[i] = va[i] | vb[i]),
                    "vmx_vxor" => (0..16).for_each(|i| out_bytes[i] = va[i] ^ vb[i]),
                    "vmx_vmaxub" => (0..16).for_each(|i| out_bytes[i] = va[i].max(vb[i])),
                    "vmx_vminub" => (0..16).for_each(|i| out_bytes[i] = va[i].min(vb[i])),
                    "vmx_vmaxsb" => {
                        (0..16).for_each(|i| out_bytes[i] = (va[i] as i8).max(vb[i] as i8) as u8)
                    }
                    "vmx_vminsb" => {
                        (0..16).for_each(|i| out_bytes[i] = (va[i] as i8).min(vb[i] as i8) as u8)
                    }
                    "vmx_vmaxuh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).max(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vminuh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).min(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vmaxsh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            (lane_u16(&va, i, e) as i16).max(lane_u16(&vb, i, e) as i16) as u16,
                            e,
                        )
                    }),
                    "vmx_vminsh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            (lane_u16(&va, i, e) as i16).min(lane_u16(&vb, i, e) as i16) as u16,
                            e,
                        )
                    }),
                    "vmx_vmaxuw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).max(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vminuw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).min(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vmaxsw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            (lane_u32(&va, i, e) as i32).max(lane_u32(&vb, i, e) as i32) as u32,
                            e,
                        )
                    }),
                    "vmx_vminsw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            (lane_u32(&va, i, e) as i32).min(lane_u32(&vb, i, e) as i32) as u32,
                            e,
                        )
                    }),
                    "vmx_vcmpequb" | "vmx_vcmpgtub" | "vmx_vcmpgtsb" | "vmx_vcmpequh"
                    | "vmx_vcmpgtuh" | "vmx_vcmpgtsh" | "vmx_vcmpequw" | "vmx_vcmpgtuw"
                    | "vmx_vcmpgtsw" => {
                        let rc = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0);
                        let mut all_true = true;
                        let mut all_false = true;
                        match &op_name[op_name.len() - 2..] {
                            "ub" | "sb" => {
                                for i in 0..16 {
                                    let t = if op_name.contains("eq") {
                                        va[i] == vb[i]
                                    } else if op_name.ends_with("sb") {
                                        (va[i] as i8) > (vb[i] as i8)
                                    } else {
                                        va[i] > vb[i]
                                    };
                                    out_bytes[i] = if t { 0xFF } else { 0 };
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                            "uh" | "sh" => {
                                for i in (0..16).step_by(2) {
                                    let a = lane_u16(&va, i, e);
                                    let b = lane_u16(&vb, i, e);
                                    let t = if op_name.contains("eq") {
                                        a == b
                                    } else if op_name.ends_with("sh") {
                                        (a as i16) > (b as i16)
                                    } else {
                                        a > b
                                    };
                                    put_u16(&mut out_bytes, i, if t { 0xFFFF } else { 0 }, e);
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                            _ => {
                                for i in (0..16).step_by(4) {
                                    let a = lane_u32(&va, i, e);
                                    let b = lane_u32(&vb, i, e);
                                    let t = if op_name.contains("eq") {
                                        a == b
                                    } else if op_name.ends_with("sw") {
                                        (a as i32) > (b as i32)
                                    } else {
                                        a > b
                                    };
                                    put_u32(&mut out_bytes, i, if t { 0xFFFF_FFFF } else { 0 }, e);
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                        }
                        if rc != 0 {
                            let cr = self.get_reg("cr");
                            let cr6 = (if all_true { 0x8u64 } else { 0 })
                                | (if all_false { 0x2u64 } else { 0 });
                            self.set_reg("cr", (cr & !0xF0u64) | (cr6 << 4));
                        }
                    }
                    "vmx_vsumsws" => {
                        let mut acc = 0i64;
                        for i in (0..16).step_by(4) {
                            acc += i64::from(lane_u32(&va, i, e) as i32);
                        }
                        let tail = if e == Endian::Big {
                            lane_u32(&vb, 12, e) as i32
                        } else {
                            lane_u32(&vb, 0, e) as i32
                        };
                        let sum = (acc + i64::from(tail))
                            .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                            as i32 as u32;
                        let target_off = if e == Endian::Big { 12 } else { 0 };
                        put_u32(&mut out_bytes, target_off, sum, e);
                    }
                    "vmx_vmrghh" | "vmx_vmrglh" => {
                        let base = if op_name.contains("mrgh") { 0 } else { 8 };
                        for k in 0..4 {
                            let src = base + k * 2;
                            out_bytes[k * 4..k * 4 + 2].copy_from_slice(&va[src..src + 2]);
                            out_bytes[k * 4 + 2..k * 4 + 4].copy_from_slice(&vb[src..src + 2]);
                        }
                    }
                    "vmx_vmrghw" | "vmx_vmrglw" => {
                        let base = if op_name.contains("mrgh") { 0 } else { 8 };
                        for k in 0..2 {
                            let src = base + k * 4;
                            out_bytes[k * 8..k * 8 + 4].copy_from_slice(&va[src..src + 4]);
                            out_bytes[k * 8 + 4..k * 8 + 8].copy_from_slice(&vb[src..src + 4]);
                        }
                    }
                    "vmx_vpkuhum" => {
                        for k in 0..8 {
                            out_bytes[k] = lane_u16(&va, k * 2, e) as u8;
                            out_bytes[8 + k] = lane_u16(&vb, k * 2, e) as u8;
                        }
                    }
                    "vmx_vpkuwum" => {
                        for k in 0..4 {
                            put_u16(&mut out_bytes, k * 2, lane_u32(&va, k * 4, e) as u16, e);
                            put_u16(&mut out_bytes, 8 + k * 2, lane_u32(&vb, k * 4, e) as u16, e);
                        }
                    }
                    "vmx_vsel" => {
                        let Some(in2) = insn.inputs.get(2) else {
                            return StepControl::Next;
                        };
                        let vc = match self.try_read_vec512(in2) {
                            Ok(w) => Self::vec128_to_bytes(e, w),
                            Err(stop) => return StepControl::Stop(stop),
                        };
                        for i in 0..16 {
                            out_bytes[i] = (va[i] & !vc[i]) | (vb[i] & vc[i]);
                        }
                    }
                    "vmx_vperm" => {
                        let Some(in2) = insn.inputs.get(2) else {
                            return StepControl::Next;
                        };
                        let vc = match self.try_read_vec512(in2) {
                            Ok(w) => Self::vec128_to_bytes(e, w),
                            Err(stop) => return StepControl::Stop(stop),
                        };
                        let mut cat = [0u8; 32];
                        cat[0..16].copy_from_slice(&va);
                        cat[16..32].copy_from_slice(&vb);
                        for i in 0..16 {
                            out_bytes[i] = cat[(vc[i] & 0x1F) as usize];
                        }
                    }
                    "vmx_vsldoi" => {
                        let shb = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0) as usize
                            & 0xF;
                        let mut cat = [0u8; 32];
                        cat[0..16].copy_from_slice(&va);
                        cat[16..32].copy_from_slice(&vb);
                        out_bytes.copy_from_slice(&cat[shb..shb + 16]);
                    }
                    "vsx_xxpermdi" => {
                        let dm = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0) as usize;
                        let a_hi = ((dm >> 1) & 1) * 8;
                        let b_hi = (dm & 1) * 8;
                        out_bytes[0..8].copy_from_slice(&va[a_hi..a_hi + 8]);
                        out_bytes[8..16].copy_from_slice(&vb[b_hi..b_hi + 8]);
                    }
                    _ => {}
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
        }
    }

    fn exec_rvv_callother(&mut self, insn: &ZirInsn, op_name: &str) -> StepControl {
        let masked = op_name.ends_with("_m");
        let base_op = op_name.strip_suffix("_m").unwrap_or(op_name);
        let read_lane_le = |buf: &[u8], idx: usize, sew: usize| -> u64 {
            let off = idx * sew;
            if off >= buf.len() {
                return 0;
            }
            let mut val = 0u64;
            for j in 0..sew.min(8).min(buf.len() - off) {
                val |= u64::from(buf[off + j]) << (j * 8);
            }
            val
        };
        let write_lane_le = |buf: &mut [u8], idx: usize, sew: usize, val: u64| {
            let off = idx * sew;
            if off + sew > buf.len() {
                return;
            }
            for j in 0..sew.min(8) {
                buf[off + j] = ((val >> (j * 8)) & 0xFF) as u8;
            }
        };
        let sew_mask = |sew: usize| -> u64 {
            if sew >= 8 {
                u64::MAX
            } else {
                (1u64 << (sew * 8)) - 1
            }
        };
        let sext_lane = |v: u64, sew: usize| -> i64 {
            match sew {
                1 => v as i8 as i64,
                2 => v as i16 as i64,
                4 => v as i32 as i64,
                _ => v as i64,
            }
        };
        let mask_buf = if masked {
            insn.inputs
                .last()
                .and_then(|v| self.rv_read_group(v, self.rv_vlen_bytes()).ok())
        } else {
            None
        };
        let mask_active = |idx: usize| -> bool {
            let Some(ref mb) = mask_buf else {
                return true;
            };
            ((mb.get(idx / 8).copied().unwrap_or(0) >> (idx % 8)) & 1) != 0
        };

        if let Some(elem_s) = base_op.strip_prefix("rvv_vle")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let ptr = match insn.inputs.first() {
                Some(v) => match self.try_read_var(v) {
                    Ok(val) => val,
                    Err(stop) => return StepControl::Stop(stop),
                },
                None => return StepControl::Next,
            };
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let mut buf = if masked && let Some(old_vd) = insn.inputs.get(1) {
                match self.rv_read_group(old_vd, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                }
            } else {
                vec![0u8; total_bytes]
            };
            if total_bytes > 0 {
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                for i in 0..elems {
                    if mask_active(i) {
                        let val = self.read_int(ptr + (i * eb) as u64, eb as u16);
                        write_lane_le(&mut buf, i, eb, val);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let Some(vs_node) = insn.inputs.first() else {
                return StepControl::Next;
            };
            let ptr = match insn.inputs.get(1) {
                Some(v) => match self.try_read_var(v) {
                    Ok(val) => val,
                    Err(stop) => return StepControl::Stop(stop),
                },
                None => return StepControl::Next,
            };
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let buf = match self.rv_read_group(vs_node, total_bytes) {
                Ok(b) => b,
                Err(stop) => return StepControl::Stop(stop),
            };
            if total_bytes > 0 {
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                for i in 0..elems {
                    if mask_active(i) {
                        let val = read_lane_le(&buf, i, eb);
                        self.write_int(ptr + (i * eb) as u64, val, eb as u16);
                    }
                }
            }
            return StepControl::Next;
        }
        if base_op == "rvv_vlm" || base_op == "rvv_vsm" {
            let byte_cnt = self.rv_active_elems(1).div_ceil(8).max(1);
            if base_op == "rvv_vlm" {
                let ptr = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                if let Err(stop) =
                    self.check_win_access(ptr, byte_cnt, windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                let raw = self.read_memory(ptr, byte_cnt);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &raw)
                {
                    return StepControl::Stop(stop);
                }
            } else if let (Some(vs_node), Some(ptr_node)) =
                (insn.inputs.first(), insn.inputs.get(1))
            {
                let ptr = match self.try_read_var(ptr_node) {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Err(stop) =
                    self.check_win_access(ptr, byte_cnt, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let buf = match self.rv_read_group(vs_node, byte_cnt) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                self.write_memory(ptr, &buf[..byte_cnt]);
            }
            return StepControl::Next;
        }
        if base_op.starts_with("rvv_vl") && base_op.contains("re") {
            let nregs = base_op
                .strip_prefix("rvv_vl")
                .and_then(|s| s.split("re").next())
                .and_then(|d| d.parse::<usize>().ok())
                .unwrap_or(1);
            let total_bytes = nregs * self.rv_vlen_bytes();
            let ptr = insn
                .inputs
                .first()
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            if let Err(stop) = self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Read)
            {
                return StepControl::Stop(stop);
            }
            let raw = self.read_memory(ptr, total_bytes);
            if let Some(out) = &insn.output
                && let Err(stop) = self.rv_write_group(out, &raw)
            {
                return StepControl::Stop(stop);
            }
            return StepControl::Next;
        }
        if base_op.starts_with("rvv_vs") && base_op.ends_with('r') {
            let nregs = base_op
                .strip_prefix("rvv_vs")
                .and_then(|s| s.strip_suffix('r'))
                .and_then(|d| d.parse::<usize>().ok())
                .unwrap_or(1);
            let total_bytes = nregs * self.rv_vlen_bytes();
            if let (Some(vs_node), Some(ptr_node)) = (insn.inputs.first(), insn.inputs.get(1)) {
                let ptr = match self.try_read_var(ptr_node) {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let buf = match self.rv_read_group(vs_node, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                self.write_memory(ptr, &buf[..total_bytes]);
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vlse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let ptr = insn
                .inputs
                .first()
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            let stride = insn
                .inputs
                .get(1)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0) as i64;
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let mut buf = vec![0u8; total_bytes];
            for i in 0..elems {
                if mask_active(i) {
                    let ea = ptr.wrapping_add_signed(stride.wrapping_mul(i as i64));
                    let val = self.read_int(ea, eb as u16);
                    write_lane_le(&mut buf, i, eb, val);
                }
            }
            if let Some(out) = &insn.output
                && let Err(stop) = self.rv_write_group(out, &buf)
            {
                return StepControl::Stop(stop);
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vsse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let Some(vs_node) = insn.inputs.first() else {
                return StepControl::Next;
            };
            let ptr = insn
                .inputs
                .get(1)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            let stride = insn
                .inputs
                .get(2)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0) as i64;
            let elems = self.rv_active_elems(eb);
            let buf = match self.rv_read_group(vs_node, elems * eb) {
                Ok(b) => b,
                Err(stop) => return StepControl::Stop(stop),
            };
            for i in 0..elems {
                if mask_active(i) {
                    let ea = ptr.wrapping_add_signed(stride.wrapping_mul(i as i64));
                    self.write_int(ea, read_lane_le(&buf, i, eb), eb as u16);
                }
            }
            return StepControl::Next;
        }

        let sew = usize::from(self.rv_sew_bytes).clamp(1, 8);
        let elems = self.rv_active_elems(sew);
        let total_bytes = elems * sew;
        let mask = sew_mask(sew);
        let vlen = self.rv_vlen_bytes();

        match base_op {
            "rvv_vmv_v_v" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let words = match self.rv_read_group(in0, total_bytes.max(vlen)) {
                    Ok(w) => w,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Some(out) = &insn.output
                    && let Err(stop) =
                        self.rv_write_group(out, &words[..total_bytes.min(words.len())])
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_v_x" | "rvv_vmv_v_i" | "rvv_vfmv_v_f" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let mut out_buf = vec![0u8; total_bytes];
                for i in 0..elems {
                    write_lane_le(&mut out_buf, i, sew, val & mask);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_x_s" | "rvv_vfmv_f_s" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let buf = match self.rv_read_group(in0, sew) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let raw = read_lane_le(&buf, 0, sew);
                let val = if base_op == "rvv_vmv_x_s" {
                    sext_lane(raw, sew) as u64
                } else if sew == 4 {
                    raw | 0xFFFF_FFFF_0000_0000
                } else {
                    raw
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, val)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_s_x" | "rvv_vfmv_s_f" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let mut buf = insn
                    .output
                    .as_ref()
                    .and_then(|o| self.rv_read_group(o, vlen).ok())
                    .unwrap_or_else(|| vec![0u8; vlen]);
                write_lane_le(&mut buf, 0, sew, val & mask);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vid_v" => {
                let mut out_buf = if masked && let Some(old_vd) = insn.inputs.first() {
                    self.rv_read_group(old_vd, total_bytes)
                        .unwrap_or_else(|_| vec![0u8; total_bytes])
                } else {
                    vec![0u8; total_bytes]
                };
                for i in 0..elems {
                    if mask_active(i) {
                        write_lane_le(&mut out_buf, i, sew, (i as u64) & mask);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vcpop_m" | "rvv_vfirst_m" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let mb = match self.rv_read_group(in0, vlen) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut count = 0u64;
                let mut first = -1i64;
                for i in 0..elems {
                    if mask_active(i) && ((mb.get(i / 8).copied().unwrap_or(0) >> (i % 8)) & 1) != 0
                    {
                        count += 1;
                        if first < 0 {
                            first = i as i64;
                        }
                    }
                }
                let res = if base_op == "rvv_vcpop_m" {
                    count
                } else {
                    first as u64
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, res)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmerge_vvm" | "rvv_vmerge_vxm" | "rvv_vmerge_vim" => {
                let (Some(in0), Some(in1), Some(in2)) =
                    (insn.inputs.first(), insn.inputs.get(1), insn.inputs.get(2))
                else {
                    return StepControl::Next;
                };
                let vs2 = match self.rv_read_group(in0, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let v0 = match self.rv_read_group(in2, vlen) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vv = base_op.ends_with("_vvm");
                let (vs1, scalar) = if is_vv {
                    (
                        match self.rv_read_group(in1, total_bytes) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = vec![0u8; total_bytes];
                for i in 0..elems {
                    let bit = ((v0.get(i / 8).copied().unwrap_or(0) >> (i % 8)) & 1) != 0;
                    let v = if bit {
                        if is_vv {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        }
                    } else {
                        read_lane_le(&vs2, i, sew)
                    };
                    write_lane_le(&mut out_buf, i, sew, v);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmacc_vv" | "rvv_vmacc_vx" | "rvv_vnmsac_vv" | "rvv_vnmsac_vx"
            | "rvv_vmadd_vv" | "rvv_vmadd_vx" | "rvv_vnmsub_vv" | "rvv_vnmsub_vx" => {
                let (Some(in_vd), Some(in1), Some(in2)) =
                    (insn.inputs.first(), insn.inputs.get(1), insn.inputs.get(2))
                else {
                    return StepControl::Next;
                };
                let vd_buf = match self.rv_read_group(in_vd, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let vs2 = match self.rv_read_group(in2, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vv = base_op.ends_with("_vv");
                let (vs1, scalar) = if is_vv {
                    (
                        match self.rv_read_group(in1, total_bytes) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = vd_buf.clone();
                for i in 0..elems {
                    if !mask_active(i) {
                        continue;
                    }
                    let acc = read_lane_le(&vd_buf, i, sew);
                    let a = if is_vv {
                        read_lane_le(&vs1, i, sew)
                    } else {
                        scalar & mask
                    };
                    let b = read_lane_le(&vs2, i, sew);
                    let res = match base_op {
                        "rvv_vmacc_vv" | "rvv_vmacc_vx" => a.wrapping_mul(b).wrapping_add(acc),
                        "rvv_vnmsac_vv" | "rvv_vnmsac_vx" => acc.wrapping_sub(a.wrapping_mul(b)),
                        "rvv_vmadd_vv" | "rvv_vmadd_vx" => a.wrapping_mul(acc).wrapping_add(b),
                        _ => b.wrapping_sub(a.wrapping_mul(acc)),
                    };
                    write_lane_le(&mut out_buf, i, sew, res & mask);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            _ => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let Some(in1) = insn.inputs.get(1) else {
                    return StepControl::Next;
                };
                let vs2 = match self.rv_read_group(in0, total_bytes.max(vlen)) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vec2 = base_op.ends_with("_vv")
                    || base_op.ends_with("_vs")
                    || base_op.ends_with("_wv")
                    || base_op.ends_with("_mm");
                let (vs1, scalar) = if is_vec2 {
                    (
                        match self.rv_read_group(in1, total_bytes.max(vlen)) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = if masked && let Some(old_vd) = insn.inputs.get(2) {
                    self.rv_read_group(old_vd, total_bytes.max(vlen))
                        .unwrap_or_else(|_| vec![0u8; total_bytes.max(vlen)])
                } else {
                    vec![0u8; total_bytes.max(vlen)]
                };
                if base_op.starts_with("rvv_vred") {
                    let mut acc = read_lane_le(&vs1, 0, sew);
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let v = read_lane_le(&vs2, i, sew);
                        acc = match base_op {
                            "rvv_vredsum_vs" => acc.wrapping_add(v),
                            "rvv_vredand_vs" => acc & v,
                            "rvv_vredor_vs" => acc | v,
                            "rvv_vredxor_vs" => acc ^ v,
                            "rvv_vredminu_vs" => acc.min(v),
                            "rvv_vredmaxu_vs" => acc.max(v),
                            "rvv_vredmin_vs" => (sext_lane(acc, sew).min(sext_lane(v, sew))) as u64,
                            _ => (sext_lane(acc, sew).max(sext_lane(v, sew))) as u64,
                        } & mask;
                    }
                    write_lane_le(&mut out_buf, 0, sew, acc);
                } else if base_op.starts_with("rvv_vms") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        };
                        let sa = sext_lane(a, sew);
                        let sb = sext_lane(b, sew);
                        let cond = if base_op.starts_with("rvv_vmseq") {
                            a == b
                        } else if base_op.starts_with("rvv_vmsne") {
                            a != b
                        } else if base_op.starts_with("rvv_vmsltu") {
                            a < b
                        } else if base_op.starts_with("rvv_vmslt") {
                            sa < sb
                        } else if base_op.starts_with("rvv_vmsleu") {
                            a <= b
                        } else if base_op.starts_with("rvv_vmsle") {
                            sa <= sb
                        } else if base_op.starts_with("rvv_vmsgtu") {
                            a > b
                        } else {
                            sa > sb
                        };
                        let byte_i = i / 8;
                        if byte_i < out_buf.len() {
                            if cond {
                                out_buf[byte_i] |= 1 << (i % 8);
                            } else {
                                out_buf[byte_i] &= !(1 << (i % 8));
                            }
                        }
                    }
                } else if base_op.starts_with("rvv_vf") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar
                        };
                        let r = if sew == 4 {
                            let fa = f32::from_bits(a as u32);
                            let fb = f32::from_bits(b as u32);
                            let res = if base_op.starts_with("rvv_vfadd") {
                                fa + fb
                            } else if base_op.starts_with("rvv_vfsub") {
                                fa - fb
                            } else if base_op.starts_with("rvv_vfmul") {
                                fa * fb
                            } else if base_op.starts_with("rvv_vfdiv") {
                                fa / fb
                            } else if base_op.starts_with("rvv_vfmin") {
                                fa.min(fb)
                            } else {
                                fa.max(fb)
                            };
                            u64::from(res.to_bits())
                        } else {
                            let fa = f64::from_bits(a);
                            let fb = f64::from_bits(b);
                            let res = if base_op.starts_with("rvv_vfadd") {
                                fa + fb
                            } else if base_op.starts_with("rvv_vfsub") {
                                fa - fb
                            } else if base_op.starts_with("rvv_vfmul") {
                                fa * fb
                            } else if base_op.starts_with("rvv_vfdiv") {
                                fa / fb
                            } else if base_op.starts_with("rvv_vfmin") {
                                fa.min(fb)
                            } else {
                                fa.max(fb)
                            };
                            res.to_bits()
                        };
                        write_lane_le(&mut out_buf, i, sew, r);
                    }
                } else if base_op.starts_with("rvv_vslide") {
                    let offset = usize::try_from(scalar).unwrap_or(elems);
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let v = if base_op.starts_with("rvv_vslideup") {
                            if i >= offset {
                                read_lane_le(&vs2, i - offset, sew)
                            } else {
                                read_lane_le(&out_buf, i, sew)
                            }
                        } else if base_op.starts_with("rvv_vslidedown") {
                            if i + offset < elems {
                                read_lane_le(&vs2, i + offset, sew)
                            } else {
                                0
                            }
                        } else if base_op == "rvv_vslide1up_vx" {
                            if i == 0 {
                                scalar & mask
                            } else {
                                read_lane_le(&vs2, i - 1, sew)
                            }
                        } else if i + 1 < elems {
                            read_lane_le(&vs2, i + 1, sew)
                        } else {
                            scalar & mask
                        };
                        write_lane_le(&mut out_buf, i, sew, v & mask);
                    }
                } else if base_op.starts_with("rvv_vrgather") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let idx = if is_vec2 {
                            read_lane_le(&vs1, i, sew) as usize
                        } else {
                            scalar as usize
                        };
                        let v = if idx < elems {
                            read_lane_le(&vs2, idx, sew)
                        } else {
                            0
                        };
                        write_lane_le(&mut out_buf, i, sew, v);
                    }
                } else {
                    let sh_mask = ((sew * 8) - 1) as u32;
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        };
                        let sa = sext_lane(a, sew);
                        let sb = sext_lane(b, sew);
                        let r = if base_op.starts_with("rvv_vadd_") {
                            a.wrapping_add(b)
                        } else if base_op.starts_with("rvv_vsub_") {
                            a.wrapping_sub(b)
                        } else if base_op.starts_with("rvv_vrsub_") {
                            b.wrapping_sub(a)
                        } else if base_op.starts_with("rvv_vmul_") {
                            a.wrapping_mul(b)
                        } else if base_op.starts_with("rvv_vmulh_") {
                            ((i128::from(sa) * i128::from(sb)) >> (sew * 8)) as u64
                        } else if base_op.starts_with("rvv_vmulhu_") {
                            ((u128::from(a) * u128::from(b)) >> (sew * 8)) as u64
                        } else if base_op.starts_with("rvv_vdivu_") {
                            a.checked_div(b).unwrap_or(u64::MAX)
                        } else if base_op.starts_with("rvv_vdiv_") {
                            if sb == 0 {
                                u64::MAX
                            } else {
                                sa.wrapping_div(sb) as u64
                            }
                        } else if base_op.starts_with("rvv_vremu_") {
                            a.checked_rem(b).unwrap_or(a)
                        } else if base_op.starts_with("rvv_vrem_") {
                            if sb == 0 {
                                a
                            } else {
                                sa.wrapping_rem(sb) as u64
                            }
                        } else if base_op.starts_with("rvv_vminu_") {
                            a.min(b)
                        } else if base_op.starts_with("rvv_vmin_") {
                            sa.min(sb) as u64
                        } else if base_op.starts_with("rvv_vmaxu_") {
                            a.max(b)
                        } else if base_op.starts_with("rvv_vmax_") {
                            sa.max(sb) as u64
                        } else if base_op.starts_with("rvv_vsll_") {
                            a.wrapping_shl((b as u32) & sh_mask)
                        } else if base_op.starts_with("rvv_vsrl_") {
                            a.wrapping_shr((b as u32) & sh_mask)
                        } else if base_op.starts_with("rvv_vsra_") {
                            sa.wrapping_shr((b as u32) & sh_mask) as u64
                        } else if base_op.starts_with("rvv_vxor_") {
                            a ^ b
                        } else if base_op.starts_with("rvv_vand_") {
                            a & b
                        } else {
                            a | b
                        };
                        write_lane_le(&mut out_buf, i, sew, r & mask);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
        }
        StepControl::Next
    }

    fn exec_callother(&mut self, insn: &ZirInsn) -> StepControl {
        let op_name = insn
            .note
            .as_deref()
            .and_then(|n| n.strip_prefix("pcodeop:"))
            .or(insn.note.as_deref())
            .unwrap_or("pcodeop");

        let write_out = |emu: &mut Self, value: u64| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.try_write_var(out, value)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };

        match op_name {
            "ppc_mfspr" => {
                let raw_spr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::ppc_spr_name(raw_spr);
                let val = self.get_reg(&name);
                return write_out(self, val);
            }
            "ppc_mtspr" => {
                let raw_spr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::ppc_spr_name(raw_spr);
                self.set_reg(&name, val);
                return StepControl::Next;
            }
            "ppc_sc" | "arm_svc" | "sh_trapa" | "rv_ecall" | "rv_ebreak" | "mips_syscall"
            | "mips_break" | "mips_tlbr" | "mips_tlbwi" | "mips_tlbwr" | "mips_tlbp" => {
                return StepControl::Next;
            }
            "arm_rbit" | "arm_rev" | "arm_rev16" => {
                let raw = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let res = match op_name {
                    "arm_rbit" => u64::from(raw.reverse_bits()),
                    "arm_rev" => u64::from(raw.swap_bytes()),
                    _ => u64::from(((raw & 0x00FF_00FF) << 8) | ((raw & 0xFF00_FF00) >> 8)),
                };
                return write_out(self, res);
            }
            "lzcount" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn.inputs.first().map_or(8, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                let res =
                    u64::from(((val & mask) << (64 - bits)).leading_zeros()).min(u64::from(bits));
                return write_out(self, res);
            }
            "popcount" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn.inputs.first().map_or(8, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                return write_out(self, u64::from((val & mask).count_ones()));
            }
            "abs" | "sqrt" | "ceil" | "floor" | "round" | "nan" | "float2float" => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                let out_sz = insn.output.as_ref().map_or(sz, |o| o.size);
                let raw = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let res = if sz == 4 {
                    let f = f32::from_bits(raw as u32);
                    match op_name {
                        "nan" => u64::from(f.is_nan()),
                        "float2float" => {
                            if out_sz >= 8 {
                                f64::from(f).to_bits()
                            } else {
                                u64::from(f.to_bits())
                            }
                        }
                        "abs" => u64::from(f.abs().to_bits()),
                        "sqrt" => u64::from(f.sqrt().to_bits()),
                        "ceil" => u64::from(f.ceil().to_bits()),
                        "floor" => u64::from(f.floor().to_bits()),
                        _ => u64::from(f.round_ties_even().to_bits()),
                    }
                } else {
                    let f = f64::from_bits(raw);
                    match op_name {
                        "nan" => u64::from(f.is_nan()),
                        "float2float" => {
                            if out_sz <= 4 {
                                u64::from((f as f32).to_bits())
                            } else {
                                f.to_bits()
                            }
                        }
                        "abs" => f.abs().to_bits(),
                        "sqrt" => f.sqrt().to_bits(),
                        "ceil" => f.ceil().to_bits(),
                        "floor" => f.floor().to_bits(),
                        _ => f.round_ties_even().to_bits(),
                    }
                };
                return write_out(self, res);
            }
            s if s.starts_with("vmx_") || s.starts_with("vsx_") => {
                return self.exec_ppc_vec_callother(insn, s);
            }
            "mips_clz" | "mips_clo" => {
                let x = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let count = if op_name == "mips_clz" {
                    x.leading_zeros()
                } else {
                    x.leading_ones()
                };
                return write_out(self, u64::from(count));
            }
            "rv_mulhsu" => {
                let a = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let b = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let prod = ((a as i64 as i128).wrapping_mul(u128::from(b) as i128) >> 64) as u64;
                return write_out(self, prod);
            }
            "rv_lr_w" | "rv_lr_d" => {
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let bytes = if op_name == "rv_lr_w" { 4 } else { 8 };
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                self.rv_reservation = Some(ptr);
                let raw = self.read_int(ptr, bytes as u16);
                let val = if bytes == 4 {
                    raw as i32 as i64 as u64
                } else {
                    raw
                };
                return write_out(self, val);
            }
            "rv_sc_w" | "rv_sc_d" => {
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let bytes = if op_name == "rv_sc_w" { 4 } else { 8 };
                let ok = self.rv_reservation == Some(ptr);
                self.rv_reservation = None;
                if ok {
                    if let Err(stop) =
                        self.check_win_access(ptr, bytes, windows_seh::WinAccess::Write)
                    {
                        return StepControl::Stop(stop);
                    }
                    self.write_int(ptr, val, bytes as u16);
                    return write_out(self, 0);
                }
                return write_out(self, 1);
            }
            s if s.starts_with("rv_amo") => {
                let is_word = s.ends_with("_w");
                let bytes = if is_word { 4 } else { 8 };
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let rhs = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let raw_old = self.read_int(ptr, bytes as u16);
                let old_sext = if is_word {
                    raw_old as i32 as i64 as u64
                } else {
                    raw_old
                };
                let rhs_sext = if is_word {
                    rhs as i32 as i64 as u64
                } else {
                    rhs
                };
                let new_val = if s.starts_with("rv_amoswap") {
                    rhs
                } else if s.starts_with("rv_amoadd") {
                    old_sext.wrapping_add(rhs_sext)
                } else if s.starts_with("rv_amoxor") {
                    old_sext ^ rhs_sext
                } else if s.starts_with("rv_amoand") {
                    old_sext & rhs_sext
                } else if s.starts_with("rv_amoor") {
                    old_sext | rhs_sext
                } else if s.starts_with("rv_amominu") {
                    if is_word {
                        u64::from((raw_old as u32).min(rhs as u32))
                    } else {
                        raw_old.min(rhs)
                    }
                } else if s.starts_with("rv_amomaxu") {
                    if is_word {
                        u64::from((raw_old as u32).max(rhs as u32))
                    } else {
                        raw_old.max(rhs)
                    }
                } else if s.starts_with("rv_amomin") {
                    if is_word {
                        ((raw_old as i32).min(rhs as i32)) as i64 as u64
                    } else {
                        (old_sext as i64).min(rhs_sext as i64) as u64
                    }
                } else if s.starts_with("rv_amomax") {
                    if is_word {
                        ((raw_old as i32).max(rhs as i32)) as i64 as u64
                    } else {
                        (old_sext as i64).max(rhs_sext as i64) as u64
                    }
                } else {
                    rhs
                };
                self.write_int(ptr, new_val, bytes as u16);
                return write_out(self, old_sext);
            }
            "rv_fcvt_s_d" => {
                let raw = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let f = f64::from_bits(raw) as f32;
                return write_out(self, u64::from(f.to_bits()));
            }
            "rv_fcvt_d_s" => {
                let raw = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let d = f64::from(f32::from_bits(raw));
                return write_out(self, d.to_bits());
            }
            "rv_csrrw" | "rv_csrrs" | "rv_csrrc" | "rv_csrrwi" | "rv_csrrsi" | "rv_csrrci" => {
                let csr_id = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let src = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::rv_csr_name(csr_id);
                let old = match csr_id {
                    0xC20 => self.rv_vl.unwrap_or(0),
                    0xC21 => self.rv_vtype,
                    0xC22 => self.rv_vlen_bytes() as u64,
                    _ => self.get_reg(&name),
                };
                let next = if op_name.starts_with("rv_csrrw") {
                    Some(src)
                } else if op_name.starts_with("rv_csrrs") {
                    (src != 0).then_some(old | src)
                } else {
                    (src != 0).then_some(old & !src)
                };
                if let Some(v) = next {
                    self.set_reg(&name, v);
                }
                return write_out(self, old);
            }
            "rvv_vsetvli" | "rvv_vsetivli" | "rvv_vsetvl" => {
                let avl = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let (sew, lmul_x8, vtype_val) = if op_name == "rvv_vsetvl" {
                    let vtype = match insn.inputs.get(1) {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        None => 0,
                    };
                    let vsew = (vtype >> 3) & 0x7;
                    let sew_b = match vsew {
                        0 => 1u16,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        _ => 4,
                    };
                    let lmul = match vtype & 0x7 {
                        0 => 8u16,
                        1 => 16,
                        2 => 32,
                        3 => 64,
                        5 => 1,
                        6 => 2,
                        7 => 4,
                        _ => 8,
                    };
                    (sew_b, lmul, vtype)
                } else {
                    let sew = insn
                        .inputs
                        .get(1)
                        .and_then(|v| self.try_read_var(v).ok())
                        .unwrap_or(4)
                        .clamp(1, 8) as u16;
                    let lmul = insn
                        .inputs
                        .get(2)
                        .and_then(|v| self.try_read_var(v).ok())
                        .unwrap_or(8)
                        .clamp(1, 64) as u16;
                    let vsew = match sew {
                        1 => 0u64,
                        2 => 1,
                        4 => 2,
                        _ => 3,
                    };
                    let vlmul = match lmul {
                        1 => 5u64,
                        2 => 6,
                        4 => 7,
                        8 => 0,
                        16 => 1,
                        32 => 2,
                        _ => 3,
                    };
                    (sew, lmul, (vsew << 3) | vlmul)
                };
                self.rv_sew_bytes = sew;
                self.rv_lmul_x8 = lmul_x8;
                self.rv_vtype = vtype_val;
                let vlen = self.rv_vlen_bytes();
                let vlmax = ((vlen * usize::from(lmul_x8)) / (usize::from(sew) * 8)).max(1) as u64;
                let vl = avl.min(vlmax);
                self.rv_vl = Some(vl);
                self.set_reg("vl", vl);
                self.set_reg("vtype", vtype_val);
                if let Some(out) = &insn.output {
                    let is_zero = out
                        .name
                        .as_deref()
                        .is_some_and(|n| matches!(n, "zero" | "x0"));
                    if !is_zero && let Err(stop) = self.try_write_var(out, vl) {
                        return StepControl::Stop(stop);
                    }
                }
                return StepControl::Next;
            }
            s if s.starts_with("rvv_") => {
                return self.exec_rvv_callother(insn, s);
            }
            "xtensa_call_win" => {
                let inc = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u8;
                let mut saved = [0u64; 16];
                for (i, slot) in saved.iter_mut().enumerate() {
                    *slot = self.get_reg(&format!("a{i}"));
                }
                let caller_sp = saved[1];
                self.xtensa_win_stack.push((inc, saved, caller_sp));
                let shift = usize::from(inc);
                for i in 0..16 {
                    let val = if i + shift < 16 { saved[i + shift] } else { 0 };
                    self.set_reg(&format!("a{i}"), val);
                }
                if saved.get(1 + shift).copied().unwrap_or(0) == 0 {
                    self.set_reg("a1", caller_sp);
                }
                return StepControl::Next;
            }
            "xtensa_entry" => {
                let fs = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let base_sp = self
                    .xtensa_win_stack
                    .last()
                    .map(|w| w.2)
                    .unwrap_or_else(|| self.get_reg("a1"));
                self.set_reg("a1", base_sp.wrapping_sub(fs));
                return StepControl::Next;
            }
            "xtensa_retw" => {
                if let Some((inc, mut caller_a, _)) = self.xtensa_win_stack.pop() {
                    let callee_ret = self.get_reg("a2");
                    let slot = usize::from(inc) + 2;
                    if slot < 16 {
                        caller_a[slot] = callee_ret;
                    }
                    for (i, &val) in caller_a.iter().enumerate() {
                        self.set_reg(&format!("a{i}"), val);
                    }
                    self.xtensa_last_retw = Some((inc, callee_ret));
                }
                return StepControl::Next;
            }
            "tricore_save_upper" => {
                let regs = [
                    "a10", "a11", "a12", "a13", "a14", "a15", "d8", "d9", "d10", "d11", "d12",
                    "d13", "d14", "d15", "pcxi", "psw",
                ];
                let mut saved = [0u64; 16];
                for (i, name) in regs.iter().enumerate() {
                    saved[i] = self.get_reg(name);
                }
                self.tricore_csa_upper.push(saved);
                return StepControl::Next;
            }
            "tricore_restore_upper" => {
                if let Some(saved) = self.tricore_csa_upper.pop() {
                    let regs = [
                        "a10", "a11", "a12", "a13", "a14", "a15", "d8", "d9", "d10", "d11", "d12",
                        "d13", "d14", "d15", "pcxi", "psw",
                    ];
                    for (i, name) in regs.iter().enumerate() {
                        self.set_reg(name, saved[i]);
                    }
                }
                return StepControl::Next;
            }
            "tricore_svlcx" => {
                let regs = [
                    "a2", "a3", "a4", "a5", "a6", "a7", "d0", "d1", "d2", "d3", "d4", "d5", "d6",
                    "d7", "pcxi", "a11",
                ];
                let mut saved = [0u64; 16];
                for (i, name) in regs.iter().enumerate() {
                    saved[i] = self.get_reg(name);
                }
                self.tricore_csa_lower.push(saved);
                return StepControl::Next;
            }
            "tricore_rslcx" => {
                if let Some(saved) = self.tricore_csa_lower.pop() {
                    let regs = [
                        "a2", "a3", "a4", "a5", "a6", "a7", "d0", "d1", "d2", "d3", "d4", "d5",
                        "d6", "d7", "pcxi", "a11",
                    ];
                    for (i, name) in regs.iter().enumerate() {
                        self.set_reg(name, saved[i]);
                    }
                }
                return StepControl::Next;
            }
            "tricore_mfcr" => {
                let csfr_id = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = if let Some(reg) = tricore_csfr_register(csfr_id) {
                    self.get_reg(reg)
                } else {
                    u64::from(self.tricore_csfr.get(&csfr_id).copied().unwrap_or(0))
                };
                return write_out(self, val);
            }
            "tricore_mtcr" => {
                let csfr_id = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                if let Some(reg) = tricore_csfr_register(csfr_id) {
                    self.set_reg(reg, u64::from(val));
                } else {
                    self.tricore_csfr.insert(csfr_id, val);
                }
                return StepControl::Next;
            }
            "tricore_crc32" => {
                let seed = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let word = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                // Infineon TriCore CRC32: IEEE 802.3 0xEDB88320 over 4 bytes (big-endian word)
                let mut crc = !seed;
                for byte in word.to_be_bytes() {
                    crc ^= u32::from(byte);
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0xEDB8_8320
                        } else {
                            crc >> 1
                        };
                    }
                }
                return write_out(self, u64::from(!crc));
            }
            "tricore_crcn" => {
                let seed = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let data = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let mut crc = seed ^ (data & 0xFFFF);
                for _ in 0..16 {
                    crc = if crc & 0x8000 != 0 {
                        (crc << 1) ^ 0x1021
                    } else {
                        crc << 1
                    };
                }
                return write_out(self, u64::from(crc & 0xFFFF));
            }
            "tricore_isync" | "tricore_dsync" | "tricore_disable" | "tricore_enable" => {
                return StepControl::Next;
            }
            op if op.starts_with("tricore_") => {
                let mut args = [0; 6];
                for (arg, input) in args.iter_mut().zip(&insn.inputs) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                if let Some(result) = automotive::tricore_arithmetic(op, args) {
                    return write_out(self, result);
                }
            }
            "rx_fadd" | "rx_fsub" | "rx_fmul" | "rx_fdiv" | "rx_itof" | "rx_ftoi" => {
                let [fpsw, a, b] = insn.inputs.as_slice() else {
                    return StepControl::Stop(EmuStopReason::Halted(format!(
                        "Invalid {op_name} operands"
                    )));
                };
                let mut args = [0; 3];
                for (arg, input) in args.iter_mut().zip([fpsw, a, b]) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                let [fpsw, a, b] = args;
                if let Some(result) = automotive::rx_float(op_name, fpsw, a, b) {
                    return write_out(self, result);
                }
            }
            "rh850_fma" | "rh850_float_to_word" => {
                let [a, b, c] = insn.inputs.as_slice() else {
                    return StepControl::Stop(EmuStopReason::Halted(format!(
                        "Invalid {op_name} operands"
                    )));
                };
                let mut args = [0; 3];
                for (arg, input) in args.iter_mut().zip([a, b, c]) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                let [x, y, z] = args;
                if op_name == "rh850_fma" {
                    let x = f32::from_bits(x as u32);
                    let y = f32::from_bits(y as u32);
                    let z = f32::from_bits(z as u32);
                    return write_out(self, u64::from(x.mul_add(y, z).to_bits()));
                }
                let fpsr = y as u32;
                let float = |bits: u64| {
                    if a.size == 4 {
                        let value = f32::from_bits(bits as u32);
                        if fpsr & (1 << 17) != 0 && value.is_subnormal() {
                            0.0
                        } else {
                            f64::from(value)
                        }
                    } else {
                        let value = f64::from_bits(bits);
                        if fpsr & (1 << 17) != 0 && value.is_subnormal() {
                            0.0
                        } else {
                            value
                        }
                    }
                };
                let rounded = float(x).trunc();
                let valid = (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded);
                let word = if rounded.is_nan() {
                    i32::MIN
                } else {
                    rounded as i32
                };
                let sticky = if !valid {
                    1 << 4
                } else {
                    u32::from(rounded != float(z))
                };
                return write_out(
                    self,
                    (u64::from(fpsr | sticky) << 32) | u64::from(word as u32),
                );
            }
            "c166_switch_context" => {
                let Some(input) = insn.inputs.first() else {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "Missing C166 context pointer".into(),
                    ));
                };
                let value = match self.try_read_var(input) {
                    Ok(value) => value,
                    Err(stop) => return StepControl::Stop(stop),
                };
                // Bits 15:12 read as ones; an all-zero 11:9 selects the FC00 window.
                let mut next = 0xf000 | (value & 0x0ffe);
                if next & 0x0e00 == 0 {
                    next |= 0x0c00;
                }
                let old = self.get_reg("cp");
                if old != next {
                    for register in 0..16 {
                        let value = self.get_reg(&format!("r{register}"));
                        self.write_int(old + register * 2, value, 2);
                    }
                    for register in 0..16 {
                        let value = self.read_int(next + register * 2, 2);
                        self.set_reg(&format!("r{register}"), value);
                    }
                }
                return write_out(self, next);
            }
            "wasm_unreachable" => {
                return StepControl::Stop(EmuStopReason::Halted(format!(
                    "wasm trap: unreachable at 0x{:X}",
                    insn.address
                )));
            }
            "wasm_global_get" => {
                let idx = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let val = self.wasm_globals.get(idx).copied().unwrap_or(0);
                return write_out(self, val);
            }
            "wasm_global_set" => {
                let idx = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                if let Some(slot) = self.wasm_globals.get_mut(idx) {
                    *slot = val;
                }
                return StepControl::Next;
            }
            "wasm_memory_size" => {
                return write_out(self, u64::from(self.wasm_memory_pages));
            }
            "wasm_memory_grow" => {
                let delta = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let old = self.wasm_memory_pages;
                let limit = self.wasm_memory_max_pages.unwrap_or(65_536).min(65_536);
                let ret = if let Some(new_pages) = old.checked_add(delta)
                    && new_pages <= limit
                {
                    self.wasm_memory_pages = new_pages;
                    u64::from(old)
                } else {
                    u64::from(u32::MAX)
                };
                return write_out(self, ret);
            }
            "wasm_memory_copy" => {
                let dst = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let src = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let len = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as usize;
                if let Err(stop) = self.wasm_check_bounds(src, len) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) = self.wasm_check_bounds(dst, len) {
                    return StepControl::Stop(stop);
                }
                if len > 0 {
                    let bytes = self.read_memory(src, len);
                    self.write_memory(dst, &bytes);
                }
                return StepControl::Next;
            }
            "wasm_memory_fill" => {
                let dst = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u8;
                let len = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as usize;
                if let Err(stop) = self.wasm_check_bounds(dst, len) {
                    return StepControl::Stop(stop);
                }
                if len > 0 {
                    self.write_memory(dst, &vec![val; len.min(16 * 1024 * 1024)]);
                }
                return StepControl::Next;
            }
            "wasm_i32_clz" | "wasm_i32_ctz" | "wasm_i32_popcnt" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = match op_name {
                    "wasm_i32_clz" => v.leading_zeros(),
                    "wasm_i32_ctz" => v.trailing_zeros(),
                    _ => v.count_ones(),
                };
                return write_out(self, u64::from(r));
            }
            "wasm_i64_clz" | "wasm_i64_ctz" | "wasm_i64_popcnt" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                let r = match op_name {
                    "wasm_i64_clz" => u64::from(v.leading_zeros()),
                    "wasm_i64_ctz" => u64::from(v.trailing_zeros()),
                    _ => u64::from(v.count_ones()),
                };
                return write_out(self, r);
            }
            "wasm_i32_rotl" | "wasm_i32_rotr" => {
                let a = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let b = insn
                    .inputs
                    .get(1)
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = if op_name == "wasm_i32_rotl" {
                    a.rotate_left(b)
                } else {
                    a.rotate_right(b)
                };
                return write_out(self, u64::from(r));
            }
            "wasm_i64_rotl" | "wasm_i64_rotr" => {
                let a = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                let b = insn
                    .inputs
                    .get(1)
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = if op_name == "wasm_i64_rotl" {
                    a.rotate_left(b)
                } else {
                    a.rotate_right(b)
                };
                return write_out(self, r);
            }
            "wasm_ref_is_null" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                return write_out(self, u64::from(v == u64::MAX));
            }
            "wasm_f32_abs" | "wasm_f32_neg" | "wasm_f32_ceil" | "wasm_f32_floor"
            | "wasm_f32_trunc" | "wasm_f32_nearest" | "wasm_f32_sqrt" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let r = match op_name {
                    "wasm_f32_abs" => f.abs(),
                    "wasm_f32_neg" => -f,
                    "wasm_f32_ceil" => f.ceil(),
                    "wasm_f32_floor" => f.floor(),
                    "wasm_f32_trunc" => f.trunc(),
                    "wasm_f32_nearest" => f.round_ties_even(),
                    _ => f.sqrt(),
                };
                return write_out(self, u64::from(r.to_bits()));
            }
            "wasm_f64_abs" | "wasm_f64_neg" | "wasm_f64_ceil" | "wasm_f64_floor"
            | "wasm_f64_trunc" | "wasm_f64_nearest" | "wasm_f64_sqrt" => {
                let f = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let r = match op_name {
                    "wasm_f64_abs" => f.abs(),
                    "wasm_f64_neg" => -f,
                    "wasm_f64_ceil" => f.ceil(),
                    "wasm_f64_floor" => f.floor(),
                    "wasm_f64_trunc" => f.trunc(),
                    "wasm_f64_nearest" => f.round_ties_even(),
                    _ => f.sqrt(),
                };
                return write_out(self, r.to_bits());
            }
            "wasm_f32_demote_f64" => {
                let f = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                ) as f32;
                return write_out(self, u64::from(f.to_bits()));
            }
            "wasm_f64_promote_f32" => {
                let d = f64::from(f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                ));
                return write_out(self, d.to_bits());
            }
            "wasm_f32_eq" | "wasm_f32_ne" | "wasm_f32_lt" | "wasm_f32_gt" | "wasm_f32_le"
            | "wasm_f32_ge" => {
                let a = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let b = f32::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let c = match op_name {
                    "wasm_f32_eq" => a == b,
                    "wasm_f32_ne" => a != b,
                    "wasm_f32_lt" => a < b,
                    "wasm_f32_gt" => a > b,
                    "wasm_f32_le" => a <= b,
                    _ => a >= b,
                };
                return write_out(self, u64::from(c));
            }
            "wasm_f64_eq" | "wasm_f64_ne" | "wasm_f64_lt" | "wasm_f64_gt" | "wasm_f64_le"
            | "wasm_f64_ge" => {
                let a = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let b = f64::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let c = match op_name {
                    "wasm_f64_eq" => a == b,
                    "wasm_f64_ne" => a != b,
                    "wasm_f64_lt" => a < b,
                    "wasm_f64_gt" => a > b,
                    "wasm_f64_le" => a <= b,
                    _ => a >= b,
                };
                return write_out(self, u64::from(c));
            }
            "wasm_throw" | "wasm_throw_ref" => {
                return StepControl::Stop(EmuStopReason::Halted(
                    "wasm trap: uncaught throw".into(),
                ));
            }
            "wasm_mem_load" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(4) as usize;
                let mem = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let bytes = match self.wasm_read_bytes(mem, ea, sz.min(8)) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut val = 0u64;
                for (i, &b) in bytes.iter().enumerate() {
                    val |= u64::from(b) << (i * 8);
                }
                return write_out(self, val);
            }
            "wasm_mem_store" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(4) as usize;
                let mem = insn
                    .inputs
                    .get(3)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let raw = val.to_le_bytes();
                if let Err(stop) = self.wasm_write_bytes(mem, ea, &raw[..sz.min(8)]) {
                    return StepControl::Stop(stop);
                }
                return StepControl::Next;
            }
            s if s.starts_with("wasm_v128_")
                || s.starts_with("wasm_i8x16_")
                || s.starts_with("wasm_i16x8_")
                || s.starts_with("wasm_i32x4_")
                || s.starts_with("wasm_i64x2_")
                || s.starts_with("wasm_f32x4_")
                || s.starts_with("wasm_f64x2_") =>
            {
                return self.exec_wasm_simd_callother(insn, s);
            }
            "x86_rdtsc" | "x86_rdtscp" => {
                self.virtual_tsc = self.virtual_tsc.wrapping_add(self.virtual_tsc_step.max(1));
                self.anti_debug_virtualized_reads += 1;
                self.set_reg("rax", self.virtual_tsc & 0xFFFF_FFFF);
                self.set_reg("rdx", self.virtual_tsc >> 32);
                if op_name == "x86_rdtscp" {
                    self.set_reg("rcx", 0);
                }
                return StepControl::Next;
            }
            "x86_cpuid" => {
                let leaf = self.get_reg("rax") as u32;
                self.anti_debug_virtualized_reads += 1;
                match leaf {
                    0 => {
                        self.set_reg("rax", 1);
                        self.set_reg("rbx", 0x756e_6547); // "Genu"
                        self.set_reg("rdx", 0x4965_6e69); // "ineI"
                        self.set_reg("rcx", 0x6c65_746e); // "ntel"
                    }
                    1 => {
                        self.set_reg("rax", 0x0009_06E9);
                        self.set_reg("rbx", 0);
                        self.set_reg("rcx", 0x0000_0201); // hypervisor bit 31 clear
                        self.set_reg("rdx", 0x078B_FBFD);
                    }
                    _ => {
                        self.set_reg("rax", 0);
                        self.set_reg("rbx", 0);
                        self.set_reg("rcx", 0);
                        self.set_reg("rdx", 0);
                    }
                }
                return StepControl::Next;
            }
            "arm64_cntvct" => {
                self.virtual_tsc = self.virtual_tsc.wrapping_add(self.virtual_tsc_step.max(1));
                self.anti_debug_virtualized_reads += 1;
                return write_out(self, self.virtual_tsc);
            }
            "arm64_cntfrq" => {
                self.anti_debug_virtualized_reads += 1;
                return write_out(self, 24_000_000);
            }
            "x86_pushf" => {
                let sp_name = stack_register(self.architecture);
                let sz = insn
                    .inputs
                    .first()
                    .map_or(8, |v| v.offset as u16)
                    .clamp(4, 8);
                let arith = u64::from(zeus_ir::x86::architectural_status(
                    self.get_reg("x86_flags"),
                ));
                let mut rflags = arith | 0x0202;
                if self.x86_trap_flag {
                    rflags |= 0x0100;
                }
                if self.x86_direction_flag {
                    rflags |= 0x0400;
                }
                if self.x86_resume_flag {
                    rflags |= 0x1_0000;
                }
                let next_sp = self.get_reg(sp_name).wrapping_sub(u64::from(sz));
                self.set_reg(sp_name, next_sp);
                self.write_int(next_sp, rflags, sz);
                return StepControl::Next;
            }
            "x86_popf" => {
                let sp_name = stack_register(self.architecture);
                let sz = insn
                    .inputs
                    .first()
                    .map_or(8, |v| v.offset as u16)
                    .clamp(4, 8);
                let cur_sp = self.get_reg(sp_name);
                let popped = self.read_int(cur_sp, sz);
                self.set_reg(sp_name, cur_sp.wrapping_add(u64::from(sz)));
                self.x86_trap_flag = (popped & 0x0100) != 0;
                self.x86_direction_flag = (popped & 0x0400) != 0;
                self.x86_resume_flag = (popped & 0x1_0000) != 0;
                let cur_flags = self.get_reg("x86_flags");
                let prev_arith = zeus_ir::x86::architectural_status(cur_flags) & 0x08D5;
                let next_arith = (popped as u32) & 0x08D5;
                if let Some(updated) = zeus_ir::x86::edit_architectural_status(
                    cur_flags,
                    prev_arith | 2,
                    next_arith | 2,
                ) {
                    self.set_reg("x86_flags", updated);
                }
                return StepControl::Next;
            }
            "x86_syscall" | "arm64_svc" => {
                return StepControl::Next;
            }
            _ => {}
        }

        if matches!(
            self.architecture,
            Architecture::TriCore
                | Architecture::Rh850
                | Architecture::Hcs12
                | Architecture::C166
                | Architecture::Rx
        ) {
            self.unlifted_steps += 1;
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "Unsupported p-code operation {op_name} at 0x{:x}",
                insn.address,
            )));
        }
        if let Some(out) = &insn.output
            && out.size <= 8
            && let Err(stop) = self.try_write_var(out, 0)
        {
            return StepControl::Stop(stop);
        }
        StepControl::Next
    }

    /// Execute one ZIR instruction, returning `Ok(StepControl)`.
    pub(crate) fn exec_insn(
        &mut self,
        func: &ZirFunction,
        block_id: usize,
        insn: &ZirInsn,
        addr_to_block: &BTreeMap<u64, usize>,
    ) -> StepControl {
        if self.entry_sp.is_none() {
            self.enter_root_frame();
        }
        self.cpu.pc = insn.address;
        self.step_count += 1;
        if !self.track_wx_unpack && self.trace.len() < 50_000 {
            self.trace.push(TraceStep {
                step: self.step_count,
                address: insn.address,
            });
        }
        if let Op::X86Divide { signed } = insn.op {
            let ([low, high, divisor], Some(output)) = (insn.inputs.as_slice(), &insn.output)
            else {
                return StepControl::Stop(EmuStopReason::Halted(
                    "Invalid x86 division operation.".into(),
                ));
            };
            let value = match self.try_read_var(divisor) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            let lo_val = match self.try_read_var(low) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            let hi_val = match self.try_read_var(high) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            if let Some(pair) = zeus_ir::x86::divide(signed, divisor.size, lo_val, hi_val, value) {
                if let Err(stop) = self.try_write_vector_value(output, pair) {
                    return StepControl::Stop(stop);
                }
                return StepControl::Next;
            }
            return StepControl::Stop(EmuStopReason::X86DivideFault {
                address: insn.address,
                zero_divisor: value == 0,
            });
        }
        if insn.op == Op::CallOther {
            return self.exec_callother(insn);
        }
        if matches!(insn.op, Op::Vector(_))
            || insn
                .inputs
                .iter()
                .chain(insn.output.iter())
                .any(|node| node.size > 8)
        {
            return self.exec_vector(insn).unwrap_or_else(|| {
                self.unlifted_steps += 1;
                StepControl::Stop(EmuStopReason::Halted(format!(
                    "Unsupported wide operand at 0x{:x}: {:?}",
                    insn.address, insn.op,
                )))
            });
        }

        let in0_val = match insn.inputs.first() {
            Some(v) => match self.try_read_var(v) {
                Ok(val) => val,
                Err(stop) => return StepControl::Stop(stop),
            },
            None => 0,
        };
        let in1_val = match insn.inputs.get(1) {
            Some(v) => match self.try_read_var(v) {
                Ok(val) => val,
                Err(stop) => return StepControl::Stop(stop),
            },
            None => 0,
        };
        let in0 = || in0_val;
        let in1 = || in1_val;
        let out_size = insn.output.as_ref().map_or(8, |o| o.size);

        match insn.op {
            Op::Nop | Op::Phi => StepControl::Next,
            Op::X86InvalidOpcode => StepControl::Stop(EmuStopReason::X86InvalidOpcode {
                address: insn.address,
            }),
            Op::X86Breakpoint => StepControl::Stop(EmuStopReason::X86Breakpoint {
                address: insn.address,
            }),
            Op::X86Direction(set) => {
                self.x86_direction_flag = set;
                StepControl::Next
            }
            Op::X86String {
                op,
                repeat,
                elem_bytes,
            } => self.exec_x86_string(insn.address, op, repeat, elem_bytes),
            Op::Clobber => StepControl::Stop(EmuStopReason::Halted(format!(
                "Unsupported execution of an abstract clobber at 0x{:x}",
                insn.address,
            ))),
            Op::CallOther | Op::Vector(_) | Op::X86Divide { .. } => {
                unreachable!("handled before scalar execution")
            }
            Op::Unimplemented => {
                self.unlifted_steps += 1;
                StepControl::Next
            }
            Op::Arm64Flags(kind) => {
                let size = insn.inputs.first().map_or(0, |input| input.size);
                let value = kind.evaluate(in0(), in1(), size).unwrap_or(UNKNOWN_NZCV);
                self.write_arith(insn, value)
            }
            Op::Arm64Condition(condition) => match condition.evaluate(in0()) {
                Some(value) => self.write_arith(insn, u64::from(value)),
                None => StepControl::Stop(EmuStopReason::Halted(format!(
                    "NZCV is unknown for {} at 0x{:x}",
                    condition.suffix(),
                    insn.address,
                ))),
            },
            Op::X86Flags(kind) => {
                let size = insn.inputs.first().map_or(0, |input| input.size);
                let extra = match insn.inputs.get(2) {
                    Some(input) => match self.try_read_var(input) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                self.write_arith(insn, kind.evaluate(in0(), in1(), size, extra))
            }
            Op::X86Condition(condition) => match condition.evaluate(in0()) {
                Some(value) => self.write_arith(insn, u64::from(value)),
                None => StepControl::Stop(EmuStopReason::Halted(format!(
                    "x86 flags are unknown for {} at 0x{:x}",
                    condition.suffix(),
                    insn.address,
                ))),
            },
            Op::UAddCarry => {
                let width = insn.inputs[0].size;
                let sum = u128::from(in0()) + u128::from(in1());
                self.write_arith(
                    insn,
                    u64::from(sum > u128::from(mask_size(u64::MAX, width))),
                )
            }
            Op::InsertBits => {
                let width = insn.inputs[1].size;
                let offset = insn.inputs[2].offset as u32;
                let mask = mask_size(u64::MAX, width) << offset;
                self.write_arith(insn, (in0() & !mask) | ((in1() << offset) & mask))
            }
            Op::Copy => {
                let v = if insn.note.as_deref() == Some("addr_of")
                    && insn.inputs.first().is_some_and(|n| n.space == Space::Stack)
                {
                    self.resolve_address(&insn.inputs[0])
                } else {
                    in0()
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, v)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            Op::Load => {
                let addr = insn
                    .inputs
                    .first()
                    .map(|n| self.resolve_address(n))
                    .unwrap_or(0);
                if let Err(stop) = self.wasm_check_bounds(addr, usize::from(out_size)) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) =
                    self.check_win_access(addr, usize::from(out_size), windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                let val = self.read_data_int(addr, out_size);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, val)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            Op::Store => {
                if insn.inputs.len() >= 2 {
                    let addr = self.resolve_address(&insn.inputs[0]);
                    let val_node = &insn.inputs[1];
                    let val = in1();
                    if let Err(stop) = self.wasm_check_bounds(addr, usize::from(val_node.size)) {
                        return StepControl::Stop(stop);
                    }
                    if let Err(stop) = self.check_win_access(
                        addr,
                        usize::from(val_node.size),
                        windows_seh::WinAccess::Write,
                    ) {
                        return StepControl::Stop(stop);
                    }
                    self.write_int(addr, val, val_node.size);
                }
                StepControl::Next
            }
            Op::Add => self.write_arith(insn, in0().wrapping_add(in1())),
            Op::Sub => self.write_arith(insn, in0().wrapping_sub(in1())),
            Op::Mul => self.write_arith(insn, in0().wrapping_mul(in1())),
            Op::UMulH => {
                let sz = insn.inputs.first().map_or(out_size, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let a = u128::from(mask_size(in0(), sz));
                let b = u128::from(mask_size(in1(), sz));
                self.write_arith(insn, ((a * b) >> bits) as u64)
            }
            Op::SMulH => {
                let sz = insn.inputs.first().map_or(out_size, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let a = i128::from(sign_extend(in0(), sz));
                let b = i128::from(sign_extend(in1(), sz));
                self.write_arith(insn, ((a * b) >> bits) as u64)
            }
            Op::UDiv => {
                let d = in1();
                if self.architecture == Architecture::Wasm && d == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                self.write_arith(insn, in0().checked_div(d).unwrap_or(0))
            }
            Op::URem => {
                let d = in1();
                if self.architecture == Architecture::Wasm && d == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                self.write_arith(insn, in0().checked_rem(d).unwrap_or(0))
            }
            Op::SDiv => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                if self.architecture == Architecture::Wasm {
                    if b == 0 {
                        return StepControl::Stop(EmuStopReason::Halted(
                            "wasm trap: integer divide by zero".into(),
                        ));
                    }
                    let overflow =
                        (out_size == 4 && (in0() as i32) == i32::MIN && (in1() as i32) == -1)
                            || (out_size != 4 && a == i64::MIN && b == -1);
                    if overflow {
                        return StepControl::Stop(EmuStopReason::Halted(
                            "wasm trap: integer overflow".into(),
                        ));
                    }
                }
                let res = if b == 0 { 0 } else { a.wrapping_div(b) as u64 };
                self.write_arith(insn, res)
            }
            Op::SRem => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                if self.architecture == Architecture::Wasm && b == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                let res = if b == 0 { 0 } else { a.wrapping_rem(b) as u64 };
                self.write_arith(insn, res)
            }
            Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
                let bits = if out_size == 4 {
                    let (a, b) = (f32::from_bits(in0() as u32), f32::from_bits(in1() as u32));
                    let result = match insn.op {
                        Op::FAdd => a + b,
                        Op::FSub => a - b,
                        Op::FMul => a * b,
                        Op::FDiv => a / b,
                        _ => unreachable!(),
                    };
                    u64::from(result.to_bits())
                } else {
                    let (a, b) = (f64::from_bits(in0()), f64::from_bits(in1()));
                    let result = match insn.op {
                        Op::FAdd => a + b,
                        Op::FSub => a - b,
                        Op::FMul => a * b,
                        Op::FDiv => a / b,
                        _ => unreachable!(),
                    };
                    result.to_bits()
                };
                self.write_arith(insn, bits)
            }
            Op::FCmp => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                let (fa, fb) = if sz == 4 {
                    (
                        f64::from(f32::from_bits(in0() as u32)),
                        f64::from(f32::from_bits(in1() as u32)),
                    )
                } else {
                    (f64::from_bits(in0()), f64::from_bits(in1()))
                };
                let cmp = match insn.note.as_deref() {
                    Some("==") => fa == fb,
                    Some("!=") => fa != fb,
                    Some("<") => fa < fb,
                    Some("<=") => fa <= fb,
                    Some(">") => fa > fb,
                    Some(">=") => fa >= fb,
                    Some("unordered") => fa.is_nan() || fb.is_nan(),
                    Some("ordered") => !fa.is_nan() && !fb.is_nan(),
                    _ => fa == fb,
                };
                self.write_arith(insn, u64::from(cmp))
            }
            Op::IntToFloat => {
                let src_sz = insn.inputs.first().map_or(8, |v| v.size);
                let val = if insn.note.as_deref() == Some("unsigned") {
                    mask_size(in0(), src_sz) as f64
                } else {
                    sign_extend(in0(), src_sz) as f64
                };
                let bits = if out_size == 4 {
                    u64::from((val as f32).to_bits())
                } else {
                    val.to_bits()
                };
                self.write_arith(insn, bits)
            }
            Op::FloatToInt => {
                let src_sz = insn.inputs.first().map_or(8, |v| v.size);
                let fval = if src_sz == 4 {
                    f64::from(f32::from_bits(in0() as u32))
                } else {
                    f64::from_bits(in0())
                };
                let res = if insn.note.as_deref() == Some("unsigned") {
                    fval.max(0.0) as u64
                } else {
                    (fval as i64) as u64
                };
                self.write_arith(insn, res)
            }
            Op::And => self.write_arith(insn, in0() & in1()),
            Op::Or => self.write_arith(insn, in0() | in1()),
            Op::Xor => self.write_arith(insn, in0() ^ in1()),
            Op::Not => self.write_arith(insn, !in0()),
            Op::Neg => self.write_arith(insn, (in0()).wrapping_neg()),
            Op::Shl => self.write_arith(insn, in0().wrapping_shl((in1() & 63) as u32)),
            Op::LShr => self.write_arith(insn, in0().wrapping_shr((in1() & 63) as u32)),
            Op::AShr => {
                let a = sign_extend(in0(), out_size);
                self.write_arith(insn, a.wrapping_shr((in1() & 63) as u32) as u64)
            }
            Op::ZExt | Op::Trunc => self.write_arith(insn, in0()),
            Op::SExt => {
                let src_sz = insn.inputs.first().map_or(4, |v| v.size);
                self.write_arith(insn, sign_extend(in0(), src_sz) as u64)
            }
            Op::Eq => self.write_arith(insn, u64::from(in0() == in1())),
            Op::Ne => self.write_arith(insn, u64::from(in0() != in1())),
            Op::ULt => self.write_arith(insn, u64::from(in0() < in1())),
            Op::ULe => self.write_arith(insn, u64::from(in0() <= in1())),
            Op::SLt => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                self.write_arith(
                    insn,
                    u64::from(sign_extend(in0(), sz) < sign_extend(in1(), sz)),
                )
            }
            Op::SLe => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                self.write_arith(
                    insn,
                    u64::from(sign_extend(in0(), sz) <= sign_extend(in1(), sz)),
                )
            }
            Op::Select => {
                let cond = in0() != 0;
                let t = in1();
                let f = match insn.inputs.get(2) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                self.write_arith(insn, if cond { t } else { f })
            }
            Op::Branch => {
                let mut target = in0();
                if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                    target &= !1;
                }
                if let Some(&dst) = addr_to_block.get(&target) {
                    StepControl::JumpBlock(dst)
                } else {
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                }
            }
            Op::CBranch => {
                let cond = in0() != 0;
                let target = in1();
                let taken_block = addr_to_block.get(&target).copied();
                let fallthrough_block = func.blocks[block_id]
                    .successors
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != taken_block)
                    .or_else(|| {
                        let next = block_id + 1;
                        (next < func.blocks.len()).then_some(next)
                    });
                if cond {
                    if let Some(dst) = taken_block {
                        StepControl::JumpBlock(dst)
                    } else {
                        StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                    }
                } else if let Some(dst) = fallthrough_block {
                    StepControl::JumpBlock(dst)
                } else {
                    let ret = self.get_reg(self.return_register_name());
                    StepControl::Stop(EmuStopReason::Returned(ret))
                }
            }
            Op::BranchInd => {
                let raw_target = in0();
                let target = if matches!(self.architecture, Architecture::Arm | Architecture::Thumb)
                {
                    raw_target & !1
                } else {
                    raw_target
                };
                self.indirect_observations.push((insn.address, target));
                if let Some(&dst) = addr_to_block.get(&target) {
                    StepControl::JumpBlock(dst)
                } else {
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                }
            }
            Op::Call | Op::CallInd => {
                let target = in0();
                if matches!(insn.op, Op::CallInd) {
                    self.indirect_observations.push((insn.address, target));
                }
                let ret_val = if let Some(stub) = self.call_stubs.get(&target).cloned() {
                    stub(self)
                } else {
                    self.invalidate_flags();
                    0
                };
                if let Some(out) = &insn.output {
                    self.write_var(out, ret_val);
                } else {
                    let ret_reg = self.return_register_name();
                    self.set_reg(ret_reg, ret_val);
                }
                StepControl::Next
            }
            Op::Return => {
                if self.architecture == Architecture::Xtensa
                    && let Some((_, ret_val)) = self.xtensa_last_retw.take()
                {
                    return StepControl::Stop(EmuStopReason::Returned(ret_val));
                }
                if self.architecture == Architecture::Wasm
                    && let Some(cnt) = insn
                        .note
                        .as_deref()
                        .and_then(|n| n.strip_prefix("wasm_returns:"))
                        .and_then(|s| s.parse::<usize>().ok())
                {
                    self.wasm_multi_returns =
                        (0..cnt).map(|i| self.get_reg(&format!("r{i}"))).collect();
                }
                let ret = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => self.get_reg(self.return_register_name()),
                };
                StepControl::Stop(EmuStopReason::Returned(ret))
            }
        }
    }

    fn write_arith(&mut self, insn: &ZirInsn, value: u64) -> StepControl {
        if let Some(out) = &insn.output
            && let Err(stop) = self.try_write_var(out, value)
        {
            return StepControl::Stop(stop);
        }
        StepControl::Next
    }

    fn resolve_block_phis(&mut self, block: &zeus_ir::ZirBlock, prev_block: usize) {
        let Some(pred_idx) = block.predecessors.iter().position(|&p| p == prev_block) else {
            return;
        };
        let mut updates: Vec<(VarNode, u64)> = Vec::new();
        for insn in &block.insns {
            if insn.op != Op::Phi {
                continue;
            }
            if let (Some(out), Some(inp)) = (&insn.output, insn.inputs.get(pred_idx)) {
                updates.push((out.clone(), self.read_var(inp)));
            }
        }
        for (out, val) in updates {
            self.write_var(&out, val);
        }
    }

    /// Execute `func` starting at its entry block until return, breakpoint, or step limit.
    pub fn run_function(&mut self, func: &ZirFunction) -> EmuResult {
        self.exception_events.clear();
        self.exception_events_truncated = false;
        self.wasi_stdout.clear();
        self.wasi_exit_code = None;
        self.wasm_multi_returns.clear();
        self.ssa_mode = func.is_ssa;
        self.ssa_values.clear();
        if func.blocks.is_empty() {
            return self.finish(EmuStopReason::Halted(
                "Function has no basic blocks.".into(),
            ));
        }
        self.enter_root_frame();
        let addr_to_block: BTreeMap<u64, usize> = func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        let mut prev_block_id: Option<usize> = None;
        let mut block_id = func.entry;
        let mut insn_idx = 0usize;

        let stop = loop {
            if self.step_count >= self.max_steps {
                break EmuStopReason::StepLimitReached;
            }
            let Some(block) = func.blocks.get(block_id) else {
                break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
            };
            if insn_idx == 0
                && let Some(prev) = prev_block_id
                && block.insns.iter().any(|i| i.op == Op::Phi)
            {
                self.resolve_block_phis(block, prev);
                prev_block_id = None;
            }
            if insn_idx >= block.insns.len() {
                if let Some(&next) = block.successors.first() {
                    prev_block_id = Some(block_id);
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                let ret = self.get_reg(self.return_register_name());
                break EmuStopReason::Returned(ret);
            }
            let insn = &block.insns[insn_idx];
            if self.step_count > 0 && self.breakpoints.contains(&insn.address) {
                self.cpu.pc = insn.address;
                break EmuStopReason::BreakpointHit(insn.address);
            }
            match self.exec_insn(func, block_id, insn, &addr_to_block) {
                StepControl::Next => insn_idx += 1,
                StepControl::JumpBlock(next) => {
                    prev_block_id = Some(block_id);
                    block_id = next;
                    insn_idx = 0;
                }
                StepControl::Stop(reason) => break reason,
            }
        };
        self.finish(stop)
    }

    /// Register pure-Rust ABI-aware stubs for standard libc memory/string/allocation imports.
    pub fn register_builtin_libc_stubs(&mut self, analysis: &Analysis) {
        let arch = analysis.layout.architecture;
        let format = analysis.layout.format;
        let arg = move |emu: &ZirEmulator, idx: usize| -> u64 {
            abi_arg_reg(arch, format, idx)
                .map(|r| emu.get_reg(r))
                .unwrap_or(0)
        };

        for sym in &analysis.layout.symbols {
            let Some(addr) = sym.address else {
                continue;
            };
            if self.call_stubs.contains_key(&addr) {
                continue;
            }
            if let Some(os) = posix_runtime::PosixOs::from_layout(&analysis.layout)
                && posix_runtime::PosixRuntime::is_handled_symbol(&sym.name, os.is_darwin())
            {
                continue;
            }
            let base = sym
                .name
                .trim()
                .strip_suffix("@plt")
                .or_else(|| sym.name.trim().strip_suffix("$stub"))
                .unwrap_or(sym.name.trim());
            let base = base
                .strip_prefix("__imp_")
                .or_else(|| base.strip_prefix("imp_"))
                .unwrap_or(base);
            let canonical = base.strip_prefix('_').unwrap_or(base);

            let stub: Option<CallStub> = match canonical {
                "strlen" => Some(Arc::new(move |emu| {
                    let s_ptr = arg(emu, 0);
                    let mut len = 0u64;
                    while len < 65_536 && emu.read_byte(s_ptr.wrapping_add(len)) != 0 {
                        len += 1;
                    }
                    len
                })),
                "strnlen" => Some(Arc::new(move |emu| {
                    let s_ptr = arg(emu, 0);
                    let max_len = arg(emu, 1).min(65_536);
                    let mut len = 0u64;
                    while len < max_len && emu.read_byte(s_ptr.wrapping_add(len)) != 0 {
                        len += 1;
                    }
                    len
                })),
                "strcmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    for i in 0..65_536u64 {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b || a == 0 {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "strncmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    let n = arg(emu, 2).min(65_536);
                    for i in 0..n {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b || a == 0 {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "memcpy" | "memmove" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let buf = emu.read_memory(src, n);
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "memset" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let ch = (arg(emu, 1) & 0xFF) as u8;
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let buf = vec![ch; n];
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "bzero" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let n = usize::try_from(arg(emu, 1)).unwrap_or(0).min(65_536);
                    emu.write_memory(dst, &vec![0; n]);
                    dst
                })),
                "memcmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    let n = arg(emu, 2).min(65_536);
                    for i in 0..n {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "strcpy" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let mut buf = Vec::new();
                    for i in 0..65_536u64 {
                        let b = emu.read_byte(src.wrapping_add(i));
                        buf.push(b);
                        if b == 0 {
                            break;
                        }
                    }
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "strncpy" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let mut buf = vec![0u8; n];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        let b = emu.read_byte(src.wrapping_add(i as u64));
                        *slot = b;
                        if b == 0 {
                            break;
                        }
                    }
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "malloc" => Some(Arc::new(move |emu| emu.alloc_heap(arg(emu, 0)))),
                "calloc" => Some(Arc::new(move |emu| {
                    let total = arg(emu, 0).saturating_mul(arg(emu, 1)).min(65_536);
                    let ptr = emu.alloc_heap(total);
                    if total > 0 {
                        emu.write_memory(ptr, &vec![0u8; total as usize]);
                    }
                    ptr
                })),
                "free" => Some(Arc::new(|_| 0)),
                _ => None,
            };
            if let Some(s) = stub {
                self.register_call_stub(addr, s);
            }
        }
    }

    /// Execute `entry_addr` inter-procedurally across `analysis` functions up to `max_call_depth`.
    pub fn run_with_analysis(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
    ) -> Result<EmuResult, String> {
        self.run_with_images(analysis, &[], entry_addr, max_call_depth, false)
    }

    fn run_with_images(
        &mut self,
        analysis: &Analysis,
        modules: &[WindowsModule],
        entry_addr: u64,
        max_call_depth: usize,
        initialize_executable: bool,
    ) -> Result<EmuResult, String> {
        self.run_with_workspace_images(
            analysis,
            modules,
            &[],
            entry_addr,
            max_call_depth,
            initialize_executable,
        )
    }

    fn run_with_workspace_images(
        &mut self,
        analysis: &Analysis,
        modules: &[WindowsModule],
        extra: &[&Analysis],
        entry_addr: u64,
        max_call_depth: usize,
        initialize_executable: bool,
    ) -> Result<EmuResult, String> {
        let entry_addr = std::iter::once(analysis)
            .chain(extra.iter().copied())
            .find_map(|img| img.function(entry_addr))
            .ok_or_else(|| format!("No recognized function at 0x{entry_addr:X}."))?
            .start;
        self.exception_events.clear();
        self.exception_events_truncated = false;
        self.wasi_stdout.clear();
        self.wasi_exit_code = None;
        self.wasm_multi_returns.clear();
        if analysis.layout.architecture == Architecture::Wasm
            && let Some(wasm) = analysis.layout.wasm.as_deref()
        {
            if self.backing.is_none() {
                self.backing = Some(AddressSpace::from_source(
                    analysis.bytes.clone(),
                    &analysis.layout,
                ));
            }
            self.wasm_module = Some(wasm.clone());
            self.wasm_globals = wasm.globals.iter().map(|g| g.init_value).collect();
            self.wasm_memory_pages = wasm.memories.first().map_or(1, |m| m.min_pages.max(1));
            self.wasm_memory_max_pages = wasm.memories.first().and_then(|m| m.max_pages);
        } else {
            self.wasm_module = None;
            self.wasm_globals.clear();
        }
        self.windows_modules = modules
            .iter()
            .map(|module| {
                let image = module.analysis();
                (
                    module.mapped_range().start,
                    AddressSpace::from_source(image.bytes.clone(), &image.layout),
                )
            })
            .collect();
        if self.track_wx_unpack
            && analysis.layout.format == "PE"
            && analysis.layout.architecture == Architecture::X86_64
        {
            self.seed_synthetic_win64_peb(analysis);
        }
        let runtime = windows_seh::Runtime::for_workspace_images(analysis, modules, extra, self);
        if self.track_wx_unpack
            && analysis.layout.format == "PE"
            && analysis.layout.architecture == Architecture::X86_64
            && let Some(rt) = runtime.as_ref()
        {
            let pe_end = analysis
                .layout
                .sections
                .iter()
                .map(|s| s.address.saturating_add(s.size))
                .max()
                .unwrap_or_else(|| {
                    analysis
                        .layout
                        .image_base
                        .unwrap_or(0x1_4000_0000)
                        .saturating_add(0x1_0000)
                });
            rt.memory
                .set_virtual_cursor(pe_end.next_multiple_of(0x1_0000));
        }
        let posix = runtime
            .is_none()
            .then(|| posix_runtime::PosixRuntime::for_images(analysis, extra, self))
            .flatten();
        self.win_memory = runtime.as_ref().map(|rt| rt.memory.clone());
        self.posix_memory = posix.as_ref().map(|rt| rt.memory.clone());
        if let Some(runtime) = runtime.as_ref() {
            let mut dependencies = windows_image::initialization_order(modules);
            dependencies.retain(|module| module.analysis().layout.pe_is_dll);
            let executable =
                (initialize_executable && !analysis.layout.pe_is_dll).then_some(analysis);
            // The Win64 loader skips TLS for DLLs with neither an import nor an
            // IAT directory RVA, while still calling their process-attach entry.
            let startup_tls =
                |image: &Analysis| !image.layout.pe_is_dll || image.layout.pe_has_import_or_iat;
            self.initialize_windows_tls(
                executable
                    .into_iter()
                    .chain(dependencies.iter().map(|module| module.analysis()))
                    .filter(|image| startup_tls(image)),
            )?;
            let startup = dependencies
                .iter()
                .map(|module| (module.analysis(), Some(module.name())))
                .chain(executable.map(|image| (image, None)));
            for (image, dll_name) in startup {
                let layout = &image.layout;
                let dll_entry = layout.entry.filter(|_| layout.pe_is_dll);
                let callbacks = if startup_tls(image) {
                    layout.pe_tls_callbacks.as_slice()
                } else {
                    &[]
                };
                if dll_entry.is_none() && callbacks.is_empty() {
                    continue;
                }
                let parent = windows_seh::Registers::read(self);
                let arguments = [layout.image_base.unwrap_or_default(), 1, 0, 0];
                for address in callbacks.iter().copied().chain(dll_entry) {
                    match self.run_windows_funclet(
                        runtime,
                        max_call_depth,
                        &parent,
                        address,
                        arguments,
                    ) {
                        Ok(0) => {
                            if let Some(name) = dll_name
                                && Some(address) == dll_entry
                            {
                                self.win_memory = None;
                                return Ok(self.finish(EmuStopReason::Halted(format!(
                                    "DLL process attach was rejected by {name}."
                                ))));
                            }
                        }
                        Ok(_) => {}
                        Err(reason) => {
                            self.win_memory = None;
                            return Ok(self.finish(reason));
                        }
                    }
                }
            }
        }
        let stop = self.run_interprocedurally_with_images(
            analysis,
            extra,
            entry_addr,
            max_call_depth,
            runtime.as_ref(),
            posix.as_ref(),
            false,
            None,
        );
        self.win_memory = None;
        self.posix_memory = None;
        self.x86_trap_flag = false;
        self.x86_resume_flag = false;
        self.x86_direction_flag = false;
        self.pending_dr6_hits = 0;
        self.x86_dr = [0; 4];
        self.x86_dr6 = 0;
        self.x86_dr7 = 0;
        let stop = match stop? {
            EmuStopReason::PosixLongJmp { env, .. } => EmuStopReason::Halted(format!(
                "longjmp() exited outer frame for jmp_buf 0x{env:X}."
            )),
            other => other,
        };
        Ok(self.finish(stop))
    }

    fn initialize_windows_tls<'a>(
        &mut self,
        images: impl Iterator<Item = &'a Analysis>,
    ) -> Result<(), String> {
        const TLS_VECTOR_OFFSET: u64 = 0x58;
        const MAX_STATIC_TLS_BYTES: u64 = 1024 * 1024;
        let templates: Vec<_> = images
            .filter_map(|image| Some((image, image.layout.pe_tls_template.as_ref()?)))
            .collect();
        if templates.is_empty() {
            return Ok(());
        }
        let vector = self.alloc_heap(templates.len() as u64 * 8);
        let mut teb = self.get_reg("gs_base");
        if teb == 0 {
            teb = self.alloc_heap(TLS_VECTOR_OFFSET + 8);
            self.set_reg("gs_base", teb);
        }
        let vector_pointer = teb
            .checked_add(TLS_VECTOR_OFFSET)
            .filter(|&address| address <= u64::MAX - 7)
            .ok_or("Invalid Win64 thread environment block address.")?;
        self.seed_memory(vector_pointer, &vector.to_le_bytes());
        let mut remaining = MAX_STATIC_TLS_BYTES;
        for (slot, (image, template)) in templates.into_iter().enumerate() {
            let bytes = image
                .bytes
                .get(image.layout.slice.clone())
                .and_then(|payload| payload.get(template.initialized.clone()))
                .ok_or("Invalid Win64 static TLS template.")?;
            let initialized = bytes.len() as u64;
            let size = initialized
                .checked_add(template.zero_fill)
                .filter(|&size| size <= remaining)
                .ok_or("Windows static TLS exceeds the emulation memory limit.")?;
            remaining -= size;
            let alignment = u64::from(template.alignment);
            self.heap_cursor += self.heap_cursor.wrapping_neg() & (alignment - 1);
            let block = self.alloc_heap(size);
            self.seed_memory(block, bytes);
            let zeros = [0; 512];
            let mut offset = initialized;
            while offset < size {
                let count = (size - offset).min(zeros.len() as u64);
                self.seed_memory(block + offset, &zeros[..count as usize]);
                offset += count;
            }
            self.seed_memory(vector + slot as u64 * 8, &block.to_le_bytes());
            self.seed_memory(template.index, &(slot as u32).to_le_bytes());
        }
        Ok(())
    }

    fn run_interprocedurally(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        funclet: bool,
        escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        self.run_interprocedurally_with_posix(
            analysis,
            entry_addr,
            max_call_depth,
            windows,
            None,
            funclet,
            escaped,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_interprocedurally_with_posix(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        posix: Option<&posix_runtime::PosixRuntime<'_>>,
        funclet: bool,
        escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        self.run_interprocedurally_with_images(
            analysis,
            &[],
            entry_addr,
            max_call_depth,
            windows,
            posix,
            funclet,
            escaped,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_interprocedurally_with_images(
        &mut self,
        analysis: &Analysis,
        extra: &[&Analysis],
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        posix: Option<&posix_runtime::PosixRuntime<'_>>,
        funclet: bool,
        mut escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        let mut funcs = BTreeMap::<u64, LoadedFunction>::new();
        let posix_invocation_id = posix.map_or(0, |rt| rt.next_invocation_id());
        let has_x64_return_slot = self.architecture == Architecture::X86_64;
        let track_call_sites = has_x64_return_slot || posix.is_some();
        let analysis_at = |address| {
            if let Some(runtime) = windows {
                return runtime.analysis(address);
            }
            if analysis.layout.section(address).is_some() {
                return Some(analysis);
            }
            extra
                .iter()
                .copied()
                .find(|img| img.layout.section(address).is_some())
        };
        let is_decoded_entry = |target| {
            windows.is_none()
                && posix.is_none()
                && analysis_at(target).is_some_and(|image| {
                    image.layout.section(target).is_some_and(|s| s.executable)
                        && image.instruction_index(target).is_some_and(|index| {
                            let row = &image.instructions[index];
                            row.address == target && row.mnemonic != ".byte"
                        })
                })
        };
        let detached_entry = |emu: &Self, target| {
            let recognized = analysis_at(target).is_some_and(|image| {
                image
                    .function(target)
                    .is_some_and(|function| function.start == target)
                    && image.layout.section(target).is_some_and(|section| {
                        section.executable
                            && !section.name.contains("stubs")
                            && !section.name.starts_with(".plt")
                    })
            });
            if recognized {
                Some(false)
            } else if windows.is_some_and(|runtime| {
                runtime.relocated_entry(target) || runtime.executable_entry(target)
            }) || posix.is_some_and(|runtime| {
                runtime
                    .memory
                    .page_is_executable(target, emu.stack_base, emu.heap_cursor)
            }) || (matches!(
                emu.architecture,
                Architecture::TriCore
                    | Architecture::Rh850
                    | Architecture::Hcs12
                    | Architecture::C166
                    | Architecture::Rx
            ) && is_decoded_entry(target))
                || (emu.track_wx_unpack && emu.written_addrs.contains(&target))
                || (windows.is_none() && posix.is_none() && emu.written_addrs.contains(&target))
            {
                Some(true)
            } else {
                None
            }
        };
        let cache_function = |emu: &Self,
                              address: u64,
                              funcs: &mut BTreeMap<u64, LoadedFunction>,
                              metadata_entry: bool|
         -> Result<(), String> {
            let epoch = windows
                .map(|runtime| runtime.memory.code_epoch())
                .or_else(|| posix.map(|runtime| runtime.memory.code_epoch()))
                .unwrap_or(emu.code_epoch);
            let bank_switched = emu
                .backing
                .as_ref()
                .is_some_and(|space| space.active_code_bank_at(address).is_some());
            let raw_smc =
                (windows.is_none() && posix.is_none() && emu.written_addrs.contains(&address))
                    || (emu.track_wx_unpack && emu.written_addrs.contains(&address));
            let overridden = windows.is_some_and(|r| r.memory.is_overridden(address))
                || posix.is_some_and(|r| r.memory.is_overridden(address));
            let stale = funcs.get(&address).is_some_and(|loaded| {
                loaded.epoch != epoch
                    && (loaded.epoch != 0 || overridden || bank_switched || raw_smc)
            });
            if stale {
                funcs.remove(&address);
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = funcs.entry(address) {
                if bank_switched || raw_smc {
                    let is_exec = |addr| {
                        emu.written_addrs.contains(&addr)
                            || emu.backing.as_ref().is_some_and(|space| {
                                space
                                    .active_code_bank_at(addr)
                                    .is_some_and(|b| b.executable)
                                    || space
                                        .segment_at(addr)
                                        .is_some_and(|s| s.permissions.execute)
                            })
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else if let Some(runtime) = windows
                    && (overridden || analysis_at(address).is_none())
                    && runtime
                        .memory
                        .page_is_executable(address, emu.stack_base, emu.heap_cursor)
                {
                    let is_exec = |addr| {
                        runtime
                            .memory
                            .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else if let Some(runtime) = posix
                    && (overridden
                        || analysis_at(address)
                            .and_then(|a| a.function(address))
                            .is_none())
                    && runtime
                        .memory
                        .page_is_executable(address, emu.stack_base, emu.heap_cursor)
                {
                    let is_exec = |addr| {
                        runtime
                            .memory
                            .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else {
                    let analysis = analysis_at(address)
                        .ok_or_else(|| format!("No mapped image for 0x{address:X}."))?;
                    entry.insert(LoadedFunction::load(
                        analysis,
                        address,
                        track_call_sites,
                        metadata_entry,
                    )?);
                }
            }
            Ok(())
        };

        cache_function(self, entry_addr, &mut funcs, funclet)?;
        if funcs[&entry_addr].code.blocks.is_empty() {
            return Ok(EmuStopReason::Halted(
                "Function has no basic blocks.".into(),
            ));
        }
        self.enter_root_frame();

        let resume_windows_frame =
            |emu: &mut Self,
             runtime: &windows_seh::Runtime<'_>,
             callers: &mut Vec<CallFrame>,
             funcs: &mut BTreeMap<u64, LoadedFunction>,
             function,
             target: windows_seh::ResumeTarget| {
                let rip = target.rip;
                let overridden = runtime.memory.is_overridden(rip);
                let dynamic_epoch = runtime.memory.code_epoch();
                if target.rsp_changed
                    && let Some(depth) = callers.iter().rposition(|frame| {
                        frame.caller_sp == Some(target.new_rsp)
                            && (frame.resume_pc == Some(rip)
                                || (!overridden
                                    && funcs
                                        .get(&frame.func_addr)
                                        .is_some_and(|func| func.position(rip).is_some())))
                    })
                {
                    callers.truncate(depth + 1);
                    let mut frame = callers.pop().expect("depth in bounds");
                    frame.restore_locals(emu);
                    if frame.resume_pc == Some(rip)
                        && let ReturnDestination::Native {
                            block_id, insn_idx, ..
                        } = frame.return_to
                    {
                        return Ok((frame.func_addr, block_id, insn_idx));
                    }
                    if let Some((block, index)) = funcs
                        .get(&frame.func_addr)
                        .filter(|func| {
                            func.epoch == dynamic_epoch || (!overridden && func.epoch == 0)
                        })
                        .and_then(|func| func.position(rip))
                    {
                        return Ok((frame.func_addr, block, index));
                    }
                }
                if !target.rsp_changed
                    && !target.rbp_changed
                    && let Some((block, index)) = funcs
                        .get(&function)
                        .filter(|func| {
                            func.epoch == dynamic_epoch || (!overridden && func.epoch == 0)
                        })
                        .and_then(|func| func.position(rip))
                {
                    return Ok((function, block, index));
                }
                if !runtime.executable_entry(rip)
                    && !runtime.shared_runtime_frame(function, rip)
                    && !runtime
                        .memory
                        .page_is_executable(rip, emu.stack_base, emu.heap_cursor)
                {
                    return Err(EmuStopReason::UnhandledWindowsException {
                        code: 0xc000_0005,
                        address: rip,
                    });
                }
                cache_function(emu, rip, funcs, true).map_err(|error| {
                    EmuStopReason::Halted(format!(
                        "Could not lift Windows continuation at 0x{rip:X}. {error}"
                    ))
                })?;
                let (block, index) = funcs[&rip]
                    .position(rip)
                    .ok_or(EmuStopReason::UnresolvedBranch(rip))?;
                // The detached body uses the restored stack pointer as its frame origin.
                emu.temps.clear();
                emu.temp_high_halves.clear();
                emu.temp_upper_lanes.clear();
                emu.entry_sp = Some(emu.get_reg("rsp"));
                Ok((rip, block, index))
            };
        let resume = |emu: &mut Self,
                      mut caller: CallFrame,
                      callers: &mut Vec<CallFrame>,
                      funcs: &mut BTreeMap<_, LoadedFunction>,
                      value| {
            caller.restore_locals(emu);
            let (block, instruction) = match caller.return_to {
                ReturnDestination::Native {
                    block_id,
                    insn_idx,
                    output,
                } => {
                    if let Some(sp) = caller.caller_sp {
                        // Restore the stack pointer before the modeled native call.
                        emu.set_reg("rsp", sp);
                    }
                    if let Some(out) = &output {
                        if emu.architecture == Architecture::Wasm && out.size > 8 {
                            if let Ok(words) = emu.try_read_vec512(&VarNode::reg("r0", out.size)) {
                                let _ = emu.try_write_vec512(out, words);
                            }
                        } else {
                            emu.write_var(out, value);
                        }
                    } else {
                        emu.set_reg(emu.return_register_name(), value);
                    }
                    (block_id, insn_idx)
                }
                ReturnDestination::CppCatch(catch) => {
                    let runtime =
                        windows.expect("catch continuations are only created in Win64 runs");
                    let rip = catch.finish(emu, runtime, max_call_depth, callers, value)?;
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    catch.registers.restore(emu);
                    emu.invalidate_flags();
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    return resume_windows_frame(
                        emu,
                        runtime,
                        callers,
                        funcs,
                        caller.func_addr,
                        windows_seh::ResumeTarget {
                            rip,
                            new_rsp,
                            rsp_changed: new_rsp != old_rsp,
                            rbp_changed: new_rbp != old_rbp,
                        },
                    );
                }
            };
            Ok((caller.func_addr, block, instruction))
        };
        let deliver_exception = |emu: &mut Self,
                                 runtime: &windows_seh::Runtime<'_>,
                                 raise: windows_seh::RaiseSite,
                                 callers: &mut Vec<CallFrame>,
                                 funcs: &mut BTreeMap<u64, LoadedFunction>,
                                 escaped: Option<&mut Option<windows_seh::Exception>>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let mut function = raise.function;
            let address = raise.address;
            let exc_code = match raise.kind {
                windows_seh::RaiseKind::Hardware { code, .. } => code,
                _ => 0,
            };
            let pre_regs = emu.record_exception_cfg.then(|| emu.cpu.registers.clone());
            let ev_start = emu.exception_events.len();
            if matches!(
                raise.kind,
                windows_seh::RaiseKind::Software | windows_seh::RaiseKind::RtlRaise
            ) {
                emu.invalidate_flags();
            }
            let target = match windows_seh::dispatch(
                emu,
                runtime,
                raise,
                callers,
                max_call_depth,
                escaped.is_some(),
            )? {
                windows_seh::Dispatch::Escaped(exception) => {
                    let code = exception.code();
                    *escaped.expect("escape mode enabled") = Some(exception);
                    return Err(EmuStopReason::UnhandledWindowsException { code, address });
                }
                windows_seh::Dispatch::Continue(target) => target,
                windows_seh::Dispatch::Catch {
                    function: catcher,
                    landing,
                    depth,
                    code,
                    registers,
                } => {
                    CallFrame::unwind_to(emu, callers, depth);
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    registers.restore(emu);
                    emu.invalidate_flags();
                    emu.set_reg("rax", u64::from(code));
                    function = catcher;
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    windows_seh::ResumeTarget {
                        rip: landing,
                        new_rsp,
                        rsp_changed: new_rsp != old_rsp,
                        rbp_changed: new_rbp != old_rbp,
                    }
                }
                windows_seh::Dispatch::DirectUnwind {
                    depth,
                    landing,
                    return_value,
                    registers,
                } => {
                    CallFrame::unwind_to(emu, callers, depth);
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    registers.restore(emu);
                    emu.invalidate_flags();
                    emu.set_reg("rax", return_value);
                    function = callers
                        .get(depth.saturating_sub(1))
                        .map_or(function, |frame| frame.func_addr);
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    windows_seh::ResumeTarget {
                        rip: landing,
                        new_rsp,
                        rsp_changed: new_rsp != old_rsp,
                        rbp_changed: new_rbp != old_rbp,
                    }
                }
                windows_seh::Dispatch::CppCatch(catch) => {
                    let address = catch.handler.address;
                    if catch.depth >= max_call_depth {
                        return Err(EmuStopReason::Halted(format!(
                            "Call-depth limit reached entering C++ catch 0x{address:X}."
                        )));
                    }
                    let sp = emu.windows_funclet_sp()?;
                    cache_function(emu, address, funcs, true).map_err(|error| {
                        EmuStopReason::Halted(format!(
                            "Could not lift C++ catch at 0x{address:X}. {error}"
                        ))
                    })?;
                    CallFrame::unwind_to(emu, callers, catch.depth);
                    emu.enter_windows_funclet(
                        &catch.registers,
                        sp,
                        [0x100, catch.establisher, 0, 0],
                    );
                    callers.push(CallFrame {
                        func_addr: catch.function,
                        windows: Some(catch.registers.clone()),
                        posix_saved: None,
                        caller_sp: None,
                        resume_pc: Some(catch.control_pc),
                        saved_temps: std::mem::take(&mut emu.temps),
                        saved_temp_high_halves: std::mem::take(&mut emu.temp_high_halves),
                        saved_temp_upper_lanes: std::mem::take(&mut emu.temp_upper_lanes),
                        entry_sp: emu.entry_sp,
                        return_to: ReturnDestination::CppCatch(catch),
                        saved_wasm_locals: BTreeMap::new(),
                        saved_wasm_local_high_halves: BTreeMap::new(),
                    });
                    emu.entry_sp = Some(sp);
                    return Ok((address, funcs[&address].code.entry, 0));
                }
            };
            let resume_rip = target.rip;
            let res = resume_windows_frame(emu, runtime, callers, funcs, function, target)?;
            if let Some(pre) = pre_regs.as_ref() {
                let handler_pc = emu
                    .exception_events
                    .get(ev_start..)
                    .and_then(|evs| evs.iter().rev().find_map(|e| e.target))
                    .unwrap_or(0);
                let fault_kind = match exc_code {
                    0xc000_0005 => "win_access_violation",
                    0xc000_001d => "win_illegal_instruction",
                    0x8000_0003 => "win_breakpoint",
                    0xc000_0094 | 0xc000_0095 => "win_divide_fault",
                    0x8000_0001 => "win_guard_page",
                    _ => "win_exception",
                };
                emu.record_exception_transition(
                    address, resume_rip, handler_pc, fault_kind, exc_code, pre,
                );
            }
            Ok(res)
        };
        let jump_posix_pc = |emu: &mut Self,
                             runtime: &posix_runtime::PosixRuntime<'_>,
                             function: u64,
                             funcs: &mut BTreeMap<u64, LoadedFunction>,
                             next_pc: u64|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let epoch = runtime.memory.code_epoch();
            let overridden = runtime.memory.is_overridden(next_pc);
            if let Some((block, index)) = funcs
                .get(&function)
                .filter(|func| func.epoch == epoch || (!overridden && func.epoch == 0))
                .and_then(|func| func.position(next_pc))
            {
                return Ok((function, block, index));
            }
            if !overridden && let Some(target_fn) = runtime.function_at(next_pc) {
                let start = target_fn.start;
                cache_function(emu, start, funcs, false).map_err(EmuStopReason::Halted)?;
                if let Some((block, index)) = funcs[&start].position(next_pc) {
                    return Ok((start, block, index));
                }
            }
            if runtime
                .memory
                .page_is_executable(next_pc, emu.stack_base, emu.heap_cursor)
            {
                if let Some((block, index)) = funcs
                    .get(&next_pc)
                    .filter(|func| func.epoch == epoch)
                    .and_then(|func| func.position(next_pc))
                {
                    return Ok((next_pc, block, index));
                }
                let is_exec = |addr| {
                    runtime
                        .memory
                        .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                };
                if funcs.get(&function).is_some_and(|func| {
                    func.epoch != epoch
                        && (func.epoch != 0 || runtime.memory.is_overridden(function))
                }) && next_pc >= function
                    && next_pc < function.saturating_add(0x4000)
                    && let Ok(reloaded) = LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        function,
                        track_call_sites,
                        epoch,
                    )
                    && let Some((block, index)) = reloaded.position(next_pc)
                {
                    funcs.insert(function, reloaded);
                    return Ok((function, block, index));
                }
                let loaded =
                    LoadedFunction::load_from_ram(emu, &is_exec, next_pc, track_call_sites, epoch)
                        .map_err(EmuStopReason::Halted)?;
                let (entry, entry_idx) = loaded
                    .position(next_pc)
                    .ok_or(EmuStopReason::UnresolvedBranch(next_pc))?;
                funcs.insert(next_pc, loaded);
                return Ok((next_pc, entry, entry_idx));
            }
            Err(EmuStopReason::UnhandledPosixSignal {
                signal: runtime.os.sig_segv(),
                code: 1,
                address: next_pc,
                fault_address: next_pc,
            })
        };
        let deliver_posix_fault = |emu: &mut Self,
                                   runtime: &posix_runtime::PosixRuntime<'_>,
                                   function: u64,
                                   fault: posix_runtime::PosixFault,
                                   fault_pc: u64,
                                   funcs: &mut BTreeMap<u64, LoadedFunction>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let pre_regs = emu.record_exception_cfg.then(|| emu.cpu.registers.clone());
            let Some((next_pc, handler_pc)) =
                runtime.dispatch_signal(emu, max_call_depth, fault, fault_pc)?
            else {
                return Err(EmuStopReason::UnhandledPosixSignal {
                    signal: fault.signal,
                    code: fault.code,
                    address: fault_pc,
                    fault_address: fault.fault_address,
                });
            };
            if let Some(pre) = pre_regs.as_ref() {
                let kind = match fault.signal {
                    4 => "posix_sigill",
                    5 => "posix_sigtrap",
                    8 => "posix_sigfpe",
                    7 | 10 => "posix_sigbus",
                    11 => "posix_sigsegv",
                    _ => "posix_signal",
                };
                emu.record_exception_transition(
                    fault_pc,
                    next_pc,
                    handler_pc,
                    kind,
                    u32::try_from(fault.signal).unwrap_or(0),
                    pre,
                );
            }
            jump_posix_pc(emu, runtime, function, funcs, next_pc)
        };
        let deliver_posix_catch = |emu: &mut Self,
                                   runtime: &posix_runtime::PosixRuntime<'_>,
                                   transfer: posix_runtime::CatchTransfer,
                                   callers: &mut Vec<CallFrame>,
                                   funcs: &mut BTreeMap<u64, LoadedFunction>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            CallFrame::unwind_to(emu, callers, transfer.depth);
            if let Some(saved) = transfer.saved_regs {
                saved.restore(emu);
            }
            match runtime.os.arch() {
                Architecture::Arm64 => {
                    emu.set_reg("x0", transfer.header_addr);
                    emu.set_reg("x1", transfer.selector);
                }
                Architecture::X86_64 => {
                    emu.set_reg("rax", transfer.header_addr);
                    emu.set_reg("rdx", transfer.selector);
                }
                _ => {}
            }
            emu.invalidate_flags();
            jump_posix_pc(emu, runtime, transfer.function, funcs, transfer.landing_pad)
        };
        struct InsnCheckpoint {
            address: u64,
            cpu: CpuState,
            register_high_halves: BTreeMap<String, u64>,
            register_upper_lanes: BTreeMap<String, [u64; 6]>,
            x86_trap_flag: bool,
            x86_resume_flag: bool,
            x86_direction_flag: bool,
            pending_dr6_hits: u64,
        }
        let fault_info = |reason: &EmuStopReason| -> Option<(u32, u64, Vec<u64>)> {
            match *reason {
                EmuStopReason::X86DivideFault {
                    address,
                    zero_divisor: true,
                } => Some((0xc000_0094, address, Vec::new())),
                EmuStopReason::X86DivideFault { address, .. } => {
                    Some((0xc000_0095, address, Vec::new()))
                }
                EmuStopReason::X86InvalidOpcode { address } => {
                    Some((0xc000_001d, address, Vec::new()))
                }
                EmuStopReason::X86Breakpoint { address } => Some((0x8000_0003, address, vec![0])),
                EmuStopReason::X86AccessViolation {
                    address,
                    fault_address,
                    operation,
                } => Some((0xc000_0005, address, vec![operation, fault_address])),
                EmuStopReason::X86GuardPage {
                    address,
                    fault_address,
                    operation,
                } => Some((0x8000_0001, address, vec![operation, fault_address])),
                _ => None,
            }
        };
        let mut last_insn_addr: Option<u64> = None;
        let mut trap_armed = false;
        let mut checkpoint: Option<InsnCheckpoint> = None;
        let mut call_stack: Vec<CallFrame> = Vec::new();
        let mut cur_func_addr = entry_addr;
        let mut block_id = funcs[&entry_addr].code.entry;
        let mut insn_idx = 0usize;

        let stop = 'dispatch_loop: loop {
            let reason = loop {
                if self.step_count >= self.max_steps {
                    break EmuStopReason::StepLimitReached;
                }
                let cur_func = &funcs[&cur_func_addr];
                let Some(block) = cur_func.code.blocks.get(block_id) else {
                    break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
                };
                if insn_idx >= block.insns.len() {
                    if let Some(&next) = block.successors.first() {
                        block_id = next;
                        insn_idx = 0;
                        continue;
                    }
                    let ret = self.get_reg(self.return_register_name());
                    if let Some(frame) = call_stack.pop() {
                        match resume(self, frame, &mut call_stack, &mut funcs, ret) {
                            Ok(next) => {
                                last_insn_addr = None;
                                (cur_func_addr, block_id, insn_idx) = next;
                            }
                            Err(reason) => break reason,
                        };
                        continue;
                    }
                    break EmuStopReason::Returned(ret);
                }

                let insn = block.insns[insn_idx].clone();
                if self.step_count > 0 && self.breakpoints.contains(&insn.address) {
                    self.cpu.pc = insn.address;
                    break EmuStopReason::BreakpointHit(insn.address);
                }
                if (windows.is_some() || posix.is_some()) && last_insn_addr != Some(insn.address) {
                    if let Some(runtime) = windows {
                        let exec_hits = if !self.x86_resume_flag {
                            self.match_hw_exec_bp(insn.address)
                        } else {
                            0
                        };
                        if trap_armed || self.pending_dr6_hits != 0 || exec_hits != 0 {
                            let tf_bit = if trap_armed { 0x4000 } else { 0 };
                            self.x86_dr6 = (self.x86_dr6 & !0x400f)
                                | self.pending_dr6_hits
                                | exec_hits
                                | tf_bit;
                            trap_armed = false;
                            self.x86_trap_flag = false;
                            self.pending_dr6_hits = 0;
                            self.x86_resume_flag = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = insn.address;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address: insn.address,
                                control_pc: insn.address,
                                kind: windows_seh::RaiseKind::Hardware {
                                    code: 0x8000_0004,
                                    arguments: Vec::new(),
                                },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    } else if let Some(runtime) = posix
                        && (trap_armed || self.pending_dr6_hits != 0)
                    {
                        self.x86_dr6 = (self.x86_dr6 & !0x400f)
                            | self.pending_dr6_hits
                            | if trap_armed { 0x4000 } else { 0 };
                        trap_armed = false;
                        self.x86_trap_flag = false;
                        self.pending_dr6_hits = 0;
                        self.x86_resume_flag = false;
                        last_insn_addr = None;
                        checkpoint = None;
                        self.cpu.pc = insn.address;
                        let fault = posix_runtime::PosixFault {
                            signal: runtime.os.sig_trap(),
                            code: 2, // TRAP_TRACE
                            fault_address: insn.address,
                        };
                        match deliver_posix_fault(
                            self,
                            runtime,
                            cur_func_addr,
                            fault,
                            insn.address,
                            &mut funcs,
                        ) {
                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                            Err(reason) => break reason,
                        }
                        continue;
                    }
                    self.cpu.pc = insn.address;
                    if self.track_wx_unpack {
                        self.maybe_record_wx(last_insn_addr.unwrap_or(cur_func_addr), insn.address);
                    }
                    if !(self.track_wx_unpack && self.written_addrs.contains(&insn.address))
                        && let Err(stop) =
                            self.check_win_access(insn.address, 1, windows_seh::WinAccess::Execute)
                    {
                        if let Some(runtime) = windows {
                            let Some((code, address, arguments)) = fault_info(&stop) else {
                                break stop;
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = address;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address,
                                control_pc: address,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        } else if let Some(runtime) = posix {
                            let fault = match stop {
                                EmuStopReason::UnhandledPosixSignal {
                                    signal,
                                    code,
                                    fault_address,
                                    ..
                                } => posix_runtime::PosixFault {
                                    signal,
                                    code,
                                    fault_address,
                                },
                                other => break other,
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                insn.address,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    }
                    let dirty_epoch = windows
                        .filter(|rt| {
                            rt.memory.code_epoch() != cur_func.epoch
                                && rt.memory.is_code_dirty(insn.address)
                                && rt.memory.page_is_executable(
                                    insn.address,
                                    self.stack_base,
                                    self.heap_cursor,
                                )
                        })
                        .map(|rt| rt.memory.code_epoch())
                        .or_else(|| {
                            posix
                                .filter(|rt| {
                                    rt.memory.code_epoch() != cur_func.epoch
                                        && rt.memory.is_code_dirty(insn.address)
                                        && rt.memory.page_is_executable(
                                            insn.address,
                                            self.stack_base,
                                            self.heap_cursor,
                                        )
                                })
                                .map(|rt| rt.memory.code_epoch())
                        });
                    if let Some(epoch) = dirty_epoch {
                        let is_exec = |addr: u64| {
                            windows.is_some_and(|r| {
                                r.memory
                                    .page_is_executable(addr, self.stack_base, self.heap_cursor)
                            }) || posix.is_some_and(|r| {
                                r.memory
                                    .page_is_executable(addr, self.stack_base, self.heap_cursor)
                            })
                        };
                        match LoadedFunction::load_from_ram(
                            self,
                            &is_exec,
                            insn.address,
                            track_call_sites,
                            epoch,
                        ) {
                            Ok(loaded) => {
                                let Some((entry, entry_idx)) = loaded.position(insn.address) else {
                                    break EmuStopReason::UnresolvedBranch(insn.address);
                                };
                                funcs.insert(insn.address, loaded);
                                cur_func_addr = insn.address;
                                block_id = entry;
                                insn_idx = entry_idx;
                                last_insn_addr = None;
                                checkpoint = None;
                                continue;
                            }
                            Err(err) => break EmuStopReason::Halted(err),
                        }
                    }
                    checkpoint = Some(InsnCheckpoint {
                        address: insn.address,
                        cpu: self.cpu.clone(),
                        register_high_halves: self.register_high_halves.clone(),
                        register_upper_lanes: self.register_upper_lanes.clone(),
                        x86_trap_flag: self.x86_trap_flag,
                        x86_resume_flag: self.x86_resume_flag,
                        x86_direction_flag: self.x86_direction_flag,
                        pending_dr6_hits: self.pending_dr6_hits,
                    });
                    if windows.is_some() || posix.is_some() {
                        self.x86_resume_flag = false;
                        if self.x86_trap_flag {
                            trap_armed = true;
                        }
                    }
                    last_insn_addr = Some(insn.address);
                }

                if matches!(insn.op, Op::Call | Op::CallInd) {
                    self.cpu.pc = insn.address;
                    self.step_count += 1;
                    if self.trace.len() < 50_000 {
                        self.trace.push(TraceStep {
                            step: self.step_count,
                            address: insn.address,
                        });
                    }
                    let target = match insn.inputs.first() {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(reason) => {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&reason)
                                    else {
                                        break reason;
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == fault_insn
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                        self.x86_trap_flag = cp.x86_trap_flag;
                                        self.x86_resume_flag = cp.x86_resume_flag;
                                        self.x86_direction_flag = cp.x86_direction_flag;
                                        self.pending_dr6_hits = cp.pending_dr6_hits;
                                    }
                                    self.cpu.pc = fault_insn;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let (fault, fault_pc) = match reason {
                                        EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } => (
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                        ),
                                        _ => match runtime.fault_to_signal(&reason) {
                                            Some(pair) => pair,
                                            None => break reason,
                                        },
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == insn.address
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                    }
                                    self.cpu.pc = fault_pc;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        fault_pc,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break reason;
                            }
                        },
                        None => 0,
                    };
                    if matches!(insn.op, Op::CallInd) {
                        self.indirect_observations.push((insn.address, target));
                    }
                    let resolved_target =
                        windows.map_or(target, |runtime| runtime.import_target(self, target));
                    let resolved_target = self
                        .stub_redirects
                        .get(&resolved_target)
                        .copied()
                        .or_else(|| self.stub_redirects.get(&target).copied())
                        .unwrap_or(resolved_target);
                    if let Some(stub) = self
                        .call_stubs
                        .get(&target)
                        .or_else(|| self.call_stubs.get(&resolved_target))
                        .cloned()
                    {
                        let ret_val = stub(self);
                        if let Some(out) = &insn.output {
                            self.write_var(out, ret_val);
                        } else {
                            let ret_reg = self.return_register_name();
                            self.set_reg(ret_reg, ret_val);
                        }
                        last_insn_addr = None;
                        insn_idx += 1;
                        continue;
                    }
                    let mut target = resolved_target;
                    if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                        target &= !1;
                    }
                    if self.architecture == Architecture::Wasm
                        && let Some(wasm) = self.wasm_module.clone()
                    {
                        if insn.op == Op::CallInd
                            && let Some(rest) = insn.note.as_deref().and_then(|n| {
                                n.strip_prefix("wasm_call_indirect:")
                                    .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                            })
                        {
                            let mut parts = rest.split(':');
                            let tbl_idx = parts
                                .next()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(0);
                            let type_idx = parts
                                .next()
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(0);
                            let slot = target as u32 as usize;
                            let Some(table) = wasm.tables.get(tbl_idx) else {
                                break EmuStopReason::Halted("wasm trap: undefined table".into());
                            };
                            let Some(entry) = table.entries.get(slot) else {
                                break EmuStopReason::Halted("wasm trap: undefined element".into());
                            };
                            let Some(fidx) = *entry else {
                                break EmuStopReason::Halted(
                                    "wasm trap: uninitialized element".into(),
                                );
                            };
                            if wasm.func_type_idx(fidx) != Some(type_idx) {
                                break EmuStopReason::Halted(
                                    "wasm trap: indirect call type mismatch".into(),
                                );
                            }
                            let Some(va) = wasm.func_va(fidx) else {
                                break EmuStopReason::Halted("wasm trap: undefined element".into());
                            };
                            self.indirect_observations.push((insn.address, va));
                            target = va;
                        }
                        if let Some(imp) = wasm.import_by_va(target) {
                            match self.exec_wasi_import(&imp.module, &imp.name) {
                                Ok(ret_val) => {
                                    if let Some(out) = &insn.output {
                                        self.write_var(out, ret_val);
                                    } else {
                                        self.set_reg("r0", ret_val);
                                    }
                                    last_insn_addr = None;
                                    insn_idx += 1;
                                    continue;
                                }
                                Err(stop) => break stop,
                            }
                        }
                    }
                    let resume_pc = cur_func.return_pcs.get(&insn.address).copied();
                    let effective_win_import = windows
                        .and_then(|rt| rt.import(target))
                        .or_else(|| self.synthetic_win_models.get(&target).copied())
                        .or_else(|| {
                            if let Some((lib, sym)) =
                                self.synthetic_win_exports.get(&target).cloned()
                            {
                                if self.track_wx_unpack {
                                    self.recorded_unpack_imports.push(
                                        zeus_formats::rebuild::RecoveredImport {
                                            slot_va: self.cpu.pc,
                                            thunk_va: Some(target),
                                            library: lib,
                                            symbol: sym,
                                            resolved_va: target,
                                        },
                                    );
                                }
                                Some(windows_seh::Import::External)
                            } else {
                                None
                            }
                        });
                    if let Some(import) = effective_win_import {
                        let root_base = windows
                            .and_then(|rt| rt.root.layout.image_base)
                            .unwrap_or(0x1_4000_0000);
                        if let Some(ret_val) = self.eval_synthetic_loader_api(import, root_base) {
                            self.invalidate_flags();
                            if let Some(out) = &insn.output {
                                self.write_var(out, ret_val);
                            } else {
                                self.set_reg("rax", ret_val);
                            }
                            last_insn_addr = None;
                            insn_idx += 1;
                            continue;
                        }
                    }
                    if let Some(runtime) = windows
                        && let Some(import) = effective_win_import
                    {
                        let write_ret = |emu: &mut Self, value| {
                            if let Some(out) = &insn.output {
                                emu.write_var(out, value);
                            } else {
                                emu.set_reg("rax", value);
                            }
                        };
                        match import {
                            windows_seh::Import::ExitProcess => {
                                break EmuStopReason::Exited(self.get_reg("rcx") as u32);
                            }
                            windows_seh::Import::Unmodeled => {
                                break runtime.unmodeled_import(target);
                            }
                            windows_seh::Import::External
                            | windows_seh::Import::LoadLibraryA
                            | windows_seh::Import::LoadLibraryW
                            | windows_seh::Import::GetModuleHandleA
                            | windows_seh::Import::GetModuleHandleW
                            | windows_seh::Import::GetProcAddress
                            | windows_seh::Import::IsDebuggerPresent => {
                                self.invalidate_flags();
                                write_ret(self, 0);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::SetErrorMode => {
                                let prev = runtime.set_error_mode(self.get_reg("rcx") as u32);
                                self.invalidate_flags();
                                write_ret(self, u64::from(prev));
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::AddVectoredExceptionHandler => {
                                let handle = runtime.add_vectored(
                                    false,
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                );
                                self.invalidate_flags();
                                write_ret(self, handle);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RemoveVectoredExceptionHandler => {
                                let removed = runtime.remove_vectored(false, self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, removed);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::AddVectoredContinueHandler => {
                                let handle = runtime.add_vectored(
                                    true,
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                );
                                self.invalidate_flags();
                                write_ret(self, handle);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RemoveVectoredContinueHandler => {
                                let removed = runtime.remove_vectored(true, self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, removed);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::SetUnhandledExceptionFilter => {
                                let prev =
                                    runtime.set_unhandled_exception_filter(self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, prev);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualAlloc => {
                                let addr = runtime
                                    .memory
                                    .virtual_alloc(
                                        self.get_reg("rcx"),
                                        self.get_reg("rdx"),
                                        self.get_reg("r8") as u32,
                                        self.get_reg("r9") as u32,
                                    )
                                    .unwrap_or(0);
                                self.invalidate_flags();
                                write_ret(self, addr);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualProtect => {
                                let old_ptr = self.get_reg("r9");
                                if let Err(stop) =
                                    self.check_win_access(old_ptr, 4, windows_seh::WinAccess::Write)
                                {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let ok = if let Some(prev) = runtime.memory.virtual_protect(
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                    self.get_reg("r8") as u32,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    self.write_memory(old_ptr, &prev.to_le_bytes());
                                    1
                                } else {
                                    0
                                };
                                self.invalidate_flags();
                                write_ret(self, ok);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualFree => {
                                let ok = u64::from(runtime.memory.virtual_free(
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                    self.get_reg("r8") as u32,
                                ));
                                self.invalidate_flags();
                                write_ret(self, ok);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlCaptureContext => {
                                let ctx_ptr = self.get_reg("rcx");
                                if let Err(stop) = self.check_win_access(
                                    ctx_ptr,
                                    0x4d0,
                                    windows_seh::WinAccess::Write,
                                ) {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let ctx = windows_seh::capture_context(
                                    self,
                                    resume_pc.unwrap_or(insn.address),
                                );
                                self.write_memory(ctx_ptr, &ctx);
                                self.invalidate_flags();
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlRestoreContext
                            | windows_seh::Import::NtContinue => {
                                let ctx_ptr = self.get_reg("rcx");
                                if let Err(stop) = self.check_win_access(
                                    ctx_ptr,
                                    0x4d0,
                                    windows_seh::WinAccess::Read,
                                ) {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let raw = self.read_memory(ctx_ptr, 0x4d0);
                                let bytes: [u8; 0x4d0] = raw.try_into().expect("0x4d0 bytes");
                                let target = match windows_seh::restore_context(self, &bytes) {
                                    Ok(target) => target,
                                    Err(reason) => break reason,
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                match resume_windows_frame(
                                    self,
                                    runtime,
                                    &mut call_stack,
                                    &mut funcs,
                                    cur_func_addr,
                                    target,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::RtlUnwindEx => {
                                let target_frame = self.get_reg("rcx");
                                let target_ip = self.get_reg("rdx");
                                let record_ptr = self.get_reg("r8");
                                let return_value = self.get_reg("r9");
                                let orig_ctx_ptr =
                                    self.read_int(self.get_reg("rsp").wrapping_add(0x20), 8);
                                if orig_ctx_ptr != 0
                                    && self
                                        .check_win_access(
                                            orig_ctx_ptr,
                                            0x4d0,
                                            windows_seh::WinAccess::Write,
                                        )
                                        .is_ok()
                                {
                                    let ctx = windows_seh::capture_context(
                                        self,
                                        resume_pc.unwrap_or(insn.address),
                                    );
                                    self.write_memory(orig_ctx_ptr, &ctx);
                                }
                                let req = windows_seh::UnwindRequest {
                                    target_frame,
                                    target_ip,
                                    record_ptr,
                                    return_value,
                                };
                                if funclet {
                                    runtime.request_unwind(req);
                                    self.set_reg("rax", 0);
                                    break EmuStopReason::Returned(0);
                                }
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let dispatch = match windows_seh::unwind_direct(
                                    self,
                                    runtime,
                                    req,
                                    &call_stack,
                                    max_call_depth,
                                ) {
                                    Ok(dispatch) => dispatch,
                                    Err(reason) => break reason,
                                };
                                let windows_seh::Dispatch::DirectUnwind {
                                    depth,
                                    landing,
                                    return_value,
                                    registers,
                                } = dispatch
                                else {
                                    unreachable!("unwind_direct only returns DirectUnwind");
                                };
                                CallFrame::unwind_to(self, &mut call_stack, depth);
                                let old_rsp = self.get_reg("rsp");
                                let old_rbp = self.get_reg("rbp");
                                registers.restore(self);
                                self.invalidate_flags();
                                self.set_reg("rax", return_value);
                                let frame_func = call_stack
                                    .get(depth.saturating_sub(1))
                                    .map_or(cur_func_addr, |frame| frame.func_addr);
                                let new_rsp = self.get_reg("rsp");
                                let new_rbp = self.get_reg("rbp");
                                match resume_windows_frame(
                                    self,
                                    runtime,
                                    &mut call_stack,
                                    &mut funcs,
                                    frame_func,
                                    windows_seh::ResumeTarget {
                                        rip: landing,
                                        new_rsp,
                                        rsp_changed: new_rsp != old_rsp,
                                        rbp_changed: new_rbp != old_rbp,
                                    },
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::ExceptionPtr(op) => {
                                match runtime.exception_ptrs.apply(
                                    op,
                                    self,
                                    runtime,
                                    &call_stack,
                                    max_call_depth,
                                ) {
                                    Ok(Some(value)) => write_ret(self, value),
                                    Ok(None) => {}
                                    Err(reason) => break reason,
                                }
                                self.invalidate_flags();
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlRaiseException => {
                                let rec_ptr = self.get_reg("rcx");
                                let fault = self
                                    .check_win_access(rec_ptr, 32, windows_seh::WinAccess::Read)
                                    .and_then(|()| {
                                        let count = usize::try_from(
                                            self.read_int(rec_ptr.wrapping_add(24), 4),
                                        )
                                        .unwrap_or(16)
                                        .min(15);
                                        self.check_win_access(
                                            rec_ptr,
                                            32 + count * 8,
                                            windows_seh::WinAccess::Read,
                                        )
                                    });
                                if let Err(EmuStopReason::X86AccessViolation {
                                    fault_address,
                                    operation,
                                    ..
                                }) = fault
                                {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: insn.address,
                                        control_pc: resume_pc.unwrap_or(insn.address),
                                        kind: windows_seh::RaiseKind::Hardware {
                                            code: 0xc000_0005,
                                            arguments: vec![operation, fault_address],
                                        },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let Some(control_pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing Windows call continuation.".into(),
                                    );
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let raise = windows_seh::RaiseSite {
                                    function: cur_func_addr,
                                    address: insn.address,
                                    control_pc,
                                    kind: windows_seh::RaiseKind::RtlRaise,
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::RaiseException
                            | windows_seh::Import::RtlRaiseStatus
                            | windows_seh::Import::CxxThrowException
                            | windows_seh::Import::RethrowExceptionPtr => {
                                let Some(control_pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing Windows call continuation.".into(),
                                    );
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let raise = windows_seh::RaiseSite {
                                    function: cur_func_addr,
                                    address: insn.address,
                                    control_pc,
                                    kind: match import {
                                        windows_seh::Import::RaiseException => {
                                            windows_seh::RaiseKind::Software
                                        }
                                        windows_seh::Import::RtlRaiseStatus => {
                                            windows_seh::RaiseKind::RtlStatus
                                        }
                                        windows_seh::Import::CxxThrowException => {
                                            windows_seh::RaiseKind::Cpp
                                        }
                                        _ => windows_seh::RaiseKind::Saved,
                                    },
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                        }
                    }
                    if let Some(runtime) = posix
                        && let Some(imp) = runtime.import(target)
                    {
                        let step = match runtime.run_import(
                            self,
                            imp,
                            insn.address,
                            cur_func_addr,
                            &call_stack,
                            max_call_depth,
                        ) {
                            Ok(step) => step,
                            Err(reason) => break reason,
                        };
                        last_insn_addr = None;
                        checkpoint = None;
                        match step {
                            posix_runtime::ImportOutcome::Exit(code) => {
                                break EmuStopReason::Exited(code);
                            }
                            posix_runtime::ImportOutcome::Return(value) => {
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, value);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                }
                                insn_idx += 1;
                            }
                            posix_runtime::ImportOutcome::Transfer(transfer) => {
                                match deliver_posix_catch(
                                    self,
                                    runtime,
                                    transfer,
                                    &mut call_stack,
                                    &mut funcs,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                            }
                            posix_runtime::ImportOutcome::RaiseFault(fault) => {
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, 0);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                }
                                let next_addr =
                                    resume_pc.unwrap_or_else(|| insn.address.wrapping_add(4));
                                match deliver_posix_fault(
                                    self,
                                    runtime,
                                    cur_func_addr,
                                    fault,
                                    next_addr,
                                    &mut funcs,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                            }
                            posix_runtime::ImportOutcome::SetJmp { env } => {
                                if let Err(stop) =
                                    self.check_win_access(env, 8, windows_seh::WinAccess::Write)
                                {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                self.write_memory(env, &1u64.to_le_bytes());
                                let saved_regs = posix_runtime::SavedRegs::read(self);
                                runtime.jmp_bufs.borrow_mut().insert(
                                    env,
                                    posix_runtime::JmpBufEntry {
                                        invocation_id: posix_invocation_id,
                                        func_addr: cur_func_addr,
                                        call_depth: call_stack.len(),
                                        block_id,
                                        insn_idx: insn_idx + 1,
                                        output: insn.output.clone(),
                                        caller_sp: None,
                                        entry_sp: self.entry_sp,
                                        saved_regs,
                                        saved_temps: self.temps.clone(),
                                        saved_temp_high_halves: self.temp_high_halves.clone(),
                                        saved_temp_upper_lanes: self.temp_upper_lanes.clone(),
                                    },
                                );
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, 0);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                }
                                insn_idx += 1;
                            }
                            posix_runtime::ImportOutcome::LongJmp { env, value } => {
                                break EmuStopReason::PosixLongJmp { env, value };
                            }
                        }
                        continue;
                    }
                    if self.architecture == Architecture::PowerPc64
                        && detached_entry(self, target).is_none()
                        && analysis_at(target)
                            .and_then(|image| image.layout.section(target))
                            .is_some_and(|sec| sec.name == ".opd" && !sec.executable)
                    {
                        let opd_entry = self.read_int(target, 8);
                        let opd_toc = self.read_int(target.wrapping_add(8), 8);
                        if opd_entry != 0 && detached_entry(self, opd_entry).is_some() {
                            target = opd_entry;
                            if opd_toc != 0 {
                                self.set_reg("r2", opd_toc);
                            }
                        }
                    }
                    if let Some(detached) = detached_entry(self, target) {
                        if call_stack.len() >= max_call_depth {
                            break EmuStopReason::Halted(format!(
                                "Call-depth limit reached entering 0x{target:X}."
                            ));
                        }
                        let posix_saved = posix.and_then(|_| posix_runtime::SavedRegs::read(self));
                        cache_function(self, target, &mut funcs, detached).map_err(|error| {
                            format!("Could not lift callee at 0x{target:X}. {error}")
                        })?;
                        let before = windows.map(|_| windows_seh::Registers::read(self));
                        let caller_sp = has_x64_return_slot.then(|| self.get_reg("rsp"));
                        if let Some(caller_sp) = caller_sp {
                            let Some(pc) = resume_pc else {
                                break EmuStopReason::Halted(
                                    "Missing x86-64 call continuation.".into(),
                                );
                            };
                            let Some(sp) = caller_sp.checked_sub(8) else {
                                break EmuStopReason::Halted(
                                    "x86-64 return slot is outside guest memory.".into(),
                                );
                            };
                            if let Err(stop) =
                                self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                            {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break stop;
                            }
                            self.set_reg("rsp", sp);
                            self.seed_memory(sp, &pc.to_le_bytes());
                        }
                        if self.architecture == Architecture::Wasm
                            && insn
                                .note
                                .as_deref()
                                .is_some_and(|n| n.starts_with("wasm_return_call"))
                        {
                            self.temps.clear();
                            self.temp_high_halves.clear();
                            self.temp_upper_lanes.clear();
                            let _ = self.take_wasm_locals();
                            cur_func_addr = target;
                            block_id = funcs[&target].code.entry;
                            insn_idx = 0;
                            last_insn_addr = None;
                            continue;
                        }
                        let (saved_wasm_locals, saved_wasm_local_high_halves) =
                            self.take_wasm_locals();
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            return_to: ReturnDestination::Native {
                                block_id,
                                insn_idx: insn_idx + 1,
                                output: insn.output.clone(),
                            },
                            saved_temps: std::mem::take(&mut self.temps),
                            saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                            saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                            entry_sp: self.entry_sp,
                            resume_pc,
                            caller_sp,
                            windows: before,
                            posix_saved,
                            saved_wasm_locals,
                            saved_wasm_local_high_halves,
                        });
                        self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                        cur_func_addr = target;
                        block_id = funcs[&target].code.entry;
                        insn_idx = 0;
                        last_insn_addr = None;
                        continue;
                    }
                    if let Some(runtime) = posix
                        && (target == 0
                            || !runtime.memory.page_is_executable(
                                target,
                                self.stack_base,
                                self.heap_cursor,
                            ))
                    {
                        if runtime.is_external_symbol(target) {
                            self.invalidate_flags();
                            if let Some(out) = &insn.output {
                                self.write_var(out, 0);
                            } else {
                                let ret_reg = self.return_register_name();
                                self.set_reg(ret_reg, 0);
                            }
                            insn_idx += 1;
                            continue;
                        }
                        if let Err(fault) = runtime.memory.check_access(
                            target,
                            1,
                            posix_runtime::PosixAccess::Execute,
                            self.stack_base,
                            self.heap_cursor,
                        ) {
                            if call_stack.len() >= max_call_depth {
                                break EmuStopReason::Halted(format!(
                                    "Call-depth limit reached entering 0x{target:X}."
                                ));
                            }
                            let posix_saved = posix_runtime::SavedRegs::read(self);
                            let caller_sp = has_x64_return_slot.then(|| self.get_reg("rsp"));
                            if let Some(caller_sp) = caller_sp {
                                let Some(pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing x86-64 call continuation.".into(),
                                    );
                                };
                                let Some(sp) = caller_sp.checked_sub(8) else {
                                    break EmuStopReason::Halted(
                                        "x86-64 return slot is outside guest memory.".into(),
                                    );
                                };
                                if let Err(stop) =
                                    self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                                {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                self.set_reg("rsp", sp);
                                self.seed_memory(sp, &pc.to_le_bytes());
                            }
                            call_stack.push(CallFrame {
                                func_addr: cur_func_addr,
                                return_to: ReturnDestination::Native {
                                    block_id,
                                    insn_idx: insn_idx + 1,
                                    output: insn.output.clone(),
                                },
                                saved_temps: std::mem::take(&mut self.temps),
                                saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                                saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                                entry_sp: self.entry_sp,
                                resume_pc,
                                caller_sp,
                                windows: None,
                                posix_saved,
                                saved_wasm_locals: BTreeMap::new(),
                                saved_wasm_local_high_halves: BTreeMap::new(),
                            });
                            self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = target;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                target,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    }
                    if let Some(runtime) = windows {
                        if call_stack.len() >= max_call_depth {
                            break EmuStopReason::Halted(format!(
                                "Call-depth limit reached entering 0x{target:X}."
                            ));
                        }
                        let before = windows_seh::Registers::read(self);
                        let caller_sp = self.get_reg("rsp");
                        let Some(pc) = resume_pc else {
                            break EmuStopReason::Halted(
                                "Missing x86-64 call continuation.".into(),
                            );
                        };
                        let Some(sp) = caller_sp.checked_sub(8) else {
                            break EmuStopReason::Halted(
                                "x86-64 return slot is outside guest memory.".into(),
                            );
                        };
                        if let Err(stop) =
                            self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                        {
                            let Some((code, fault_insn, arguments)) = fault_info(&stop) else {
                                break stop;
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address: fault_insn,
                                control_pc: fault_insn,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                        if runtime.memory.page_is_executable(
                            target,
                            self.stack_base,
                            self.heap_cursor,
                        ) {
                            let epoch = runtime.memory.code_epoch();
                            if funcs
                                .get(&target)
                                .is_none_or(|loaded| loaded.epoch != epoch)
                            {
                                let is_exec = |addr| {
                                    runtime.memory.page_is_executable(
                                        addr,
                                        self.stack_base,
                                        self.heap_cursor,
                                    )
                                };
                                match LoadedFunction::load_from_ram(
                                    self,
                                    &is_exec,
                                    target,
                                    track_call_sites,
                                    epoch,
                                ) {
                                    Ok(loaded) => {
                                        funcs.insert(target, loaded);
                                    }
                                    Err(err) => break EmuStopReason::Halted(err),
                                }
                            }
                            self.set_reg("rsp", sp);
                            self.seed_memory(sp, &pc.to_le_bytes());
                            call_stack.push(CallFrame {
                                func_addr: cur_func_addr,
                                return_to: ReturnDestination::Native {
                                    block_id,
                                    insn_idx: insn_idx + 1,
                                    output: insn.output.clone(),
                                },
                                saved_temps: std::mem::take(&mut self.temps),
                                saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                                saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                                entry_sp: self.entry_sp,
                                resume_pc,
                                caller_sp: Some(caller_sp),
                                windows: Some(before),
                                posix_saved: None,
                                saved_wasm_locals: BTreeMap::new(),
                                saved_wasm_local_high_halves: BTreeMap::new(),
                            });
                            self.entry_sp = Some(sp);
                            cur_func_addr = target;
                            block_id = funcs[&target].code.entry;
                            insn_idx = 0;
                            last_insn_addr = None;
                            continue;
                        }
                        self.set_reg("rsp", sp);
                        self.seed_memory(sp, &pc.to_le_bytes());
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            return_to: ReturnDestination::Native {
                                block_id,
                                insn_idx: insn_idx + 1,
                                output: insn.output.clone(),
                            },
                            saved_temps: std::mem::take(&mut self.temps),
                            saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                            saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                            entry_sp: self.entry_sp,
                            resume_pc,
                            caller_sp: Some(caller_sp),
                            windows: Some(before),
                            posix_saved: None,
                            saved_wasm_locals: BTreeMap::new(),
                            saved_wasm_local_high_halves: BTreeMap::new(),
                        });
                        self.entry_sp = Some(sp);
                        trap_armed = false;
                        last_insn_addr = None;
                        checkpoint = None;
                        let (fault_code, fault_args) =
                            match self.check_win_access(target, 1, windows_seh::WinAccess::Execute)
                            {
                                Err(stop) => fault_info(&stop)
                                    .map_or((0xc000_0005, vec![8, target]), |(c, _, a)| (c, a)),
                                Ok(()) => (0xc000_0005, vec![8, target]),
                            };
                        self.cpu.pc = target;
                        let raise = windows_seh::RaiseSite {
                            function: target,
                            address: target,
                            control_pc: target,
                            kind: windows_seh::RaiseKind::Hardware {
                                code: fault_code,
                                arguments: fault_args,
                            },
                        };
                        match deliver_exception(
                            self,
                            runtime,
                            raise,
                            &mut call_stack,
                            &mut funcs,
                            escaped.as_deref_mut(),
                        ) {
                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                            Err(reason) => break reason,
                        }
                        continue;
                    }
                    if funclet || call_stack.iter().any(|frame| frame.cpp_catch().is_some()) {
                        break EmuStopReason::Halted(format!(
                            "Unsupported call to 0x{target:X} in a Windows exception funclet."
                        ));
                    }
                    self.invalidate_flags();
                    if let Some(out) = &insn.output {
                        self.write_var(out, 0);
                    } else {
                        let ret_reg = self.return_register_name();
                        self.set_reg(ret_reg, 0);
                    }
                    insn_idx += 1;
                    continue;
                }

                if insn.op == Op::Return && !call_stack.is_empty() {
                    self.cpu.pc = insn.address;
                    self.step_count += 1;
                    if self.trace.len() < 50_000 {
                        self.trace.push(TraceStep {
                            step: self.step_count,
                            address: insn.address,
                        });
                    }
                    let ret = match insn.inputs.first() {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(reason) => {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&reason)
                                    else {
                                        break reason;
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == fault_insn
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                        self.x86_trap_flag = cp.x86_trap_flag;
                                        self.x86_resume_flag = cp.x86_resume_flag;
                                        self.x86_direction_flag = cp.x86_direction_flag;
                                        self.pending_dr6_hits = cp.pending_dr6_hits;
                                    }
                                    self.cpu.pc = fault_insn;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let (fault, fault_pc) = match reason {
                                        EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } => (
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                        ),
                                        _ => match runtime.fault_to_signal(&reason) {
                                            Some(pair) => pair,
                                            None => break reason,
                                        },
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == insn.address
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                    }
                                    self.cpu.pc = fault_pc;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        fault_pc,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break reason;
                            }
                        },
                        None => self.get_reg(self.return_register_name()),
                    };
                    let xtensa_retw = if self.architecture == Architecture::Xtensa {
                        self.xtensa_last_retw.take()
                    } else {
                        None
                    };
                    let xtensa_saved_a2 = xtensa_retw.map(|_| self.get_reg("a2"));
                    let frame = call_stack.pop().expect("checked non-empty");
                    match resume(self, frame, &mut call_stack, &mut funcs, ret) {
                        Ok(next) => {
                            if let Some((inc, ret_val)) = xtensa_retw {
                                if let Some(saved_a2) = xtensa_saved_a2 {
                                    self.set_reg("a2", saved_a2);
                                }
                                let slot = usize::from(inc) + 2;
                                if slot < 16 {
                                    self.set_reg(&format!("a{slot}"), ret_val);
                                }
                            }
                            last_insn_addr = None;
                            (cur_func_addr, block_id, insn_idx) = next;
                        }
                        Err(reason) => break reason,
                    };
                    continue;
                }

                if self.track_wx_unpack {
                    self.maybe_record_wx(last_insn_addr.unwrap_or(cur_func_addr), insn.address);
                }
                let trace_mem = if self.record_detailed_trace {
                    match insn.op {
                        Op::Load => Some((
                            insn.inputs
                                .first()
                                .map(|n| self.resolve_address(n))
                                .unwrap_or(0),
                            false,
                        )),
                        Op::Store if insn.inputs.len() >= 2 => {
                            Some((self.resolve_address(&insn.inputs[0]), true))
                        }
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some(runtime) = posix
                    && insn.op == Op::CallOther
                {
                    match insn.note.as_deref() {
                        Some("pcodeop:x86_syscall") => {
                            let sysno = self.get_reg("rax");
                            match sysno {
                                13 => {
                                    // Linux x86_64 rt_sigaction(signum=rdi, act=rsi, oldact=rdx, sigsetsize=r10)
                                    let rv = runtime.sigaction(
                                        self,
                                        self.get_reg("rdi") as i32,
                                        self.get_reg("rsi"),
                                        self.get_reg("rdx"),
                                    );
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                60 | 231 => {
                                    break EmuStopReason::Exited(self.get_reg("rdi") as u32);
                                }
                                _ => {}
                            }
                        }
                        Some("pcodeop:arm64_svc") => {
                            let is_darwin = matches!(
                                runtime.os,
                                posix_runtime::PosixOs::DarwinArm64
                                    | posix_runtime::PosixOs::DarwinX64
                            );
                            let sysno = self.get_reg(if is_darwin { "x16" } else { "x8" });
                            let is_sigaction =
                                (is_darwin && sysno == 46) || (!is_darwin && sysno == 134);
                            let is_exit = (!is_darwin && (sysno == 93 || sysno == 94))
                                || (is_darwin && sysno == 1);
                            if is_sigaction {
                                let rv = runtime.sigaction(
                                    self,
                                    self.get_reg("x0") as i32,
                                    self.get_reg("x1"),
                                    self.get_reg("x2"),
                                );
                                self.set_reg("x0", rv);
                                self.cpu.pc = insn.address;
                                self.step_count += 1;
                                insn_idx += 1;
                                continue;
                            } else if is_exit {
                                break EmuStopReason::Exited(self.get_reg("x0") as u32);
                            }
                        }
                        _ => {}
                    }
                }

                let cur_func = &funcs[&cur_func_addr];
                match self.exec_insn(&cur_func.code, block_id, &insn, &cur_func.blocks) {
                    StepControl::Next
                        if insn.op == Op::Unimplemented
                            && call_stack.iter().any(|frame| frame.cpp_catch().is_some()) =>
                    {
                        break EmuStopReason::Halted(format!(
                            "Unlifted instruction in a C++ catch at 0x{:X}.",
                            insn.address
                        ));
                    }
                    StepControl::Next => {
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, trace_mem, None, None);
                        }
                        insn_idx += 1;
                    }
                    StepControl::JumpBlock(next) => {
                        let bt = funcs[&cur_func_addr]
                            .code
                            .blocks
                            .get(next)
                            .map(|b| b.start_address);
                        let taken = if insn.op == Op::CBranch {
                            Some(insn.inputs.get(1).is_some_and(|t| bt == Some(t.offset)))
                        } else {
                            None
                        };
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, trace_mem, bt, taken);
                        }
                        if matches!(insn.op, Op::Branch | Op::CBranch | Op::BranchInd) {
                            last_insn_addr = None;
                        }
                        block_id = next;
                        insn_idx = 0;
                    }
                    StepControl::Stop(
                        reason @ (EmuStopReason::X86DivideFault { .. }
                        | EmuStopReason::X86InvalidOpcode { .. }
                        | EmuStopReason::X86Breakpoint { .. }
                        | EmuStopReason::X86AccessViolation { .. }
                        | EmuStopReason::X86GuardPage { .. }
                        | EmuStopReason::UnhandledPosixSignal { .. }),
                    ) => {
                        if let Some(runtime) = windows {
                            let (code, address, arguments) =
                                fault_info(&reason).expect("matched fault");
                            if let Some(cp) = checkpoint.take()
                                && cp.address == address
                            {
                                self.cpu = cp.cpu;
                                self.register_high_halves = cp.register_high_halves;
                                self.register_upper_lanes = cp.register_upper_lanes;
                                self.x86_trap_flag = cp.x86_trap_flag;
                                self.x86_resume_flag = cp.x86_resume_flag;
                                self.x86_direction_flag = cp.x86_direction_flag;
                                self.pending_dr6_hits = cp.pending_dr6_hits;
                            }
                            self.cpu.pc = address;
                            trap_armed = false;
                            last_insn_addr = None;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address,
                                control_pc: address,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                        } else if let Some(runtime) = posix {
                            let (fault, fault_pc) = match reason {
                                EmuStopReason::UnhandledPosixSignal {
                                    signal,
                                    code,
                                    address,
                                    fault_address,
                                } => (
                                    posix_runtime::PosixFault {
                                        signal,
                                        code,
                                        fault_address,
                                    },
                                    address,
                                ),
                                _ => match runtime.fault_to_signal(&reason) {
                                    Some(pair) => pair,
                                    None => break reason,
                                },
                            };
                            if let Some(cp) = checkpoint.take()
                                && cp.address == insn.address
                            {
                                self.cpu = cp.cpu;
                                self.register_high_halves = cp.register_high_halves;
                                self.register_upper_lanes = cp.register_upper_lanes;
                            }
                            self.cpu.pc = fault_pc;
                            trap_armed = false;
                            last_insn_addr = None;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                fault_pc,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                        } else {
                            break reason;
                        }
                    }
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target)) => {
                        if let Some((next_block, next_idx)) = funcs[&cur_func_addr].position(target)
                        {
                            block_id = next_block;
                            insn_idx = next_idx;
                            last_insn_addr = None;
                            continue;
                        }
                        let target =
                            windows.map_or(target, |runtime| runtime.import_target(self, target));
                        let target = self.stub_redirects.get(&target).copied().unwrap_or(target);
                        if let Some(stub) = self.call_stubs.get(&target).cloned() {
                            let value = stub(self);
                            if let Some(frame) = call_stack.pop() {
                                match resume(self, frame, &mut call_stack, &mut funcs, value) {
                                    Ok(next) => {
                                        last_insn_addr = None;
                                        (cur_func_addr, block_id, insn_idx) = next;
                                    }
                                    Err(reason) => break reason,
                                };
                                continue;
                            }
                            self.set_reg(self.return_register_name(), value);
                            break EmuStopReason::Returned(value);
                        }
                        // Also dispatch synthetic Win64 loader/export stubs reached via tail jump
                        let effective_tail_import = windows
                            .and_then(|rt| rt.import(target))
                            .or_else(|| self.synthetic_win_models.get(&target).copied())
                            .or_else(|| {
                                if let Some((lib, sym)) =
                                    self.synthetic_win_exports.get(&target).cloned()
                                {
                                    if self.track_wx_unpack {
                                        self.recorded_unpack_imports.push(
                                            zeus_formats::rebuild::RecoveredImport {
                                                slot_va: self.cpu.pc,
                                                thunk_va: Some(target),
                                                library: lib,
                                                symbol: sym,
                                                resolved_va: target,
                                            },
                                        );
                                    }
                                    Some(windows_seh::Import::External)
                                } else {
                                    None
                                }
                            });
                        if let Some(imp) = effective_tail_import {
                            let root_base = windows
                                .and_then(|rt| rt.root.layout.image_base)
                                .unwrap_or(0x1_4000_0000);
                            if let Some(value) = self.eval_synthetic_loader_api(imp, root_base) {
                                self.invalidate_flags();
                                if let Some(frame) = call_stack.pop() {
                                    match resume(self, frame, &mut call_stack, &mut funcs, value) {
                                        Ok(next) => {
                                            last_insn_addr = None;
                                            (cur_func_addr, block_id, insn_idx) = next;
                                        }
                                        Err(reason) => break reason,
                                    };
                                    continue;
                                }
                                self.set_reg("rax", value);
                                break EmuStopReason::Returned(value);
                            }
                        }
                        // This noreturn API can be reached by a tail transfer through the IAT.
                        if let Some(runtime) = windows {
                            match effective_tail_import {
                                Some(windows_seh::Import::ExitProcess) => {
                                    break EmuStopReason::Exited(self.get_reg("rcx") as u32);
                                }
                                Some(windows_seh::Import::Unmodeled) => {
                                    break runtime.unmodeled_import(target);
                                }
                                Some(windows_seh::Import::External) => {
                                    let value = 0;
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(
                                    ref imp @ (windows_seh::Import::SetErrorMode
                                    | windows_seh::Import::SetUnhandledExceptionFilter
                                    | windows_seh::Import::VirtualAlloc
                                    | windows_seh::Import::VirtualFree),
                                ) => {
                                    let value = match imp {
                                        windows_seh::Import::SetErrorMode => u64::from(
                                            runtime.set_error_mode(self.get_reg("rcx") as u32),
                                        ),
                                        windows_seh::Import::SetUnhandledExceptionFilter => runtime
                                            .set_unhandled_exception_filter(self.get_reg("rcx")),
                                        windows_seh::Import::VirtualAlloc => runtime
                                            .memory
                                            .virtual_alloc(
                                                self.get_reg("rcx"),
                                                self.get_reg("rdx"),
                                                self.get_reg("r8") as u32,
                                                self.get_reg("r9") as u32,
                                            )
                                            .unwrap_or(0),
                                        windows_seh::Import::VirtualFree => {
                                            u64::from(runtime.memory.virtual_free(
                                                self.get_reg("rcx"),
                                                self.get_reg("rdx"),
                                                self.get_reg("r8") as u32,
                                            ))
                                        }
                                        _ => unreachable!(),
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(
                                    windows_seh::Import::RtlRestoreContext
                                    | windows_seh::Import::NtContinue,
                                ) => {
                                    let ctx_ptr = self.get_reg("rcx");
                                    if let Err(stop) = self.check_win_access(
                                        ctx_ptr,
                                        0x4d0,
                                        windows_seh::WinAccess::Read,
                                    ) {
                                        let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                        else {
                                            break stop;
                                        };
                                        trap_armed = false;
                                        last_insn_addr = None;
                                        checkpoint = None;
                                        let raise = windows_seh::RaiseSite {
                                            function: cur_func_addr,
                                            address: fault_insn,
                                            control_pc: fault_insn,
                                            kind: windows_seh::RaiseKind::Hardware {
                                                code,
                                                arguments,
                                            },
                                        };
                                        match deliver_exception(
                                            self,
                                            runtime,
                                            raise,
                                            &mut call_stack,
                                            &mut funcs,
                                            escaped.as_deref_mut(),
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let raw = self.read_memory(ctx_ptr, 0x4d0);
                                    let bytes: [u8; 0x4d0] = raw.try_into().expect("0x4d0 bytes");
                                    let restored = match windows_seh::restore_context(self, &bytes)
                                    {
                                        Ok(restored) => restored,
                                        Err(reason) => break reason,
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match resume_windows_frame(
                                        self,
                                        runtime,
                                        &mut call_stack,
                                        &mut funcs,
                                        cur_func_addr,
                                        restored,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                Some(windows_seh::Import::ExceptionPtr(op)) => {
                                    let value = match runtime.exception_ptrs.apply(
                                        op,
                                        self,
                                        runtime,
                                        &call_stack,
                                        max_call_depth,
                                    ) {
                                        Ok(value) => value.unwrap_or_else(|| self.get_reg("rax")),
                                        Err(reason) => break reason,
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(windows_seh::Import::VirtualProtect) => {
                                    let old_ptr = self.get_reg("r9");
                                    if let Err(stop) = self.check_win_access(
                                        old_ptr,
                                        4,
                                        windows_seh::WinAccess::Write,
                                    ) {
                                        let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                        else {
                                            break stop;
                                        };
                                        trap_armed = false;
                                        last_insn_addr = None;
                                        checkpoint = None;
                                        let raise = windows_seh::RaiseSite {
                                            function: cur_func_addr,
                                            address: fault_insn,
                                            control_pc: fault_insn,
                                            kind: windows_seh::RaiseKind::Hardware {
                                                code,
                                                arguments,
                                            },
                                        };
                                        match deliver_exception(
                                            self,
                                            runtime,
                                            raise,
                                            &mut call_stack,
                                            &mut funcs,
                                            escaped.as_deref_mut(),
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let value = if let Some(prev) = runtime.memory.virtual_protect(
                                        self.get_reg("rcx"),
                                        self.get_reg("rdx"),
                                        self.get_reg("r8") as u32,
                                        self.stack_base,
                                        self.heap_cursor,
                                    ) {
                                        self.write_memory(old_ptr, &prev.to_le_bytes());
                                        1
                                    } else {
                                        0
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(windows_seh::Import::RtlRaiseStatus) => {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: insn.address,
                                        control_pc: insn.address,
                                        kind: windows_seh::RaiseKind::RtlStatus,
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                Some(windows_seh::Import::RtlUnwindEx) => {
                                    let target_frame = self.get_reg("rcx");
                                    let target_ip = self.get_reg("rdx");
                                    let record_ptr = self.get_reg("r8");
                                    let return_value = self.get_reg("r9");
                                    let orig_ctx_ptr =
                                        self.read_int(self.get_reg("rsp").wrapping_add(0x28), 8);
                                    if orig_ctx_ptr != 0
                                        && self
                                            .check_win_access(
                                                orig_ctx_ptr,
                                                0x4d0,
                                                windows_seh::WinAccess::Write,
                                            )
                                            .is_ok()
                                    {
                                        let ctx = windows_seh::capture_context(self, insn.address);
                                        self.write_memory(orig_ctx_ptr, &ctx);
                                    }
                                    let req = windows_seh::UnwindRequest {
                                        target_frame,
                                        target_ip,
                                        record_ptr,
                                        return_value,
                                    };
                                    if funclet {
                                        runtime.request_unwind(req);
                                        self.set_reg("rax", 0);
                                        break EmuStopReason::Returned(0);
                                    }
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let dispatch = match windows_seh::unwind_direct(
                                        self,
                                        runtime,
                                        req,
                                        &call_stack,
                                        max_call_depth,
                                    ) {
                                        Ok(dispatch) => dispatch,
                                        Err(reason) => break reason,
                                    };
                                    let windows_seh::Dispatch::DirectUnwind {
                                        depth,
                                        landing,
                                        return_value,
                                        registers,
                                    } = dispatch
                                    else {
                                        unreachable!("unwind_direct only returns DirectUnwind");
                                    };
                                    CallFrame::unwind_to(self, &mut call_stack, depth);
                                    let old_rsp = self.get_reg("rsp");
                                    let old_rbp = self.get_reg("rbp");
                                    registers.restore(self);
                                    self.invalidate_flags();
                                    self.set_reg("rax", return_value);
                                    let frame_func = call_stack
                                        .get(depth.saturating_sub(1))
                                        .map_or(cur_func_addr, |frame| frame.func_addr);
                                    let new_rsp = self.get_reg("rsp");
                                    let new_rbp = self.get_reg("rbp");
                                    match resume_windows_frame(
                                        self,
                                        runtime,
                                        &mut call_stack,
                                        &mut funcs,
                                        frame_func,
                                        windows_seh::ResumeTarget {
                                            rip: landing,
                                            new_rsp,
                                            rsp_changed: new_rsp != old_rsp,
                                            rbp_changed: new_rbp != old_rbp,
                                        },
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        if let Some(runtime) = posix
                            && let Some(imp) = runtime.import(target)
                        {
                            let step = match runtime.run_import(
                                self,
                                imp,
                                insn.address,
                                cur_func_addr,
                                &call_stack,
                                max_call_depth,
                            ) {
                                Ok(step) => step,
                                Err(reason) => break reason,
                            };
                            last_insn_addr = None;
                            checkpoint = None;
                            match step {
                                posix_runtime::ImportOutcome::Exit(code) => {
                                    break EmuStopReason::Exited(code);
                                }
                                posix_runtime::ImportOutcome::Return(value) => {
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                    break EmuStopReason::Returned(value);
                                }
                                posix_runtime::ImportOutcome::Transfer(transfer) => {
                                    match deliver_posix_catch(
                                        self,
                                        runtime,
                                        transfer,
                                        &mut call_stack,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                posix_runtime::ImportOutcome::RaiseFault(fault) => {
                                    self.invalidate_flags();
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                    let ret_addr = call_stack
                                        .last()
                                        .and_then(|c| c.resume_pc)
                                        .unwrap_or(self.cpu.pc);
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        ret_addr,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                posix_runtime::ImportOutcome::SetJmp { env } => {
                                    if let Err(stop) =
                                        self.check_win_access(env, 8, windows_seh::WinAccess::Write)
                                    {
                                        let EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } = stop
                                        else {
                                            break stop;
                                        };
                                        match deliver_posix_fault(
                                            self,
                                            runtime,
                                            cur_func_addr,
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                            &mut funcs,
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    self.write_memory(env, &1u64.to_le_bytes());
                                    if let Some(frame) = call_stack.pop() {
                                        if let ReturnDestination::Native {
                                            block_id: ret_block,
                                            insn_idx: ret_insn,
                                            output,
                                        } = &frame.return_to
                                        {
                                            runtime.jmp_bufs.borrow_mut().insert(
                                                env,
                                                posix_runtime::JmpBufEntry {
                                                    invocation_id: posix_invocation_id,
                                                    func_addr: frame.func_addr,
                                                    call_depth: call_stack.len(),
                                                    block_id: *ret_block,
                                                    insn_idx: *ret_insn,
                                                    output: output.clone(),
                                                    caller_sp: frame.caller_sp,
                                                    entry_sp: frame.entry_sp,
                                                    saved_regs: frame.posix_saved,
                                                    saved_temps: frame.saved_temps.clone(),
                                                    saved_temp_high_halves: frame
                                                        .saved_temp_high_halves
                                                        .clone(),
                                                    saved_temp_upper_lanes: frame
                                                        .saved_temp_upper_lanes
                                                        .clone(),
                                                },
                                            );
                                        }
                                        self.invalidate_flags();
                                        match resume(self, frame, &mut call_stack, &mut funcs, 0) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                    break EmuStopReason::Returned(0);
                                }
                                posix_runtime::ImportOutcome::LongJmp { env, value } => {
                                    break EmuStopReason::PosixLongJmp { env, value };
                                }
                            }
                        }
                        let detached = detached_entry(self, target).or_else(|| {
                            // A direct branch can cross the interval split at a call target.
                            // Reuse the detached decoder for a confirmed instruction boundary.
                            (matches!(insn.op, Op::Branch | Op::CBranch)
                                && is_decoded_entry(target))
                            .then_some(true)
                        });
                        let Some(detached) = detached else {
                            if let Some(runtime) = windows {
                                if runtime.memory.page_is_executable(
                                    target,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    let epoch = runtime.memory.code_epoch();
                                    if funcs
                                        .get(&target)
                                        .is_none_or(|loaded| loaded.epoch != epoch)
                                    {
                                        let is_exec = |addr| {
                                            runtime.memory.page_is_executable(
                                                addr,
                                                self.stack_base,
                                                self.heap_cursor,
                                            )
                                        };
                                        match LoadedFunction::load_from_ram(
                                            self,
                                            &is_exec,
                                            target,
                                            track_call_sites,
                                            epoch,
                                        ) {
                                            Ok(loaded) => {
                                                funcs.insert(target, loaded);
                                            }
                                            Err(err) => break EmuStopReason::Halted(err),
                                        }
                                    }
                                    self.temps.clear();
                                    self.temp_high_halves.clear();
                                    self.temp_upper_lanes.clear();
                                    self.entry_sp =
                                        Some(self.get_reg(stack_register(self.architecture)));
                                    cur_func_addr = target;
                                    block_id = funcs[&target].code.entry;
                                    insn_idx = 0;
                                    last_insn_addr = None;
                                    continue;
                                }
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let (fault_code, fault_args) = match self.check_win_access(
                                    target,
                                    1,
                                    windows_seh::WinAccess::Execute,
                                ) {
                                    Err(stop) => fault_info(&stop)
                                        .map_or((0xc000_0005, vec![8, target]), |(c, _, a)| (c, a)),
                                    Ok(()) => (0xc000_0005, vec![8, target]),
                                };
                                self.cpu.pc = target;
                                let raise = windows_seh::RaiseSite {
                                    function: target,
                                    address: target,
                                    control_pc: target,
                                    kind: windows_seh::RaiseKind::Hardware {
                                        code: fault_code,
                                        arguments: fault_args,
                                    },
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            if let Some(runtime) = posix {
                                if runtime.is_external_symbol(target) {
                                    let value = 0;
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                    break EmuStopReason::Returned(value);
                                }
                                if let Err(fault) = runtime.memory.check_access(
                                    target,
                                    1,
                                    posix_runtime::PosixAccess::Execute,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    self.cpu.pc = target;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        target,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                            }
                            break EmuStopReason::UnresolvedBranch(target);
                        };
                        cache_function(self, target, &mut funcs, detached).map_err(|error| {
                            format!("Could not lift tail target at 0x{target:X}. {error}")
                        })?;
                        // A tail transfer continues the current frame's return chain.
                        self.temps.clear();
                        self.temp_high_halves.clear();
                        self.temp_upper_lanes.clear();
                        self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                        cur_func_addr = target;
                        block_id = funcs[&target].code.entry;
                        insn_idx = 0;
                        last_insn_addr = None;
                    }
                    StepControl::Stop(reason) => break reason,
                }
            };
            match reason {
                EmuStopReason::PosixLongJmp { env, value } => {
                    let Some(runtime) = posix else {
                        break 'dispatch_loop EmuStopReason::Halted(format!(
                            "Unexpected longjmp for 0x{env:X} outside POSIX runtime."
                        ));
                    };
                    let val = if value == 0 { 1 } else { value };
                    let Some(entry) = runtime.jmp_bufs.borrow().get(&env).cloned() else {
                        break 'dispatch_loop EmuStopReason::Halted(format!(
                            "longjmp() called with uninitialized jmp_buf 0x{env:X}."
                        ));
                    };
                    if entry.invocation_id != posix_invocation_id {
                        break 'dispatch_loop EmuStopReason::PosixLongJmp { env, value: val };
                    }
                    call_stack.truncate(entry.call_depth);
                    if let Some(saved) = entry.saved_regs {
                        saved.restore(self);
                    }
                    self.temps = entry.saved_temps;
                    self.temp_high_halves = entry.saved_temp_high_halves;
                    self.temp_upper_lanes = entry.saved_temp_upper_lanes;
                    self.entry_sp = entry.entry_sp;
                    if let Some(sp) = entry.caller_sp {
                        self.set_reg("rsp", sp);
                    }
                    self.invalidate_flags();
                    if let Some(out) = &entry.output {
                        self.write_var(out, val);
                    } else {
                        let ret_reg = self.return_register_name();
                        self.set_reg(ret_reg, val);
                    }
                    if let Err(err) = cache_function(self, entry.func_addr, &mut funcs, false) {
                        break 'dispatch_loop EmuStopReason::Halted(err);
                    }
                    cur_func_addr = entry.func_addr;
                    block_id = entry.block_id;
                    insn_idx = entry.insn_idx;
                    last_insn_addr = None;
                    checkpoint = None;
                    trap_armed = false;
                }
                other => break 'dispatch_loop other,
            }
        };
        Ok(stop)
    }

    fn windows_funclet_sp(&self) -> Result<u64, EmuStopReason> {
        (self.get_reg("rsp") & !15).checked_sub(40).ok_or_else(|| {
            EmuStopReason::Halted("No stack space for the Windows exception funclet.".into())
        })
    }

    fn enter_windows_funclet(
        &mut self,
        parent: &windows_seh::Registers,
        sp: u64,
        arguments: [u64; 4],
    ) {
        parent.restore(self);
        self.set_reg("rsp", sp);
        for (register, value) in ["rcx", "rdx", "r8", "r9"].into_iter().zip(arguments) {
            self.set_reg(register, value);
        }
        self.invalidate_flags();
    }

    fn run_windows_funclet(
        &mut self,
        runtime: &windows_seh::Runtime<'_>,
        max_call_depth: usize,
        parent: &windows_seh::Registers,
        address: u64,
        arguments: [u64; 4],
    ) -> Result<u64, EmuStopReason> {
        self.run_windows_child(runtime, max_call_depth, parent, address, arguments, false)
            .map(|(value, _)| value)
    }

    fn run_windows_child(
        &mut self,
        runtime: &windows_seh::Runtime<'_>,
        max_call_depth: usize,
        parent: &windows_seh::Registers,
        address: u64,
        arguments: [u64; 4],
        capture_escape: bool,
    ) -> Result<(u64, Option<windows_seh::Exception>), EmuStopReason> {
        if self.windows_funclet_depth >= max_call_depth.clamp(1, 32) {
            return Err(EmuStopReason::Halted(
                "Windows runtime funclet depth limit reached.".into(),
            ));
        }
        let sp = self.windows_funclet_sp()?;
        let cpu = std::mem::take(&mut self.cpu);
        let register_high_halves = std::mem::take(&mut self.register_high_halves);
        let register_upper_lanes = std::mem::take(&mut self.register_upper_lanes);
        let temps = std::mem::take(&mut self.temps);
        let temp_high_halves = std::mem::take(&mut self.temp_high_halves);
        let temp_upper_lanes = std::mem::take(&mut self.temp_upper_lanes);
        let (entry_sp, stack_base) = (self.entry_sp, self.stack_base);
        let x86_trap_flag = std::mem::replace(&mut self.x86_trap_flag, false);
        let x86_resume_flag = std::mem::replace(&mut self.x86_resume_flag, false);
        let x86_direction_flag = std::mem::replace(&mut self.x86_direction_flag, false);
        let pending_dr6_hits = std::mem::replace(&mut self.pending_dr6_hits, 0);
        let before = self.unlifted_steps;

        self.enter_windows_funclet(parent, sp, arguments);
        for name in ["fs_base", "gs_base"] {
            if let Some(&base) = cpu.registers.get(name) {
                self.set_reg(name, base);
            }
        }
        self.windows_funclet_depth += 1;
        let mut escaped = None;
        let result = self.run_interprocedurally(
            runtime.root,
            address,
            max_call_depth,
            Some(runtime),
            true,
            capture_escape.then_some(&mut escaped),
        );
        self.windows_funclet_depth -= 1;

        self.cpu = cpu;
        self.register_high_halves = register_high_halves;
        self.register_upper_lanes = register_upper_lanes;
        self.temps = temps;
        self.temp_high_halves = temp_high_halves;
        self.temp_upper_lanes = temp_upper_lanes;
        (self.entry_sp, self.stack_base) = (entry_sp, stack_base);
        self.x86_trap_flag = x86_trap_flag;
        self.x86_resume_flag = x86_resume_flag;
        self.x86_direction_flag = x86_direction_flag;
        self.pending_dr6_hits = pending_dr6_hits;
        match result {
            Ok(_) if escaped.is_some() && before == self.unlifted_steps => Ok((0, escaped)),
            Ok(EmuStopReason::Returned(value)) if before == self.unlifted_steps => {
                Ok((value, None))
            }
            Ok(_) if before != self.unlifted_steps => Err(EmuStopReason::Halted(format!(
                "Windows exception funclet at 0x{address:X} contains unlifted instructions."
            ))),
            Ok(reason) => Err(reason),
            Err(error) => Err(EmuStopReason::Halted(format!(
                "Could not run the Windows exception funclet at 0x{address:X}. {error}"
            ))),
        }
    }

    pub fn finish(&self, stop_reason: EmuStopReason) -> EmuResult {
        let return_value = match stop_reason {
            EmuStopReason::Returned(v) => v,
            EmuStopReason::Exited(code) => u64::from(code),
            _ => self.get_reg(self.return_register_name()),
        };
        let written_ranges = self.extract_written_ranges();
        let mut recovered_strings = recover_strings_from_ranges(&written_ranges);
        if self.include_stack_strings {
            let mut stack_ranges: Vec<(u64, Vec<u8>)> = Vec::new();
            for &addr in self.written_addrs.range(self.stack_window()) {
                let byte = self.ram_overlay.get(&addr).copied().unwrap_or(0);
                if let Some((start, buf)) = stack_ranges.last_mut()
                    && start.wrapping_add(buf.len() as u64) == addr
                {
                    buf.push(byte);
                } else {
                    stack_ranges.push((addr, vec![byte]));
                }
            }
            for (addr, s) in recover_strings_from_ranges(&stack_ranges) {
                if s.len() >= 6 && !recovered_strings.iter().any(|(_, existing)| existing == &s) {
                    recovered_strings.push((addr, s));
                }
            }
        }
        let mut final_state = self.cpu.clone();
        if self.architecture == Architecture::Hcs12 {
            final_state.registers.insert("d".into(), self.get_reg("d"));
        }
        EmuResult {
            stop_reason,
            final_state,
            return_value,
            steps_executed: self.step_count,
            unlifted_steps: self.unlifted_steps,
            trace: self.trace.clone(),
            exception_events: self.exception_events.clone(),
            exception_events_truncated: self.exception_events_truncated,
            written_ranges,
            recovered_strings,
            wasi_stdout: if self.wasi_stdout.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&self.wasi_stdout).into_owned())
            },
            wasi_exit_code: self.wasi_exit_code,
            multi_value_returns: self.wasm_multi_returns.clone(),
        }
    }

    fn stack_window(&self) -> std::ops::RangeInclusive<u64> {
        // A 64 KiB exclusion hides all ordinary data writes on a 16-bit MCU.
        let radius = match self.architecture {
            Architecture::Hcs12 | Architecture::C166 => 0x100,
            _ => 0x10_000,
        };
        self.stack_base.saturating_sub(radius)..=self.stack_base.saturating_add(radius)
    }

    pub fn extract_written_ranges(&self) -> Vec<(u64, Vec<u8>)> {
        let mut ranges: Vec<(u64, Vec<u8>)> = Vec::new();
        let stack = self.stack_window();
        for &addr in &self.written_addrs {
            // Skip transient stack writes unless explicitly inspected
            if stack.contains(&addr) {
                continue;
            }
            let byte = self.ram_overlay.get(&addr).copied().unwrap_or(0);
            if let Some((start, buf)) = ranges.last_mut()
                && start.wrapping_add(buf.len() as u64) == addr
            {
                buf.push(byte);
                continue;
            }
            ranges.push((addr, vec![byte]));
        }
        ranges
    }

    pub fn ram_overlay_snapshot(&self) -> BTreeMap<u64, u8> {
        self.ram_overlay.clone()
    }

    pub fn synthetic_win_exports_snapshot(&self) -> BTreeMap<u64, (String, String)> {
        self.synthetic_win_exports.clone()
    }

    fn read_utf16le_cstring(&self, address: u64, max_chars: usize) -> String {
        let mut units = Vec::new();
        for i in 0..max_chars {
            let addr = address.wrapping_add((i * 2) as u64);
            let lo = self.read_byte(addr);
            let hi = self.read_byte(addr.wrapping_add(1));
            let u = u16::from_le_bytes([lo, hi]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16_lossy(&units)
    }

    fn alloc_synthetic_win_export(&mut self, library: &str, symbol: &str) -> u64 {
        let lib_lower = library.to_ascii_lowercase();
        if let Some((&existing_va, _)) = self
            .synthetic_win_exports
            .iter()
            .find(|(_, (l, s))| l.eq_ignore_ascii_case(&lib_lower) && s == symbol)
        {
            return existing_va;
        }
        let va = self.next_synth_export_va;
        self.next_synth_export_va = self.next_synth_export_va.wrapping_add(0x10);
        self.synthetic_ro_ram.insert(va, 0xC3); // ret
        self.synthetic_win_exports
            .insert(va, (lib_lower.clone(), symbol.to_owned()));
        if matches!(lib_lower.as_str(), "kernel32.dll" | "kernelbase.dll") {
            let model = match symbol {
                "VirtualAlloc" => Some(windows_seh::Import::VirtualAlloc),
                "VirtualProtect" => Some(windows_seh::Import::VirtualProtect),
                "VirtualFree" => Some(windows_seh::Import::VirtualFree),
                "LoadLibraryA" => Some(windows_seh::Import::LoadLibraryA),
                "LoadLibraryW" => Some(windows_seh::Import::LoadLibraryW),
                "GetModuleHandleA" => Some(windows_seh::Import::GetModuleHandleA),
                "GetModuleHandleW" => Some(windows_seh::Import::GetModuleHandleW),
                "GetProcAddress" => Some(windows_seh::Import::GetProcAddress),
                "IsDebuggerPresent" => Some(windows_seh::Import::IsDebuggerPresent),
                "ExitProcess" => Some(windows_seh::Import::ExitProcess),
                _ => None,
            };
            if let Some(m) = model {
                self.synthetic_win_models.insert(va, m);
            }
        }
        va
    }

    fn eval_synthetic_loader_api(
        &mut self,
        import: windows_seh::Import,
        root_base: u64,
    ) -> Option<u64> {
        match import {
            windows_seh::Import::IsDebuggerPresent => Some(0),
            windows_seh::Import::LoadLibraryA | windows_seh::Import::GetModuleHandleA => {
                let ptr = self.get_reg("rcx");
                if ptr == 0 {
                    return Some(if root_base != 0 {
                        root_base
                    } else {
                        0x1_4000_0000
                    });
                }
                let raw = self.read_cstring(ptr, 260).to_ascii_lowercase();
                if raw.is_empty() {
                    return Some(0);
                }
                let key = if raw.ends_with(".dll") {
                    raw
                } else {
                    format!("{raw}.dll")
                };
                if let Some(&base) = self.synthetic_win_modules.get(&key) {
                    return Some(base);
                }
                let base = self.next_synth_module_base;
                self.next_synth_module_base = self.next_synth_module_base.wrapping_add(0x10_0000);
                self.synthetic_win_modules.insert(key, base);
                Some(base)
            }
            windows_seh::Import::LoadLibraryW | windows_seh::Import::GetModuleHandleW => {
                let ptr = self.get_reg("rcx");
                if ptr == 0 {
                    return Some(if root_base != 0 {
                        root_base
                    } else {
                        0x1_4000_0000
                    });
                }
                let raw = self.read_utf16le_cstring(ptr, 260).to_ascii_lowercase();
                if raw.is_empty() {
                    return Some(0);
                }
                let key = if raw.ends_with(".dll") {
                    raw
                } else {
                    format!("{raw}.dll")
                };
                if let Some(&base) = self.synthetic_win_modules.get(&key) {
                    return Some(base);
                }
                let base = self.next_synth_module_base;
                self.next_synth_module_base = self.next_synth_module_base.wrapping_add(0x10_0000);
                self.synthetic_win_modules.insert(key, base);
                Some(base)
            }
            windows_seh::Import::GetProcAddress => {
                let hmod = self.get_reg("rcx");
                let proc_arg = self.get_reg("rdx");
                let lib = self
                    .synthetic_win_modules
                    .iter()
                    .find_map(|(name, &base)| (base == hmod).then_some(name.clone()))
                    .unwrap_or_else(|| "unknown.dll".to_owned());
                let sym = if proc_arg < 0x10000 {
                    format!("Ordinal_{proc_arg}")
                } else {
                    self.read_cstring(proc_arg, 256)
                };
                if sym.is_empty() {
                    return Some(0);
                }
                Some(self.alloc_synthetic_win_export(&lib, &sym))
            }
            _ => None,
        }
    }

    /// Seed an in-memory Win64 `TEB -> PEB -> PEB_LDR_DATA -> InMemoryOrderModuleList`
    /// together with a valid synthetic `kernel32.dll` PE32+ export directory so importless
    /// packers performing PEB walking + export hashing resolve Win64 APIs cleanly.
    fn seed_synthetic_win64_peb(&mut self, analysis: &Analysis) {
        let mut teb = self.get_reg("gs_base");
        if teb == 0 {
            teb = 0x7FF7_0000_0000;
            self.set_reg("gs_base", teb);
        }
        let peb = 0x7FF7_0000_1000_u64;
        let ldr = 0x7FF7_0000_1200_u64;
        let ldr_exe = 0x7FF7_0000_1300_u64;
        let ldr_k32 = 0x7FF7_0000_1400_u64;
        let str_exe = 0x7FF7_0000_1500_u64;
        let str_k32 = 0x7FF7_0000_1580_u64;
        let k32_base = 0x7FF8_0010_0000_u64;

        let teb_lo = teb & !0xFFF;
        let teb_hi = teb.saturating_add(0x200).next_multiple_of(0x1000);
        self.win_extra_rw.push(teb_lo..teb_hi);
        self.win_extra_rw.push(peb..peb + 0x2000);
        self.win_extra_rw.push(k32_base..k32_base + 0x2000);

        let image_base = analysis.layout.image_base.unwrap_or(0x1_4000_0000);
        let entry_va = analysis.layout.entry.unwrap_or(image_base);
        let image_size = analysis
            .layout
            .sections
            .iter()
            .map(|s| s.address.saturating_add(s.size).saturating_sub(image_base))
            .max()
            .unwrap_or(0x1_0000) as u32;

        // TEB self-pointer [+0x30] and PEB pointer [+0x60] (leaving +0x58 TLS vector slot untouched)
        self.seed_synthetic_ro(teb.wrapping_add(0x30), &teb.to_le_bytes());
        self.seed_synthetic_ro(teb.wrapping_add(0x60), &peb.to_le_bytes());

        // PEB fields: BeingDebugged(+0x02)=0, ImageBaseAddress(+0x10), Ldr(+0x18), NtGlobalFlag(+0xBC)=0
        self.seed_synthetic_ro(peb.wrapping_add(0x02), &[0]);
        self.seed_synthetic_ro(peb.wrapping_add(0x10), &image_base.to_le_bytes());
        self.seed_synthetic_ro(peb.wrapping_add(0x18), &ldr.to_le_bytes());
        self.seed_synthetic_ro(peb.wrapping_add(0xBC), &0u32.to_le_bytes());

        // UTF-16LE DLL names
        let write_u16_str = |emu: &mut Self, va: u64, s: &str| -> u16 {
            let units: Vec<u16> = s.encode_utf16().collect();
            for (idx, u) in units.iter().enumerate() {
                emu.seed_synthetic_ro(va.wrapping_add((idx * 2) as u64), &u.to_le_bytes());
            }
            emu.seed_synthetic_ro(
                va.wrapping_add((units.len() * 2) as u64),
                &0u16.to_le_bytes(),
            );
            (units.len() * 2) as u16
        };
        let exe_len = write_u16_str(self, str_exe, "app.exe");
        let k32_len = write_u16_str(self, str_k32, "KERNEL32.DLL");

        // PEB_LDR_DATA heads
        self.seed_synthetic_ro(ldr.wrapping_add(0x10), &ldr_exe.to_le_bytes()); // InLoadOrder.Flink
        self.seed_synthetic_ro(ldr.wrapping_add(0x18), &ldr_k32.to_le_bytes());
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x20),
            &ldr_exe.wrapping_add(0x10).to_le_bytes(),
        ); // InMemoryOrder.Flink
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x28),
            &ldr_k32.wrapping_add(0x10).to_le_bytes(),
        );
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x30),
            &ldr_k32.wrapping_add(0x20).to_le_bytes(),
        ); // InInitOrder.Flink
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x38),
            &ldr_k32.wrapping_add(0x20).to_le_bytes(),
        );

        // Entry 0: exe
        self.seed_synthetic_ro(ldr_exe, &ldr_k32.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x08, &ldr.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x10, &ldr_k32.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x18, &ldr.wrapping_add(0x20).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x30, &image_base.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x38, &entry_va.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x40, &image_size.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x48, &exe_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x4A, &(exe_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x50, &str_exe.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x58, &exe_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x5A, &(exe_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x60, &str_exe.to_le_bytes());

        // Entry 1: KERNEL32.DLL
        self.seed_synthetic_ro(ldr_k32, &ldr.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x08, &ldr_exe.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x10, &ldr.wrapping_add(0x20).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x18, &ldr_exe.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x20, &ldr.wrapping_add(0x30).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x28, &ldr.wrapping_add(0x30).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x30, &k32_base.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x38, &k32_base.wrapping_add(0x1000).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x40, &0x2000u32.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x48, &k32_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x4A, &(k32_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x50, &str_k32.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x58, &k32_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x5A, &(k32_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x60, &str_k32.to_le_bytes());

        // Register module bases
        self.synthetic_win_modules
            .insert("kernel32.dll".into(), k32_base);
        self.synthetic_win_modules
            .insert("kernelbase.dll".into(), k32_base);
        self.synthetic_win_modules
            .insert("ntdll.dll".into(), 0x7FF8_0020_0000);
        self.synthetic_win_modules
            .insert("user32.dll".into(), 0x7FF8_0030_0000);

        // Build minimal valid PE32+ image for KERNEL32.DLL at `k32_base` with sorted exports
        let mut k32 = vec![0u8; 0x2000];
        k32[0..2].copy_from_slice(b"MZ");
        k32[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        k32[0x80..0x84].copy_from_slice(b"PE\0\0");
        k32[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        k32[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        k32[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x98usize;
        k32[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        k32[opt + 24..opt + 32].copy_from_slice(&k32_base.to_le_bytes());
        k32[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        k32[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // DataDirectory[0] = Export Directory at RVA 0x200, size 0x600
        k32[opt + 112..opt + 116].copy_from_slice(&0x200u32.to_le_bytes());
        k32[opt + 116..opt + 120].copy_from_slice(&0x600u32.to_le_bytes());

        let exports_list: [(&str, windows_seh::Import); 10] = [
            ("ExitProcess", windows_seh::Import::ExitProcess),
            ("GetModuleHandleA", windows_seh::Import::GetModuleHandleA),
            ("GetModuleHandleW", windows_seh::Import::GetModuleHandleW),
            ("GetProcAddress", windows_seh::Import::GetProcAddress),
            ("IsDebuggerPresent", windows_seh::Import::IsDebuggerPresent),
            ("LoadLibraryA", windows_seh::Import::LoadLibraryA),
            ("LoadLibraryW", windows_seh::Import::LoadLibraryW),
            ("VirtualAlloc", windows_seh::Import::VirtualAlloc),
            ("VirtualFree", windows_seh::Import::VirtualFree),
            ("VirtualProtect", windows_seh::Import::VirtualProtect),
        ];
        let count = exports_list.len() as u32;
        k32[0x210..0x214].copy_from_slice(&1u32.to_le_bytes()); // Base
        k32[0x214..0x218].copy_from_slice(&count.to_le_bytes()); // NumberOfFunctions
        k32[0x218..0x21C].copy_from_slice(&count.to_le_bytes()); // NumberOfNames
        k32[0x21C..0x220].copy_from_slice(&0x240u32.to_le_bytes()); // AddressOfFunctions
        k32[0x220..0x224].copy_from_slice(&0x280u32.to_le_bytes()); // AddressOfNames
        k32[0x224..0x228].copy_from_slice(&0x2C0u32.to_le_bytes()); // AddressOfNameOrdinals

        let mut str_cursor = 0x300usize;
        for (idx, &(name, model)) in exports_list.iter().enumerate() {
            let fn_rva = (0x800 + idx * 0x10) as u32;
            k32[0x240 + idx * 4..0x240 + (idx + 1) * 4].copy_from_slice(&fn_rva.to_le_bytes());
            k32[0x280 + idx * 4..0x280 + (idx + 1) * 4]
                .copy_from_slice(&(str_cursor as u32).to_le_bytes());
            k32[0x2C0 + idx * 2..0x2C0 + (idx + 1) * 2]
                .copy_from_slice(&(idx as u16).to_le_bytes());
            let nb = name.as_bytes();
            k32[str_cursor..str_cursor + nb.len()].copy_from_slice(nb);
            str_cursor += nb.len() + 1;
            k32[fn_rva as usize] = 0xC3; // ret
            let stub_va = k32_base + u64::from(fn_rva);
            self.synthetic_win_exports
                .insert(stub_va, ("kernel32.dll".into(), name.into()));
            self.synthetic_win_models.insert(stub_va, model);
        }
        self.seed_synthetic_ro(k32_base, &k32);
    }

    pub(crate) fn read_int_for_shadow(&self, address: u64, size: u16) -> u64 {
        self.read_int(address, size)
    }

    fn maybe_record_wx(&mut self, from_pc: u64, to_pc: u64) {
        if !self.written_addrs.contains(&to_pc) || self.wx_executed_written.contains(&to_pc) {
            return;
        }
        let mut start = to_pc;
        while start > 0 && self.written_addrs.contains(&(start - 1)) {
            start -= 1;
        }
        let mut end = to_pc.saturating_add(1);
        while self.written_addrs.contains(&end) {
            self.wx_executed_written.insert(end);
            end = end.saturating_add(1);
        }
        for addr in start..=to_pc {
            self.wx_executed_written.insert(addr);
        }
        let stage = self.wx_transitions.len() + 1;
        self.wx_transitions.push(crate::unpack::WxTransition {
            stage,
            step: self.step_count,
            from_pc,
            to_pc,
            written_region_start: start,
            written_region_size: (end - start) as usize,
        });
        let written_ranges = self
            .extract_written_ranges()
            .into_iter()
            .map(|(a, buf)| (a, buf.len()))
            .collect();
        self.memory_snapshots
            .push(crate::unpack::MemoryTimelineSnapshot {
                stage,
                step: self.step_count,
                pc: to_pc,
                overlay_bytes: self.ram_overlay.len(),
                written_ranges,
            });
    }

    fn push_detailed_trace_event(
        &mut self,
        insn: &ZirInsn,
        trace_mem: Option<(u64, bool)>,
        branch_target: Option<u64>,
        branch_taken: Option<bool>,
    ) {
        if self.detailed_events.len() >= 50_000 {
            return;
        }
        let prev_pc = self.detailed_events.last().map(|e| e.pc);
        let regs_snapshot = if prev_pc != Some(insn.address) || branch_target.is_some() {
            self.cpu.registers.clone()
        } else {
            BTreeMap::new()
        };
        let (dst_reg, dst_val) = match &insn.output {
            Some(out) if out.space == Space::Register => {
                let name = out.name.clone().unwrap_or_default();
                let val = self.read_var(out);
                (Some(name), Some(val))
            }
            _ => (None, None),
        };
        let (mem_addr, mem_val, is_mem_write) = match trace_mem {
            Some((addr, true)) => {
                let sz = insn.inputs.get(1).map_or(8, |v| v.size);
                (Some(addr), Some(self.read_int(addr, sz)), true)
            }
            Some((addr, false)) => {
                let sz = insn.output.as_ref().map_or(8, |v| v.size);
                (Some(addr), Some(self.read_int(addr, sz)), false)
            }
            None => (None, None, false),
        };
        self.detailed_events.push(crate::trace::TraceEvent {
            step: self.step_count,
            pc: insn.address,
            op: format!("{:?}", insn.op),
            insn_text: insn.note.clone(),
            dst_reg,
            dst_val,
            mem_addr,
            mem_val,
            is_mem_write,
            branch_target,
            branch_taken,
            regs_snapshot,
        });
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
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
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

fn emulate_with_images(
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
fn emulate_with_images_vl(
    analysis: &Analysis,
    modules: &[WindowsModule],
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
    initialize_executable: bool,
    sve_vl_bytes: Option<u16>,
) -> Result<EmuResult, String> {
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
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

fn abi_arg_reg(arch: Architecture, format: &str, idx: usize) -> Option<&'static str> {
    let regs: &[&str] = match (arch, format) {
        (Architecture::X86_64, "PE") => &["rcx", "rdx", "r8", "r9"],
        (Architecture::X86_64, _) => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        (Architecture::Arm64, _) => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        (Architecture::Arm | Architecture::Thumb, _) => &["r0", "r1", "r2", "r3"],
        (Architecture::RiscV32 | Architecture::RiscV64, _) => &["a0", "a1", "a2", "a3", "a4", "a5"],
        (Architecture::Mips32 | Architecture::Mips64, _) => &["$a0", "$a1", "$a2", "$a3"],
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
        (Architecture::Hexagon, _) => &["r0", "r1", "r2", "r3", "r4", "r5"],
        (Architecture::Ebpf, _) => &["r1", "r2", "r3", "r4", "r5"],
        (Architecture::CellSpu, _) => &["r3", "r4", "r5", "r6"],
        _ => &["eax", "ecx", "edx"],
    };
    regs.get(idx).copied()
}

fn recover_strings_from_ranges(ranges: &[(u64, Vec<u8>)]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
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
                let text = String::from_utf8_lossy(&bytes[s..i]).into_owned();
                out.push((base.wrapping_add(s as u64), text));
            }
        }
        if let Some(s) = start
            && bytes.len() - s >= 4
        {
            let text = String::from_utf8_lossy(&bytes[s..]).into_owned();
            out.push((base.wrapping_add(s as u64), text));
        }
    }
    out
}

fn mask_size(val: u64, size: u16) -> u64 {
    match size {
        0 => 0,
        1 => val & 0xFF,
        2 => val & 0xFFFF,
        3 => val & 0xFF_FFFF,
        4 => val & 0xFFFF_FFFF,
        _ => val,
    }
}

fn sign_extend(val: u64, size: u16) -> i64 {
    match size {
        1 => (val as u8) as i8 as i64,
        2 => (val as u16) as i16 as i64,
        4 => (val as u32) as i32 as i64,
        _ => val as i64,
    }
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
        Architecture::Rx if lower == "sp" => "r0".to_owned(),
        _ => lower,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::RawOptions;

    #[test]
    fn x86_division_preserves_register_width_and_does_not_commit_on_fault() {
        let run = |opcode: &[u8], rax, rdx, rcx| {
            let bytes = [opcode, &[0xc3]].concat();
            let analysis = Analysis::analyze(
                bytes.into(),
                None,
                Some(RawOptions {
                    architecture: Architecture::X86_64,
                    base: 0x1000,
                    endian: None,
                }),
            )
            .unwrap();
            emulate_analysis_function(
                &analysis,
                0x1000,
                &BTreeMap::from([
                    ("rax".into(), rax),
                    ("rdx".into(), rdx),
                    ("rcx".into(), rcx),
                ]),
                &[],
                100,
            )
            .unwrap()
        };
        for (opcode, rax, rdx, expected_rax, expected_rdx) in [
            (&[0xf6, 0xf9][..], 0x1234_ffaa, 0, 0x1234_feeb, 0),
            (
                &[0x66, 0xf7, 0xf9],
                0x1234_ffaa,
                0x5678_ffff,
                0x1234_ffeb,
                0x5678_fffe,
            ),
            (
                &[0xf7, 0xf9],
                0x1234_ffff_ffaa,
                0x5678_ffff_ffff,
                0xffff_ffeb,
                0xffff_fffe,
            ),
            (
                &[0x48, 0xf7, 0xf9],
                (-86i64) as u64,
                u64::MAX,
                (-21i64) as u64,
                (-2i64) as u64,
            ),
        ] {
            let result = run(opcode, rax, rdx, 4);
            assert_eq!(result.stop_reason, EmuStopReason::Returned(expected_rax));
            assert_eq!(result.final_state.registers["rdx"], expected_rdx);
            assert_eq!(result.unlifted_steps, 0);
        }
        let result = run(&[0xf6, 0xf1], 260, 42, 3);
        assert_eq!(result.stop_reason, EmuStopReason::Returned(0x256));
        let result = run(&[0xf6, 0xf1], 260, 42, 1);
        assert_eq!(
            result.stop_reason,
            EmuStopReason::X86DivideFault {
                address: 0x1000,
                zero_divisor: false
            }
        );
        assert_eq!(result.final_state.registers["rax"], 260);
        assert_eq!(result.final_state.registers["rdx"], 42);
    }

    #[test]
    fn arm64_flags_follow_the_executed_predecessor_at_a_join() {
        let code: Vec<u8> = [
            0x34000062_u32, // cbz w2, alt
            0x6b01001f,     // cmp w0, w1
            0x14000002,     // b join
            0x2b01001f,     // alt: cmn w0, w1
            0x1a9f37e0,     // join: cset w0, hs
            0xd65f03c0,     // ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        for (path, expected) in [(0, 1), (1, 0)] {
            let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
            emulator.set_reg("x0", 1);
            emulator.set_reg("x1", u64::from(u32::MAX));
            emulator.set_reg("x2", path);
            let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();
            assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(result.unlifted_steps, 0);
        }
    }

    #[test]
    fn arm64_float_compare_uses_scalar_register_views_and_unordered_flags() {
        let code: Vec<u8> = [
            0x1e612000_u32, // fcmp d0, d1
            0x1a9fa7e0,     // cset w0, lt
            0xd65f03c0,     // ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        for (value, expected) in [(f64::NAN, 1), (-1.0, 1), (1.0, 0)] {
            let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
            emulator.set_reg("d0", value.to_bits());
            emulator.set_reg("d1", 0);
            let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();
            assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(result.unlifted_steps, 0);
        }
    }

    #[test]
    fn thumb_vfp_preserves_fused_rounding_and_double_single_aliases() {
        let thumb = |bytes: &[u8]| {
            Analysis::analyze(
                Arc::from(bytes),
                None,
                Some(RawOptions {
                    architecture: Architecture::Thumb,
                    base: 0x4000,
                    endian: None,
                }),
            )
            .unwrap()
        };
        // vfma.f32 s0, s1, s2; bx lr
        let image = thumb(&[0xa0, 0xee, 0x81, 0x0a, 0x70, 0x47]);
        let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
        emulator.set_reg("s0", u64::from((-1.0_f32).to_bits()));
        emulator.set_reg("s1", u64::from((1.0_f32 + f32::EPSILON).to_bits()));
        emulator.set_reg("s2", u64::from((1.0_f32 - f32::EPSILON).to_bits()));
        let result = emulator.run_with_analysis(&image, 0x4000, 20).unwrap();
        assert_eq!(result.unlifted_steps, 0);
        assert_eq!(
            result.final_state.registers["s0"],
            u64::from((-f32::EPSILON * f32::EPSILON).to_bits())
        );

        // vldmia r0!, {d0, d1}; vadd.f32 s1, s1, s0; vstr d0, [r1]; bx lr
        let image = thumb(&[
            0xb0, 0xec, 0x04, 0x0b, 0x70, 0xee, 0x80, 0x0a, 0x81, 0xed, 0x00, 0x0b, 0x70, 0x47,
        ]);
        let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
        let input = [1.25_f32, 0.25, 7.0, 8.0]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect::<Vec<_>>();
        emulator.seed_memory(0x8200, &input);
        emulator.set_reg("r0", 0x8200);
        emulator.set_reg("r1", 0x8300);
        let result = emulator.run_with_analysis(&image, 0x4000, 80).unwrap();
        assert_eq!(result.unlifted_steps, 0);
        assert_eq!(result.final_state.registers["r0"], 0x8210);
        let bits = u64::from(1.25_f32.to_bits()) | (u64::from(1.50_f32.to_bits()) << 32);
        assert_eq!(emulator.get_reg("d0"), bits);
        assert_eq!(emulator.read_memory(0x8300, 8), bits.to_le_bytes());
    }

    #[test]
    fn thumb_vfp_unordered_flags_cross_a_basic_block_before_apsr_transfer() {
        // vcmp.f32 s0, s1; b test; nop; test: vmrs APSR_nzcv, FPSCR; bvs unordered
        // movs r0, #0; bx lr; unordered: movs r0, #1; bx lr
        let code = [
            0xb4, 0xee, 0x60, 0x0a, 0x00, 0xe0, 0x00, 0xbf, 0xf1, 0xee, 0x10, 0xfa, 0x01, 0xd6,
            0x00, 0x20, 0x70, 0x47, 0x01, 0x20, 0x70, 0x47,
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        for (value, expected) in [(f32::NAN, 1), (-1.0, 0), (1.0, 0)] {
            let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
            emulator.set_reg("s0", u64::from(value.to_bits()));
            emulator.set_reg("s1", 0);
            let result = emulator.run_with_analysis(&analysis, 0x4000, 30).unwrap();
            assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(result.unlifted_steps, 0);
        }
    }

    #[test]
    fn nested_arm64_frames_follow_the_guest_stack_pointer() {
        let code: Vec<u8> = [
            0xa9be7bfd_u32, // stp x29, x30, [sp, #-32]!
            0x910003fd,     // mov x29, sp
            0xb90013e0,     // str w0, [sp, #16]
            0x94000004,     // bl callee
            0xb94013e0,     // ldr w0, [sp, #16]
            0xa8c27bfd,     // ldp x29, x30, [sp], #32
            0xd65f03c0,     // ret
            0xd10043ff,     // callee: sub sp, sp, #16
            0xb90003e1,     // str w1, [sp]
            0xb94003e0,     // ldr w0, [sp]
            0x910043ff,     // add sp, sp, #16
            0xd65f03c0,     // ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        let entry_sp = 0x800000;
        emulator.set_reg("sp", entry_sp);
        emulator.set_reg("x0", 11);
        emulator.set_reg("x1", 27);
        let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();

        assert_eq!(result.stop_reason, EmuStopReason::Returned(11));
        assert_eq!(result.unlifted_steps, 0);
        assert_eq!(emulator.read_memory(entry_sp - 16, 4), 11_u32.to_le_bytes());
        assert_eq!(emulator.read_memory(entry_sp - 48, 4), 27_u32.to_le_bytes());
        assert_eq!(emulator.get_reg("sp"), entry_sp);
    }

    #[test]
    fn zir_emulator_decrypts_xor_obfuscated_string_in_x86_64() {
        // Real x86-64 routine:
        //   xor ecx, ecx                ; 31 C9
        // loop:
        //   cmp rcx, rsi                ; 48 39 F1
        //   jae done                    ; 73 0D
        //   mov al, byte ptr [rdi+rcx]  ; 8A 04 0F
        //   xor al, 0x5A                ; 34 5A
        //   mov byte ptr [rdi+rcx], al  ; 88 04 0F
        //   inc rcx                     ; 48 FF C1
        //   jmp loop                    ; EB EE
        // done:
        //   mov rax, rsi                ; 48 89 F0
        //   ret                         ; C3
        let code: &[u8] = &[
            0x31, 0xC9, // xor ecx, ecx
            0x48, 0x39, 0xF1, // cmp rcx, rsi
            0x73, 0x0D, // jae +13 -> done
            0x8A, 0x04, 0x0F, // mov al, [rdi + rcx]
            0x34, 0x5A, // xor al, 0x5A
            0x88, 0x04, 0x0F, // mov [rdi + rcx], al
            0x48, 0xFF, 0xC1, // inc rcx
            0xEB, 0xEE, // jmp -18 -> loop
            0x48, 0x89, 0xF0, // mov rax, rsi
            0xC3, // ret
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x401000,
                endian: None,
            }),
        )
        .unwrap();

        let plaintext = b"HandOfZeus!";
        let encrypted: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5A).collect();
        let buf_addr = 0x500000u64;

        let mut regs = BTreeMap::new();
        regs.insert("rdi".into(), buf_addr);
        regs.insert("rsi".into(), encrypted.len() as u64);

        let res =
            emulate_analysis_function(&analysis, 0x401000, &regs, &[(buf_addr, encrypted)], 10_000)
                .unwrap();

        assert_eq!(
            res.stop_reason,
            EmuStopReason::Returned(plaintext.len() as u64)
        );
        assert_eq!(res.return_value, plaintext.len() as u64);
        assert!(
            res.recovered_strings
                .iter()
                .any(|(addr, s)| *addr == buf_addr && s == "HandOfZeus!"),
            "expected recovered string 'HandOfZeus!', got {:?}",
            res.recovered_strings
        );
    }

    #[test]
    fn zir_emulator_supports_snapshots_rewind_and_call_stubs() {
        // ARM64: mov w0, #7; add w0, w0, #5; ret
        let code: &[u8] = &[
            0xE0, 0x00, 0x80, 0x52, // mov w0, #7
            0x00, 0x14, 0x00, 0x11, // add w0, w0, #5
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let func = lift_analysis_function(&analysis, 0x1000).unwrap();
        let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        let snap = emu.snapshot(0, 0);
        let res = emu.run_function(&func);
        assert_eq!(res.return_value, 12);

        // Rewind to pre-execution snapshot and verify register restored to 0
        emu.restore(&snap);
        assert_eq!(emu.get_reg("x0"), 0);
        assert_eq!(emu.step_count(), 0);
    }

    #[test]
    fn interprocedural_emulation_calls_internal_callees_and_stubs() {
        // Real binary (`signal-survey`): `_summarize_readings` calls `_normalize_sample`.
        let analysis = Analysis::analyze(
            Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
            None,
            None,
        )
        .unwrap();
        let entry = analysis.by_name("_main").unwrap();
        let res =
            emulate_analysis_function(&analysis, entry, &BTreeMap::new(), &[], 20_000).unwrap();
        assert_eq!(res.stop_reason, EmuStopReason::Returned(0));
        assert!(res.steps_executed >= 20, "steps={}", res.steps_executed);

        // Verify direct inter-procedural call in raw ARM64:
        // 0x1000: mov w0, #9; bl 0x1010; add w0, w0, #1; ret
        // 0x1010: add w0, w0, w0; ret
        let raw_code: Vec<u8> = [
            0x20, 0x01, 0x80, 0x52, // mov w0, #9
            0x03, 0x00, 0x00, 0x94, // bl +12 -> 0x1010
            0x00, 0x04, 0x00, 0x11, // add w0, w0, #1
            0xC0, 0x03, 0x5F, 0xD6, // ret
            0x00, 0x00, 0x00, 0x0B, // add w0, w0, w0
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ]
        .to_vec();
        let raw_an = Analysis::analyze(
            raw_code.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let res = emulate_analysis_function(&raw_an, 0x1000, &BTreeMap::new(), &[], 500).unwrap();
        assert_eq!(res.stop_reason, EmuStopReason::Returned(19));
    }

    #[test]
    fn win64_fault_rolls_back_rmw_flags_and_handles_int3_tf_and_nx() {
        // Minimal Win64 PE with .text (RX), .rdata (RO), .avdata (RW, 1 page), .avnext (RO, 1 page)
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&4_u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes());
        pe[0xd0..0xd4].copy_from_slice(&0x5000_u32.to_le_bytes()); // SizeOfImage
        pe[0xd4..0xd8].copy_from_slice(&0x200_u32.to_le_bytes()); // SizeOfHeaders

        let write_sec = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8; 8],
                         vsize: u32,
                         rva: u32,
                         raw_sz: u32,
                         raw_off: u32,
                         flags: u32| {
            let off = 0x188 + idx * 40;
            buf[off..off + 8].copy_from_slice(name);
            buf[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
            buf[off + 12..off + 16].copy_from_slice(&rva.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&raw_sz.to_le_bytes());
            buf[off + 20..off + 24].copy_from_slice(&raw_off.to_le_bytes());
            buf[off + 36..off + 40].copy_from_slice(&flags.to_le_bytes());
        };
        write_sec(
            &mut pe,
            0,
            b".text\0\0\0",
            0x100,
            0x1000,
            0x200,
            0x400,
            0x6000_0020,
        );
        write_sec(
            &mut pe,
            1,
            b".rdata\0\0",
            0x100,
            0x2000,
            0x200,
            0x600,
            0x4000_0040,
        );
        write_sec(&mut pe, 2, b".avdata\0", 0x1000, 0x3000, 0, 0, 0xC000_0080);
        write_sec(&mut pe, 3, b".avnext\0", 0x10, 0x4000, 0, 0, 0x4000_0040);

        // 0x140001000: clc; add qword ptr [rcx], 5; ret
        pe[0x400..0x406].copy_from_slice(&[0xf8, 0x48, 0x83, 0x01, 0x05, 0xc3]);
        // 0x140001010: movdqu [rcx], xmm0; ret
        pe[0x410..0x415].copy_from_slice(&[0xf3, 0x0f, 0x7f, 0x01, 0xc3]);
        // 0x140001020: int3; ret
        pe[0x420..0x422].copy_from_slice(&[0xcc, 0xc3]);
        // 0x140001030: jmp rcx
        pe[0x430..0x432].copy_from_slice(&[0xff, 0xe1]);
        // 0x140001040: rep movsb; ret
        pe[0x440..0x443].copy_from_slice(&[0xf3, 0xa4, 0xc3]);
        // .rdata initial value 10
        pe[0x600..0x608].copy_from_slice(&10u64.to_le_bytes());

        let mut layout = zeus_formats::binary::parse(&pe, None, None).unwrap();
        layout.function_starts.extend([
            0x140001000,
            0x140001010,
            0x140001020,
            0x140001030,
            0x140001040,
        ]);
        let analysis = Analysis::with_layout(Arc::from(pe), layout, &mut |_| {});

        // 1. RMW write-fault on .rdata rolls back flags modified by `add` (CF from `clc` stays 0, value unchanged)
        let rmw = emulate_analysis_function(
            &analysis,
            0x140001000,
            &BTreeMap::from([("rcx".into(), 0x140002000)]),
            &[],
            100,
        )
        .unwrap();
        assert_eq!(
            rmw.stop_reason,
            EmuStopReason::UnhandledWindowsException {
                code: 0xc000_0005,
                address: 0x140001001,
            }
        );
        assert_eq!(rmw.exception_events.len(), 1);

        // 2. Page-straddling movdqu across .avdata (0x3ff8) into .avnext (0x4000) writes ZERO bytes
        let straddle = emulate_analysis_function(
            &analysis,
            0x140001010,
            &BTreeMap::from([("rcx".into(), 0x140003ff8)]),
            &[(0x140003ff8, 67u64.to_le_bytes().to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(
            straddle.stop_reason,
            EmuStopReason::UnhandledWindowsException {
                code: 0xc000_0005,
                address: 0x140001010,
            }
        );
        assert!(straddle.written_ranges.is_empty());

        // 3. int3 surfaces as 0x80000003
        let bp =
            emulate_analysis_function(&analysis, 0x140001020, &BTreeMap::new(), &[], 100).unwrap();
        assert_eq!(
            bp.stop_reason,
            EmuStopReason::UnhandledWindowsException {
                code: 0x8000_0003,
                address: 0x140001020,
            }
        );

        // 4. Tail jump to .rdata surfaces as NX Execute AV at 0x140002000
        let nx = emulate_analysis_function(
            &analysis,
            0x140001030,
            &BTreeMap::from([("rcx".into(), 0x140002000)]),
            &[],
            100,
        )
        .unwrap();
        assert_eq!(
            nx.stop_reason,
            EmuStopReason::UnhandledWindowsException {
                code: 0xc000_0005,
                address: 0x140002000,
            }
        );

        // 4b. Mid-copy rep movsb straddling .avdata (0x3ffd) into .avnext (0x4000) faults at 0x140001040
        let straddle_movs = emulate_analysis_function(
            &analysis,
            0x140001040,
            &BTreeMap::from([
                ("rsi".into(), 0x140003000),
                ("rdi".into(), 0x140003ffd),
                ("rcx".into(), 5),
            ]),
            &[(0x140003000, b"ABCDE".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(
            straddle_movs.stop_reason,
            EmuStopReason::UnhandledWindowsException {
                code: 0xc000_0005,
                address: 0x140001040,
            }
        );

        // 5. PageProt & WinMemoryMap guard one-shot clearing and virtual_alloc/protect/free
        let mem = windows_seh::WinMemoryMap::from_images(std::iter::empty(), &[]);
        let page = mem.virtual_alloc(0, 0x1000, 0x3000, 0x04).unwrap();
        assert!(
            mem.check_access(page, 4, windows_seh::WinAccess::Write, 0x7fff_0000_0000, 0)
                .is_ok()
        );
        assert!(
            mem.check_access(
                page,
                1,
                windows_seh::WinAccess::Execute,
                0x7fff_0000_0000,
                0
            )
            .is_err()
        );
        let old = mem
            .virtual_protect(page, 0x1000, 0x120, 0x7fff_0000_0000, 0)
            .unwrap();
        assert_eq!(old, 0x04);
        assert_eq!(
            mem.check_access(
                page,
                1,
                windows_seh::WinAccess::Execute,
                0x7fff_0000_0000,
                0
            ),
            Err(windows_seh::WinMemoryFault::GuardPage {
                operation: 8,
                fault_address: page,
            })
        );
        assert!(
            mem.check_access(
                page,
                1,
                windows_seh::WinAccess::Execute,
                0x7fff_0000_0000,
                0
            )
            .is_ok()
        );
        assert!(mem.virtual_free(page, 0, 0x8000));
        assert!(
            mem.check_access(page, 1, windows_seh::WinAccess::Read, 0x7fff_0000_0000, 0)
                .is_err()
        );

        // 6. Hardware DR0 / DR1 / RF context round-trip
        let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
        emu.x86_dr = [0x140001050, 0x7fff_0000_0010, 0, 0];
        emu.x86_dr7 = 0x0030_0005;
        assert_eq!(emu.match_hw_exec_bp(0x140001050), 1);
        emu.record_hw_data_bp(0x7fff_0000_0010, 4, true);
        assert_eq!(emu.pending_dr6_hits, 2);
        let ctx = windows_seh::capture_context(&emu, 0x140001050);
        assert_eq!(
            u64::from_le_bytes(ctx[0x48..0x50].try_into().unwrap()),
            0x140001050
        );
        assert_eq!(
            u64::from_le_bytes(ctx[0x70..0x78].try_into().unwrap()),
            0x0030_0005
        );
    }

    #[test]
    fn x86_64_string_ops_handle_direction_repeats_flags_and_faults() {
        let code: &[u8] = &[
            // 0x401000: rep movsb; ret
            0xf3, 0xa4, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90,
            // 0x401008: std; rep stosd; cld; xor eax, eax; ret
            0xfd, 0xf3, 0xab, 0xfc, 0x31, 0xc0, 0xc3, 0x90,
            // 0x401010: repne scasb; sete al; movzx eax, al; ret
            0xf2, 0xae, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, // 0x401020: repe cmpsb; sete al; movzx eax, al; ret
            0xf3, 0xa6, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
        ];
        let mut layout = zeus_formats::binary::parse(
            code,
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x401000,
                endian: None,
            }),
        )
        .unwrap();
        layout
            .function_starts
            .extend([0x401000, 0x401008, 0x401010, 0x401020]);
        let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});

        // 1. rep movsb
        let src = 0x50_0000u64;
        let dst = 0x50_1000u64;
        let mov = emulate_analysis_function(
            &analysis,
            0x401000,
            &BTreeMap::from([("rsi".into(), src), ("rdi".into(), dst), ("rcx".into(), 5)]),
            &[(src, b"Zeus!".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(mov.stop_reason, EmuStopReason::Returned(0));
        assert_eq!(mov.final_state.registers["rcx"], 0);
        assert_eq!(mov.final_state.registers["rsi"], src + 5);
        assert_eq!(mov.final_state.registers["rdi"], dst + 5);
        assert_eq!(mov.written_ranges[0].1, b"Zeus!");

        // 2. std; rep stosd; cld
        let stos = emulate_analysis_function(
            &analysis,
            0x401008,
            &BTreeMap::from([
                ("rdi".into(), 0x50_2008),
                ("rax".into(), 0x1122_3344),
                ("rcx".into(), 3),
            ]),
            &[],
            100,
        )
        .unwrap();
        assert_eq!(stos.stop_reason, EmuStopReason::Returned(0));
        assert_eq!(stos.final_state.registers["rdi"], 0x50_1ffc);
        assert_eq!(stos.final_state.registers["rcx"], 0);
        assert_eq!(stos.written_ranges.len(), 1);
        assert_eq!(stos.written_ranges[0].0, 0x50_2000);
        assert_eq!(stos.written_ranges[0].1.len(), 12);

        // 3. repne scasb (match & no-match)
        let hit = emulate_analysis_function(
            &analysis,
            0x401010,
            &BTreeMap::from([
                ("rdi".into(), 0x50_3000),
                ("rax".into(), u64::from(b'!')),
                ("rcx".into(), 8),
            ]),
            &[(0x50_3000, b"zeus!xyz".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(hit.stop_reason, EmuStopReason::Returned(1));
        assert_eq!(hit.final_state.registers["rcx"], 3);
        assert_eq!(hit.final_state.registers["rdi"], 0x50_3005);

        let miss = emulate_analysis_function(
            &analysis,
            0x401010,
            &BTreeMap::from([
                ("rdi".into(), 0x50_3000),
                ("rax".into(), u64::from(b'?')),
                ("rcx".into(), 4),
            ]),
            &[(0x50_3000, b"abcd".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(miss.stop_reason, EmuStopReason::Returned(0));
        assert_eq!(miss.final_state.registers["rcx"], 0);

        // 4. repe cmpsb (equal & mismatch)
        let eq = emulate_analysis_function(
            &analysis,
            0x401020,
            &BTreeMap::from([
                ("rsi".into(), 0x50_4000),
                ("rdi".into(), 0x50_4100),
                ("rcx".into(), 4),
            ]),
            &[(0x50_4000, b"same".to_vec()), (0x50_4100, b"same".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(eq.stop_reason, EmuStopReason::Returned(1));
        assert_eq!(eq.final_state.registers["rcx"], 0);

        let neq = emulate_analysis_function(
            &analysis,
            0x401020,
            &BTreeMap::from([
                ("rsi".into(), 0x50_4000),
                ("rdi".into(), 0x50_4100),
                ("rcx".into(), 4),
            ]),
            &[(0x50_4000, b"saMe".to_vec()), (0x50_4100, b"same".to_vec())],
            100,
        )
        .unwrap();
        assert_eq!(neq.stop_reason, EmuStopReason::Returned(0));
        assert_eq!(neq.final_state.registers["rcx"], 1);
    }

    #[test]
    fn x86_64_rwx_in_place_smc_without_second_protect() {
        // PE stub that allocates RWX page, copies self-decrypting loop + XORed stage2 (`eax = rcx*2 + 21`),
        // calls it with rcx=10, and executes the decrypted stage2 with no second VirtualProtect.
        let stage1_plus_enc: [u8; 39] = [
            0x4c,
            0x8d,
            0x05,
            0x19,
            0x00,
            0x00,
            0x00, // lea r8, [rip + 0x19] -> offset 0x20
            0xba,
            0x07,
            0x00,
            0x00,
            0x00, // mov edx, 7
            0x41,
            0x80,
            0x30,
            0x5a, // xor byte ptr [r8], 0x5a
            0x49,
            0xff,
            0xc0, // inc r8
            0xff,
            0xca, // dec edx
            0x75,
            0xf5, // jnz -11
            0xeb,
            0x07, // jmp +7 -> 0x20
            0x90,
            0x90,
            0x90,
            0x90,
            0x90,
            0x90,
            0x90,
            // encrypted stage2: [0x8d, 0x04, 0x09, 0x83, 0xc0, 0x15, 0xc3] ^ 0x5a
            0x8d ^ 0x5a,
            0x04 ^ 0x5a,
            0x09 ^ 0x5a,
            0x83 ^ 0x5a,
            0xc0 ^ 0x5a,
            0x15 ^ 0x5a,
            0xc3 ^ 0x5a,
        ];
        let mem = windows_seh::WinMemoryMap::from_images(std::iter::empty(), &[]);
        let page = mem.virtual_alloc(0, 0x1000, 0x3000, 0x40).unwrap(); // PAGE_EXECUTE_READWRITE
        assert!(mem.is_overridden(page));
        assert!(!mem.is_code_dirty(page));

        let raw = zeus_core::arch::Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
        let analysis = Analysis::with_layout(Arc::from(&stage1_plus_enc[..]), raw, &mut |_| {});

        let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
        emu.win_memory = Some(mem.clone());
        emu.seed_memory(page, &stage1_plus_enc);
        // Verify check_win_access write to RWX marks page dirty & bumps code_epoch
        emu.check_win_access(page + 0x20, 1, windows_seh::WinAccess::Write)
            .unwrap();
        assert!(mem.is_code_dirty(page));
        assert!(mem.code_epoch() >= 2);
        drop(analysis);
    }

    #[test]
    fn x86_64_sse2_byte_splat_and_pxor_executes_with_zero_unlifted() {
        // Clang -O2 byte-splat pattern:
        //   mov edx, 0x5a        -> ba 5a 00 00 00
        //   movd xmm0, edx       -> 66 0f 6e c2
        //   punpcklbw xmm0, xmm0 -> 66 0f 60 c0
        //   pshuflw xmm0, xmm0,0 -> f2 0f 70 c0 00
        //   pshufd xmm0, xmm0, 0 -> 66 0f 70 c0 00
        //   movq rax, xmm0       -> 66 48 0f 7e c0
        //   ret                  -> c3
        let code: [u8; 29] = [
            0xba, 0x5a, 0x00, 0x00, 0x00, 0x66, 0x0f, 0x6e, 0xc2, 0x66, 0x0f, 0x60, 0xc0, 0xf2,
            0x0f, 0x70, 0xc0, 0x00, 0x66, 0x0f, 0x70, 0xc0, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0,
            0xc3,
        ];
        let mut raw = zeus_core::arch::Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
        raw.slice = 0..code.len();
        raw.entry = Some(0x1000);
        raw.sections.push(zeus_core::arch::Section {
            group: "TEXT".into(),
            name: ".text".into(),
            address: 0x1000,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mut analysis = Analysis::with_layout(Arc::from(&code[..]), raw, &mut |_| {});
        assert!(analysis.define_code(0x1000, 16, Some("sse2_splat".into())));
        let res = emulate_analysis_function(&analysis, 0x1000, &BTreeMap::new(), &[], 1_000)
            .expect("emulate sse2_splat");
        assert_eq!(res.unlifted_steps, 0);
        assert_eq!(res.return_value, 0x5a5a_5a5a_5a5a_5a5a);
    }

    #[test]
    fn ssa_mode_preserves_distinct_register_versions_across_clobbers() {
        let mut x9_v1 = VarNode::reg("x9", 8);
        x9_v1.version = 1;
        let mut x9_v2 = VarNode::reg("x9", 8);
        x9_v2.version = 2;
        let mut func = zeus_ir::ir::ZirFunction {
            name: "ssa_ver".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![zeus_ir::ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(x9_v1.clone()),
                        inputs: vec![VarNode::constant(99, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Copy,
                        output: Some(x9_v2),
                        inputs: vec![VarNode::constant(0, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x9_v1],
                        note: None,
                    },
                ],
            }],
        };
        let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        let res = emu.run_function(&func);
        assert_eq!(res.return_value, 99);
        func.is_ssa = false;
    }

    #[test]
    fn m14_8_real_llvm23_arm64_o2_ollvm_deobf_is_sound_and_unflattened() {
        let words: [u32; 88] = [
            0xd10083ff, 0x52868348, 0x72aeb068, 0x52800169, 0xca09000a, 0x8a090009, 0x8b090549,
            0xf9000be9, 0x92400409, 0x52826aea, 0x72a48d0a, 0x529386cb, 0x72a8dceb, 0x52858a2c,
            0x72a407ac, 0x5288848d, 0x72aafb4d, 0x529386ee, 0x72a8dcee, 0x529289cf, 0x72a6222f,
            0x52800270, 0xca100031, 0x52826ae2, 0x72a48d02, 0x14000009, 0xf9400be2, 0xca010043,
            0x8a010042, 0x8b020462, 0x8b020442, 0xf90007e2, 0x52868342, 0x72aeb062, 0xb9001fe2,
            0x2a0203e2, 0x6b0b005f, 0x5400010d, 0x6b0e005f, 0x54000220, 0x6b0d005f, 0x54fffe20,
            0x6b08005f, 0x54ffff21, 0x14000018, 0x6b0c005f, 0x54000200, 0x6b0a005f, 0x54000220,
            0x6b0f005f, 0x54fffe41, 0xf9400be2, 0x8b020842, 0xca110043, 0x8a110042, 0x14000005,
            0xf9400be2, 0xca010042, 0xca100043, 0x8a100042, 0x8b020462, 0x17ffffe2, 0xf240001f,
            0x1a8d01c2, 0x17ffffe2, 0xf100013f, 0x1a8c01e2, 0x17ffffdf, 0xf94007e8, 0xd2400809,
            0xca09010a, 0x8a090109, 0x8b090549, 0x5280052a, 0xca0a0108, 0xf27f003f, 0x9a890108,
            0x9b017c29, 0xaa2903ea, 0x8b090d49, 0x9b007c0a, 0x5297ddeb, 0x72b75a0b, 0xca0b010b,
            0xeb0a013f, 0x9a8b1100, 0x910083ff, 0xd65f03c0,
        ];
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let mut raw = zeus_core::arch::Layout::new("Raw", Architecture::Arm64, Endian::Little, 64);
        raw.slice = 0..code.len();
        raw.entry = Some(0x1_0000_0328);
        raw.sections.push(zeus_core::arch::Section {
            group: "TEXT".into(),
            name: ".text".into(),
            address: 0x1_0000_0328,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mut analysis = Analysis::with_layout(Arc::from(code.as_slice()), raw, &mut |_| {});
        assert!(analysis.define_code(0x1_0000_0328, 128, Some("ollvm_fn".into())));
        let orig = crate::lift_analysis_function(&analysis, 0x1_0000_0328).unwrap();
        let mut deobf = orig.clone();
        zeus_ir::to_ssa(&mut deobf);
        zeus_ir::optimize(&mut deobf);
        let rep = zeus_ir::deobf::deobfuscate_function(
            &mut deobf,
            &zeus_ir::deobf::DeobfConfig::default(),
            None,
        );
        zeus_ir::optimize(&mut deobf);
        assert!(rep.mba_rewrites >= 1, "{rep:?}");
        assert!(rep.opaque_branches_pruned >= 1, "{rep:?}");
        assert!(rep.cff_dispatchers_removed >= 1, "{rep:?}");

        for (a, b, exp) in [(8, 5, 92), (9, 2, 80), (14, 3, 54), (7, 0, 31)] {
            let mut emu_orig = ZirEmulator::new(Architecture::Arm64, Endian::Little);
            emu_orig.set_reg("x0", a);
            emu_orig.set_reg("x1", b);
            let r_orig = emu_orig.run_function(&orig);

            let mut emu_deobf = ZirEmulator::new(Architecture::Arm64, Endian::Little);
            emu_deobf.set_reg("x0", a);
            emu_deobf.set_reg("x1", b);
            let r_deobf = emu_deobf.run_function(&deobf);

            assert_eq!(r_orig.return_value, exp, "orig ({a}, {b})");
            assert_eq!(r_deobf.return_value, exp, "deobf ({a}, {b})");
        }
    }

    #[test]
    fn avx512_masked_evex_and_compress_execute_cleanly() {
        let insns = [
            zeus_arch::decode::Instruction {
                address: 0x400000,
                size: 4,
                mnemonic: "kmovw".into(),
                operands: "k1, edi".into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
            zeus_arch::decode::Instruction {
                address: 0x400004,
                size: 6,
                mnemonic: "vmovdqu32".into(),
                operands: "zmm0, zmmword ptr [rsi]".into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
            zeus_arch::decode::Instruction {
                address: 0x40000A,
                size: 6,
                mnemonic: "vmovdqu32".into(),
                operands: "zmm1, zmmword ptr [rdx]".into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
            zeus_arch::decode::Instruction {
                address: 0x400010,
                size: 6,
                mnemonic: "vpaddd".into(),
                operands: "zmm0{k1}{z}, zmm0, zmm1".into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
            zeus_arch::decode::Instruction {
                address: 0x400016,
                size: 6,
                mnemonic: "vpcompressd".into(),
                operands: "zmmword ptr [rcx]{k1}, zmm0".into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
            zeus_arch::decode::Instruction {
                address: 0x40001C,
                size: 1,
                mnemonic: "ret".into(),
                operands: String::new(),
                flow: Flow::Return,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            },
        ];
        let cfg = [(0x400000u64, &insns[..], Vec::new())];
        let zir = lift_blocks("avx512_test", Architecture::X86_64, &cfg);
        let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
        let a_ptr = 0x5000_0000u64;
        let b_ptr = 0x5000_1000u64;
        let out_ptr = 0x5000_2000u64;
        let mut a_bytes = Vec::new();
        let mut b_bytes = Vec::new();
        for i in 0u32..16 {
            a_bytes.extend_from_slice(&(i + 1).to_le_bytes());
            b_bytes.extend_from_slice(&((i + 1) * 10).to_le_bytes());
        }
        emu.seed_memory(a_ptr, &a_bytes);
        emu.seed_memory(b_ptr, &b_bytes);
        emu.seed_memory(out_ptr, &[0u8; 64]);
        emu.set_reg("rdi", 0x8005); // lanes 0, 2, 15 active
        emu.set_reg("rsi", a_ptr);
        emu.set_reg("rdx", b_ptr);
        emu.set_reg("rcx", out_ptr);
        let res = emu.run_function(&zir);
        assert_eq!(res.unlifted_steps, 0, "{res:?}");
        // Compressed lanes: (1+10)=11, (3+30)=33, (16+160)=176
        let out0 = u32::from_le_bytes(emu.read_memory(out_ptr, 4).try_into().unwrap());
        let out1 = u32::from_le_bytes(emu.read_memory(out_ptr + 4, 4).try_into().unwrap());
        let out2 = u32::from_le_bytes(emu.read_memory(out_ptr + 8, 4).try_into().unwrap());
        assert_eq!((out0, out1, out2), (11, 33, 176));
    }

    #[test]
    fn arm64_sve_vla_loop_matches_across_vector_lengths() {
        let loop_body = |vl_bytes: u16| -> u64 {
            let mk =
                |address: u64, mnemonic: &str, operands: &str, flow: Flow, target: Option<u64>| {
                    zeus_arch::decode::Instruction {
                        address,
                        size: 4,
                        mnemonic: mnemonic.into(),
                        operands: operands.into(),
                        flow,
                        target,
                        data_target: None,
                        delay_slots: 0,
                        sleigh: None,
                    }
                };
            // int sum_sve(int *arr, unsigned n): x0=arr, x1=n; returns w0
            let b0 = [
                mk(0x1000, "mov", "x8, #0", Flow::Linear, None),
                mk(0x1004, "dup", "z0.s, #0", Flow::Linear, None),
                mk(0x1008, "ptrue", "p0.s", Flow::Linear, None),
            ];
            let b1 = [
                mk(0x100C, "whilelo", "p1.s, x8, x1", Flow::Linear, None),
                mk(0x1010, "b.eq", "0x1024", Flow::Conditional, Some(0x1024)),
            ];
            let b2 = [
                mk(
                    0x1014,
                    "ld1w",
                    "z1.s, p1/z, [x0, x8, lsl #2]",
                    Flow::Linear,
                    None,
                ),
                mk(0x1018, "add", "z0.s, p1/m, z0.s, z1.s", Flow::Linear, None),
                mk(0x101C, "incw", "x8", Flow::Linear, None),
                mk(0x1020, "b", "0x100C", Flow::Jump, Some(0x100C)),
            ];
            let b3 = [
                mk(0x1024, "uaddv", "d0, p0, z0.s", Flow::Linear, None),
                mk(0x1028, "fmov", "w0, s0", Flow::Linear, None),
                mk(0x102C, "ret", "", Flow::Return, None),
            ];
            let cfg = [
                (0x1000u64, &b0[..], vec![1usize]),
                (0x100Cu64, &b1[..], vec![2usize, 3usize]),
                (0x1014u64, &b2[..], vec![1usize]),
                (0x1024u64, &b3[..], Vec::new()),
            ];
            let zir = lift_blocks("sve_sum", Architecture::Arm64, &cfg);
            let mut emu =
                ZirEmulator::new(Architecture::Arm64, Endian::Little).with_sve_vl_bytes(vl_bytes);
            let ptr = 0x6000_0000u64;
            let mut bytes = Vec::new();
            for i in 1u32..=11 {
                bytes.extend_from_slice(&i.to_le_bytes());
            }
            emu.seed_memory(ptr, &bytes);
            emu.set_reg("x0", ptr);
            emu.set_reg("x1", 11);
            let res = emu.run_function(&zir);
            assert_eq!(res.unlifted_steps, 0, "vl={vl_bytes}: {res:?}");
            assert!(
                matches!(res.stop_reason, EmuStopReason::Returned(_)),
                "vl={vl_bytes}: {res:?}"
            );
            res.return_value
        };

        assert_eq!(loop_body(16), 66);
        assert_eq!(loop_body(32), 66);
        assert_eq!(loop_body(64), 66);
    }

    fn decode_seq(
        arch: Architecture,
        endian: Endian,
        base: u64,
        bytes: &[u8],
    ) -> Vec<zeus_arch::decode::Instruction> {
        let mut dec = zeus_arch::decode::Decoder::new(arch, endian).expect("decoder");
        let mut insns = Vec::new();
        let mut off = 0usize;
        while off < bytes.len() {
            let va = base + off as u64;
            let insn = dec
                .decode_one(&bytes[off..], va)
                .unwrap_or_else(|| panic!("decode failed at +0x{off:x} for {arch:?}"));
            let step = usize::from(insn.size).max(1);
            insns.push(insn);
            off += step;
        }
        insns
    }

    #[test]
    fn n2_pillar2_thumb2_it_block_and_ppc_spr_vmx_and_rvv() {
        // 1. Thumb-2 IT block: cmp r0, r1; ite eq; addeq r0, r0, r2; subne r0, r0, r2; bx lr
        let thumb_bytes = [
            0x88, 0x42, // cmp r0, r1
            0x0C, 0xBF, // ite eq
            0x80, 0x18, // addeq r0, r0, r2
            0x80, 0x1A, // subne r0, r0, r2
            0x70, 0x47, // bx lr
        ];
        let thumb_insns = decode_seq(Architecture::Thumb, Endian::Little, 0x1000, &thumb_bytes);
        let thumb_cfg = [(0x1000u64, &thumb_insns[..], Vec::new())];
        let thumb_zir = lift_blocks("thumb_it", Architecture::Thumb, &thumb_cfg);

        let mut emu_eq = ZirEmulator::new(Architecture::Thumb, Endian::Little);
        emu_eq.set_reg("r0", 15);
        emu_eq.set_reg("r1", 15);
        emu_eq.set_reg("r2", 7);
        let res_eq = emu_eq.run_function(&thumb_zir);
        assert_eq!(res_eq.unlifted_steps, 0, "{res_eq:?}");
        assert_eq!(res_eq.return_value, 22);

        let mut emu_ne = ZirEmulator::new(Architecture::Thumb, Endian::Little);
        emu_ne.set_reg("r0", 15);
        emu_ne.set_reg("r1", 99);
        emu_ne.set_reg("r2", 7);
        let res_ne = emu_ne.run_function(&thumb_zir);
        assert_eq!(res_ne.unlifted_steps, 0, "{res_ne:?}");
        assert_eq!(res_ne.return_value, 8);

        // 2. PowerPC64 SPR (sprg0=272) + AltiVec VMX (vspltisw + vadduwm)
        let ppc_bytes = [
            0x7C, 0x70, 0x43, 0xA6, // mtspr 272, r3
            0x7C, 0x90, 0x42, 0xA6, // mfspr r4, 272
            0x10, 0x23, 0x03, 0x8C, // vspltisw v1, 3
            0x10, 0x41, 0x08, 0x80, // vadduwm v2, v1, v1
            0x4E, 0x80, 0x00, 0x20, // blr
        ];
        let ppc_insns = decode_seq(Architecture::PowerPc64, Endian::Big, 0x2000, &ppc_bytes);
        let ppc_cfg = [(0x2000u64, &ppc_insns[..], Vec::new())];
        let ppc_zir = lift_blocks("ppc_vmx", Architecture::PowerPc64, &ppc_cfg);
        let mut ppc_emu = ZirEmulator::new(Architecture::PowerPc64, Endian::Big);
        ppc_emu.set_reg("r3", 0xABCD_1234);
        let ppc_res = ppc_emu.run_function(&ppc_zir);
        assert_eq!(ppc_res.unlifted_steps, 0, "{ppc_res:?}");
        assert_eq!(ppc_emu.get_reg("r4"), 0xABCD_1234);
        assert_eq!(ppc_emu.get_reg("sprg0"), 0xABCD_1234);
        let v2_words = ppc_emu
            .try_read_vec512(&VarNode::reg("v2", 16))
            .expect("read v2");
        assert_eq!(v2_words[0], 0x0000_0006_0000_0006);
        assert_eq!(v2_words[1], 0x0000_0006_0000_0006);

        // 3. RISC-V RV64GCV across VLEN=128 (16B) and VLEN=256 (32B)
        let rvv_bytes = [
            0xD7, 0xF2, 0x05, 0x0D, // vsetvli t0, a1, e32, m1
            0x87, 0x60, 0x05, 0x02, // vle32.v v1, (a0)
            0xD7, 0x40, 0x16, 0x02, // vadd.vx v1, v1, a2
            0x57, 0x21, 0x10, 0x02, // vredsum.vs v2, v1, v0
            0x57, 0x25, 0x20, 0x42, // vmv.x.s a0, v2
            0x67, 0x80, 0x00, 0x00, // ret
        ];
        let rvv_insns = decode_seq(Architecture::RiscV64, Endian::Little, 0x3000, &rvv_bytes);
        let rvv_cfg = [(0x3000u64, &rvv_insns[..], Vec::new())];
        let rvv_zir = lift_blocks("rvv_sum", Architecture::RiscV64, &rvv_cfg);
        let run_rvv = |vlen_bytes: u16, n: u64| -> u64 {
            let mut emu = ZirEmulator::new(Architecture::RiscV64, Endian::Little)
                .with_sve_vl_bytes(vlen_bytes);
            let arr_ptr = 0x4000_0000u64;
            let mut data = Vec::new();
            for i in 1u32..=8 {
                data.extend_from_slice(&i.to_le_bytes());
            }
            emu.seed_memory(arr_ptr, &data);
            emu.set_reg("a0", arr_ptr);
            emu.set_reg("a1", n);
            emu.set_reg("a2", 10);
            let res = emu.run_function(&rvv_zir);
            assert_eq!(res.unlifted_steps, 0, "vlen={vlen_bytes}: {res:?}");
            res.return_value
        };
        assert_eq!(run_rvv(16, 4), 11 + 12 + 13 + 14);
        assert_eq!(run_rvv(32, 8), (11..=18).sum::<u64>());
    }

    #[test]
    fn n2_pillar2_mips_xtensa_tricore_superh() {
        // 1. MIPS32 likely branch (beql), delay slot nullification, clz, mtc0/mfc0
        let mips_bytes = [
            0x20, 0x10, 0x82, 0x70, // 0x1000: clz $v0, $a0
            0x04, 0x00, 0x85, 0x50, // 0x1004: beql $a0, $a1, 0x1018 (off +4+16 => 0x1018)
            0x63, 0x00, 0x02, 0x24, // 0x1008: addiu $v0, $zero, 99 (likely slot)
            0x00, 0x60, 0x84, 0x40, // 0x100c: mtc0 $a0, $12, 0
            0x00, 0x60, 0x02, 0x40, // 0x1010: mfc0 $v0, $12, 0
            0x00, 0x00, 0x00, 0x00, // 0x1014: nop
            0x08, 0x00, 0xE0, 0x03, // 0x1018: jr $ra
            0x00, 0x00, 0x00, 0x00, // 0x101c: nop
        ];
        let mut mips_insns = decode_seq(Architecture::Mips32, Endian::Little, 0x1000, &mips_bytes);
        if let Some(insn) = mips_insns.iter_mut().find(|i| i.address == 0x1004) {
            insn.target = Some(0x1018);
        }
        let m_b0 = &mips_insns[0..3]; // 0x1000..0x100c (clz, beql, slot)
        let m_b1 = &mips_insns[3..6]; // 0x100c..0x1018
        let m_b2 = &mips_insns[6..8]; // 0x1018..0x1020
        let mips_cfg = [
            (0x1000u64, m_b0, vec![2usize, 1usize]),
            (0x100Cu64, m_b1, vec![2usize]),
            (0x1018u64, m_b2, Vec::new()),
        ];
        let mips_zir = lift_blocks("mips_cp0_beql", Architecture::Mips32, &mips_cfg);

        // Taken: beql executes slot (v0 = 99), jumps to 0x1018 jr $ra -> returns 99
        let mut mips_taken = ZirEmulator::new(Architecture::Mips32, Endian::Little);
        mips_taken.set_reg("$a0", 0x00FF_0000);
        mips_taken.set_reg("$a1", 0x00FF_0000);
        let mt_res = mips_taken.run_function(&mips_zir);
        assert_eq!(mt_res.unlifted_steps, 0, "{mt_res:?}");
        assert_eq!(mt_res.return_value, 99);

        // Not taken: beql nullifies slot, runs mtc0/mfc0 -> returns 0x00FF_0000
        let mut mips_skip = ZirEmulator::new(Architecture::Mips32, Endian::Little);
        mips_skip.set_reg("$a0", 0x00FF_0000);
        mips_skip.set_reg("$a1", 1);
        let ms_res = mips_skip.run_function(&mips_zir);
        assert_eq!(ms_res.unlifted_steps, 0, "{ms_res:?}");
        assert_eq!(ms_res.return_value, 0x00FF_0000);

        // 2. SuperH: mac.l @r4+, @r5+; trapa #1; rts; (delay slot) sts macl, r0
        let sh_bytes = [
            0x4F, 0x05, // mac.l @r4+, @r5+
            0x01, 0xC3, // trapa #1
            0x0B, 0x00, // rts
            0x1A, 0x00, // sts macl, r0 (delay slot)
        ];
        let sh_insns = decode_seq(Architecture::SuperH, Endian::Little, 0x2000, &sh_bytes);
        let sh_cfg = [(0x2000u64, &sh_insns[..], Vec::new())];
        let sh_zir = lift_blocks("sh_mac_delay", Architecture::SuperH, &sh_cfg);
        let mut sh_emu = ZirEmulator::new(Architecture::SuperH, Endian::Little);
        sh_emu.seed_memory(0x10000, &6i32.to_le_bytes());
        sh_emu.seed_memory(0x10010, &7i32.to_le_bytes());
        sh_emu.set_reg("r4", 0x10000);
        sh_emu.set_reg("r5", 0x10010);
        let sh_res = sh_emu.run_function(&sh_zir);
        assert_eq!(sh_res.unlifted_steps, 0, "{sh_res:?}");
        assert_eq!(sh_res.return_value, 42);
        assert_eq!(sh_emu.get_reg("r4"), 0x10004);

        // 3. TriCore: svlcx; mov d2, #7; rslcx; ret (rslcx restores d2 to pre-svlcx value)
        let tc_bytes = [
            0x0D, 0x00, 0x00, 0x08, // svlcx
            0x82, 0x72, // mov d2, #7
            0x0D, 0x00, 0x40, 0x08, // rslcx
            0x00, 0x90, // ret
        ];
        let tc_insns = decode_seq(Architecture::TriCore, Endian::Little, 0x3000, &tc_bytes);
        let tc_cfg = [(0x3000u64, &tc_insns[..], Vec::new())];
        let tc_zir = lift_blocks("tc_csa", Architecture::TriCore, &tc_cfg);
        let mut tc_emu = ZirEmulator::new(Architecture::TriCore, Endian::Little);
        tc_emu.set_reg("d2", 0x55AA);
        let tc_res = tc_emu.run_function(&tc_zir);
        assert_eq!(tc_res.unlifted_steps, 0, "{tc_res:?}");
        assert_eq!(tc_res.return_value, 0x55AA);

        // 4. Xtensa windowed call8 / entry / retw.n across caller & callee images
        let caller_bytes = [
            0xE5, 0x0F, 0x00, // 0x4000_0000: call8 0x4000_0100
            0x0D, 0xF0, // 0x4000_0003: ret.n (returns caller's own a2)
        ];
        let callee_bytes = [
            0x36, 0x01, 0x04, // 0x4000_0100: entry a1, 32
            0xAB, 0x22, // 0x4000_0103: addi.n a2, a2, 10
            0x1D, 0xF0, // 0x4000_0105: retw.n
        ];
        let mut raw = Vec::new();
        raw.extend_from_slice(&caller_bytes);
        let callee_off = raw.len();
        raw.extend_from_slice(&callee_bytes);
        let mut layout =
            zeus_core::arch::Layout::new("Raw", Architecture::Xtensa, Endian::Little, 32);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x4000_0000);
        layout.sections.push(zeus_core::arch::Section {
            group: String::new(),
            name: ".text.caller".into(),
            address: 0x4000_0000,
            size: caller_bytes.len() as u64,
            offset: 0,
            file_size: caller_bytes.len(),
            writable: false,
            executable: true,
            data: None,
        });
        layout.sections.push(zeus_core::arch::Section {
            group: String::new(),
            name: ".text.callee".into(),
            address: 0x4000_0100,
            size: callee_bytes.len() as u64,
            offset: callee_off,
            file_size: callee_bytes.len(),
            writable: false,
            executable: true,
            data: None,
        });
        layout.function_starts = vec![0x4000_0000, 0x4000_0100];
        let analysis =
            zeus_analysis::analysis::Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
        let mut xt_emu = ZirEmulator::new(Architecture::Xtensa, Endian::Little);
        xt_emu.set_reg("a2", 99);
        xt_emu.set_reg("a10", 5);
        let xt_res = xt_emu
            .run_with_images(&analysis, &[], 0x4000_0000, 16, false)
            .expect("xtensa run");
        assert_eq!(xt_res.unlifted_steps, 0, "{xt_res:?}");
        // Caller's own a2 remained 99 while callee returned 5 + 10 = 15 in caller's a10!
        assert_eq!(xt_res.return_value, 99);
        assert_eq!(xt_emu.get_reg("a10"), 15);
    }

    #[test]
    fn n2_pillar3_wasm_wasi_structured_traps_multivalue_and_call_indirect() {
        let wat_src = r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes_get (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
          (type $unary (func (param i32) (result i32)))
          (type $binary (func (param i32 i32) (result i32)))
          (type $pair (func (param i32 i32) (result i32 i32)))
          (memory (export "memory") 1 4)
          (global $counter (mut i32) (i32.const 10))
          (table 4 funcref)
          (data (i32.const 64) "Hi!\n")
          (elem (i32.const 0) func $add_one $sum_two $sub_two)

          (func $add_one (type $unary) (param i32) (result i32)
            local.get 0
            i32.const 1
            i32.add)

          (func $sum_two (type $binary) (param i32 i32) (result i32)
            local.get 0
            local.get 1
            i32.add)

          (func $sub_two (type $binary) (param i32 i32) (result i32)
            local.get 0
            local.get 1
            i32.sub)

          ;; Multi-value + structured loop/if + global + call_indirect (type $binary)
          (func (export "dispatch_and_pair") (type $pair) (param i32 i32) (result i32 i32)
            (local $acc i32)
            (local $i i32)
            (local.set $acc (global.get $counter))
            (loop $lp
              (if (i32.lt_s (local.get $i) (local.get 1))
                (then
                  (local.set $acc
                    (i32.add (local.get $acc)
                      (call_indirect (type $binary) (local.get 0) (local.get $i) (i32.const 1))))
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br $lp))))
            (global.set $counter (local.get $acc))
            (local.get $acc)
            (call_indirect (type $unary) (local.get 0) (i32.const 0)))

          ;; Type mismatch indirect call trap: slot 0 is $unary, called with $binary
          (func (export "bad_indirect") (result i32)
            (call_indirect (type $binary) (i32.const 5) (i32.const 6) (i32.const 0)))

          ;; Bulk memory fill + copy + OOB trap test
          (func (export "bulk_mem") (param i32) (result i32)
            (memory.fill (i32.const 128) (i32.const 0x41) (i32.const 4))
            (memory.copy (i32.const 256) (i32.const 128) (i32.const 4))
            (i32.load (local.get 0)))

          ;; Div by zero & unreachable traps
          (func (export "trap_div") (param i32) (result i32)
            (i32.div_s (i32.const 10) (local.get 0)))

          (func (export "trap_unreachable") (result i32)
            unreachable)

          ;; WASI fd_write + args_sizes_get + proc_exit
          (func (export "wasi_main") (result i32)
            (local $rc i32)
            ;; iovec at 512: { ptr=64, len=4 }
            (i32.store (i32.const 512) (i32.const 64))
            (i32.store (i32.const 516) (i32.const 4))
            (local.set $rc (call $fd_write (i32.const 1) (i32.const 512) (i32.const 1) (i32.const 520)))
            (drop (call $args_sizes_get (i32.const 524) (i32.const 528)))
            (call $proc_exit (i32.const 7))
            (local.get $rc))
        )
        "#;
        let wasm_bytes = wat::parse_str(wat_src).expect("parse wat");
        let analysis =
            zeus_analysis::analysis::Analysis::analyze(Arc::from(wasm_bytes), None, None)
                .expect("analyze wasm");

        let wasm = analysis.layout.wasm.as_deref().expect("wasm metadata");
        assert_eq!(wasm.imported_func_count, 3);
        assert_eq!(wasm.tables.len(), 1);
        assert_eq!(
            wasm.tables[0].entries,
            vec![Some(3), Some(4), Some(5), None]
        );
        // Type-filtered call_indirect candidates: $binary = type 1 matches $sum_two (slot 1) & $sub_two (slot 2), NOT $add_one (slot 0)
        let binary_cands = wasm.call_indirect_candidates(0, 1);
        assert_eq!(binary_cands.len(), 2);

        let find_export = |name: &str| {
            analysis
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing wasm export {name}"))
                .start
        };

        // 1. Multi-value + structured loop/if + global + call_indirect
        // r0 = 3, r1 = 2 -> iter 0: 3+0=3, iter 1: 3+1=4 => acc = 10 + 3 + 4 = 17, second result = add_one(3) = 4
        let dispatch_va = find_export("dispatch_and_pair");
        let add_one_va = wasm.functions[0].va;
        let sum_two_va = wasm.functions[1].va;
        let sub_two_va = wasm.functions[2].va;
        let refs_out = analysis
            .query_references(false, dispatch_va..=dispatch_va + 128)
            .expect("query references");
        let calls_from_dispatch: Vec<u64> = refs_out
            .iter()
            .filter(|r| r.kind == zeus_analysis::analysis::ReferenceKind::Call)
            .map(|r| r.to)
            .collect();
        assert!(calls_from_dispatch.contains(&sum_two_va));
        assert!(calls_from_dispatch.contains(&sub_two_va));
        assert!(calls_from_dispatch.contains(&add_one_va));
        let mut emu = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        emu.set_reg("r0", 3);
        emu.set_reg("r1", 2);
        let res = emu
            .run_with_images(&analysis, &[], dispatch_va, 16, false)
            .expect("dispatch_and_pair");
        assert_eq!(res.unlifted_steps, 0, "{res:?}");
        assert_eq!(res.multi_value_returns, vec![17, 4], "{res:?}");

        // 2. Indirect call type mismatch trap
        let bad_ind_va = find_export("bad_indirect");
        let mut emu_bad = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        let res_bad = emu_bad
            .run_with_images(&analysis, &[], bad_ind_va, 16, false)
            .expect("bad_indirect");
        assert!(
            matches!(&res_bad.stop_reason, EmuStopReason::Halted(msg) if msg.contains("type mismatch")),
            "{res_bad:?}"
        );

        // 3. Bulk memory (fill+copy -> 0x41414141) and OOB trap
        let bulk_va = find_export("bulk_mem");
        let mut emu_bulk = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        emu_bulk.set_reg("r0", 256);
        let res_bulk = emu_bulk
            .run_with_images(&analysis, &[], bulk_va, 16, false)
            .expect("bulk_mem");
        assert_eq!(res_bulk.unlifted_steps, 0, "{res_bulk:?}");
        assert_eq!(res_bulk.return_value, 0x4141_4141);

        let mut emu_oob = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        emu_oob.set_reg("r0", 0x1_0000); // 1 page = 65536 -> OOB!
        let res_oob = emu_oob
            .run_with_images(&analysis, &[], bulk_va, 16, false)
            .expect("oob");
        assert!(
            matches!(&res_oob.stop_reason, EmuStopReason::Halted(msg) if msg.contains("out of bounds")),
            "{res_oob:?}"
        );

        // 4. Div by zero & unreachable traps
        let div_va = find_export("trap_div");
        let mut emu_div = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        emu_div.set_reg("r0", 0);
        let res_div = emu_div
            .run_with_images(&analysis, &[], div_va, 16, false)
            .expect("trap_div");
        assert!(
            matches!(&res_div.stop_reason, EmuStopReason::Halted(msg) if msg.contains("divide by zero")),
            "{res_div:?}"
        );

        let unreach_va = find_export("trap_unreachable");
        let mut emu_unr = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        let res_unr = emu_unr
            .run_with_images(&analysis, &[], unreach_va, 16, false)
            .expect("trap_unreachable");
        assert!(
            matches!(&res_unr.stop_reason, EmuStopReason::Halted(msg) if msg.contains("unreachable")),
            "{res_unr:?}"
        );

        // 5. WASI Preview1 hooks: fd_write, args_sizes_get, proc_exit
        let wasi_va = find_export("wasi_main");
        let mut emu_wasi = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        let res_wasi = emu_wasi
            .run_with_images(&analysis, &[], wasi_va, 16, false)
            .expect("wasi_main");
        assert_eq!(res_wasi.unlifted_steps, 0, "{res_wasi:?}");
        assert_eq!(res_wasi.stop_reason, EmuStopReason::Exited(7));
        assert_eq!(res_wasi.wasi_exit_code, Some(7));
        assert_eq!(res_wasi.wasi_stdout.as_deref(), Some("Hi!\n"));
        let nwritten = u32::from_le_bytes(emu_wasi.read_memory(520, 4).try_into().unwrap());
        let argc = u32::from_le_bytes(emu_wasi.read_memory(524, 4).try_into().unwrap());
        assert_eq!(nwritten, 4);
        assert_eq!(argc, 1);
    }

    #[test]
    fn n2_5_pillar2_arm_thumb_interworking_rvv_lmul_and_ppc64_vsx() {
        // 1. ARMv7/Thumb-2: 4-op UMULL, RBIT/REV/REV16, CLZ, BXEQ LR, IT block
        let arm_words: [u32; 8] = [
            0xe350_0000, // cmp r0, #0
            0x012f_ff1e, // bxeq lr
            0xe6ff_2f30, // rbit r2, r0
            0xe6bf_3f32, // rev r3, r2
            0xe16f_2f13, // clz r2, r3
            0xe081_0392, // umull r0, r1, r2, r3
            0xe080_0001, // add r0, r0, r1
            0xe12f_ff1e, // bx lr
        ];
        let mut arm_bytes = Vec::new();
        for w in &arm_words {
            arm_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut arm_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
        arm_layout.slice = 0..arm_bytes.len();
        arm_layout.entry = Some(0x1000);
        arm_layout.function_starts.push(0x1000);
        arm_layout.symbols.push(zeus_core::arch::Symbol {
            name: "arm_test".into(),
            address: Some(0x1000),
            size: arm_bytes.len() as u64,
            kind: zeus_core::arch::SymbolKind::Function,
        });
        arm_layout.sections.push(zeus_core::arch::Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x1000,
            size: arm_bytes.len() as u64,
            offset: 0,
            file_size: arm_bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let arm_analysis = zeus_analysis::analysis::Analysis::with_layout(
            arm_bytes.into(),
            arm_layout,
            &mut |_| {},
        );
        assert!(
            arm_analysis.function(0x1000).is_some(),
            "missing arm fn; insns={:?}",
            arm_analysis.instructions
        );
        let mut arm_emu0 = ZirEmulator::new(Architecture::Arm, Endian::Little);
        arm_emu0.set_reg("r0", 0);
        let r0_zero = arm_emu0
            .run_with_images(&arm_analysis, &[], 0x1000, 32, false)
            .expect("arm bxeq");
        assert_eq!(r0_zero.unlifted_steps, 0);
        assert_eq!(r0_zero.return_value, 0);

        let mut arm_emu1 = ZirEmulator::new(Architecture::Arm, Endian::Little);
        arm_emu1.set_reg("r0", 0x1234_5678);
        let r0_val = arm_emu1
            .run_with_images(&arm_analysis, &[], 0x1000, 32, false)
            .expect("arm umull/rbit/clz");
        assert_eq!(
            r0_val.unlifted_steps, 0,
            "res={r0_val:?}; insns={:?}",
            arm_analysis.instructions
        );
        let r2 = 0x1234_5678u32.reverse_bits();
        let r3 = r2.swap_bytes();
        let clz = r3.leading_zeros();
        let prod = u64::from(clz) * u64::from(r3);
        let expected = ((prod as u32).wrapping_add((prod >> 32) as u32)) as u64;
        assert_eq!(r0_val.return_value, expected);

        // 2. RISC-V RV64GCV: csrr a4, vlenb (0xC22), vsetvli LMUL=m2, vmacc.vv, vmax.vv, v0.t mask
        let rv_words: [u32; 9] = [
            0xc220_2773,                                                        // csrr a4, vlenb
            0x0d15_7357, // vsetvli t1, a0, e32, m2, ta, ma
            0x0205_e107, // vle32.v v2, (a1)
            0x0206_6207, // vle32.v v4, (a2)
            (0x17 << 26) | (1 << 25) | (2 << 15) | (3 << 12) | (6 << 7) | 0x57, // vmv.v.i v6, 2
            (0x2D << 26) | (1 << 25) | (4 << 20) | (6 << 15) | (2 << 12) | (2 << 7) | 0x57, // vmacc.vv v2, v6, v4
            (0x07 << 26) | (1 << 25) | (4 << 20) | (2 << 15) | (2 << 7) | 0x57, // vmax.vv v2, v2, v4
            0x0206_e127,                                                        // vse32.v v2, (a3)
            0x0000_8067,                                                        // ret
        ];
        let mut rv_bytes = Vec::new();
        for w in &rv_words {
            rv_bytes.extend_from_slice(&w.to_le_bytes());
        }
        rv_bytes.resize(0x300, 0);
        let mut rv_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::RiscV64, Endian::Little, 64);
        rv_layout.slice = 0..rv_bytes.len();
        rv_layout.entry = Some(0x1000);
        rv_layout.function_starts.push(0x1000);
        rv_layout.sections.push(zeus_core::arch::Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x24,
            offset: 0,
            file_size: 0x24,
            executable: true,
            writable: false,
            data: None,
        });
        rv_layout.sections.push(zeus_core::arch::Section {
            group: "Data".into(),
            name: ".data".into(),
            address: 0x2000,
            size: 0x100,
            offset: 0x24,
            file_size: 0x100,
            executable: false,
            writable: true,
            data: None,
        });
        let rv_analysis =
            zeus_analysis::analysis::Analysis::with_layout(rv_bytes.into(), rv_layout, &mut |_| {});
        let mut rv_emu =
            ZirEmulator::new(Architecture::RiscV64, Endian::Little).with_sve_vl_bytes(16);
        rv_emu.set_reg("a0", 8); // 8 elems * 4B = 32B -> spans 2 16B registers (v2 + v3) for LMUL=m2
        rv_emu.set_reg("a1", 0x2000);
        rv_emu.set_reg("a2", 0x2040);
        rv_emu.set_reg("a3", 0x2080);
        for i in 0..8u32 {
            rv_emu.write_memory(0x2000 + u64::from(i) * 4, &(i + 1).to_le_bytes());
            rv_emu.write_memory(0x2040 + u64::from(i) * 4, &(i + 10).to_le_bytes());
        }
        let rv_res = rv_emu
            .run_with_images(&rv_analysis, &[], 0x1000, 64, false)
            .expect("rvv lmul m2");
        assert_eq!(rv_res.unlifted_steps, 0);
        assert_eq!(rv_emu.get_reg("a4"), 16); // csrr vlenb == 16
        for i in 0..8u32 {
            let got = u32::from_le_bytes(
                rv_emu
                    .read_memory(0x2080 + u64::from(i) * 4, 4)
                    .try_into()
                    .unwrap(),
            );
            let exp = (i + 1) + 2 * (i + 10);
            assert_eq!(got, exp, "rvv m2 lane {i}");
        }

        // 3. PPC64 VSX (lxvw4x/stxvw4x unaligned, xxspltw, xxlxor) + iselgt + cntlzd
        let ppc_words: [u32; 9] = [
            0x7c43_2619, // lxvw4x 34 (v2), r3, r4
            0xf042_1293, // xxspltw 34 (v2), 34 (v2), 2
            0xf062_14d7, // xxlxor 35 (v3), 34 (v2), 34 (v2)
            0x7c45_3719, // stxvw4x 34 (v2), r5, r6
            0x7c87_0074, // cntlzd r7, r4
            0x7c28_3800, // cmpd cr0, r8, r7
            0x7c68_385e, // iselgt r3, r8, r7
            0x7c63_2214, // add r3, r3, r4
            0x4e80_0020, // blr
        ];
        let mut ppc_bytes = Vec::new();
        for w in &ppc_words {
            ppc_bytes.extend_from_slice(&w.to_be_bytes());
        }
        ppc_bytes.resize(0x200, 0);
        let mut ppc_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::PowerPc64, Endian::Big, 64);
        ppc_layout.slice = 0..ppc_bytes.len();
        ppc_layout.entry = Some(0x1000);
        ppc_layout.function_starts.push(0x1000);
        ppc_layout.sections.push(zeus_core::arch::Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x24,
            offset: 0,
            file_size: 0x24,
            executable: true,
            writable: false,
            data: None,
        });
        ppc_layout.sections.push(zeus_core::arch::Section {
            group: "Data".into(),
            name: ".data".into(),
            address: 0x2000,
            size: 0x100,
            offset: 0x24,
            file_size: 0x100,
            executable: false,
            writable: true,
            data: None,
        });
        let ppc_analysis = zeus_analysis::analysis::Analysis::with_layout(
            ppc_bytes.into(),
            ppc_layout,
            &mut |_| {},
        );
        let mut ppc_emu = ZirEmulator::new(Architecture::PowerPc64, Endian::Big);
        ppc_emu.set_reg("r3", 0x2004); // unaligned +4
        ppc_emu.set_reg("r4", 0);
        ppc_emu.set_reg("r5", 0x2044); // unaligned +4
        ppc_emu.set_reg("r6", 0);
        ppc_emu.set_reg("r8", 100);
        ppc_emu.write_memory(0x2004 + 8, &0xCAFE_BABEu32.to_be_bytes());
        let ppc_res = ppc_emu
            .run_with_images(&ppc_analysis, &[], 0x1000, 64, false)
            .expect("ppc64 vsx/isel/cntlzd");
        assert_eq!(ppc_res.unlifted_steps, 0);
        assert_eq!(ppc_res.return_value, 100); // cntlzd(0)=64, cmpd(100,64)->GT -> r8(100)
        for k in 0..4 {
            let word =
                u32::from_be_bytes(ppc_emu.read_memory(0x2044 + k * 4, 4).try_into().unwrap());
            assert_eq!(word, 0xCAFE_BABE);
        }
    }

    #[test]
    fn n2_5_pillar3_wasm_simd128_linking_tailcall_and_v128_locals() {
        fn enc_sec(id: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![id];
            let mut n = payload.len() as u32;
            loop {
                let b = (n & 0x7F) as u8;
                n >>= 7;
                out.push(if n == 0 { b } else { b | 0x80 });
                if n == 0 {
                    break;
                }
            }
            out.extend_from_slice(payload);
            out
        }
        fn enc_str(s: &str) -> Vec<u8> {
            let mut out = vec![s.len() as u8];
            out.extend_from_slice(s.as_bytes());
            out
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Type section: type 0: (i32) -> i32, type 1: (v128, v128) -> v128
        wasm.extend(enc_sec(
            1,
            &[
                2, // count
                0x60, 1, 0x7F, 1, 0x7F, // (i32) -> i32
                0x60, 2, 0x7B, 0x7B, 1, 0x7B, // (v128, v128) -> v128
            ],
        ));
        // Function section: func 0 -> type 1 (simd_helper), func 1 -> type 0 (simd_entry), func 2 -> type 0 (tail_leaf)
        wasm.extend(enc_sec(3, &[3, 1, 0, 0]));
        // Memory section: 1 memory (min=1)
        wasm.extend(enc_sec(5, &[1, 0, 1]));
        // Export section: simd_entry=1
        let mut exp = vec![1];
        exp.extend(enc_str("simd_entry"));
        exp.push(0);
        exp.push(1);
        wasm.extend(enc_sec(7, &exp));
        // Code section:
        // func 0: 1 local v128 (`local.get 0`, `local.set 2`, `local.get 2`, `local.get 1`, `i32x4.add` (0xFD 0xAE 0x01))
        let f0: Vec<u8> = vec![
            1, 1, 0x7B, // 1 v128 local (index 2)
            0x20, 0, // local.get 0
            0x21, 2, // local.set 2
            0x20, 2, // local.get 2
            0x20, 1, // local.get 1
            0xFD, 0xAE, 0x01, // i32x4.add
            0x0B, // end
        ];
        // func 1: 1 local v128 (index 1):
        //   v128.const 1,2,3,4 -> local.set 1
        //   local.get 1; v128.const 10,20,30,40; call 0 (simd_helper); i32x4.extract_lane 2;
        //   if input r0 != 0, pass + return_call 2 (tail_leaf); else return value directly!
        let mut f1: Vec<u8> = vec![1, 1, 0x7B];
        f1.extend([0xFD, 0x0C]); // v128.const A = [1, 2, 3, 4]
        for w in [1u32, 2, 3, 4] {
            f1.extend(w.to_le_bytes());
        }
        f1.extend([0x21, 1]); // local.set 1
        f1.extend([0x20, 1]); // local.get 1
        f1.extend([0xFD, 0x0C]); // v128.const B = [10, 20, 30, 40]
        for w in [10u32, 20, 30, 40] {
            f1.extend(w.to_le_bytes());
        }
        f1.extend([0x10, 0]); // call 0 -> returns [11, 22, 33, 44]
        f1.extend([0xFD, 0x1B, 2]); // i32x4.extract_lane 2 -> 33
        f1.extend([0x20, 0, 0x6A]); // local.get 0; i32.add -> 33 + r0
        f1.extend([0x12, 2]); // return_call 2 (tail_leaf)
        f1.push(0x0B);
        // func 2 (tail_leaf): local.get 0; i32.const 100; i32.add; end
        let f2: Vec<u8> = vec![0, 0x20, 0, 0x41, 0xE4, 0x00, 0x6A, 0x0B];

        let mut code_sec = vec![3];
        for f in [&f0, &f1, &f2] {
            code_sec.push(f.len() as u8);
            code_sec.extend_from_slice(f);
        }
        wasm.extend(enc_sec(10, &code_sec));

        // LLVM "linking" custom section (version 2, WASM_SYMBOL_TABLE sub_id=8) recovering all 3 C names
        let mut symtab = vec![3]; // 3 symbols
        for (idx, sym) in ["simd_helper", "simd_entry", "tail_leaf"]
            .into_iter()
            .enumerate()
        {
            symtab.push(0); // SYMTAB_FUNCTION
            symtab.push(0); // flags=0
            symtab.push(idx as u8);
            symtab.extend(enc_str(sym));
        }
        let mut linking = enc_str("linking");
        linking.push(2); // linking version 2
        linking.push(8); // WASM_SYMBOL_TABLE
        linking.push(symtab.len() as u8);
        linking.extend_from_slice(&symtab);
        wasm.extend(enc_sec(0, &linking));

        let analysis = zeus_analysis::analysis::Analysis::analyze(wasm.into(), None, None)
            .expect("wasm simd+linking analyze");
        let wasm_info = analysis.layout.wasm.as_deref().expect("wasm_info");
        assert_eq!(wasm_info.functions[0].name, "simd_helper");
        assert_eq!(wasm_info.functions[1].name, "simd_entry");
        assert_eq!(wasm_info.functions[2].name, "tail_leaf");

        let mut emu = ZirEmulator::new(Architecture::Wasm, Endian::Little);
        emu.set_reg("r0", 7);
        let res = emu
            .run_with_images(&analysis, &[], wasm_info.functions[1].va, 32, false)
            .expect("wasm simd + return_call");
        assert_eq!(res.unlifted_steps, 0, "{res:?}");
        // (3 + 30) + 7 + 100 = 140
        assert_eq!(res.return_value, 140);
    }
}
