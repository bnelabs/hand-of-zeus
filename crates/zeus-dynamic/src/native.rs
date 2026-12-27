#![forbid(unsafe_code)]
//! Unified Pure-Rust Debugging Session, Runtime Trace Overlay, and Native OS Debug Capabilities.

use crate::emu::{EmuSnapshot, EmuStopReason, StepControl, ZirEmulator};
use crate::gdb_rsp::{StackFrame, unwind_backtrace};
use crate::{Breakpoint, BreakpointKind, CpuState, TraceStep};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::{Analysis, Graph};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::{ZirFunction, lift_blocks};

/// Runtime execution trace mapped onto static instructions, basic blocks, and functions.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TraceOverlay {
    pub total_steps: usize,
    pub unique_addresses: usize,
    pub instruction_hits: BTreeMap<u64, u64>,
    pub function_coverage: BTreeMap<u64, f32>,
    pub indirect_targets: Vec<(u64, u64)>,
}

impl TraceOverlay {
    pub fn from_trace(
        analysis: &Analysis,
        trace: &[TraceStep],
        indirect_targets: &[(u64, u64)],
    ) -> Self {
        let mut instruction_hits: BTreeMap<u64, u64> = BTreeMap::new();
        for step in trace {
            *instruction_hits.entry(step.address).or_default() += 1;
        }
        let mut function_coverage = BTreeMap::new();
        for func in &analysis.functions {
            let range = analysis.instruction_range(func.start, func.end);
            let total = range.len();
            if total == 0 {
                continue;
            }
            let hit = (range.start..range.end)
                .filter_map(|idx| analysis.instruction_address_at(idx))
                .filter(|addr| instruction_hits.contains_key(addr))
                .count();
            if hit > 0 {
                function_coverage.insert(func.start, hit as f32 / total as f32);
            }
        }
        Self {
            total_steps: trace.len(),
            unique_addresses: instruction_hits.len(),
            instruction_hits,
            function_coverage,
            indirect_targets: indirect_targets.to_vec(),
        }
    }
}

/// Interactive step/breakpoint/rewind debugger session powered by the pure-Rust ZIR VM.
pub struct EmulatedDebugSession {
    func: ZirFunction,
    addr_to_block: BTreeMap<u64, usize>,
    emulator: ZirEmulator,
    block_id: usize,
    insn_idx: usize,
    breakpoints: Vec<Breakpoint>,
    next_bp_id: u64,
    snapshots: Vec<EmuSnapshot>,
    stopped: Option<EmuStopReason>,
}

impl EmulatedDebugSession {
    pub fn new(func: ZirFunction, mut emulator: ZirEmulator) -> Self {
        let addr_to_block = func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        let entry = func.entry;
        emulator.reset_frame();
        Self {
            func,
            addr_to_block,
            emulator,
            block_id: entry,
            insn_idx: 0,
            breakpoints: Vec::new(),
            next_bp_id: 1,
            snapshots: Vec::new(),
            stopped: None,
        }
    }

    pub fn func(&self) -> &ZirFunction {
        &self.func
    }

    pub fn position(&self) -> (usize, usize) {
        (self.block_id, self.insn_idx)
    }

    /// Resolve an indirect or out-of-slice branch target inside the existing function
    /// or dynamically decode and splice the target basic blocks from analysis/RAM.
    pub fn jump_or_load_target(&mut self, analysis_opt: Option<&Analysis>, target: u64) -> bool {
        if let Some(&bid) = self.addr_to_block.get(&target) {
            self.block_id = bid;
            self.insn_idx = 0;
            self.stopped = None;
            return true;
        }
        for b in &self.func.blocks {
            if let Some(pos) = b.insns.iter().position(|i| i.address == target) {
                self.block_id = b.id;
                self.insn_idx = pos;
                self.stopped = None;
                return true;
            }
        }
        let arch = self.func.architecture;
        let endian = self.emulator.endian;
        let Ok(mut decoder) = Decoder::new(arch, endian) else {
            return false;
        };
        let mut decoded = BTreeMap::new();
        let mut work = vec![target];
        while let Some(start) = work.pop() {
            if decoded.len() >= 256 || decoded.contains_key(&start) {
                continue;
            }
            let mut pc = start;
            for _ in 0..256 {
                if decoded.len() >= 256 || decoded.contains_key(&pc) {
                    break;
                }
                let bytes = if let Some(analysis) = analysis_opt {
                    if !analysis.layout.section(pc).is_some_and(|s| s.executable) {
                        let mem = self.emulator.read_code_memory(pc, 15);
                        if mem.is_empty() {
                            break;
                        }
                        mem
                    } else {
                        let b = analysis.bytes_at(pc, 15);
                        if b.is_empty() {
                            self.emulator.read_code_memory(pc, 15)
                        } else {
                            b.to_vec()
                        }
                    }
                } else {
                    self.emulator.read_code_memory(pc, 15)
                };
                if bytes.is_empty() {
                    break;
                }
                let Some(insn) = decoder.decode_one(&bytes, pc) else {
                    break;
                };
                if insn.size == 0 {
                    break;
                }
                let next = pc.saturating_add(u64::from(insn.size));
                if let Some(branch_t) = insn.target
                    && matches!(insn.flow, Flow::Jump | Flow::Conditional)
                {
                    work.push(branch_t);
                }
                let stop = matches!(insn.flow, Flow::Jump | Flow::Return);
                decoded.insert(pc, insn);
                if stop {
                    break;
                }
                pc = next;
            }
        }
        if !decoded.contains_key(&target) {
            return false;
        }
        let instructions: Vec<_> = decoded.into_values().collect();
        let Ok(graph) = Graph::from_rows(&instructions, &[], 0, 3_000) else {
            return false;
        };
        let blocks = graph.native_blocks(&instructions);
        let mut extra = lift_blocks("threaded_handler", arch, &blocks);
        let base_bid = self.func.blocks.len();
        for b in &mut extra.blocks {
            b.id += base_bid;
            b.predecessors = b.predecessors.iter().map(|&p| p + base_bid).collect();
            b.successors = b.successors.iter().map(|&s| s + base_bid).collect();
        }
        for b in &extra.blocks {
            self.addr_to_block.insert(b.start_address, b.id);
        }
        self.func.blocks.extend(extra.blocks);
        if let Some(&bid) = self.addr_to_block.get(&target) {
            self.block_id = bid;
            self.insn_idx = 0;
            self.stopped = None;
            return true;
        }
        false
    }

    pub fn emulator(&self) -> &ZirEmulator {
        &self.emulator
    }

    pub fn emulator_mut(&mut self) -> &mut ZirEmulator {
        &mut self.emulator
    }

    pub fn cpu_state(&self) -> &CpuState {
        &self.emulator.cpu
    }

    pub fn breakpoints(&self) -> &[Breakpoint] {
        &self.breakpoints
    }

    pub fn add_breakpoint(&mut self, address: u64, kind: BreakpointKind) -> u64 {
        let id = self.next_bp_id;
        self.next_bp_id += 1;
        self.breakpoints.push(Breakpoint {
            id,
            address,
            kind,
            enabled: true,
        });
        self.emulator.add_breakpoint(address);
        id
    }

    pub fn remove_breakpoint(&mut self, id: u64) -> bool {
        if let Some(pos) = self.breakpoints.iter().position(|b| b.id == id) {
            let addr = self.breakpoints.remove(pos).address;
            if !self
                .breakpoints
                .iter()
                .any(|b| b.address == addr && b.enabled)
            {
                self.emulator.remove_breakpoint(addr);
            }
            return true;
        }
        false
    }

    /// Save a deterministic checkpoint for time-travel debugging (`rewind`).
    pub fn checkpoint(&mut self) -> usize {
        let snap = self.emulator.snapshot(self.block_id, self.insn_idx);
        self.snapshots.push(snap);
        self.snapshots.len() - 1
    }

    /// Rewind CPU, registers, RAM overlay, and PC back to a saved checkpoint.
    pub fn rewind(&mut self, checkpoint_idx: usize) -> Result<(), String> {
        let snap = self
            .snapshots
            .get(checkpoint_idx)
            .cloned()
            .ok_or_else(|| format!("Invalid checkpoint index {checkpoint_idx}"))?;
        self.emulator.restore(&snap);
        self.block_id = snap.block_id;
        self.insn_idx = snap.insn_idx;
        self.stopped = None;
        Ok(())
    }

    /// Single-step one ZIR instruction.
    pub fn step(&mut self) -> Option<EmuStopReason> {
        if let Some(reason) = &self.stopped {
            return Some(reason.clone());
        }
        let Some(block) = self.func.blocks.get(self.block_id) else {
            let r = EmuStopReason::Halted("Invalid block".into());
            self.stopped = Some(r.clone());
            return Some(r);
        };
        if self.insn_idx >= block.insns.len() {
            if let Some(&next) = block.successors.first() {
                self.block_id = next;
                self.insn_idx = 0;
                return self.step();
            }
            let ret = self.emulator.get_reg(self.emulator.return_register_name());
            let r = EmuStopReason::Returned(ret);
            self.stopped = Some(r.clone());
            return Some(r);
        }
        let insn = block.insns[self.insn_idx].clone();
        match self
            .emulator
            .exec_insn(&self.func, self.block_id, &insn, &self.addr_to_block)
        {
            StepControl::Next => {
                self.insn_idx += 1;
                None
            }
            StepControl::JumpBlock(next) => {
                self.block_id = next;
                self.insn_idx = 0;
                None
            }
            StepControl::Stop(reason) => {
                self.stopped = Some(reason.clone());
                Some(reason)
            }
        }
    }

    /// Continue execution until a breakpoint is hit, the function returns, or `max_steps` elapse.
    pub fn continue_exec(&mut self, max_steps: u64) -> EmuStopReason {
        let enabled_bps: BTreeSet<u64> = self
            .breakpoints
            .iter()
            .filter(|b| b.enabled)
            .map(|b| b.address)
            .collect();
        for step_i in 0..max_steps {
            if let Some(block) = self.func.blocks.get(self.block_id)
                && let Some(insn) = block.insns.get(self.insn_idx)
                && step_i > 0
                && enabled_bps.contains(&insn.address)
            {
                self.emulator.cpu.pc = insn.address;
                return EmuStopReason::BreakpointHit(insn.address);
            }
            if let Some(stop) = self.step() {
                return stop;
            }
        }
        EmuStopReason::StepLimitReached
    }

    pub fn trace_overlay(&self, analysis: &Analysis) -> TraceOverlay {
        TraceOverlay::from_trace(
            analysis,
            &self.emulator.trace,
            &self.emulator.indirect_observations,
        )
    }
}

pub use zeus_stub::native::{
    HardwareBreakpointSlot, NativeModuleInfo, NativePlatformInfo, NativeProcessHandle,
    native_platform_info, validate_live_attach_consent,
};

/// Analysis-aware extensions (`backtrace`, `record_ttd_steps`) on [`NativeProcessHandle`].
pub trait NativeProcessExt {
    fn backtrace(&self, analysis: Option<&Analysis>) -> Result<Vec<StackFrame>, String>;
    fn record_ttd_steps(
        &mut self,
        max_steps: usize,
        watch_ranges: &[(u64, usize)],
        trace_id: &str,
    ) -> Result<crate::ttd::TtdTrace, String>;
}

impl NativeProcessExt for NativeProcessHandle {
    fn backtrace(&self, analysis: Option<&Analysis>) -> Result<Vec<StackFrame>, String> {
        let state = self.read_registers()?;
        let arch = if cfg!(target_arch = "aarch64") {
            Architecture::Arm64
        } else if cfg!(target_arch = "x86_64") {
            Architecture::X86_64
        } else {
            Architecture::X86
        };
        Ok(unwind_backtrace(
            |addr, len| self.read_memory(addr, len),
            &state.registers,
            state.pc,
            arch,
            Endian::Little,
            analysis,
            24,
        ))
    }

    fn record_ttd_steps(
        &mut self,
        max_steps: usize,
        watch_ranges: &[(u64, usize)],
        trace_id: &str,
    ) -> Result<crate::ttd::TtdTrace, String> {
        let raw = self.record_ttd_steps_raw(max_steps, watch_ranges, trace_id)?;
        let arch = match raw.architecture.as_str() {
            "Arm64" => Architecture::Arm64,
            "X86_64" => Architecture::X86_64,
            _ => Architecture::X86,
        };
        Ok(crate::ttd::TtdTrace {
            trace_id: raw.trace_id,
            architecture: arch,
            initial_regs: raw.initial_regs,
            initial_memory: raw.initial_memory,
            events: raw
                .events
                .into_iter()
                .map(|ev| crate::ttd::TtdStepEvent {
                    seq: ev.seq,
                    tid: ev.tid,
                    pc: ev.pc,
                    reg_deltas: ev.reg_deltas,
                    mem_writes: ev
                        .mem_writes
                        .into_iter()
                        .map(|w| crate::ttd::TtdMemWrite {
                            addr: w.addr,
                            old_bytes: w.old_bytes,
                            new_bytes: w.new_bytes,
                        })
                        .collect(),
                    mem_reads: ev
                        .mem_reads
                        .into_iter()
                        .map(|r| crate::ttd::TtdMemRead {
                            addr: r.addr,
                            bytes: r.bytes,
                        })
                        .collect(),
                    indirect_target: ev.indirect_target,
                    note: ev.note,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emu::lift_analysis_function;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, RawOptions};

    #[test]
    fn emulated_debug_session_steps_breakpoints_rewinds_and_computes_coverage() {
        // x86-64:
        //   0x2000: mov eax, 10   ; B8 0A 00 00 00
        //   0x2005: add eax, 32   ; 83 C0 20
        //   0x2008: ret           ; C3
        let code: &[u8] = &[0xB8, 0x0A, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x20, 0xC3];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x2000,
                endian: None,
            }),
        )
        .unwrap();
        let func = lift_analysis_function(&analysis, 0x2000).unwrap();
        let emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
        let mut dbg = EmulatedDebugSession::new(func, emu);

        let cp0 = dbg.checkpoint();
        let bp = dbg.add_breakpoint(0x2005, BreakpointKind::Software);
        assert_eq!(dbg.continue_exec(100), EmuStopReason::BreakpointHit(0x2005));
        assert_eq!(dbg.emulator().get_reg("rax"), 10);

        dbg.remove_breakpoint(bp);
        assert_eq!(dbg.continue_exec(100), EmuStopReason::Returned(42));

        let overlay = dbg.trace_overlay(&analysis);
        assert_eq!(overlay.unique_addresses, 3);
        assert_eq!(overlay.function_coverage.get(&0x2000).copied(), Some(1.0));

        // Time-travel rewind back to entry
        dbg.rewind(cp0).unwrap();
        assert_eq!(dbg.emulator().get_reg("rax"), 0);
        assert!(validate_live_attach_consent(1234, false).is_err());
        assert!(validate_live_attach_consent(1234, true).is_ok());

        // Consent & validation gates for live OS attach
        assert!(NativeProcessHandle::attach(1234, false).is_err());
        assert!(NativeProcessHandle::attach(0, true).is_err());

        #[cfg(target_os = "macos")]
        {
            let marker: [u8; 4] = [0xDE, 0xAD, 0xC0, 0xDE];
            let self_pid = std::process::id();
            if let Ok(mut handle) = NativeProcessHandle::attach(self_pid, true) {
                assert_eq!(handle.pid(), self_pid);
                let threads = handle.threads().unwrap();
                assert!(!threads.is_empty());
                let regs = handle.read_registers().unwrap();
                assert!(!regs.registers.is_empty());
                let mods = handle.enumerate_modules().unwrap();
                assert!(!mods.is_empty());
                let frames = handle.backtrace(None).unwrap();
                assert!(!frames.is_empty());
                let ptr = marker.as_ptr() as u64;
                let mem = handle.read_memory(ptr, marker.len()).unwrap();
                assert_eq!(mem, marker);
                let _ = handle.enable_exception_port();
                handle.detach().unwrap();
            }
            assert!(NativeProcessHandle::spawn_traced("/bin/echo", &[], false).is_err());
        }
    }
}
