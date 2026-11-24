//! Unified Pure-Rust Debugging Session, Runtime Trace Overlay, and Native OS Debug Capabilities.

use crate::emu::{EmuSnapshot, EmuStopReason, StepControl, ZirEmulator};
use crate::{Breakpoint, BreakpointKind, CpuState, TraceStep};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_ir::ZirFunction;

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
            let hit = analysis.instructions[range]
                .iter()
                .filter(|insn| instruction_hits.contains_key(&insn.address))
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
    pub fn new(func: ZirFunction, emulator: ZirEmulator) -> Self {
        let addr_to_block = func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        let entry = func.entry;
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

/// Platform-native pure-Rust OS debug API descriptor & safety gate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativePlatformInfo {
    pub os: &'static str,
    pub backend: &'static str,
    pub external_cli_required: bool,
    pub requires_explicit_consent: bool,
}

pub fn native_platform_info() -> NativePlatformInfo {
    #[cfg(target_os = "macos")]
    let backend = "Mach Exception Ports + task_for_pid (pure-Rust mach2)";
    #[cfg(target_os = "linux")]
    let backend = "Linux ptrace + waitpid (pure-Rust nix)";
    #[cfg(target_os = "windows")]
    let backend = "Win32 Debug API (pure-Rust windows-sys)";
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let backend = "GDB Remote Serial Protocol (pure-Rust TCP RSP)";

    NativePlatformInfo {
        os: std::env::consts::OS,
        backend,
        external_cli_required: false,
        requires_explicit_consent: true,
    }
}

/// Safety gate preventing headless/autonomous tools from attaching to live host processes
/// without explicit interactive user confirmation.
pub fn validate_live_attach_consent(pid: u32, explicit_user_consent: bool) -> Result<(), String> {
    if !explicit_user_consent {
        return Err(format!(
            "Refusing to attach to live process PID {pid} without explicit user consent. \
             Use the pure-Rust ZIR emulator for safe offline execution or confirm live attach explicitly."
        ));
    }
    if pid == 0 {
        return Err("Invalid PID 0 for live process attachment.".into());
    }
    Ok(())
}

/// Consent-gated live OS process debugging handle (`mach2` on macOS, `nix::sys::ptrace` on Linux).
pub struct NativeProcessHandle {
    pid: u32,
    #[cfg(target_os = "macos")]
    task_port: mach2::port::mach_port_name_t,
    #[cfg(target_os = "linux")]
    nix_pid: nix::unistd::Pid,
    detached: bool,
}

impl NativeProcessHandle {
    /// Attach to a live OS process only after explicit user consent.
    pub fn attach(pid: u32, explicit_user_consent: bool) -> Result<Self, String> {
        validate_live_attach_consent(pid, explicit_user_consent)?;

        #[cfg(target_os = "macos")]
        {
            use core::ffi::c_int;
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::port::{MACH_PORT_NULL, mach_port_name_t};
            use mach2::traps::{mach_task_self, task_for_pid};

            let raw_pid = c_int::try_from(pid).map_err(|_| format!("PID {pid} out of range"))?;
            let mut task_port: mach_port_name_t = MACH_PORT_NULL;
            let kr = unsafe { task_for_pid(mach_task_self(), raw_pid, &mut task_port) };
            if kr != KERN_SUCCESS || task_port == MACH_PORT_NULL {
                return Err(format!(
                    "mach2::task_for_pid({pid}) failed (kern_return={kr}; macOS requires entitlements or root)"
                ));
            }
            Ok(Self {
                pid,
                task_port,
                detached: false,
            })
        }

        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;
            use nix::sys::wait::waitpid;
            use nix::unistd::Pid;

            let raw_pid = i32::try_from(pid).map_err(|_| format!("PID {pid} out of range"))?;
            let nix_pid = Pid::from_raw(raw_pid);
            ptrace::attach(nix_pid)
                .map_err(|e| format!("ptrace(PTRACE_ATTACH, {pid}) failed: {e}"))?;
            let _ = waitpid(nix_pid, None);
            Ok(Self {
                pid,
                nix_pid,
                detached: false,
            })
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = pid;
            Err("Native live OS attach is supported on macOS and Linux; use GdbRspClient on this platform.".into())
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Read live memory from the attached process (bounded to 16 MiB).
    pub fn read_memory(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > 16 * 1024 * 1024 {
            return Err("Live memory read exceeds 16 MiB bound.".into());
        }

        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::vm::mach_vm_read_overwrite;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let mut buf = vec![0u8; len];
            let mut out_size: mach_vm_size_t = 0;
            let kr = unsafe {
                mach_vm_read_overwrite(
                    self.task_port,
                    address as mach_vm_address_t,
                    len as mach_vm_size_t,
                    buf.as_mut_ptr() as mach_vm_address_t,
                    &mut out_size,
                )
            };
            if kr != KERN_SUCCESS {
                return Err(format!(
                    "mach_vm_read_overwrite at 0x{address:x} failed (kern_return={kr})"
                ));
            }
            let actual = usize::try_from(out_size).unwrap_or(len).min(len);
            buf.truncate(actual);
            Ok(buf)
        }

        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;

            let word_size = std::mem::size_of::<usize>();
            let mut out = Vec::with_capacity(len);
            let mut cursor = address;
            while out.len() < len {
                let aligned = cursor & !(word_size as u64 - 1);
                let skip = (cursor - aligned) as usize;
                let word = ptrace::read(self.nix_pid, aligned as ptrace::AddressType)
                    .map_err(|e| format!("ptrace read at 0x{aligned:x} failed: {e}"))?;
                let bytes = word.to_ne_bytes();
                let take = (bytes.len() - skip).min(len - out.len());
                out.extend_from_slice(&bytes[skip..skip + take]);
                cursor = cursor.saturating_add(take as u64);
            }
            Ok(out)
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = address;
            Err("Native live memory read unsupported on this target.".into())
        }
    }

    pub fn suspend(&self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::task::task_suspend;
            let kr = unsafe { task_suspend(self.task_port) };
            if kr != KERN_SUCCESS {
                return Err(format!("task_suspend failed (kern_return={kr})"));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            use nix::sys::signal::{Signal, kill};
            kill(self.nix_pid, Signal::SIGSTOP).map_err(|e| format!("SIGSTOP failed: {e}"))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err("Native suspend unsupported on this target.".into())
        }
    }

    pub fn resume(&self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::task::task_resume;
            let kr = unsafe { task_resume(self.task_port) };
            if kr != KERN_SUCCESS {
                return Err(format!("task_resume failed (kern_return={kr})"));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            ptrace::cont(self.nix_pid, Option::<Signal>::None)
                .map_err(|e| format!("ptrace(PTRACE_CONT) failed: {e}"))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err("Native resume unsupported on this target.".into())
        }
    }

    pub fn detach(mut self) -> Result<(), String> {
        self.detach_inner()
    }

    fn detach_inner(&mut self) -> Result<(), String> {
        if self.detached {
            return Ok(());
        }
        self.detached = true;

        #[cfg(target_os = "macos")]
        {
            use mach2::mach_port::mach_port_deallocate;
            use mach2::port::MACH_PORT_NULL;
            use mach2::traps::mach_task_self;
            if self.task_port != MACH_PORT_NULL {
                unsafe {
                    mach_port_deallocate(mach_task_self(), self.task_port);
                }
                self.task_port = MACH_PORT_NULL;
            }
            Ok(())
        }

        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            ptrace::detach(self.nix_pid, Option::<Signal>::None)
                .map_err(|e| format!("ptrace(PTRACE_DETACH) failed: {e}"))
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Ok(())
        }
    }
}

impl Drop for NativeProcessHandle {
    fn drop(&mut self) {
        let _ = self.detach_inner();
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
            if let Ok(handle) = NativeProcessHandle::attach(self_pid, true) {
                assert_eq!(handle.pid(), self_pid);
                let ptr = marker.as_ptr() as u64;
                let mem = handle.read_memory(ptr, marker.len()).unwrap();
                assert_eq!(mem, marker);
                handle.detach().unwrap();
            }
        }
    }
}
