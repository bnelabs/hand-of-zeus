//! Unified Pure-Rust Debugging Session, Runtime Trace Overlay, and Native OS Debug Capabilities.

use crate::emu::{EmuSnapshot, EmuStopReason, StepControl, ZirEmulator};
use crate::gdb_rsp::{StackFrame, unwind_backtrace};
use crate::{Breakpoint, BreakpointKind, CpuState, TraceStep};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};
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
    #[cfg(target_os = "macos")]
    exception_port: Option<mach2::port::mach_port_t>,
    #[cfg(target_os = "linux")]
    nix_pid: nix::unistd::Pid,
    breakpoints: BTreeMap<u64, Vec<u8>>,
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
                exception_port: None,
                breakpoints: BTreeMap::new(),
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
                breakpoints: BTreeMap::new(),
                detached: false,
            })
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = pid;
            Err("Native live OS attach is supported on macOS and Linux; use GdbRspClient on this platform.".into())
        }
    }

    /// Spawn a local target process under explicit user consent and attach immediately.
    pub fn spawn_traced(
        path: &str,
        args: &[String],
        explicit_user_consent: bool,
    ) -> Result<Self, String> {
        if !explicit_user_consent {
            return Err(
                "Refusing to launch/debug local process without explicit user consent.".into(),
            );
        }
        let clean_path = path.trim();
        if clean_path.is_empty() {
            return Err("Executable path cannot be empty.".into());
        }

        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;
            use nix::sys::wait::waitpid;
            use nix::unistd::Pid;
            use std::os::unix::process::CommandExt;

            let mut cmd = std::process::Command::new(clean_path);
            cmd.args(args);
            unsafe {
                cmd.pre_exec(|| {
                    ptrace::traceme()
                        .map_err(|e| std::io::Error::other(format!("PTRACE_TRACEME failed: {e}")))
                });
            }
            let child = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn `{clean_path}`: {e}"))?;
            let pid = child.id();
            let nix_pid = Pid::from_raw(pid as i32);
            let _ = waitpid(nix_pid, None);
            Ok(Self {
                pid,
                nix_pid,
                breakpoints: BTreeMap::new(),
                detached: false,
            })
        }

        #[cfg(target_os = "macos")]
        {
            let child = std::process::Command::new(clean_path)
                .args(args)
                .spawn()
                .map_err(|e| format!("Failed to launch `{clean_path}`: {e}"))?;
            let pid = child.id();
            let handle = Self::attach(pid, explicit_user_consent)?;
            let _ = handle.suspend();
            Ok(handle)
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (args, clean_path);
            Err("Local traced spawn unsupported on this platform; use GdbRspClient.".into())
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

    /// List live OS thread IDs / Mach thread port names for the attached process.
    pub fn threads(&self) -> Result<Vec<u32>, String> {
        #[cfg(target_os = "macos")]
        {
            use core::mem::size_of;
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::task::task_threads;
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let tids = if list.is_null() || count == 0 {
                Vec::new()
            } else {
                let slice = unsafe { core::slice::from_raw_parts(list, count as usize) };
                let out: Vec<u32> = slice.to_vec();
                for &tp in slice {
                    unsafe {
                        mach_port_deallocate(mach_task_self(), tp);
                    }
                }
                unsafe {
                    mach_vm_deallocate(
                        mach_task_self(),
                        list as mach_vm_address_t,
                        (count as usize * size_of::<thread_act_t>()) as mach_vm_size_t,
                    );
                }
                out
            };
            Ok(tids)
        }
        #[cfg(target_os = "linux")]
        {
            Ok(vec![self.pid])
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err("Thread enumeration unsupported on this target.".into())
        }
    }

    /// Read live CPU registers from the attached process's primary thread.
    pub fn read_registers(&self) -> Result<CpuState, String> {
        self.read_registers_for_thread(None)
    }

    /// Read live CPU registers from a specific thread ID / Mach thread port (or primary if `None`).
    pub fn read_registers_for_thread(&self, thread_id: Option<u32>) -> Result<CpuState, String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::structs::arm_thread_state64_t;
            use mach2::task::task_threads;
            use mach2::thread_act::thread_get_state;
            use mach2::thread_status::{ARM_THREAD_STATE64, thread_state_t};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
            let target = thread_id
                .and_then(|wanted| threads.iter().copied().find(|&tp| tp == wanted))
                .unwrap_or(threads[0]);
            let mut state = arm_thread_state64_t::new();
            let mut state_cnt = arm_thread_state64_t::count();
            let reg_kr = unsafe {
                thread_get_state(
                    target,
                    ARM_THREAD_STATE64,
                    (&mut state as *mut arm_thread_state64_t).cast::<u32>() as thread_state_t,
                    &mut state_cnt,
                )
            };
            for &tp in threads {
                unsafe {
                    mach_port_deallocate(mach_task_self(), tp);
                }
            }
            unsafe {
                mach_vm_deallocate(
                    mach_task_self(),
                    list as mach_vm_address_t,
                    (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                );
            }
            if reg_kr != KERN_SUCCESS {
                return Err(format!("thread_get_state failed (kern_return={reg_kr})"));
            }
            let mut regs = BTreeMap::new();
            for (i, val) in state.__x.iter().enumerate() {
                regs.insert(format!("x{i}"), *val);
            }
            regs.insert("fp".into(), state.__fp);
            regs.insert("lr".into(), state.__lr);
            regs.insert("sp".into(), state.__sp);
            regs.insert("pc".into(), state.__pc);
            regs.insert("cpsr".into(), u64::from(state.__cpsr));
            Ok(CpuState {
                pc: state.__pc,
                registers: regs,
            })
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::structs::x86_thread_state64_t;
            use mach2::task::task_threads;
            use mach2::thread_act::thread_get_state;
            use mach2::thread_status::{thread_state_t, x86_THREAD_STATE64};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
            let target = thread_id
                .and_then(|wanted| threads.iter().copied().find(|&tp| tp == wanted))
                .unwrap_or(threads[0]);
            let mut state = x86_thread_state64_t::new();
            let mut state_cnt = x86_thread_state64_t::count();
            let reg_kr = unsafe {
                thread_get_state(
                    target,
                    x86_THREAD_STATE64,
                    (&mut state as *mut x86_thread_state64_t).cast::<u32>() as thread_state_t,
                    &mut state_cnt,
                )
            };
            for &tp in threads {
                unsafe {
                    mach_port_deallocate(mach_task_self(), tp);
                }
            }
            unsafe {
                mach_vm_deallocate(
                    mach_task_self(),
                    list as mach_vm_address_t,
                    (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                );
            }
            if reg_kr != KERN_SUCCESS {
                return Err(format!("thread_get_state failed (kern_return={reg_kr})"));
            }
            let mut regs = BTreeMap::new();
            for (k, v) in [
                ("rax", state.__rax),
                ("rbx", state.__rbx),
                ("rcx", state.__rcx),
                ("rdx", state.__rdx),
                ("rdi", state.__rdi),
                ("rsi", state.__rsi),
                ("rbp", state.__rbp),
                ("rsp", state.__rsp),
                ("r8", state.__r8),
                ("r9", state.__r9),
                ("r10", state.__r10),
                ("r11", state.__r11),
                ("r12", state.__r12),
                ("r13", state.__r13),
                ("r14", state.__r14),
                ("r15", state.__r15),
                ("rip", state.__rip),
                ("rflags", state.__rflags),
            ] {
                regs.insert(k.into(), v);
            }
            Ok(CpuState {
                pc: state.__rip,
                registers: regs,
            })
        }
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        {
            let _ = thread_id;
            use nix::sys::ptrace;
            let ur = ptrace::getregs(self.nix_pid)
                .map_err(|e| format!("ptrace(PTRACE_GETREGS) failed: {e}"))?;
            let mut regs = BTreeMap::new();
            for (k, v) in [
                ("rax", ur.rax),
                ("rbx", ur.rbx),
                ("rcx", ur.rcx),
                ("rdx", ur.rdx),
                ("rdi", ur.rdi),
                ("rsi", ur.rsi),
                ("rbp", ur.rbp),
                ("rsp", ur.rsp),
                ("r8", ur.r8),
                ("r9", ur.r9),
                ("r10", ur.r10),
                ("r11", ur.r11),
                ("r12", ur.r12),
                ("r13", ur.r13),
                ("r14", ur.r14),
                ("r15", ur.r15),
                ("rip", ur.rip),
                ("eflags", ur.eflags),
            ] {
                regs.insert(k.into(), v);
            }
            Ok(CpuState {
                pc: ur.rip,
                registers: regs,
            })
        }
        #[cfg(all(
            target_os = "linux",
            not(all(target_arch = "x86_64", any(target_env = "gnu", target_env = "musl")))
        ))]
        {
            let _ = thread_id;
            Err("Native ptrace register reading requires Linux x86_64 gnu/musl; use GdbRspClient on this architecture.".into())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = thread_id;
            Err("Native live register reading unsupported on this target.".into())
        }
    }

    /// Write live memory to the attached process (bounded to 1 MiB).
    pub fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > 1024 * 1024 {
            return Err("Live memory write exceeds 1 MiB bound.".into());
        }
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::message::mach_msg_type_number_t;
            use mach2::vm::mach_vm_write;
            use mach2::vm_types::{mach_vm_address_t, vm_offset_t};

            let cnt = mach_msg_type_number_t::try_from(bytes.len())
                .map_err(|_| "Live memory write length overflow.".to_owned())?;
            let kr = unsafe {
                mach_vm_write(
                    self.task_port,
                    address as mach_vm_address_t,
                    bytes.as_ptr() as vm_offset_t,
                    cnt,
                )
            };
            if kr != KERN_SUCCESS {
                return Err(format!(
                    "mach_vm_write at 0x{address:x} failed (kern_return={kr})"
                ));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            use core::ffi::c_long;
            use nix::sys::ptrace;

            let word_size = std::mem::size_of::<c_long>();
            let mut cursor = 0usize;
            while cursor < bytes.len() {
                let target_addr = address.wrapping_add(cursor as u64);
                let aligned = target_addr & !(word_size as u64 - 1);
                let skip = (target_addr - aligned) as usize;
                let existing =
                    ptrace::read(self.nix_pid, aligned as ptrace::AddressType).map_err(|e| {
                        format!("ptrace read before write at 0x{aligned:x} failed: {e}")
                    })?;
                let mut word_bytes = existing.to_ne_bytes();
                let take = (word_size - skip).min(bytes.len() - cursor);
                word_bytes[skip..skip + take].copy_from_slice(&bytes[cursor..cursor + take]);
                let new_word = c_long::from_ne_bytes(word_bytes);
                ptrace::write(self.nix_pid, aligned as ptrace::AddressType, new_word)
                    .map_err(|e| format!("ptrace write at 0x{aligned:x} failed: {e}"))?;
                cursor += take;
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = address;
            Err("Native live memory write unsupported on this target.".into())
        }
    }

    /// Enable Mach exception port for hardware single-step & software breakpoints (macOS).
    pub fn enable_exception_port(&mut self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            if self.exception_port.is_some() {
                return Ok(());
            }
            use mach2::exception_types::{
                EXC_MASK_BAD_ACCESS, EXC_MASK_BREAKPOINT, EXCEPTION_DEFAULT, exception_behavior_t,
            };
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::{mach_port_allocate, mach_port_destroy, mach_port_insert_right};
            use mach2::message::MACH_MSG_TYPE_MAKE_SEND;
            use mach2::port::{MACH_PORT_NULL, MACH_PORT_RIGHT_RECEIVE, mach_port_t};
            use mach2::task::task_set_exception_ports;
            use mach2::thread_status::THREAD_STATE_NONE;
            use mach2::traps::mach_task_self;

            let mut port: mach_port_t = MACH_PORT_NULL;
            let kr =
                unsafe { mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut port) };
            if kr != KERN_SUCCESS || port == MACH_PORT_NULL {
                return Err(format!("mach_port_allocate failed (kern_return={kr})"));
            }
            let ir = unsafe {
                mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND)
            };
            if ir != KERN_SUCCESS {
                unsafe { mach_port_destroy(mach_task_self(), port) };
                return Err(format!("mach_port_insert_right failed (kern_return={ir})"));
            }
            let sr = unsafe {
                task_set_exception_ports(
                    self.task_port,
                    EXC_MASK_BREAKPOINT | EXC_MASK_BAD_ACCESS,
                    port,
                    EXCEPTION_DEFAULT as exception_behavior_t,
                    THREAD_STATE_NONE,
                )
            };
            if sr != KERN_SUCCESS {
                unsafe { mach_port_destroy(mach_task_self(), port) };
                return Err(format!(
                    "task_set_exception_ports failed (kern_return={sr})"
                ));
            }
            self.exception_port = Some(port);
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    }

    /// Insert a native OS software breakpoint (`brk #0` on arm64, `0xCC` on x86-64) saving original bytes.
    pub fn set_software_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        if self.breakpoints.contains_key(&addr) {
            return Ok(());
        }
        let trap: &[u8] = if cfg!(target_arch = "aarch64") {
            &[0x00, 0x00, 0x20, 0xD4]
        } else {
            &[0xCC]
        };
        let orig = self.read_memory(addr, trap.len())?;
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::vm::mach_vm_protect;
            use mach2::vm_prot::{VM_PROT_COPY, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let kr_w = unsafe {
                mach_vm_protect(
                    self.task_port,
                    addr as mach_vm_address_t,
                    trap.len() as mach_vm_size_t,
                    0,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY,
                )
            };
            if kr_w != KERN_SUCCESS {
                return Err(format!(
                    "mach_vm_protect(RW) at 0x{addr:x} failed (kern_return={kr_w})"
                ));
            }
            self.write_memory(addr, trap)?;
            let _ = unsafe {
                mach_vm_protect(
                    self.task_port,
                    addr as mach_vm_address_t,
                    trap.len() as mach_vm_size_t,
                    0,
                    VM_PROT_READ | VM_PROT_EXECUTE,
                )
            };
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.write_memory(addr, trap)?;
        }
        self.breakpoints.insert(addr, orig);
        Ok(())
    }

    /// Restore original instruction bytes for a native software breakpoint at `addr`.
    pub fn remove_software_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        let Some(orig) = self.breakpoints.remove(&addr) else {
            return Err(format!("No active native breakpoint at 0x{addr:X}."));
        };
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::vm::mach_vm_protect;
            use mach2::vm_prot::{VM_PROT_COPY, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let kr_w = unsafe {
                mach_vm_protect(
                    self.task_port,
                    addr as mach_vm_address_t,
                    orig.len() as mach_vm_size_t,
                    0,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY,
                )
            };
            if kr_w != KERN_SUCCESS {
                self.breakpoints.insert(addr, orig);
                return Err(format!(
                    "mach_vm_protect(RW) at 0x{addr:x} failed (kern_return={kr_w})"
                ));
            }
            if let Err(err) = self.write_memory(addr, &orig) {
                self.breakpoints.insert(addr, orig);
                return Err(err);
            }
            let _ = unsafe {
                mach_vm_protect(
                    self.task_port,
                    addr as mach_vm_address_t,
                    orig.len() as mach_vm_size_t,
                    0,
                    VM_PROT_READ | VM_PROT_EXECUTE,
                )
            };
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.write_memory(addr, &orig)
        }
    }

    pub fn breakpoints(&self) -> Vec<u64> {
        self.breakpoints.keys().copied().collect()
    }

    /// Execute one hardware single-step on the attached OS process (`ptrace` on Linux, Mach debug state + exception port on macOS).
    pub fn single_step(&mut self) -> Result<CpuState, String> {
        #[cfg(target_os = "linux")]
        {
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            use nix::sys::wait::waitpid;

            ptrace::step(self.nix_pid, Option::<Signal>::None)
                .map_err(|e| format!("ptrace(PTRACE_SINGLESTEP) failed: {e}"))?;
            waitpid(self.nix_pid, None)
                .map_err(|e| format!("waitpid after single_step failed: {e}"))?;
            self.read_registers()
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use core::ffi::c_int;
            use mach2::exc::{__Reply__exception_raise_t, __Request__exception_raise_t};
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::{
                MACH_MSG_SUCCESS, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSGH_BITS, MACH_RCV_MSG,
                MACH_RCV_TIMEOUT, MACH_SEND_MSG, mach_msg, mach_msg_header_t,
                mach_msg_type_number_t,
            };
            use mach2::ndr::NDR_record;
            use mach2::port::MACH_PORT_NULL;
            use mach2::task::{task_resume, task_suspend, task_threads};
            use mach2::thread_act::{thread_get_state, thread_set_state};
            use mach2::thread_status::{ARM_DEBUG_STATE64, thread_state_t};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            #[repr(C)]
            #[derive(Copy, Clone)]
            struct ArmDebugState64 {
                bvr: [u64; 16],
                bcr: [u64; 16],
                wvr: [u64; 16],
                wcr: [u64; 16],
                mdscr_el1: u64,
            }

            self.enable_exception_port()?;
            let exc_port = self.exception_port.expect("exception port set");

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
            let primary = threads[0];

            let mut dbg = ArmDebugState64 {
                bvr: [0; 16],
                bcr: [0; 16],
                wvr: [0; 16],
                wcr: [0; 16],
                mdscr_el1: 0,
            };
            let mut dbg_cnt = (core::mem::size_of::<ArmDebugState64>()
                / core::mem::size_of::<c_int>())
                as mach_msg_type_number_t;
            let g_kr = unsafe {
                thread_get_state(
                    primary,
                    ARM_DEBUG_STATE64,
                    (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                    &mut dbg_cnt,
                )
            };
            if g_kr != KERN_SUCCESS {
                for &tp in threads {
                    unsafe { mach_port_deallocate(mach_task_self(), tp) };
                }
                unsafe {
                    mach_vm_deallocate(
                        mach_task_self(),
                        list as mach_vm_address_t,
                        (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                    );
                }
                return Err(format!(
                    "thread_get_state(ARM_DEBUG_STATE64) failed (kern_return={g_kr})"
                ));
            }
            dbg.mdscr_el1 |= 1;
            let s_kr = unsafe {
                thread_set_state(
                    primary,
                    ARM_DEBUG_STATE64,
                    (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                    dbg_cnt,
                )
            };
            if s_kr != KERN_SUCCESS {
                for &tp in threads {
                    unsafe { mach_port_deallocate(mach_task_self(), tp) };
                }
                unsafe {
                    mach_vm_deallocate(
                        mach_task_self(),
                        list as mach_vm_address_t,
                        (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                    );
                }
                return Err(format!(
                    "thread_set_state(ARM_DEBUG_STATE64) failed (kern_return={s_kr})"
                ));
            }

            let _ = unsafe { task_resume(self.task_port) };

            #[repr(C)]
            struct ExcBuf {
                req: __Request__exception_raise_t,
                trailer: [u8; 128],
            }
            let mut buf: ExcBuf = unsafe { core::mem::zeroed() };
            let mr = unsafe {
                mach_msg(
                    &mut buf.req.Head,
                    MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                    0,
                    core::mem::size_of::<ExcBuf>() as u32,
                    exc_port,
                    2_000,
                    MACH_PORT_NULL,
                )
            };
            let _ = unsafe { task_suspend(self.task_port) };
            dbg.mdscr_el1 &= !1;
            let _ = unsafe {
                thread_set_state(
                    primary,
                    ARM_DEBUG_STATE64,
                    (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                    dbg_cnt,
                )
            };

            if mr == MACH_MSG_SUCCESS {
                let mut reply = __Reply__exception_raise_t {
                    Head: mach_msg_header_t {
                        msgh_bits: MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                        msgh_size: core::mem::size_of::<__Reply__exception_raise_t>() as u32,
                        msgh_remote_port: buf.req.Head.msgh_remote_port,
                        msgh_local_port: MACH_PORT_NULL,
                        msgh_voucher_port: 0,
                        msgh_id: buf.req.Head.msgh_id + 100,
                    },
                    NDR: unsafe { NDR_record },
                    RetCode: KERN_SUCCESS,
                };
                let _ = unsafe {
                    mach_msg(
                        &mut reply.Head,
                        MACH_SEND_MSG,
                        core::mem::size_of::<__Reply__exception_raise_t>() as u32,
                        0,
                        MACH_PORT_NULL,
                        0,
                        MACH_PORT_NULL,
                    )
                };
            }

            for &tp in threads {
                unsafe { mach_port_deallocate(mach_task_self(), tp) };
            }
            unsafe {
                mach_vm_deallocate(
                    mach_task_self(),
                    list as mach_vm_address_t,
                    (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                );
            }
            if mr != MACH_MSG_SUCCESS {
                return Err(format!(
                    "Timed out waiting for single-step exception (mach_msg=0x{mr:x})"
                ));
            }
            self.read_registers()
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use mach2::exc::{__Reply__exception_raise_t, __Request__exception_raise_t};
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::{
                MACH_MSG_SUCCESS, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSGH_BITS, MACH_RCV_MSG,
                MACH_RCV_TIMEOUT, MACH_SEND_MSG, mach_msg, mach_msg_header_t,
                mach_msg_type_number_t,
            };
            use mach2::ndr::NDR_record;
            use mach2::port::MACH_PORT_NULL;
            use mach2::structs::x86_thread_state64_t;
            use mach2::task::{task_resume, task_suspend, task_threads};
            use mach2::thread_act::{thread_get_state, thread_set_state};
            use mach2::thread_status::{thread_state_t, x86_THREAD_STATE64};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            self.enable_exception_port()?;
            let exc_port = self.exception_port.expect("exception port set");

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
            let primary = threads[0];

            let mut st = x86_thread_state64_t::new();
            let mut st_cnt = x86_thread_state64_t::count();
            let g_kr = unsafe {
                thread_get_state(
                    primary,
                    x86_THREAD_STATE64,
                    (&mut st as *mut x86_thread_state64_t).cast::<u32>() as thread_state_t,
                    &mut st_cnt,
                )
            };
            if g_kr != KERN_SUCCESS {
                for &tp in threads {
                    unsafe { mach_port_deallocate(mach_task_self(), tp) };
                }
                unsafe {
                    mach_vm_deallocate(
                        mach_task_self(),
                        list as mach_vm_address_t,
                        (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                    );
                }
                return Err(format!(
                    "thread_get_state(x86_64) failed (kern_return={g_kr})"
                ));
            }
            st.__rflags |= 0x100;
            let _ = unsafe {
                thread_set_state(
                    primary,
                    x86_THREAD_STATE64,
                    (&mut st as *mut x86_thread_state64_t).cast::<u32>() as thread_state_t,
                    st_cnt,
                )
            };
            let _ = unsafe { task_resume(self.task_port) };
            #[repr(C)]
            struct ExcBuf {
                req: __Request__exception_raise_t,
                trailer: [u8; 128],
            }
            let mut buf: ExcBuf = unsafe { core::mem::zeroed() };
            let mr = unsafe {
                mach_msg(
                    &mut buf.req.Head,
                    MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                    0,
                    core::mem::size_of::<ExcBuf>() as u32,
                    exc_port,
                    2_000,
                    MACH_PORT_NULL,
                )
            };
            let _ = unsafe { task_suspend(self.task_port) };
            st.__rflags &= !0x100;
            let _ = unsafe {
                thread_set_state(
                    primary,
                    x86_THREAD_STATE64,
                    (&mut st as *mut x86_thread_state64_t).cast::<u32>() as thread_state_t,
                    st_cnt,
                )
            };
            if mr == MACH_MSG_SUCCESS {
                let mut reply = __Reply__exception_raise_t {
                    Head: mach_msg_header_t {
                        msgh_bits: MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                        msgh_size: core::mem::size_of::<__Reply__exception_raise_t>() as u32,
                        msgh_remote_port: buf.req.Head.msgh_remote_port,
                        msgh_local_port: MACH_PORT_NULL,
                        msgh_voucher_port: 0,
                        msgh_id: buf.req.Head.msgh_id + 100,
                    },
                    NDR: unsafe { NDR_record },
                    RetCode: KERN_SUCCESS,
                };
                let _ = unsafe {
                    mach_msg(
                        &mut reply.Head,
                        MACH_SEND_MSG,
                        core::mem::size_of::<__Reply__exception_raise_t>() as u32,
                        0,
                        MACH_PORT_NULL,
                        0,
                        MACH_PORT_NULL,
                    )
                };
            }
            for &tp in threads {
                unsafe { mach_port_deallocate(mach_task_self(), tp) };
            }
            unsafe {
                mach_vm_deallocate(
                    mach_task_self(),
                    list as mach_vm_address_t,
                    (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                );
            }
            if mr != MACH_MSG_SUCCESS {
                return Err(format!(
                    "Timed out waiting for single-step exception (mach_msg=0x{mr:x})"
                ));
            }
            self.read_registers()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err("Native single-step unsupported on this target.".into())
        }
    }

    /// Reconstruct call stack frames from the attached process using its live registers & stack memory.
    pub fn backtrace(&self, analysis: Option<&Analysis>) -> Result<Vec<StackFrame>, String> {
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

    fn detach_inner(&mut self) -> Result<(), String> {
        if self.detached {
            return Ok(());
        }
        let bp_addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in bp_addrs {
            let _ = self.remove_software_breakpoint(addr);
        }
        self.detached = true;

        #[cfg(target_os = "macos")]
        {
            use mach2::mach_port::{mach_port_deallocate, mach_port_destroy};
            use mach2::port::MACH_PORT_NULL;
            use mach2::traps::mach_task_self;
            if let Some(ep) = self.exception_port.take()
                && ep != MACH_PORT_NULL
            {
                unsafe {
                    mach_port_destroy(mach_task_self(), ep);
                }
            }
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
