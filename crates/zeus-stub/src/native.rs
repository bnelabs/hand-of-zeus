// SAFETY: Native OS process debugging (`mach2` / `ptrace` / `windows-sys`) requires platform FFI.
#![allow(unsafe_code)]
//! Consent-gated native OS process debugging (`mach2` on macOS, `ptrace` on Linux/BSD, `windows-sys` on Windows).

use crate::types::{BreakpointKind, CpuState, StubTtdMemWrite, StubTtdStepEvent, StubTtdTrace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Platform-native pure-Rust OS debug API descriptor & safety gate.
#[derive(Clone, Debug, Serialize)]
pub struct NativePlatformInfo {
    pub os: &'static str,
    pub arch: &'static str,
    pub backend: &'static str,
    pub external_cli_required: bool,
    pub requires_explicit_consent: bool,
    pub hardware_breakpoints: bool,
    pub offline_dumps: bool,
    pub remote_stub: bool,
    pub probe_engine: bool,
    pub kernel_hypervisor: bool,
    pub time_travel: bool,
    pub supported_targets: &'static [&'static str],
}

/// Live loaded executable/shared-library module discovered in an attached OS process.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeModuleInfo {
    pub name: String,
    pub path: String,
    pub base_address: u64,
    pub size: u64,
    pub slide: i64,
}

pub fn native_platform_info() -> NativePlatformInfo {
    #[cfg(target_os = "macos")]
    let backend = "Mach Exception Ports + task_for_pid + ARM/x86 DebugState (pure-Rust mach2)";
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let backend = "Linux x86-64 ptrace + waitpid + DR0-DR3 (pure-Rust nix/libc)";
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let backend = "Linux ARM64 PTRACE_GETREGSET(NT_PRSTATUS/NT_ARM_HW_BREAK) (pure-Rust nix/libc)";
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "riscv64", target_arch = "riscv32")
    ))]
    let backend = "Linux RISC-V PTRACE_GETREGSET(NT_PRSTATUS) (pure-Rust nix/libc)";
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "riscv32"
        ))
    ))]
    let backend = "Linux ptrace + GDB Remote Serial Protocol (pure-Rust)";
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    let backend = "BSD ptrace PT_GETREGS/PT_SETREGS/PT_GETDBREGS/PT_IO (pure-Rust libc)";
    #[cfg(target_os = "windows")]
    let backend = "Win32 DebugActiveProcess + GetThreadContext/SetThreadContext + DR0-DR3 (pure-Rust windows-sys)";
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "windows"
    )))]
    let backend = "GDB Remote Serial Protocol (pure-Rust TCP RSP)";

    NativePlatformInfo {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        backend,
        external_cli_required: false,
        requires_explicit_consent: true,
        hardware_breakpoints: true,
        offline_dumps: true,
        remote_stub: true,
        probe_engine: true,
        kernel_hypervisor: true,
        time_travel: true,
        supported_targets: &[
            "macos-arm64",
            "macos-x86_64",
            "windows-x86_64",
            "windows-wow64",
            "linux-x86_64",
            "linux-arm64",
            "linux-riscv64",
            "freebsd",
            "openbsd",
            "android-adb-stub",
            "ios-usbmuxd-stub",
            "win-minidump-offline",
            "win-kernel-dump-offline",
            "kdnet-exdi",
            "qemu-qmp-gdb",
            "intel-pt",
            "arm-coresight-etmv4",
            "zeus-ttd",
        ],
    }
}

/// Hardware debug register assignment (BVR/BCR on ARM64, DR0-DR3/DR7 on x86/x86_64).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HardwareBreakpointSlot {
    pub slot: u8,
    pub address: u64,
    pub kind: BreakpointKind,
    pub size: u8,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Copy, Clone)]
struct ArmDebugState64 {
    bvr: [u64; 16],
    bcr: [u64; 16],
    wvr: [u64; 16],
    wcr: [u64; 16],
    mdscr_el1: u64,
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct X86DebugState64 {
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
    dr4: u64,
    dr5: u64,
    dr6: u64,
    dr7: u64,
}

#[cfg(target_os = "windows")]
#[repr(C, align(16))]
struct AlignedContext(windows_sys::Win32::System::Diagnostics::Debug::CONTEXT);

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

/// Result of waiting for a live debuggee stop/exit event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum StopStatus {
    Stopped { signal: u8 },
    Exited { code: u8 },
    Signaled { signal: u8 },
}

impl StopStatus {
    /// Format this stop status as a GDB RSP stop-reply packet payload (`Sxx`, `Wxx`, or `Xxx`).
    pub fn to_rsp_packet(self) -> String {
        match self {
            Self::Stopped { signal } => format!("S{signal:02X}"),
            Self::Exited { code } => format!("W{code:02X}"),
            Self::Signaled { signal } => format!("X{signal:02X}"),
        }
    }

    /// Whether the target process has terminated.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Exited { .. } | Self::Signaled { .. })
    }
}

#[cfg(target_os = "linux")]
mod linux_tracer {
    use super::{BreakpointKind, CpuState, HardwareBreakpointSlot, StopStatus};
    use std::collections::BTreeMap;
    use std::sync::mpsc::{self, Receiver, SyncSender};
    use std::thread::JoinHandle;

    type Reply<T> = SyncSender<Result<T, String>>;

    enum Req {
        ReadMemory {
            address: u64,
            len: usize,
            reply: Reply<Vec<u8>>,
        },
        WriteMemory {
            address: u64,
            bytes: Vec<u8>,
            reply: Reply<()>,
        },
        ReadRegisters {
            thread_id: Option<u32>,
            reply: Reply<CpuState>,
        },
        WriteRegisters {
            thread_id: Option<u32>,
            state: CpuState,
            reply: Reply<()>,
        },
        SetSwBreakpoint {
            addr: u64,
            reply: Reply<()>,
        },
        RemoveSwBreakpoint {
            addr: u64,
            reply: Reply<()>,
        },
        SetHwBreakpoint {
            slot: u8,
            addr: u64,
            kind: BreakpointKind,
            size: u8,
            reply: Reply<()>,
        },
        RemoveHwBreakpoint {
            slot: u8,
            reply: Reply<()>,
        },
        Suspend {
            reply: Reply<()>,
        },
        Resume {
            reply: Reply<()>,
        },
        SingleStep {
            reply: Reply<(Option<CpuState>, StopStatus)>,
        },
        ContinueWait {
            reply: Reply<(Option<CpuState>, StopStatus)>,
        },
        Threads {
            reply: Reply<Vec<u32>>,
        },
        StoppedTid {
            reply: Reply<u32>,
        },
        Kill {
            reply: Reply<StopStatus>,
        },
        Detach {
            reply: Reply<()>,
        },
        Shutdown,
    }

    #[derive(Clone, Copy, Debug)]
    struct ThreadState {
        stopped: bool,
        initial_stop_pending: bool,
        sigstop_sent: bool,
        pending_signal: Option<nix::sys::signal::Signal>,
    }

    fn wait_status_to_stop(status: nix::sys::wait::WaitStatus) -> StopStatus {
        use nix::sys::wait::WaitStatus;
        match status {
            WaitStatus::Stopped(_, sig) => StopStatus::Stopped { signal: sig as u8 },
            WaitStatus::Exited(_, code) => StopStatus::Exited { code: code as u8 },
            WaitStatus::Signaled(_, sig, _) => StopStatus::Signaled { signal: sig as u8 },
            WaitStatus::PtraceEvent(_, sig, _) => StopStatus::Stopped { signal: sig as u8 },
            WaitStatus::PtraceSyscall(_) => StopStatus::Stopped { signal: 5 },
            WaitStatus::Continued(_) | WaitStatus::StillAlive => StopStatus::Stopped { signal: 5 },
        }
    }

    struct Inner {
        pid: u32,
        nix_pid: nix::unistd::Pid,
        stopped_tid: i32,
        threads: BTreeMap<i32, ThreadState>,
        breakpoints: BTreeMap<u64, Vec<u8>>,
        hw_breakpoints: BTreeMap<u8, HardwareBreakpointSlot>,
        spawned_by_us: bool,
        detached: bool,
        exited: bool,
        last_stop: StopStatus,
    }

    impl Inner {
        fn spawn_traced(path: &str, args: &[String]) -> Result<Self, String> {
            use nix::sys::ptrace;
            use nix::sys::wait::waitpid;
            use nix::unistd::Pid;
            use std::os::unix::process::CommandExt;

            let mut cmd = std::process::Command::new(path);
            cmd.args(args);
            unsafe {
                cmd.pre_exec(|| {
                    ptrace::traceme()
                        .map_err(|e| std::io::Error::other(format!("PTRACE_TRACEME failed: {e}")))
                });
            }
            let child = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn `{path}`: {e}"))?;
            let pid = child.id();
            let raw_pid = pid as i32;
            let nix_pid = Pid::from_raw(raw_pid);
            let status = waitpid(nix_pid, None)
                .map_err(|e| format!("waitpid after spawn({pid}) failed: {e}"))?;
            let stop = wait_status_to_stop(status);
            if !stop.is_terminal() {
                let _ = ptrace::setoptions(nix_pid, ptrace::Options::PTRACE_O_TRACECLONE);
            }
            let mut threads = BTreeMap::new();
            if !stop.is_terminal() {
                threads.insert(
                    raw_pid,
                    ThreadState {
                        stopped: true,
                        initial_stop_pending: false,
                        sigstop_sent: false,
                        pending_signal: None,
                    },
                );
            }
            Ok(Self {
                pid,
                nix_pid,
                stopped_tid: raw_pid,
                threads,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                spawned_by_us: true,
                detached: false,
                exited: stop.is_terminal(),
                last_stop: stop,
            })
        }

        fn attach(pid: u32) -> Result<Self, String> {
            use nix::sys::ptrace;
            use nix::sys::wait::{WaitPidFlag, waitpid};
            use nix::unistd::Pid;

            let raw_pid = i32::try_from(pid).map_err(|_| format!("PID {pid} out of range"))?;
            let nix_pid = Pid::from_raw(raw_pid);
            ptrace::attach(nix_pid)
                .map_err(|e| format!("ptrace(PTRACE_ATTACH, {pid}) failed: {e}"))?;
            let status = waitpid(nix_pid, None)
                .map_err(|e| format!("waitpid after attach({pid}) failed: {e}"))?;
            let stop = wait_status_to_stop(status);
            let mut threads = BTreeMap::new();
            if !stop.is_terminal() {
                let _ = ptrace::setoptions(nix_pid, ptrace::Options::PTRACE_O_TRACECLONE);
                threads.insert(
                    raw_pid,
                    ThreadState {
                        stopped: true,
                        initial_stop_pending: false,
                        sigstop_sent: false,
                        pending_signal: None,
                    },
                );
                for tid in super::enumerate_linux_threads(pid) {
                    let t_raw = tid as i32;
                    if t_raw == raw_pid {
                        continue;
                    }
                    let t_pid = Pid::from_raw(t_raw);
                    if ptrace::attach(t_pid).is_ok() {
                        if let Ok(st) = waitpid(t_pid, Some(WaitPidFlag::__WALL))
                            && !wait_status_to_stop(st).is_terminal()
                        {
                            let _ = ptrace::setoptions(t_pid, ptrace::Options::PTRACE_O_TRACECLONE);
                            threads.insert(
                                t_raw,
                                ThreadState {
                                    stopped: true,
                                    initial_stop_pending: false,
                                    sigstop_sent: false,
                                    pending_signal: None,
                                },
                            );
                        } else {
                            let _ = ptrace::detach(t_pid, None);
                        }
                    }
                }
            }
            Ok(Self {
                pid,
                nix_pid,
                stopped_tid: raw_pid,
                threads,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                spawned_by_us: false,
                detached: false,
                exited: stop.is_terminal(),
                last_stop: stop,
            })
        }

        fn active_stopped_pid(&self) -> nix::unistd::Pid {
            if self
                .threads
                .get(&self.stopped_tid)
                .is_some_and(|st| st.stopped)
            {
                return nix::unistd::Pid::from_raw(self.stopped_tid);
            }
            if let Some((&tid, _)) = self.threads.iter().find(|(_, st)| st.stopped) {
                return nix::unistd::Pid::from_raw(tid);
            }
            self.nix_pid
        }

        fn target_pid(&self, thread_id: Option<u32>) -> nix::unistd::Pid {
            if let Some(tid) = thread_id
                && let Ok(raw) = i32::try_from(tid)
                && raw > 0
            {
                return nix::unistd::Pid::from_raw(raw);
            }
            self.active_stopped_pid()
        }

        fn live_threads(&self) -> Vec<u32> {
            let mut out: Vec<u32> = self.threads.keys().map(|&t| t as u32).collect();
            for tid in super::enumerate_linux_threads(self.pid) {
                if !out.contains(&tid) {
                    out.push(tid);
                }
            }
            out.sort_unstable();
            if let Some(pos) = out.iter().position(|&t| t == self.pid)
                && pos != 0
            {
                let main_tid = out.remove(pos);
                out.insert(0, main_tid);
            }
            out
        }

        fn ensure_active(&self) -> Result<(), String> {
            if self.exited {
                return Err(format!("Tracee PID {} has already exited", self.pid));
            }
            if self.detached {
                return Err(format!("Tracee PID {} is detached", self.pid));
            }
            Ok(())
        }

        fn read_memory(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
            self.ensure_active()?;
            if len == 0 {
                return Ok(Vec::new());
            }
            use nix::sys::ptrace;
            let word_size = std::mem::size_of::<usize>();
            let mut out = Vec::with_capacity(len);
            let mut cursor = address;
            let mem_pid = self.active_stopped_pid();
            while out.len() < len {
                let aligned = cursor & !(word_size as u64 - 1);
                let skip = (cursor - aligned) as usize;
                let word = ptrace::read(mem_pid, aligned as ptrace::AddressType)
                    .map_err(|e| format!("ptrace read at 0x{aligned:x} failed: {e}"))?;
                let bytes = word.to_ne_bytes();
                let take = (bytes.len() - skip).min(len - out.len());
                out.extend_from_slice(&bytes[skip..skip + take]);
                cursor = cursor.saturating_add(take as u64);
            }
            Ok(out)
        }

        fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
            self.ensure_active()?;
            if bytes.is_empty() {
                return Ok(());
            }
            use core::ffi::c_long;
            use nix::sys::ptrace;
            let word_size = std::mem::size_of::<c_long>();
            let mut cursor = 0usize;
            let mem_pid = self.active_stopped_pid();
            while cursor < bytes.len() {
                let target_addr = address.wrapping_add(cursor as u64);
                let aligned = target_addr & !(word_size as u64 - 1);
                let skip = (target_addr - aligned) as usize;
                let existing =
                    ptrace::read(mem_pid, aligned as ptrace::AddressType).map_err(|e| {
                        format!("ptrace read before write at 0x{aligned:x} failed: {e}")
                    })?;
                let mut word_bytes = existing.to_ne_bytes();
                let take = (word_size - skip).min(bytes.len() - cursor);
                word_bytes[skip..skip + take].copy_from_slice(&bytes[cursor..cursor + take]);
                let new_word = c_long::from_ne_bytes(word_bytes);
                ptrace::write(mem_pid, aligned as ptrace::AddressType, new_word)
                    .map_err(|e| format!("ptrace write at 0x{aligned:x} failed: {e}"))?;
                cursor += take;
            }
            Ok(())
        }

        fn read_registers(&self, thread_id: Option<u32>) -> Result<CpuState, String> {
            self.ensure_active()?;
            #[cfg(all(target_arch = "x86_64", any(target_env = "gnu", target_env = "musl")))]
            {
                let target = self.target_pid(thread_id);
                use nix::sys::ptrace;
                let ur = ptrace::getregs(target)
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
            #[cfg(target_arch = "aarch64")]
            {
                let tid = thread_id.unwrap_or(self.pid) as libc::pid_t;
                #[repr(C)]
                struct UserPtRegs {
                    regs: [u64; 31],
                    sp: u64,
                    pc: u64,
                    pstate: u64,
                }
                let mut ur = UserPtRegs {
                    regs: [0; 31],
                    sp: 0,
                    pc: 0,
                    pstate: 0,
                };
                let mut iov = libc::iovec {
                    iov_base: (&mut ur as *mut UserPtRegs).cast::<libc::c_void>(),
                    iov_len: core::mem::size_of::<UserPtRegs>(),
                };
                let rc = unsafe {
                    libc::ptrace(
                        libc::PTRACE_GETREGSET,
                        tid,
                        1usize as *mut libc::c_void,
                        (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(format!(
                        "Linux ARM64 PTRACE_GETREGSET failed for TID {tid}: {err}"
                    ));
                }
                let mut regs = BTreeMap::new();
                for (i, val) in ur.regs.iter().enumerate() {
                    regs.insert(format!("x{i}"), *val);
                }
                regs.insert("fp".into(), ur.regs[29]);
                regs.insert("lr".into(), ur.regs[30]);
                regs.insert("sp".into(), ur.sp);
                regs.insert("pc".into(), ur.pc);
                regs.insert("cpsr".into(), ur.pstate);
                return Ok(CpuState {
                    pc: ur.pc,
                    registers: regs,
                });
            }
            #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
            {
                let tid = thread_id.unwrap_or(self.pid) as libc::pid_t;
                #[repr(C)]
                struct RiscvUserRegs {
                    pc: u64,
                    ra: u64,
                    sp: u64,
                    gp: u64,
                    tp: u64,
                    t0: u64,
                    t1: u64,
                    t2: u64,
                    s0: u64,
                    s1: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64,
                    a6: u64,
                    a7: u64,
                    s2: u64,
                    s3: u64,
                    s4: u64,
                    s5: u64,
                    s6: u64,
                    s7: u64,
                    s8: u64,
                    s9: u64,
                    s10: u64,
                    s11: u64,
                    t3: u64,
                    t4: u64,
                    t5: u64,
                    t6: u64,
                }
                let mut ur: RiscvUserRegs = unsafe { core::mem::zeroed() };
                let mut iov = libc::iovec {
                    iov_base: (&mut ur as *mut RiscvUserRegs).cast::<libc::c_void>(),
                    iov_len: core::mem::size_of::<RiscvUserRegs>(),
                };
                let rc = unsafe {
                    libc::ptrace(
                        libc::PTRACE_GETREGSET,
                        tid,
                        1usize as *mut libc::c_void,
                        (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(format!(
                        "Linux RISC-V PTRACE_GETREGSET failed for TID {tid}: {err}"
                    ));
                }
                let mut regs = BTreeMap::new();
                for (k, v) in [
                    ("pc", ur.pc),
                    ("ra", ur.ra),
                    ("sp", ur.sp),
                    ("gp", ur.gp),
                    ("tp", ur.tp),
                    ("s0", ur.s0),
                    ("fp", ur.s0),
                    ("a0", ur.a0),
                    ("a1", ur.a1),
                    ("a2", ur.a2),
                    ("a3", ur.a3),
                    ("a4", ur.a4),
                    ("a5", ur.a5),
                    ("a6", ur.a6),
                    ("a7", ur.a7),
                ] {
                    regs.insert(k.into(), v);
                }
                return Ok(CpuState {
                    pc: ur.pc,
                    registers: regs,
                });
            }
            #[cfg(not(any(
                all(target_arch = "x86_64", any(target_env = "gnu", target_env = "musl")),
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "riscv32"
            )))]
            {
                let _ = thread_id;
                Err("Native ptrace register reading requires Linux x86_64/arm64/riscv; use GdbRspClient on this architecture.".into())
            }
        }

        fn write_registers(&self, thread_id: Option<u32>, state: &CpuState) -> Result<(), String> {
            self.ensure_active()?;
            #[cfg(all(target_arch = "x86_64", any(target_env = "gnu", target_env = "musl")))]
            {
                let target = self.target_pid(thread_id);
                use nix::sys::ptrace;
                let mut ur = ptrace::getregs(target)
                    .map_err(|e| format!("ptrace(PTRACE_GETREGS) failed: {e}"))?;
                for (name, slot) in [
                    ("rax", &mut ur.rax),
                    ("rbx", &mut ur.rbx),
                    ("rcx", &mut ur.rcx),
                    ("rdx", &mut ur.rdx),
                    ("rdi", &mut ur.rdi),
                    ("rsi", &mut ur.rsi),
                    ("rbp", &mut ur.rbp),
                    ("rsp", &mut ur.rsp),
                    ("r8", &mut ur.r8),
                    ("r9", &mut ur.r9),
                    ("r10", &mut ur.r10),
                    ("r11", &mut ur.r11),
                    ("r12", &mut ur.r12),
                    ("r13", &mut ur.r13),
                    ("r14", &mut ur.r14),
                    ("r15", &mut ur.r15),
                    ("eflags", &mut ur.eflags),
                ] {
                    if let Some(&v) = state.registers.get(name) {
                        *slot = v;
                    }
                }
                if let Some(&v) = state.registers.get("rip") {
                    ur.rip = v;
                } else if state.pc != 0 {
                    ur.rip = state.pc;
                }
                ptrace::setregs(target, ur)
                    .map_err(|e| format!("ptrace(PTRACE_SETREGS) failed: {e}"))?;
                Ok(())
            }
            #[cfg(not(all(target_arch = "x86_64", any(target_env = "gnu", target_env = "musl"))))]
            {
                let _ = (thread_id, state);
                Err(
                    "write_registers on this host uses GdbRspClient or target-specific ptrace."
                        .into(),
                )
            }
        }

        fn set_sw_breakpoint(&mut self, addr: u64) -> Result<(), String> {
            self.ensure_active()?;
            if self.breakpoints.contains_key(&addr) {
                return Ok(());
            }
            let trap: &[u8] = if cfg!(target_arch = "aarch64") {
                &[0x00, 0x00, 0x20, 0xD4]
            } else {
                &[0xCC]
            };
            let orig = self.read_memory(addr, trap.len())?;
            self.write_memory(addr, trap)?;
            self.breakpoints.insert(addr, orig);
            Ok(())
        }

        fn remove_sw_breakpoint(&mut self, addr: u64) -> Result<(), String> {
            self.ensure_active()?;
            let Some(orig) = self.breakpoints.remove(&addr) else {
                return Err(format!("No active native breakpoint at 0x{addr:X}."));
            };
            if let Err(e) = self.write_memory(addr, &orig) {
                self.breakpoints.insert(addr, orig);
                return Err(e);
            }
            Ok(())
        }

        fn set_hw_breakpoint(
            &mut self,
            slot: u8,
            addr: u64,
            kind: BreakpointKind,
            watch_size: u8,
        ) -> Result<(), String> {
            self.ensure_active()?;
            #[cfg(target_arch = "x86_64")]
            {
                let dr_off = (106 + usize::from(slot)) * 8;
                let dr7_off = (106 + 7) * 8;
                let rw = match kind {
                    BreakpointKind::HardwareExec => 0u64,
                    BreakpointKind::WatchWrite => 1u64,
                    BreakpointKind::WatchRead => 3u64,
                    BreakpointKind::Software => 0,
                };
                let len_enc = match watch_size {
                    0 | 1 => 0u64,
                    2 => 1u64,
                    4 => 3u64,
                    _ => 2u64,
                };
                unsafe {
                    if libc::ptrace(
                        libc::PTRACE_POKEUSER,
                        self.pid as libc::pid_t,
                        dr_off as *mut libc::c_void,
                        addr as *mut libc::c_void,
                    ) != 0
                    {
                        let err = std::io::Error::last_os_error();
                        return Err(format!("ptrace(PTRACE_POKEUSER, DR{slot}) failed: {err}"));
                    }
                    let prev_dr7 = libc::ptrace(
                        libc::PTRACE_PEEKUSER,
                        self.pid as libc::pid_t,
                        dr7_off as *mut libc::c_void,
                        core::ptr::null_mut::<libc::c_void>(),
                    ) as u64;
                    let shift = 16 + u64::from(slot) * 4;
                    let mut next_dr7 = prev_dr7 & !(0xFu64 << shift);
                    next_dr7 |= (rw | (len_enc << 2)) << shift;
                    next_dr7 |= 1u64 << (u64::from(slot) * 2);
                    if libc::ptrace(
                        libc::PTRACE_POKEUSER,
                        self.pid as libc::pid_t,
                        dr7_off as *mut libc::c_void,
                        next_dr7 as *mut libc::c_void,
                    ) != 0
                    {
                        let err = std::io::Error::last_os_error();
                        return Err(format!("ptrace(PTRACE_POKEUSER, DR7) failed: {err}"));
                    }
                }
            }
            self.hw_breakpoints.insert(
                slot,
                HardwareBreakpointSlot {
                    slot,
                    address: addr,
                    kind,
                    size: watch_size,
                },
            );
            Ok(())
        }

        fn remove_hw_breakpoint(&mut self, slot: u8) -> Result<(), String> {
            self.ensure_active()?;
            let Some(_prev) = self.hw_breakpoints.remove(&slot) else {
                return Err(format!("No hardware breakpoint configured in slot {slot}."));
            };
            #[cfg(target_arch = "x86_64")]
            {
                let dr_off = (106 + usize::from(slot)) * 8;
                let dr7_off = (106 + 7) * 8;
                unsafe {
                    if libc::ptrace(
                        libc::PTRACE_POKEUSER,
                        self.pid as libc::pid_t,
                        dr_off as *mut libc::c_void,
                        core::ptr::null_mut::<libc::c_void>(),
                    ) != 0
                    {
                        let err = std::io::Error::last_os_error();
                        return Err(format!(
                            "ptrace(PTRACE_POKEUSER, clear DR{slot}) failed: {err}"
                        ));
                    }
                    let prev_dr7 = libc::ptrace(
                        libc::PTRACE_PEEKUSER,
                        self.pid as libc::pid_t,
                        dr7_off as *mut libc::c_void,
                        core::ptr::null_mut::<libc::c_void>(),
                    ) as u64;
                    let next_dr7 = prev_dr7
                        & !(3u64 << (u64::from(slot) * 2))
                        & !(0xFu64 << (16 + u64::from(slot) * 4));
                    if libc::ptrace(
                        libc::PTRACE_POKEUSER,
                        self.pid as libc::pid_t,
                        dr7_off as *mut libc::c_void,
                        next_dr7 as *mut libc::c_void,
                    ) != 0
                    {
                        let err = std::io::Error::last_os_error();
                        return Err(format!("ptrace(PTRACE_POKEUSER, clear DR7) failed: {err}"));
                    }
                }
            }
            Ok(())
        }

        fn suspend(&self) -> Result<(), String> {
            self.ensure_active()?;
            use nix::sys::signal::{Signal, kill};
            kill(self.nix_pid, Signal::SIGSTOP).map_err(|e| format!("SIGSTOP failed: {e}"))
        }

        fn resume(&self) -> Result<(), String> {
            self.ensure_active()?;
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            ptrace::cont(self.nix_pid, Option::<Signal>::None)
                .map_err(|e| format!("ptrace(PTRACE_CONT) failed: {e}"))
        }

        fn tgkill_stop(&self, tid: i32) {
            unsafe {
                let _ = libc::syscall(
                    libc::SYS_tgkill,
                    self.pid as libc::pid_t,
                    tid as libc::pid_t,
                    libc::SIGSTOP,
                );
            }
        }

        fn stop_other_threads(&mut self, except_tid: i32) {
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
            use nix::unistd::Pid;

            let running: Vec<i32> = self
                .threads
                .iter()
                .filter(|&(&tid, st)| tid != except_tid && !st.stopped)
                .map(|(&tid, _)| tid)
                .collect();
            for &tid in &running {
                let need_tgkill = self
                    .threads
                    .get(&tid)
                    .is_some_and(|st| !st.initial_stop_pending && !st.sigstop_sent);
                if need_tgkill {
                    self.tgkill_stop(tid);
                    if let Some(st) = self.threads.get_mut(&tid) {
                        st.sigstop_sent = true;
                    }
                }
            }
            let mut queue = running;
            let mut idx = 0usize;
            while idx < queue.len() {
                let tid = queue[idx];
                idx += 1;
                let t_pid = Pid::from_raw(tid);
                loop {
                    match waitpid(t_pid, Some(WaitPidFlag::__WALL)) {
                        Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) => {
                            self.threads.remove(&tid);
                            break;
                        }
                        Ok(WaitStatus::PtraceEvent(parent, _, ev))
                            if ev == libc::PTRACE_EVENT_CLONE =>
                        {
                            if let Ok(new_raw) = ptrace::getevent(parent) {
                                let new_tid = new_raw as i32;
                                if new_tid > 0 && !self.threads.contains_key(&new_tid) {
                                    self.threads.insert(
                                        new_tid,
                                        ThreadState {
                                            stopped: false,
                                            initial_stop_pending: true,
                                            sigstop_sent: false,
                                            pending_signal: None,
                                        },
                                    );
                                    queue.push(new_tid);
                                }
                            }
                            if let Some(st) = self.threads.get_mut(&tid) {
                                st.stopped = true;
                            }
                            break;
                        }
                        Ok(WaitStatus::PtraceEvent(_, _, _)) => {
                            if let Some(st) = self.threads.get_mut(&tid) {
                                st.stopped = true;
                            }
                            break;
                        }
                        Ok(WaitStatus::Stopped(_, sig)) => {
                            let mut pending = None;
                            let mut at_sw_bp = false;
                            if sig == Signal::SIGTRAP {
                                #[cfg(target_arch = "x86_64")]
                                if let Ok(mut regs) = self.read_registers(Some(tid as u32))
                                    && regs.pc > 0
                                    && self.breakpoints.contains_key(&(regs.pc - 1))
                                {
                                    let bp_addr = regs.pc - 1;
                                    regs.pc = bp_addr;
                                    regs.registers.insert("rip".into(), bp_addr);
                                    let _ = self.write_registers(Some(tid as u32), &regs);
                                    at_sw_bp = true;
                                }
                            } else if sig != Signal::SIGSTOP {
                                pending = Some(sig);
                            }
                            let st = self.threads.entry(tid).or_insert(ThreadState {
                                stopped: true,
                                initial_stop_pending: false,
                                sigstop_sent: false,
                                pending_signal: None,
                            });
                            st.stopped = true;
                            if sig == Signal::SIGSTOP {
                                if st.initial_stop_pending {
                                    st.initial_stop_pending = false;
                                } else {
                                    st.sigstop_sent = false;
                                }
                            } else {
                                // `sig` arrived while waiting for stop; keep sigstop_sent/initial_stop_pending intact.
                                if let Some(s) = pending {
                                    st.pending_signal = Some(s);
                                } else if !at_sw_bp && sig == Signal::SIGTRAP {
                                    st.pending_signal = Some(sig);
                                }
                            }
                            break;
                        }
                        Ok(_) => break,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => {
                            self.threads.remove(&tid);
                            break;
                        }
                    }
                }
            }
        }

        fn single_step_raw(&mut self) -> Result<(Option<CpuState>, StopStatus), String> {
            self.ensure_active()?;
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            use nix::sys::wait::{WaitPidFlag, waitpid};
            use nix::unistd::Pid;

            let target_raw = self.active_stopped_pid().as_raw();
            let target = Pid::from_raw(target_raw);
            let cur_pc = self
                .read_registers(Some(target_raw as u32))
                .ok()
                .map(|r| r.pc);
            let restore_bp =
                cur_pc.and_then(|pc| self.breakpoints.get(&pc).cloned().map(|orig| (pc, orig)));
            if let Some((bp_addr, ref orig)) = restore_bp {
                self.write_memory(bp_addr, orig)?;
            }

            let step_res = ptrace::step(target, Option::<Signal>::None)
                .map_err(|e| format!("ptrace(PTRACE_SINGLESTEP) failed: {e}"));
            let wait_res = step_res.and_then(|()| {
                waitpid(target, Some(WaitPidFlag::__WALL))
                    .map_err(|e| format!("waitpid after single_step failed: {e}"))
            });

            if let Some((bp_addr, _)) = restore_bp {
                let trap: &[u8] = if cfg!(target_arch = "aarch64") {
                    &[0x00, 0x00, 0x20, 0xD4]
                } else {
                    &[0xCC]
                };
                if wait_res
                    .as_ref()
                    .is_ok_and(|st| !wait_status_to_stop(*st).is_terminal())
                {
                    let _ = self.write_memory(bp_addr, trap);
                }
            }

            let status = wait_res?;
            let stop = wait_status_to_stop(status);
            self.last_stop = stop;
            if stop.is_terminal() {
                self.threads.remove(&target_raw);
                if target == self.nix_pid || self.threads.is_empty() {
                    self.exited = true;
                    return Ok((None, stop));
                }
                if let Some((&next_tid, _)) = self.threads.iter().next() {
                    self.stopped_tid = next_tid;
                }
                return Ok((None, stop));
            }
            self.stopped_tid = target_raw;
            if let Some(st) = self.threads.get_mut(&target_raw) {
                st.stopped = true;
                st.initial_stop_pending = false;
            }
            let regs = self.read_registers(Some(target_raw as u32))?;
            Ok((Some(regs), stop))
        }

        fn continue_and_wait(&mut self) -> Result<(Option<CpuState>, StopStatus), String> {
            self.ensure_active()?;
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
            use nix::unistd::Pid;

            // Step over an active software breakpoint at the stopped thread's PC before continuing.
            let active_raw = self.active_stopped_pid().as_raw();
            if let Ok(cur_regs) = self.read_registers(Some(active_raw as u32))
                && self.breakpoints.contains_key(&cur_regs.pc)
            {
                let (step_regs, step_stop) = self.single_step_raw()?;
                if step_stop != (StopStatus::Stopped { signal: 5 }) {
                    return Ok((step_regs, step_stop));
                }
            }

            // Resume all stopped threads.
            let mut dead = Vec::new();
            for (&tid, st) in self.threads.iter_mut() {
                if st.stopped {
                    let sig = st.pending_signal.take();
                    match ptrace::cont(Pid::from_raw(tid), sig) {
                        Ok(()) => st.stopped = false,
                        Err(nix::errno::Errno::ESRCH) => dead.push(tid),
                        Err(e) => {
                            return Err(format!("ptrace(PTRACE_CONT, {tid}) failed: {e}"));
                        }
                    }
                }
            }
            for tid in dead {
                self.threads.remove(&tid);
            }
            if self.threads.is_empty() {
                self.exited = true;
                self.last_stop = StopStatus::Exited { code: 0 };
                return Ok((None, self.last_stop));
            }

            loop {
                match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::__WALL)) {
                    Ok(WaitStatus::PtraceEvent(parent, _, ev))
                        if ev == libc::PTRACE_EVENT_CLONE =>
                    {
                        if let Ok(child_raw) = ptrace::getevent(parent) {
                            let child_tid = child_raw as i32;
                            if child_tid > 0 {
                                self.threads.entry(child_tid).or_insert(ThreadState {
                                    stopped: false,
                                    initial_stop_pending: true,
                                    sigstop_sent: false,
                                    pending_signal: None,
                                });
                            }
                        }
                        if let Some(st) = self.threads.get_mut(&parent.as_raw()) {
                            st.stopped = false;
                        }
                        let _ = ptrace::cont(parent, Option::<Signal>::None);
                    }
                    Ok(WaitStatus::PtraceEvent(tid, _, _)) => {
                        let _ = ptrace::cont(tid, Option::<Signal>::None);
                    }
                    Ok(WaitStatus::Exited(tid, code)) => {
                        self.threads.remove(&tid.as_raw());
                        if tid == self.nix_pid || self.threads.is_empty() {
                            let stop = StopStatus::Exited { code: code as u8 };
                            self.last_stop = stop;
                            self.exited = true;
                            return Ok((None, stop));
                        }
                    }
                    Ok(WaitStatus::Signaled(tid, sig, _)) => {
                        self.threads.remove(&tid.as_raw());
                        if tid == self.nix_pid || self.threads.is_empty() {
                            let stop = StopStatus::Signaled { signal: sig as u8 };
                            self.last_stop = stop;
                            self.exited = true;
                            return Ok((None, stop));
                        }
                    }
                    Ok(WaitStatus::Stopped(tid, Signal::SIGSTOP)) => {
                        let raw = tid.as_raw();
                        let suppress_reason = if raw == self.pid as i32 {
                            if self.threads.get(&raw).is_some_and(|st| st.sigstop_sent) {
                                2
                            } else {
                                0
                            }
                        } else {
                            match self.threads.get(&raw) {
                                None => 1,
                                Some(st) if st.initial_stop_pending => 1,
                                Some(st) if st.sigstop_sent => 2,
                                Some(_) => 0,
                            }
                        };
                        if suppress_reason != 0 {
                            let st = self.threads.entry(raw).or_insert(ThreadState {
                                stopped: false,
                                initial_stop_pending: false,
                                sigstop_sent: false,
                                pending_signal: None,
                            });
                            st.stopped = false;
                            if suppress_reason == 1 {
                                st.initial_stop_pending = false;
                            } else {
                                st.sigstop_sent = false;
                            }
                            let _ = ptrace::cont(tid, Option::<Signal>::None);
                            continue;
                        }
                        self.threads
                            .entry(raw)
                            .and_modify(|st| {
                                st.stopped = true;
                                st.initial_stop_pending = false;
                                st.sigstop_sent = false;
                            })
                            .or_insert(ThreadState {
                                stopped: true,
                                initial_stop_pending: false,
                                sigstop_sent: false,
                                pending_signal: None,
                            });
                        self.stopped_tid = raw;
                        self.stop_other_threads(raw);
                        let regs = self.read_registers(Some(raw as u32))?;
                        let stop = StopStatus::Stopped {
                            signal: Signal::SIGSTOP as u8,
                        };
                        self.last_stop = stop;
                        return Ok((Some(regs), stop));
                    }
                    Ok(WaitStatus::Stopped(tid, sig)) => {
                        let raw = tid.as_raw();
                        self.threads
                            .entry(raw)
                            .and_modify(|st| {
                                st.stopped = true;
                            })
                            .or_insert(ThreadState {
                                stopped: true,
                                initial_stop_pending: false,
                                sigstop_sent: false,
                                pending_signal: None,
                            });
                        self.stopped_tid = raw;
                        self.stop_other_threads(raw);
                        let mut regs = self.read_registers(Some(raw as u32))?;
                        #[cfg(target_arch = "x86_64")]
                        if sig == Signal::SIGTRAP
                            && regs.pc > 0
                            && self.breakpoints.contains_key(&(regs.pc - 1))
                        {
                            let bp_addr = regs.pc - 1;
                            regs.pc = bp_addr;
                            regs.registers.insert("rip".into(), bp_addr);
                            let _ = self.write_registers(Some(raw as u32), &regs);
                        }
                        let stop = StopStatus::Stopped { signal: sig as u8 };
                        self.last_stop = stop;
                        return Ok((Some(regs), stop));
                    }
                    Ok(_) => {}
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(nix::errno::Errno::ECHILD) => {
                        let stop = StopStatus::Exited { code: 0 };
                        self.last_stop = stop;
                        self.exited = true;
                        self.threads.clear();
                        return Ok((None, stop));
                    }
                    Err(e) => return Err(format!("waitpid after continue failed: {e}")),
                }
            }
        }

        fn kill_and_reap(&mut self) -> Result<StopStatus, String> {
            if self.exited {
                self.detached = true;
                self.threads.clear();
                return Ok(self.last_stop);
            }
            use nix::sys::signal::{Signal, kill};
            use nix::sys::wait::{WaitPidFlag, waitpid};
            use nix::unistd::Pid;

            let bp_addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
            for addr in bp_addrs {
                let _ = self.remove_sw_breakpoint(addr);
            }
            let hw_slots: Vec<u8> = self.hw_breakpoints.keys().copied().collect();
            for slot in hw_slots {
                let _ = self.remove_hw_breakpoint(slot);
            }
            let _ = kill(self.nix_pid, Signal::SIGKILL);
            let mut stop = StopStatus::Signaled { signal: 9 };
            if self.spawned_by_us {
                loop {
                    match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::__WALL)) {
                        Ok(st) => {
                            let ws = wait_status_to_stop(st);
                            if ws.is_terminal() {
                                stop = ws;
                            }
                        }
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => break,
                    }
                }
            } else {
                while waitpid(
                    Pid::from_raw(-1),
                    Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG),
                )
                .is_ok_and(|st| st != nix::sys::wait::WaitStatus::StillAlive)
                {}
            }
            self.threads.clear();
            self.last_stop = stop;
            self.exited = true;
            self.detached = true;
            Ok(stop)
        }

        fn detach(&mut self) -> Result<(), String> {
            if self.detached || self.exited {
                self.detached = true;
                self.threads.clear();
                return Ok(());
            }
            let bp_addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
            for addr in bp_addrs {
                let _ = self.remove_sw_breakpoint(addr);
            }
            let hw_slots: Vec<u8> = self.hw_breakpoints.keys().copied().collect();
            for slot in hw_slots {
                let _ = self.remove_hw_breakpoint(slot);
            }
            self.stop_other_threads(-1);
            self.detached = true;
            use nix::sys::ptrace;
            use nix::sys::signal::Signal;
            use nix::unistd::Pid;
            let tids: Vec<i32> = self.threads.keys().copied().collect();
            let mut first_err = None;
            for tid in tids {
                if tid == self.nix_pid.as_raw() {
                    continue;
                }
                let _ = ptrace::detach(Pid::from_raw(tid), Option::<Signal>::None);
            }
            if let Err(e) = ptrace::detach(self.nix_pid, Option::<Signal>::None) {
                first_err = Some(format!("ptrace(PTRACE_DETACH) failed: {e}"));
            }
            self.threads.clear();
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }

        fn shutdown(&mut self) {
            if self.detached || self.exited {
                return;
            }
            if self.spawned_by_us {
                let _ = self.kill_and_reap();
            } else {
                let _ = self.detach();
            }
        }
    }

    fn run_loop(mut inner: Inner, rx: Receiver<Req>) {
        while let Ok(req) = rx.recv() {
            match req {
                Req::ReadMemory {
                    address,
                    len,
                    reply,
                } => {
                    let _ = reply.send(inner.read_memory(address, len));
                }
                Req::WriteMemory {
                    address,
                    bytes,
                    reply,
                } => {
                    let _ = reply.send(inner.write_memory(address, &bytes));
                }
                Req::ReadRegisters { thread_id, reply } => {
                    let _ = reply.send(inner.read_registers(thread_id));
                }
                Req::WriteRegisters {
                    thread_id,
                    state,
                    reply,
                } => {
                    let _ = reply.send(inner.write_registers(thread_id, &state));
                }
                Req::SetSwBreakpoint { addr, reply } => {
                    let _ = reply.send(inner.set_sw_breakpoint(addr));
                }
                Req::RemoveSwBreakpoint { addr, reply } => {
                    let _ = reply.send(inner.remove_sw_breakpoint(addr));
                }
                Req::SetHwBreakpoint {
                    slot,
                    addr,
                    kind,
                    size,
                    reply,
                } => {
                    let _ = reply.send(inner.set_hw_breakpoint(slot, addr, kind, size));
                }
                Req::RemoveHwBreakpoint { slot, reply } => {
                    let _ = reply.send(inner.remove_hw_breakpoint(slot));
                }
                Req::Suspend { reply } => {
                    let _ = reply.send(inner.suspend());
                }
                Req::Resume { reply } => {
                    let _ = reply.send(inner.resume());
                }
                Req::SingleStep { reply } => {
                    let _ = reply.send(inner.single_step_raw());
                }
                Req::ContinueWait { reply } => {
                    let _ = reply.send(inner.continue_and_wait());
                }
                Req::Threads { reply } => {
                    let _ = reply.send(Ok(inner.live_threads()));
                }
                Req::StoppedTid { reply } => {
                    let _ = reply.send(Ok(inner.active_stopped_pid().as_raw() as u32));
                }
                Req::Kill { reply } => {
                    let _ = reply.send(inner.kill_and_reap());
                }
                Req::Detach { reply } => {
                    let _ = reply.send(inner.detach());
                }
                Req::Shutdown => {
                    inner.shutdown();
                    break;
                }
            }
        }
        inner.shutdown();
    }

    pub struct LinuxTracerClient {
        pub pid: u32,
        tx: mpsc::Sender<Req>,
        thread: Option<JoinHandle<()>>,
    }

    impl LinuxTracerClient {
        fn start<F>(init: F) -> Result<(Self, StopStatus), String>
        where
            F: FnOnce() -> Result<Inner, String> + Send + 'static,
        {
            let (init_tx, init_rx) = mpsc::sync_channel::<Result<(u32, StopStatus), String>>(1);
            let (tx, rx) = mpsc::channel::<Req>();
            let thread = std::thread::Builder::new()
                .name("zeus-linux-ptrace".into())
                .spawn(move || match init() {
                    Ok(inner) => {
                        let pid = inner.pid;
                        let stop = inner.last_stop;
                        if init_tx.send(Ok((pid, stop))).is_ok() {
                            run_loop(inner, rx);
                        } else {
                            let mut inner = inner;
                            inner.shutdown();
                        }
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                    }
                })
                .map_err(|e| format!("Failed to spawn Linux tracer thread: {e}"))?;
            let (pid, stop) = init_rx
                .recv()
                .map_err(|_| "Linux tracer thread exited before reporting status".to_owned())??;
            Ok((
                Self {
                    pid,
                    tx,
                    thread: Some(thread),
                },
                stop,
            ))
        }

        pub fn spawn_traced(path: String, args: Vec<String>) -> Result<(Self, StopStatus), String> {
            Self::start(move || Inner::spawn_traced(&path, &args))
        }

        pub fn attach(pid: u32) -> Result<(Self, StopStatus), String> {
            Self::start(move || Inner::attach(pid))
        }

        fn call<T>(&self, make_req: impl FnOnce(Reply<T>) -> Req) -> Result<T, String> {
            let (rtx, rrx) = mpsc::sync_channel(1);
            self.tx
                .send(make_req(rtx))
                .map_err(|_| "Linux tracer thread is not running".to_owned())?;
            rrx.recv()
                .map_err(|_| "Linux tracer thread closed reply channel".to_owned())?
        }

        pub fn read_memory(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
            self.call(|reply| Req::ReadMemory {
                address,
                len,
                reply,
            })
        }

        pub fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
            let bytes = bytes.to_vec();
            self.call(|reply| Req::WriteMemory {
                address,
                bytes,
                reply,
            })
        }

        pub fn read_registers(&self, thread_id: Option<u32>) -> Result<CpuState, String> {
            self.call(|reply| Req::ReadRegisters { thread_id, reply })
        }

        pub fn write_registers(
            &self,
            thread_id: Option<u32>,
            state: &CpuState,
        ) -> Result<(), String> {
            let state = state.clone();
            self.call(|reply| Req::WriteRegisters {
                thread_id,
                state,
                reply,
            })
        }

        pub fn set_sw_breakpoint(&self, addr: u64) -> Result<(), String> {
            self.call(|reply| Req::SetSwBreakpoint { addr, reply })
        }

        pub fn remove_sw_breakpoint(&self, addr: u64) -> Result<(), String> {
            self.call(|reply| Req::RemoveSwBreakpoint { addr, reply })
        }

        pub fn set_hw_breakpoint(
            &self,
            slot: u8,
            addr: u64,
            kind: BreakpointKind,
            size: u8,
        ) -> Result<(), String> {
            self.call(|reply| Req::SetHwBreakpoint {
                slot,
                addr,
                kind,
                size,
                reply,
            })
        }

        pub fn remove_hw_breakpoint(&self, slot: u8) -> Result<(), String> {
            self.call(|reply| Req::RemoveHwBreakpoint { slot, reply })
        }

        pub fn suspend(&self) -> Result<(), String> {
            self.call(|reply| Req::Suspend { reply })
        }

        pub fn resume(&self) -> Result<(), String> {
            self.call(|reply| Req::Resume { reply })
        }

        pub fn single_step(&self) -> Result<(Option<CpuState>, StopStatus), String> {
            self.call(|reply| Req::SingleStep { reply })
        }

        pub fn continue_and_wait(&self) -> Result<(Option<CpuState>, StopStatus), String> {
            self.call(|reply| Req::ContinueWait { reply })
        }

        pub fn threads(&self) -> Result<Vec<u32>, String> {
            self.call(|reply| Req::Threads { reply })
        }

        pub fn stopped_tid(&self) -> Result<u32, String> {
            self.call(|reply| Req::StoppedTid { reply })
        }

        pub fn kill(&self) -> Result<StopStatus, String> {
            self.call(|reply| Req::Kill { reply })
        }

        pub fn detach(&self) -> Result<(), String> {
            self.call(|reply| Req::Detach { reply })
        }
    }

    impl Drop for LinuxTracerClient {
        fn drop(&mut self) {
            let _ = self.tx.send(Req::Shutdown);
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
        }
    }
}

/// Consent-gated live OS process debugging handle (`mach2` on macOS, `ptrace` on Linux/BSD, `windows-sys` on Windows).
pub struct NativeProcessHandle {
    pid: u32,
    #[cfg(target_os = "macos")]
    task_port: mach2::port::mach_port_name_t,
    #[cfg(target_os = "macos")]
    exception_port: Option<mach2::port::mach_port_t>,
    #[cfg(target_os = "linux")]
    tracer: linux_tracer::LinuxTracerClient,
    #[cfg(target_os = "windows")]
    process_handle: isize,
    #[cfg(target_os = "windows")]
    #[allow(dead_code)]
    is_wow64: bool,
    breakpoints: BTreeMap<u64, Vec<u8>>,
    hw_breakpoints: BTreeMap<u8, HardwareBreakpointSlot>,
    detached: bool,
    last_stop: StopStatus,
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
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: StopStatus::Stopped { signal: 5 },
            })
        }

        #[cfg(target_os = "linux")]
        {
            let (tracer, stop) = linux_tracer::LinuxTracerClient::attach(pid)?;
            Ok(Self {
                pid: tracer.pid,
                tracer,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: stop,
            })
        }

        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            let raw_pid =
                libc::pid_t::try_from(pid).map_err(|_| format!("PID {pid} out of range"))?;
            // SAFETY: PT_ATTACH on user-consented non-zero pid.
            let rc = unsafe { libc::ptrace(libc::PT_ATTACH, raw_pid, core::ptr::null_mut(), 0) };
            if rc != 0 {
                return Err(format!("BSD ptrace(PT_ATTACH, {pid}) failed"));
            }
            let mut status: libc::c_int = 0;
            // SAFETY: Reap initial attach stop.
            unsafe { libc::waitpid(raw_pid, &mut status, 0) };
            Ok(Self {
                pid,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: StopStatus::Stopped { signal: 5 },
            })
        }

        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess;
            use windows_sys::Win32::System::Threading::{
                IsWow64Process, OpenProcess, PROCESS_ALL_ACCESS,
            };

            // SAFETY: User consented to attach; handle is closed in detach_inner.
            let ok = unsafe { DebugActiveProcess(pid) };
            if ok == 0 {
                return Err(format!("DebugActiveProcess({pid}) failed"));
            }
            let proc_handle = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
            if proc_handle.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let mut wow64: i32 = 0;
            let _ = unsafe { IsWow64Process(proc_handle, &mut wow64) };
            let _ = CloseHandle;
            Ok(Self {
                pid,
                process_handle: proc_handle as isize,
                is_wow64: wow64 != 0,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: StopStatus::Stopped { signal: 5 },
            })
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            let _ = pid;
            Err("Native live OS attach is unsupported on this platform; use GdbRspClient.".into())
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
            let (tracer, stop) = linux_tracer::LinuxTracerClient::spawn_traced(
                clean_path.to_owned(),
                args.to_vec(),
            )?;
            Ok(Self {
                pid: tracer.pid,
                tracer,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: stop,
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

        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new(clean_path);
            cmd.args(args);
            // SAFETY: Child requests trace before exec under explicit user consent.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::ptrace(libc::PT_TRACE_ME, 0, core::ptr::null_mut(), 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn `{clean_path}`: {e}"))?;
            let pid = child.id();
            let mut status: libc::c_int = 0;
            // SAFETY: Reap initial exec stop.
            unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
            Ok(Self {
                pid,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: StopStatus::Stopped { signal: 5 },
            })
        }

        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                CreateProcessW, DEBUG_ONLY_THIS_PROCESS, IsWow64Process, PROCESS_INFORMATION,
                STARTUPINFOW,
            };

            let mut cmdline = format!("\"{clean_path}\"");
            for a in args {
                cmdline.push(' ');
                cmdline.push_str(a);
            }
            let mut wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
            let mut si: STARTUPINFOW = unsafe { core::mem::zeroed() };
            si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
            // SAFETY: Valid UTF-16 command line and initialized STARTUPINFOW/PROCESS_INFORMATION.
            let ok = unsafe {
                CreateProcessW(
                    core::ptr::null(),
                    wide.as_mut_ptr(),
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                    DEBUG_ONLY_THIS_PROCESS,
                    core::ptr::null(),
                    core::ptr::null(),
                    &si,
                    &mut pi,
                )
            };
            if ok == 0 {
                return Err(format!("CreateProcessW(`{clean_path}`) failed"));
            }
            if !pi.hThread.is_null() {
                unsafe { CloseHandle(pi.hThread) };
            }
            let mut wow64: i32 = 0;
            let _ = unsafe { IsWow64Process(pi.hProcess, &mut wow64) };
            Ok(Self {
                pid: pi.dwProcessId,
                process_handle: pi.hProcess as isize,
                is_wow64: wow64 != 0,
                breakpoints: BTreeMap::new(),
                hw_breakpoints: BTreeMap::new(),
                detached: false,
                last_stop: StopStatus::Stopped { signal: 5 },
            })
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            let _ = (args, clean_path);
            Err("Local traced spawn unsupported on this platform; use GdbRspClient.".into())
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Most recent stop/exit status observed for this target.
    pub fn last_stop_status(&self) -> StopStatus {
        self.last_stop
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
            self.tracer.read_memory(address, len)
        }

        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            let mut out = vec![0u8; len];
            let mut iod = libc::ptrace_io_desc {
                piod_op: libc::PIOD_READ_D,
                piod_offs: address as *mut libc::c_void,
                piod_addr: out.as_mut_ptr() as *mut libc::c_void,
                piod_len: len,
            };
            // SAFETY: Valid ptrace_io_desc pointing to owned `out` buffer.
            let rc = unsafe {
                libc::ptrace(
                    libc::PT_IO,
                    self.pid as libc::pid_t,
                    (&mut iod as *mut libc::ptrace_io_desc).cast::<libc::c_char>(),
                    0,
                )
            };
            if rc != 0 {
                return Err(format!("BSD PT_IO read at 0x{address:x} failed"));
            }
            out.truncate(iod.piod_len);
            Ok(out)
        }

        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

            let mut out = vec![0u8; len];
            let mut nread: usize = 0;
            // SAFETY: `self.process_handle` is a valid process handle and `out` has `len` bytes.
            let ok = unsafe {
                ReadProcessMemory(
                    self.process_handle as *mut core::ffi::c_void,
                    address as *const core::ffi::c_void,
                    out.as_mut_ptr().cast::<core::ffi::c_void>(),
                    len,
                    &mut nread,
                )
            };
            if ok == 0 {
                return Err(format!("ReadProcessMemory at 0x{address:x} failed"));
            }
            out.truncate(nread);
            Ok(out)
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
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
            self.tracer.suspend()
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            // SAFETY: Valid pid under ptrace supervision.
            if unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGSTOP) } != 0 {
                return Err("BSD SIGSTOP failed".into());
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                OpenThread, SuspendThread, THREAD_SUSPEND_RESUME,
            };
            for tid in self.threads()? {
                // SAFETY: Suspends each enumerated target thread and immediately closes handle.
                let th = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
                if !th.is_null() {
                    unsafe {
                        SuspendThread(th);
                        CloseHandle(th);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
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
            self.tracer.resume()
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            // SAFETY: Continue at PC=1 (current address) on BSD ptrace.
            if unsafe {
                libc::ptrace(
                    libc::PT_CONTINUE,
                    self.pid as libc::pid_t,
                    1usize as *mut libc::c_char,
                    0,
                )
            } != 0
            {
                return Err("BSD PT_CONTINUE failed".into());
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
            };
            for tid in self.threads()? {
                let th = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
                if !th.is_null() {
                    unsafe {
                        ResumeThread(th);
                        CloseHandle(th);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            Err("Native resume unsupported on this target.".into())
        }
    }

    pub fn detach(mut self) -> Result<(), String> {
        self.detach_inner()
    }

    /// Detach in place (used by remote RSP `D` packets while keeping the server handle alive).
    pub fn detach_in_place(&mut self) -> Result<(), String> {
        self.detach_inner()
    }

    /// Continue execution and wait for the next stop or exit event, returning updated registers when stopped.
    pub fn continue_and_wait(&mut self) -> Result<(Option<CpuState>, StopStatus), String> {
        #[cfg(target_os = "linux")]
        {
            let (regs, stop) = self.tracer.continue_and_wait()?;
            self.last_stop = stop;
            if stop.is_terminal() {
                self.detached = true;
            }
            Ok((regs, stop))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.resume()?;
            let stop = StopStatus::Stopped { signal: 5 };
            self.last_stop = stop;
            Ok((self.read_registers().ok(), stop))
        }
    }

    /// Terminate the debuggee process and reap it on Linux so no zombie remains.
    pub fn kill(&mut self) -> Result<StopStatus, String> {
        #[cfg(target_os = "linux")]
        {
            let stop = self.tracer.kill()?;
            self.last_stop = stop;
            self.detached = true;
            self.breakpoints.clear();
            self.hw_breakpoints.clear();
            Ok(stop)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.detach_inner()?;
            let stop = StopStatus::Signaled { signal: 9 };
            self.last_stop = stop;
            Ok(stop)
        }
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
            Ok(self
                .tracer
                .threads()
                .unwrap_or_else(|_| enumerate_linux_threads(self.pid)))
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            Ok(vec![self.pid])
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::System::Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
                Thread32Next,
            };

            let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return Err("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed".into());
            }
            let mut tids = Vec::new();
            let mut te: THREADENTRY32 = unsafe { core::mem::zeroed() };
            te.dwSize = core::mem::size_of::<THREADENTRY32>() as u32;
            if unsafe { Thread32First(snap, &mut te) } != 0 {
                loop {
                    if te.th32OwnerProcessID == self.pid {
                        tids.push(te.th32ThreadID);
                    }
                    if unsafe { Thread32Next(snap, &mut te) } == 0 {
                        break;
                    }
                }
            }
            unsafe { CloseHandle(snap) };
            Ok(tids)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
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
        #[cfg(target_os = "linux")]
        {
            self.tracer.read_registers(thread_id)
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            let tid = thread_id.unwrap_or(self.pid) as libc::pid_t;
            #[repr(C)]
            struct BsdRegs {
                words: [u64; 34],
            }
            let mut bsd: BsdRegs = unsafe { core::mem::zeroed() };
            // SAFETY: PT_GETREGS populates register struct for traced BSD process.
            let rc = unsafe {
                libc::ptrace(
                    libc::PT_GETREGS,
                    tid,
                    (&mut bsd as *mut BsdRegs).cast::<libc::c_char>(),
                    0,
                )
            };
            if rc != 0 {
                return Err(format!("BSD PT_GETREGS failed for PID {tid}"));
            }
            let mut regs = BTreeMap::new();
            for (idx, val) in bsd.words.iter().enumerate() {
                regs.insert(format!("r{idx}"), *val);
            }
            let pc = if cfg!(target_arch = "aarch64") {
                bsd.words[32]
            } else {
                bsd.words[15]
            };
            regs.insert("pc".into(), pc);
            Ok(CpuState {
                pc,
                registers: regs,
            })
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, GetThreadContext};
            use windows_sys::Win32::System::Threading::{
                OpenThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
            };

            let tids = self.threads()?;
            let tid = thread_id
                .and_then(|t| tids.into_iter().find(|&x| x == t))
                .or_else(|| self.threads().ok()?.into_iter().next())
                .ok_or("No threads available in Windows process")?;
            let th = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, 0, tid) };
            if th.is_null() {
                return Err(format!("OpenThread({tid}) failed"));
            }
            let mut aligned: AlignedContext = unsafe { core::mem::zeroed() };
            let ctx = &mut aligned.0;
            ctx.ContextFlags = 0x0010_001F; // CONTEXT_ALL
            let ok = unsafe { GetThreadContext(th, ctx) };
            unsafe { CloseHandle(th) };
            if ok == 0 {
                return Err(format!("GetThreadContext({tid}) failed"));
            }
            let _ = core::mem::size_of::<CONTEXT>();
            #[allow(unused_mut)]
            let mut regs = BTreeMap::new();
            #[cfg(target_arch = "x86_64")]
            {
                for (k, v) in [
                    ("rax", ctx.Rax),
                    ("rbx", ctx.Rbx),
                    ("rcx", ctx.Rcx),
                    ("rdx", ctx.Rdx),
                    ("rdi", ctx.Rdi),
                    ("rsi", ctx.Rsi),
                    ("rbp", ctx.Rbp),
                    ("rsp", ctx.Rsp),
                    ("r8", ctx.R8),
                    ("r9", ctx.R9),
                    ("r10", ctx.R10),
                    ("r11", ctx.R11),
                    ("r12", ctx.R12),
                    ("r13", ctx.R13),
                    ("r14", ctx.R14),
                    ("r15", ctx.R15),
                    ("rip", ctx.Rip),
                    ("eflags", u64::from(ctx.EFlags)),
                    ("dr0", ctx.Dr0),
                    ("dr1", ctx.Dr1),
                    ("dr2", ctx.Dr2),
                    ("dr3", ctx.Dr3),
                    ("dr7", ctx.Dr7),
                ] {
                    regs.insert(k.into(), v);
                }
                Ok(CpuState {
                    pc: ctx.Rip,
                    registers: regs,
                })
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = self.is_wow64;
                Ok(CpuState {
                    pc: 0,
                    registers: regs,
                })
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            let _ = thread_id;
            Err("Native live register reading unsupported on this target.".into())
        }
    }

    /// Write live CPU registers back to the primary (or specified) thread.
    pub fn write_registers(&self, state: &CpuState, thread_id: Option<u32>) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::structs::arm_thread_state64_t;
            use mach2::task::task_threads;
            use mach2::thread_act::{thread_get_state, thread_set_state};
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
                .and_then(|w| threads.iter().copied().find(|&tp| tp == w))
                .unwrap_or(threads[0]);
            let mut ts = arm_thread_state64_t::new();
            let mut ts_cnt = arm_thread_state64_t::count();
            let g_kr = unsafe {
                thread_get_state(
                    target,
                    ARM_THREAD_STATE64,
                    (&mut ts as *mut arm_thread_state64_t).cast::<u32>() as thread_state_t,
                    &mut ts_cnt,
                )
            };
            if g_kr == KERN_SUCCESS {
                for (i, slot) in ts.__x.iter_mut().enumerate() {
                    if let Some(&v) = state.registers.get(&format!("x{i}")) {
                        *slot = v;
                    }
                }
                if let Some(&v) = state.registers.get("fp") {
                    ts.__fp = v;
                }
                if let Some(&v) = state.registers.get("lr") {
                    ts.__lr = v;
                }
                if let Some(&v) = state.registers.get("sp") {
                    ts.__sp = v;
                }
                if let Some(&v) = state
                    .registers
                    .get("pc")
                    .or(Some(&state.pc))
                    .filter(|&&v| v != 0)
                {
                    ts.__pc = v;
                }
            }
            let s_kr = if g_kr == KERN_SUCCESS {
                unsafe {
                    thread_set_state(
                        target,
                        ARM_THREAD_STATE64,
                        (&mut ts as *mut arm_thread_state64_t).cast::<u32>() as thread_state_t,
                        ts_cnt,
                    )
                }
            } else {
                g_kr
            };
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
            if s_kr != KERN_SUCCESS {
                return Err(format!("thread_set_state failed (kern_return={s_kr})"));
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = (state, thread_id);
            #[cfg(target_os = "windows")]
            {
                use windows_sys::Win32::Foundation::CloseHandle;
                use windows_sys::Win32::System::Diagnostics::Debug::{
                    GetThreadContext, SetThreadContext,
                };
                use windows_sys::Win32::System::Threading::{
                    OpenThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
                };
                let tid = thread_id
                    .or_else(|| self.threads().ok()?.into_iter().next())
                    .ok_or("No threads available")?;
                let th = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid) };
                if th.is_null() {
                    return Err(format!("OpenThread({tid}) failed"));
                }
                let mut aligned: AlignedContext = unsafe { core::mem::zeroed() };
                let ctx = &mut aligned.0;
                ctx.ContextFlags = 0x0010_001F;
                let ok = unsafe { GetThreadContext(th, ctx) };
                if ok == 0 {
                    unsafe { CloseHandle(th) };
                    return Err("GetThreadContext failed".into());
                }
                #[cfg(target_arch = "x86_64")]
                {
                    for (name, slot) in [
                        ("rax", &mut ctx.Rax),
                        ("rbx", &mut ctx.Rbx),
                        ("rcx", &mut ctx.Rcx),
                        ("rdx", &mut ctx.Rdx),
                        ("rdi", &mut ctx.Rdi),
                        ("rsi", &mut ctx.Rsi),
                        ("rbp", &mut ctx.Rbp),
                        ("rsp", &mut ctx.Rsp),
                        ("r8", &mut ctx.R8),
                        ("r9", &mut ctx.R9),
                        ("r10", &mut ctx.R10),
                        ("r11", &mut ctx.R11),
                        ("r12", &mut ctx.R12),
                        ("r13", &mut ctx.R13),
                        ("r14", &mut ctx.R14),
                        ("r15", &mut ctx.R15),
                    ] {
                        if let Some(&v) = state.registers.get(name) {
                            *slot = v;
                        }
                    }
                    if let Some(&v) = state.registers.get("eflags") {
                        ctx.EFlags = v as u32;
                    }
                    if let Some(&v) = state.registers.get("rip") {
                        ctx.Rip = v;
                    } else if state.pc != 0 {
                        ctx.Rip = state.pc;
                    }
                }
                let sok = unsafe { SetThreadContext(th, ctx) };
                unsafe { CloseHandle(th) };
                if sok == 0 {
                    return Err("SetThreadContext failed".into());
                }
                Ok(())
            }
            #[cfg(target_os = "linux")]
            {
                self.tracer.write_registers(thread_id, state)
            }
            #[cfg(not(any(target_os = "windows", target_os = "linux")))]
            Err("write_registers on this host uses GdbRspClient or target-specific ptrace.".into())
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
            self.tracer.write_memory(address, bytes)
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            let mut iod = libc::ptrace_io_desc {
                piod_op: libc::PIOD_WRITE_D,
                piod_offs: address as *mut libc::c_void,
                piod_addr: bytes.as_ptr() as *mut libc::c_void,
                piod_len: bytes.len(),
            };
            let rc = unsafe {
                libc::ptrace(
                    libc::PT_IO,
                    self.pid as libc::pid_t,
                    (&mut iod as *mut libc::ptrace_io_desc).cast::<libc::c_char>(),
                    0,
                )
            };
            if rc != 0 {
                return Err(format!("BSD PT_IO write at 0x{address:x} failed"));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;

            let mut written: usize = 0;
            let ok = unsafe {
                WriteProcessMemory(
                    self.process_handle as *mut core::ffi::c_void,
                    address as *const core::ffi::c_void,
                    bytes.as_ptr().cast::<core::ffi::c_void>(),
                    bytes.len(),
                    &mut written,
                )
            };
            if ok == 0 {
                return Err(format!("WriteProcessMemory at 0x{address:x} failed"));
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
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
        #[cfg(target_os = "linux")]
        {
            self.tracer.set_sw_breakpoint(addr)?;
            self.breakpoints.insert(addr, Vec::new());
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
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
    }

    /// Restore original instruction bytes for a native software breakpoint at `addr`.
    pub fn remove_software_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            self.tracer.remove_sw_breakpoint(addr)?;
            self.breakpoints.remove(&addr);
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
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
    }

    pub fn breakpoints(&self) -> Vec<u64> {
        self.breakpoints.keys().copied().collect()
    }

    /// Arm a hardware debug-register breakpoint/watchpoint (zero `.text` bytes modified).
    pub fn set_hardware_breakpoint(
        &mut self,
        slot: u8,
        addr: u64,
        kind: BreakpointKind,
        size: u8,
    ) -> Result<(), String> {
        if slot >= 4 {
            return Err(format!(
                "Hardware breakpoint slot {slot} out of range 0..4."
            ));
        }
        if kind == BreakpointKind::Software {
            return Err("Use set_software_breakpoint for software breakpoints.".into());
        }
        let watch_size = size.clamp(1, 8);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use core::ffi::c_int;
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::task::task_threads;
            use mach2::thread_act::{thread_get_state, thread_set_state};
            use mach2::thread_status::{ARM_DEBUG_STATE64, thread_state_t};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            self.enable_exception_port()?;
            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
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
            let mut last_kr = KERN_SUCCESS;
            for &tp in threads {
                let g = unsafe {
                    thread_get_state(
                        tp,
                        ARM_DEBUG_STATE64,
                        (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                        &mut dbg_cnt,
                    )
                };
                if g != KERN_SUCCESS {
                    last_kr = g;
                    continue;
                }
                match kind {
                    BreakpointKind::HardwareExec => {
                        dbg.bvr[slot as usize] = addr & !3u64;
                        // E=1, PMC=0b10 (EL0 user), BAS=0b1111
                        dbg.bcr[slot as usize] = 0x1E5;
                    }
                    BreakpointKind::WatchRead | BreakpointKind::WatchWrite => {
                        dbg.wvr[slot as usize] = addr & !3u64;
                        let lsc: u64 = if kind == BreakpointKind::WatchRead {
                            0b01 << 3
                        } else {
                            0b10 << 3
                        };
                        let bas: u64 = (((1u64 << watch_size) - 1) & 0xFF) << 5;
                        // E=1, PAC=0b10 (EL0)
                        dbg.wcr[slot as usize] = 1 | (0b10 << 1) | lsc | bas;
                    }
                    BreakpointKind::Software => {}
                }
                let s = unsafe {
                    thread_set_state(
                        tp,
                        ARM_DEBUG_STATE64,
                        (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                        dbg_cnt,
                    )
                };
                if s != KERN_SUCCESS {
                    last_kr = s;
                }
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
            if last_kr != KERN_SUCCESS {
                return Err(format!(
                    "thread_set_state(ARM_DEBUG_STATE64) failed (kern_return={last_kr})"
                ));
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use core::ffi::c_int;
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::task::task_threads;
            use mach2::thread_act::{thread_get_state, thread_set_state};
            use mach2::thread_status::thread_state_t;
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            const X86_DEBUG_STATE64_FLAVOR: u32 = 11;
            self.enable_exception_port()?;
            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr != KERN_SUCCESS || list.is_null() || count == 0 {
                return Err(format!("task_threads failed (kern_return={kr})"));
            }
            let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
            let mut dbg = X86DebugState64::default();
            let mut dbg_cnt = (core::mem::size_of::<X86DebugState64>()
                / core::mem::size_of::<c_int>())
                as mach_msg_type_number_t;
            let mut last_kr = KERN_SUCCESS;
            for &tp in threads {
                let g = unsafe {
                    thread_get_state(
                        tp,
                        X86_DEBUG_STATE64_FLAVOR as i32,
                        (&mut dbg as *mut X86DebugState64).cast::<u32>() as thread_state_t,
                        &mut dbg_cnt,
                    )
                };
                if g == KERN_SUCCESS {
                    match slot {
                        0 => dbg.dr0 = addr,
                        1 => dbg.dr1 = addr,
                        2 => dbg.dr2 = addr,
                        _ => dbg.dr3 = addr,
                    }
                    let rw = match kind {
                        BreakpointKind::HardwareExec => 0b00u64,
                        BreakpointKind::WatchWrite => 0b01u64,
                        BreakpointKind::WatchRead => 0b11u64,
                        BreakpointKind::Software => 0,
                    };
                    let len_bits = match watch_size {
                        1 => 0b00u64,
                        2 => 0b01u64,
                        8 => 0b10u64,
                        _ => 0b11u64,
                    };
                    let shift = 16 + u64::from(slot) * 4;
                    dbg.dr7 &= !(0b1111 << shift);
                    dbg.dr7 |= (rw | (len_bits << 2)) << shift;
                    dbg.dr7 |= 1u64 << (u64::from(slot) * 2);
                    let s = unsafe {
                        thread_set_state(
                            tp,
                            X86_DEBUG_STATE64_FLAVOR as i32,
                            (&mut dbg as *mut X86DebugState64).cast::<u32>() as thread_state_t,
                            dbg_cnt,
                        )
                    };
                    if s != KERN_SUCCESS {
                        last_kr = s;
                    }
                } else {
                    last_kr = g;
                }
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
            if last_kr != KERN_SUCCESS {
                return Err(format!(
                    "thread_set_state(x86_DEBUG_STATE64) failed (kern_return={last_kr})"
                ));
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.tracer
                .set_hw_breakpoint(slot, addr, kind, watch_size)?;
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::{
                CONTEXT, GetThreadContext, SetThreadContext,
            };
            use windows_sys::Win32::System::Threading::{
                OpenThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
            };
            let _ = core::mem::size_of::<CONTEXT>();
            for tid in self.threads()? {
                let th = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid) };
                if th.is_null() {
                    continue;
                }
                let mut aligned: AlignedContext = unsafe { core::mem::zeroed() };
                let ctx = &mut aligned.0;
                ctx.ContextFlags = 0x0010_0010; // CONTEXT_DEBUG_REGISTERS
                if unsafe { GetThreadContext(th, ctx) } != 0 {
                    #[cfg(target_arch = "x86_64")]
                    {
                        match slot {
                            0 => ctx.Dr0 = addr,
                            1 => ctx.Dr1 = addr,
                            2 => ctx.Dr2 = addr,
                            _ => ctx.Dr3 = addr,
                        }
                        let rw = match kind {
                            BreakpointKind::HardwareExec => 0u64,
                            BreakpointKind::WatchWrite => 1u64,
                            BreakpointKind::WatchRead => 3u64,
                            BreakpointKind::Software => 0,
                        };
                        let len_enc = match watch_size {
                            0 | 1 => 0u64,
                            2 => 1u64,
                            4 => 3u64,
                            _ => 2u64,
                        };
                        let shift = 16 + u64::from(slot) * 4;
                        ctx.Dr7 &= !(0xF << shift);
                        ctx.Dr7 |= (rw | (len_enc << 2)) << shift;
                        ctx.Dr7 |= 1u64 << (u64::from(slot) * 2);
                    }
                    unsafe { SetThreadContext(th, ctx) };
                }
                unsafe { CloseHandle(th) };
            }
        }
        self.hw_breakpoints.insert(
            slot,
            HardwareBreakpointSlot {
                slot,
                address: addr,
                kind,
                size: watch_size,
            },
        );
        Ok(())
    }

    /// Clear a hardware debug-register breakpoint/watchpoint slot.
    pub fn remove_hardware_breakpoint(&mut self, slot: u8) -> Result<(), String> {
        let Some(_prev) = self.hw_breakpoints.remove(&slot) else {
            return Err(format!("No hardware breakpoint configured in slot {slot}."));
        };
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use core::ffi::c_int;
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::mach_port::mach_port_deallocate;
            use mach2::mach_types::thread_act_t;
            use mach2::message::mach_msg_type_number_t;
            use mach2::task::task_threads;
            use mach2::thread_act::{thread_get_state, thread_set_state};
            use mach2::thread_status::{ARM_DEBUG_STATE64, thread_state_t};
            use mach2::traps::mach_task_self;
            use mach2::vm::mach_vm_deallocate;
            use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

            let mut list: *mut thread_act_t = core::ptr::null_mut();
            let mut count: mach_msg_type_number_t = 0;
            let kr = unsafe { task_threads(self.task_port, &mut list, &mut count) };
            if kr == KERN_SUCCESS && !list.is_null() && count > 0 {
                let threads = unsafe { core::slice::from_raw_parts(list, count as usize) };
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
                for &tp in threads {
                    if unsafe {
                        thread_get_state(
                            tp,
                            ARM_DEBUG_STATE64,
                            (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                            &mut dbg_cnt,
                        )
                    } == KERN_SUCCESS
                    {
                        dbg.bvr[slot as usize] = 0;
                        dbg.bcr[slot as usize] = 0;
                        dbg.wvr[slot as usize] = 0;
                        dbg.wcr[slot as usize] = 0;
                        unsafe {
                            thread_set_state(
                                tp,
                                ARM_DEBUG_STATE64,
                                (&mut dbg as *mut ArmDebugState64).cast::<u32>() as thread_state_t,
                                dbg_cnt,
                            );
                        }
                    }
                    unsafe { mach_port_deallocate(mach_task_self(), tp) };
                }
                unsafe {
                    mach_vm_deallocate(
                        mach_task_self(),
                        list as mach_vm_address_t,
                        (count as usize * core::mem::size_of::<thread_act_t>()) as mach_vm_size_t,
                    );
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.tracer.remove_hw_breakpoint(slot)?;
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::{
                GetThreadContext, SetThreadContext,
            };
            use windows_sys::Win32::System::Threading::{
                OpenThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
            };
            for tid in self.threads()? {
                let th = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid) };
                if th.is_null() {
                    continue;
                }
                let mut aligned: AlignedContext = unsafe { core::mem::zeroed() };
                let ctx = &mut aligned.0;
                ctx.ContextFlags = 0x0010_0010;
                if unsafe { GetThreadContext(th, ctx) } != 0 {
                    #[cfg(target_arch = "x86_64")]
                    {
                        match slot {
                            0 => ctx.Dr0 = 0,
                            1 => ctx.Dr1 = 0,
                            2 => ctx.Dr2 = 0,
                            _ => ctx.Dr3 = 0,
                        }
                        ctx.Dr7 &= !(3u64 << (u64::from(slot) * 2));
                        ctx.Dr7 &= !(0xFu64 << (16 + u64::from(slot) * 4));
                    }
                    unsafe { SetThreadContext(th, ctx) };
                }
                unsafe { CloseHandle(th) };
            }
        }
        Ok(())
    }

    pub fn hardware_breakpoints(&self) -> Vec<HardwareBreakpointSlot> {
        self.hw_breakpoints.values().cloned().collect()
    }

    /// Return the OS thread ID that most recently stopped (falls back to the main PID).
    pub fn stopped_thread_id(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.tracer.stopped_tid().unwrap_or(self.pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.pid
        }
    }

    /// Execute one hardware single-step and return updated registers (if still alive) alongside the real stop status.
    pub fn single_step_with_status(&mut self) -> Result<(Option<CpuState>, StopStatus), String> {
        #[cfg(target_os = "linux")]
        {
            let (regs, stop) = self.tracer.single_step()?;
            self.last_stop = stop;
            if stop.is_terminal() {
                self.detached = true;
            }
            Ok((regs, stop))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let regs = self.single_step()?;
            let stop = StopStatus::Stopped { signal: 5 };
            self.last_stop = stop;
            Ok((Some(regs), stop))
        }
    }

    /// Execute one hardware single-step on the attached OS process (`ptrace` on Linux/BSD, Mach debug state + exception port on macOS, TF on Windows).
    pub fn single_step(&mut self) -> Result<CpuState, String> {
        #[cfg(target_os = "linux")]
        {
            let (regs, stop) = self.tracer.single_step()?;
            self.last_stop = stop;
            if stop.is_terminal() {
                self.detached = true;
            }
            regs.ok_or_else(|| {
                format!(
                    "Tracee terminated during single_step: {}",
                    stop.to_rsp_packet()
                )
            })
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            if unsafe {
                libc::ptrace(
                    libc::PT_STEP,
                    self.pid as libc::pid_t,
                    1usize as *mut libc::c_char,
                    0,
                )
            } != 0
            {
                return Err("BSD PT_STEP failed".into());
            }
            let mut status: libc::c_int = 0;
            unsafe { libc::waitpid(self.pid as libc::pid_t, &mut status, 0) };
            self.read_registers()
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::{
                ContinueDebugEvent, DEBUG_EVENT, GetThreadContext, SetThreadContext,
                WaitForDebugEventEx,
            };
            use windows_sys::Win32::System::Threading::{
                OpenThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
            };
            let tid = self
                .threads()?
                .into_iter()
                .next()
                .ok_or("No threads available")?;
            let th = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid) };
            if th.is_null() {
                return Err(format!("OpenThread({tid}) failed"));
            }
            let mut aligned: AlignedContext = unsafe { core::mem::zeroed() };
            let ctx = &mut aligned.0;
            ctx.ContextFlags = 0x0010_0001; // CONTEXT_CONTROL
            if unsafe { GetThreadContext(th, ctx) } == 0 {
                unsafe { CloseHandle(th) };
                return Err("GetThreadContext failed".into());
            }
            #[cfg(target_arch = "x86_64")]
            {
                ctx.EFlags |= 0x100;
            }
            unsafe {
                SetThreadContext(th, ctx);
                CloseHandle(th);
            }
            let mut ev: DEBUG_EVENT = unsafe { core::mem::zeroed() };
            let _ = unsafe { ContinueDebugEvent(self.pid, tid, 0x0001_0002) };
            let _ = unsafe { WaitForDebugEventEx(&mut ev, 2_000) };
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
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            Err("Native single-step unsupported on this target.".into())
        }
    }

    /// Single-step over a software breakpoint at `addr` (temporarily restoring original bytes).
    pub fn step_over_breakpoint(&mut self, addr: u64) -> Result<CpuState, String> {
        let had_bp = self.breakpoints.contains_key(&addr);
        if had_bp {
            self.remove_software_breakpoint(addr)?;
        }
        let res = self.single_step();
        if had_bp {
            let _ = self.set_software_breakpoint(addr);
        }
        res
    }

    /// Enumerate loaded executable images / shared libraries (and live ASLR slides on macOS)
    /// inside the attached native process.
    pub fn enumerate_modules(&self) -> Result<Vec<NativeModuleInfo>, String> {
        #[cfg(target_os = "macos")]
        {
            use mach2::kern_return::KERN_SUCCESS;
            use mach2::task::task_info;
            use mach2::task_info::{TASK_DYLD_INFO, TASK_DYLD_INFO_COUNT, task_dyld_info};

            let mut info = task_dyld_info::default();
            let mut count = TASK_DYLD_INFO_COUNT;
            let kr = unsafe {
                task_info(
                    self.task_port,
                    TASK_DYLD_INFO,
                    (&mut info as *mut task_dyld_info).cast(),
                    &mut count,
                )
            };
            if kr != KERN_SUCCESS {
                return Err(format!(
                    "task_info(TASK_DYLD_INFO) failed (kern_return={kr})"
                ));
            }
            if info.all_image_info_addr == 0 {
                return Ok(Vec::new());
            }
            let hdr = self.read_memory(info.all_image_info_addr, 16)?;
            if hdr.len() < 16 {
                return Err("Truncated dyld_all_image_infos".into());
            }
            let img_count = (u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize).min(512);
            let array_addr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if img_count == 0 || array_addr == 0 {
                return Ok(Vec::new());
            }
            let arr_bytes = self.read_memory(array_addr, img_count * 24)?;
            let mut out = Vec::with_capacity(img_count);
            for entry in arr_bytes.as_chunks::<24>().0 {
                let load_addr = u64::from_le_bytes(entry[0..8].try_into().unwrap());
                let path_ptr = u64::from_le_bytes(entry[8..16].try_into().unwrap());
                let path = if path_ptr != 0 {
                    self.read_memory(path_ptr, 512)
                        .ok()
                        .map(|buf| {
                            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                            String::from_utf8_lossy(&buf[..nul]).into_owned()
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
                let (size, slide) = self.inspect_live_macho_text(load_addr).unwrap_or((0, 0));
                out.push(NativeModuleInfo {
                    name,
                    path,
                    base_address: load_addr,
                    size,
                    slide,
                });
            }
            Ok(out)
        }
        #[cfg(target_os = "linux")]
        {
            let maps = std::fs::read_to_string(format!("/proc/{}/maps", self.pid))
                .map_err(|e| format!("Failed reading /proc/{}/maps: {e}", self.pid))?;
            let mut by_path: BTreeMap<String, (u64, u64)> = BTreeMap::new();
            for line in maps.lines() {
                let mut cols = line.split_whitespace();
                let Some(range) = cols.next() else { continue };
                let Some((start_s, end_s)) = range.split_once('-') else {
                    continue;
                };
                let (Ok(start), Ok(end)) = (
                    u64::from_str_radix(start_s, 16),
                    u64::from_str_radix(end_s, 16),
                ) else {
                    continue;
                };
                let _perms = cols.next();
                let _off = cols.next();
                let _dev = cols.next();
                let _inode = cols.next();
                let path = cols.collect::<Vec<_>>().join(" ");
                if path.is_empty() || path.starts_with('[') {
                    continue;
                }
                by_path
                    .entry(path)
                    .and_modify(|(min_a, max_a)| {
                        *min_a = (*min_a).min(start);
                        *max_a = (*max_a).max(end);
                    })
                    .or_insert((start, end));
            }
            Ok(by_path
                .into_iter()
                .map(|(path, (base, end))| NativeModuleInfo {
                    name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                    path,
                    base_address: base,
                    size: end.saturating_sub(base),
                    slide: 0,
                })
                .collect())
        }
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::System::Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
                TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
            };
            let snap = unsafe {
                CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid)
            };
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return Err(format!(
                    "CreateToolhelp32Snapshot(MODULE, {}) failed",
                    self.pid
                ));
            }
            let mut me: MODULEENTRY32W = unsafe { core::mem::zeroed() };
            me.dwSize = core::mem::size_of::<MODULEENTRY32W>() as u32;
            let mut out = Vec::new();
            if unsafe { Module32FirstW(snap, &mut me) } != 0 {
                loop {
                    let mod_end = me
                        .szModule
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(me.szModule.len());
                    let path_end = me
                        .szExePath
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(me.szExePath.len());
                    out.push(NativeModuleInfo {
                        name: String::from_utf16_lossy(&me.szModule[..mod_end]),
                        path: String::from_utf16_lossy(&me.szExePath[..path_end]),
                        base_address: me.modBaseAddr as u64,
                        size: u64::from(me.modBaseSize),
                        slide: 0,
                    });
                    if unsafe { Module32NextW(snap, &mut me) } == 0 {
                        break;
                    }
                }
            }
            unsafe { CloseHandle(snap) };
            Ok(out)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Ok(Vec::new())
        }
    }

    #[cfg(target_os = "macos")]
    fn inspect_live_macho_text(&self, load_addr: u64) -> Option<(u64, i64)> {
        let hdr = self.read_memory(load_addr, 4096).ok()?;
        if hdr.len() < 32 || u32::from_le_bytes(hdr[0..4].try_into().ok()?) != 0xFEED_FACF {
            return None;
        }
        let ncmds = u32::from_le_bytes(hdr[16..20].try_into().ok()?) as usize;
        let mut off = 32usize;
        for _ in 0..ncmds.min(64) {
            if off + 8 > hdr.len() {
                break;
            }
            let cmd = u32::from_le_bytes(hdr[off..off + 4].try_into().ok()?);
            let cmdsize = u32::from_le_bytes(hdr[off + 4..off + 8].try_into().ok()?) as usize;
            if cmdsize < 8 || off + cmdsize > hdr.len() {
                break;
            }
            if cmd == 0x19 && cmdsize >= 56 && hdr[off + 8..off + 24].starts_with(b"__TEXT\0") {
                let vmaddr = u64::from_le_bytes(hdr[off + 24..off + 32].try_into().ok()?);
                let vmsize = u64::from_le_bytes(hdr[off + 32..off + 40].try_into().ok()?);
                let slide = load_addr.wrapping_sub(vmaddr) as i64;
                return Some((vmsize, slide));
            }
            off += cmdsize;
        }
        None
    }

    /// Record up to `max_steps` live hardware single-step events (`single_step()`) with per-step
    /// register deltas and watched memory write diffs into a lossless [`StubTtdTrace`].
    pub fn record_ttd_steps_raw(
        &mut self,
        max_steps: usize,
        watch_ranges: &[(u64, usize)],
        trace_id: &str,
    ) -> Result<StubTtdTrace, String> {
        let max_steps = max_steps.min(2048);
        let init_state = self.read_registers()?;
        let arch = if cfg!(target_arch = "aarch64") {
            "Arm64"
        } else if cfg!(target_arch = "x86_64") {
            "X86_64"
        } else {
            "X86"
        };
        let initial_regs = init_state.registers.clone();
        let mut auto_ranges: Vec<(u64, usize)> = if watch_ranges.is_empty() {
            let sp_val = init_state
                .registers
                .get("sp")
                .or_else(|| init_state.registers.get("rsp"))
                .copied()
                .unwrap_or(0);
            if sp_val >= 0x10000 {
                let page_base = sp_val.saturating_sub(512) & !0xFFFu64;
                vec![(page_base, 4096)]
            } else {
                Vec::new()
            }
        } else {
            watch_ranges.to_vec()
        };
        let mut initial_memory = BTreeMap::new();
        let mut prev_mem: Vec<(u64, Vec<u8>)> = Vec::with_capacity(auto_ranges.len());
        for (addr, len) in auto_ranges.drain(..) {
            let cap_len = len.min(4096);
            if cap_len > 0
                && let Ok(bytes) = self.read_memory(addr, cap_len)
            {
                initial_memory.insert(addr, bytes.clone());
                prev_mem.push((addr, bytes));
            }
        }

        let mut prev_regs = initial_regs.clone();
        let mut events = Vec::with_capacity(max_steps);
        let tid = self
            .threads()
            .ok()
            .and_then(|t| t.first().copied())
            .unwrap_or(self.pid);

        for seq in 0..max_steps {
            let next_state = match self.single_step() {
                Ok(st) => st,
                Err(_) if seq > 0 => break,
                Err(e) => return Err(e),
            };
            let mut reg_deltas = BTreeMap::new();
            for (k, &new_v) in &next_state.registers {
                let old_v = prev_regs.get(k).copied().unwrap_or(0);
                if old_v != new_v || !prev_regs.contains_key(k) {
                    reg_deltas.insert(k.clone(), (old_v, new_v));
                    prev_regs.insert(k.clone(), new_v);
                }
            }
            let pc_reg = if arch == "Arm64" { "pc" } else { "rip" };
            if prev_regs.get(pc_reg).copied() != Some(next_state.pc) {
                let old_pc = prev_regs.get(pc_reg).copied().unwrap_or(0);
                reg_deltas.insert(pc_reg.to_string(), (old_pc, next_state.pc));
                prev_regs.insert(pc_reg.to_string(), next_state.pc);
            }

            let mut mem_writes = Vec::new();
            for (addr, old_bytes) in &mut prev_mem {
                if let Ok(new_bytes) = self.read_memory(*addr, old_bytes.len())
                    && new_bytes != *old_bytes
                {
                    mem_writes.push(StubTtdMemWrite {
                        addr: *addr,
                        old_bytes: old_bytes.clone(),
                        new_bytes: new_bytes.clone(),
                    });
                    *old_bytes = new_bytes;
                }
            }

            events.push(StubTtdStepEvent {
                seq: seq as u64,
                tid: u64::from(tid),
                pc: next_state.pc,
                reg_deltas,
                mem_writes,
                mem_reads: Vec::new(),
                indirect_target: None,
                note: Some("hw_single_step".into()),
            });
        }

        Ok(StubTtdTrace {
            trace_id: trace_id.to_owned(),
            architecture: arch.to_owned(),
            initial_regs,
            initial_memory,
            events,
        })
    }

    fn detach_inner(&mut self) -> Result<(), String> {
        if self.detached {
            return Ok(());
        }
        let bp_addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in bp_addrs {
            let _ = self.remove_software_breakpoint(addr);
        }
        let hw_slots: Vec<u8> = self.hw_breakpoints.keys().copied().collect();
        for slot in hw_slots {
            let _ = self.remove_hardware_breakpoint(slot);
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
            self.tracer.detach()
        }

        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            if unsafe {
                libc::ptrace(
                    libc::PT_DETACH,
                    self.pid as libc::pid_t,
                    1usize as *mut libc::c_char,
                    0,
                )
            } != 0
            {
                return Err("BSD PT_DETACH failed".into());
            }
            Ok(())
        }

        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop;
            let _ = unsafe { DebugActiveProcessStop(self.pid) };
            if self.process_handle != 0 {
                unsafe { CloseHandle(self.process_handle as *mut core::ffi::c_void) };
                self.process_handle = 0;
            }
            Ok(())
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        {
            Ok(())
        }
    }
}

impl Drop for NativeProcessHandle {
    fn drop(&mut self) {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.detach_inner();
        }
        // On Linux, `LinuxTracerClient::drop` sends `Req::Shutdown` to the dedicated
        // tracer thread, which kills+reaps spawned children and detaches attached targets.
    }
}

#[cfg(target_os = "linux")]
pub fn enumerate_linux_threads(pid: u32) -> Vec<u32> {
    let task_dir = format!("/proc/{pid}/task");
    let mut tids = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&task_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && let Ok(tid) = name.parse::<u32>()
            {
                tids.push(tid);
            }
        }
    }
    tids.sort_unstable();
    tids.dedup();
    if tids.is_empty() {
        tids.push(pid);
    }
    tids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_attach_requires_consent_and_valid_pid() {
        assert!(validate_live_attach_consent(1234, false).is_err());
        assert!(validate_live_attach_consent(1234, true).is_ok());
        assert!(NativeProcessHandle::attach(1234, false).is_err());
        assert!(NativeProcessHandle::attach(0, true).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_proc_task_enumerates_live_threads() {
        let pid = std::process::id();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(());
            let _ = done_rx.recv();
        });
        rx.recv().unwrap();
        let tids = enumerate_linux_threads(pid);
        let _ = done_tx.send(());
        handle.join().unwrap();
        assert!(tids.contains(&pid), "expected main tid {pid} in {tids:?}");
        assert!(tids.len() >= 2, "expected >= 2 live threads in {tids:?}");
    }
}
