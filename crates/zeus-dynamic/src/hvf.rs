// SAFETY: macOS Apple Silicon Hypervisor.framework bindings require C FFI and guest page buffers.
#![cfg_attr(all(target_os = "macos", target_arch = "aarch64"), allow(unsafe_code))]

//! Apple Silicon `Hypervisor.framework` EL2 **snippet micro-VM** & Stage-2 dirty-page TTD recorder.
//!
//! Executes isolated ARM64 code/data snippets on macOS Apple Silicon (`aarch64`) EL2 hardware
//! when signed with `com.apple.security.hypervisor` (not a full multi-device OS hypervisor):
//! traps guest writes via Stage-2 EPT/S2PT read-only page protection (`EC=0x24`), single-steps
//! across the trapping store using EL2 `MDSCR_EL1.SS` + `CPSR.SS` (`EC=0x32`), records exact
//! `old_bytes` / `new_bytes` and register deltas into a lossless [`crate::ttd::TtdTrace`], and
//! supports full snippet micro-VM snapshot save & rollback.

use crate::ttd::TtdTrace;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use crate::ttd::{TtdMemWrite, TtdStepEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use zeus_core::arch::Architecture;

pub const HVF_CODE_IPA: u64 = 0x4_0000;
pub const HVF_DATA_IPA: u64 = 0x5_0000;
pub const HVF_STACK_IPA: u64 = 0x6_0000;
pub const HVF_PAGE_SIZE: usize = 0x4000; // 16 KiB Apple Silicon Stage-2 granule

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HvfRunConfig {
    pub code: Vec<u8>,
    #[serde(default)]
    pub data: Vec<u8>,
    #[serde(default)]
    pub initial_regs: BTreeMap<String, u64>,
    #[serde(default = "default_true")]
    pub trap_data_writes: bool,
    #[serde(default)]
    pub single_step: bool,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_trace_id")]
    pub trace_id: String,
}

fn default_true() -> bool {
    true
}
fn default_max_steps() -> usize {
    256
}
fn default_trace_id() -> String {
    "hvf_el2_ttd".to_owned()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HvfSnapshot {
    pub regs: BTreeMap<String, u64>,
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u64,
    pub code_page: Vec<u8>,
    pub data_page: Vec<u8>,
    pub stack_page: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HvfRunSummary {
    pub stop_reason: String,
    pub exits: usize,
    pub mem_writes_count: usize,
    pub final_regs: BTreeMap<String, u64>,
    pub final_data_preview_hex: String,
    pub trace: TtdTrace,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod sys {
    pub type HvReturn = i32;
    pub type HvVcpu = u64;
    pub type HvMemoryFlags = u64;
    pub type HvIpa = u64;

    pub const HV_SUCCESS: HvReturn = 0;
    pub const HV_DENIED: HvReturn = 0xFAE9_4007u32 as i32;
    pub const HV_UNSUPPORTED: HvReturn = 0xFAE9_400Fu32 as i32;

    pub const HV_MEMORY_READ: HvMemoryFlags = 1 << 0;
    pub const HV_MEMORY_WRITE: HvMemoryFlags = 1 << 1;
    pub const HV_MEMORY_EXEC: HvMemoryFlags = 1 << 2;

    pub const HV_EXIT_REASON_CANCELED: u32 = 0;
    pub const HV_EXIT_REASON_EXCEPTION: u32 = 1;
    pub const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;

    pub const HV_REG_PC: u32 = 31;
    pub const HV_REG_CPSR: u32 = 34;

    pub const HV_SYS_REG_MDSCR_EL1: u16 = 0x8012;
    pub const HV_SYS_REG_SP_EL0: u16 = 0xC208;
    pub const HV_SYS_REG_SP_EL1: u16 = 0xE208;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct HvVcpuExitException {
        pub syndrome: u64,
        pub virtual_address: u64,
        pub physical_address: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct HvVcpuExit {
        pub reason: u32,
        pub exception: HvVcpuExitException,
    }

    #[link(name = "Hypervisor", kind = "framework")]
    unsafe extern "C" {
        pub fn hv_vm_create(config: *mut core::ffi::c_void) -> HvReturn;
        pub fn hv_vm_destroy() -> HvReturn;
        pub fn hv_vm_map(
            addr: *mut core::ffi::c_void,
            ipa: HvIpa,
            size: usize,
            flags: HvMemoryFlags,
        ) -> HvReturn;
        pub fn hv_vm_unmap(ipa: HvIpa, size: usize) -> HvReturn;
        pub fn hv_vm_protect(ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;
        pub fn hv_vcpu_create(
            vcpu: *mut HvVcpu,
            exit: *mut *const HvVcpuExit,
            config: *mut core::ffi::c_void,
        ) -> HvReturn;
        pub fn hv_vcpu_destroy(vcpu: HvVcpu) -> HvReturn;
        pub fn hv_vcpu_run(vcpu: HvVcpu) -> HvReturn;
        pub fn hv_vcpu_get_reg(vcpu: HvVcpu, reg: u32, value: *mut u64) -> HvReturn;
        pub fn hv_vcpu_set_reg(vcpu: HvVcpu, reg: u32, value: u64) -> HvReturn;
        pub fn hv_vcpu_get_sys_reg(vcpu: HvVcpu, reg: u16, value: *mut u64) -> HvReturn;
        pub fn hv_vcpu_set_sys_reg(vcpu: HvVcpu, reg: u16, value: u64) -> HvReturn;
        pub fn hv_vcpu_set_trap_debug_exceptions(vcpu: HvVcpu, value: bool) -> HvReturn;
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct PageBuf {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl PageBuf {
    fn new_16k() -> Result<Self, String> {
        let layout = std::alloc::Layout::from_size_align(HVF_PAGE_SIZE, HVF_PAGE_SIZE)
            .map_err(|e| format!("HVF page layout error: {e}"))?;
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err("Failed to allocate 16 KiB aligned HVF guest page".into());
        }
        Ok(Self { ptr, layout })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr, HVF_PAGE_SIZE) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr, HVF_PAGE_SIZE) }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for PageBuf {
    fn drop(&mut self) {
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

/// Hardware EL2 ARM64 micro-hypervisor VM backed by Apple `Hypervisor.framework`.
pub struct AppleHvfVm {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    vcpu: sys::HvVcpu,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    exit_ptr: *const sys::HvVcpuExit,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    code_page: PageBuf,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    data_page: PageBuf,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    stack_page: PageBuf,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    vm_created: bool,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    vcpu_created: bool,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for AppleHvfVm {
    fn drop(&mut self) {
        if self.vcpu_created {
            let _ = unsafe { sys::hv_vcpu_destroy(self.vcpu) };
        }
        if self.vm_created {
            let _ = unsafe { sys::hv_vm_unmap(HVF_CODE_IPA, HVF_PAGE_SIZE) };
            let _ = unsafe { sys::hv_vm_unmap(HVF_DATA_IPA, HVF_PAGE_SIZE) };
            let _ = unsafe { sys::hv_vm_unmap(HVF_STACK_IPA, HVF_PAGE_SIZE) };
            let _ = unsafe { sys::hv_vm_destroy() };
        }
    }
}

impl AppleHvfVm {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn new(trap_data_writes: bool) -> Result<Self, String> {
        let rc = unsafe { sys::hv_vm_create(core::ptr::null_mut()) };
        if rc != sys::HV_SUCCESS {
            let hint = if rc == sys::HV_DENIED {
                " (HV_DENIED: binary lacks `com.apple.security.hypervisor` entitlement)"
            } else if rc == sys::HV_UNSUPPORTED {
                " (HV_UNSUPPORTED: EL2 virtualization is unavailable on this host)"
            } else {
                ""
            };
            return Err(format!("hv_vm_create failed: 0x{:08x}{hint}", rc as u32));
        }
        let code_page = PageBuf::new_16k()?;
        let data_page = PageBuf::new_16k()?;
        let stack_page = PageBuf::new_16k()?;

        let mut vm = Self {
            vcpu: 0,
            exit_ptr: core::ptr::null(),
            code_page,
            data_page,
            stack_page,
            vm_created: true,
            vcpu_created: false,
        };

        let map_code = unsafe {
            sys::hv_vm_map(
                vm.code_page.ptr.cast(),
                HVF_CODE_IPA,
                HVF_PAGE_SIZE,
                sys::HV_MEMORY_READ | sys::HV_MEMORY_EXEC,
            )
        };
        if map_code != sys::HV_SUCCESS {
            return Err(format!("hv_vm_map(code) failed: 0x{:08x}", map_code as u32));
        }

        let data_flags = if trap_data_writes {
            sys::HV_MEMORY_READ
        } else {
            sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE
        };
        let map_data = unsafe {
            sys::hv_vm_map(
                vm.data_page.ptr.cast(),
                HVF_DATA_IPA,
                HVF_PAGE_SIZE,
                data_flags,
            )
        };
        if map_data != sys::HV_SUCCESS {
            return Err(format!("hv_vm_map(data) failed: 0x{:08x}", map_data as u32));
        }

        let map_stack = unsafe {
            sys::hv_vm_map(
                vm.stack_page.ptr.cast(),
                HVF_STACK_IPA,
                HVF_PAGE_SIZE,
                sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE,
            )
        };
        if map_stack != sys::HV_SUCCESS {
            return Err(format!(
                "hv_vm_map(stack) failed: 0x{:08x}",
                map_stack as u32
            ));
        }

        let vc =
            unsafe { sys::hv_vcpu_create(&mut vm.vcpu, &mut vm.exit_ptr, core::ptr::null_mut()) };
        if vc != sys::HV_SUCCESS {
            return Err(format!("hv_vcpu_create failed: 0x{:08x}", vc as u32));
        }
        vm.vcpu_created = true;
        let _ = unsafe { sys::hv_vcpu_set_trap_debug_exceptions(vm.vcpu, true) };
        let _ = unsafe { sys::hv_vcpu_set_reg(vm.vcpu, sys::HV_REG_CPSR, 0x3C4) }; // EL1h masked
        let _ = unsafe { sys::hv_vcpu_set_reg(vm.vcpu, sys::HV_REG_PC, HVF_CODE_IPA) };
        let _ = unsafe {
            sys::hv_vcpu_set_sys_reg(vm.vcpu, sys::HV_SYS_REG_SP_EL1, HVF_STACK_IPA + 0x3000)
        };
        let _ = unsafe {
            sys::hv_vcpu_set_sys_reg(vm.vcpu, sys::HV_SYS_REG_SP_EL0, HVF_STACK_IPA + 0x3000)
        };
        Ok(vm)
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn new(_trap_data_writes: bool) -> Result<Self, String> {
        Err("Apple Hypervisor.framework EL2 backend requires macOS ARM64 (`aarch64`).".into())
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn read_registers(&self) -> BTreeMap<String, u64> {
        let mut regs = BTreeMap::new();
        for i in 0..=30u32 {
            let mut v = 0u64;
            if unsafe { sys::hv_vcpu_get_reg(self.vcpu, i, &mut v) } == sys::HV_SUCCESS {
                regs.insert(format!("x{i}"), v);
            }
        }
        let mut sp = 0u64;
        if unsafe { sys::hv_vcpu_get_sys_reg(self.vcpu, sys::HV_SYS_REG_SP_EL1, &mut sp) }
            == sys::HV_SUCCESS
        {
            regs.insert("sp".into(), sp);
        }
        let mut pc = 0u64;
        if unsafe { sys::hv_vcpu_get_reg(self.vcpu, sys::HV_REG_PC, &mut pc) } == sys::HV_SUCCESS {
            regs.insert("pc".into(), pc);
        }
        let mut cpsr = 0u64;
        if unsafe { sys::hv_vcpu_get_reg(self.vcpu, sys::HV_REG_CPSR, &mut cpsr) }
            == sys::HV_SUCCESS
        {
            regs.insert("cpsr".into(), cpsr);
        }
        regs
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn set_named_registers(&mut self, values: &BTreeMap<String, u64>) {
        for (k, &v) in values {
            if let Some(num) = k.strip_prefix('x').and_then(|s| s.parse::<u32>().ok())
                && num <= 30
            {
                let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, num, v) };
            } else if k == "sp" {
                let _ = unsafe { sys::hv_vcpu_set_sys_reg(self.vcpu, sys::HV_SYS_REG_SP_EL1, v) };
            } else if k == "pc" {
                let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_PC, v) };
            } else if k == "cpsr" {
                let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_CPSR, v) };
            }
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn save_snapshot(&self) -> HvfSnapshot {
        let regs = self.read_registers();
        HvfSnapshot {
            sp: regs.get("sp").copied().unwrap_or(HVF_STACK_IPA + 0x3000),
            pc: regs.get("pc").copied().unwrap_or(HVF_CODE_IPA),
            cpsr: regs.get("cpsr").copied().unwrap_or(0x3C4),
            regs,
            code_page: self.code_page.as_slice().to_vec(),
            data_page: self.data_page.as_slice().to_vec(),
            stack_page: self.stack_page.as_slice().to_vec(),
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn restore_snapshot(&mut self, snap: &HvfSnapshot, trap_data_writes: bool) {
        let n_code = snap.code_page.len().min(HVF_PAGE_SIZE);
        self.code_page.as_mut_slice()[..n_code].copy_from_slice(&snap.code_page[..n_code]);
        let n_data = snap.data_page.len().min(HVF_PAGE_SIZE);
        self.data_page.as_mut_slice()[..n_data].copy_from_slice(&snap.data_page[..n_data]);
        let n_stack = snap.stack_page.len().min(HVF_PAGE_SIZE);
        self.stack_page.as_mut_slice()[..n_stack].copy_from_slice(&snap.stack_page[..n_stack]);
        let data_flags = if trap_data_writes {
            sys::HV_MEMORY_READ
        } else {
            sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE
        };
        let _ = unsafe { sys::hv_vm_protect(HVF_DATA_IPA, HVF_PAGE_SIZE, data_flags) };
        let _ = unsafe { sys::hv_vcpu_set_sys_reg(self.vcpu, sys::HV_SYS_REG_MDSCR_EL1, 0) };
        self.set_named_registers(&snap.regs);
        let _ = unsafe { sys::hv_vcpu_set_sys_reg(self.vcpu, sys::HV_SYS_REG_SP_EL1, snap.sp) };
        let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_PC, snap.pc) };
        let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_CPSR, snap.cpsr) };
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn save_snapshot(&self) -> HvfSnapshot {
        HvfSnapshot {
            regs: BTreeMap::new(),
            sp: 0,
            pc: 0,
            cpsr: 0,
            code_page: Vec::new(),
            data_page: Vec::new(),
            stack_page: Vec::new(),
        }
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn restore_snapshot(&mut self, _snap: &HvfSnapshot, _trap_data_writes: bool) {}

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn run_with_ttd(&mut self, cfg: &HvfRunConfig) -> Result<HvfRunSummary, String> {
        let max_steps = cfg.max_steps.clamp(1, 4096);
        let code_len = cfg.code.len().min(HVF_PAGE_SIZE);
        self.code_page.as_mut_slice().fill(0);
        self.code_page.as_mut_slice()[..code_len].copy_from_slice(&cfg.code[..code_len]);
        let data_len = cfg.data.len().min(HVF_PAGE_SIZE);
        self.data_page.as_mut_slice().fill(0);
        self.data_page.as_mut_slice()[..data_len].copy_from_slice(&cfg.data[..data_len]);
        self.stack_page.as_mut_slice().fill(0);

        let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_PC, HVF_CODE_IPA) };
        let _ = unsafe { sys::hv_vcpu_set_reg(self.vcpu, sys::HV_REG_CPSR, 0x3C4) };
        let _ = unsafe {
            sys::hv_vcpu_set_sys_reg(self.vcpu, sys::HV_SYS_REG_SP_EL1, HVF_STACK_IPA + 0x3000)
        };
        self.set_named_registers(&cfg.initial_regs);

        let data_flags = if cfg.trap_data_writes {
            sys::HV_MEMORY_READ
        } else {
            sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE
        };
        let _ = unsafe { sys::hv_vm_protect(HVF_DATA_IPA, HVF_PAGE_SIZE, data_flags) };

        let initial_regs = self.read_registers();
        let mut initial_memory = BTreeMap::new();
        if !cfg.data.is_empty() {
            initial_memory.insert(HVF_DATA_IPA, cfg.data[..data_len].to_vec());
        }

        let mut prev_regs = initial_regs.clone();
        let mut events = Vec::new();
        let mut mem_writes_count = 0usize;
        let mut exits = 0usize;
        let mut stop_reason = "max_steps".to_owned();

        let arm_single_step = |vcpu: sys::HvVcpu| {
            let _ = unsafe { sys::hv_vcpu_set_sys_reg(vcpu, sys::HV_SYS_REG_MDSCR_EL1, 1) };
            let mut cpsr = 0u64;
            let _ = unsafe { sys::hv_vcpu_get_reg(vcpu, sys::HV_REG_CPSR, &mut cpsr) };
            let _ = unsafe { sys::hv_vcpu_set_reg(vcpu, sys::HV_REG_CPSR, cpsr | (1u64 << 21)) };
        };
        let disarm_single_step = |vcpu: sys::HvVcpu| {
            let _ = unsafe { sys::hv_vcpu_set_sys_reg(vcpu, sys::HV_SYS_REG_MDSCR_EL1, 0) };
            let mut cpsr = 0u64;
            let _ = unsafe { sys::hv_vcpu_get_reg(vcpu, sys::HV_REG_CPSR, &mut cpsr) };
            let _ = unsafe { sys::hv_vcpu_set_reg(vcpu, sys::HV_REG_CPSR, cpsr & !(1u64 << 21)) };
        };

        if cfg.single_step {
            arm_single_step(self.vcpu);
        } else {
            disarm_single_step(self.vcpu);
        }

        for _ in 0..max_steps {
            let rc = unsafe { sys::hv_vcpu_run(self.vcpu) };
            if rc != sys::HV_SUCCESS {
                stop_reason = format!("hv_vcpu_run_err_0x{:08x}", rc as u32);
                break;
            }
            exits += 1;
            let exit = unsafe { *self.exit_ptr };
            match exit.reason {
                sys::HV_EXIT_REASON_VTIMER_ACTIVATED => continue,
                sys::HV_EXIT_REASON_CANCELED => {
                    stop_reason = "canceled".into();
                    break;
                }
                sys::HV_EXIT_REASON_EXCEPTION => {
                    let ec = (exit.exception.syndrome >> 26) & 0x3F;
                    if ec == 0x24 {
                        // Stage-2 Data Abort on write to read-only guest data page
                        let fault_pc = self.read_registers().get("pc").copied().unwrap_or(0);
                        let ipa = exit.exception.physical_address;
                        let win_off =
                            if (HVF_DATA_IPA..HVF_DATA_IPA + HVF_PAGE_SIZE as u64).contains(&ipa) {
                                ((ipa - HVF_DATA_IPA) as usize) & !7
                            } else {
                                0
                            };
                        let win_end = (win_off + 8).min(HVF_PAGE_SIZE);
                        let old_bytes = self.data_page.as_slice()[win_off..win_end].to_vec();

                        let _ = unsafe {
                            sys::hv_vm_protect(
                                HVF_DATA_IPA,
                                HVF_PAGE_SIZE,
                                sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE,
                            )
                        };
                        arm_single_step(self.vcpu);
                        let step_rc = unsafe { sys::hv_vcpu_run(self.vcpu) };
                        exits += 1;
                        let new_bytes = self.data_page.as_slice()[win_off..win_end].to_vec();
                        if cfg.trap_data_writes {
                            let _ = unsafe {
                                sys::hv_vm_protect(HVF_DATA_IPA, HVF_PAGE_SIZE, sys::HV_MEMORY_READ)
                            };
                        }
                        if cfg.single_step {
                            arm_single_step(self.vcpu);
                        } else {
                            disarm_single_step(self.vcpu);
                        }
                        let cur_regs = self.read_registers();
                        let deltas = compute_reg_deltas(&mut prev_regs, &cur_regs);
                        let mut mem_writes = Vec::new();
                        if old_bytes != new_bytes {
                            mem_writes_count += 1;
                            mem_writes.push(TtdMemWrite {
                                addr: HVF_DATA_IPA + win_off as u64,
                                old_bytes,
                                new_bytes,
                            });
                        }
                        events.push(TtdStepEvent {
                            seq: events.len() as u64,
                            tid: 1,
                            pc: fault_pc,
                            reg_deltas: deltas,
                            mem_writes,
                            mem_reads: Vec::new(),
                            indirect_target: None,
                            note: Some("hvf_stage2_write".into()),
                        });
                        if step_rc != sys::HV_SUCCESS {
                            stop_reason = format!("step_err_0x{:08x}", step_rc as u32);
                            break;
                        }
                    } else if ec == 0x32 {
                        // Hardware single-step exception
                        let cur_regs = self.read_registers();
                        let pc = cur_regs.get("pc").copied().unwrap_or(0);
                        let deltas = compute_reg_deltas(&mut prev_regs, &cur_regs);
                        events.push(TtdStepEvent {
                            seq: events.len() as u64,
                            tid: 1,
                            pc,
                            reg_deltas: deltas,
                            mem_writes: Vec::new(),
                            mem_reads: Vec::new(),
                            indirect_target: None,
                            note: Some("hvf_single_step".into()),
                        });
                        if cfg.single_step {
                            arm_single_step(self.vcpu);
                        } else {
                            disarm_single_step(self.vcpu);
                        }
                    } else if ec == 0x3C || ec == 0x16 {
                        // BRK or HVC clean halt
                        let cur_regs = self.read_registers();
                        let pc = cur_regs.get("pc").copied().unwrap_or(0);
                        let deltas = compute_reg_deltas(&mut prev_regs, &cur_regs);
                        events.push(TtdStepEvent {
                            seq: events.len() as u64,
                            tid: 1,
                            pc,
                            reg_deltas: deltas,
                            mem_writes: Vec::new(),
                            mem_reads: Vec::new(),
                            indirect_target: None,
                            note: Some(if ec == 0x3C { "hvf_brk" } else { "hvf_hvc" }.into()),
                        });
                        stop_reason = if ec == 0x3C { "brk" } else { "hvc" }.into();
                        break;
                    } else {
                        stop_reason = format!("guest_exception_ec_0x{ec:02x}");
                        break;
                    }
                }
                other => {
                    stop_reason = format!("exit_reason_{other}");
                    break;
                }
            }
        }

        let final_regs = self.read_registers();
        let preview_len = data_len.clamp(64, 256);
        let final_data_preview_hex: String = self.data_page.as_slice()[..preview_len]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        Ok(HvfRunSummary {
            stop_reason,
            exits,
            mem_writes_count,
            final_regs,
            final_data_preview_hex,
            trace: TtdTrace {
                trace_id: cfg.trace_id.clone(),
                architecture: Architecture::Arm64,
                initial_regs,
                initial_memory,
                events,
            },
        })
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn run_with_ttd(&mut self, _cfg: &HvfRunConfig) -> Result<HvfRunSummary, String> {
        Err("Apple Hypervisor.framework EL2 backend requires macOS ARM64 (`aarch64`).".into())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn compute_reg_deltas(
    prev: &mut BTreeMap<String, u64>,
    cur: &BTreeMap<String, u64>,
) -> BTreeMap<String, (u64, u64)> {
    let mut deltas = BTreeMap::new();
    for (k, &new_v) in cur {
        let old_v = prev.get(k).copied().unwrap_or(0);
        if old_v != new_v {
            deltas.insert(k.clone(), (old_v, new_v));
            prev.insert(k.clone(), new_v);
        }
    }
    deltas
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_hvf_executes_when_entitled_or_reports_denied_cleanly() {
        match AppleHvfVm::new(true) {
            Ok(mut vm) => {
                // mov x0, #0x50000; mov x1, #0x42; str x1, [x0]; add x1, x1, #1; brk #0
                let code_words: [u32; 5] = [
                    0xD2A0_00A0,
                    0xD280_0841,
                    0xF900_0001,
                    0x9100_0421,
                    0xD420_0000,
                ];
                let mut code = Vec::with_capacity(20);
                for w in code_words {
                    code.extend_from_slice(&w.to_le_bytes());
                }
                let cfg = HvfRunConfig {
                    code,
                    data: vec![0xAA; 16],
                    initial_regs: BTreeMap::new(),
                    trap_data_writes: true,
                    single_step: false,
                    max_steps: 32,
                    trace_id: "hvf-test".into(),
                };
                let snap = vm.save_snapshot();
                let res = vm.run_with_ttd(&cfg).unwrap();
                assert_eq!(res.stop_reason, "brk");
                assert_eq!(res.mem_writes_count, 1);
                assert_eq!(res.final_regs.get("x1").copied(), Some(0x43));
                vm.restore_snapshot(&snap, true);
                let res2 = vm.run_with_ttd(&cfg).unwrap();
                assert_eq!(res.final_regs, res2.final_regs);
            }
            Err(err) => {
                assert!(
                    err.contains("HV_DENIED")
                        || err.contains("HV_UNSUPPORTED")
                        || err.contains("requires macOS ARM64"),
                    "unexpected HVF error: {err}"
                );
            }
        }
    }
}
