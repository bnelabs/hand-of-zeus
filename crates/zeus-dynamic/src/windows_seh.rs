//! Windows x64 exception dispatch over frames recorded by the emulator.

use super::windows_image::forward_library;
use super::{CallFrame, DEFAULT_HEAP_BASE, EmuStopReason, WindowsModule, ZirEmulator};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use zeus_analysis::analysis::{
    Analysis, ExceptionMechanism, ExceptionSite, WindowsCppCatchableType, WindowsCppFrame,
    WindowsCppHandler,
};
use zeus_core::arch::{Architecture, PeExportTarget, PeSymbol, SymbolKind};
use zeus_formats::binary::{
    self, PePageRegion, pe_custom_handler, pe64_page_regions, pe64_relocated_code_targets,
};

#[path = "windows_cpp.rs"]
mod cpp;
#[path = "windows_exception_ptr.rs"]
mod exception_ptr;
pub(super) use exception_ptr::PointerOp;

const NONVOLATILE_GP: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
const NONVOLATILE_XMM: [&str; 10] = [
    "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];
const CONTEXT_GP: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const CONTEXT_XMM: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];
const CONTEXT_XMM_START: usize = 0x1a0;
const CONTEXT_XMM_END: usize = CONTEXT_XMM_START + CONTEXT_XMM.len() * 16;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsExceptionPhase {
    Raise,
    Rethrow,
    Vectored,
    Filter,
    Cleanup,
    Catch,
    ContinueHandler,
    Continue,
    Resume,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsExceptionEvent {
    pub phase: WindowsExceptionPhase,
    pub code: u32,
    pub address: u64,
    pub depth: usize,
    pub target: Option<u64>,
    pub disposition: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thrown_type: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WinAccess {
    Read = 0,
    Write = 1,
    Execute = 8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PageProt {
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) execute: bool,
    pub(super) guard: bool,
    pub(super) raw_protect: u32,
}

impl PageProt {
    fn from_flags(read: bool, write: bool, execute: bool) -> Self {
        let raw_protect = match (read, write, execute) {
            (false, false, false) => 0x01,
            (true, false, false) => 0x02,
            (true, true, false) | (false, true, false) => 0x04,
            (false, false, true) => 0x10,
            (true, false, true) => 0x20,
            (true, true, true) | (false, true, true) => 0x40,
        };
        Self {
            read,
            write,
            execute,
            guard: false,
            raw_protect,
        }
    }

    pub(super) fn from_win(protect: u32) -> Option<Self> {
        if protect & !0x7ff != 0 {
            return None;
        }
        let guard = protect & 0x100 != 0;
        let base = protect & 0xff;
        let (read, write, execute) = match base {
            0x01 if !guard => (false, false, false),
            0x02 => (true, false, false),
            0x04 | 0x08 => (true, true, false),
            0x10 => (false, false, true),
            0x20 => (true, false, true),
            0x40 | 0x80 => (true, true, true),
            _ => return None,
        };
        Some(Self {
            read,
            write,
            execute,
            guard,
            raw_protect: base | if guard { 0x100 } else { 0 },
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WinMemoryFault {
    AccessViolation { operation: u64, fault_address: u64 },
    GuardPage { operation: u64, fault_address: u64 },
}

#[derive(Clone)]
struct WinMemoryState {
    overrides: HashMap<u64, PageProt>,
    freed_pages: HashSet<u64>,
    code_dirty_pages: HashSet<u64>,
    executed_pages: HashSet<u64>,
    virtual_cursor: u64,
}

#[derive(Clone)]
pub(super) struct WinMemoryMap {
    pe_regions: Vec<PePageRegion>,
    extra_rw: Vec<Range<u64>>,
    state: Arc<Mutex<WinMemoryState>>,
    code_epoch: Arc<AtomicU64>,
}

impl WinMemoryMap {
    pub(super) fn from_images<'a>(
        images: impl Iterator<Item = &'a Analysis>,
        extra_rw: &[Range<u64>],
    ) -> Self {
        let mut pe_regions = Vec::new();
        for image in images {
            let mut img_regions = pe64_page_regions(&image.bytes, &image.layout);
            if img_regions.is_empty() {
                for sec in &image.layout.sections {
                    if sec.size == 0 {
                        continue;
                    }
                    let start = sec.address & !0xfff;
                    let end = sec
                        .address
                        .saturating_add(sec.size)
                        .next_multiple_of(0x1000)
                        .max(start.saturating_add(0x1000));
                    img_regions.push(PePageRegion {
                        range: start..end,
                        read: true,
                        write: sec.writable,
                        execute: sec.executable,
                    });
                }
            }
            pe_regions.extend(img_regions);
        }
        pe_regions.sort_by_key(|region| region.range.start);
        Self {
            pe_regions,
            extra_rw: extra_rw.to_vec(),
            state: Arc::new(Mutex::new(WinMemoryState {
                overrides: HashMap::new(),
                freed_pages: HashSet::new(),
                code_dirty_pages: HashSet::new(),
                executed_pages: HashSet::new(),
                virtual_cursor: 0x0000_0200_0000_0000,
            })),
            code_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(super) fn code_epoch(&self) -> u64 {
        self.code_epoch.load(Ordering::Relaxed)
    }

    pub(super) fn set_virtual_cursor(&self, addr: u64) {
        self.state.lock().expect("win memory lock").virtual_cursor = addr;
    }

    #[allow(dead_code)]
    pub(super) fn mark_code_written(&self, address: u64, len: usize) {
        let first = address & !0xfff;
        let last = address.saturating_add(len.max(1) as u64 - 1) & !0xfff;
        let mut state = self.state.lock().expect("win memory lock");
        let mut bump = false;
        let mut page = first;
        loop {
            let newly = state.code_dirty_pages.insert(page);
            if newly || state.executed_pages.contains(&page) {
                bump = true;
            }
            if page == last {
                break;
            }
            let Some(next) = page.checked_add(0x1000) else {
                break;
            };
            page = next;
        }
        if bump {
            self.code_epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn is_code_dirty(&self, address: u64) -> bool {
        self.state
            .lock()
            .expect("win memory lock")
            .code_dirty_pages
            .contains(&(address & !0xfff))
    }

    fn lookup_page_in_state(
        &self,
        state: &WinMemoryState,
        page: u64,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Option<PageProt> {
        if let Some(&prot) = state.overrides.get(&page) {
            return Some(prot);
        }
        if state.freed_pages.contains(&page) {
            return None;
        }
        if let Some(region) = self
            .pe_regions
            .iter()
            .rfind(|region| region.range.contains(&page))
        {
            return Some(PageProt::from_flags(
                region.read,
                region.write,
                region.execute,
            ));
        }
        let stack_low = stack_base.saturating_sub(0x10_0000) & !0xfff;
        let stack_high = stack_base.saturating_add(0x1000).next_multiple_of(0x1000);
        if (stack_low..stack_high).contains(&page) {
            return Some(PageProt::from_flags(true, true, false));
        }
        let heap_high = heap_cursor
            .max(DEFAULT_HEAP_BASE + 0x10_0000)
            .next_multiple_of(0x1000);
        if (DEFAULT_HEAP_BASE..heap_high).contains(&page) {
            return Some(PageProt::from_flags(true, true, false));
        }
        self.extra_rw
            .iter()
            .any(|range| range.contains(&page))
            .then(|| PageProt::from_flags(true, true, false))
    }

    pub(super) fn page_is_executable(
        &self,
        address: u64,
        stack_base: u64,
        heap_cursor: u64,
    ) -> bool {
        let state = self.state.lock().expect("win memory lock");
        self.lookup_page_in_state(&state, address & !0xfff, stack_base, heap_cursor)
            .is_some_and(|prot| prot.execute)
    }

    pub(super) fn is_overridden(&self, address: u64) -> bool {
        let page = address & !0xfff;
        let state = self.state.lock().expect("win memory lock");
        state.overrides.contains_key(&page) || state.code_dirty_pages.contains(&page)
    }

    pub(super) fn virtual_alloc(
        &self,
        req: u64,
        size: u64,
        alloc_type: u32,
        protect: u32,
    ) -> Option<u64> {
        if size == 0 || (alloc_type & 0x3000) == 0 || (alloc_type & !0x10_3000) != 0 {
            return None;
        }
        let prot = PageProt::from_win(protect)?;
        let mut state = self.state.lock().expect("win memory lock");
        let (base, span) = if req == 0 {
            let span = size.checked_add(0xfff)? & !0xfff;
            let base = state.virtual_cursor;
            state.virtual_cursor = base.checked_add(span)?.checked_add(0x1000)?;
            (base, span)
        } else {
            let base = req & !0xfff;
            let end = req.checked_add(size - 1)? & !0xfff;
            (base, end - base + 0x1000)
        };
        if span > 16 * 1024 * 1024 {
            return None;
        }
        for page in (base..base + span).step_by(0x1000) {
            state.overrides.insert(page, prot);
            state.freed_pages.remove(&page);
        }
        if prot.execute {
            self.code_epoch.fetch_add(1, Ordering::Relaxed);
        }
        Some(base)
    }

    pub(super) fn virtual_protect(
        &self,
        address: u64,
        size: u64,
        new_protect: u32,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Option<u32> {
        if size == 0 {
            return None;
        }
        let next = PageProt::from_win(new_protect)?;
        let start = address & !0xfff;
        let end = address.checked_add(size - 1)? & !0xfff;
        let pages = ((end - start) / 0x1000) + 1;
        if pages > 4096 {
            return None;
        }
        let mut state = self.state.lock().expect("win memory lock");
        let mut first_old = None;
        for page in (start..=end).step_by(0x1000) {
            let old = self.lookup_page_in_state(&state, page, stack_base, heap_cursor)?;
            if first_old.is_none() {
                first_old = Some(old.raw_protect);
            }
        }
        for page in (start..=end).step_by(0x1000) {
            state.overrides.insert(page, next);
            state.freed_pages.remove(&page);
        }
        self.code_epoch.fetch_add(1, Ordering::Relaxed);
        first_old
    }

    pub(super) fn virtual_free(&self, address: u64, size: u64, free_type: u32) -> bool {
        const MEM_DECOMMIT: u32 = 0x4000;
        const MEM_RELEASE: u32 = 0x8000;
        let base = address & !0xfff;
        let mut state = self.state.lock().expect("win memory lock");
        let removed = if free_type == MEM_RELEASE && size == 0 {
            let mut count = 0u64;
            let mut page = base;
            while state.overrides.remove(&page).is_some() {
                state.freed_pages.insert(page);
                state.code_dirty_pages.remove(&page);
                state.executed_pages.remove(&page);
                count += 1;
                let Some(next) = page.checked_add(0x1000) else {
                    break;
                };
                page = next;
            }
            count > 0
        } else if free_type == MEM_DECOMMIT && size > 0 {
            let Some(end) = address.checked_add(size - 1).map(|a| a & !0xfff) else {
                return false;
            };
            for page in (base..=end).step_by(0x1000) {
                state.overrides.remove(&page);
                state.code_dirty_pages.remove(&page);
                state.executed_pages.remove(&page);
                state.freed_pages.insert(page);
            }
            true
        } else {
            false
        };
        if removed {
            self.code_epoch.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    pub(super) fn check_access_and_track(
        &self,
        address: u64,
        len: usize,
        access: WinAccess,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Result<(), WinMemoryFault> {
        if len == 0 {
            return Ok(());
        }
        let is_non_canonical =
            |addr: u64| (0x0000_8000_0000_0000..0xFFFF_8000_0000_0000).contains(&addr);
        if is_non_canonical(address) {
            return Err(WinMemoryFault::AccessViolation {
                operation: 0,
                fault_address: u64::MAX,
            });
        }
        let Some(end_inclusive) = address.checked_add((len - 1) as u64) else {
            return Err(WinMemoryFault::AccessViolation {
                operation: 0,
                fault_address: u64::MAX,
            });
        };
        let mut state = self.state.lock().expect("win memory lock");
        let mut bump_epoch = false;
        let mut probe = address;
        loop {
            if is_non_canonical(probe) {
                return Err(WinMemoryFault::AccessViolation {
                    operation: 0,
                    fault_address: u64::MAX,
                });
            }
            let page = probe & !0xfff;
            let Some(mut prot) = self.lookup_page_in_state(&state, page, stack_base, heap_cursor)
            else {
                return Err(WinMemoryFault::AccessViolation {
                    operation: access as u64,
                    fault_address: probe,
                });
            };
            if prot.raw_protect & 0xff == 0x01 {
                return Err(WinMemoryFault::AccessViolation {
                    operation: access as u64,
                    fault_address: probe,
                });
            }
            if prot.guard {
                prot.guard = false;
                prot.raw_protect &= !0x100;
                state.overrides.insert(page, prot);
                return Err(WinMemoryFault::GuardPage {
                    operation: access as u64,
                    fault_address: probe,
                });
            }
            let allowed = match access {
                WinAccess::Read => prot.read,
                WinAccess::Write => prot.write,
                WinAccess::Execute => prot.execute,
            };
            if !allowed {
                return Err(WinMemoryFault::AccessViolation {
                    operation: access as u64,
                    fault_address: probe,
                });
            }
            match access {
                WinAccess::Execute => {
                    state.executed_pages.insert(page);
                }
                WinAccess::Write if prot.execute => {
                    let newly = state.code_dirty_pages.insert(page);
                    if newly || state.executed_pages.contains(&page) {
                        bump_epoch = true;
                    }
                }
                _ => {}
            }
            let Some(next_page) = page.checked_add(0x1000) else {
                break;
            };
            if next_page > end_inclusive {
                break;
            }
            probe = next_page;
        }
        if bump_epoch {
            self.code_epoch.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn check_access(
        &self,
        address: u64,
        len: usize,
        access: WinAccess,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Result<(), WinMemoryFault> {
        self.check_access_and_track(address, len, access, stack_base, heap_cursor)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Import {
    RaiseException,
    RtlRaiseException,
    RtlRaiseStatus,
    RtlCaptureContext,
    RtlRestoreContext,
    NtContinue,
    RtlUnwindEx,
    AddVectoredExceptionHandler,
    RemoveVectoredExceptionHandler,
    AddVectoredContinueHandler,
    RemoveVectoredContinueHandler,
    SetUnhandledExceptionFilter,
    VirtualAlloc,
    VirtualProtect,
    VirtualFree,
    LoadLibraryA,
    LoadLibraryW,
    GetModuleHandleA,
    GetModuleHandleW,
    GetProcAddress,
    IsDebuggerPresent,
    CheckRemoteDebuggerPresent,
    NtQueryInformationProcess,
    NtSetInformationThread,
    OutputDebugString,
    TlsAlloc,
    TlsGetValue,
    TlsSetValue,
    TlsFree,
    GetProcessHeap,
    HeapAlloc,
    HeapFree,
    HeapReAlloc,
    GetLastError,
    SetLastError,
    GetCurrentProcess,
    GetCurrentProcessId,
    GetCurrentThreadId,
    GetTickCount,
    GetTickCount64,
    QueryPerformanceCounter,
    GetSystemTimeAsFileTime,
    IsProcessorFeaturePresent,
    InitializeCriticalSection,
    EnterCriticalSection,
    LeaveCriticalSection,
    DeleteCriticalSection,
    EncodePointer,
    DecodePointer,
    CrtMalloc,
    CrtCalloc,
    CrtFree,
    CrtMemcpy,
    CrtMemset,
    CrtStrlen,
    SetErrorMode,
    CxxThrowException,
    RethrowExceptionPtr,
    ExceptionPtr(PointerOp),
    ExitProcess,
    External,
    Unmodeled,
}

#[derive(Clone, Copy)]
enum ExportName<'a> {
    Name(&'a str),
    Ordinal(u32),
}

#[derive(Default)]
struct Exports<'a> {
    names: BTreeMap<&'a str, &'a PeExportTarget>,
    ordinals: BTreeMap<u32, &'a PeExportTarget>,
}

enum Binding {
    Address(u64),
    Model(Import),
}

fn bind_import<'a>(
    exports: &BTreeMap<String, Exports<'a>>,
    mut library: String,
    mut name: ExportName<'a>,
) -> Option<Binding> {
    // A bounded walk covers forwarding chains and fails closed on cycles.
    for _ in 0..super::MAX_WINDOWS_MODULES {
        let target = exports.get(&library).and_then(|image| match name {
            ExportName::Name(name) => image.names.get(name),
            ExportName::Ordinal(ordinal) => image.ordinals.get(&ordinal),
        });
        match target {
            Some(PeExportTarget::Address(address)) => return Some(Binding::Address(*address)),
            Some(PeExportTarget::Forward {
                library: next,
                symbol,
            }) => {
                library = forward_library(next);
                name = match symbol {
                    PeSymbol::Name(name) => ExportName::Name(name),
                    PeSymbol::Ordinal(number) => ExportName::Ordinal(*number),
                };
            }
            None => {
                let ExportName::Name(name) = name else {
                    return None;
                };
                let kernel = matches!(library.as_str(), "kernel32.dll" | "kernelbase.dll");
                let ntdll = library == "ntdll.dll";
                let model = match name {
                    "RaiseException" if kernel => Import::RaiseException,
                    "RtlRaiseException" if ntdll => Import::RtlRaiseException,
                    "RtlRaiseStatus" if ntdll => Import::RtlRaiseStatus,
                    "RtlCaptureContext" if ntdll => Import::RtlCaptureContext,
                    "RtlRestoreContext" if ntdll => Import::RtlRestoreContext,
                    "NtContinue" | "ZwContinue" if ntdll => Import::NtContinue,
                    "RtlUnwindEx" if ntdll => Import::RtlUnwindEx,
                    "AddVectoredExceptionHandler" if kernel => Import::AddVectoredExceptionHandler,
                    "RtlAddVectoredExceptionHandler" if ntdll => {
                        Import::AddVectoredExceptionHandler
                    }
                    "RemoveVectoredExceptionHandler" if kernel => {
                        Import::RemoveVectoredExceptionHandler
                    }
                    "RtlRemoveVectoredExceptionHandler" if ntdll => {
                        Import::RemoveVectoredExceptionHandler
                    }
                    "AddVectoredContinueHandler" if kernel => Import::AddVectoredContinueHandler,
                    "RtlAddVectoredContinueHandler" if ntdll => Import::AddVectoredContinueHandler,
                    "RemoveVectoredContinueHandler" if kernel => {
                        Import::RemoveVectoredContinueHandler
                    }
                    "RtlRemoveVectoredContinueHandler" if ntdll => {
                        Import::RemoveVectoredContinueHandler
                    }
                    "SetUnhandledExceptionFilter" if kernel => Import::SetUnhandledExceptionFilter,
                    "VirtualAlloc" if kernel => Import::VirtualAlloc,
                    "VirtualProtect" if kernel => Import::VirtualProtect,
                    "VirtualFree" if kernel => Import::VirtualFree,
                    "LoadLibraryA" if kernel => Import::LoadLibraryA,
                    "LoadLibraryW" if kernel => Import::LoadLibraryW,
                    "GetModuleHandleA" if kernel => Import::GetModuleHandleA,
                    "GetModuleHandleW" if kernel => Import::GetModuleHandleW,
                    "GetProcAddress" if kernel => Import::GetProcAddress,
                    "IsDebuggerPresent" if kernel => Import::IsDebuggerPresent,
                    "CheckRemoteDebuggerPresent" if kernel => Import::CheckRemoteDebuggerPresent,
                    "NtQueryInformationProcess" | "ZwQueryInformationProcess" if ntdll => {
                        Import::NtQueryInformationProcess
                    }
                    "NtSetInformationThread" | "ZwSetInformationThread" if ntdll => {
                        Import::NtSetInformationThread
                    }
                    "OutputDebugStringA" | "OutputDebugStringW" if kernel => {
                        Import::OutputDebugString
                    }
                    "TlsAlloc" | "FlsAlloc" if kernel => Import::TlsAlloc,
                    "TlsGetValue" | "FlsGetValue" if kernel => Import::TlsGetValue,
                    "TlsSetValue" | "FlsSetValue" if kernel => Import::TlsSetValue,
                    "TlsFree" | "FlsFree" if kernel => Import::TlsFree,
                    "GetProcessHeap" if kernel => Import::GetProcessHeap,
                    "HeapAlloc" if kernel => Import::HeapAlloc,
                    "RtlAllocateHeap" if ntdll => Import::HeapAlloc,
                    "HeapFree" if kernel => Import::HeapFree,
                    "RtlFreeHeap" if ntdll => Import::HeapFree,
                    "HeapReAlloc" if kernel => Import::HeapReAlloc,
                    "RtlReAllocateHeap" if ntdll => Import::HeapReAlloc,
                    "GetLastError" if kernel => Import::GetLastError,
                    "RtlGetLastWin32Error" if ntdll => Import::GetLastError,
                    "SetLastError" if kernel => Import::SetLastError,
                    "RtlSetLastWin32Error" if ntdll => Import::SetLastError,
                    "GetCurrentProcess" if kernel => Import::GetCurrentProcess,
                    "GetCurrentProcessId" if kernel => Import::GetCurrentProcessId,
                    "GetCurrentThreadId" if kernel => Import::GetCurrentThreadId,
                    "GetTickCount" if kernel => Import::GetTickCount,
                    "GetTickCount64" if kernel => Import::GetTickCount64,
                    "QueryPerformanceCounter" if kernel => Import::QueryPerformanceCounter,
                    "GetSystemTimeAsFileTime" if kernel => Import::GetSystemTimeAsFileTime,
                    "IsProcessorFeaturePresent" if kernel => Import::IsProcessorFeaturePresent,
                    "InitializeCriticalSection" | "InitializeCriticalSectionAndSpinCount"
                        if kernel =>
                    {
                        Import::InitializeCriticalSection
                    }
                    "EnterCriticalSection" if kernel => Import::EnterCriticalSection,
                    "LeaveCriticalSection" if kernel => Import::LeaveCriticalSection,
                    "DeleteCriticalSection" if kernel => Import::DeleteCriticalSection,
                    "EncodePointer" if kernel => Import::EncodePointer,
                    "RtlEncodePointer" if ntdll => Import::EncodePointer,
                    "DecodePointer" if kernel => Import::DecodePointer,
                    "RtlDecodePointer" if ntdll => Import::DecodePointer,
                    "SetErrorMode" if kernel => Import::SetErrorMode,
                    "ExitProcess" if kernel => Import::ExitProcess,
                    "_CxxThrowException"
                        if library.starts_with("vcruntime") || library.starts_with("msvcr") =>
                    {
                        Import::CxxThrowException
                    }
                    _ if library.starts_with("msvcp") => exception_ptr::import(name)?,
                    _ => return None,
                };
                return Some(Binding::Model(model));
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
pub(super) struct UnwindRequest {
    pub(super) target_frame: u64,
    pub(super) target_ip: u64,
    pub(super) record_ptr: u64,
    pub(super) return_value: u64,
}

pub(super) struct Runtime<'image> {
    pub(super) root: &'image Analysis,
    modules: &'image [WindowsModule],
    extra: Vec<&'image Analysis>,
    imports: BTreeMap<u64, Import>,
    linked_slots: BTreeSet<u64>,
    relocated_entries: OnceCell<BTreeSet<u64>>,
    pub(super) exception_ptrs: exception_ptr::ExceptionPtrs,
    pub(super) memory: WinMemoryMap,
    veh: RefCell<Vec<(u64, u64)>>,
    vch: RefCell<Vec<(u64, u64)>>,
    top_level_filter: Cell<u64>,
    pending_unwind: RefCell<Option<UnwindRequest>>,
    next_handle: Cell<u64>,
    error_mode: Cell<u32>,
    has_static_unwind_handlers: bool,
}

fn image_has_static_unwind(image: &Analysis) -> bool {
    let slice = if image.layout.slice.is_empty() {
        &image.bytes[..]
    } else {
        image.bytes.get(image.layout.slice.clone()).unwrap_or(&[])
    };
    if slice.len() < 0x40 {
        return false;
    }
    let Ok(pe_bytes) = slice[0x3c..0x40].try_into() else {
        return false;
    };
    let pe_off = u32::from_le_bytes(pe_bytes) as usize;
    if slice.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return false;
    }
    let opt_off = pe_off + 24;
    let Some(magic_bytes) = slice.get(opt_off..opt_off + 2) else {
        return false;
    };
    if magic_bytes != [0x0b, 0x02] {
        return false;
    }
    let Some(nd_bytes) = slice.get(opt_off + 108..opt_off + 112) else {
        return false;
    };
    let Ok(nd_arr) = nd_bytes.try_into() else {
        return false;
    };
    if u32::from_le_bytes(nd_arr) <= 3 {
        return false;
    }
    let dir_off = opt_off + 112 + 3 * 8;
    let Some(dir_bytes) = slice.get(dir_off..dir_off + 8) else {
        return false;
    };
    let (Ok(rva_arr), Ok(sz_arr)) = (dir_bytes[0..4].try_into(), dir_bytes[4..8].try_into()) else {
        return false;
    };
    u32::from_le_bytes(rva_arr) != 0 && u32::from_le_bytes(sz_arr) != 0
}

impl<'image> Runtime<'image> {
    #[allow(dead_code)]
    pub(super) fn for_images(
        analysis: &'image Analysis,
        modules: &'image [WindowsModule],
        emu: &mut ZirEmulator,
    ) -> Option<Self> {
        Self::for_workspace_images(analysis, modules, &[], emu)
    }

    pub(super) fn for_workspace_images(
        analysis: &'image Analysis,
        modules: &'image [WindowsModule],
        extra: &[&'image Analysis],
        emu: &mut ZirEmulator,
    ) -> Option<Self> {
        if analysis.layout.format != "PE" || analysis.layout.architecture != Architecture::X86_64 {
            return None;
        }
        let exports: BTreeMap<_, _> = modules
            .iter()
            .map(|module| {
                let mut image = Exports::default();
                for export in &module.analysis().layout.pe_exports {
                    image.ordinals.insert(export.ordinal, &export.target);
                    for name in &export.names {
                        image.names.insert(name.as_str(), &export.target);
                    }
                }
                (module.name().to_ascii_lowercase(), image)
            })
            .collect();
        let mut imports = BTreeMap::new();
        let mut linked_slots = BTreeSet::new();
        for image in std::iter::once(analysis)
            .chain(modules.iter().map(WindowsModule::analysis))
            .chain(extra.iter().copied())
        {
            for sym in image
                .layout
                .symbols
                .iter()
                .filter(|sym| sym.kind == SymbolKind::Import)
            {
                let (Some(slot), Some((library, name))) = (sym.address, sym.name.split_once('!'))
                else {
                    continue;
                };
                if emu.ram_overlay.contains_key(slot) && modules.is_empty() && !extra.is_empty() {
                    linked_slots.insert(slot);
                    continue;
                }
                let name = image
                    .layout
                    .pe_ordinal_imports
                    .get(&slot)
                    .map_or(ExportName::Name(name), |&ordinal| {
                        ExportName::Ordinal(u32::from(ordinal))
                    });
                let import = match bind_import(&exports, library.to_ascii_lowercase(), name) {
                    Some(Binding::Address(target)) => {
                        linked_slots.insert(slot);
                        seed_import(emu, slot, target);
                        continue;
                    }
                    Some(Binding::Model(import)) => import,
                    None if !modules.is_empty() => Import::Unmodeled,
                    None => Import::External,
                };
                imports.insert(slot, import);
                seed_import(emu, slot, slot);
            }
        }
        let has_static_unwind_handlers = std::iter::once(analysis)
            .chain(modules.iter().map(WindowsModule::analysis))
            .chain(extra.iter().copied())
            .any(image_has_static_unwind);
        let memory = WinMemoryMap::from_images(
            std::iter::once(analysis)
                .chain(modules.iter().map(WindowsModule::analysis))
                .chain(extra.iter().copied()),
            &emu.win_extra_rw,
        );
        Some(Self {
            root: analysis,
            modules,
            extra: extra.to_vec(),
            imports,
            linked_slots,
            relocated_entries: OnceCell::new(),
            exception_ptrs: exception_ptr::ExceptionPtrs::default(),
            memory,
            veh: RefCell::new(Vec::new()),
            vch: RefCell::new(Vec::new()),
            top_level_filter: Cell::new(0),
            pending_unwind: RefCell::new(None),
            next_handle: Cell::new(1),
            error_mode: Cell::new(0),
            has_static_unwind_handlers,
        })
    }

    pub(super) fn has_active_exception_handlers(&self) -> bool {
        self.has_static_unwind_handlers
            || !self.veh.borrow().is_empty()
            || !self.vch.borrow().is_empty()
            || self.top_level_filter.get() != 0
    }

    pub(super) fn set_unhandled_exception_filter(&self, filter: u64) -> u64 {
        self.top_level_filter.replace(filter)
    }

    pub(super) fn request_unwind(&self, request: UnwindRequest) {
        *self.pending_unwind.borrow_mut() = Some(request);
    }

    pub(super) fn take_unwind(&self) -> Option<UnwindRequest> {
        self.pending_unwind.borrow_mut().take()
    }

    pub(super) fn add_vectored(&self, continue_handler: bool, first: u64, handler: u64) -> u64 {
        if handler == 0 {
            return 0;
        }
        let handle = self.next_handle.get();
        self.next_handle.set(handle.wrapping_add(1).max(1));
        let list = if continue_handler {
            &self.vch
        } else {
            &self.veh
        };
        let mut guard = list.borrow_mut();
        if first != 0 {
            guard.insert(0, (handle, handler));
        } else {
            guard.push((handle, handler));
        }
        handle
    }

    pub(super) fn remove_vectored(&self, continue_handler: bool, handle: u64) -> u64 {
        let list = if continue_handler {
            &self.vch
        } else {
            &self.veh
        };
        let mut guard = list.borrow_mut();
        let before = guard.len();
        guard.retain(|(id, _)| *id != handle);
        u64::from(guard.len() < before)
    }

    pub(super) fn set_error_mode(&self, mode: u32) -> u32 {
        self.error_mode.replace(mode)
    }

    pub(super) fn executable_entry(&self, address: u64) -> bool {
        self.analysis(address).is_some_and(|image| {
            image.layout.section(address).is_some_and(|section| {
                section.executable
                    && section.contains_file_address(address)
                    && !section.name.contains("stubs")
            })
        })
    }

    pub(super) fn analysis(&self, address: u64) -> Option<&'image Analysis> {
        if self.root.layout.section(address).is_some() {
            return Some(self.root);
        }
        if let Some(found) = self
            .modules
            .iter()
            .find(|module| module.mapped_range().contains(&address))
            .map(WindowsModule::analysis)
        {
            return Some(found);
        }
        self.extra
            .iter()
            .copied()
            .find(|image| image.layout.section(address).is_some())
    }

    pub(super) fn shared_runtime_frame(&self, from: u64, to: u64) -> bool {
        self.analysis(from).is_some_and(|image| {
            binary::pe_shared_runtime_frame(&image.bytes, &image.layout, from, to)
        })
    }

    pub(super) fn import(&self, target: u64) -> Option<Import> {
        self.imports.get(&target).copied()
    }

    pub(super) fn relocated_entry(&self, address: u64) -> bool {
        self.analysis(address)
            .and_then(|image| image.layout.section(address))
            .is_some_and(|section| section.executable)
            && self
                .relocated_entries
                .get_or_init(|| {
                    std::iter::once(self.root)
                        .chain(self.modules.iter().map(WindowsModule::analysis))
                        .flat_map(|image| pe64_relocated_code_targets(&image.bytes, &image.layout))
                        .collect()
                })
                .contains(&address)
    }

    pub(super) fn import_target(&self, emu: &ZirEmulator, target: u64) -> u64 {
        if self.imports.contains_key(&target)
            || (self.imports.is_empty() && self.linked_slots.is_empty())
        {
            return target;
        }
        let Some(slot) = self.thunk_slot(target) else {
            return target;
        };
        if !self.linked_slots.contains(&slot) && !self.imports.contains_key(&slot) {
            return target;
        }
        let value = emu.read_int(slot, 8);
        if value == slot || self.linked_slots.contains(&slot) {
            value
        } else {
            target
        }
    }

    fn thunk_slot(&self, target: u64) -> Option<u64> {
        let analysis = self.analysis(target)?;
        if !analysis.layout.section(target)?.executable {
            return None;
        }
        let entry = image_bytes(analysis, target)?;
        let prefix = if entry.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
            4
        } else {
            0
        };
        if entry.get(prefix..prefix + 2)? != [0xff, 0x25] {
            return None;
        }
        let distance = i32::from_le_bytes(entry.get(prefix + 2..prefix + 6)?.try_into().ok()?);
        target
            .checked_add((prefix + 6) as u64)?
            .checked_add_signed(i64::from(distance))
    }

    pub(super) fn unmodeled_import(&self, target: u64) -> EmuStopReason {
        let name = self.analysis(target).and_then(|image| {
            image
                .layout
                .symbols
                .iter()
                .find(|symbol| symbol.kind == SymbolKind::Import && symbol.address == Some(target))
                .map(|symbol| symbol.name.as_str())
        });
        EmuStopReason::Halted(match name {
            Some(name) => format!("Unresolved Win64 import {name} at 0x{target:X}."),
            None => format!("Unresolved Win64 import at 0x{target:X}."),
        })
    }
}

fn seed_import(emu: &mut ZirEmulator, slot: u64, target: u64) {
    if (0..8).all(|offset| !emu.ram_overlay.contains_key(slot.wrapping_add(offset))) {
        emu.seed_memory(slot, &target.to_le_bytes());
    }
}

#[derive(Clone)]
pub(super) struct Registers {
    pub(super) sp: u64,
    gp: [u64; NONVOLATILE_GP.len()],
    xmm: [(u64, u64); NONVOLATILE_XMM.len()],
}

impl Registers {
    pub(super) fn read(emu: &ZirEmulator) -> Self {
        Self {
            sp: emu.get_reg("rsp"),
            gp: NONVOLATILE_GP.map(|reg| emu.get_reg(reg)),
            xmm: NONVOLATILE_XMM.map(|reg| {
                (
                    emu.get_reg(reg),
                    emu.register_high_halves.get(reg).copied().unwrap_or(0),
                )
            }),
        }
    }

    pub(super) fn restore(&self, emu: &mut ZirEmulator) {
        emu.set_reg("rsp", self.sp);
        for (&name, &value) in NONVOLATILE_GP.iter().zip(&self.gp) {
            emu.set_reg(name, value);
        }
        for (&name, &(low, high)) in NONVOLATILE_XMM.iter().zip(&self.xmm) {
            emu.set_reg(name, low);
            if high != 0 {
                emu.register_high_halves.insert(name.to_owned(), high);
            }
        }
    }

    fn establisher(&self, header: u8) -> Option<u64> {
        let base = match header & 15 {
            0 => return (header == 0).then_some(self.sp),
            3 => self.gp[0],
            5 => self.gp[1],
            6 => self.gp[2],
            7 => self.gp[3],
            reg @ 12..=15 => self.gp[usize::from(reg - 8)],
            _ => return None,
        };
        base.checked_sub(u64::from(header >> 4) * 16)
    }
}

fn image_bytes(analysis: &Analysis, address: u64) -> Option<&[u8]> {
    let section = analysis.layout.section(address)?;
    let image = analysis.bytes.get(analysis.layout.slice.clone())?;
    section
        .bytes(image)
        .get(usize::try_from(address.checked_sub(section.address)?).ok()?..)
}

struct ActiveFrame<'a> {
    function: u64,
    control_pc: u64,
    depth: usize,
    registers: Registers,
    language: Language,
    establisher: u64,
    active_catch: Option<&'a CppCatch>,
    suspended_catch: Option<&'a CppCatch>,
    catch_object_retained: bool,
}

enum Language {
    C(Vec<ExceptionSite>),
    Cpp { frame: WindowsCppFrame, flags: u8 },
    Custom(zeus_formats::binary::PeCustomHandler),
}

fn active_frame<'a>(
    analysis: &Analysis,
    site: FrameSite,
    depth: usize,
    registers: Registers,
    callers: &'a [CallFrame],
) -> Result<Option<ActiveFrame<'a>>, EmuStopReason> {
    let FrameSite {
        function,
        control_pc,
    } = site;
    let Some(segment) = binary::pe_runtime_segment(&analysis.layout, function) else {
        return Ok(None);
    };
    let unsupported = || {
        EmuStopReason::Halted(format!(
            "Windows exception dispatch could not model the unwind data for 0x{function:X}."
        ))
    };
    let (flags, frame_header) =
        binary::pe_dispatch_header(&analysis.bytes, &analysis.layout, segment)
            .ok_or_else(unsupported)?;
    if flags == 0 {
        return Ok(None);
    }
    let language = if let Some(frame) = analysis.windows_cpp_frame(segment, control_pc) {
        let frame = frame
            .map_err(|error| EmuStopReason::Halted(format!("{error} at 0x{control_pc:X}.")))?;
        Language::Cpp { frame, flags }
    } else if let Some(custom) = pe_custom_handler(&analysis.bytes, &analysis.layout, segment) {
        Language::Custom(custom)
    } else {
        let sites = binary::pe_c_dispatch_sites(&analysis.bytes, &analysis.layout, segment)
            .ok_or_else(unsupported)?;
        let sites: Vec<_> = sites
            .into_iter()
            .filter(|site| {
                site.range.contains(&control_pc)
                    && match site.mechanism {
                        ExceptionMechanism::WindowsExcept { .. } => flags & 1 != 0,
                        ExceptionMechanism::WindowsFinally { .. } => flags & 2 != 0,
                        _ => false,
                    }
            })
            .collect();
        if sites.is_empty() {
            return Ok(None);
        }
        Language::C(sites)
    };
    let active_catch = depth
        .checked_sub(1)
        .and_then(|caller| callers.get(caller))
        .and_then(CallFrame::cpp_catch)
        .filter(|catch| catch.handler.address == function);
    let suspended_catch = callers.get(depth).and_then(CallFrame::cpp_catch);
    let catch_object_retained =
        suspended_catch.is_some_and(|catch| catch.exception.retained_by(&callers[..depth]));
    let establisher = active_catch
        .or(suspended_catch)
        .map(|catch| catch.establisher)
        .or_else(|| registers.establisher(frame_header))
        .ok_or_else(unsupported)?;
    Ok(Some(ActiveFrame {
        function,
        control_pc,
        depth,
        registers,
        language,
        establisher,
        active_catch,
        suspended_catch,
        catch_object_retained,
    }))
}

#[derive(Clone, Copy)]
struct FrameSite {
    function: u64,
    control_pc: u64,
}

pub(super) struct ResumeTarget {
    pub(super) rip: u64,
    pub(super) new_rsp: u64,
    pub(super) rsp_changed: bool,
    pub(super) rbp_changed: bool,
}

pub(super) enum Dispatch {
    Continue(ResumeTarget),
    Catch {
        function: u64,
        landing: u64,
        depth: usize,
        code: u32,
        registers: Box<Registers>,
    },
    DirectUnwind {
        depth: usize,
        landing: u64,
        return_value: u64,
        registers: Box<Registers>,
    },
    CppCatch(Box<CppCatch>),
    Escaped(Exception),
}

pub(super) struct RaiseSite {
    pub(super) function: u64,
    pub(super) address: u64,
    pub(super) control_pc: u64,
    pub(super) kind: RaiseKind,
}

pub(super) enum RaiseKind {
    Software,
    RtlRaise,
    RtlStatus,
    Cpp,
    Saved,
    Hardware { code: u32, arguments: Vec<u64> },
}

#[derive(Clone)]
pub(super) struct Exception {
    code: u32,
    flags: u32,
    address: u64,
    arguments: Vec<u64>,
    cpp: Option<Arc<cpp::ThrownObject>>,
}

impl Exception {
    pub(super) fn code(&self) -> u32 {
        self.code
    }

    fn read(
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        site: &RaiseSite,
        callers: &[CallFrame],
        max_call_depth: usize,
    ) -> Result<(Self, WindowsExceptionPhase), EmuStopReason> {
        let address = site.address;
        if let RaiseKind::Hardware { code, arguments } = &site.kind {
            return Ok((
                Self {
                    code: *code,
                    flags: 0,
                    address,
                    arguments: arguments.clone(),
                    cpp: None,
                },
                WindowsExceptionPhase::Raise,
            ));
        }
        if matches!(site.kind, RaiseKind::RtlRaise) {
            let record_ptr = emu.get_reg("rcx");
            let code = emu.read_int(record_ptr, 4) as u32;
            let flags = emu.read_int(record_ptr.wrapping_add(4), 4) as u32;
            let rec_addr = emu.read_int(record_ptr.wrapping_add(16), 8);
            let count = usize::try_from(emu.read_int(record_ptr.wrapping_add(24), 4))
                .expect("u32 fits usize");
            if count > 15 {
                return Err(EmuStopReason::Halted(
                    "Unsupported RtlRaiseException argument count.".into(),
                ));
            }
            let arguments = (0..count)
                .map(|i| emu.read_int(record_ptr.wrapping_add(32 + (i * 8) as u64), 8))
                .collect();
            return Ok((
                Self {
                    code,
                    flags,
                    address: if rec_addr != 0 {
                        rec_addr
                    } else {
                        site.control_pc
                    },
                    arguments,
                    cpp: None,
                },
                WindowsExceptionPhase::Raise,
            ));
        }
        if matches!(site.kind, RaiseKind::RtlStatus) {
            return Ok((
                Self {
                    code: emu.get_reg("rcx") as u32,
                    flags: 1,
                    address: site.control_pc,
                    arguments: Vec::new(),
                    cpp: None,
                },
                WindowsExceptionPhase::Raise,
            ));
        }
        if matches!(site.kind, RaiseKind::Saved) {
            let (mut exception, phase) =
                match runtime
                    .exception_ptrs
                    .rethrow(emu, runtime, max_call_depth)?
                {
                    ExceptionCopy::Copied(exception) => (exception, WindowsExceptionPhase::Rethrow),
                    ExceptionCopy::Replacement(exception) => {
                        (exception, WindowsExceptionPhase::Raise)
                    }
                };
            exception.address = address;
            return Ok((exception, phase));
        }
        if matches!(site.kind, RaiseKind::Cpp) {
            let object = emu.get_reg("rcx");
            let info = emu.get_reg("rdx");
            if object == 0 && info == 0 {
                let mut exception = Self::current(callers).cloned().ok_or_else(|| {
                    EmuStopReason::Halted("C++ rethrow requires an active catch.".into())
                })?;
                exception.address = address;
                return Ok((exception, WindowsExceptionPhase::Rethrow));
            }
            return Ok((
                Self::from_cpp(runtime, address, object, info)?,
                WindowsExceptionPhase::Raise,
            ));
        }
        let flags = emu.get_reg("rdx") as u32;
        let count = usize::try_from(emu.get_reg("r8") as u32).expect("u32 fits usize");
        let pointer = emu.get_reg("r9");
        if flags & !1 != 0 || count > 15 || (count != 0 && pointer == 0) {
            return Err(EmuStopReason::Halted(
                "Unsupported RaiseException flags or arguments.".into(),
            ));
        }
        let arguments = (0..count)
            .map(|i| emu.read_int(pointer.wrapping_add((i * 8) as u64), 8))
            .collect();
        Ok((
            Self {
                code: emu.get_reg("rcx") as u32,
                flags,
                address,
                arguments,
                cpp: None,
            },
            WindowsExceptionPhase::Raise,
        ))
    }

    fn current(callers: &[CallFrame]) -> Option<&Self> {
        callers
            .iter()
            .rev()
            .find_map(|frame| frame.cpp_catch().map(|catch| &catch.exception))
    }

    fn from_cpp(
        runtime: &Runtime<'_>,
        address: u64,
        object: u64,
        info: u64,
    ) -> Result<Self, EmuStopReason> {
        let analysis = runtime.analysis(info).ok_or_else(|| {
            EmuStopReason::Halted(format!(
                "C++ ThrowInfo at 0x{info:X} is outside the mapped images."
            ))
        })?;
        Ok(Self {
            code: cpp::EXCEPTION_CODE,
            flags: 1,
            address,
            arguments: vec![
                cpp::FRAME_MAGIC,
                object,
                info,
                analysis.layout.image_base.unwrap_or_default(),
            ],
            cpp: Some(Arc::new(cpp::ThrownObject::read(analysis, object, info)?)),
        })
    }

    fn copied(
        &self,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
    ) -> Result<ExceptionCopy<Self>, EmuStopReason> {
        let mut copy = self.clone();
        copy.address = 0;
        copy.flags |= 1;
        if let Some(object) = &self.cpp {
            let object = match object.copied(emu, runtime, max_call_depth)? {
                ExceptionCopy::Copied(object) => object,
                ExceptionCopy::Replacement(exception) => {
                    return Ok(ExceptionCopy::Replacement(exception));
                }
            };
            copy.arguments[1] = object.address;
            copy.cpp = Some(Arc::new(object));
        }
        Ok(ExceptionCopy::Copied(copy))
    }

    fn retain_copy_escape(mut self, emu: &mut ZirEmulator) -> Result<Self, EmuStopReason> {
        if let Some(object) = &self.cpp {
            let owned = object.retain_trivial_escape(emu)?;
            self.arguments[1] = owned.address;
            self.cpp = Some(Arc::new(owned));
        }
        self.address = 0;
        self.flags |= 1;
        Ok(self)
    }

    fn record(&self) -> [u8; 152] {
        // EXCEPTION_RECORD64 places the parameter array at byte 32.
        let mut record = [0u8; 152];
        record[..4].copy_from_slice(&self.code.to_le_bytes());
        record[4..8].copy_from_slice(&self.flags.to_le_bytes());
        record[16..24].copy_from_slice(&self.address.to_le_bytes());
        record[24..28].copy_from_slice(&(self.arguments.len() as u32).to_le_bytes());
        for (slot, value) in record[32..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(&self.arguments)
        {
            *slot = value.to_le_bytes();
        }
        record
    }

    fn event(
        &self,
        emu: &mut ZirEmulator,
        phase: WindowsExceptionPhase,
        address: u64,
        depth: usize,
        target: Option<u64>,
        disposition: Option<i32>,
    ) {
        if emu.exception_events.len() == 8192 {
            emu.exception_events_truncated = true;
            return;
        }
        emu.exception_events.push(WindowsExceptionEvent {
            phase,
            code: self.code,
            address,
            depth,
            target,
            disposition,
            thrown_type: self
                .cpp
                .as_ref()
                .and_then(|object| object.metadata.types.first())
                .and_then(|ty| ty.descriptor.type_name.clone()),
        });
    }

    fn destroy(
        &self,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
        registers: &Registers,
    ) -> Result<(), EmuStopReason> {
        if let Some(object) = &self.cpp
            && let Some(destroy) = object.metadata.destructor
        {
            emu.run_windows_funclet(
                runtime,
                max_call_depth,
                registers,
                destroy,
                [object.address, 0, 0, 0],
            )?;
        }
        Ok(())
    }

    fn same_object(&self, other: &Self) -> bool {
        match (&self.cpp, &other.cpp) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    fn retained_by(&self, callers: &[CallFrame]) -> bool {
        self.cpp.is_some()
            && callers.iter().any(|frame| {
                frame
                    .cpp_catch()
                    .is_some_and(|catch| catch.exception.same_object(self))
            })
    }
}

pub(super) enum ExceptionCopy<T> {
    Copied(T),
    Replacement(Exception),
}

struct ExceptionPointers {
    address: u64,
    record_address: u64,
    context_address: u64,
    context: [u8; 0x4d0],
}

pub(super) fn capture_context(emu: &ZirEmulator, rip: u64) -> [u8; 0x4d0] {
    // AMD64 CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS.
    // The scalar floating-point model uses the reset MXCSR.
    let mut context = [0u8; 0x4d0];
    context[0x30..0x34].copy_from_slice(&0x0010_001bu32.to_le_bytes());
    context[0x34..0x38].copy_from_slice(&0x1f80u32.to_le_bytes());
    context[0x100..0x102].copy_from_slice(&0x037fu16.to_le_bytes());
    context[0x118..0x11c].copy_from_slice(&0x1f80u32.to_le_bytes());
    let mut status = zeus_ir::x86::architectural_status(emu.get_reg("x86_flags"));
    if emu.x86_trap_flag {
        status |= 0x100;
    }
    if emu.x86_resume_flag {
        status |= 0x1_0000;
    }
    context[0x44..0x48].copy_from_slice(&status.to_le_bytes());
    for (i, dr) in emu.x86_dr.into_iter().enumerate() {
        let off = 0x48 + i * 8;
        context[off..off + 8].copy_from_slice(&dr.to_le_bytes());
    }
    context[0x68..0x70].copy_from_slice(&emu.x86_dr6.to_le_bytes());
    context[0x70..0x78].copy_from_slice(&emu.x86_dr7.to_le_bytes());
    for (slot, name) in context[0x78..0xf8]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(CONTEXT_GP)
    {
        *slot = emu.get_reg(name).to_le_bytes();
    }
    context[0xf8..0x100].copy_from_slice(&rip.to_le_bytes());
    for (slot, name) in context[CONTEXT_XMM_START..CONTEXT_XMM_END]
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(CONTEXT_XMM)
    {
        *slot = emu
            .read_vector_value(&zeus_ir::VarNode::reg(name, 16))
            .to_le_bytes();
    }
    context
}

fn apply_context(
    emu: &mut ZirEmulator,
    prev_status: u32,
    bytes: &[u8; 0x4d0],
    baseline: Option<&[u8; 0x4d0]>,
) -> Result<ResumeTarget, EmuStopReason> {
    let old_rsp = emu.get_reg("rsp");
    let old_rbp = emu.get_reg("rbp");
    let next_status = u32::from_le_bytes(bytes[0x44..0x48].try_into().expect("EFLAGS field"));
    let flags = zeus_ir::x86::edit_architectural_status(
        emu.get_reg("x86_flags"),
        prev_status & !0x1_0100,
        next_status & !0x1_0100,
    )
    .ok_or_else(|| {
        EmuStopReason::Halted("The Windows context edit modified unmodeled EFLAGS bits.".into())
    })?;
    emu.set_reg("x86_flags", flags);
    emu.x86_trap_flag = (next_status & 0x100) != 0;
    emu.x86_resume_flag = (next_status & 0x1_0000) != 0;
    if baseline.is_none_or(|orig| bytes[0x48..0x78] != orig[0x48..0x78]) {
        for (i, dr) in emu.x86_dr.iter_mut().enumerate() {
            let off = 0x48 + i * 8;
            *dr = u64::from_le_bytes(bytes[off..off + 8].try_into().expect("DR field"));
        }
        emu.x86_dr6 = u64::from_le_bytes(bytes[0x68..0x70].try_into().expect("DR6 field"));
        emu.x86_dr7 = u64::from_le_bytes(bytes[0x70..0x78].try_into().expect("DR7 field"));
    }
    for (idx, (name, raw)) in CONTEXT_GP
        .into_iter()
        .zip(bytes[0x78..0xf8].as_chunks::<8>().0)
        .enumerate()
    {
        if baseline.is_none_or(|orig| raw != &orig[0x78 + idx * 8..0x80 + idx * 8]) {
            emu.set_reg(name, u64::from_le_bytes(*raw));
        }
    }
    for (idx, (name, raw)) in CONTEXT_XMM
        .into_iter()
        .zip(
            bytes[CONTEXT_XMM_START..CONTEXT_XMM_END]
                .as_chunks::<16>()
                .0,
        )
        .enumerate()
    {
        let start = CONTEXT_XMM_START + idx * 16;
        if baseline.is_none_or(|orig| raw != &orig[start..start + 16]) {
            emu.write_vector_value(&zeus_ir::VarNode::reg(name, 16), u128::from_le_bytes(*raw));
        }
    }
    let new_rsp = emu.get_reg("rsp");
    let new_rbp = emu.get_reg("rbp");
    Ok(ResumeTarget {
        rip: u64::from_le_bytes(bytes[0xf8..0x100].try_into().expect("RIP field")),
        new_rsp,
        rsp_changed: new_rsp != old_rsp,
        rbp_changed: new_rbp != old_rbp,
    })
}

pub(super) fn restore_context(
    emu: &mut ZirEmulator,
    bytes: &[u8; 0x4d0],
) -> Result<ResumeTarget, EmuStopReason> {
    let prev_status = zeus_ir::x86::architectural_status(emu.get_reg("x86_flags"));
    apply_context(emu, prev_status, bytes, None)
}

impl ExceptionPointers {
    fn new(emu: &mut ZirEmulator, exception: &Exception, control_pc: u64) -> Self {
        let record = exception.record();
        let record_address = emu.alloc_heap(record.len() as u64);
        emu.seed_memory(record_address, &record);

        let context = capture_context(emu, control_pc);
        let context_address = emu.alloc_heap(context.len() as u64);
        emu.seed_memory(context_address, &context);
        let address = emu.alloc_heap(16);
        emu.seed_memory(address, &record_address.to_le_bytes());
        emu.seed_memory(address + 8, &context_address.to_le_bytes());
        Self {
            address,
            record_address,
            context_address,
            context,
        }
    }

    fn sync_exception(&self, emu: &ZirEmulator, exception: &mut Exception) {
        exception.code = emu.read_int(self.record_address, 4) as u32;
        exception.flags = emu.read_int(self.record_address + 4, 4) as u32;
    }

    fn resume(&self, emu: &mut ZirEmulator) -> Result<ResumeTarget, EmuStopReason> {
        let changed = emu.read_memory(self.context_address, self.context.len());
        if changed[..0x30] != self.context[..0x30]
            || changed[0x34..0x44] != self.context[0x34..0x44]
            || changed[0x100..CONTEXT_XMM_START] != self.context[0x100..CONTEXT_XMM_START]
            || changed[CONTEXT_XMM_END..] != self.context[CONTEXT_XMM_END..]
        {
            return Err(EmuStopReason::Halted(
                "The Windows filter modified unsupported fields of the continuation context."
                    .into(),
            ));
        }
        let changed: &[u8; 0x4d0] = changed.as_slice().try_into().expect("CONTEXT length");
        let prev_status =
            u32::from_le_bytes(self.context[0x44..0x48].try_into().expect("EFLAGS field"));
        apply_context(emu, prev_status, changed, Some(&self.context))
    }
}

fn alloc_dispatcher_context(
    emu: &mut ZirEmulator,
    custom: &zeus_formats::binary::PeCustomHandler,
    control_pc: u64,
    establisher: u64,
    target_ip: u64,
    context_address: u64,
) -> u64 {
    let mut dispatcher = [0u8; 80];
    dispatcher[0..8].copy_from_slice(&control_pc.to_le_bytes());
    dispatcher[8..16].copy_from_slice(&custom.image_base.to_le_bytes());
    dispatcher[16..24].copy_from_slice(&custom.function_entry.unwrap_or(0).to_le_bytes());
    dispatcher[24..32].copy_from_slice(&establisher.to_le_bytes());
    dispatcher[32..40].copy_from_slice(&target_ip.to_le_bytes());
    dispatcher[40..48].copy_from_slice(&context_address.to_le_bytes());
    dispatcher[48..56].copy_from_slice(&custom.personality.to_le_bytes());
    dispatcher[56..64].copy_from_slice(&custom.handler_data.to_le_bytes());
    let address = emu.alloc_heap(dispatcher.len() as u64);
    emu.seed_memory(address, &dispatcher);
    address
}

pub(super) fn dispatch(
    emu: &mut ZirEmulator,
    runtime: &Runtime<'_>,
    raise: RaiseSite,
    callers: &[CallFrame],
    max_call_depth: usize,
    capture_escape: bool,
) -> Result<Dispatch, EmuStopReason> {
    let (mut exception, phase) = Exception::read(emu, runtime, &raise, callers, max_call_depth)?;
    exception.event(emu, phase, raise.address, callers.len(), None, None);
    let current = Registers::read(emu);
    let mut active = Vec::new();
    let mut pointers = None;
    let mut pending_unwind: Option<UnwindRequest> = None;
    let finish_direct_unwind = |emu: &mut ZirEmulator,
                                exception: &Exception,
                                active: &[ActiveFrame<'_>],
                                target: &ActiveFrame<'_>,
                                req: UnwindRequest|
     -> Result<Dispatch, EmuStopReason> {
        unwind_frames(
            emu,
            runtime,
            max_call_depth,
            exception,
            active,
            Some((target.depth, req.target_ip, None)),
        )?;
        exception.event(
            emu,
            WindowsExceptionPhase::Catch,
            target.control_pc,
            target.depth,
            Some(req.target_ip),
            None,
        );
        Ok(Dispatch::DirectUnwind {
            depth: target.depth,
            landing: req.target_ip,
            return_value: req.return_value,
            registers: Box::new(target.registers.clone()),
        })
    };
    let continue_execution = |emu: &mut ZirEmulator,
                              exception: &mut Exception,
                              pointers: &mut Option<ExceptionPointers>|
     -> Result<Dispatch, EmuStopReason> {
        if let Some(ptrs) = pointers.as_ref() {
            ptrs.sync_exception(emu, exception);
        }
        if exception.flags & 1 != 0 {
            return Err(EmuStopReason::UnhandledWindowsException {
                code: 0xc000_0025,
                address: raise.address,
            });
        }
        let vchs: Vec<u64> = runtime
            .vch
            .borrow()
            .iter()
            .map(|&(_, handler)| handler)
            .collect();
        if !vchs.is_empty() {
            let ptrs = pointers
                .get_or_insert_with(|| ExceptionPointers::new(emu, exception, raise.control_pc));
            for handler in vchs {
                let disposition = emu.run_windows_funclet(
                    runtime,
                    max_call_depth,
                    &current,
                    handler,
                    [ptrs.address, 0, 0, 0],
                )? as i32;
                exception.event(
                    emu,
                    WindowsExceptionPhase::ContinueHandler,
                    raise.control_pc,
                    callers.len(),
                    Some(handler),
                    Some(disposition),
                );
                if disposition < 0 {
                    break;
                }
            }
        }
        let target = match pointers {
            Some(ptrs) => ptrs.resume(emu)?,
            None => ResumeTarget {
                rip: raise.control_pc,
                new_rsp: current.sp,
                rsp_changed: false,
                rbp_changed: false,
            },
        };
        exception.event(
            emu,
            WindowsExceptionPhase::Continue,
            raise.control_pc,
            callers.len(),
            (target.rip != raise.control_pc).then_some(target.rip),
            None,
        );
        Ok(Dispatch::Continue(target))
    };

    let vehs: Vec<u64> = runtime
        .veh
        .borrow()
        .iter()
        .map(|&(_, handler)| handler)
        .collect();
    if !vehs.is_empty() {
        let ptrs = pointers
            .get_or_insert_with(|| ExceptionPointers::new(emu, &exception, raise.control_pc));
        let ptr_addr = ptrs.address;
        for handler in vehs {
            let disposition = emu.run_windows_funclet(
                runtime,
                max_call_depth,
                &current,
                handler,
                [ptr_addr, 0, 0, 0],
            )? as i32;
            exception.event(
                emu,
                WindowsExceptionPhase::Vectored,
                raise.control_pc,
                callers.len(),
                Some(handler),
                Some(disposition),
            );
            if disposition < 0 {
                return continue_execution(emu, &mut exception, &mut pointers);
            }
        }
        ptrs.sync_exception(emu, &mut exception);
    }

    let frames = std::iter::once((
        callers.len(),
        FrameSite {
            function: raise.function,
            control_pc: raise.control_pc,
        },
        &current,
    ))
    .chain(
        callers
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(depth, frame)| {
                Some((
                    depth,
                    FrameSite {
                        function: frame.func_addr,
                        control_pc: frame.resume_pc?,
                    },
                    frame.windows.as_ref()?,
                ))
            }),
    );
    for (depth, site, registers) in frames {
        let control_pc = site.control_pc;
        let analysis = match runtime.analysis(site.function) {
            Some(analysis) => analysis,
            None if depth == callers.len() => continue,
            None => {
                return Err(EmuStopReason::Halted(format!(
                    "No mapped Win64 frame for 0x{control_pc:X}."
                )));
            }
        };
        let Some(frame) = active_frame(analysis, site, depth, registers.clone(), callers)? else {
            if let Some(req) = pending_unwind
                && registers.sp == req.target_frame
            {
                let placeholder = ActiveFrame {
                    function: site.function,
                    control_pc,
                    depth,
                    registers: registers.clone(),
                    language: Language::C(Vec::new()),
                    establisher: req.target_frame,
                    active_catch: None,
                    suspended_catch: None,
                    catch_object_retained: false,
                };
                return finish_direct_unwind(emu, &exception, &active, &placeholder, req);
            }
            continue;
        };
        if let Some(req) = pending_unwind {
            if frame.establisher == req.target_frame {
                return finish_direct_unwind(emu, &exception, &active, &frame, req);
            }
            active.push(frame);
            continue;
        }
        let sites = match &frame.language {
            Language::C(sites) => sites.as_slice(),
            Language::Custom(custom) => {
                if custom.flags & 1 != 0 {
                    let ptrs = pointers.get_or_insert_with(|| {
                        ExceptionPointers::new(emu, &exception, raise.control_pc)
                    });
                    let dispatcher = alloc_dispatcher_context(
                        emu,
                        custom,
                        control_pc,
                        frame.establisher,
                        0,
                        ptrs.context_address,
                    );
                    let disposition = emu.run_windows_funclet(
                        runtime,
                        max_call_depth,
                        &frame.registers,
                        custom.personality,
                        [
                            ptrs.record_address,
                            frame.establisher,
                            ptrs.context_address,
                            dispatcher,
                        ],
                    )? as i32;
                    if let Some(req) = runtime.take_unwind() {
                        exception.event(
                            emu,
                            WindowsExceptionPhase::Filter,
                            control_pc,
                            depth,
                            Some(custom.personality),
                            None,
                        );
                        if frame.establisher == req.target_frame {
                            return finish_direct_unwind(emu, &exception, &active, &frame, req);
                        }
                        pending_unwind = Some(req);
                        active.push(frame);
                        continue;
                    }
                    exception.event(
                        emu,
                        WindowsExceptionPhase::Filter,
                        control_pc,
                        depth,
                        Some(custom.personality),
                        Some(disposition),
                    );
                    if disposition == 0 {
                        return continue_execution(emu, &mut exception, &mut pointers);
                    }
                }
                active.push(frame);
                continue;
            }
            Language::Cpp { frame: data, flags } => {
                let selected = if flags & 1 != 0 {
                    select_cpp(runtime, analysis, &exception, data, frame.suspended_catch)
                } else {
                    None
                };
                if let Some(handler) = selected {
                    active.push(frame);
                    return unwind(emu, runtime, max_call_depth, &exception, &active, handler);
                }
                if exception.cpp.is_some() && data.noexcept && frame.active_catch.is_none() {
                    return Err(EmuStopReason::Halted(format!(
                        "C++ exception escaped a noexcept frame at 0x{control_pc:X}."
                    )));
                }
                active.push(frame);
                continue;
            }
        };
        let mut catcher = None;
        for site in sites {
            let ExceptionMechanism::WindowsExcept { filter, .. } = site.mechanism else {
                continue;
            };
            let disposition = if let Some(filter) = filter {
                let ptrs = pointers.get_or_insert_with(|| {
                    ExceptionPointers::new(emu, &exception, raise.control_pc)
                });
                let value = emu.run_windows_funclet(
                    runtime,
                    max_call_depth,
                    &frame.registers,
                    filter,
                    [ptrs.address, frame.establisher, 0, 0],
                )? as i32;
                exception.event(
                    emu,
                    WindowsExceptionPhase::Filter,
                    control_pc,
                    depth,
                    Some(filter),
                    Some(value),
                );
                value
            } else {
                1
            };
            if disposition < 0 {
                return continue_execution(emu, &mut exception, &mut pointers);
            }
            if disposition > 0 {
                catcher = Some(site.landing_pad);
                break;
            }
        }
        active.push(frame);
        if let Some(landing) = catcher {
            return unwind(
                emu,
                runtime,
                max_call_depth,
                &exception,
                &active,
                Selected::C(landing),
            );
        }
    }
    if let Some(req) = pending_unwind {
        return Err(EmuStopReason::Halted(format!(
            "RtlUnwindEx target frame 0x{:X} not found on stack.",
            req.target_frame
        )));
    }
    if capture_escape && exception.cpp.is_some() {
        unwind_frames(emu, runtime, max_call_depth, &exception, &active, None)?;
        return Ok(Dispatch::Escaped(exception.retain_copy_escape(emu)?));
    }
    let top_level = runtime.top_level_filter.get();
    if top_level != 0 && !capture_escape {
        let ptrs = pointers
            .get_or_insert_with(|| ExceptionPointers::new(emu, &exception, raise.control_pc));
        let disposition = emu.run_windows_funclet(
            runtime,
            max_call_depth,
            &current,
            top_level,
            [ptrs.address, 0, 0, 0],
        )? as i32;
        exception.event(
            emu,
            WindowsExceptionPhase::Filter,
            raise.control_pc,
            callers.len(),
            Some(top_level),
            Some(disposition),
        );
        if disposition < 0 {
            return continue_execution(emu, &mut exception, &mut pointers);
        }
        if disposition > 0 {
            return Err(EmuStopReason::Exited(exception.code));
        }
    }
    Err(EmuStopReason::UnhandledWindowsException {
        code: exception.code,
        address: exception.address,
    })
}

pub(super) fn unwind_direct(
    emu: &mut ZirEmulator,
    runtime: &Runtime<'_>,
    req: UnwindRequest,
    callers: &[CallFrame],
    max_call_depth: usize,
) -> Result<Dispatch, EmuStopReason> {
    let code = if req.record_ptr != 0 {
        emu.read_int(req.record_ptr, 4) as u32
    } else {
        0xc000_0027
    };
    let exception = Exception {
        code,
        flags: 2,
        address: req.target_ip,
        arguments: Vec::new(),
        cpp: None,
    };
    let mut active = Vec::new();
    for (depth, frame_rec) in callers.iter().enumerate().rev() {
        let (Some(control_pc), Some(registers)) = (frame_rec.resume_pc, frame_rec.windows.clone())
        else {
            continue;
        };
        let Some(analysis) = runtime.analysis(frame_rec.func_addr) else {
            continue;
        };
        let active_opt = active_frame(
            analysis,
            FrameSite {
                function: frame_rec.func_addr,
                control_pc,
            },
            depth,
            registers.clone(),
            callers,
        )?;
        let establisher = active_opt
            .as_ref()
            .map_or(registers.sp, |frame| frame.establisher);
        if establisher == req.target_frame {
            unwind_frames(
                emu,
                runtime,
                max_call_depth,
                &exception,
                &active,
                Some((depth, req.target_ip, None)),
            )?;
            exception.event(
                emu,
                WindowsExceptionPhase::Catch,
                control_pc,
                depth,
                Some(req.target_ip),
                None,
            );
            return Ok(Dispatch::DirectUnwind {
                depth,
                landing: req.target_ip,
                return_value: req.return_value,
                registers: Box::new(active_opt.map_or(registers, |frame| frame.registers)),
            });
        }
        if let Some(frame) = active_opt {
            active.push(frame);
        }
    }
    Err(EmuStopReason::Halted(format!(
        "RtlUnwindEx target frame 0x{:X} not found on stack.",
        req.target_frame
    )))
}

enum Selected<'a> {
    C(u64),
    Cpp {
        handler: WindowsCppHandler,
        matched: Option<&'a WindowsCppCatchableType>,
        scope: TryStates,
    },
}

#[derive(Clone, Copy)]
struct TryStates {
    low: i32,
    high: i32,
    catch_end: i32,
}

impl TryStates {
    fn encloses(self, nested: Self) -> bool {
        self.low <= nested.low && self.high > nested.high && self.high >= nested.catch_end
    }
}

pub(super) struct CppCatch {
    pub(super) function: u64,
    pub(super) control_pc: u64,
    pub(super) depth: usize,
    pub(super) registers: Registers,
    pub(super) establisher: u64,
    pub(super) handler: WindowsCppHandler,
    scope: TryStates,
    exception: Exception,
}

impl CppCatch {
    pub(super) fn finish(
        &self,
        emu: &mut ZirEmulator,
        runtime: &Runtime<'_>,
        max_call_depth: usize,
        callers: &[CallFrame],
        value: u64,
    ) -> Result<u64, EmuStopReason> {
        if !self.exception.retained_by(callers) {
            self.exception
                .destroy(emu, runtime, max_call_depth, &self.registers)?;
        }
        let destination = cpp::continuation(&self.handler, value)?;
        self.exception.event(
            emu,
            WindowsExceptionPhase::Resume,
            self.handler.address,
            self.depth,
            Some(destination),
            None,
        );
        Ok(destination)
    }
}

fn select_cpp<'a>(
    runtime: &Runtime<'_>,
    analysis: &Analysis,
    exception: &'a Exception,
    frame: &WindowsCppFrame,
    suspended: Option<&CppCatch>,
) -> Option<Selected<'a>> {
    if exception.cpp.is_none() && frame.synchronous {
        return None;
    }
    frame
        .handlers()
        .find_map(|(low, high, catch_end, handler)| {
            let scope = TryStates {
                low: low as i32,
                high: high as i32,
                catch_end: catch_end as i32,
            };
            if suspended.is_some_and(|catch| !scope.encloses(catch.scope)) {
                return None;
            }
            let matched = if handler.descriptor.reference.is_some() {
                Some(
                    exception
                        .cpp
                        .as_ref()?
                        .matching_type(runtime, analysis, handler)?,
                )
            } else {
                if exception.cpp.is_none() && handler.adjectives & 0x40 != 0 {
                    return None;
                }
                None
            };
            Some(Selected::Cpp {
                handler: handler.clone(),
                matched,
                scope,
            })
        })
}

fn unwind(
    emu: &mut ZirEmulator,
    runtime: &Runtime<'_>,
    max_call_depth: usize,
    exception: &Exception,
    frames: &[ActiveFrame<'_>],
    selected: Selected<'_>,
) -> Result<Dispatch, EmuStopReason> {
    let catcher = frames.last().expect("selected a catch frame");
    let landing = match &selected {
        Selected::C(landing) => *landing,
        Selected::Cpp {
            handler, matched, ..
        } => {
            if let (Some(object), Some(ty)) = (&exception.cpp, matched)
                && let Some((copy, args)) = object.bind(emu, catcher.establisher, handler, ty)?
            {
                emu.run_windows_funclet(
                    runtime,
                    max_call_depth,
                    &catcher.registers,
                    copy,
                    [args[0], args[1], args[2], 0],
                )?;
            }
            handler.address
        }
    };
    let limit = match &selected {
        Selected::Cpp { scope, .. } => Some(scope.low),
        Selected::C(_) => None,
    };
    unwind_frames(
        emu,
        runtime,
        max_call_depth,
        exception,
        frames,
        Some((catcher.depth, landing, limit)),
    )?;
    exception.event(
        emu,
        WindowsExceptionPhase::Catch,
        catcher.control_pc,
        catcher.depth,
        Some(landing),
        None,
    );
    Ok(match selected {
        Selected::C(_) => Dispatch::Catch {
            function: catcher.function,
            landing,
            depth: catcher.depth,
            code: exception.code,
            registers: Box::new(catcher.registers.clone()),
        },
        Selected::Cpp { handler, scope, .. } => Dispatch::CppCatch(Box::new(CppCatch {
            function: catcher.function,
            control_pc: catcher.control_pc,
            depth: catcher.depth,
            registers: catcher.registers.clone(),
            establisher: catcher.establisher,
            handler,
            scope,
            exception: exception.clone(),
        })),
    })
}

fn unwind_frames(
    emu: &mut ZirEmulator,
    runtime: &Runtime<'_>,
    max_call_depth: usize,
    exception: &Exception,
    frames: &[ActiveFrame<'_>],
    catch: Option<(usize, u64, Option<i32>)>,
) -> Result<(), EmuStopReason> {
    for frame in frames {
        let cleanup = |emu: &mut ZirEmulator, address, args| {
            exception.event(
                emu,
                WindowsExceptionPhase::Cleanup,
                frame.control_pc,
                frame.depth,
                Some(address),
                None,
            );
            emu.run_windows_funclet(runtime, max_call_depth, &frame.registers, address, args)?;
            Ok::<_, EmuStopReason>(())
        };
        match &frame.language {
            Language::C(sites) => {
                for site in sites {
                    if !matches!(site.mechanism, ExceptionMechanism::WindowsFinally { .. }) {
                        continue;
                    }
                    if catch.is_some_and(|(depth, landing, _)| {
                        frame.depth == depth && site.range.contains(&landing)
                    }) {
                        break;
                    }
                    cleanup(emu, site.landing_pad, [1, frame.establisher, 0, 0])?;
                }
            }
            Language::Custom(custom) => {
                if custom.flags & 2 != 0 && !catch.is_some_and(|(depth, _, _)| frame.depth == depth)
                {
                    let mut record = exception.record();
                    let flags = exception.flags | 2;
                    record[4..8].copy_from_slice(&flags.to_le_bytes());
                    let record_addr = emu.alloc_heap(record.len() as u64);
                    emu.seed_memory(record_addr, &record);
                    let ctx = capture_context(emu, frame.control_pc);
                    let ctx_addr = emu.alloc_heap(ctx.len() as u64);
                    emu.seed_memory(ctx_addr, &ctx);
                    let target_ip = catch.map_or(0, |(_, landing, _)| landing);
                    let dispatcher = alloc_dispatcher_context(
                        emu,
                        custom,
                        frame.control_pc,
                        frame.establisher,
                        target_ip,
                        ctx_addr,
                    );
                    cleanup(
                        emu,
                        custom.personality,
                        [record_addr, frame.establisher, ctx_addr, dispatcher],
                    )?;
                }
            }
            Language::Cpp { frame: data, flags } => {
                if let Some(escaping) = frame.suspended_catch
                    && !frame.catch_object_retained
                    && !escaping.exception.same_object(exception)
                {
                    escaping.exception.destroy(
                        emu,
                        runtime,
                        max_call_depth,
                        &escaping.registers,
                    )?;
                }
                if flags & 2 == 0 || (exception.cpp.is_none() && data.synchronous) {
                    continue;
                }
                let stop = catch
                    .filter(|(depth, _, _)| *depth == frame.depth)
                    .and_then(|(_, _, state)| state)
                    .unwrap_or_else(|| {
                        if data.version == 3 {
                            frame.active_catch.map_or(-1, |catch| catch.scope.high)
                        } else {
                            -1
                        }
                    });
                let initial = frame
                    .suspended_catch
                    .map_or(data.state, |catch| catch.scope.low);
                for action in data.cleanups(initial, stop) {
                    let object = if let Some(offset) = action.object_offset {
                        let slot = frame
                            .establisher
                            .checked_add(u64::from(offset))
                            .ok_or_else(|| {
                                EmuStopReason::Halted("Invalid C++ unwind object address.".into())
                            })?;
                        if action.indirect_object {
                            emu.read_int(slot, 8)
                        } else {
                            slot
                        }
                    } else {
                        // EH3 and EH4 frame funclets obtain their locals through RDX.
                        0x100
                    };
                    cleanup(emu, action.address, [object, frame.establisher, 0, 0])?;
                }
            }
        }
    }
    Ok(())
}
