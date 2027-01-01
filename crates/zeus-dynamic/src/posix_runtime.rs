//! Cross-OS POSIX signal (`sigaction`/`ucontext_t`/`mmap`/`mprotect`) and Itanium C++
//! (`__cxa_*`/`_Unwind_*`) exception dispatch over frames recorded by the emulator.

use super::{CallFrame, DEFAULT_HEAP_BASE, EmuStopReason, ZirEmulator};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use zeus_analysis::analysis::{Analysis, ExceptionMechanism, ExceptionSite};
use zeus_core::arch::{Architecture, Layout};
use zeus_formats::binary::ExceptionCatch;
use zeus_formats::metadata::{CppAbi, CppBaseLocation, CppClass};
use zeus_ir::{VarNode, arm64::UNKNOWN_NZCV};

const ARM64_CALLEE_SAVED: [&str; 11] = [
    "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29",
];
const X64_CALLEE_SAVED: [&str; 6] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
const X64_GP_ORDER: [&str; 16] = [
    "rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const LINUX_X64_GREGS: [(&str, usize); 16] = [
    ("r8", 40),
    ("r9", 48),
    ("r10", 56),
    ("r11", 64),
    ("r12", 72),
    ("r13", 80),
    ("r14", 88),
    ("r15", 96),
    ("rdi", 104),
    ("rsi", 112),
    ("rbp", 120),
    ("rbx", 128),
    ("rdx", 136),
    ("rax", 144),
    ("rcx", 152),
    ("rsp", 160),
];
const DEFAULT_MMAP_BASE: u64 = 0x6800_0000_0000;
const MAX_MMAP_ZERO_INIT: u64 = 0x10_0000;
const CXA_HEADER_BYTES: u64 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PosixOs {
    DarwinArm64,
    DarwinX64,
    LinuxX64,
    LinuxArm64,
}

impl PosixOs {
    pub(super) fn from_layout(layout: &zeus_core::arch::Layout) -> Option<Self> {
        match (layout.format, layout.architecture) {
            ("Mach-O", Architecture::Arm64) => Some(Self::DarwinArm64),
            ("Mach-O", Architecture::X86_64) => Some(Self::DarwinX64),
            ("ELF", Architecture::X86_64) => Some(Self::LinuxX64),
            ("ELF", Architecture::Arm64) => Some(Self::LinuxArm64),
            _ => None,
        }
    }

    pub(super) fn is_darwin(self) -> bool {
        matches!(self, Self::DarwinArm64 | Self::DarwinX64)
    }

    pub(super) fn arch(self) -> Architecture {
        match self {
            Self::DarwinArm64 | Self::LinuxArm64 => Architecture::Arm64,
            Self::DarwinX64 | Self::LinuxX64 => Architecture::X86_64,
        }
    }

    pub(super) fn page_size(self) -> u64 {
        if self == Self::DarwinArm64 {
            0x4000
        } else {
            0x1000
        }
    }

    pub(super) fn sig_segv(self) -> i32 {
        11
    }

    pub(super) fn sig_bus(self) -> i32 {
        if self.is_darwin() { 10 } else { 7 }
    }

    pub(super) fn sig_ill(self) -> i32 {
        4
    }

    pub(super) fn sig_trap(self) -> i32 {
        5
    }

    pub(super) fn sig_abrt(self) -> i32 {
        6
    }

    pub(super) fn sig_fpe(self) -> i32 {
        8
    }

    fn sa_siginfo_flag(self) -> u32 {
        if self.is_darwin() { 0x40 } else { 4 }
    }

    fn sa_resethand_flag(self) -> u32 {
        if self.is_darwin() { 0x04 } else { 0x8000_0000 }
    }

    fn map_fixed_flag(self) -> u32 {
        0x10
    }

    fn sc_pagesize_arg(self) -> u64 {
        if self.is_darwin() { 29 } else { 30 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PosixAccess {
    Read,
    Write,
    Execute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PosixPageProt {
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) execute: bool,
}

impl PosixPageProt {
    fn from_posix(prot: u32) -> Self {
        Self {
            read: prot & 1 != 0,
            write: prot & 2 != 0,
            execute: prot & 4 != 0,
        }
    }

    fn allows(self, access: PosixAccess) -> bool {
        match access {
            PosixAccess::Read => self.read,
            PosixAccess::Write => self.write,
            PosixAccess::Execute => self.execute,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PosixFault {
    pub(super) signal: i32,
    pub(super) code: i32,
    pub(super) fault_address: u64,
}

#[derive(Default)]
struct PosixMemoryState {
    overrides: BTreeMap<u64, Option<PosixPageProt>>,
    code_dirty_pages: BTreeSet<u64>,
    mmap_cursor: u64,
}

#[derive(Clone)]
pub(super) struct PosixMemoryMap {
    os: PosixOs,
    page_size: u64,
    base_pages: Arc<BTreeMap<u64, PosixPageProt>>,
    extra_rw: Arc<BTreeSet<u64>>,
    state: Arc<Mutex<PosixMemoryState>>,
    code_epoch: Arc<AtomicU64>,
}

impl PosixMemoryMap {
    #[cfg(test)]
    pub(super) fn from_layout(os: PosixOs, layout: &Layout, extra_rw: BTreeSet<u64>) -> Self {
        Self::from_layouts(os, std::iter::once(layout), extra_rw)
    }

    pub(super) fn from_layouts<'l>(
        os: PosixOs,
        layouts: impl IntoIterator<Item = &'l Layout>,
        extra_rw: BTreeSet<u64>,
    ) -> Self {
        let page_size = os.page_size();
        let mask = !(page_size - 1);
        let mut base_pages = BTreeMap::<u64, PosixPageProt>::new();
        for layout in layouts {
            for section in &layout.sections {
                if section.size == 0
                    || section.address == 0
                    || section.name == "__PAGEZERO"
                    || section.group == "__PAGEZERO"
                {
                    continue;
                }
                let prot = PosixPageProt {
                    read: true,
                    write: section.writable,
                    execute: section.executable,
                };
                let first = section.address & mask;
                let last = section
                    .address
                    .saturating_add(section.size.saturating_sub(1))
                    & mask;
                let mut page = first;
                loop {
                    base_pages
                        .entry(page)
                        .and_modify(|existing| {
                            existing.read |= prot.read;
                            existing.write |= prot.write;
                            existing.execute |= prot.execute;
                        })
                        .or_insert(prot);
                    if page == last {
                        break;
                    }
                    page = page.saturating_add(page_size);
                }
            }
        }
        Self {
            os,
            page_size,
            base_pages: Arc::new(base_pages),
            extra_rw: Arc::new(extra_rw),
            state: Arc::new(Mutex::new(PosixMemoryState {
                overrides: BTreeMap::new(),
                code_dirty_pages: BTreeSet::new(),
                mmap_cursor: DEFAULT_MMAP_BASE,
            })),
            code_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    fn align_up(&self, len: u64) -> u64 {
        let mask = self.page_size - 1;
        len.max(1).saturating_add(mask) & !mask
    }

    pub(super) fn code_epoch(&self) -> u64 {
        self.code_epoch.load(Ordering::Relaxed)
    }

    pub(super) fn bump_code_epoch(&self) {
        self.code_epoch.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn mark_code_written(&self, address: u64, len: usize) {
        let mask = !(self.page_size - 1);
        let first = address & mask;
        let last = address.saturating_add(len.max(1) as u64 - 1) & mask;
        {
            let mut state = self.state.lock().expect("posix memory lock");
            let mut page = first;
            loop {
                state.code_dirty_pages.insert(page);
                if page == last {
                    break;
                }
                let Some(next) = page.checked_add(self.page_size) else {
                    break;
                };
                page = next;
            }
        }
        self.bump_code_epoch();
    }

    pub(super) fn is_code_dirty(&self, address: u64) -> bool {
        let page = address & !(self.page_size - 1);
        self.state
            .lock()
            .expect("posix memory lock")
            .code_dirty_pages
            .contains(&page)
    }

    pub(super) fn is_overridden(&self, address: u64) -> bool {
        let page = address & !(self.page_size - 1);
        let state = self.state.lock().expect("posix memory lock");
        state.overrides.contains_key(&page) || state.code_dirty_pages.contains(&page)
    }

    pub(super) fn page_prot(
        &self,
        page: u64,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Option<PosixPageProt> {
        if let Some(entry) = self
            .state
            .lock()
            .expect("posix memory lock")
            .overrides
            .get(&page)
        {
            return *entry;
        }
        if let Some(prot) = self.base_pages.get(&page) {
            return Some(*prot);
        }
        let stack_low = stack_base.saturating_sub(0x10_0000) & !(self.page_size - 1);
        let stack_high = stack_base.saturating_add(0x1_0000);
        if (stack_low..stack_high).contains(&page) {
            return Some(PosixPageProt {
                read: true,
                write: true,
                execute: false,
            });
        }
        let heap_low = DEFAULT_HEAP_BASE & !(self.page_size - 1);
        let heap_floor = DEFAULT_HEAP_BASE.saturating_add(0x10_0000);
        let heap_high = self
            .align_up(heap_cursor.max(heap_floor).saturating_sub(heap_low))
            .saturating_add(heap_low);
        if (heap_low..heap_high).contains(&page) {
            return Some(PosixPageProt {
                read: true,
                write: true,
                execute: false,
            });
        }
        self.extra_rw.contains(&page).then_some(PosixPageProt {
            read: true,
            write: true,
            execute: false,
        })
    }

    pub(super) fn page_is_executable(
        &self,
        address: u64,
        stack_base: u64,
        heap_cursor: u64,
    ) -> bool {
        let page = address & !(self.page_size - 1);
        self.page_prot(page, stack_base, heap_cursor)
            .is_some_and(|p| p.execute)
    }

    pub(super) fn check_access(
        &self,
        address: u64,
        len: usize,
        access: PosixAccess,
        stack_base: u64,
        heap_cursor: u64,
    ) -> Result<(), PosixFault> {
        let len = u64::try_from(len).unwrap_or(1).max(1);
        let mask = !(self.page_size - 1);
        let first = address & mask;
        let last = address.saturating_add(len.saturating_sub(1)) & mask;
        let mut page = first;
        loop {
            let Some(prot) = self.page_prot(page, stack_base, heap_cursor) else {
                return Err(PosixFault {
                    signal: self.os.sig_segv(),
                    code: 1, // SEGV_MAPERR
                    fault_address: address,
                });
            };
            if !prot.allows(access) {
                return Err(PosixFault {
                    signal: if self.os.is_darwin() {
                        self.os.sig_bus()
                    } else {
                        self.os.sig_segv()
                    },
                    code: 2, // SEGV_ACCERR / BUS_ADRERR
                    fault_address: address,
                });
            }
            if page == last {
                break;
            }
            page = page.saturating_add(self.page_size);
        }
        Ok(())
    }

    pub(super) fn mmap(
        &self,
        emu: &mut ZirEmulator,
        addr: u64,
        length: u64,
        prot: u32,
        flags: u32,
    ) -> u64 {
        if length == 0 || prot > 7 {
            return u64::MAX;
        }
        let aligned_len = self.align_up(length);
        let mask = !(self.page_size - 1);
        let p = PosixPageProt::from_posix(prot);
        let count = aligned_len / self.page_size;
        let base = {
            let mut state = self.state.lock().expect("posix memory lock");
            let base = if (flags & self.os.map_fixed_flag()) != 0 && addr != 0 {
                if (addr & (self.page_size - 1)) != 0 {
                    return u64::MAX;
                }
                addr
            } else {
                let candidate = state.mmap_cursor & mask;
                state.mmap_cursor = candidate.saturating_add(aligned_len);
                candidate
            };
            for i in 0..count.min(4096) {
                state
                    .overrides
                    .insert(base.saturating_add(i * self.page_size), Some(p));
            }
            base
        };
        let zero_bytes = aligned_len.min(MAX_MMAP_ZERO_INIT) as usize;
        if zero_bytes > 0 {
            emu.seed_memory(base, &vec![0u8; zero_bytes]);
        }
        if p.execute {
            self.bump_code_epoch();
        }
        base
    }

    pub(super) fn mprotect(
        &self,
        addr: u64,
        len: u64,
        prot: u32,
        stack_base: u64,
        heap_cursor: u64,
    ) -> u64 {
        if (addr & (self.page_size - 1)) != 0 || prot > 7 {
            return u64::MAX;
        }
        if len == 0 {
            return 0;
        }
        let aligned_len = self.align_up(len);
        let count = (aligned_len / self.page_size).min(4096);
        for i in 0..count {
            let page = addr.saturating_add(i * self.page_size);
            if self.page_prot(page, stack_base, heap_cursor).is_none() {
                return u64::MAX;
            }
        }
        let next = PosixPageProt::from_posix(prot);
        let mut touched_exec = next.execute;
        {
            let mut state = self.state.lock().expect("posix memory lock");
            for i in 0..count {
                let page = addr.saturating_add(i * self.page_size);
                if state
                    .overrides
                    .get(&page)
                    .and_then(|v| *v)
                    .is_some_and(|prev| prev.execute)
                    || self.base_pages.get(&page).is_some_and(|prev| prev.execute)
                {
                    touched_exec = true;
                }
                state.overrides.insert(page, Some(next));
            }
        }
        if touched_exec {
            self.bump_code_epoch();
        }
        0
    }

    pub(super) fn munmap(&self, addr: u64, len: u64) -> u64 {
        if (addr & (self.page_size - 1)) != 0 || len == 0 {
            return u64::MAX;
        }
        let aligned_len = self.align_up(len);
        let count = (aligned_len / self.page_size).min(4096);
        {
            let mut state = self.state.lock().expect("posix memory lock");
            for i in 0..count {
                let page = addr.saturating_add(i * self.page_size);
                state.overrides.insert(page, None);
                state.code_dirty_pages.remove(&page);
            }
        }
        self.bump_code_epoch();
        0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SavedRegs {
    arch: Architecture,
    sp: u64,
    vals: [u64; 11],
}

impl SavedRegs {
    pub(super) fn read(emu: &ZirEmulator) -> Option<Self> {
        match emu.architecture {
            Architecture::Arm64 => Some(Self {
                arch: Architecture::Arm64,
                sp: emu.get_reg("sp"),
                vals: std::array::from_fn(|i| emu.get_reg(ARM64_CALLEE_SAVED[i])),
            }),
            Architecture::X86_64 => {
                let mut vals = [0u64; 11];
                for (i, reg) in X64_CALLEE_SAVED.iter().enumerate() {
                    vals[i] = emu.get_reg(reg);
                }
                Some(Self {
                    arch: Architecture::X86_64,
                    sp: emu.get_reg("rsp"),
                    vals,
                })
            }
            _ => None,
        }
    }

    pub(super) fn restore(self, emu: &mut ZirEmulator) {
        match self.arch {
            Architecture::Arm64 => {
                emu.set_reg("sp", self.sp);
                for (i, reg) in ARM64_CALLEE_SAVED.iter().enumerate() {
                    emu.set_reg(reg, self.vals[i]);
                }
            }
            Architecture::X86_64 => {
                emu.set_reg("rsp", self.sp);
                for (i, reg) in X64_CALLEE_SAVED.iter().enumerate() {
                    emu.set_reg(reg, self.vals[i]);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SignalAction {
    handler: u64,
    mask: u64,
    flags: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PosixImport {
    SigAction,
    Signal,
    SigEmptySet,
    SigFillSet,
    SigAddSet,
    SigAltStack,
    Raise,
    Mmap,
    Mprotect,
    Munmap,
    GetPageSize,
    Sysconf,
    CxaAllocateException,
    CxaFreeException,
    CxaThrow,
    CxaBeginCatch,
    CxaEndCatch,
    CxaRethrow,
    CxaGetExceptionPtr,
    UnwindRaiseException,
    UnwindResume,
    UnwindDeleteException,
    SetJmp,
    LongJmp,
    Ptrace,
    Open,
    OpenAt,
    Read,
    Close,
    ClockGetTime,
    GetTimeOfDay,
    Fopen,
    Fgets,
    Fread,
    Fclose,
    Exit,
    Abort,
}

#[derive(Clone, Debug)]
pub(super) enum ImportOutcome {
    Return(u64),
    Transfer(CatchTransfer),
    RaiseFault(PosixFault),
    SetJmp { env: u64 },
    LongJmp { env: u64, value: u64 },
    Exit(u32),
}

#[derive(Clone, Debug)]
pub(super) struct JmpBufEntry {
    pub(super) invocation_id: u64,
    pub(super) func_addr: u64,
    pub(super) call_depth: usize,
    pub(super) block_id: usize,
    pub(super) insn_idx: usize,
    pub(super) output: Option<VarNode>,
    pub(super) caller_sp: Option<u64>,
    pub(super) entry_sp: Option<u64>,
    pub(super) saved_regs: Option<SavedRegs>,
    pub(super) saved_temps: BTreeMap<u64, u64>,
    pub(super) saved_temp_high_halves: BTreeMap<u64, u64>,
    pub(super) saved_temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
}

#[derive(Clone, Debug)]
pub(super) struct CxaException {
    pub(super) header_addr: u64,
    pub(super) object_addr: u64,
    pub(super) type_info: u64,
    pub(super) destructor: u64,
    pub(super) adjusted_ptr: u64,
    pub(super) caught: bool,
    pub(super) rethrown: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CatchTransfer {
    pub(super) function: u64,
    pub(super) depth: usize,
    pub(super) landing_pad: u64,
    pub(super) header_addr: u64,
    pub(super) selector: u64,
    pub(super) saved_regs: Option<SavedRegs>,
}

pub(super) struct PosixRuntime<'a> {
    pub(super) os: PosixOs,
    pub(super) root: &'a Analysis,
    pub(super) extra: Vec<&'a Analysis>,
    pub(super) memory: PosixMemoryMap,
    imports: BTreeMap<u64, PosixImport>,
    got_slots: BTreeMap<u64, PosixImport>,
    got_tinfo_map: BTreeMap<u64, u64>,
    synthetic_symbols: BTreeMap<u64, String>,
    handlers: RefCell<BTreeMap<i32, SignalAction>>,
    caught_stack: RefCell<Vec<CxaException>>,
    active_exceptions: RefCell<BTreeMap<u64, CxaException>>,
    pub(super) jmp_bufs: RefCell<BTreeMap<u64, JmpBufEntry>>,
    next_invocation: Cell<u64>,
}

impl<'a> PosixRuntime<'a> {
    #[allow(dead_code)]
    pub(super) fn for_analysis(analysis: &'a Analysis, emu: &mut ZirEmulator) -> Option<Self> {
        Self::for_images(analysis, &[], emu)
    }

    pub(super) fn for_images(
        analysis: &'a Analysis,
        extra: &[&'a Analysis],
        emu: &mut ZirEmulator,
    ) -> Option<Self> {
        let os = PosixOs::from_layout(&analysis.layout)?;
        let is_darwin = os.is_darwin();
        let mut imports = BTreeMap::new();
        for img in std::iter::once(analysis).chain(extra.iter().copied()) {
            for sym in &img.layout.symbols {
                let Some(addr) = sym.address else {
                    continue;
                };
                if let Some(imp) = classify_posix_import(&sym.name, is_darwin) {
                    imports.insert(addr, imp);
                }
            }
        }
        let mut got_slots = BTreeMap::new();
        let mut got_tinfo_map = BTreeMap::new();
        let mut synthetic_symbols = BTreeMap::new();
        for (slot_va, imp_name, rebased) in
            zeus_formats::metadata::macho_got_entries(&analysis.bytes, &analysis.layout)
        {
            if !emu.ram_overlay.contains_key(slot_va)
                && !emu
                    .cow_frozen_ram
                    .as_ref()
                    .is_some_and(|c| c.contains_key(slot_va))
            {
                if let Some(name) = imp_name {
                    let needle = name.trim_start_matches('_');
                    if let Some(imp) = classify_posix_import(&name, is_darwin) {
                        let synth = emu.alloc_heap(8);
                        emu.seed_memory(slot_va, &synth.to_le_bytes());
                        got_slots.insert(synth, imp);
                        got_tinfo_map.insert(slot_va, synth);
                    } else if let Some(local_va) = std::iter::once(analysis)
                        .chain(extra.iter().copied())
                        .flat_map(|img| img.layout.symbols.iter())
                        .find_map(|s| {
                            let addr = s.address?;
                            (addr != slot_va
                                && s.kind != zeus_core::arch::SymbolKind::Import
                                && s.name.trim_start_matches('_') == needle)
                                .then_some(addr)
                        })
                    {
                        emu.seed_memory(slot_va, &local_va.to_le_bytes());
                        got_tinfo_map.insert(slot_va, local_va);
                    } else {
                        let synth = emu.alloc_heap(64);
                        emu.seed_memory(synth, &0xdead_beef_cafe_babe_u64.to_le_bytes());
                        emu.seed_memory(slot_va, &synth.to_le_bytes());
                        synthetic_symbols.insert(synth, name);
                        got_tinfo_map.insert(slot_va, synth);
                    }
                } else if let Some(target) = rebased {
                    emu.seed_memory(slot_va, &target.to_le_bytes());
                    got_tinfo_map.insert(slot_va, target);
                }
            }
        }
        let page_size = os.page_size();
        let mask = !(page_size - 1);
        let mut extra_rw: BTreeSet<u64> = emu
            .ram_overlay
            .keys()
            .into_iter()
            .map(|addr| addr & mask)
            .collect();
        if let Some(frozen) = &emu.cow_frozen_ram {
            extra_rw.extend(frozen.keys().into_iter().map(|addr| addr & mask));
        }
        for range in &emu.win_extra_rw {
            let mut p = range.start & mask;
            while p < range.end {
                extra_rw.insert(p);
                let next = p.saturating_add(page_size);
                if next == p {
                    break;
                }
                p = next;
            }
        }
        let sp = match os.arch() {
            Architecture::Arm64 => emu.get_reg("sp"),
            Architecture::X86_64 => emu.get_reg("rsp"),
            _ => 0,
        };
        if sp != 0 {
            let low = sp.saturating_sub(0x10_0000) & mask;
            let high = sp.saturating_add(page_size) & mask;
            let mut p = low;
            while p <= high {
                extra_rw.insert(p);
                let next = p.saturating_add(page_size);
                if next == p {
                    break;
                }
                p = next;
            }
        }
        let memory = PosixMemoryMap::from_layouts(
            os,
            std::iter::once(&analysis.layout).chain(extra.iter().map(|img| &img.layout)),
            extra_rw,
        );
        Some(Self {
            os,
            root: analysis,
            extra: extra.to_vec(),
            memory,
            imports,
            got_slots,
            got_tinfo_map,
            synthetic_symbols,
            handlers: RefCell::new(BTreeMap::new()),
            caught_stack: RefCell::new(Vec::new()),
            active_exceptions: RefCell::new(BTreeMap::new()),
            jmp_bufs: RefCell::new(BTreeMap::new()),
            next_invocation: Cell::new(1),
        })
    }

    pub(super) fn function_at(&self, address: u64) -> Option<&zeus_analysis::Function> {
        self.root
            .function(address)
            .or_else(|| self.extra.iter().find_map(|img| img.function(address)))
    }

    pub(super) fn next_invocation_id(&self) -> u64 {
        let id = self.next_invocation.get();
        self.next_invocation.set(id.saturating_add(1));
        id
    }

    pub(super) fn is_handled_symbol(name: &str, is_darwin: bool) -> bool {
        classify_posix_import(name, is_darwin).is_some()
    }

    pub(super) fn import(&self, address: u64) -> Option<PosixImport> {
        self.imports
            .get(&address)
            .copied()
            .or_else(|| self.got_slots.get(&address).copied())
    }

    pub(super) fn is_external_symbol(&self, address: u64) -> bool {
        self.synthetic_symbols.contains_key(&address)
            || std::iter::once(self.root)
                .chain(self.extra.iter().copied())
                .any(|img| {
                    img.layout.symbols.iter().any(|s| {
                        s.address == Some(address) && s.kind == zeus_core::arch::SymbolKind::Import
                    })
                })
    }

    pub(super) fn run_import(
        &self,
        emu: &mut ZirEmulator,
        imp: PosixImport,
        call_addr: u64,
        cur_func_addr: u64,
        call_stack: &[CallFrame],
        max_call_depth: usize,
    ) -> Result<ImportOutcome, EmuStopReason> {
        let args: [u64; 6] = std::array::from_fn(|i| self.arg(emu, i));
        Ok(match imp {
            PosixImport::Exit => ImportOutcome::Exit(args[0] as u32),
            PosixImport::Abort => {
                let sig = self.os.sig_abrt();
                let handler = self.get_action(sig);
                if handler != 0 && handler != 1 {
                    ImportOutcome::RaiseFault(PosixFault {
                        signal: sig,
                        code: 0,
                        fault_address: call_addr,
                    })
                } else {
                    return Err(EmuStopReason::Halted("abort() called.".into()));
                }
            }
            PosixImport::Raise => {
                let sig = args[0] as i32;
                match self.get_action(sig) {
                    0 => {
                        return Err(EmuStopReason::UnhandledPosixSignal {
                            signal: sig,
                            code: 0,
                            address: call_addr,
                            fault_address: 0,
                        });
                    }
                    1 => ImportOutcome::Return(0),
                    _ => ImportOutcome::RaiseFault(PosixFault {
                        signal: sig,
                        code: 0,
                        fault_address: call_addr,
                    }),
                }
            }
            PosixImport::SigAction => {
                ImportOutcome::Return(self.sigaction(emu, args[0] as i32, args[1], args[2]))
            }
            PosixImport::Signal => ImportOutcome::Return(self.signal_fn(args[0] as i32, args[1])),
            PosixImport::SigEmptySet
            | PosixImport::SigFillSet
            | PosixImport::SigAddSet
            | PosixImport::SigAltStack => ImportOutcome::Return(0),
            PosixImport::GetPageSize => ImportOutcome::Return(self.os.page_size()),
            PosixImport::Sysconf => ImportOutcome::Return(self.sysconf(args[0])),
            PosixImport::Mmap => ImportOutcome::Return(self.memory.mmap(
                emu,
                args[0],
                args[1],
                args[2] as u32,
                args[3] as u32,
            )),
            PosixImport::Mprotect => ImportOutcome::Return(self.memory.mprotect(
                args[0],
                args[1],
                args[2] as u32,
                emu.stack_base,
                emu.heap_cursor,
            )),
            PosixImport::Munmap => ImportOutcome::Return(self.memory.munmap(args[0], args[1])),
            PosixImport::CxaAllocateException => {
                ImportOutcome::Return(self.cxa_allocate_exception(emu, args[0]))
            }
            PosixImport::CxaFreeException | PosixImport::UnwindDeleteException => {
                ImportOutcome::Return(0)
            }
            PosixImport::CxaThrow => ImportOutcome::Transfer(self.cxa_throw(
                args[0],
                args[1],
                args[2],
                cur_func_addr,
                call_addr,
                call_stack,
            )?),
            PosixImport::UnwindRaiseException => ImportOutcome::Transfer(
                self.unwind_raise_exception(emu, args[0], cur_func_addr, call_addr, call_stack)?,
            ),
            PosixImport::UnwindResume => ImportOutcome::Transfer(self.unwind_resume(
                args[0],
                cur_func_addr,
                call_addr,
                call_stack,
            )?),
            PosixImport::CxaRethrow => {
                ImportOutcome::Transfer(self.cxa_rethrow(cur_func_addr, call_addr, call_stack)?)
            }
            PosixImport::CxaBeginCatch => ImportOutcome::Return(self.cxa_begin_catch(args[0])),
            PosixImport::CxaEndCatch => {
                self.cxa_end_catch(emu, max_call_depth)?;
                ImportOutcome::Return(0)
            }
            PosixImport::CxaGetExceptionPtr => {
                ImportOutcome::Return(self.cxa_get_exception_ptr(args[0]))
            }
            PosixImport::SetJmp => ImportOutcome::SetJmp { env: args[0] },
            PosixImport::LongJmp => {
                let raw = args[1] as i32;
                let value = if raw == 0 { 1 } else { raw as i64 as u64 };
                ImportOutcome::LongJmp {
                    env: args[0],
                    value,
                }
            }
            PosixImport::Ptrace => ImportOutcome::Return(emu.eval_posix_ptrace(args[0])),
            PosixImport::Open => {
                ImportOutcome::Return(emu.eval_posix_open(args[0]).unwrap_or(u64::MAX))
            }
            PosixImport::OpenAt => {
                ImportOutcome::Return(emu.eval_posix_open(args[1]).unwrap_or(u64::MAX))
            }
            PosixImport::Read => {
                ImportOutcome::Return(emu.eval_posix_read(args[0], args[1], args[2]).unwrap_or(0))
            }
            PosixImport::Close => ImportOutcome::Return(emu.eval_posix_close(args[0]).unwrap_or(0)),
            PosixImport::ClockGetTime => {
                ImportOutcome::Return(emu.eval_posix_clock_gettime(args[1]))
            }
            PosixImport::GetTimeOfDay => {
                ImportOutcome::Return(emu.eval_posix_gettimeofday(args[0]))
            }
            PosixImport::Fopen => ImportOutcome::Return(emu.eval_posix_fopen(args[0]).unwrap_or(0)),
            PosixImport::Fgets => {
                ImportOutcome::Return(emu.eval_posix_fgets(args[0], args[1], args[2]).unwrap_or(0))
            }
            PosixImport::Fread => ImportOutcome::Return(
                emu.eval_posix_fread(args[0], args[1], args[2], args[3])
                    .unwrap_or(0),
            ),
            PosixImport::Fclose => {
                ImportOutcome::Return(emu.eval_posix_fclose(args[0]).unwrap_or(0))
            }
        })
    }

    pub(super) fn arg(&self, emu: &ZirEmulator, idx: usize) -> u64 {
        let reg = match self.os.arch() {
            Architecture::Arm64 => ["x0", "x1", "x2", "x3", "x4", "x5"].get(idx).copied(),
            Architecture::X86_64 => ["rdi", "rsi", "rdx", "rcx", "r8", "r9"].get(idx).copied(),
            _ => None,
        };
        if let Some(name) = reg {
            emu.get_reg(name)
        } else if self.os.arch() == Architecture::X86_64 && idx == 6 {
            emu.read_int(emu.get_reg("rsp").wrapping_add(8), 8)
        } else {
            0
        }
    }

    pub(super) fn get_action(&self, signum: i32) -> u64 {
        self.handlers
            .borrow()
            .get(&signum)
            .map_or(0, |act| act.handler)
    }

    pub(super) fn sigaction(
        &self,
        emu: &mut ZirEmulator,
        signum: i32,
        act_ptr: u64,
        oldact_ptr: u64,
    ) -> u64 {
        if !(1..=64).contains(&signum) {
            return u64::MAX;
        }
        let mut table = self.handlers.borrow_mut();
        let prev = table.get(&signum).copied().unwrap_or_default();
        if oldact_ptr != 0 {
            if self.os.is_darwin() {
                emu.write_memory(oldact_ptr, &prev.handler.to_le_bytes());
                emu.write_memory(oldact_ptr + 8, &(prev.mask as u32).to_le_bytes());
                emu.write_memory(oldact_ptr + 12, &prev.flags.to_le_bytes());
            } else {
                let mut buf = [0u8; 152];
                buf[0..8].copy_from_slice(&prev.handler.to_le_bytes());
                buf[8..16].copy_from_slice(&prev.mask.to_le_bytes());
                buf[136..140].copy_from_slice(&prev.flags.to_le_bytes());
                emu.write_memory(oldact_ptr, &buf);
            }
        }
        if act_ptr != 0 {
            let act = if self.os.is_darwin() {
                SignalAction {
                    handler: emu.read_int(act_ptr, 8),
                    mask: emu.read_int(act_ptr + 8, 4),
                    flags: emu.read_int(act_ptr + 12, 4) as u32,
                }
            } else {
                SignalAction {
                    handler: emu.read_int(act_ptr, 8),
                    mask: emu.read_int(act_ptr + 8, 8),
                    flags: emu.read_int(act_ptr + 136, 4) as u32,
                }
            };
            table.insert(signum, act);
        }
        0
    }

    pub(super) fn signal_fn(&self, signum: i32, handler: u64) -> u64 {
        if !(1..=64).contains(&signum) {
            return u64::MAX;
        }
        let mut table = self.handlers.borrow_mut();
        let prev = table.get(&signum).copied().unwrap_or_default().handler;
        table.insert(
            signum,
            SignalAction {
                handler,
                mask: 0,
                flags: 0,
            },
        );
        prev
    }

    pub(super) fn sysconf(&self, name: u64) -> u64 {
        if name == self.os.sc_pagesize_arg() {
            self.os.page_size()
        } else {
            u64::MAX
        }
    }

    pub(super) fn fault_to_signal(&self, reason: &EmuStopReason) -> Option<(PosixFault, u64)> {
        match *reason {
            EmuStopReason::X86DivideFault { address, .. } => Some((
                PosixFault {
                    signal: self.os.sig_fpe(),
                    code: 7, // FPE_INTDIV
                    fault_address: address,
                },
                address,
            )),
            EmuStopReason::X86InvalidOpcode { address } => Some((
                PosixFault {
                    signal: self.os.sig_ill(),
                    code: 1, // ILL_ILLOPC
                    fault_address: address,
                },
                address,
            )),
            EmuStopReason::X86Breakpoint { address } => {
                let pc = if self.os.arch() == Architecture::X86_64 {
                    address.wrapping_add(1)
                } else {
                    address
                };
                Some((
                    PosixFault {
                        signal: self.os.sig_trap(),
                        code: 1, // TRAP_BRKPT
                        fault_address: pc,
                    },
                    pc,
                ))
            }
            EmuStopReason::X86AccessViolation {
                address,
                fault_address,
                ..
            } => Some((
                PosixFault {
                    signal: self.os.sig_segv(),
                    code: 1,
                    fault_address,
                },
                address,
            )),
            _ => None,
        }
    }

    pub(super) fn dispatch_signal(
        &self,
        emu: &mut ZirEmulator,
        max_call_depth: usize,
        fault: PosixFault,
        fault_pc: u64,
    ) -> Result<Option<(u64, u64)>, EmuStopReason> {
        let act = self
            .handlers
            .borrow()
            .get(&fault.signal)
            .copied()
            .unwrap_or_default();
        if act.handler == 0 || act.handler == 1 {
            return Ok(None);
        }
        if act.flags & self.os.sa_resethand_flag() != 0 {
            self.handlers.borrow_mut().remove(&fault.signal);
        }
        let info_ptr = emu.alloc_heap(128);
        let uctx_ptr = emu.alloc_heap(1088);
        self.write_siginfo(emu, info_ptr, fault);
        let prev_x64_status = self.capture_ucontext(emu, uctx_ptr, fault_pc);
        let is_siginfo = act.flags & self.os.sa_siginfo_flag() != 0;
        let args = if is_siginfo {
            [fault.signal as u64, info_ptr, uctx_ptr]
        } else {
            [fault.signal as u64, 0, 0]
        };
        let sp = self.child_sp(emu)?;
        let cpu = std::mem::take(&mut emu.cpu);
        let register_high_halves = std::mem::take(&mut emu.register_high_halves);
        let register_upper_lanes = std::mem::take(&mut emu.register_upper_lanes);
        let temps = std::mem::take(&mut emu.temps);
        let temp_high_halves = std::mem::take(&mut emu.temp_high_halves);
        let temp_upper_lanes = std::mem::take(&mut emu.temp_upper_lanes);
        let (entry_sp, stack_base) = (emu.entry_sp, emu.stack_base);
        let x86_direction_flag = std::mem::replace(&mut emu.x86_direction_flag, false);

        self.enter_child(emu, sp, &args);
        let result = emu.run_interprocedurally_with_posix(
            self.root,
            act.handler,
            max_call_depth,
            None,
            Some(self),
            true,
            None,
        );

        emu.cpu = cpu;
        emu.register_high_halves = register_high_halves;
        emu.register_upper_lanes = register_upper_lanes;
        emu.temps = temps;
        emu.temp_high_halves = temp_high_halves;
        emu.temp_upper_lanes = temp_upper_lanes;
        emu.entry_sp = entry_sp;
        emu.stack_base = stack_base;
        emu.x86_direction_flag = x86_direction_flag;

        match result {
            Ok(EmuStopReason::Returned(_)) => {}
            Ok(reason) => return Err(reason),
            Err(err) => return Err(EmuStopReason::Halted(err)),
        }
        let next_pc = if is_siginfo {
            self.restore_ucontext(emu, uctx_ptr, prev_x64_status)?
        } else {
            fault_pc
        };
        Ok(Some((next_pc, act.handler)))
    }

    fn write_siginfo(&self, emu: &mut ZirEmulator, ptr: u64, fault: PosixFault) {
        let mut buf = [0u8; 128];
        buf[0..4].copy_from_slice(&fault.signal.to_le_bytes());
        buf[8..12].copy_from_slice(&fault.code.to_le_bytes());
        let addr_off = if self.os.is_darwin() { 24 } else { 16 };
        buf[addr_off..addr_off + 8].copy_from_slice(&fault.fault_address.to_le_bytes());
        emu.write_memory(ptr, &buf);
    }

    fn capture_ucontext(&self, emu: &mut ZirEmulator, uctx_ptr: u64, pc: u64) -> u32 {
        match self.os {
            PosixOs::DarwinArm64 => {
                let mut uctx = [0u8; 64];
                let mctx_ptr = uctx_ptr + 64;
                uctx[48..56].copy_from_slice(&mctx_ptr.to_le_bytes());
                emu.write_memory(uctx_ptr, &uctx);

                let mut mctx = [0u8; 1024];
                for i in 0..29 {
                    let name = format!("x{i}");
                    let val = emu.get_reg(&name);
                    let off = 16 + i * 8;
                    mctx[off..off + 8].copy_from_slice(&val.to_le_bytes());
                }
                mctx[248..256].copy_from_slice(&emu.get_reg("x29").to_le_bytes());
                mctx[256..264].copy_from_slice(&emu.get_reg("x30").to_le_bytes());
                mctx[264..272].copy_from_slice(&emu.get_reg("sp").to_le_bytes());
                mctx[272..280].copy_from_slice(&pc.to_le_bytes());
                let cur_nzcv = emu.get_reg("nzcv");
                let nzcv = if cur_nzcv == UNKNOWN_NZCV {
                    0
                } else {
                    ((cur_nzcv & 0xf) as u32) << 28
                };
                mctx[280..284].copy_from_slice(&nzcv.to_le_bytes());
                emu.write_memory(mctx_ptr, &mctx);
                nzcv
            }
            PosixOs::DarwinX64 => {
                let mut uctx = [0u8; 64];
                let mctx_ptr = uctx_ptr + 64;
                uctx[48..56].copy_from_slice(&mctx_ptr.to_le_bytes());
                emu.write_memory(uctx_ptr, &uctx);

                let mut mctx = [0u8; 1024];
                for (i, reg) in X64_GP_ORDER.iter().enumerate() {
                    let off = 16 + i * 8;
                    mctx[off..off + 8].copy_from_slice(&emu.get_reg(reg).to_le_bytes());
                }
                mctx[144..152].copy_from_slice(&pc.to_le_bytes());
                let status = zeus_ir::x86::architectural_status(emu.get_reg("x86_flags"));
                mctx[152..160].copy_from_slice(&u64::from(status).to_le_bytes());
                emu.write_memory(mctx_ptr, &mctx);
                status
            }
            PosixOs::LinuxX64 => {
                let mut uctx = [0u8; 1024];
                for &(reg, off) in &LINUX_X64_GREGS {
                    uctx[off..off + 8].copy_from_slice(&emu.get_reg(reg).to_le_bytes());
                }
                uctx[168..176].copy_from_slice(&pc.to_le_bytes());
                let status = zeus_ir::x86::architectural_status(emu.get_reg("x86_flags"));
                uctx[176..184].copy_from_slice(&u64::from(status).to_le_bytes());
                emu.write_memory(uctx_ptr, &uctx);
                status
            }
            PosixOs::LinuxArm64 => {
                let mut uctx = [0u8; 1024];
                for i in 0..31 {
                    let name = format!("x{i}");
                    let off = 192 + i * 8;
                    uctx[off..off + 8].copy_from_slice(&emu.get_reg(&name).to_le_bytes());
                }
                uctx[440..448].copy_from_slice(&emu.get_reg("sp").to_le_bytes());
                uctx[448..456].copy_from_slice(&pc.to_le_bytes());
                let cur_nzcv = emu.get_reg("nzcv");
                let nzcv = if cur_nzcv == UNKNOWN_NZCV {
                    0
                } else {
                    (cur_nzcv & 0xf) << 28
                };
                uctx[456..464].copy_from_slice(&nzcv.to_le_bytes());
                emu.write_memory(uctx_ptr, &uctx);
                nzcv as u32
            }
        }
    }

    fn restore_ucontext(
        &self,
        emu: &mut ZirEmulator,
        uctx_ptr: u64,
        prev_x64_status: u32,
    ) -> Result<u64, EmuStopReason> {
        match self.os {
            PosixOs::DarwinArm64 => {
                let mctx_ptr = emu.read_int(uctx_ptr + 48, 8);
                for i in 0..29 {
                    let val = emu.read_int(mctx_ptr + 16 + (i as u64) * 8, 8);
                    emu.set_reg(&format!("x{i}"), val);
                }
                emu.set_reg("x29", emu.read_int(mctx_ptr + 248, 8));
                emu.set_reg("x30", emu.read_int(mctx_ptr + 256, 8));
                emu.set_reg("sp", emu.read_int(mctx_ptr + 264, 8));
                let pc = emu.read_int(mctx_ptr + 272, 8);
                let cpsr = emu.read_int(mctx_ptr + 280, 4);
                let masked_nzcv = cpsr & 0xf000_0000;
                if masked_nzcv != u64::from(prev_x64_status) {
                    emu.set_reg("nzcv", masked_nzcv >> 28);
                }
                Ok(pc)
            }
            PosixOs::DarwinX64 => {
                let mctx_ptr = emu.read_int(uctx_ptr + 48, 8);
                for (i, reg) in X64_GP_ORDER.iter().enumerate() {
                    let val = emu.read_int(mctx_ptr + 16 + (i as u64) * 8, 8);
                    emu.set_reg(reg, val);
                }
                let pc = emu.read_int(mctx_ptr + 144, 8);
                let next_status = emu.read_int(mctx_ptr + 152, 8) as u32;
                if next_status != prev_x64_status {
                    let flags = zeus_ir::x86::edit_architectural_status(
                        emu.get_reg("x86_flags"),
                        prev_x64_status & !0x1_0100,
                        next_status & !0x1_0100,
                    )
                    .unwrap_or(0);
                    emu.set_reg("x86_flags", flags);
                }
                Ok(pc)
            }
            PosixOs::LinuxX64 => {
                for &(reg, off) in &LINUX_X64_GREGS {
                    let val = emu.read_int(uctx_ptr + off as u64, 8);
                    emu.set_reg(reg, val);
                }
                let pc = emu.read_int(uctx_ptr + 168, 8);
                let next_status = emu.read_int(uctx_ptr + 176, 8) as u32;
                if next_status != prev_x64_status {
                    let flags = zeus_ir::x86::edit_architectural_status(
                        emu.get_reg("x86_flags"),
                        prev_x64_status & !0x1_0100,
                        next_status & !0x1_0100,
                    )
                    .unwrap_or(0);
                    emu.set_reg("x86_flags", flags);
                }
                Ok(pc)
            }
            PosixOs::LinuxArm64 => {
                for i in 0..31 {
                    let val = emu.read_int(uctx_ptr + 192 + (i as u64) * 8, 8);
                    emu.set_reg(&format!("x{i}"), val);
                }
                emu.set_reg("sp", emu.read_int(uctx_ptr + 440, 8));
                let pc = emu.read_int(uctx_ptr + 448, 8);
                let pstate = emu.read_int(uctx_ptr + 456, 8) & 0xf000_0000;
                if pstate != u64::from(prev_x64_status) {
                    emu.set_reg("nzcv", pstate >> 28);
                }
                Ok(pc)
            }
        }
    }

    pub(super) fn cxa_allocate_exception(&self, emu: &mut ZirEmulator, size: u64) -> u64 {
        let total = CXA_HEADER_BYTES.saturating_add(size.max(8));
        let raw = emu.alloc_heap(total);
        emu.write_memory(raw, &vec![0u8; total.min(65_536) as usize]);
        raw.saturating_add(CXA_HEADER_BYTES)
    }

    pub(super) fn cxa_throw(
        &self,
        object_addr: u64,
        type_info: u64,
        destructor: u64,
        current_func: u64,
        current_pc: u64,
        callers: &[CallFrame],
    ) -> Result<CatchTransfer, EmuStopReason> {
        let header_addr = object_addr.wrapping_sub(CXA_HEADER_BYTES);
        let exc = CxaException {
            header_addr,
            object_addr,
            type_info,
            destructor,
            adjusted_ptr: object_addr,
            caught: false,
            rethrown: false,
        };
        self.active_exceptions.borrow_mut().insert(header_addr, exc);
        self.search_and_unwind(header_addr, current_func, current_pc, callers, true)
    }

    pub(super) fn unwind_raise_exception(
        &self,
        emu: &ZirEmulator,
        header_addr: u64,
        current_func: u64,
        current_pc: u64,
        callers: &[CallFrame],
    ) -> Result<CatchTransfer, EmuStopReason> {
        let type_info = emu.read_int(header_addr.wrapping_add(CXA_HEADER_BYTES - 32), 8);
        let exc = CxaException {
            header_addr,
            object_addr: header_addr.wrapping_add(CXA_HEADER_BYTES),
            type_info,
            destructor: 0,
            adjusted_ptr: header_addr.wrapping_add(CXA_HEADER_BYTES),
            caught: false,
            rethrown: false,
        };
        self.active_exceptions
            .borrow_mut()
            .entry(header_addr)
            .or_insert(exc);
        self.search_and_unwind(header_addr, current_func, current_pc, callers, true)
    }

    pub(super) fn unwind_resume(
        &self,
        header_addr: u64,
        current_func: u64,
        current_pc: u64,
        callers: &[CallFrame],
    ) -> Result<CatchTransfer, EmuStopReason> {
        self.search_and_unwind(header_addr, current_func, current_pc, callers, false)
    }

    pub(super) fn cxa_rethrow(
        &self,
        current_func: u64,
        current_pc: u64,
        callers: &[CallFrame],
    ) -> Result<CatchTransfer, EmuStopReason> {
        let header_addr = self
            .caught_stack
            .borrow_mut()
            .last_mut()
            .map(|exc| {
                exc.rethrown = true;
                exc.header_addr
            })
            .ok_or_else(|| {
                EmuStopReason::Halted("std::rethrow without active caught exception.".into())
            })?;
        if let Some(active) = self.active_exceptions.borrow_mut().get_mut(&header_addr) {
            active.rethrown = true;
            active.caught = false;
        }
        self.search_and_unwind(header_addr, current_func, current_pc, callers, true)
    }

    pub(super) fn cxa_begin_catch(&self, header_addr: u64) -> u64 {
        if let Some(mut exc) = self.active_exceptions.borrow().get(&header_addr).cloned() {
            exc.caught = true;
            exc.rethrown = false;
            let adjusted = exc.adjusted_ptr;
            self.caught_stack.borrow_mut().push(exc);
            adjusted
        } else {
            header_addr.wrapping_add(CXA_HEADER_BYTES)
        }
    }

    pub(super) fn cxa_end_catch(
        &self,
        emu: &mut ZirEmulator,
        max_call_depth: usize,
    ) -> Result<(), EmuStopReason> {
        let Some(exc) = self.caught_stack.borrow_mut().pop() else {
            return Ok(());
        };
        if exc.rethrown {
            return Ok(());
        }
        if exc.destructor != 0 {
            let sp = self.child_sp(emu)?;
            let cpu = std::mem::take(&mut emu.cpu);
            let register_high_halves = std::mem::take(&mut emu.register_high_halves);
            let register_upper_lanes = std::mem::take(&mut emu.register_upper_lanes);
            let temps = std::mem::take(&mut emu.temps);
            let temp_high_halves = std::mem::take(&mut emu.temp_high_halves);
            let temp_upper_lanes = std::mem::take(&mut emu.temp_upper_lanes);
            let (entry_sp, stack_base) = (emu.entry_sp, emu.stack_base);

            self.enter_child(emu, sp, &[exc.object_addr]);
            let result = emu.run_interprocedurally_with_posix(
                self.root,
                exc.destructor,
                max_call_depth,
                None,
                Some(self),
                true,
                None,
            );

            emu.cpu = cpu;
            emu.register_high_halves = register_high_halves;
            emu.register_upper_lanes = register_upper_lanes;
            emu.temps = temps;
            emu.temp_high_halves = temp_high_halves;
            emu.temp_upper_lanes = temp_upper_lanes;
            emu.entry_sp = entry_sp;
            emu.stack_base = stack_base;

            match result {
                Ok(EmuStopReason::Returned(_)) => {}
                Ok(reason) => return Err(reason),
                Err(err) => return Err(EmuStopReason::Halted(err)),
            }
        }
        self.active_exceptions.borrow_mut().remove(&exc.header_addr);
        Ok(())
    }

    pub(super) fn cxa_get_exception_ptr(&self, header_addr: u64) -> u64 {
        self.active_exceptions
            .borrow()
            .get(&header_addr)
            .map_or_else(
                || header_addr.wrapping_add(CXA_HEADER_BYTES),
                |exc| exc.adjusted_ptr,
            )
    }

    fn search_and_unwind(
        &self,
        header_addr: u64,
        current_func: u64,
        current_pc: u64,
        callers: &[CallFrame],
        include_current: bool,
    ) -> Result<CatchTransfer, EmuStopReason> {
        let thrown_tinfo = self
            .active_exceptions
            .borrow()
            .get(&header_addr)
            .map_or(0, |exc| exc.type_info);
        let frame_count = callers.len();
        let mut candidate_frames: Vec<(usize, u64, u64, Option<SavedRegs>)> = Vec::new();
        if include_current {
            candidate_frames.push((frame_count, current_func, current_pc, None));
        }
        for (depth, frame) in callers.iter().enumerate().rev() {
            let Some(ret_pc) = frame.resume_pc else {
                continue;
            };
            let site_pc = ret_pc.saturating_sub(1);
            candidate_frames.push((depth, frame.func_addr, site_pc, frame.posix_saved));
        }

        // Phase 1 check: confirm a catching handler exists before running cleanups,
        // or locate cleanup/handler in single pass when a handler exists.
        let mut has_handler = false;
        let mut first_transfer: Option<CatchTransfer> = None;
        for &(depth, func_addr, site_pc, saved_regs) in &candidate_frames {
            let Some(sites) = self.function_exception_sites(func_addr) else {
                continue;
            };
            let Some(site) = sites.iter().find(|s| {
                s.mechanism == ExceptionMechanism::Itanium
                    && s.range.contains(&site_pc)
                    && s.landing_pad != 0
            }) else {
                continue;
            };
            if let Some((filter, adj_offset)) = self.match_site_catch(thrown_tinfo, site) {
                has_handler = true;
                if first_transfer.is_none() {
                    if let Some(exc) = self.active_exceptions.borrow_mut().get_mut(&header_addr) {
                        exc.adjusted_ptr = exc.object_addr.wrapping_add(adj_offset as u64);
                    }
                    first_transfer = Some(CatchTransfer {
                        function: func_addr,
                        depth,
                        landing_pad: site.landing_pad,
                        header_addr,
                        selector: u64::try_from(filter).unwrap_or(0),
                        saved_regs,
                    });
                }
                break;
            } else if first_transfer.is_none() && site.filters.contains(&0) {
                first_transfer = Some(CatchTransfer {
                    function: func_addr,
                    depth,
                    landing_pad: site.landing_pad,
                    header_addr,
                    selector: 0,
                    saved_regs,
                });
            }
        }
        if !has_handler {
            return Err(EmuStopReason::UnhandledPosixException {
                address: current_pc,
                type_name: self.type_name_for(thrown_tinfo),
            });
        }
        first_transfer.ok_or_else(|| EmuStopReason::UnhandledPosixException {
            address: current_pc,
            type_name: self.type_name_for(thrown_tinfo),
        })
    }

    fn function_exception_sites(&self, func_addr: u64) -> Option<Vec<ExceptionSite>> {
        let function = self.root.function(func_addr)?;
        self.root.exception_sites(function)
    }

    fn type_name_for(&self, type_info: u64) -> Option<String> {
        if type_info == 0 {
            return None;
        }
        if let Some(cls) = self
            .root
            .metadata
            .cpp_classes
            .iter()
            .find(|cls| cls.abi == CppAbi::Itanium && cls.type_info == type_info)
        {
            return Some(cls.name.clone());
        }
        for sym in &self.root.layout.symbols {
            if sym.address == Some(type_info) {
                return Some(sym.name.clone());
            }
        }
        self.synthetic_symbols.get(&type_info).cloned()
    }

    fn canonical_zti_name(name: &str) -> &str {
        name.trim()
            .trim_start_matches('_')
            .strip_prefix("ZTI")
            .unwrap_or_else(|| name.trim().trim_start_matches('_'))
    }

    fn match_site_catch(&self, thrown_tinfo: u64, site: &ExceptionSite) -> Option<(i64, i64)> {
        let mut fallback_catch_all = None;
        for catch in &site.catches {
            if catch.filter <= 0 {
                continue;
            }
            if catch.reference.is_none() && catch.type_name.is_none() {
                fallback_catch_all.get_or_insert((catch.filter, 0));
                continue;
            }
            if let Some(offset) = self.match_catch_type(thrown_tinfo, catch) {
                return Some((catch.filter, offset));
            }
        }
        fallback_catch_all
    }

    fn match_catch_type(&self, thrown_tinfo: u64, catch: &ExceptionCatch) -> Option<i64> {
        let target_tinfo = self.resolve_catch_tinfo(catch);
        if let Some(target) = target_tinfo
            && let Some(offset) =
                itanium_base_offset(&self.root.metadata.cpp_classes, thrown_tinfo, target)
        {
            return Some(offset);
        }
        let catch_mangled = catch
            .type_name
            .as_deref()
            .map(Self::canonical_zti_name)
            .filter(|s| !s.is_empty());
        let thrown_mangled = self
            .synthetic_symbols
            .get(&thrown_tinfo)
            .map(|s| Self::canonical_zti_name(s))
            .or_else(|| {
                self.root
                    .layout
                    .symbols
                    .iter()
                    .find(|sym| sym.address == Some(thrown_tinfo))
                    .map(|sym| Self::canonical_zti_name(&sym.name))
            });
        if let (Some(a), Some(b)) = (catch_mangled, thrown_mangled)
            && a == b
        {
            return Some(0);
        }
        // Check transitive classes by type_info symbol name if multiple linked RTTI copies exist.
        if let Some(catch_name) = catch_mangled {
            let mut visited = BTreeSet::new();
            let mut queue = vec![(thrown_tinfo, 0i64)];
            while let Some((cur, acc_off)) = queue.pop() {
                if !visited.insert(cur) {
                    continue;
                }
                if let Some(sym_name) = self
                    .root
                    .layout
                    .symbols
                    .iter()
                    .find(|s| s.address == Some(cur))
                    .map(|s| Self::canonical_zti_name(&s.name))
                    && sym_name == catch_name
                {
                    return Some(acc_off);
                }
                if let Some(cls) = self
                    .root
                    .metadata
                    .cpp_classes
                    .iter()
                    .find(|c| c.abi == CppAbi::Itanium && c.type_info == cur)
                {
                    for base in &cls.bases {
                        if !base.public {
                            continue;
                        }
                        if let CppBaseLocation::Object { offset } = base.location {
                            queue.push((base.type_info, acc_off + offset));
                        }
                    }
                }
            }
        }
        None
    }

    fn resolve_catch_tinfo(&self, catch: &ExceptionCatch) -> Option<u64> {
        if let Some(reference) = catch.reference {
            if !catch.indirect {
                return Some(reference);
            }
            if let Some(&mapped) = self.got_tinfo_map.get(&reference) {
                return Some(mapped);
            }
            if let Some(ptr) = self.read_image_pointer(reference) {
                return Some(ptr);
            }
        }
        if let Some(name) = catch.type_name.as_deref() {
            let needle = Self::canonical_zti_name(name);
            if let Some(sym) = self.root.layout.symbols.iter().find(|s| {
                s.address.is_some()
                    && !s.name.ends_with("@plt")
                    && !s.name.ends_with("$stub")
                    && (Self::canonical_zti_name(&s.name) == needle
                        || zeus_formats::demangle::demangle(&s.name)
                            .as_deref()
                            .and_then(|d| d.strip_prefix("typeinfo for "))
                            == Some(name))
            }) {
                return sym.address;
            }
            if let Some((&addr, _)) = self.synthetic_symbols.iter().find(|(_, s)| {
                Self::canonical_zti_name(s) == needle
                    || zeus_formats::demangle::demangle(s)
                        .as_deref()
                        .and_then(|d| d.strip_prefix("typeinfo for "))
                        == Some(name)
            }) {
                return Some(addr);
            }
        }
        None
    }

    fn read_image_pointer(&self, address: u64) -> Option<u64> {
        let offset = self.root.layout.file_offset(address)?;
        let raw: [u8; 8] = self.root.bytes.get(offset..offset + 8)?.try_into().ok()?;
        let val = u64::from_le_bytes(raw);
        if val == 0 {
            return None;
        }
        if self.root.layout.file_offset(val).is_some() {
            return Some(val);
        }
        if self.root.layout.macho_chained_fixups.is_some() {
            let arm64e = self
                .root
                .layout
                .subtype
                .as_deref()
                .is_some_and(|s| s.starts_with("arm64e"));
            let is_bind = if arm64e {
                val & (1 << 62) != 0
            } else {
                val & (1 << 63) != 0
            };
            if is_bind {
                return Some(val);
            }
            let target = if arm64e {
                if val >> 63 == 0 {
                    val & ((1 << 43) - 1)
                } else {
                    val & 0xffff_ffff
                }
            } else {
                val & ((1 << 36) - 1)
            };
            let relative = self.root.layout.image_base?.checked_add(target);
            if let Some(resolved) = [Some(target), relative]
                .into_iter()
                .flatten()
                .find(|&addr| self.root.layout.file_offset(addr).is_some())
            {
                return Some(resolved);
            }
        }
        Some(val)
    }

    fn child_sp(&self, emu: &ZirEmulator) -> Result<u64, EmuStopReason> {
        let cur_sp = match self.os.arch() {
            Architecture::Arm64 => emu.get_reg("sp"),
            Architecture::X86_64 => emu.get_reg("rsp"),
            _ => 0,
        };
        let aligned = cur_sp & !15;
        let reserve = if self.os.arch() == Architecture::X86_64 {
            136
        } else {
            128
        };
        aligned.checked_sub(reserve).ok_or_else(|| {
            EmuStopReason::Halted("No stack space for POSIX signal or cleanup child call.".into())
        })
    }

    fn enter_child(&self, emu: &mut ZirEmulator, sp: u64, args: &[u64]) {
        match self.os.arch() {
            Architecture::Arm64 => {
                emu.set_reg("sp", sp);
                for (reg, &val) in ["x0", "x1", "x2", "x3"].iter().zip(args) {
                    emu.set_reg(reg, val);
                }
            }
            Architecture::X86_64 => {
                emu.set_reg("rsp", sp);
                for (reg, &val) in ["rdi", "rsi", "rdx", "rcx"].iter().zip(args) {
                    emu.set_reg(reg, val);
                }
            }
            _ => {}
        }
        emu.invalidate_flags();
    }
}

fn itanium_base_offset(classes: &[CppClass], current: u64, target: u64) -> Option<i64> {
    if current == 0 || target == 0 {
        return None;
    }
    if current == target {
        return Some(0);
    }
    let mut visited = BTreeSet::new();
    let mut work = vec![(current, 0i64)];
    while let Some((tinfo, acc_offset)) = work.pop() {
        if !visited.insert(tinfo) {
            continue;
        }
        if tinfo == target {
            return Some(acc_offset);
        }
        let Some(cls) = classes
            .iter()
            .find(|c| c.abi == CppAbi::Itanium && c.type_info == tinfo)
        else {
            continue;
        };
        for base in &cls.bases {
            if !base.public {
                continue;
            }
            if let CppBaseLocation::Object { offset } = base.location {
                work.push((base.type_info, acc_offset + offset));
            }
        }
    }
    None
}

fn classify_posix_import(name: &str, is_darwin: bool) -> Option<PosixImport> {
    let base = name
        .trim()
        .strip_suffix("@plt")
        .or_else(|| name.trim().strip_suffix("$stub"))
        .unwrap_or(name.trim());
    let base = base
        .strip_prefix("__imp_")
        .or_else(|| base.strip_prefix("imp_"))
        .unwrap_or(base);
    let stripped = if is_darwin {
        base.strip_prefix('_').unwrap_or(base)
    } else {
        base
    };
    Some(match stripped {
        "sigaction" => PosixImport::SigAction,
        "signal" => PosixImport::Signal,
        "sigemptyset" => PosixImport::SigEmptySet,
        "sigfillset" => PosixImport::SigFillSet,
        "sigaddset" => PosixImport::SigAddSet,
        "sigaltstack" => PosixImport::SigAltStack,
        "raise" => PosixImport::Raise,
        "mmap" => PosixImport::Mmap,
        "mprotect" => PosixImport::Mprotect,
        "munmap" => PosixImport::Munmap,
        "getpagesize" => PosixImport::GetPageSize,
        "sysconf" => PosixImport::Sysconf,
        "__cxa_allocate_exception" => PosixImport::CxaAllocateException,
        "__cxa_free_exception" => PosixImport::CxaFreeException,
        "__cxa_throw" => PosixImport::CxaThrow,
        "__cxa_begin_catch" => PosixImport::CxaBeginCatch,
        "__cxa_end_catch" => PosixImport::CxaEndCatch,
        "__cxa_rethrow" => PosixImport::CxaRethrow,
        "__cxa_get_exception_ptr" => PosixImport::CxaGetExceptionPtr,
        "_Unwind_RaiseException" => PosixImport::UnwindRaiseException,
        "_Unwind_Resume" => PosixImport::UnwindResume,
        "_Unwind_DeleteException" => PosixImport::UnwindDeleteException,
        "setjmp" | "_setjmp" | "sigsetjmp" | "__sigsetjmp" => PosixImport::SetJmp,
        "longjmp" | "_longjmp" | "siglongjmp" => PosixImport::LongJmp,
        "ptrace" => PosixImport::Ptrace,
        "open" | "open64" => PosixImport::Open,
        "openat" | "openat64" => PosixImport::OpenAt,
        "read" => PosixImport::Read,
        "close" => PosixImport::Close,
        "clock_gettime" => PosixImport::ClockGetTime,
        "gettimeofday" => PosixImport::GetTimeOfDay,
        "fopen" | "fopen64" => PosixImport::Fopen,
        "fgets" => PosixImport::Fgets,
        "fread" => PosixImport::Fread,
        "fclose" => PosixImport::Fclose,
        "exit" | "_exit" | "_Exit" => PosixImport::Exit,
        "abort" => PosixImport::Abort,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Endian;

    #[test]
    fn posix_memory_map_distinguishes_darwin_sigbus_and_linux_sigsegv_and_epoch() {
        let darwin = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        let linux = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        let darwin_map =
            PosixMemoryMap::from_layout(PosixOs::DarwinArm64, &darwin, BTreeSet::new());
        let linux_map = PosixMemoryMap::from_layout(PosixOs::LinuxX64, &linux, BTreeSet::new());

        let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        let page = darwin_map.mmap(&mut emu, 0, 0x4000, 1, 0); // PROT_READ
        assert_eq!(page & 0x3fff, 0);
        assert_eq!(
            darwin_map.check_access(page, 4, PosixAccess::Write, emu.stack_base, emu.heap_cursor),
            Err(PosixFault {
                signal: 10, // SIGBUS on Darwin
                code: 2,
                fault_address: page,
            })
        );
        assert_eq!(
            darwin_map.check_access(
                0x1000,
                4,
                PosixAccess::Read,
                emu.stack_base,
                emu.heap_cursor
            ),
            Err(PosixFault {
                signal: 11, // SIGSEGV unmapped
                code: 1,
                fault_address: 0x1000,
            })
        );
        assert_eq!(
            darwin_map.mprotect(page, 0x4000, 7, emu.stack_base, emu.heap_cursor), // RWX
            0
        );
        assert!(darwin_map.code_epoch() >= 1);
        darwin_map.mark_code_written(page, 16);
        assert!(darwin_map.is_code_dirty(page));
        assert!(darwin_map.is_overridden(page));
        assert_eq!(darwin_map.munmap(page, 0x4000), 0);
        assert!(!darwin_map.is_code_dirty(page));
        assert_eq!(
            darwin_map.check_access(page, 1, PosixAccess::Read, emu.stack_base, emu.heap_cursor),
            Err(PosixFault {
                signal: 11,
                code: 1,
                fault_address: page,
            })
        );

        let mut emu_x64 = ZirEmulator::new(Architecture::X86_64, Endian::Little);
        let lpage = linux_map.mmap(&mut emu_x64, 0, 0x1000, 1, 0); // PROT_READ
        assert_eq!(
            linux_map.check_access(
                lpage,
                4,
                PosixAccess::Write,
                emu_x64.stack_base,
                emu_x64.heap_cursor
            ),
            Err(PosixFault {
                signal: 11, // SIGSEGV SEGV_ACCERR on Linux
                code: 2,
                fault_address: lpage,
            })
        );
    }
}
