//! Windows x64 exception dispatch over frames recorded by the emulator.

use super::windows_image::forward_library;
use super::{CallFrame, EmuStopReason, WindowsModule, ZirEmulator};
use serde::{Deserialize, Serialize};
use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use zeus_analysis::analysis::{
    Analysis, ExceptionMechanism, ExceptionSite, WindowsCppCatchableType, WindowsCppFrame,
    WindowsCppHandler,
};
use zeus_core::arch::{Architecture, PeExportTarget, PeSymbol, SymbolKind};
use zeus_formats::binary::{self, pe64_relocated_code_targets};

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
    Filter,
    Cleanup,
    Catch,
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

#[derive(Clone, Copy)]
pub(super) enum Import {
    RaiseException,
    CxxThrowException,
    RethrowExceptionPtr,
    ExceptionPtr(PointerOp),
    ExitProcess,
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
                let model = match name {
                    "RaiseException" if kernel => Import::RaiseException,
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

pub(super) struct Runtime<'image> {
    pub(super) root: &'image Analysis,
    modules: &'image [WindowsModule],
    imports: BTreeMap<u64, Import>,
    linked_slots: BTreeSet<u64>,
    relocated_entries: OnceCell<BTreeSet<u64>>,
    pub(super) exception_ptrs: exception_ptr::ExceptionPtrs,
}

impl<'image> Runtime<'image> {
    pub(super) fn for_images(
        analysis: &'image Analysis,
        modules: &'image [WindowsModule],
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
        for image in std::iter::once(analysis).chain(modules.iter().map(WindowsModule::analysis)) {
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
                    None => continue,
                };
                imports.insert(slot, import);
                seed_import(emu, slot, slot);
            }
        }
        Some(Self {
            root: analysis,
            modules,
            imports,
            linked_slots,
            relocated_entries: OnceCell::new(),
            exception_ptrs: exception_ptr::ExceptionPtrs::default(),
        })
    }

    pub(super) fn analysis(&self, address: u64) -> Option<&'image Analysis> {
        if self.root.layout.section(address).is_some() {
            return Some(self.root);
        }
        self.modules
            .iter()
            .find(|module| module.mapped_range().contains(&address))
            .map(WindowsModule::analysis)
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
    if (0..8).all(|offset| !emu.ram_overlay.contains_key(&slot.wrapping_add(offset))) {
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

struct FrameSite {
    function: u64,
    control_pc: u64,
}

pub(super) enum Dispatch {
    Continue(u64),
    Catch {
        function: u64,
        landing: u64,
        depth: usize,
        code: u32,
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
    Cpp,
    Saved,
    Hardware(u32),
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
        if let RaiseKind::Hardware(code) = site.kind {
            return Ok((
                Self {
                    code,
                    flags: 0,
                    address,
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
                [object.address, 0, 0],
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
    context_address: u64,
    context: [u8; 0x4d0],
}

impl ExceptionPointers {
    fn new(emu: &mut ZirEmulator, exception: &Exception, control_pc: u64) -> Self {
        let record = exception.record();
        let record_address = emu.alloc_heap(record.len() as u64);
        emu.seed_memory(record_address, &record);

        // AMD64 CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT.
        // The scalar floating-point model uses the reset MXCSR.
        let mut context = [0u8; 0x4d0];
        context[0x30..0x34].copy_from_slice(&0x0010_000bu32.to_le_bytes());
        context[0x34..0x38].copy_from_slice(&0x1f80u32.to_le_bytes());
        context[0x100..0x102].copy_from_slice(&0x037fu16.to_le_bytes());
        context[0x118..0x11c].copy_from_slice(&0x1f80u32.to_le_bytes());
        let status = zeus_ir::x86::architectural_status(emu.get_reg("x86_flags"));
        context[0x44..0x48].copy_from_slice(&status.to_le_bytes());
        for (slot, name) in context[0x78..0xf8]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(CONTEXT_GP)
        {
            *slot = emu.get_reg(name).to_le_bytes();
        }
        context[0xf8..0x100].copy_from_slice(&control_pc.to_le_bytes());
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
        let context_address = emu.alloc_heap(context.len() as u64);
        emu.seed_memory(context_address, &context);
        let address = emu.alloc_heap(16);
        emu.seed_memory(address, &record_address.to_le_bytes());
        emu.seed_memory(address + 8, &context_address.to_le_bytes());
        Self {
            address,
            context_address,
            context,
        }
    }

    fn resume(&self, emu: &mut ZirEmulator) -> Result<u64, EmuStopReason> {
        let changed = emu.read_memory(self.context_address, self.context.len());
        // Changing frame anchors would invalidate the lifted stack slots.
        if changed[..0x44] != self.context[..0x44]
            || changed[0x48..0x78] != self.context[0x48..0x78]
            || changed[0x98..0xa8] != self.context[0x98..0xa8]
            || changed[0x100..CONTEXT_XMM_START] != self.context[0x100..CONTEXT_XMM_START]
            || changed[CONTEXT_XMM_END..] != self.context[CONTEXT_XMM_END..]
        {
            return Err(EmuStopReason::Halted(
                "The Windows filter modified unsupported fields of the continuation context."
                    .into(),
            ));
        }
        let read_status =
            |bytes: &[u8]| u32::from_le_bytes(bytes[0x44..0x48].try_into().expect("EFLAGS field"));
        let flags = zeus_ir::x86::edit_architectural_status(
            emu.get_reg("x86_flags"),
            read_status(&self.context),
            read_status(&changed),
        )
        .ok_or_else(|| {
            EmuStopReason::Halted("The Windows filter edited unmodeled EFLAGS bits.".into())
        })?;
        emu.set_reg("x86_flags", flags);
        for ((name, bytes), original) in CONTEXT_GP
            .into_iter()
            .zip(changed[0x78..0xf8].as_chunks::<8>().0)
            .zip(self.context[0x78..0xf8].as_chunks::<8>().0)
        {
            if bytes != original {
                emu.set_reg(name, u64::from_le_bytes(*bytes));
            }
        }
        for ((name, bytes), original) in CONTEXT_XMM
            .into_iter()
            .zip(
                changed[CONTEXT_XMM_START..CONTEXT_XMM_END]
                    .as_chunks::<16>()
                    .0,
            )
            .zip(
                self.context[CONTEXT_XMM_START..CONTEXT_XMM_END]
                    .as_chunks::<16>()
                    .0,
            )
        {
            if bytes != original {
                emu.write_vector_value(
                    &zeus_ir::VarNode::reg(name, 16),
                    u128::from_le_bytes(*bytes),
                );
            }
        }
        Ok(u64::from_le_bytes(
            changed[0xf8..0x100].try_into().expect("RIP field"),
        ))
    }
}

pub(super) fn dispatch(
    emu: &mut ZirEmulator,
    runtime: &Runtime<'_>,
    raise: RaiseSite,
    callers: &[CallFrame],
    max_call_depth: usize,
    capture_escape: bool,
) -> Result<Dispatch, EmuStopReason> {
    let (exception, phase) = Exception::read(emu, runtime, &raise, callers, max_call_depth)?;
    exception.event(emu, phase, raise.address, callers.len(), None, None);
    let current = Registers::read(emu);
    let mut active = Vec::new();
    let mut pointers = None;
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
        let analysis = runtime.analysis(site.function).ok_or_else(|| {
            EmuStopReason::Halted(format!("No mapped Win64 frame for 0x{control_pc:X}."))
        })?;
        let Some(frame) = active_frame(analysis, site, depth, registers.clone(), callers)? else {
            continue;
        };
        let sites = match &frame.language {
            Language::C(sites) => sites.as_slice(),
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
                let pointers = pointers.get_or_insert_with(|| {
                    ExceptionPointers::new(emu, &exception, raise.control_pc)
                });
                let value = emu.run_windows_funclet(
                    runtime,
                    max_call_depth,
                    &frame.registers,
                    filter,
                    [pointers.address, frame.establisher, 0],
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
                if exception.flags != 0 {
                    return Err(EmuStopReason::UnhandledWindowsException {
                        code: 0xc000_0025,
                        address: raise.address,
                    });
                }
                let target = match &pointers {
                    Some(pointers) => pointers.resume(emu)?,
                    None => raise.control_pc,
                };
                exception.event(
                    emu,
                    WindowsExceptionPhase::Continue,
                    raise.control_pc,
                    callers.len(),
                    (target != raise.control_pc).then_some(target),
                    None,
                );
                return Ok(Dispatch::Continue(target));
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
    if capture_escape && exception.cpp.is_some() {
        unwind_frames(emu, runtime, max_call_depth, &exception, &active, None)?;
        return Ok(Dispatch::Escaped(exception.retain_copy_escape(emu)?));
    }
    Err(EmuStopReason::UnhandledWindowsException {
        code: exception.code,
        address: exception.address,
    })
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
                emu.run_windows_funclet(runtime, max_call_depth, &catcher.registers, copy, args)?;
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
                    cleanup(emu, site.landing_pad, [1, frame.establisher, 0])?;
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
                    cleanup(emu, action.address, [object, frame.establisher, 0])?;
                }
            }
        }
    }
    Ok(())
}
