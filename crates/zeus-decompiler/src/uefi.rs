#![forbid(unsafe_code)]

//! Domain-wide UEFI PE32/PE32+ firmware intelligence:
//! - Public EDK2/UEFI 2.10/PI 1.8 GUID scanning across non-executable sections
//! - Interprocedural `ImageHandle` / `gST` / `gBS` / `gRT` / `gConOut` / `gConIn` discovery
//!   from the PE/UEFI entry point through init helpers (BFS depth <= 3)
//! - Intra-function UEFI vtable indirect call resolution (`gBS->LocateProtocol`,
//!   `gBS->CreateEventEx`, `gBS->LocateHandleBuffer`, `gRT->GetVariable`, etc.)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use zeus_analysis::analysis::{Analysis, Graph};
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::{Op, Space, VarNode, ZirFunction, lift::lift_blocks, optimize, to_ssa};
use zeus_types::TypeLibrary;
use zeus_types::uefi::{
    UefiGlobalKind, UefiServiceMethod, UefiTableKind, format_guid_rfc, lookup_guid,
    lookup_protocol_service, lookup_system_table_field, populate_uefi_types,
};

const MAX_INIT_DEPTH: usize = 3;
const MAX_INIT_FUNCS: usize = 16;
const MAX_INIT_INSNS: usize = 4096;

#[derive(Clone, Debug, Default)]
pub struct UefiModuleContext {
    /// Static global VA -> `(kind, canonical C name e.g. "gBS")`.
    pub globals: BTreeMap<u64, (UefiGlobalKind, String)>,
    /// Static VA -> `(EDK2 name, 16-byte LE wire GUID)`.
    pub known_guids: BTreeMap<u64, (&'static str, [u8; 16])>,
}

impl UefiModuleContext {
    pub fn is_empty(&self) -> bool {
        self.globals.is_empty() && self.known_guids.is_empty()
    }

    pub fn global_name(&self, addr: u64) -> Option<(UefiGlobalKind, &str)> {
        self.globals
            .get(&addr)
            .map(|(kind, name)| (*kind, name.as_str()))
    }

    pub fn known_guid_at(&self, addr: u64) -> Option<(&'static str, [u8; 16])> {
        self.known_guids.get(&addr).copied()
    }

    /// Overlay canonical UEFI 2.10 types plus discovered globals/GUIDs onto `lib`.
    pub fn populate_type_library(&self, lib: &mut TypeLibrary, bits: u8) {
        populate_uefi_types(lib, bits);
        for (&va, (kind, _)) in &self.globals {
            let ty = match kind {
                UefiGlobalKind::ImageHandle => zeus_types::TypeKind::Named("EFI_HANDLE".into()),
                UefiGlobalKind::SystemTable => zeus_types::TypeKind::Pointer(Box::new(
                    zeus_types::TypeKind::Named("EFI_SYSTEM_TABLE".into()),
                )),
                UefiGlobalKind::BootServices => zeus_types::TypeKind::Pointer(Box::new(
                    zeus_types::TypeKind::Named("EFI_BOOT_SERVICES".into()),
                )),
                UefiGlobalKind::RuntimeServices => zeus_types::TypeKind::Pointer(Box::new(
                    zeus_types::TypeKind::Named("EFI_RUNTIME_SERVICES".into()),
                )),
                UefiGlobalKind::ConOut => zeus_types::TypeKind::Pointer(Box::new(
                    zeus_types::TypeKind::Named("EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL".into()),
                )),
                UefiGlobalKind::ConIn => zeus_types::TypeKind::Pointer(Box::new(
                    zeus_types::TypeKind::Named("EFI_SIMPLE_TEXT_INPUT_PROTOCOL".into()),
                )),
            };
            lib.data_object_types.entry(va).or_insert(ty);
        }
    }
}

#[derive(Clone, Debug)]
pub struct UefiResolvedCall {
    pub base_expr: String,
    pub table: UefiTableKind,
    pub method: &'static UefiServiceMethod,
    pub st_field: Option<&'static str>,
}

/// Recorded UEFI declarations used by a single decompiled function.
#[derive(Clone, Debug, Default)]
pub struct UsedUefiDecls {
    pub tables: BTreeMap<UefiTableKind, BTreeMap<&'static str, &'static str>>,
    pub st_fields: BTreeSet<&'static str>,
    pub globals: BTreeMap<u64, (UefiGlobalKind, String)>,
    pub guids: BTreeMap<u64, (String, [u8; 16], bool)>,
    pub uses_status: bool,
    pub uses_handle: bool,
    pub uses_tpl: bool,
    pub uses_system_table_ptr: bool,
}

impl UsedUefiDecls {
    pub fn record_method(&mut self, call: &UefiResolvedCall) {
        self.tables
            .entry(call.table)
            .or_default()
            .insert(call.method.name, call.method.ret_c_type);
        if let Some(f) = call.st_field {
            self.st_fields.insert(f);
            self.uses_system_table_ptr = true;
        }
        match call.method.ret_c_type {
            "EFI_STATUS" => self.uses_status = true,
            "EFI_TPL" => self.uses_tpl = true,
            _ => {}
        }
    }

    pub fn record_global(&mut self, va: u64, kind: UefiGlobalKind, name: String) {
        match kind {
            UefiGlobalKind::ImageHandle => self.uses_handle = true,
            UefiGlobalKind::SystemTable => self.uses_system_table_ptr = true,
            UefiGlobalKind::BootServices => {
                self.tables.entry(UefiTableKind::BootServices).or_default();
            }
            UefiGlobalKind::RuntimeServices => {
                self.tables
                    .entry(UefiTableKind::RuntimeServices)
                    .or_default();
            }
            UefiGlobalKind::ConOut => {
                self.tables
                    .entry(UefiTableKind::SimpleTextOutput)
                    .or_default();
            }
            UefiGlobalKind::ConIn => {}
        }
        self.globals.insert(va, (kind, name));
    }

    pub fn record_guid(&mut self, va: u64, ident: String, bytes: [u8; 16], is_known: bool) {
        self.guids.entry(va).or_insert((ident, bytes, is_known));
    }

    pub fn render_preamble_typedefs(
        &self,
        bits: u8,
        extra_words: &BTreeSet<String>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let need_status = self.uses_status || extra_words.contains("EFI_STATUS");
        let need_handle = self.uses_handle || extra_words.contains("EFI_HANDLE");
        let need_tpl = self.uses_tpl || extra_words.contains("EFI_TPL");
        let need_st = self.uses_system_table_ptr
            || !self.st_fields.is_empty()
            || extra_words.contains("EFI_SYSTEM_TABLE");
        let need_guid = !self.guids.is_empty() || extra_words.contains("EFI_GUID");

        if need_status {
            let base = if bits <= 32 { "int32_t" } else { "int64_t" };
            out.push(format!("typedef {base} EFI_STATUS;"));
        }
        if need_handle {
            out.push("typedef void *EFI_HANDLE;".to_owned());
        }
        if need_tpl {
            out.push("typedef uintptr_t EFI_TPL;".to_owned());
        }
        if need_guid {
            out.push(
                "typedef struct { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; } EFI_GUID;"
                    .to_owned(),
            );
        }

        // Emit BootServices, RuntimeServices, SimpleTextOutput before SystemTable.
        for table in [
            UefiTableKind::BootServices,
            UefiTableKind::RuntimeServices,
            UefiTableKind::SimpleTextOutput,
        ] {
            let sname = table.c_struct_name();
            if let Some(methods) = self.tables.get(&table) {
                if methods.is_empty() {
                    out.push(format!("typedef struct {sname} {sname};"));
                } else {
                    let fields: Vec<String> = methods
                        .iter()
                        .map(|(mname, rty)| format!("{rty} (*{mname})();"))
                        .collect();
                    out.push(format!(
                        "typedef struct {sname} {{ {} }} {sname};",
                        fields.join(" ")
                    ));
                }
            } else if extra_words.contains(sname) {
                out.push(format!("typedef struct {sname} {sname};"));
            }
        }

        if self.st_fields.contains("ConIn")
            || extra_words.contains("EFI_SIMPLE_TEXT_INPUT_PROTOCOL")
        {
            out.push(
                "typedef struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL EFI_SIMPLE_TEXT_INPUT_PROTOCOL;"
                    .to_owned(),
            );
        }

        if need_st {
            if self.st_fields.is_empty() {
                out.push("typedef struct EFI_SYSTEM_TABLE EFI_SYSTEM_TABLE;".to_owned());
            } else {
                let mut fields = Vec::new();
                for f in &self.st_fields {
                    let decl = match *f {
                        "ConIn" => "EFI_SIMPLE_TEXT_INPUT_PROTOCOL *ConIn;",
                        "ConOut" => "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;",
                        "RuntimeServices" => "EFI_RUNTIME_SERVICES *RuntimeServices;",
                        "BootServices" => "EFI_BOOT_SERVICES *BootServices;",
                        _ => continue,
                    };
                    fields.push(decl);
                }
                if fields.is_empty() {
                    out.push("typedef struct EFI_SYSTEM_TABLE EFI_SYSTEM_TABLE;".to_owned());
                } else {
                    out.push(format!(
                        "typedef struct EFI_SYSTEM_TABLE {{ {} }} EFI_SYSTEM_TABLE;",
                        fields.join(" ")
                    ));
                }
            }
        }

        out
    }

    pub fn render_global_decls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (&va, (kind, name)) in &self.globals {
            let cty = kind.c_type_name();
            let sep = if cty.ends_with('*') { "" } else { " " };
            out.push(format!("static {cty}{sep}{name}; /* global @ 0x{va:X} */"));
        }
        for (&va, (ident, bytes, is_known)) in &self.guids {
            let rfc = format_guid_rfc(bytes);
            if *is_known {
                out.push(format!(
                    "static const EFI_GUID {ident}; /* {{{rfc}}} @ 0x{va:X} */"
                ));
            } else {
                out.push(format!(
                    "static const EFI_GUID {ident}; /* vendor GUID {{{rfc}}} @ 0x{va:X} */"
                ));
            }
        }
        out
    }
}

/// Read a 16-byte GUID from a non-executable section in `analysis`.
pub fn read_guid_bytes_at(analysis: &Analysis, va: u64) -> Option<[u8; 16]> {
    let sec = analysis.layout.section(va)?;
    if sec.executable || is_skip_uefi_section(&sec.name) {
        return None;
    }
    let payload = analysis.bytes.get(analysis.layout.slice.clone())?;
    let sec_bytes = sec.bytes(payload);
    let rel = usize::try_from(va.checked_sub(sec.address)?).ok()?;
    let slice = sec_bytes.get(rel..rel.checked_add(16)?)?;
    slice.try_into().ok()
}

fn is_skip_uefi_section(name: &str) -> bool {
    matches!(name, ".reloc" | ".pdata" | ".xdata" | ".rsrc" | ".debug")
        || name.starts_with(".debug_")
}

fn scan_known_guids(analysis: &Analysis) -> BTreeMap<u64, (&'static str, [u8; 16])> {
    let mut found = BTreeMap::new();
    let Some(payload) = analysis.bytes.get(analysis.layout.slice.clone()) else {
        return found;
    };
    for sec in &analysis.layout.sections {
        if sec.executable || is_skip_uefi_section(&sec.name) {
            continue;
        }
        let bytes = sec.bytes(payload);
        let mut off = 0usize;
        while off + 16 <= bytes.len() {
            if let Ok(arr) = <[u8; 16]>::try_from(&bytes[off..off + 16])
                && let Some(name) = lookup_guid(&arr)
            {
                found.insert(sec.address + off as u64, (name, arr));
                off += 16;
                continue;
            }
            off += 4;
        }
    }
    found
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PtrOrigin {
    kind: UefiGlobalKind,
    base_expr: String,
    st_field: Option<&'static str>,
}

fn entry_arg_reg(arch: Architecture, idx: usize) -> Option<&'static str> {
    match (arch, idx) {
        (Architecture::X86_64, 0) => Some("rcx"),
        (Architecture::X86_64, 1) => Some("rdx"),
        (Architecture::X86_64, 2) => Some("r8"),
        (Architecture::X86_64, 3) => Some("r9"),
        (Architecture::Arm64, 0) => Some("x0"),
        (Architecture::Arm64, 1) => Some("x1"),
        (Architecture::Arm64, 2) => Some("x2"),
        (Architecture::Arm64, 3) => Some("x3"),
        _ => None,
    }
}

fn var_key(v: &VarNode) -> (Space, u64, u32) {
    (v.space, v.offset, v.version)
}

fn resolve_base_and_offset(
    ptr: &VarNode,
    defs: &BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn>,
    depth: u8,
) -> Option<(VarNode, u64)> {
    if depth > 6 {
        return None;
    }
    if ptr.is_ssa_trackable()
        && let Some(def) = defs.get(&var_key(ptr))
    {
        match def.op {
            Op::Copy => {
                if let Some(src) = def.inputs.first() {
                    return resolve_base_and_offset(src, defs, depth + 1);
                }
            }
            Op::Add if def.inputs.len() == 2 => {
                if def.inputs[1].space == Space::Constant {
                    let (b, o) = resolve_base_and_offset(&def.inputs[0], defs, depth + 1)?;
                    return Some((b, o.checked_add(def.inputs[1].offset)?));
                }
                if def.inputs[0].space == Space::Constant {
                    let (b, o) = resolve_base_and_offset(&def.inputs[1], defs, depth + 1)?;
                    return Some((b, o.checked_add(def.inputs[0].offset)?));
                }
            }
            _ => {}
        }
    }
    Some((ptr.clone(), 0))
}

fn build_def_map(zir: &ZirFunction) -> BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn> {
    let mut defs = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
            {
                defs.insert(var_key(out), insn);
            }
        }
    }
    defs
}

fn lookup_origin(
    v: &VarNode,
    origins: &BTreeMap<(Space, u64, u32), PtrOrigin>,
    defs: &BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn>,
) -> Option<PtrOrigin> {
    if let Some(o) = origins.get(&var_key(v)) {
        return Some(o.clone());
    }
    if v.is_ssa_trackable()
        && let Some(def) = defs.get(&var_key(v))
        && matches!(def.op, Op::Copy)
        && let Some(src) = def.inputs.first()
    {
        return origins.get(&var_key(src)).cloned();
    }
    None
}

type OriginMap = BTreeMap<(Space, u64, u32), PtrOrigin>;
type ArgSeed = (usize, PtrOrigin);
type CalleeSeed = (u64, Vec<ArgSeed>);
type PropagationOutput = (OriginMap, BTreeMap<u64, UefiGlobalKind>, Vec<CalleeSeed>);

fn propagate_origins_in_zir(
    zir: &ZirFunction,
    uefi_globals: Option<&BTreeMap<u64, (UefiGlobalKind, String)>>,
    seed_args: &[ArgSeed],
    ptr_bytes: u64,
    is_data_addr: impl Fn(u64) -> bool,
) -> PropagationOutput {
    let defs = build_def_map(zir);
    let mut origins: BTreeMap<(Space, u64, u32), PtrOrigin> = BTreeMap::new();
    let mut stack_origins: BTreeMap<i64, PtrOrigin> = BTreeMap::new();
    let mut stored_globals: BTreeMap<u64, UefiGlobalKind> = BTreeMap::new();
    let mut callee_seeds: Vec<(u64, Vec<(usize, PtrOrigin)>)> = Vec::new();
    let mut seen_callees: BTreeSet<u64> = BTreeSet::new();

    // Seed entry arguments (version 0 or version 1 live-in).
    for (idx, origin) in seed_args {
        if let Some(reg) = entry_arg_reg(zir.architecture, *idx) {
            let base = VarNode::reg(reg, ptr_bytes as u16);
            origins.insert((base.space, base.offset, 0), origin.clone());
            origins.insert((base.space, base.offset, 1), origin.clone());
        }
        // Also seed 32-bit IA32 cdecl stack parameters `[esp+4+4*idx]`.
        if zir.architecture == Architecture::X86 {
            let off = 4 + (*idx as i64) * 4;
            stack_origins.insert(off, origin.clone());
        }
    }

    // Two forward passes handle simple phi merges and out-of-order basic blocks.
    for _pass in 0..2 {
        for block in &zir.blocks {
            for insn in &block.insns {
                match insn.op {
                    Op::Copy => {
                        if let (Some(out), Some(src)) = (&insn.output, insn.inputs.first())
                            && let Some(o) = lookup_origin(src, &origins, &defs)
                        {
                            origins.insert(var_key(out), o);
                        }
                    }
                    Op::Phi => {
                        if let Some(out) = &insn.output {
                            let mut agreed: Option<PtrOrigin> = None;
                            let mut ok = true;
                            for inp in &insn.inputs {
                                if var_key(inp) == var_key(out) {
                                    continue;
                                }
                                let Some(o) = origins.get(&var_key(inp)) else {
                                    ok = false;
                                    break;
                                };
                                match &agreed {
                                    None => agreed = Some(o.clone()),
                                    Some(prev) if prev.kind == o.kind => {}
                                    Some(_) => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if ok && let Some(o) = agreed {
                                origins.insert(var_key(out), o);
                            }
                        }
                    }
                    Op::Store => {
                        if insn.inputs.len() >= 2 {
                            let dst = &insn.inputs[0];
                            let val = &insn.inputs[1];
                            if let Some(o) = lookup_origin(val, &origins, &defs) {
                                if dst.space == Space::Constant && is_data_addr(dst.offset) {
                                    stored_globals.entry(dst.offset).or_insert(o.kind);
                                } else if dst.space == Space::Stack {
                                    stack_origins.insert(dst.offset as i64, o);
                                }
                            }
                        }
                    }
                    Op::Load => {
                        if let (Some(out), Some(ptr)) = (&insn.output, insn.inputs.first()) {
                            if ptr.space == Space::Constant
                                && let Some(globals) = uefi_globals
                                && let Some((kind, name)) = globals.get(&ptr.offset)
                            {
                                origins.insert(
                                    var_key(out),
                                    PtrOrigin {
                                        kind: *kind,
                                        base_expr: name.clone(),
                                        st_field: None,
                                    },
                                );
                            } else if ptr.space == Space::Stack
                                && let Some(o) = stack_origins.get(&(ptr.offset as i64))
                            {
                                origins.insert(var_key(out), o.clone());
                            } else if let Some((base, off)) = resolve_base_and_offset(ptr, &defs, 0)
                                && let Some(base_o) = origins.get(&var_key(&base))
                                && base_o.kind == UefiGlobalKind::SystemTable
                                && let Some((field_name, child_kind)) =
                                    lookup_system_table_field(off, ptr_bytes)
                            {
                                origins.insert(
                                    var_key(out),
                                    PtrOrigin {
                                        kind: child_kind,
                                        base_expr: format!("{}->{field_name}", base_o.base_expr),
                                        st_field: Some(field_name),
                                    },
                                );
                            }
                        }
                    }
                    Op::Call => {
                        if _pass == 1
                            && let Some(target) = insn
                                .inputs
                                .first()
                                .filter(|v| v.space == Space::Constant)
                                .map(|v| v.offset)
                            && seen_callees.insert(target)
                        {
                            let mut passed = Vec::new();
                            for (arg_idx, inp) in insn.inputs.iter().skip(1).enumerate() {
                                if let Some(o) = lookup_origin(inp, &origins, &defs) {
                                    passed.push((arg_idx, o));
                                }
                            }
                            if !passed.is_empty() {
                                callee_seeds.push((target, passed));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    (origins, stored_globals, callee_seeds)
}

fn lift_lightweight_function(analysis: &Analysis, va: u64) -> Option<ZirFunction> {
    let func = analysis.function(va)?;
    if func.start != va {
        return None;
    }
    let arch = analysis.layout.architecture_at(func.start);
    let (owned_insns, owned_graph) = if analysis.has_compact_instructions()
        || analysis.layout.format == "PE"
        || analysis.layout.format == "ELF"
        || (!analysis.has_loaded_body(func.start) && analysis.is_on_demand())
    {
        let body = analysis.function_body(func, MAX_INIT_INSNS).ok()?;
        (Some(body.instructions), Some(body.graph))
    } else {
        (None, None)
    };
    let graph = match owned_graph {
        Some(g) => g,
        None => Graph::for_pseudocode(analysis, func).ok()?,
    };
    let insns = owned_insns.as_deref().unwrap_or(&analysis.instructions);
    let raw_blocks = graph.native_blocks(insns);
    if raw_blocks.is_empty() {
        return None;
    }
    let mut zir = lift_blocks(&func.name, arch, &raw_blocks);
    // Keep Win64/ARM64 entry register args explicit on direct calls for interproc seeding.
    let call_arg_regs: &[&str] = match arch {
        Architecture::X86_64 => &["rcx", "rdx", "r8", "r9"],
        Architecture::Arm64 => &["x0", "x1", "x2", "x3"],
        _ => &[],
    };
    for block in &mut zir.blocks {
        for insn in &mut block.insns {
            if insn.op == Op::Call && insn.inputs.len() == 1 {
                for &r in call_arg_regs {
                    insn.inputs.push(VarNode::reg(r, 8));
                }
            }
        }
    }
    to_ssa(&mut zir);
    optimize(&mut zir);
    Some(zir)
}

/// Discover standard UEFI GUIDs and interprocedurally propagated `gST`/`gBS`/`gRT`/`gImageHandle`
/// globals starting from the PE/UEFI entry point.
pub fn discover_uefi_context(analysis: &Analysis) -> UefiModuleContext {
    if !analysis.layout.is_uefi() {
        return UefiModuleContext::default();
    }
    let known_guids = scan_known_guids(analysis);
    let ptr_bytes = u64::from(analysis.layout.bits / 8).max(4);
    let is_data_addr = |va: u64| {
        analysis
            .layout
            .section(va)
            .is_some_and(|s| !s.executable && !is_skip_uefi_section(&s.name))
    };

    let mut raw_globals: BTreeMap<u64, UefiGlobalKind> = BTreeMap::new();
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let mut queue: VecDeque<(u64, usize, Vec<ArgSeed>)> = VecDeque::new();

    if let Some(entry_va) = analysis.layout.entry {
        queue.push_back((
            entry_va,
            0,
            vec![
                (
                    0,
                    PtrOrigin {
                        kind: UefiGlobalKind::ImageHandle,
                        base_expr: "ImageHandle".into(),
                        st_field: None,
                    },
                ),
                (
                    1,
                    PtrOrigin {
                        kind: UefiGlobalKind::SystemTable,
                        base_expr: "SystemTable".into(),
                        st_field: None,
                    },
                ),
            ],
        ));
    }

    while let Some((va, depth, seeds)) = queue.pop_front() {
        if visited.len() >= MAX_INIT_FUNCS || !visited.insert(va) {
            continue;
        }
        let Some(zir) = lift_lightweight_function(analysis, va) else {
            continue;
        };
        let (_, stored, callees) =
            propagate_origins_in_zir(&zir, None, &seeds, ptr_bytes, is_data_addr);
        for (gva, kind) in stored {
            raw_globals.entry(gva).or_insert(kind);
        }
        if depth < MAX_INIT_DEPTH {
            for (callee_va, passed) in callees {
                if !visited.contains(&callee_va) {
                    queue.push_back((callee_va, depth + 1, passed));
                }
            }
        }
    }

    // Count how many distinct VAs share each kind to disambiguate cleanly.
    let mut counts: BTreeMap<UefiGlobalKind, usize> = BTreeMap::new();
    for &kind in raw_globals.values() {
        *counts.entry(kind).or_insert(0) += 1;
    }
    let globals = raw_globals
        .into_iter()
        .map(|(va, kind)| {
            let base = kind.canonical_name();
            let name = if counts.get(&kind).copied().unwrap_or(0) > 1 {
                format!("{base}_{va:X}")
            } else {
                base.to_owned()
            };
            (va, (kind, name))
        })
        .collect();

    UefiModuleContext {
        globals,
        known_guids,
    }
}

/// Resolve UEFI vtable indirect calls (`gBS->...`, `gRT->...`, `SystemTable->BootServices->...`,
/// `gConOut->...`) inside a single lifted/SSA `ZirFunction`, keyed by `Op::CallInd` instruction VA.
pub fn resolve_uefi_vtable_calls_in_zir(
    zir: &ZirFunction,
    uefi_ctx: &UefiModuleContext,
    is_entry: bool,
    ptr_bytes: u64,
) -> BTreeMap<u64, UefiResolvedCall> {
    let mut resolved = BTreeMap::new();
    if uefi_ctx.globals.is_empty() && !is_entry {
        return resolved;
    }
    let seeds: Vec<(usize, PtrOrigin)> = if is_entry {
        vec![
            (
                0,
                PtrOrigin {
                    kind: UefiGlobalKind::ImageHandle,
                    base_expr: "ImageHandle".into(),
                    st_field: None,
                },
            ),
            (
                1,
                PtrOrigin {
                    kind: UefiGlobalKind::SystemTable,
                    base_expr: "SystemTable".into(),
                    st_field: None,
                },
            ),
        ]
    } else {
        Vec::new()
    };
    let defs = build_def_map(zir);
    let (origins, _, _) =
        propagate_origins_in_zir(zir, Some(&uefi_ctx.globals), &seeds, ptr_bytes, |_| false);

    // Build a quick constant-VA lookup for globals loaded into registers before indirect calls.
    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.op != Op::CallInd || insn.address == 0 {
                continue;
            }
            let Some(target) = insn.inputs.first() else {
                continue;
            };
            // Target must come from `Load(table_ptr + method_offset)`.
            let Some(def) = target
                .is_ssa_trackable()
                .then(|| defs.get(&var_key(target)))
                .flatten()
            else {
                continue;
            };
            if def.op != Op::Load {
                continue;
            }
            let Some(load_ptr) = def.inputs.first() else {
                continue;
            };
            let Some((base_node, method_off)) = resolve_base_and_offset(load_ptr, &defs, 0) else {
                continue;
            };
            let Some(origin) = lookup_origin(&base_node, &origins, &defs) else {
                continue;
            };
            let Some(table) = origin.kind.table_kind() else {
                continue;
            };
            let Some(method) = lookup_protocol_service(table, method_off, ptr_bytes) else {
                continue;
            };
            resolved.insert(
                insn.address,
                UefiResolvedCall {
                    base_expr: origin.base_expr,
                    table,
                    method,
                    st_field: origin.st_field,
                },
            );
        }
    }
    resolved
}

/// Detect whether `va` is a UEFI global pointer whose load yields a known table kind.
pub fn uefi_bytes_endian_check(endian: Endian) -> bool {
    endian == Endian::Little
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_ir::{ZirBlock, ZirInsn};

    #[test]
    fn resolves_uefi_vtable_calls_through_gbs_grt_and_system_table() {
        let mut ctx = UefiModuleContext::default();
        ctx.globals
            .insert(0xD370, (UefiGlobalKind::BootServices, "gBS".into()));
        ctx.globals
            .insert(0xD378, (UefiGlobalKind::RuntimeServices, "gRT".into()));

        let gbs_tmp = VarNode {
            version: 1,
            ..VarNode::temp(0x10, 8)
        };
        let fn_loc_ptr = VarNode {
            version: 1,
            ..VarNode::temp(0x18, 8)
        };
        let fn_loc_val = VarNode {
            version: 1,
            ..VarNode::temp(0x20, 8)
        };
        let grt_tmp = VarNode {
            version: 1,
            ..VarNode::temp(0x28, 8)
        };
        let fn_getvar_ptr = VarNode {
            version: 1,
            ..VarNode::temp(0x30, 8)
        };
        let fn_getvar_val = VarNode {
            version: 1,
            ..VarNode::temp(0x38, 8)
        };

        let zir = ZirFunction {
            name: "test_efi".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(gbs_tmp.clone()),
                        inputs: vec![VarNode::constant(0xD370, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(fn_loc_ptr.clone()),
                        inputs: vec![gbs_tmp, VarNode::constant(0x140, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Load,
                        output: Some(fn_loc_val.clone()),
                        inputs: vec![fn_loc_ptr],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100C,
                        op: Op::CallInd,
                        output: None,
                        inputs: vec![fn_loc_val],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Load,
                        output: Some(grt_tmp.clone()),
                        inputs: vec![VarNode::constant(0xD378, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Add,
                        output: Some(fn_getvar_ptr.clone()),
                        inputs: vec![grt_tmp, VarNode::constant(0x48, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::Load,
                        output: Some(fn_getvar_val.clone()),
                        inputs: vec![fn_getvar_ptr],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x101C,
                        op: Op::CallInd,
                        output: None,
                        inputs: vec![fn_getvar_val],
                        note: None,
                    },
                ],
            }],
        };

        let calls = resolve_uefi_vtable_calls_in_zir(&zir, &ctx, false, 8);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[&0x100C].base_expr, "gBS");
        assert_eq!(calls[&0x100C].method.name, "LocateProtocol");
        assert_eq!(calls[&0x100C].method.param_count, 3);
        assert_eq!(calls[&0x101C].base_expr, "gRT");
        assert_eq!(calls[&0x101C].method.name, "GetVariable");
        assert_eq!(calls[&0x101C].method.param_count, 5);
    }

    #[test]
    fn used_uefi_decls_emits_compact_c11_preamble_and_guid_fallback() {
        let mut used = UsedUefiDecls::default();
        used.record_global(0xD368, UefiGlobalKind::SystemTable, "gST".into());
        used.record_global(0xD370, UefiGlobalKind::BootServices, "gBS".into());
        used.record_global(0xD378, UefiGlobalKind::RuntimeServices, "gRT".into());
        let loc_method =
            lookup_protocol_service(UefiTableKind::BootServices, 0x140, 8).expect("LocateProtocol");
        used.record_method(&UefiResolvedCall {
            base_expr: "gBS".into(),
            table: UefiTableKind::BootServices,
            method: loc_method,
            st_field: None,
        });
        let gv_method =
            lookup_protocol_service(UefiTableKind::RuntimeServices, 0x48, 8).expect("GetVariable");
        used.record_method(&UefiResolvedCall {
            base_expr: "gRT".into(),
            table: UefiTableKind::RuntimeServices,
            method: gv_method,
            st_field: None,
        });
        let pci_io = zeus_types::uefi::guid_le(
            0x4CF5B200,
            0x68B8,
            0x4CA5,
            [0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A],
        );
        used.record_guid(0xBB20, "gEfiPciIoProtocolGuid".into(), pci_io, true);
        let oem = zeus_types::uefi::guid_le(
            0xC77AE556,
            0x40A3,
            0x41C0,
            [0xAC, 0xE6, 0x71, 0x43, 0x8C, 0x60, 0xF8, 0x71],
        );
        used.record_guid(0xB000, "guid_c77ae556_40a3_41c0".into(), oem, false);

        let extra = BTreeSet::new();
        let tds = used.render_preamble_typedefs(64, &extra);
        let globals = used.render_global_decls();
        assert!(tds.iter().any(|l| l == "typedef int64_t EFI_STATUS;"));
        assert!(
            tds.iter()
                .any(|l| l.contains("EFI_STATUS (*LocateProtocol)();"))
        );
        assert!(
            tds.iter()
                .any(|l| l.contains("EFI_STATUS (*GetVariable)();"))
        );
        assert!(
            globals
                .iter()
                .any(|l| l.contains("static EFI_BOOT_SERVICES *gBS;"))
        );
        assert!(
            globals
                .iter()
                .any(|l| l.contains("vendor GUID {c77ae556-40a3-41c0-ace6-71438c60f871}"))
        );
    }
}
