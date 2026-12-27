#![forbid(unsafe_code)]

mod memory;

use super::*;
use std::io::{BufWriter, Write as _};
use std::process::Command;
use zeus_analysis::ecu::recover_sda_and_xrefs;
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::memory::AddressSpace;
use zeus_types::abi::{default_convention, param_registers, return_register};

const DEFAULT_SP: u64 = 0x7fff_0000;
const MAX_VECTORS: usize = 4096;
const MAX_VECTOR_BYTES: usize = 64 * 1024;
const STEP_BUDGET: u32 = 500_000;

const UPPER_CONTEXT: &[&str] = &[
    "a10", "a11", "a12", "a13", "a14", "a15", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
    "pcxi", "psw",
];
const LOWER_CONTEXT: &[&str] = &[
    "a2", "a3", "a4", "a5", "a6", "a7", "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "pcxi",
    "a11",
];

pub fn supports(arch: Architecture) -> bool {
    matches!(
        arch,
        Architecture::TriCore
            | Architecture::PowerPc32
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::Arm
            | Architecture::Thumb
            | Architecture::TiC28x
            | Architecture::GtmMcs
            | Architecture::Rl78
    )
}

pub fn supports_subsystem(arch: Architecture) -> bool {
    supports(arch) || arch == Architecture::Arm64
}

fn stack_register(arch: Architecture) -> &'static str {
    match arch {
        Architecture::TriCore => "a10",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r1",
        Architecture::Rh850 => "r3",
        _ => "sp",
    }
}

pub fn register_name(arch: Architecture, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match (arch, lower.as_str()) {
        (Architecture::Arm | Architecture::Thumb, _) => zeus_core::arch::arm32_register(&lower),
        (Architecture::Rh850, "sp") => "r3".into(),
        (Architecture::Rh850, "gp") => "r4".into(),
        (Architecture::Rh850, "ep") => "r30".into(),
        (Architecture::Rh850, "lp") => "r31".into(),
        (Architecture::Arm64, _) => zeus_ir::arm64::canonical_register(&lower),
        _ => lower,
    }
}

struct BareFunction {
    prep: PreparedSsaFunction,
    return_sites: BTreeMap<u64, u64>,
}

fn normalize_target(arch: Architecture, target: u64) -> u64 {
    if arch == Architecture::Thumb {
        target & !1
    } else {
        target
    }
}

fn literal_jump_slot(row: &Instruction) -> Option<u64> {
    (row.flow == Flow::Jump && row.mnemonic.trim_end_matches(".w") == "ldr")
        .then_some(row.data_target)
        .flatten()
}

fn collect_callees_from_instructions(
    analysis: &Analysis,
    instructions: &[Instruction],
    mode: Architecture,
    image_memory: Option<&AddressSpace>,
) -> Vec<u64> {
    let mut callees = Vec::new();
    for row in instructions {
        if row.flow == Flow::Call
            && let Some(target) = row.target
        {
            let t = normalize_target(mode, target);
            if analysis
                .layout
                .section(t)
                .is_some_and(|s| s.executable && s.contains_file_address(t))
            {
                callees.push(t);
            }
        } else if row.flow == Flow::Jump
            && let Some(target) = row.target
        {
            let t = normalize_target(mode, target);
            if instructions
                .binary_search_by_key(&t, |r| r.address)
                .is_err()
                && analysis
                    .layout
                    .section(t)
                    .is_some_and(|s| s.executable && s.contains_file_address(t))
            {
                callees.push(t);
            }
        }
    }
    if let (Some(first), Some(last)) = (instructions.first(), instructions.last()) {
        let first_addr = first.address;
        let last_addr = last.address.saturating_add(u64::from(last.size));
        for r in analysis.outgoing(first_addr, last_addr) {
            let t = normalize_target(mode, r.to);
            let is_callees = matches!(r.kind, zeus_analysis::analysis::ReferenceKind::Call)
                || (r.kind == zeus_analysis::analysis::ReferenceKind::Branch
                    && analysis.function(t).is_some_and(|f| f.start == t));
            if is_callees
                && (t < first_addr || t >= last_addr)
                && analysis
                    .layout
                    .section(t)
                    .is_some_and(|s| s.executable && s.contains_file_address(t))
            {
                callees.push(t);
            }
        }
    }
    let has_indirect = instructions
        .iter()
        .any(|row| matches!(row.flow, Flow::Call | Flow::Jump) && row.target.is_none());
    if let Some(memory) = image_memory {
        for row in instructions {
            if let Some(slot) = literal_jump_slot(row)
                && let Some(bytes) = memory.read_virtual(slot, 4)
                && bytes.len() == 4
            {
                let raw = match analysis.layout.endian {
                    Endian::Little => u32::from_le_bytes(bytes.try_into().unwrap()),
                    Endian::Big => u32::from_be_bytes(bytes.try_into().unwrap()),
                };
                let target = normalize_target(mode, u64::from(raw));
                if analysis
                    .layout
                    .section(target)
                    .is_some_and(|s| s.executable && s.contains_file_address(target))
                {
                    callees.push(target);
                }
            } else if has_indirect
                && let Some(slot) = row.data_target
                && let Some(bytes) = memory.read_virtual(slot, 4)
                && bytes.len() == 4
            {
                let raw = u32::from_le_bytes(bytes.try_into().unwrap());
                let cand = normalize_target(mode, u64::from(raw));
                let valid_thumb_ptr = mode == Architecture::Thumb
                    && (raw & 1) == 1
                    && cand != 0
                    && analysis
                        .layout
                        .section(cand)
                        .is_some_and(|s| s.executable && s.contains_file_address(cand));
                if valid_thumb_ptr || analysis.function(cand).is_some_and(|f| f.start == cand) {
                    callees.push(cand);
                }
            }
            if mode == Architecture::Rl78
                && row.mnemonic == "CALLT"
                && let Some(raw) = memory.read_virtual(row.address, 2)
                && raw.len() == 2
                && raw[0] == 0x01
                && raw[1] < 0x20
            {
                let slot = 0x0080 + u64::from(raw[1]) * 2;
                if let Some(ptr) = memory.read_virtual(slot, 2)
                    && ptr.len() == 2
                {
                    let target = u64::from(u16::from_le_bytes([ptr[0], ptr[1]]));
                    if analysis
                        .layout
                        .section(target)
                        .is_some_and(|s| s.executable && s.contains_file_address(target))
                    {
                        callees.push(target);
                    }
                }
            }
        }
    }
    callees
}

fn discover_callees_lightweight(
    analysis: &Analysis,
    address: u64,
    mode: Architecture,
    image_memory: Option<&AddressSpace>,
    is_root: bool,
) -> Result<Vec<u64>, String> {
    let known = analysis.function(address).filter(|f| f.start == address);
    if let Some(func) = known {
        // Fast path: if instructions are already decoded in `analysis.instructions`, scan slice directly.
        if !analysis.has_compact_instructions() {
            let range = analysis.instruction_range(func.start, func.end);
            if !range.is_empty() {
                return Ok(collect_callees_from_instructions(
                    analysis,
                    &analysis.instructions[range],
                    mode,
                    image_memory,
                ));
            }
        }
        let body = analysis
            .closed_thumb_function_body(func, 24_000)
            .map_or_else(|| analysis.function_body(func, 24_000), Ok);
        let body = match body {
            Ok(b) => b,
            Err(e) if is_root => return Err(format!("Cannot lift 0x{address:X}: {e}")),
            Err(e) => return Err(e),
        };
        return Ok(collect_callees_from_instructions(
            analysis,
            &body.instructions,
            mode,
            image_memory,
        ));
    }
    let body = match analysis.detached_function_body(address, 8192) {
        Ok(b) => b,
        Err(e) if is_root => return Err(format!("Cannot lift 0x{address:X}: {e}")),
        Err(e) => return Err(e),
    };
    if body.instructions.is_empty() {
        return Err(format!("No instructions at 0x{address:X}."));
    }
    Ok(collect_callees_from_instructions(
        analysis,
        &body.instructions,
        mode,
        image_memory,
    ))
}

fn lift_single_bare_function(
    analysis: &Analysis,
    address: u64,
    mode: Architecture,
    image_memory: Option<&AddressSpace>,
    is_root: bool,
) -> Result<BareFunction, String> {
    let known = analysis.function(address).filter(|f| f.start == address);
    let body = match known {
        Some(function) => analysis
            .closed_thumb_function_body(function, 24_000)
            .map_or_else(|| analysis.function_body(function, 24_000), Ok),
        None => analysis.detached_function_body(address, 8192),
    };
    let body = match body {
        Ok(body) => body,
        Err(error) if is_root => {
            return Err(format!("Cannot lift 0x{address:X}: {error}"));
        }
        Err(error) => return Err(error),
    };
    let name = known.map_or_else(|| format!("sub_{address:X}"), |f| f.name.clone());
    let veneer = body.instructions.first().filter(|row| {
        matches!(mode, Architecture::Arm | Architecture::Thumb)
            && image_memory.is_some()
            && literal_jump_slot(row).is_some()
    });
    // An ARM literal veneer ends at the indirect jump. The caller's bytes
    // after it may include the literal pool and unrelated Thumb code.
    let blocks = veneer.map_or_else(
        || body.graph.native_blocks(&body.instructions),
        |row| vec![(row.address, std::slice::from_ref(row), Vec::new())],
    );
    let zir = zeus_ir::lift_blocks(&name, mode, &blocks);
    if zir.blocks.is_empty() {
        return Err(format!("No instructions at 0x{address:X}."));
    }
    let unit = u64::from(mode.address_unit_bytes().max(1));
    let return_sites = body
        .instructions
        .iter()
        .filter(|row| row.flow == Flow::Call)
        .map(|row| {
            (
                row.address,
                row.address + u64::from(row.size).div_ceil(unit),
            )
        })
        .collect();
    let conv = default_convention(mode, analysis.layout.format);
    let mut params = param_registers(conv).to_vec();
    if mode == Architecture::TriCore {
        params.extend(["a4", "a5", "a6", "a7"]);
    }
    let prep = PreparedSsaFunction {
        address,
        name,
        zir,
        switches: BTreeMap::new(),
        param_regs: params.into_iter().map(str::to_owned).collect(),
        float_param_regs: Vec::new(),
        frame_alloc_bytes: 0,
        vararg_hints: BTreeMap::new(),
        has_sret_x8: false,
        returns_void: false,
    };
    Ok(BareFunction { prep, return_sites })
}

fn collect_function_addresses(
    analysis: &Analysis,
    options: &ExportCOptions,
) -> Result<(BTreeMap<u64, Architecture>, Registers), String> {
    let arch = analysis.layout.architecture;
    let mut roots: BTreeSet<_> = if let Some(filter) = &options.function_filter {
        filter
            .iter()
            .map(|&va| normalize_target(arch, va))
            .collect()
    } else if !options.differential_vectors.is_empty() {
        options
            .differential_vectors
            .iter()
            .map(|v| normalize_target(arch, v.function_va))
            .collect()
    } else {
        analysis.functions.iter().map(|f| f.start).collect()
    };
    if let Some(fr) = &options.fast_rehost {
        for &va in &fr.irq_vectors {
            let norm = normalize_target(arch, va);
            if analysis
                .layout
                .section(norm)
                .is_some_and(|s| s.executable && s.contains_file_address(norm))
            {
                roots.insert(norm);
            }
        }
        if fr.whole_firmware {
            for f in &analysis.functions {
                roots.insert(normalize_target(arch, f.start));
            }
        }
        if let Some(sva) = fr.systick_va {
            let norm = normalize_target(arch, sva);
            if analysis
                .layout
                .section(norm)
                .is_some_and(|s| s.executable && s.contains_file_address(norm))
            {
                roots.insert(norm);
            }
        }
    }
    let mut pending: Vec<_> = roots.iter().copied().collect();
    let mut visited = BTreeSet::new();
    let mut discovered: BTreeMap<u64, Architecture> = BTreeMap::new();
    let image_memory = matches!(
        arch,
        Architecture::Arm | Architecture::Thumb | Architecture::Rl78
    )
    .then(|| AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout));
    let default_limit = if options.fast_rehost.is_some() {
        2048
    } else {
        256
    };
    let max_closure = options
        .max_closure_functions
        .unwrap_or(default_limit)
        .max(1);
    while let Some(address) = pending.pop() {
        if visited.len() >= max_closure || !visited.insert(address) {
            continue;
        }
        let mode = analysis.layout.architecture_at(address);
        if address > u64::from(u32::MAX) || !supports_subsystem(mode) {
            return Err(format!(
                "Unsupported function address or architecture at 0x{address:X}."
            ));
        }
        let is_root = roots.contains(&address) && options.fast_rehost.is_none();
        let callees = match discover_callees_lightweight(
            analysis,
            address,
            mode,
            image_memory.as_ref(),
            is_root,
        ) {
            Ok(v) => v,
            Err(e) if is_root => return Err(e),
            Err(_) => continue,
        };
        pending.extend(callees);
        discovered.insert(address, mode);
    }
    if discovered.is_empty() {
        return Err("No recognized functions to export.".into());
    }
    let registers = Registers::from_extra_names(arch, BTreeSet::new());
    Ok((discovered, registers))
}

pub(super) struct Registers {
    arch: Architecture,
    slots: BTreeMap<String, usize>,
}

impl Registers {
    fn from_extra_names(arch: Architecture, extra_names: BTreeSet<String>) -> Self {
        let mut names = BTreeSet::from([
            stack_register(arch).to_owned(),
            return_register(default_convention(arch, "raw")).to_owned(),
        ]);
        let integer = match arch {
            Architecture::TriCore => {
                names.extend(
                    UPPER_CONTEXT
                        .iter()
                        .chain(LOWER_CONTEXT)
                        .chain(&["fcx", "lcx"])
                        .map(|s| (*s).to_owned()),
                );
                for n in 0..16 {
                    names.extend([format!("a{n}"), format!("d{n}")]);
                }
                0
            }
            Architecture::Arm | Architecture::Thumb => {
                names.extend(
                    [
                        "lr",
                        "pc",
                        "nzcv",
                        "apsr",
                        "cpsr",
                        "fpscr",
                        "basepri",
                        "primask",
                        "faultmask",
                        "control",
                        "msp",
                        "psp",
                    ]
                    .into_iter()
                    .map(str::to_owned),
                );
                names.extend((0..32).map(|n| format!("s{n}")));
                13
            }
            Architecture::PowerPc32 | Architecture::PowerPcVle => {
                names.extend(
                    [
                        "lr", "ctr", "xer", "cr", "srr0", "srr1", "ivpr", "sprg0", "sprg1",
                        "sprg2", "sprg3", "dec", "tbl", "tbu", "hid0",
                    ]
                    .into_iter()
                    .map(str::to_owned),
                );
                names.extend((0..32).map(|n| format!("r{n}_hi")));
                32
            }
            Architecture::Rh850 => {
                names.extend(["lr".into(), "ctr".into()]);
                32
            }
            Architecture::TiC28x => {
                names.extend(
                    [
                        "acc", "p", "xt", "rpc", "pc", "stf", "rb", "mr0", "mr1", "mr2", "mr3",
                        "sp", "dp", "st0", "st1", "rptc", "ier", "ifr", "dbier", "mar0", "mar1",
                        "mstf",
                    ]
                    .into_iter()
                    .map(str::to_owned),
                );
                names.extend((0..8).map(|n| format!("xar{n}")));
                names.extend((0..8).map(|n| format!("r{n}h")));
                0
            }
            Architecture::GtmMcs => {
                names.extend(
                    [
                        "acb", "sta", "strg", "ctr", "dtri", "tbu_ts0", "tbu_ts1", "tbu_ts2",
                        "mhb", "sp", "lr", "pc",
                    ]
                    .into_iter()
                    .map(str::to_owned),
                );
                8
            }
            Architecture::Rl78 => {
                names.extend(
                    ["ax", "bc", "de", "hl", "sp", "psw", "es", "cs", "rbs", "pc"]
                        .into_iter()
                        .map(str::to_owned),
                );
                for bank in 0..4 {
                    for pair in ["ax", "bc", "de", "hl"] {
                        names.insert(format!("b{bank}_{pair}"));
                    }
                }
                0
            }
            Architecture::Arm64 => {
                names.extend(["sp", "nzcv", "pc"].into_iter().map(str::to_owned));
                names.extend((0..31).map(|n| format!("x{n}")));
                0
            }
            _ => 0,
        };
        names.extend((0..integer).map(|n| format!("r{n}")));
        names.extend(extra_names);
        Self {
            arch,
            slots: names
                .into_iter()
                .enumerate()
                .map(|(index, name)| (name, index))
                .collect(),
        }
    }

    fn ensure_reg(&mut self, name: &str) -> usize {
        let canon = register_name(self.arch, name);
        if let Some(&idx) = self.slots.get(&canon) {
            return idx;
        }
        let idx = self.slots.len();
        self.slots.insert(canon, idx);
        idx
    }

    fn pair(&self, name: &str) -> Option<(usize, usize)> {
        if !matches!(self.arch, Architecture::Thumb | Architecture::Arm) {
            return None;
        }
        let index = name.strip_prefix('d')?.parse::<usize>().ok()?;
        if index >= 16 {
            return None;
        }
        Some((
            self.slots[&format!("s{}", 2 * index)],
            self.slots[&format!("s{}", 2 * index + 1)],
        ))
    }

    fn read_reg(&self, name: &str) -> Option<String> {
        let name = register_name(self.arch, name);
        if let Some((low, high)) = self.pair(&name) {
            return Some(format!(
                "((s->registers[{high}] << 32) | (uint32_t)s->registers[{low}])"
            ));
        }
        let index = self.slots.get(&name)?;
        if self.arch == Architecture::Rh850 && name == "r0" {
            return Some("0ULL".into());
        }
        Some(format!("s->registers[{index}]"))
    }

    fn set_reg(&self, name: &str, width: u16, expr: &str) -> Option<String> {
        let name = register_name(self.arch, name);
        if let Some((low, high)) = self.pair(&name) {
            return Some(format!("hoz_write_pair(s, {low}u, {high}u, {expr});"));
        }
        let index = self.slots.get(&name)?;
        let slot = format!("s->registers[{index}]");
        let expr = mask_expr(width, expr);
        if self.arch == Architecture::Rh850 && name == "r0" {
            return Some(format!("(void)({expr});"));
        }
        let body = if matches!(width, 1 | 2) {
            let preserve = !mask_to_size(u64::MAX, width);
            format!("({slot} & 0x{preserve:X}ULL) | ({expr})")
        } else {
            expr
        };
        Some(format!("{slot} = {body};"))
    }

    pub(super) fn read(&self, ctx: &FuncEmitCtx<'_>, v: &VarNode) -> String {
        let value = match v.space {
            Space::Constant => return format!("0x{:X}ULL", mask_to_size(v.offset, v.size)),
            Space::Temp => ctx.var_name(v),
            Space::Register => v
                .name
                .as_deref()
                .and_then(|name| self.read_reg(name))
                .unwrap_or_else(|| "0ULL".into()),
            Space::Stack | Space::Ram => {
                return format!("hoz_mem_read(s, {}, {}u)", address_expr(ctx, v), v.size);
            }
        };
        mask_expr(v.size, &value)
    }

    pub(super) fn write(&self, ctx: &FuncEmitCtx<'_>, v: &VarNode, expr: &str) -> String {
        let masked = mask_expr(v.size, expr);
        match v.space {
            Space::Temp => format!("{} = {masked};", ctx.var_name(v)),
            Space::Register => v
                .name
                .as_deref()
                .and_then(|name| self.set_reg(name, v.size, expr))
                .unwrap_or_else(|| format!("(void)({masked});")),
            Space::Stack | Space::Ram => format!(
                "hoz_mem_write(s, {}, {masked}, {}u);",
                address_expr(ctx, v),
                v.size
            ),
            Space::Constant => format!("(void)({masked});"),
        }
    }
}

fn address_expr(ctx: &FuncEmitCtx<'_>, v: &VarNode) -> String {
    match v.space {
        Space::Stack => ctx.stack_addr_expr(v),
        Space::Constant | Space::Ram => format!("0x{:X}u", v.offset as u32),
        _ => format!("(uint32_t)({})", ctx.read_scalar(v, false)),
    }
}

pub fn initial_registers(analysis: &Analysis) -> BTreeMap<String, u64> {
    let arch = analysis.layout.architecture;
    let initial_sp = match arch {
        Architecture::TiC28x => 0x0400,
        Architecture::GtmMcs => 0x3F00,
        Architecture::Rl78 => 0xFFE0,
        _ => DEFAULT_SP,
    };
    let mut initial = BTreeMap::from([(stack_register(arch).to_owned(), initial_sp)]);
    if arch == Architecture::Rl78 {
        initial.insert("es".into(), 0x0F);
        initial.insert("cs".into(), 0);
        initial.insert("rbs".into(), 0);
    }
    // Multiple recovered values for one register may belong to different startup contexts.
    let mut candidates: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    for base in recover_sda_and_xrefs(analysis).bases {
        let name = register_name(arch, &base.register);
        candidates
            .entry(name)
            .or_default()
            .insert(base.base_address);
    }
    for (register, values) in candidates {
        if let Some(&value) = values.first().filter(|_| values.len() == 1) {
            initial.insert(register, value);
        }
    }
    initial
}

fn fail_statement() -> String {
    "s->failed = true; if (s->fail_reason == 0u) s->fail_reason = 1u; return 0ULL;".into()
}

fn fail_statement_reason(reason: u8) -> String {
    format!("s->failed = true; s->fail_reason = {reason}u; return 0ULL;")
}

struct Control<'a> {
    ctx: &'a FuncEmitCtx<'a>,
    addresses: &'a BTreeSet<u64>,
    labels: BTreeSet<usize>,
    registers: &'a Registers,
    function: &'a BareFunction,
}

impl Control<'_> {
    fn goto(&mut self, block: usize) -> String {
        self.labels.insert(block);
        format!("goto bb_{block};")
    }

    fn target(&mut self, va: u64, unsupported: &mut BTreeSet<String>) -> String {
        let va = normalize_target(self.ctx.prep.zir.architecture, va);
        if let Some(&id) = self.ctx.block_addr_to_id.get(&va) {
            self.goto(id)
        } else if self.addresses.contains(&va) {
            format!("return hoz_run(s, 0x{va:X}u);")
        } else {
            unsupported.insert(format!("unresolved_branch_0x{va:X}"));
            fail_statement_reason(3)
        }
    }

    fn branch(
        &mut self,
        block: &ZirBlock,
        insn: &ZirInsn,
        unsupported: &mut BTreeSet<String>,
    ) -> String {
        let branch = insn.op == Op::Branch;
        let Some(target) = insn.inputs.get(usize::from(!branch)) else {
            unsupported.insert("missing branch target".into());
            return fail_statement();
        };
        let local = insn
            .note
            .as_deref()
            .is_some_and(|n| n.starts_with("__sleigh_l"));
        let taken = if local {
            format!("goto pcode_{};", target.offset)
        } else {
            self.target(target.offset, unsupported)
        };
        if branch {
            return taken;
        }
        let cond = self.ctx.read_scalar(&insn.inputs[0], false);
        if local {
            return format!("if ({cond}) {{ {taken} }}");
        }
        let fallthrough = block
            .successors
            .iter()
            .copied()
            .find(|&id| self.ctx.prep.zir.blocks[id].start_address != target.offset)
            .map(|id| self.goto(id))
            .unwrap_or_else(|| self.return_default());
        format!("if ({cond}) {{ {taken} }} {fallthrough}")
    }

    fn return_default(&self) -> String {
        let ret = return_register(default_convention(self.ctx.prep.zir.architecture, "raw"));
        format!(
            "return (uint32_t)({});",
            self.registers.read_reg(ret).expect("return register")
        )
    }

    fn call(&self, insn: &ZirInsn, unsupported: &mut BTreeSet<String>) -> String {
        let mode = self.ctx.prep.zir.architecture;
        let Some(target) = insn.inputs.first() else {
            unsupported.insert("missing call target".into());
            return fail_statement();
        };
        let mut code = String::new();
        if let Some(&resume) = self.function.return_sites.get(&insn.address)
            && matches!(mode, Architecture::Arm | Architecture::Thumb)
        {
            let resume = resume | u64::from(mode == Architecture::Thumb);
            writeln!(
                code,
                "{}",
                self.registers
                    .set_reg("lr", 4, &format!("0x{resume:X}u"))
                    .expect("link register")
            )
            .ok();
        }
        let va_expr = if target.space == Space::Constant {
            let va = normalize_target(mode, target.offset);
            if !self.addresses.contains(&va) {
                unsupported.insert(format!("unresolved_call_0x{va:X}"));
                return fail_statement_reason(3);
            }
            format!("0x{va:X}u")
        } else {
            let expr = address_expr(self.ctx, target);
            if mode == Architecture::Thumb {
                format!("(({expr}) & ~1u)")
            } else {
                expr
            }
        };
        let call = format!("hoz_run(s, {va_expr})");
        let statement = insn.output.as_ref().map_or_else(
            || format!("(void){call};"),
            |dst| self.ctx.write_scalar(dst, &call),
        );
        writeln!(code, "{statement} if (s->failed) return 0ULL;").ok();
        code
    }
}

fn supported_scalar(v: &VarNode) -> bool {
    matches!(v.size, 1 | 2 | 4 | 8)
}

fn ppc_spr_slot(registers: &Registers, raw_spr: u32) -> (u32, Option<usize>) {
    let num = ((raw_spr & 0x1f) << 5) | ((raw_spr >> 5) & 0x1f);
    let name = match num {
        1 => Some("xer"),
        8 => Some("lr"),
        9 => Some("ctr"),
        22 => Some("dec"),
        26 => Some("srr0"),
        27 => Some("srr1"),
        63 => Some("ivpr"),
        268 => Some("tbl"),
        269 => Some("tbu"),
        272 => Some("sprg0"),
        273 => Some("sprg1"),
        274 => Some("sprg2"),
        275 => Some("sprg3"),
        1008 => Some("hid0"),
        _ => None,
    };
    (num, name.and_then(|n| registers.slots.get(n).copied()))
}

fn emit_automotive_intrinsic(
    ctx: &FuncEmitCtx<'_>,
    registers: &Registers,
    insn: &ZirInsn,
    helpers: &mut BTreeSet<String>,
) -> Option<String> {
    let name = insn.note.as_deref()?.strip_prefix("pcodeop:")?;
    let values: Vec<_> = insn
        .inputs
        .iter()
        .map(|v| ctx.read_scalar(v, false))
        .collect();
    let arity = values.len();
    let args = values.join(", ");
    let helper = match (name, arity) {
        (
            "tricore_crc32"
            | "tricore_crcn"
            | "tricore_dvstep"
            | "tricore_dvstep_unsigned"
            | "tricore_dvadj",
            2,
        )
        | ("tricore_q_result" | "tricore_q_status", 6)
        | ("rh850_fma", 3) => format!("hoz_{name}({args})"),
        ("tricore_pack", 3) => format!(
            "hoz_tricore_pack((uint32_t)({}), {}, (uint32_t)({}))",
            values[0], values[1], values[2]
        ),
        ("tricore_unpack", 1) => format!("hoz_tricore_unpack((uint32_t)({}))", values[0]),
        ("tricore_mfcr", 1) => {
            let (pcxi, psw, fcx, lcx) = (
                registers.slots["pcxi"],
                registers.slots["psw"],
                registers.slots["fcx"],
                registers.slots["lcx"],
            );
            format!(
                "(uint64_t)hoz_tricore_mfcr_ex(s, (uint32_t)({}), {pcxi}u, {psw}u, {fcx}u, {lcx}u)",
                values[0]
            )
        }
        ("tricore_mtcr", 2) => {
            helpers.insert("hoz_tricore_mtcr".into());
            let (pcxi, psw, fcx, lcx) = (
                registers.slots["pcxi"],
                registers.slots["psw"],
                registers.slots["fcx"],
                registers.slots["lcx"],
            );
            return Some(format!(
                "hoz_tricore_mtcr_ex(s, (uint32_t)({}), (uint32_t)({}), {pcxi}u, {psw}u, {fcx}u, {lcx}u);",
                values[0], values[1]
            ));
        }
        ("tricore_save_upper" | "tricore_restore_upper" | "tricore_svlcx" | "tricore_rslcx", 0) => {
            let upper = name.ends_with("upper");
            let save = matches!(name, "tricore_save_upper" | "tricore_svlcx");
            let slots = if upper { UPPER_CONTEXT } else { LOWER_CONTEXT };
            let slots = slots
                .iter()
                .map(|&r| registers.slots[r].to_string())
                .collect::<Vec<_>>()
                .join(", ");
            helpers.insert("hoz_tricore_context".into());
            return Some(format!(
                "hoz_tricore_context(s, {}u, {save}, (const unsigned[]){{{slots}}});",
                u8::from(upper)
            ));
        }
        ("tricore_isync" | "tricore_dsync" | "tricore_wait", 0) => {
            return Some("(void)0; /* offline synchronization */".into());
        }
        ("tricore_trapv" | "tricore_trapsv", 0) => {
            helpers.insert("hoz_tricore_trap".into());
            return Some(format!(
                "hoz_tricore_trap(s, {}u);",
                if name == "tricore_trapv" { 1u8 } else { 2u8 }
            ));
        }
        ("tricore_syscall", 1) => {
            helpers.insert("hoz_tricore_trap".into());
            return Some(format!("hoz_tricore_trap(s, (uint32_t)({args}));"));
        }
        ("tricore_disable" | "tricore_enable", 0) => {
            helpers.insert(format!("hoz_{name}"));
            return Some(format!("hoz_{name}(s);"));
        }
        ("tricore_restore_ie", 1) => {
            helpers.insert("hoz_tricore_restore_ie".into());
            return Some(format!("hoz_tricore_restore_ie(s, (uint32_t)({args}));"));
        }
        ("tricore_disable_save", 0) => "(uint64_t)hoz_tricore_disable_save(s)".into(),
        ("ppc_mfspr", 1) => {
            if let Some(raw) = (insn.inputs[0].space == Space::Constant)
                .then(|| u32::try_from(insn.inputs[0].offset).ok())
                .flatten()
            {
                let (num, slot) = ppc_spr_slot(registers, raw);
                if let Some(slot) = slot {
                    format!("s->registers[{slot}u]")
                } else {
                    format!("(uint64_t)s->ppc_spr[{num}u]")
                }
            } else {
                format!("(uint64_t)hoz_ppc_mfspr_raw(s, (uint32_t)({}))", values[0])
            }
        }
        ("ppc_mtspr", 2) => {
            helpers.insert("hoz_ppc_mtspr".into());
            if let Some(raw) = (insn.inputs[0].space == Space::Constant)
                .then(|| u32::try_from(insn.inputs[0].offset).ok())
                .flatten()
            {
                let (num, slot) = ppc_spr_slot(registers, raw);
                if let Some(slot) = slot {
                    return Some(format!(
                        "s->registers[{slot}u] = (uint32_t)({});",
                        values[1]
                    ));
                }
                return Some(format!("s->ppc_spr[{num}u] = (uint32_t)({});", values[1]));
            }
            return Some(format!(
                "hoz_ppc_mtspr_raw(s, (uint32_t)({}), (uint32_t)({}));",
                values[0], values[1]
            ));
        }
        ("ppc_sc", 0) => {
            helpers.insert("hoz_ppc_sc".into());
            return Some("hoz_tricore_trap(s, 0x100u);".into());
        }
        ("abs" | "sqrt" | "ceil" | "floor" | "round" | "round_away" | "nan" | "float2float", 1) => {
            let size = insn.inputs[0].size;
            let dst_size = insn.output.as_ref()?.size;
            format!(
                "hoz_float_unary({args}, {size}u, {dst_size}u, HOZ_FLOAT_{})",
                name.to_ascii_uppercase()
            )
        }
        ("rh850_float_to_word" | "rh850_float_to_uword", 3) => {
            format!("hoz_{name}({args}, {}u)", insn.inputs[0].size)
        }
        ("rh850_reserve", 1) => {
            helpers.insert("hoz_rh850_reserve".into());
            return Some(format!("hoz_rh850_reserve(s, {args});"));
        }
        ("rh850_store_conditional", 1) => format!("hoz_rh850_store_conditional(s, {args})"),
        ("tricore_df_result" | "tricore_df_status", 5) => {
            let member = if name == "tricore_df_result" {
                "bits"
            } else {
                "status"
            };
            format!("hoz_tricore_double({args}).{member}")
        }
        ("tricore_fcmp", 3) => format!("hoz_tricore_float_compare({args})"),
        ("tricore_fadd" | "tricore_fsub", 3) => {
            format!("hoz_tricore_float_sum({args}, {})", name == "tricore_fsub")
        }
        ("tricore_fmul" | "tricore_fdiv", 3) => format!(
            "hoz_tricore_float_product({args}, 0u, HOZ_{})",
            name.to_ascii_uppercase()
        ),
        ("tricore_fmadd" | "tricore_fmsub", 4) => format!(
            "hoz_tricore_float_product({args}, HOZ_{})",
            name.to_ascii_uppercase()
        ),
        (
            "tricore_ftoi" | "tricore_ftoiz" | "tricore_ftou" | "tricore_ftouz" | "tricore_itof"
            | "tricore_utof",
            4,
        ) => {
            format!(
                "hoz_tricore_convert({}, {}, HOZ_{})",
                values[0],
                values[1],
                name.to_ascii_uppercase()
            )
        }
        ("arm_rev16" | "arm_revsh", 1) => format!("hoz_{name}((uint32_t)({args}))"),
        ("arm_mrc", 1) => format!("(uint64_t)hoz_arm_mrc(s, (uint32_t)({args}))"),
        ("arm_mcr", 2) => {
            helpers.insert("hoz_arm_mcr".into());
            return Some(format!(
                "hoz_arm_mcr(s, (uint32_t)({}), (uint32_t)({}));",
                values[0], values[1]
            ));
        }
        ("arm_svc", 1) => {
            helpers.insert("hoz_arm_svc".into());
            return Some(format!("hoz_tricore_trap(s, (uint32_t)({args}));"));
        }
        ("c28x_divf32", 2) => format!("hoz_{name}({args})"),
        ("c28x_sqrtf32" | "c28x_sinpuf32" | "c28x_cospuf32" | "c28x_atanpuf32", 1) => {
            format!("hoz_{name}({args})")
        }
        ("popcount", 1) => format!("hoz_popcnt64({args})"),
        ("lzcount" | "arm_rbit" | "arm_rev", 1) => {
            let op = match name {
                "lzcount" => "clz",
                "arm_rbit" => "rbit",
                _ => "bswap",
            };
            let bits = bit_width(insn.inputs[0].size);
            if name == "lzcount" && bits < 32 {
                format!("hoz_clz32({args}) - {}u", 32 - bits)
            } else {
                format!("hoz_{op}{bits}({args})")
            }
        }
        _ => return None,
    };
    helpers.insert(format!("hoz_{name}"));
    Some(ctx.write_scalar(insn.output.as_ref()?, &helper))
}

fn emit_bare_insn(
    control: &mut Control<'_>,
    block: &ZirBlock,
    insn: &ZirInsn,
    helpers: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let ctx = control.ctx;
    let reads = |index: usize| ctx.read_scalar(&insn.inputs[index], false);
    let output = insn.output.as_ref();
    if !insn.inputs.iter().chain(output).all(supported_scalar) {
        unsupported.insert(format!("unsupported operand width at 0x{:X}", insn.address));
        return Some(fail_statement());
    }
    let result = match insn.op {
        Op::Call | Op::CallInd => control.call(insn, unsupported),
        Op::Return => output.map_or_else(
            || {
                insn.inputs.first().map_or_else(
                    || control.return_default(),
                    |v| format!("return {};", ctx.read_scalar(v, false)),
                )
            },
            |_| control.return_default(),
        ),
        Op::Branch | Op::CBranch => control.branch(block, insn, unsupported),
        Op::BranchInd => {
            let target = insn.inputs.first()?;
            let target = address_expr(ctx, target);
            let masked = if ctx.prep.zir.architecture == Architecture::Thumb {
                format!("(({target}) & ~1u)")
            } else {
                target
            };
            let mut c = format!("switch ({masked}) {{\n");
            for (&va, &id) in ctx.block_addr_to_id.range(..=u64::from(u32::MAX)) {
                writeln!(c, "    case 0x{va:X}u: {}", control.goto(id)).ok();
            }
            write!(c, "    default: return hoz_run(s, {masked});\n    }}").ok();
            c
        }
        Op::Nop
            if insn
                .note
                .as_deref()
                .is_some_and(|n| n.starts_with("__sleigh_label:")) =>
        {
            let label = insn.note.as_deref()?.strip_prefix("__sleigh_label:")?;
            format!("pcode_{label}: ;")
        }
        Op::Nop if insn.note.as_deref() == Some("hint:wfi") => {
            "if (s->fuzz_mode) hoz_on_wfi(s);".into()
        }
        Op::Load => {
            let dst = output?;
            let addr = address_expr(ctx, insn.inputs.first()?);
            helpers.insert("hoz_mem_read".into());
            ctx.write_scalar(dst, &format!("hoz_mem_read(s, {addr}, {}u)", dst.size))
        }
        Op::Store => {
            let addr = address_expr(ctx, insn.inputs.first()?);
            let input = insn.inputs.get(1)?;
            helpers.insert("hoz_mem_write".into());
            format!("hoz_mem_write(s, {addr}, {}, {}u);", reads(1), input.size)
        }
        Op::Neg => ctx.write_scalar(output?, &format!("0ULL - ({})", reads(0))),
        Op::Shl | Op::LShr | Op::AShr => {
            let suffix = match insn.op {
                Op::Shl => "shl",
                Op::AShr => "ashr",
                _ => "lshr",
            };
            let dst = output?;
            let a = if insn.op == Op::AShr {
                format!("(uint64_t)hoz_sign_extend({}, {}u)", reads(0), dst.size * 8)
            } else {
                reads(0)
            };
            ctx.write_scalar(dst, &format!("hoz_{suffix}64({a}, {})", reads(1)))
        }
        Op::FloatToInt => {
            let unsigned = insn.note.as_deref() == Some("unsigned");
            let dst = output?;
            let helper = if dst.size == 4
                && matches!(
                    ctx.prep.zir.architecture,
                    Architecture::Thumb | Architecture::Arm
                ) {
                "hoz_float_to_word"
            } else {
                "hoz_float_to_int"
            };
            ctx.write_scalar(
                dst,
                &format!(
                    "{helper}({}, {}u, {unsigned})",
                    reads(0),
                    insn.inputs.first()?.size
                ),
            )
        }
        Op::Vector(op) => {
            use zeus_ir::simd::VectorOp;
            let dst = output?;
            let (bytes, operation, product, accumulator) = match op {
                VectorOp::FMAdd(bytes) => (bytes, "fma", "", ""),
                VectorOp::FMSub(bytes) => (bytes, "fma", "", "-"),
                VectorOp::FNMAdd(bytes) => (bytes, "fma", "-", ""),
                VectorOp::FSqrt(bytes) => (bytes, "sqrt", "", ""),
                _ => {
                    unsupported.insert(op.name());
                    return Some(fail_statement());
                }
            };
            if u16::from(bytes) != dst.size || !matches!(bytes, 4 | 8) {
                unsupported.insert(op.name());
                return Some(fail_statement());
            }
            let ty = if bytes == 4 { "f32" } else { "f64" };
            let suffix = if bytes == 4 { "f" } else { "" };
            let fp = |index| format!("hoz_{ty}_from_bits({})", reads(index));
            let args = if operation == "fma" {
                format!("{product}{}, {}, {accumulator}{}", fp(0), fp(1), fp(2))
            } else {
                fp(0)
            };
            helpers.insert(format!("{operation}{suffix}"));
            ctx.write_scalar(
                dst,
                &format!("hoz_{ty}_to_bits({operation}{suffix}({args}))"),
            )
        }
        Op::Arm64Flags(zeus_ir::arm64::FlagOperation::Unknown) => {
            ctx.write_scalar(output?, &format!("{}ULL", zeus_ir::arm64::UNKNOWN_NZCV))
        }
        Op::Arm64Condition(condition) => {
            let flags = reads(0);
            let check = ctx.write_scalar(
                output?,
                &format!("hoz_arm64_{}({flags})", condition.suffix()),
            );
            format!("if ({flags} > 15u) {{ {} }} {check}", fail_statement())
        }
        Op::IntToFloat => {
            let dst = output?;
            let source = insn.inputs.first()?;
            let value = if insn.note.as_deref() == Some("unsigned") {
                reads(0)
            } else {
                ctx.read_signed(source)
            };
            let convert = if dst.size == 4 {
                "hoz_f32_to_bits((float)"
            } else {
                "hoz_f64_to_bits("
            };
            ctx.write_scalar(dst, &format!("{convert}(double)({value}))"))
        }
        _ => {
            if insn.op == Op::CallOther
                && let Some(code) = emit_automotive_intrinsic(ctx, control.registers, insn, helpers)
            {
                return Some(code);
            }
            let count = unsupported.len();
            let stmt = emit_zir_insn_c(
                ctx,
                &ctx.prep.zir,
                block,
                insn,
                &mut BTreeSet::new(),
                &mut BTreeSet::new(),
                helpers,
                unsupported,
            );
            if count != unsupported.len()
                || matches!(insn.op, Op::CallOther | Op::Unimplemented | Op::Opaque)
            {
                return Some("if (!s->fuzz_mode) { s->failed = true; return 0ULL; }".to_owned());
            }
            return stmt;
        }
    };
    Some(result)
}

#[allow(clippy::too_many_arguments)]
fn emit_bare_function<W: std::io::Write + ?Sized>(
    analysis: &Analysis,
    addresses: &BTreeSet<u64>,
    function: &BareFunction,
    registers: &mut Registers,
    mmio_symbols: &BTreeMap<u64, BTreeSet<String>>,
    use_block_steps: bool,
    mut bb_pcs: Option<&mut Vec<u64>>,
    source: &mut W,
) -> Result<ExportedFunctionInfo, String> {
    let prep = &function.prep;
    let zir = &prep.zir;
    let c_name = format!("hoz_fn_{:X}", prep.address);
    let mut temps = BTreeMap::new();
    let mut has_stack_slots = false;
    let mut live_registers = BTreeSet::new();
    for v in zir
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .flat_map(|i| i.inputs.iter().chain(&i.output))
    {
        if v.space == Space::Stack {
            has_stack_slots = true;
        }
        if v.space == Space::Temp {
            let key = LocalKey {
                space: Space::Temp,
                offset: v.offset,
                version: v.version,
                is_vec128: v.size == 16,
            };
            let index = temps.len();
            temps
                .entry(key)
                .or_insert_with(|| format!("temps[{index}]"));
        }
        if v.space == Space::Register
            && let Some(name) = &v.name
        {
            registers.ensure_reg(name);
            live_registers.insert(name.as_str());
        }
    }
    let block_addr_to_id = zir.blocks.iter().map(|b| (b.start_address, b.id)).collect();
    let ctx = FuncEmitCtx {
        analysis,
        prep,
        func_metas: &BTreeMap::new(),
        arenas: &[],
        is_wasm: false,
        ptr_bytes: if registers.arch == Architecture::Arm64 {
            8
        } else {
            4
        },
        frame_base: 0,
        has_stack: has_stack_slots,
        locals: &temps,
        block_addr_to_id: &block_addr_to_id,
        bare_registers: Some(registers),
    };
    let mut control = Control {
        ctx: &ctx,
        addresses,
        labels: BTreeSet::from([zir.entry]),
        registers,
        function,
    };
    let mut bodies = Vec::with_capacity(zir.blocks.len());
    let mut helpers = BTreeSet::new();
    let mut unsupported = BTreeSet::new();
    for block in &zir.blocks {
        let mut code = String::new();
        let mut terminal = false;
        let mut previous_address = None;
        let has_local_loop = use_block_steps
            && block.insns.iter().any(|i| {
                i.note
                    .as_deref()
                    .is_some_and(|n| n.starts_with("__sleigh_l"))
                    && matches!(i.op, Op::Branch | Op::CBranch)
            });
        if block.start_address < 0xFFFF_0000_0000_0000
            && let Some(pcs) = bb_pcs.as_deref_mut()
        {
            let bb_id = pcs.len();
            pcs.push(block.start_address);
            writeln!(
                code,
                "    if (s->fuzz_mode) hoz_cov_hit(s, {bb_id}u, 0x{:X}u);",
                block.start_address
            )
            .ok();
        }
        if use_block_steps {
            let block_steps = if bb_pcs.is_some() {
                let mut count = 0usize;
                let mut prev_va = u64::MAX;
                for insn in &block.insns {
                    if insn.address < 0xFFFF_0000_0000_0000 && insn.address != prev_va {
                        count += 1;
                        prev_va = insn.address;
                    }
                }
                count.max(1)
            } else {
                block
                    .insns
                    .iter()
                    .filter(|i| {
                        !i.note
                            .as_deref()
                            .is_some_and(|n| n.starts_with("__sleigh_label:"))
                    })
                    .count()
                    .max(1)
            };
            writeln!(code, "    if (!hoz_step_n(s, {block_steps}u)) return 0ULL;").ok();
        }
        for insn in &block.insns {
            if previous_address != Some(insn.address) {
                if let Some(symbols) = mmio_symbols.get(&insn.address) {
                    for symbol in symbols {
                        let safe = symbol.replace("*/", "* /").replace(['\r', '\n'], " ");
                        writeln!(code, "    /* MMIO {safe} */").ok();
                    }
                }
                previous_address = Some(insn.address);
            }
            let is_label = insn
                .note
                .as_deref()
                .is_some_and(|n| n.starts_with("__sleigh_label:"));
            if !is_label && !use_block_steps {
                writeln!(code, "    if (!hoz_step(s)) return 0ULL;").ok();
            }
            if let Some(stmt) =
                emit_bare_insn(&mut control, block, insn, &mut helpers, &mut unsupported)
            {
                writeln!(code, "    {stmt}").ok();
                if is_label && has_local_loop {
                    writeln!(code, "    if (!hoz_step(s)) return 0ULL;").ok();
                }
            }
            terminal = matches!(
                insn.op,
                Op::Return | Op::Branch | Op::CBranch | Op::BranchInd
            ) && !insn
                .note
                .as_deref()
                .is_some_and(|n| n.starts_with("__sleigh_l"));
            if terminal {
                break;
            }
        }
        if !terminal {
            let tail = block
                .successors
                .first()
                .map_or_else(|| control.return_default(), |&id| format!("goto bb_{id};"));
            if let Some(&id) = block.successors.first() {
                control.labels.insert(id);
            }
            writeln!(code, "    {tail}").ok();
        }
        bodies.push((block.id, code));
    }
    let werr = |e: std::io::Error| format!("Write {c_name}: {e}");
    writeln!(
        source,
        "uint64_t {c_name}(hoz_state *s) {{ /* {} */",
        sanitize_comment(&prep.name)
    )
    .map_err(werr)?;
    if !temps.is_empty() {
        writeln!(
            source,
            "    uint64_t temps[{}] = {{0}};\n    (void)temps;",
            temps.len()
        )
        .map_err(werr)?;
    }
    if has_stack_slots {
        writeln!(
            source,
            "    const uint32_t entry_sp = (uint32_t){};",
            registers
                .read_reg(stack_register(registers.arch))
                .expect("stack pointer")
        )
        .map_err(werr)?;
    }
    writeln!(source, "    goto bb_{};", zir.entry).map_err(werr)?;
    for (id, body) in bodies {
        if control.labels.contains(&id) {
            writeln!(source, "bb_{id}: ;").map_err(werr)?;
        }
        source.write_all(body.as_bytes()).map_err(werr)?;
    }
    writeln!(source, "}}\n").map_err(werr)?;

    Ok(ExportedFunctionInfo {
        address: prep.address,
        hex_address: format!("0x{:X}", prep.address),
        original_name: prep.name.clone(),
        c_name,
        gp_arity: prep
            .param_regs
            .iter()
            .filter(|r| live_registers.contains(r.as_str()))
            .count(),
        fp_arity: 0,
        status: if unsupported.is_empty() && helpers.is_empty() {
            "idiomatic_clean"
        } else {
            "runtime_assisted"
        }
        .into(),
        runtime_helpers_used: helpers.into_iter().collect(),
        unsupported_constructs: unsupported.into_iter().collect(),
        instruction_count: zir.instruction_count(),
    })
}

fn emit_mmio_script(c: &mut String, vector: &DifferentialVector) -> Result<(), String> {
    let mut script = vector.mmio.clone();
    script.mmio_write_addresses.extend(
        vector
            .expected_mmio_writes
            .iter()
            .map(|entry| entry.address),
    );
    let addresses = script.addresses()?;
    if addresses.is_empty() {
        return Ok(());
    }
    let mut registers = String::new();
    for (index, address) in addresses.iter().copied().enumerate() {
        let address32 = memory::vector_address(address, 0)?;
        let mut queue = "NULL".to_owned();
        let mut count = 0;
        if let Some(values) = script
            .mmio_reads
            .get(&address)
            .filter(|values| !values.is_empty())
        {
            queue = format!("mmio_reads_{index}");
            count = values.len();
            writeln!(c, "    static const uint64_t {queue}[] = {{").ok();
            for value in values {
                writeln!(c, "        UINT64_C(0x{value:X}),").ok();
            }
            c.push_str("    };\n");
        }
        let latch = script.read_returns_last_write.get(&address).copied();
        writeln!(
            registers,
            "        {{0x{address32:X}u, {queue}, {count}u, 0u, {}, UINT64_C(0x{:X})}},",
            latch.is_some(),
            latch.unwrap_or_default(),
        )
        .ok();
    }
    writeln!(c, "    hoz_mmio_register mmio[] = {{\n{registers}    }};").ok();
    writeln!(
        c,
        "    s->mmio = mmio;\n    s->mmio_count = {}u;",
        addresses.len()
    )
    .ok();
    if !vector.expected_mmio_writes.is_empty() {
        c.push_str("    s->mmio_log = mmio_log;\n");
        writeln!(
            c,
            "    s->mmio_limit = {}u;",
            vector.expected_mmio_writes.len()
        )
        .ok();
    }
    Ok(())
}

fn emit_harness(
    registers: &Registers,
    functions: &BTreeSet<u64>,
    vectors: &[DifferentialVector],
    default_entry: u64,
    bench_iters: Option<usize>,
) -> Result<String, String> {
    if vectors.len() > MAX_VECTORS {
        return Err(format!(
            "Supply at most {MAX_VECTORS} differential vectors."
        ));
    }
    let mut c =
        String::from("#include \"hoz_machine.h\"\n#include <stdio.h>\n\nstatic hoz_state state;\n");
    let mmio_writes = vectors
        .iter()
        .map(|vector| vector.expected_mmio_writes.len())
        .max()
        .unwrap_or_default();
    if mmio_writes > zeus_core::mmio::MAX_MMIO_WRITES {
        return Err("The expected MMIO log exceeds the write limit.".into());
    }
    if mmio_writes != 0 {
        writeln!(c, "static hoz_mmio_write mmio_log[{mmio_writes}];").ok();
    }
    for (index, vector) in vectors.iter().enumerate() {
        let va = normalize_target(registers.arch, vector.function_va);
        if !functions.contains(&va) {
            return Err(format!(
                "Differential vector {index} targets unexported address 0x{va:X}."
            ));
        }
        if vector.expected_return.is_none()
            && vector.expected_registers.is_empty()
            && vector.expected_memory.iter().all(|r| r.bytes.is_empty())
            && vector.expected_mmio_writes.is_empty()
        {
            return Err(format!(
                "Differential vector {index} requires at least one expected output."
            ));
        }
        if vector
            .initial_memory
            .iter()
            .chain(&vector.expected_memory)
            .try_fold(0usize, |sum, region| sum.checked_add(region.bytes.len()))
            .is_none_or(|sum| sum > MAX_VECTOR_BYTES)
        {
            return Err(format!(
                "Differential vector {index} exceeds {MAX_VECTOR_BYTES} memory bytes."
            ));
        }
        writeln!(c, "\nstatic bool vector_{index}(void) {{\n    hoz_state *s = &state;\n    hoz_reset(s, {STEP_BUDGET}u);").ok();
        emit_mmio_script(&mut c, vector)?;
        for (register, &value) in &vector.initial_registers {
            let stmt = registers
                .set_reg(register, 8, &format!("0x{value:X}ULL"))
                .ok_or_else(|| format!("Unknown input register '{register}' in vector {index}."))?;
            writeln!(c, "    {stmt}").ok();
        }
        for region in &vector.initial_memory {
            for (offset, byte) in region.bytes.iter().enumerate() {
                let address = memory::vector_byte_address(registers.arch, region.address, offset)?;
                writeln!(c, "    hoz_seed_byte(s, 0x{address:X}u, 0x{byte:02X}u);").ok();
            }
        }
        if let Some(expected) = vector.expected_return {
            writeln!(c, "    const uint64_t result = hoz_run(s, 0x{va:X}u);\n    if (result != 0x{expected:X}ULL) return false;").ok();
        } else {
            writeln!(c, "    (void)hoz_run(s, 0x{va:X}u);").ok();
        }
        writeln!(c, "    if (s->failed) return false;").ok();
        for (register, &expected) in &vector.expected_registers {
            let reg = registers.read_reg(register).ok_or_else(|| {
                format!("Unknown output register '{register}' in vector {index}.")
            })?;
            writeln!(c, "    if ({reg} != 0x{expected:X}ULL) return false;").ok();
        }
        for region in &vector.expected_memory {
            for (offset, byte) in region.bytes.iter().enumerate() {
                let address = memory::vector_byte_address(registers.arch, region.address, offset)?;
                writeln!(
                    c,
                    "    if (hoz_peek_byte(s, 0x{address:X}u) != 0x{byte:02X}u) return false;"
                )
                .ok();
            }
        }
        if !vector.expected_mmio_writes.is_empty() {
            writeln!(
                c,
                "    if (s->mmio_written != {}u) return false;",
                vector.expected_mmio_writes.len()
            )
            .ok();
            for (index, write) in vector.expected_mmio_writes.iter().enumerate() {
                let address = memory::vector_address(write.address, 0)?;
                if !(1..=8).contains(&write.width)
                    || (write.width < 8 && write.value >> (u32::from(write.width) * 8) != 0)
                {
                    return Err("An expected MMIO write has an invalid width or value.".into());
                }
                writeln!(c, "    if (mmio_log[{index}].address != 0x{address:X}u || mmio_log[{index}].width != {}u || mmio_log[{index}].value != UINT64_C(0x{:X})) return false;",
                    write.width, write.value).ok();
            }
        }
        c.push_str("    return true;\n}\n");
    }
    if bench_iters.is_some_and(|n| n > 0) {
        let bench_entry = vectors
            .first()
            .map(|v| normalize_target(registers.arch, v.function_va))
            .unwrap_or(default_entry);
        writeln!(
            c,
            "\n#include <time.h>\nstatic void run_native_bench(unsigned iters) {{\n    struct timespec t0, t1;\n    static const uint8_t seed_buf[64] = {{ 0x10, 0x03, 0x22, 0xF1, 0x90, 0x3E, 0x00 }};\n    uint8_t mut_buf[64];\n    memcpy(mut_buf, seed_buf, sizeof(seed_buf));\n    timespec_get(&t0, TIME_UTC);\n    volatile uint64_t sink = 0;\n    for (unsigned i = 0; i < iters; ++i) {{\n        hoz_fast_reset(&state, {STEP_BUDGET}u);\n        mut_buf[0] = (uint8_t)(i & 0xFFu);\n        mut_buf[1] = (uint8_t)((i >> 8) & 0xFFu);\n        hoz_attach_synthesized_mmio(&state, mut_buf, (unsigned)sizeof(mut_buf));\n        sink ^= hoz_run(&state, 0x{bench_entry:X}u);\n    }}\n    timespec_get(&t1, TIME_UTC);\n    (void)sink;\n    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;\n    if (secs <= 1e-9) secs = 1e-9;\n    double rate = (double)iters / secs;\n    printf(\"native_bench %u %.3f %.1f\\n\", iters, secs * 1000.0, rate);\n}}"
        )
        .ok();
    }
    c.push_str(emit_diff_stream_helper());
    c.push_str("\nint main(int argc, char **argv) {\n    if (argc > 1 && strcmp(argv[1], \"--diff-stream\") == 0) return hoz_run_diff_stream();\n    unsigned passed = 0;\n");
    for index in 0..vectors.len() {
        writeln!(c, "    const bool ok_{index} = vector_{index}();\n    printf(\"vector {index} %s\\n\", ok_{index} ? \"PASS\" : \"FAIL\");\n    passed += ok_{index};").ok();
    }
    if let Some(iters) = bench_iters.filter(|&n| n > 0) {
        writeln!(c, "    run_native_bench({iters}u);").ok();
    }
    writeln!(
        c,
        "    printf(\"differential %u {}\\n\", passed);\n    return passed == {}u ? 0 : 1;\n}}",
        vectors.len(),
        vectors.len()
    )
    .ok();
    Ok(c)
}

fn emit_diff_stream_helper() -> &'static str {
    r#"
static int hoz_run_diff_stream(void) {
    static hoz_mmio_write stream_mmio_log[256];
    char line[8192];
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        char *p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '\n' || *p == '#') continue;
        unsigned long steps = 0, entry = 0, n_regs = 0, n_mem = 0, n_out_regs = 0, out_addr = 0, out_len = 0;
        if (sscanf(p, "R %lx %lx %lu", &steps, &entry, &n_regs) != 3) return 2;
        hoz_fast_reset(&state, (uint32_t)steps);
        hoz_attach_synthesized_mmio(&state, NULL, 0u);
        state.mmio_log = stream_mmio_log;
        state.mmio_limit = 256u;
        p = strchr(p, ' '); if (!p) return 2; ++p;
        for (unsigned k = 0; k < 3; ++k) { while (*p && *p != ' ') ++p; while (*p == ' ') ++p; }
        for (unsigned i = 0; i < n_regs; ++i) {
            unsigned idx = 0; unsigned long long val = 0;
            if (sscanf(p, "%u=%llx", &idx, &val) != 2) return 2;
            if (idx < HOZ_REGISTER_COUNT) state.registers[idx] = (uint64_t)val;
            while (*p && *p != ' ' && *p != '\n') ++p;
            while (*p == ' ') ++p;
        }
        if (sscanf(p, "%lu", &n_mem) != 1) return 2;
        while (*p && *p != ' ' && *p != '\n') ++p;
        while (*p == ' ') ++p;
        for (unsigned i = 0; i < n_mem; ++i) {
            unsigned long addr = 0;
            if (sscanf(p, "%lx=", &addr) != 1) return 2;
            char *eq = strchr(p, '='); if (!eq) return 2;
            p = eq + 1;
            unsigned off = 0;
            while (p[0] && p[1] && p[0] != ' ' && p[0] != '\n') {
                unsigned b = 0;
                if (sscanf(p, "%2x", &b) != 1) break;
                hoz_seed_byte(&state, (uint32_t)(addr + off), (uint8_t)b);
                ++off;
                p += 2;
            }
            while (*p == ' ') ++p;
        }
        if (sscanf(p, "%lu", &n_out_regs) != 1) return 2;
        while (*p && *p != ' ' && *p != '\n') ++p;
        while (*p == ' ') ++p;
        unsigned out_idxs[32] = {0};
        for (unsigned i = 0; i < n_out_regs && i < 32u; ++i) {
            if (sscanf(p, "%u", &out_idxs[i]) != 1) return 2;
            while (*p && *p != ' ' && *p != '\n') ++p;
            while (*p == ' ') ++p;
        }
        if (sscanf(p, "%lx %lu", &out_addr, &out_len) != 2) return 2;
        const uint64_t ret = hoz_run(&state, (uint32_t)entry);
        const int st_code = state.failed ? (state.fail_reason ? (int)state.fail_reason : 1) : (state.budget_exhausted ? 2 : 0);
        printf("OK %d %llx", st_code, (unsigned long long)ret);
        for (unsigned i = 0; i < n_out_regs && i < 32u; ++i) {
            const uint64_t rv = out_idxs[i] < HOZ_REGISTER_COUNT ? state.registers[out_idxs[i]] : 0ULL;
            printf(" %llx", (unsigned long long)rv);
        }
        printf(" ");
        if (out_len == 0) printf("-");
        for (unsigned long i = 0; i < out_len; ++i) {
            printf("%02x", (unsigned)hoz_peek_byte(&state, (uint32_t)(out_addr + i)));
        }
        printf(" %u", state.mmio_written);
        for (unsigned i = 0; i < state.mmio_written; ++i) {
            printf(",%x:%u:%llx", stream_mmio_log[i].address, stream_mmio_log[i].width, (unsigned long long)stream_mmio_log[i].value);
        }
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"#
}

fn mmio_model_priority(model: &zeus_core::mmio::MmioRegisterModel) -> u8 {
    use zeus_core::mmio::MmioRegisterModel;
    match model {
        MmioRegisterModel::BitfieldStateMachine { .. } => 6,
        MmioRegisterModel::Passthrough { .. } => 5,
        MmioRegisterModel::MaskSatisfy { .. } => 4,
        MmioRegisterModel::MonotonicCounter { .. } => 3,
        MmioRegisterModel::ToggleBits { .. } => 2,
        MmioRegisterModel::Constant { .. } => 1,
        MmioRegisterModel::FuzzInputStream { .. } => 0,
    }
}

fn exact_data_value_from_model(model: &zeus_core::mmio::MmioRegisterModel) -> Option<u64> {
    match model {
        zeus_core::mmio::MmioRegisterModel::Constant { value } => Some(*value),
        zeus_core::mmio::MmioRegisterModel::MaskSatisfy {
            required_set,
            required_clear,
            base_value,
        } if ((*required_set | *required_clear) & 0xFF) == 0xFF
            && required_set.count_ones() >= 2 =>
        {
            Some((*base_value | *required_set) & !*required_clear)
        }
        _ => None,
    }
}

fn emit_mmio_shim_c(
    models: Option<&zeus_core::mmio::MmioModelSet>,
    registers: &Registers,
) -> String {
    use zeus_core::mmio::MmioRegisterModel;
    let mut c = String::from("#include \"hoz_machine.h\"\n\n");
    let entries = models.map(|m| m.entries.as_slice()).unwrap_or(&[]);
    let mut const_vals_by_addr: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut unique: BTreeMap<u32, zeus_core::mmio::MmioModelEntry> = BTreeMap::new();
    for entry in entries {
        if let Ok(addr) = u32::try_from(entry.mmio_addr) {
            if let Some(value) = exact_data_value_from_model(&entry.model) {
                let vals = const_vals_by_addr.entry(addr).or_default();
                if !vals.contains(&value) {
                    vals.push(value);
                }
            }
            unique
                .entry(addr)
                .and_modify(|prev| {
                    let prev_p = mmio_model_priority(&prev.model);
                    let next_p = mmio_model_priority(&entry.model);
                    if prev_p == next_p
                        || (matches!(prev.model, MmioRegisterModel::BitfieldStateMachine { .. })
                            && matches!(entry.model, MmioRegisterModel::MaskSatisfy { .. }))
                        || (matches!(prev.model, MmioRegisterModel::MaskSatisfy { .. })
                            && matches!(
                                entry.model,
                                MmioRegisterModel::BitfieldStateMachine { .. }
                            ))
                    {
                        prev.model = prev.model.merge(&entry.model);
                    } else if next_p > prev_p {
                        prev.model = entry.model.clone();
                    }
                    prev.width = prev.width.max(entry.width);
                })
                .or_insert_with(|| entry.clone());
        }
    }
    for (addr, entry) in &mut unique {
        if matches!(
            entry.model,
            MmioRegisterModel::Constant { .. } | MmioRegisterModel::MaskSatisfy { .. }
        ) && const_vals_by_addr
            .get(addr)
            .is_some_and(|vals| vals.len() >= 2)
        {
            let w = u32::from(entry.width.clamp(1, 8));
            let mask = if w >= 8 {
                u64::MAX
            } else {
                (1u64 << (w * 8)) - 1
            };
            entry.model = MmioRegisterModel::FuzzInputStream {
                width: entry.width,
                bitmask: mask,
                default_value: 0,
            };
        }
    }
    if unique.is_empty() {
        c.push_str(
            "void hoz_attach_synthesized_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len) {\n    s->mmio_models = NULL;\n    s->mmio_model_count = 0u;\n    s->fuzz_buf = fuzz_buf;\n    s->fuzz_len = fuzz_len;\n    s->fuzz_cursor = 0u;\n}\nvoid hoz_snapshot_mmio_models(hoz_state *s) { (void)s; }\nvoid hoz_restore_warm_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len) {\n    hoz_attach_synthesized_mmio(s, fuzz_buf, fuzz_len);\n}\n",
        );
    } else {
        c.push_str("static hoz_mmio_model_entry hoz_synth_models[] = {\n");
        for (addr, entry) in &unique {
            let width = u32::from(entry.width.clamp(1, 8));
            let (
                kind,
                val_a,
                val_b,
                base_val,
                val_c,
                val_d,
                coupled_addr,
                fifo_shift,
                fifo_mask,
                release_mask,
            ) = match &entry.model {
                MmioRegisterModel::Constant { value } => (
                    "HOZ_MMIO_CONSTANT",
                    *value,
                    0u64,
                    0u64,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::MaskSatisfy {
                    required_set,
                    required_clear,
                    base_value,
                } => (
                    "HOZ_MMIO_MASK_SATISFY",
                    *required_set,
                    *required_clear,
                    *base_value,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::Passthrough { reset_value } => (
                    "HOZ_MMIO_PASSTHROUGH",
                    *reset_value,
                    0u64,
                    0u64,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::ToggleBits {
                    initial,
                    toggle_mask,
                } => (
                    "HOZ_MMIO_TOGGLE",
                    *initial,
                    *toggle_mask,
                    0u64,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::FuzzInputStream {
                    bitmask,
                    default_value,
                    ..
                } => (
                    "HOZ_MMIO_FUZZ_STREAM",
                    *bitmask,
                    *default_value,
                    0u64,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::MonotonicCounter {
                    initial,
                    step,
                    mask,
                } => (
                    "HOZ_MMIO_MONOTONIC",
                    *initial,
                    *step as u64,
                    *mask,
                    0u64,
                    0u64,
                    0u32,
                    0u8,
                    0u64,
                    0u64,
                ),
                MmioRegisterModel::BitfieldStateMachine {
                    status_set_mask,
                    status_clear_mask,
                    rx_ready_mask,
                    tx_ready_mask,
                    coupled_data_addr,
                    fifo_count_shift,
                    fifo_count_mask,
                    release_write_mask,
                } => (
                    "HOZ_MMIO_BITFIELD",
                    *status_set_mask,
                    *status_clear_mask,
                    0u64,
                    *rx_ready_mask,
                    *tx_ready_mask,
                    coupled_data_addr.unwrap_or(0) as u32,
                    *fifo_count_shift,
                    *fifo_count_mask,
                    *release_write_mask,
                ),
            };
            writeln!(
                c,
                "    {{ 0x{addr:X}u, {width}u, {kind}, UINT64_C(0x{val_a:X}), UINT64_C(0x{val_b:X}), UINT64_C(0x{base_val:X}), UINT64_C(0x{val_c:X}), UINT64_C(0x{val_d:X}), 0x{coupled_addr:X}u, {fifo_shift}u, UINT64_C(0x{fifo_mask:X}), UINT64_C(0x{release_mask:X}), 0ULL, 0ULL, 0ULL, false }},"
            )
            .ok();
        }
        c.push_str("};\n\nstatic uint64_t hoz_warm_mmio_written[sizeof(hoz_synth_models) / sizeof(hoz_synth_models[0])];\nstatic bool hoz_warm_mmio_has[sizeof(hoz_synth_models) / sizeof(hoz_synth_models[0])];\n\n");
        c.push_str(
            "void hoz_attach_synthesized_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len) {\n    const unsigned count = (unsigned)(sizeof(hoz_synth_models) / sizeof(hoz_synth_models[0]));\n    for (unsigned i = 0u; i < count; ++i) {\n        hoz_synth_models[i].last_written = 0ULL;\n        hoz_synth_models[i].read_count = 0ULL;\n        hoz_synth_models[i].fifo_level = fuzz_len > 0u ? (fuzz_len < 3u ? (uint64_t)fuzz_len : 3ULL) : 0ULL;\n        hoz_synth_models[i].has_written = false;\n    }\n    s->mmio_models = hoz_synth_models;\n    s->mmio_model_count = count;\n    s->fuzz_buf = fuzz_buf;\n    s->fuzz_len = fuzz_len;\n    s->fuzz_cursor = 0u;\n}\nvoid hoz_snapshot_mmio_models(hoz_state *s) {\n    (void)s;\n    const unsigned count = (unsigned)(sizeof(hoz_synth_models) / sizeof(hoz_synth_models[0]));\n    for (unsigned i = 0u; i < count; ++i) {\n        hoz_warm_mmio_written[i] = hoz_synth_models[i].last_written;\n        hoz_warm_mmio_has[i] = hoz_synth_models[i].has_written;\n    }\n}\nvoid hoz_restore_warm_mmio(hoz_state *s, const uint8_t *fuzz_buf, unsigned fuzz_len) {\n    const unsigned count = (unsigned)(sizeof(hoz_synth_models) / sizeof(hoz_synth_models[0]));\n    for (unsigned i = 0u; i < count; ++i) {\n        hoz_synth_models[i].last_written = hoz_warm_mmio_written[i];\n        hoz_synth_models[i].has_written = hoz_warm_mmio_has[i];\n        hoz_synth_models[i].read_count = (s->mmio_toggle_period > 1u) ? 0ULL : ((!hoz_warm_mmio_has[i] && hoz_synth_models[i].kind == HOZ_MMIO_MASK_SATISFY) ? 8ULL : 0ULL);\n        hoz_synth_models[i].fifo_level = fuzz_len > 0u ? (fuzz_len < 3u ? (uint64_t)fuzz_len : 3ULL) : 0ULL;\n    }\n    s->mmio_models = hoz_synth_models;\n    s->mmio_model_count = count;\n    s->fuzz_buf = fuzz_buf;\n    s->fuzz_len = fuzz_len;\n    s->fuzz_cursor = 0u;\n}\n",
        );
    }
    if matches!(registers.arch, Architecture::Arm | Architecture::Thumb) {
        c.push_str(
            r#"
static int hoz_hw_clk_slot(uint32_t address) {
    switch (address) {
    case UINT32_C(0x40021000): return 0;
    case UINT32_C(0x40023800): return 1;
    case UINT32_C(0x40021004): return 2;
    case UINT32_C(0x40023808): return 3;
    case UINT32_C(0x40021020): return 4;
    case UINT32_C(0x40021024): return 5;
    case UINT32_C(0x40023870): return 6;
    case UINT32_C(0x40023874): return 7;
    case UINT32_C(0x400E0668): return 8;
    case UINT32_C(0xE000E010): return 9;
    case UINT32_C(0xE000E018): return 10;
    case UINT32_C(0x40022000):
    case UINT32_C(0x40023C00): return 11;
    default: return -1;
    }
}
static inline bool hoz_nvic_reg(uint32_t address, bool *is_set, unsigned *idx, unsigned *byte_shift) {
    if (address >= UINT32_C(0xE000E100) && address <= UINT32_C(0xE000E11F)) {
        *is_set = true;
        *idx = (address - UINT32_C(0xE000E100)) >> 2;
        *byte_shift = (address & 3u) * 8u;
        return true;
    }
    if (address >= UINT32_C(0xE000E180) && address <= UINT32_C(0xE000E19F)) {
        *is_set = false;
        *idx = (address - UINT32_C(0xE000E180)) >> 2;
        *byte_shift = (address & 3u) * 8u;
        return true;
    }
    return false;
}
static inline bool hoz_arm_bitband_decode(uint32_t addr, uint32_t *periph_word, unsigned *word_bit) {
    if (addr >= UINT32_C(0x42000000) && addr <= UINT32_C(0x43FFFFFF)) {
        const uint32_t bwo = addr - UINT32_C(0x42000000);
        const uint32_t byte_off = bwo >> 5;
        *periph_word = UINT32_C(0x40000000) + (byte_off & ~UINT32_C(3));
        *word_bit = ((byte_off & 3u) * 8u) + ((bwo >> 2) & 7u);
        return true;
    }
    return false;
}
"#,
        );
    } else {
        c.push_str(
            "\nstatic int hoz_hw_clk_slot(uint32_t address) { (void)address; return -1; }\nstatic inline bool hoz_nvic_reg(uint32_t address, bool *is_set, unsigned *idx, unsigned *byte_shift) { (void)address; (void)is_set; (void)idx; (void)byte_shift; return false; }\nstatic inline bool hoz_arm_bitband_decode(uint32_t addr, uint32_t *periph_word, unsigned *word_bit) { (void)addr; (void)periph_word; (void)word_bit; return false; }\n",
        );
    }
    c.push_str(
        r#"
uint64_t hoz_mmio_model_read(hoz_state *s, uint32_t address, unsigned size, bool *handled) {
    if (size == 0u || size > 8u) {
        *handled = false;
        return 0ULL;
    }
    const uint64_t mask = (size == 8u) ? UINT64_MAX : ((UINT64_C(1) << (size * 8u)) - 1ULL);
    {
        bool is_set = false;
        unsigned idx = 0u, bshift = 0u;
        if (hoz_nvic_reg(address, &is_set, &idx, &bshift)) {
            *handled = true;
            return (uint64_t)(s->nvic_iser[idx] >> bshift) & mask;
        }
    }
    {
        uint32_t bb_word = 0u;
        unsigned bb_bit = 0u;
        if (hoz_arm_bitband_decode(address, &bb_word, &bb_bit) && hoz_hw_clk_slot(bb_word) >= 0) {
            bool sub_handled = false;
            const uint64_t wval = hoz_mmio_model_read(s, bb_word, 4u, &sub_handled);
            *handled = true;
            return ((wval >> bb_bit) & 1ULL) & mask;
        }
    }
    const int clk_slot = hoz_hw_clk_slot(address);
    if (clk_slot >= 0) {
        const uint32_t w = s->hw_clk_written[clk_slot];
        *handled = true;
        if (clk_slot <= 1) {
            return ((uint64_t)w | (((uint64_t)w & UINT64_C(0x05010001)) << 1) | UINT64_C(0x3)) & mask;
        } else if (clk_slot <= 3) {
            return (((uint64_t)w & ~UINT64_C(0xC)) | (((uint64_t)w & UINT64_C(0x3)) << 2)) & mask;
        } else if (clk_slot <= 7) {
            return ((uint64_t)w | (((uint64_t)w & UINT64_C(0x1)) << 1)) & mask;
        } else if (clk_slot == 8) {
            return ((uint64_t)w | UINT64_C(0x0003000F)) & mask;
        } else if (clk_slot == 9) {
            return ((uint64_t)w | ((s->steps_executed & 1u) ? UINT64_C(0x10000) : 0ULL)) & mask;
        } else if (clk_slot == 10) {
            return (UINT64_C(0x00FFFFFF) - ((uint64_t)s->steps_executed * 64ULL)) & UINT64_C(0x00FFFFFF) & mask;
        } else {
            return (uint64_t)w & mask;
        }
    }
    if (s->mmio_models != NULL) {
    for (unsigned i = 0u; i < s->mmio_model_count; ++i) {
        hoz_mmio_model_entry *e = &s->mmio_models[i];
        if (e->address != address) continue;
        *handled = true;
        switch (e->kind) {
        case HOZ_MMIO_CONSTANT:
            if (e->has_written) {
                return e->last_written & mask;
            }
            if (s->fuzz_mode && e->read_count++ >= 6u) {
                if (s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
                    uint64_t val = 0ULL;
                    for (unsigned b = 0u; b < size && s->fuzz_cursor < s->fuzz_len; ++b) {
                        const unsigned shift = (HOZ_BIG_ENDIAN ? (size - 1u - b) : b) * 8u;
                        val |= (uint64_t)s->fuzz_buf[s->fuzz_cursor++] << shift;
                    }
                    return (val | e->val_a) & mask;
                }
                return (((e->read_count & 1ULL) == 0ULL) ? e->val_a : (e->val_a ^ UINT64_MAX)) & mask;
            }
            return e->val_a & mask;
        case HOZ_MMIO_MASK_SATISFY: {
            const uint64_t seed = e->has_written ? e->last_written : e->base_val;
            if (s->fuzz_mode && !e->has_written && s->mmio_toggle_period > 1u) {
                const uint64_t phase = (e->read_count++) % ((uint64_t)s->mmio_toggle_period + 2ULL);
                if (phase >= 1ULL && phase <= (uint64_t)s->mmio_toggle_period) {
                    return ((seed | e->val_a) & ~e->val_b) & mask;
                }
                return 0ULL;
            }
            if (s->fuzz_mode && !e->has_written && e->read_count++ >= 8u &&
                s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
                uint64_t val = 0ULL;
                for (unsigned b = 0u; b < size && s->fuzz_cursor < s->fuzz_len; ++b) {
                    const unsigned shift = (HOZ_BIG_ENDIAN ? (size - 1u - b) : b) * 8u;
                    val |= (uint64_t)s->fuzz_buf[s->fuzz_cursor++] << shift;
                }
                return val & mask;
            }
            return ((seed | e->val_a) & ~e->val_b) & mask;
        }
        case HOZ_MMIO_PASSTHROUGH:
            if (e->has_written) {
                return e->last_written & mask;
            }
            if (s->fuzz_mode && e->read_count++ >= 6u) {
                if (s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
                    uint64_t val = 0ULL;
                    for (unsigned b = 0u; b < size && s->fuzz_cursor < s->fuzz_len; ++b) {
                        const unsigned shift = (HOZ_BIG_ENDIAN ? (size - 1u - b) : b) * 8u;
                        val |= (uint64_t)s->fuzz_buf[s->fuzz_cursor++] << shift;
                    }
                    return val & mask;
                }
                return ((e->read_count & 1ULL) == 0ULL ? UINT64_MAX : 0ULL) & mask;
            }
            return e->val_a & mask;
        case HOZ_MMIO_TOGGLE: {
            const uint64_t cur = ((e->read_count++ & 1ULL) == 0ULL) ? e->val_a : (e->val_a ^ e->val_b);
            return cur & mask;
        }
        case HOZ_MMIO_FUZZ_STREAM: {
            if (s->fuzz_buf == NULL || s->fuzz_cursor >= s->fuzz_len) {
                return (e->val_b & e->val_a) & mask;
            }
            uint64_t val = 0ULL;
            for (unsigned b = 0u; b < size && s->fuzz_cursor < s->fuzz_len; ++b) {
                const unsigned shift = (HOZ_BIG_ENDIAN ? (size - 1u - b) : b) * 8u;
                val |= (uint64_t)s->fuzz_buf[s->fuzz_cursor++] << shift;
            }
            return (val & e->val_a) & mask;
        }
        case HOZ_MMIO_MONOTONIC: {
            const uint64_t cur = (e->val_a + e->val_b * (e->read_count++)) & e->base_val;
            return cur & mask;
        }
        case HOZ_MMIO_BITFIELD: {
            const uint64_t written = e->has_written ? e->last_written : 0ULL;
            uint64_t val = (written | e->val_a | e->val_d) & ~e->val_b;
            if (address == UINT32_C(0x40021004) || address == UINT32_C(0x40023808)) {
                val = (val & ~UINT64_C(0xC)) | ((written & 3ULL) << 2);
            }
            if (e->val_c != 0ULL) {
                const bool has_fuzz = (s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len);
                if (has_fuzz || ((e->read_count & 1ULL) == 0ULL)) val |= e->val_c;
            }
            if (e->fifo_mask != 0ULL) {
                val = (val & ~(e->fifo_mask << e->fifo_shift)) |
                      ((e->fifo_level & e->fifo_mask) << e->fifo_shift);
            }
            ++e->read_count;
            return val & mask;
        }
        }
    }
    }
    *handled = false;
    return 0ULL;
}

void hoz_mmio_model_write(hoz_state *s, uint32_t address, uint64_t value, unsigned size, bool *handled) {
    if (size == 0u || size > 8u) {
        *handled = false;
        return;
    }
    {
        bool is_set = false;
        unsigned idx = 0u, bshift = 0u;
        if (hoz_nvic_reg(address, &is_set, &idx, &bshift)) {
            const uint32_t shifted = (uint32_t)value << bshift;
            if (is_set) s->nvic_iser[idx] |= shifted;
            else s->nvic_iser[idx] &= ~shifted;
            *handled = true;
            return;
        }
    }
    {
        uint32_t bb_word = 0u;
        unsigned bb_bit = 0u;
        if (hoz_arm_bitband_decode(address, &bb_word, &bb_bit)) {
            const int bb_clk = hoz_hw_clk_slot(bb_word);
            if (bb_clk >= 0) {
                if ((value & 1ULL) != 0ULL) s->hw_clk_written[bb_clk] |= (UINT32_C(1) << bb_bit);
                else s->hw_clk_written[bb_clk] &= ~(UINT32_C(1) << bb_bit);
                *handled = true;
                return;
            }
        }
    }
    const int clk_slot = hoz_hw_clk_slot(address);
    if (clk_slot >= 0) {
        s->hw_clk_written[clk_slot] = (uint32_t)value;
        *handled = true;
        return;
    }
    if (s->mmio_models == NULL) {
        *handled = false;
        return;
    }
    bool any_handled = false;
    bool logged = false;
    const uint64_t mask = (size == 8u) ? UINT64_MAX : ((UINT64_C(1) << (size * 8u)) - 1ULL);
    for (unsigned i = 0u; i < s->mmio_model_count; ++i) {
        hoz_mmio_model_entry *e = &s->mmio_models[i];
        if (e->address != address) continue;
        any_handled = true;
        e->last_written = value & mask;
        e->has_written = true;
        if (e->kind == HOZ_MMIO_BITFIELD && e->fifo_mask != 0ULL &&
            (e->release_mask == 0ULL || (e->last_written & e->release_mask) != 0ULL)) {
            if (e->fifo_level > 0ULL) --e->fifo_level;
            if (e->fifo_level == 0ULL && s->fuzz_buf != NULL && s->fuzz_cursor < s->fuzz_len) {
                const unsigned rem = s->fuzz_len - s->fuzz_cursor;
                e->fifo_level = rem < 3u ? (uint64_t)rem : 3ULL;
            }
        }
        if (!logged && s->mmio_log != NULL && s->mmio_written < s->mmio_limit) {
            s->mmio_log[s->mmio_written++] = (hoz_mmio_write){address, size, e->last_written};
            logged = true;
        }
    }
    *handled = any_handled;
}
"#,
    );
    if matches!(registers.arch, Architecture::Arm | Architecture::Thumb) {
        let save_indices: Vec<usize> = ["r0", "r1", "r2", "r3", "r12", "lr", "sp", "nzcv"]
            .iter()
            .filter_map(|r| registers.slots.get(*r).copied())
            .collect();
        let lr_idx = registers.slots.get("lr").copied().unwrap_or(0);
        let sp_idx = registers.slots.get("sp").copied().unwrap_or(0);
        writeln!(
            c,
            "\nvoid hoz_call_irq(hoz_state *s, uint32_t handler) {{\n    if (s->failed || s->budget_exhausted || s->depth + 2u >= HOZ_MAX_DEPTH) return;\n    const bool prev_irq = s->irq_enabled;\n    const bool prev_probe = s->boot_probe;\n    s->irq_enabled = false;\n    s->boot_probe = false;\n    static const unsigned slots[8] = {{ {}, {}, {}, {}, {}, {}, {}, {} }};\n    uint64_t saved[8];\n    for (unsigned i = 0u; i < 8u; ++i) saved[i] = s->registers[slots[i]];\n    s->registers[{sp_idx}u] = (s->registers[{sp_idx}u] - 32u) & ~UINT64_C(7);\n    s->registers[{lr_idx}u] = UINT64_C(0xFFFFFFF9);\n    (void)hoz_run(s, handler);\n    for (unsigned i = 0u; i < 8u; ++i) s->registers[slots[i]] = saved[i];\n    s->irq_enabled = prev_irq;\n    s->boot_probe = prev_probe;\n}}\n\nstatic inline bool hoz_nvic_is_enabled(const hoz_state *s, uint16_t vec) {{\n    if (vec < 16u || vec >= 272u) return false;\n    const unsigned irq = (unsigned)(vec - 16u);\n    return (s->nvic_iser[irq >> 5] & (UINT32_C(1) << (irq & 31u))) != 0u;\n}}\n\nvoid hoz_on_wfi(hoz_state *s) {{\n    if (!s->irq_enabled || s->depth + 2u >= HOZ_MAX_DEPTH) return;\n    s->next_irq_step = s->steps_executed + (s->irq_period ? s->irq_period : 250u);\n    if (s->systick_handler != 0u && (s->hw_clk_written[9] & 3u) == 3u && s->irqs_fired < s->max_irqs) {{\n        ++s->irqs_fired;\n        const uint32_t saved_left = s->steps_left;\n        const uint32_t saved_exec = s->steps_executed;\n        s->steps_left = 2000u;\n        hoz_call_irq(s, s->systick_handler);\n        s->steps_left = saved_left > 1u ? saved_left - 1u : 1u;\n        s->steps_executed = saved_exec + 1u;\n        s->budget_exhausted = false;\n    }}\n    if (s->irq_handlers == NULL || s->irq_count == 0u || s->irqs_fired >= s->max_irqs) return;\n    for (unsigned attempt = 0u; attempt < s->irq_count; ++attempt) {{\n        const unsigned idx = (s->irq_vec_idx++) % s->irq_count;\n        const uint16_t vec = (s->irq_vec_nums != NULL) ? s->irq_vec_nums[idx] : 16u;\n        if (hoz_nvic_is_enabled(s, vec)) {{\n            ++s->irqs_fired;\n            hoz_call_irq(s, s->irq_handlers[idx]);\n            return;\n        }}\n    }}\n}}\n",
            save_indices.first().copied().unwrap_or(0),
            save_indices.get(1).copied().unwrap_or(0),
            save_indices.get(2).copied().unwrap_or(0),
            save_indices.get(3).copied().unwrap_or(0),
            save_indices.get(4).copied().unwrap_or(0),
            save_indices.get(5).copied().unwrap_or(0),
            save_indices.get(6).copied().unwrap_or(0),
            save_indices.get(7).copied().unwrap_or(0),
        )
        .ok();
    } else {
        c.push_str("\nvoid hoz_call_irq(hoz_state *s, uint32_t handler) { (void)hoz_run(s, handler); }\nvoid hoz_on_wfi(hoz_state *s) { (void)s; }\n");
    }
    c
}

fn push_dict_token(
    bytes: &[u8],
    cmd_words: &mut BTreeSet<Vec<u8>>,
    other_tokens: &mut BTreeSet<Vec<u8>>,
) {
    if !(3..=14).contains(&bytes.len()) || !bytes[0].is_ascii_alphabetic() {
        return;
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        && bytes.len() <= 10
    {
        cmd_words.insert(bytes.to_vec());
    } else {
        other_tokens.insert(bytes.to_vec());
    }
}

fn extract_auto_dictionary(analysis: &Analysis) -> Vec<Vec<u8>> {
    let mut cmd_words: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut other_tokens: BTreeSet<Vec<u8>> = BTreeSet::new();
    for s in &analysis.strings {
        let trimmed = s.text.trim();
        if (3..=16).contains(&trimmed.len())
            && trimmed.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            other_tokens.insert(trimmed.as_bytes().to_vec());
        }
        for tok in
            trimmed.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
        {
            push_dict_token(tok.as_bytes(), &mut cmd_words, &mut other_tokens);
        }
    }
    // Also scan mapped read-only/text sections for short NUL-delimited C strings (`.rodata` merged in `.text`).
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    for sec in &analysis.layout.sections {
        if sec.size == 0 || sec.writable || sec.size > 2 * 1024 * 1024 {
            continue;
        }
        let Some(bytes) = space.read_virtual(sec.address, sec.size as usize) else {
            continue;
        };
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0 {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (end - start) <= 14
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'_' | b'-' | b'.'))
                {
                    end += 1;
                }
                if end < bytes.len() && bytes[end] == 0 && (3..=14).contains(&(end - start)) {
                    push_dict_token(&bytes[start..end], &mut cmd_words, &mut other_tokens);
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(48);
    // Prioritize shortest command-like lowercase words first (`steer`, `motor`, `error`, ...)
    let mut sorted_cmds: Vec<Vec<u8>> = cmd_words.into_iter().collect();
    sorted_cmds.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    for tok in sorted_cmds {
        if out.len() >= 48 {
            break;
        }
        out.push(tok);
    }
    for tok in other_tokens {
        if out.len() >= 48 {
            break;
        }
        if !out.contains(&tok) {
            out.push(tok);
        }
    }
    for fallback in [b"help".as_slice(), b"status", b"AT\r\n", b"M105\r\n"] {
        if out.len() >= 48 {
            break;
        }
        if !out.iter().any(|x| x.as_slice() == fallback) {
            out.push(fallback.to_vec());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_fuzz_engine_c(
    fr: &FastRehostExportOptions,
    registers: &Registers,
    entry: u64,
    bb_pcs: &[u64],
    addresses: &BTreeSet<u64>,
    dict_tokens: &[Vec<u8>],
    mmio_models: Option<&zeus_core::mmio::MmioModelSet>,
    endian: Endian,
) -> String {
    let mut c = String::from(
        "#include \"hoz_machine.h\"\n#include <stdio.h>\n#include <time.h>\n\nstatic hoz_state state;\nstatic hoz_state warm_snap;\nstatic bool warm_snap_valid = false;\nstatic uint8_t virgin_edges[65536];\n",
    );
    writeln!(c, "#define HOZ_BB_COUNT {}u", bb_pcs.len()).ok();
    c.push_str("static const uint32_t hoz_bb_pcs[] = {\n");
    if bb_pcs.is_empty() {
        c.push_str("    0u\n");
    } else {
        for chunk in bb_pcs.chunks(8) {
            c.push_str("    ");
            for (i, &pc) in chunk.iter().enumerate() {
                if i > 0 {
                    c.push_str(", ");
                }
                write!(c, "0x{:X}u", pc as u32).ok();
            }
            c.push_str(",\n");
        }
    }
    c.push_str("};\n\n");

    let mut valid_irqs: Vec<(u32, u16)> = Vec::new();
    for (idx, &va) in fr.irq_vectors.iter().enumerate() {
        let vec = fr.irq_vector_nums.get(idx).copied().unwrap_or(16) as u16;
        if vec != 15 && addresses.contains(&va) {
            valid_irqs.push((va as u32, vec));
        }
    }
    let systick_handler = fr
        .systick_va
        .filter(|va| addresses.contains(va))
        .map_or(0u32, |va| va as u32);
    writeln!(c, "#define HOZ_IRQ_COUNT {}u", valid_irqs.len()).ok();
    writeln!(
        c,
        "#define HOZ_SYSTICK_HANDLER UINT32_C(0x{systick_handler:X})"
    )
    .ok();
    c.push_str("static const uint32_t hoz_irq_handlers[] = {\n");
    if valid_irqs.is_empty() {
        c.push_str("    0u\n");
    } else {
        for &(va, _) in &valid_irqs {
            writeln!(c, "    0x{va:X}u,").ok();
        }
    }
    c.push_str("};\nstatic const uint16_t hoz_irq_vecs[] = {\n");
    if valid_irqs.is_empty() {
        c.push_str("    0u\n");
    } else {
        for &(_, vec) in &valid_irqs {
            writeln!(c, "    {vec}u,").ok();
        }
    }
    c.push_str("};\n\n");

    // Seed corpus (up to 64 initial seeds, each <= 512 B)
    let mut seeds: Vec<Vec<u8>> = fr
        .seed_inputs
        .iter()
        .filter(|s| !s.is_empty())
        .take(24)
        .cloned()
        .collect();
    if fr.whole_firmware {
        // Add rich general bare-metal / serial / protocol / PWM seeds so unknown peripherals explore widely
        let mut ready_then_ascii = vec![0xFFu8; 64];
        ready_then_ascii.extend_from_slice(b"help\r\nstatus\r\ninfo\r\nM105\r\n");
        ready_then_ascii.extend((0..128u8).map(|i| i.wrapping_mul(29) ^ 0xA5));

        let word_align_stream = |status: u8, payload: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(payload.len().min(64) * 8);
            for &b in payload.iter().take(64) {
                out.extend_from_slice(&[status, 0x00, 0x00, 0x00, b, 0x00, 0x00, 0x00]);
            }
            out
        };

        // Synthesize up to 6 32-bit word-aligned CSV/newline ASCII seeds from discovered dictionary tokens
        let short_words: Vec<&[u8]> = dict_tokens
            .iter()
            .filter(|t| {
                (2..=12).contains(&t.len())
                    && t.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            })
            .map(Vec::as_slice)
            .collect();
        for (pair_idx, pair) in short_words.chunks(2).take(6).enumerate() {
            let mut msg = Vec::new();
            msg.extend_from_slice(pair[0]);
            msg.extend_from_slice(b",1700\n");
            if let Some(second) = pair.get(1) {
                msg.extend_from_slice(second);
                msg.extend_from_slice(b",-950\n");
            }
            if pair_idx >= 1 {
                if msg.len() + pair[0].len() + 7 <= 64 {
                    msg.extend_from_slice(pair[0]);
                    msg.extend_from_slice(b",0x400\n");
                }
                if msg.len() + pair[0].len() + 21 <= 64 {
                    msg.extend_from_slice(pair[0]);
                    msg.extend_from_slice(b"_0123456789abcdef,42\n");
                }
            }
            seeds.push(word_align_stream(0x21, &msg));
            if let Some(second) = pair.get(1) {
                let mut rev_msg = Vec::new();
                rev_msg.extend_from_slice(second);
                rev_msg.extend_from_slice(b",-950\n");
                rev_msg.extend_from_slice(pair[0]);
                rev_msg.extend_from_slice(b",1700\n");
                if pair_idx >= 1 && rev_msg.len() + second.len() + 7 <= 64 {
                    rev_msg.extend_from_slice(second);
                    rev_msg.extend_from_slice(b",0x400\n");
                }
                seeds.push(word_align_stream(0x21, &rev_msg));
            }
        }
        if let Some(mmio) = mmio_models {
            let mut consts_by_addr: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for e in &mmio.entries {
                if let Some(value) = exact_data_value_from_model(&e.model) {
                    let list = consts_by_addr.entry(e.mmio_addr).or_default();
                    if !list.contains(&value) {
                        list.push(value);
                    }
                }
            }
            for vals in consts_by_addr.into_values() {
                if vals.len() >= 2 {
                    let mut words = Vec::with_capacity(vals.len() * 4);
                    for &v in &vals {
                        let w = v as u32;
                        let bytes = if endian == Endian::Big {
                            w.to_be_bytes()
                        } else {
                            w.to_le_bytes()
                        };
                        words.extend_from_slice(&bytes);
                    }
                    seeds.push(words);
                    if vals.iter().all(|&v| v <= 0xFF) {
                        seeds.push(vals.iter().map(|&v| v as u8).collect());
                    }
                }
            }
        }

        // Word-aligned 8-bit serial binary framing packets (e.g. MSB-flagged commands / sysex-like envelopes)
        let frame_a: &[u8] = &[
            0xD0, 0x01, 0xD1, 0x01, 0xD2, 0x01, 0xD3, 0x01, 0xD4, 0x01, 0xF4, 0x02, 0x00, 0xF4,
            0x03, 0x01, 0xF4, 0x04, 0x02, 0xF4, 0x05, 0x03, 0xF4, 0x06, 0x04, 0x90, 0x7F, 0x01,
            0x91, 0x55, 0x00, 0xC0, 0x01, 0xC1, 0x01, 0xE0, 0x40, 0x04, 0xE1, 0x20, 0x02, 0xF9,
            0xF5, 0x03, 0x01,
        ];
        let frame_b: &[u8] = &[
            0xF0, 0x79, 0xF7, 0xF0, 0x69, 0xF7, 0xF0, 0x6B, 0xF7, 0xF0, 0x6D, 0x03, 0xF7, 0xF0,
            0x6F, 0x05, 0x40, 0x02, 0xF7, 0xF0, 0x70, 0x06, 0x10, 0x04, 0x20, 0x10, 0xF7, 0xF0,
            0x7A, 0x05, 0x00, 0xF7, 0xF0, 0x78, 0x00, 0x00, 0xF7, 0xF0, 0x76, 0x08, 0x00, 0x01,
            0x02, 0xF7, 0xF0, 0x71, 0x41, 0x00, 0xF7, 0xFF,
        ];
        let frame_c: &[u8] = &[
            0xF4, 0x08, 0x06, 0xF4, 0x09, 0x06, 0xF4, 0x0A, 0x0B, 0xF0, 0x78, 0x02, 0x00, 0xF7,
            0xF0, 0x76, 0x10, 0x08, 0x01, 0x00, 0x04, 0x00, 0xF7, 0xF0, 0x76, 0x10, 0x10, 0x02,
            0x00, 0xF7, 0xF0, 0x6A, 0x02, 0xF7, 0xF0, 0x75, 0xF7, 0xF0, 0x7E, 0x00, 0xF7,
        ];
        let mut pulse_words = Vec::with_capacity(256);
        for idx in 0..64u32 {
            let word = if (idx & 1) == 0 {
                0xFFFF_FFFFu32
            } else {
                0x0000_0000u32
            };
            pulse_words.extend_from_slice(&word.to_le_bytes());
        }
        seeds.extend([
            word_align_stream(0x21, b"ab,12\nabcdefghijklmnopqrstuvwxyz0123456789,987654321\n"),
            word_align_stream(0xA0, frame_a),
            word_align_stream(0xA0, frame_b),
            word_align_stream(0xA0, frame_c),
            word_align_stream(0x21, b"help\r\nstatus\r\n1500,1500\r\n900,1900\r\n"),
            ready_then_ascii,
            pulse_words,
            vec![0xFF; 256],
            vec![0x00; 128],
            (0..255u8).collect(),
            b"help\r\nstatus\r\ninfo\r\nstart\r\n".to_vec(),
            b"G0 X10 Y20\r\nM105\r\n$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n".to_vec(),
            vec![0xAA, 0x55, 0x01, 0x00, 0x08, 0x00, 0x10, 0x03, 0x22, 0xF1, 0x90, 0x00, 0xFF, 0x7F, 0x80, 0x00],
            vec![0x01, 0x03, 0x00, 0x00, 0x00, 0x0A, 0xC5, 0xCD, 0x01, 0x06, 0x00, 0x01, 0x12, 0x34, 0xD5, 0xB7],
            (0..=255u8).map(|i| if (i & 1) == 0 { 0xFF } else { i.wrapping_mul(17) ^ 0x5A }).collect(),
        ]);
    }
    if seeds.is_empty() {
        seeds.push(vec![0x00, 0x01, 0x02, 0x03]);
    }
    let seed_count = seeds.len().min(64);
    writeln!(c, "enum {{ HOZ_CORPUS_CAP = 512, HOZ_INPUT_MAX = 1024 }};").ok();
    writeln!(
        c,
        "static uint8_t corpus_data[HOZ_CORPUS_CAP][HOZ_INPUT_MAX];"
    )
    .ok();
    writeln!(c, "static unsigned corpus_len[HOZ_CORPUS_CAP];").ok();
    writeln!(c, "static unsigned corpus_count = 0u;").ok();
    let dict_count = dict_tokens.len().max(1);
    writeln!(c, "#define HOZ_DICT_COUNT {dict_count}u").ok();
    for (idx, tok) in dict_tokens.iter().enumerate() {
        write!(c, "static const uint8_t hoz_dict_{idx}[] = {{").ok();
        for (j, b) in tok.iter().enumerate() {
            if j > 0 {
                c.push_str(", ");
            }
            write!(c, "0x{b:02X}").ok();
        }
        writeln!(c, "}};").ok();
    }
    if dict_tokens.is_empty() {
        c.push_str("static const uint8_t hoz_dict_0[] = {0x68, 0x65, 0x6C, 0x70};\n");
    }
    c.push_str(
        "static const struct { const uint8_t *ptr; unsigned len; } hoz_dict[HOZ_DICT_COUNT] = {\n",
    );
    if dict_tokens.is_empty() {
        c.push_str("    { hoz_dict_0, 4u },\n");
    } else {
        for (idx, tok) in dict_tokens.iter().enumerate() {
            writeln!(c, "    {{ hoz_dict_{idx}, {}u }},", tok.len()).ok();
        }
    }
    c.push_str("};\n\n");
    c.push_str("static void init_corpus(void) {\n");
    for (idx, s) in seeds.into_iter().take(seed_count).enumerate() {
        let take = s.len().min(512);
        write!(c, "    static const uint8_t s_{idx}[{take}] = {{").ok();
        for (j, b) in s[..take].iter().enumerate() {
            if j > 0 {
                c.push_str(", ");
            }
            write!(c, "0x{b:02X}").ok();
        }
        writeln!(
            c,
            "}}; memcpy(corpus_data[{idx}], s_{idx}, {take}u); corpus_len[{idx}] = {take}u;"
        )
        .ok();
    }
    writeln!(c, "    corpus_count = {seed_count}u;\n}}\n").ok();

    let steps = fr.max_steps_per_iter.clamp(1_000, 200_000) as u32;
    let iters = fr.iterations.max(1);
    let irq_period = fr.irq_period_steps.max(50);
    let seed64 = if fr.seed == 0 {
        0x5EED_F00D_2026_0008u64
    } else {
        fr.seed
    };
    let proto_id = fr.protocol_id;
    let max_seconds = fr.max_seconds;
    let whole_fw = u8::from(fr.whole_firmware);
    let arg_buf_va = fr.arg_buf_va.unwrap_or(0) as u32;
    let set_ptr_stmt = if arg_buf_va != 0 {
        let preg = fr
            .ptr_reg
            .as_deref()
            .unwrap_or(if registers.arch == Architecture::Arm64 {
                "x0"
            } else {
                "r0"
            });
        registers
            .set_reg(preg, 8, &format!("0x{arg_buf_va:X}ULL"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let set_len_stmt = if arg_buf_va != 0 {
        let lreg = fr
            .len_reg
            .as_deref()
            .unwrap_or(if registers.arch == Architecture::Arm64 {
                "x1"
            } else {
                "r1"
            });
        registers
            .set_reg(lreg, 8, "(uint64_t)cur_len")
            .unwrap_or_default()
    } else {
        String::new()
    };

    writeln!(
        c,
        r#"
#define HOZ_PROTOCOL_ID {proto_id}u
#define HOZ_WHOLE_FIRMWARE {whole_fw}u
#define HOZ_ARG_BUF_VA UINT32_C(0x{arg_buf_va:X})
typedef struct {{
    uint8_t kind;
    uint32_t pc;
    uint32_t addr;
    unsigned iter;
    unsigned len;
    uint8_t data[512];
}} hoz_crash_rec;

static hoz_crash_rec crashes[32];
static unsigned unique_crashes = 0u;
static unsigned total_crashes = 0u;
static uint64_t rng_state = UINT64_C(0x{seed64:X});

static inline uint64_t next_u64(void) {{
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}}

static inline uint8_t bucket_u8(uint8_t v) {{
    if (v == 0u) return 0u;
    if (v == 1u) return 1u;
    if (v == 2u) return 2u;
    if (v == 3u) return 4u;
    if (v <= 7u) return 8u;
    if (v <= 15u) return 16u;
    if (v <= 31u) return 32u;
    if (v <= 127u) return 64u;
    return 128u;
}}

static unsigned repair_protocol_frame(uint8_t *out, unsigned len) {{
    if (len == 0u || HOZ_PROTOCOL_ID < 5u) return len;
    if (HOZ_PROTOCOL_ID == 5u) {{
        static const uint8_t mm[11] = {{ 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x4Eu, 0x56u, 0x57u, 0x5Cu, 0x5Du, 0x64u }};
        if (len < 12u) {{ memset(&out[len], 0, 12u - len); len = 12u; }}
        out[0] = ((next_u64() % 5u) == 0u) ? 0x2Eu : 0x7Eu;
        out[1] = 0x00u;
        out[2] = mm[next_u64() % 11u];
        if (len > 256u) len = 256u;
        const unsigned plen = len - 6u;
        out[4] = (uint8_t)(plen >> 8);
        out[5] = (uint8_t)(plen & 0xFFu);
    }} else if (HOZ_PROTOCOL_ID == 6u) {{
        static const uint8_t emm[10] = {{ 0x41u, 0x42u, 0x44u, 0x48u, 0x4Bu, 0x4Eu, 0x55u, 0x56u, 0x5Cu, 0x5Du }};
        if (len < 8u) {{ memset(&out[len], 0, 8u - len); len = 8u; }}
        out[0] = ((next_u64() % 5u) == 0u) ? 0x02u : 0x07u;
        out[1] = emm[next_u64() % 10u];
    }} else if (HOZ_PROTOCOL_ID == 7u) {{
        if (len < 6u) {{ memset(&out[len], 0, 6u - len); len = 6u; }}
        out[0] = (uint8_t)((out[0] & 0x87u) | ((next_u64() & 15u) << 3));
    }} else if (HOZ_PROTOCOL_ID == 8u) {{
        static const char *const meth[5] = {{ "INVITE", "REGISTER", "ACK", "BYE", "OPTIONS" }};
        const char *m = meth[next_u64() % 5u];
        const unsigned blen = 8u + (unsigned)(next_u64() % 48u);
        int n = snprintf((char *)out, 240u, "%s sip:1001@ims.local SIP/2.0\r\nContent-Length: %u\r\n\r\nv=0\r\ns=", m, blen);
        if (n > 0) {{
            unsigned u = (unsigned)n;
            while (u < 240u && (u - (unsigned)n + 6u) < blen) out[u++] = (uint8_t)('A' + (next_u64() % 26u));
            len = u;
        }}
    }} else if (HOZ_PROTOCOL_ID == 9u) {{
        static const uint8_t gmsgs[8] = {{ 1u, 2u, 16u, 32u, 33u, 34u, 170u, 255u }};
        if (len < 16u) {{ memset(&out[len], 0, 16u - len); len = 16u; }}
        out[0] = ((next_u64() & 3u) == 0u) ? 0x30u : 0x48u;
        out[1] = gmsgs[next_u64() % 8u];
        const unsigned blen = len - (out[0] == 0x30u ? 8u : 4u);
        out[2] = (uint8_t)(blen >> 8);
        out[3] = (uint8_t)(blen & 0xFFu);
    }} else if (HOZ_PROTOCOL_ID == 10u) {{
        static const uint32_t cmds[8] = {{ 257u, 258u, 272u, 274u, 275u, 300u, 316u, 318u }};
        if (len < 28u) {{ memset(&out[len], 0, 28u - len); len = 28u; }}
        len &= ~3u;
        if (len > 256u) len = 256u;
        out[0] = 1u; out[1] = (uint8_t)(len >> 16); out[2] = (uint8_t)(len >> 8); out[3] = (uint8_t)len;
        out[4] = (next_u64() & 1u) ? 0x80u : 0xC0u;
        const uint32_t cmd = cmds[next_u64() % 8u];
        out[5] = (uint8_t)(cmd >> 16); out[6] = (uint8_t)(cmd >> 8); out[7] = (uint8_t)cmd;
        const unsigned avp = len - 20u;
        out[25] = (uint8_t)(avp >> 16); out[26] = (uint8_t)(avp >> 8); out[27] = (uint8_t)avp;
    }} else if (HOZ_PROTOCOL_ID == 11u) {{
        static const uint8_t ops[6] = {{ 0x02u, 0x08u, 0x0Au, 0x10u, 0x12u, 0x52u }};
        if (len < 6u) len = 6u;
        out[0] = ops[next_u64() % 6u];
    }} else if (HOZ_PROTOCOL_ID == 12u) {{
        if (len < 12u) len = 12u;
        out[0] = (next_u64() & 1u) ? 0x41u : 0x61u;
        out[1] = 0x88u;
    }} else if (HOZ_PROTOCOL_ID == 13u) {{
        // MQTT v3.1.1 / v5.0 structure-aware mutator: varint Remaining Length + real CONNECT/PUBLISH/SUBSCRIBE framing
        static const uint8_t mtypes[7] = {{ 0x10u, 0x20u, 0x30u, 0x32u, 0x82u, 0xC0u, 0xE0u }};
        const uint8_t ptype = mtypes[next_u64() % 7u];
        unsigned rem = 0u;
        uint8_t body[224];
        if (ptype == 0x10u) {{
            // CONNECT: protoName("MQTT") + lvl=4 + flags + keepalive + clientId (+ optional will/user/pass)
            const uint8_t flags = (uint8_t)((next_u64() & 0xFEu));
            const unsigned clen = 2u + (unsigned)(next_u64() % 24u);
            unsigned pos = 0u;
            body[pos++] = 0x00u; body[pos++] = 0x04u;
            body[pos++] = 'M'; body[pos++] = 'Q'; body[pos++] = 'T'; body[pos++] = 'T';
            body[pos++] = (next_u64() & 7u) == 0u ? 5u : 4u;
            body[pos++] = flags;
            body[pos++] = 0x00u; body[pos++] = 0x3Cu;
            if (body[6] == 5u) body[pos++] = 0x00u; // v5 properties len
            body[pos++] = (uint8_t)(clen >> 8); body[pos++] = (uint8_t)(clen & 0xFFu);
            for (unsigned i = 0u; i < clen; ++i) body[pos++] = (uint8_t)('a' + (next_u64() % 26u));
            if ((flags & 0x80u) != 0u && pos + 8u < 200u) {{
                const unsigned ulen = 3u + (unsigned)(next_u64() % 8u);
                body[pos++] = 0u; body[pos++] = (uint8_t)ulen;
                for (unsigned i = 0u; i < ulen; ++i) body[pos++] = (uint8_t)('u');
            }}
            rem = pos;
        }} else if ((ptype & 0xF0u) == 0x30u) {{
            // PUBLISH: topic len + topic + optional pktId + payload (up to 160B -> tests 2B varint Remaining Length!)
            const unsigned tlen = 2u + (unsigned)(next_u64() % 20u);
            const unsigned plen = 4u + (unsigned)(next_u64() % 160u);
            unsigned pos = 0u;
            body[pos++] = (uint8_t)(tlen >> 8); body[pos++] = (uint8_t)(tlen & 0xFFu);
            for (unsigned i = 0u; i < tlen; ++i) body[pos++] = (i == 3u) ? '/' : (uint8_t)('a' + (next_u64() % 26u));
            if ((ptype & 0x06u) != 0u) {{ body[pos++] = 0x00u; body[pos++] = (uint8_t)(1u + (next_u64() & 0x3Fu)); }}
            for (unsigned i = 0u; i < plen && pos < 220u; ++i) body[pos++] = (uint8_t)(0x41u + (next_u64() % 26u));
            rem = pos;
        }} else if (ptype == 0x82u) {{
            // SUBSCRIBE: pktId(2B) + topicFilter + qos
            const unsigned flen = 3u + (unsigned)(next_u64() % 20u);
            unsigned pos = 0u;
            body[pos++] = 0x00u; body[pos++] = 0x0Au;
            body[pos++] = 0x00u; body[pos++] = (uint8_t)flen;
            for (unsigned i = 0u; i < flen; ++i) body[pos++] = (i + 1u == flen) ? '#' : (uint8_t)('t');
            body[pos++] = (uint8_t)(next_u64() % 3u);
            rem = pos;
        }} else if (ptype == 0x20u) {{
            body[0] = (uint8_t)(next_u64() & 1u);
            body[1] = (uint8_t)(next_u64() % 6u);
            rem = 2u;
        }} else {{
            rem = 0u;
        }}
        unsigned hpos = 0u;
        out[hpos++] = ptype;
        unsigned x = rem;
        do {{
            uint8_t enc = (uint8_t)(x & 0x7Fu);
            x >>= 7;
            if (x > 0u) enc |= 0x80u;
            out[hpos++] = enc;
        }} while (x > 0u && hpos < 5u);
        if (hpos + rem <= 240u) {{
            if (rem > 0u) memcpy(&out[hpos], body, rem);
            len = hpos + rem;
        }}
    }} else if (HOZ_PROTOCOL_ID == 14u) {{
        // CoAP RFC 7252 structure-aware mutator: repair header & explore chained/extended options while preserving byte mutations
        if (len < 4u) len = 4u;
        const unsigned mode = (unsigned)(next_u64() & 3u);
        if (mode == 0u) {{
            // Preserve mutated options/payload; repair CoAP version=1 & bound TKL
            const unsigned tkl = (len >= 12u && (next_u64() & 7u) != 0u) ? (unsigned)(out[0] & 7u) : (unsigned)(out[0] & 0x0Fu);
            out[0] = (uint8_t)(0x40u | (out[0] & 0x30u) | tkl);
            if ((next_u64() & 1u) != 0u && len > 4u + tkl && out[4u + tkl] == 0xFFu) {{
                // Occasionally flip 0xFF back into an extended option header
                out[4u + tkl] = (uint8_t)(((next_u64() % 15u) << 4) | (next_u64() % 5u));
            }}
        }} else {{
            const unsigned tkl = (unsigned)((next_u64() & 7u) == 7u ? (8u + (next_u64() & 7u)) : (next_u64() & 7u));
            unsigned pos = 0u;
            out[pos++] = (uint8_t)(0x40u | ((next_u64() & 3u) << 4) | tkl);
            static const uint8_t codes[10] = {{ 0x01u, 0x02u, 0x03u, 0x04u, 0x41u, 0x44u, 0x45u, 0x80u, 0x84u, 0xA0u }};
            out[pos++] = ((next_u64() & 7u) == 0u) ? (uint8_t)next_u64() : codes[next_u64() % 10u];
            out[pos++] = (uint8_t)(next_u64() & 0xFFu);
            out[pos++] = (uint8_t)(next_u64() & 0xFFu);
            const unsigned tok_bytes = (tkl <= 12u) ? tkl : (tkl == 13u ? 14u : (tkl == 14u ? 20u : 4u));
            if (tkl == 13u) out[pos++] = (uint8_t)(tok_bytes - 13u);
            else if (tkl == 14u) {{ out[pos++] = 0u; out[pos++] = (uint8_t)(tok_bytes - 269u); }}
            for (unsigned i = 0u; i < tok_bytes && pos < 120u; ++i) out[pos++] = (uint8_t)(0x10u + i);
            const unsigned nopts = 1u + (unsigned)(next_u64() & 3u);
            for (unsigned oi = 0u; oi < nopts && pos + 20u < 210u; ++oi) {{
                const unsigned dmode = (unsigned)(next_u64() % 10u);
                const unsigned delta_nib = (dmode < 7u) ? (1u + (unsigned)(next_u64() % 12u)) : (dmode == 7u ? 0u : (unsigned)(13u + (dmode & 1u)));
                const unsigned lmode = (unsigned)(next_u64() % 10u);
                const unsigned len_nib = (lmode < 7u) ? (unsigned)(next_u64() % 12u) : (lmode == 7u ? 13u : 14u);
                out[pos++] = (uint8_t)((delta_nib << 4) | len_nib);
                unsigned opt_len = len_nib;
                if (delta_nib == 13u) out[pos++] = (uint8_t)(next_u64() & 0x3Fu);
                else if (delta_nib == 14u) {{ out[pos++] = (uint8_t)(next_u64() & 0x07u); out[pos++] = (uint8_t)(next_u64() & 0xFFu); }}
                if (len_nib == 13u) {{ const unsigned ex = (unsigned)(next_u64() % 16u); out[pos++] = (uint8_t)ex; opt_len = 13u + ex; }}
                else if (len_nib == 14u) {{ out[pos++] = 0u; out[pos++] = 4u; opt_len = 20u; }}
                for (unsigned i = 0u; i < opt_len && pos < 220u; ++i) out[pos++] = (uint8_t)('a' + (next_u64() % 26u));
            }}
            if ((next_u64() & 1u) != 0u && pos + 8u < 220u) {{
                out[pos++] = 0xFFu;
                const unsigned plen = 1u + (unsigned)(next_u64() % 24u);
                for (unsigned i = 0u; i < plen && pos < HOZ_INPUT_MAX; ++i) out[pos++] = (uint8_t)('0' + (next_u64() % 10u));
            }}
            len = pos;
        }}
    }}
    return len;
}}

static unsigned mutate_case(const uint8_t *base, unsigned base_len, uint8_t *out) {{
    unsigned len = base_len > HOZ_INPUT_MAX ? HOZ_INPUT_MAX : base_len;
    if (len == 0u) {{ out[0] = 0u; len = 1u; }}
    else memcpy(out, base, len);
    const unsigned ops = 1u + (unsigned)(next_u64() & 7u);
    for (unsigned k = 0u; k < ops; ++k) {{
        const unsigned kind = (unsigned)(next_u64() % ((HOZ_WHOLE_FIRMWARE != 0u) ? 7u : 5u));
        const unsigned pos = (unsigned)(next_u64() % len);
        if (kind == 0u) {{
            out[pos] ^= (uint8_t)(1u << (next_u64() & 7u));
        }} else if (kind == 1u) {{
            out[pos] = (uint8_t)next_u64();
        }} else if (kind == 2u && pos + 4u <= len) {{
            static const uint32_t interesting[6] = {{ 0u, 1u, 0xFFu, 0xFFFFu, 0x7FFFFFFFu, 0xFFFFFFFFu }};
            const uint32_t iv = interesting[next_u64() % 6u];
            memcpy(&out[pos], &iv, 4u);
        }} else if (kind == 3u && len + 20u <= HOZ_INPUT_MAX) {{
            const unsigned add = 4u + (unsigned)(next_u64() & 15u);
            if (len + add <= HOZ_INPUT_MAX) {{
                for (unsigned j = 0u; j < add; ++j) out[len + j] = (uint8_t)next_u64();
                len += add;
            }}
        }} else if (kind == 4u && len > 16u) {{
            len -= 1u + (unsigned)(next_u64() % (len / 2u));
        }} else if (kind == 5u) {{
            const unsigned di = (unsigned)(next_u64() % HOZ_DICT_COUNT);
            const unsigned dlen = hoz_dict[di].len;
            const uint8_t sep = (next_u64() & 1u) ? (uint8_t)',' : (uint8_t)'\n';
            if ((next_u64() & 1u) == 0u) {{
                if (pos + dlen + 2u <= HOZ_INPUT_MAX) {{
                    memcpy(&out[pos], hoz_dict[di].ptr, dlen);
                    out[pos + dlen] = sep;
                    if (pos + dlen + 1u > len) len = pos + dlen + 1u;
                }}
            }} else {{
                const unsigned ap = pos & ~3u;
                const unsigned need = (dlen + 1u) * 8u;
                if (ap + need <= HOZ_INPUT_MAX) {{
                    for (unsigned di2 = 0u; di2 <= dlen; ++di2) {{
                        const uint8_t ch = (di2 < dlen) ? hoz_dict[di].ptr[di2] : sep;
                        const unsigned base_off = ap + di2 * 8u;
                        out[base_off] = 0xA1u; out[base_off + 1u] = 0u; out[base_off + 2u] = 0u; out[base_off + 3u] = 0u;
                        out[base_off + 4u] = ch; out[base_off + 5u] = 0u; out[base_off + 6u] = 0u; out[base_off + 7u] = 0u;
                    }}
                    if (ap + need > len) len = ap + need;
                }}
            }}
        }} else if (corpus_count > 1u) {{
            const unsigned d = (unsigned)(next_u64() % corpus_count);
            const unsigned dlen = corpus_len[d];
            if (dlen > 0u) {{
                const unsigned copy_len = dlen < (HOZ_INPUT_MAX - pos) ? dlen : (HOZ_INPUT_MAX - pos);
                memcpy(&out[pos], corpus_data[d], copy_len);
                if (pos + copy_len > len) len = pos + copy_len;
            }}
        }}
    }}
    if (HOZ_PROTOCOL_ID >= 5u) {{
        len = repair_protocol_frame(out, len);
    }}
    return len;
}}

static void record_crash(unsigned iter, const uint8_t *buf, unsigned len) {{
    if (state.fault_kind == 0u) return;
    ++total_crashes;
    for (unsigned i = 0u; i < unique_crashes; ++i) {{
        if (crashes[i].kind == state.fault_kind && crashes[i].pc == state.fault_pc) return;
    }}
    if (unique_crashes < 32u) {{
        hoz_crash_rec *r = &crashes[unique_crashes++];
        r->kind = state.fault_kind;
        r->pc = state.fault_pc;
        r->addr = state.fault_addr;
        r->iter = iter;
        r->len = len > 512u ? 512u : len;
        memcpy(r->data, buf, r->len);
    }}
}}

int main(void) {{
    init_corpus();
    memset(virgin_edges, 0, sizeof(virgin_edges));
    hoz_reset(&state, {steps}u);
    state.fuzz_mode = true;
    state.irq_enabled = (HOZ_IRQ_COUNT > 0u) || (HOZ_SYSTICK_HANDLER != 0u);
    state.irq_period = {irq_period}u;
    state.max_irqs = 2048u;
    state.irq_count = HOZ_IRQ_COUNT;
    state.irq_handlers = HOZ_IRQ_COUNT > 0u ? hoz_irq_handlers : NULL;
    state.irq_vec_nums = HOZ_IRQ_COUNT > 0u ? hoz_irq_vecs : NULL;
    state.systick_handler = HOZ_SYSTICK_HANDLER;

    struct timespec t0, t1;
    timespec_get(&t0, TIME_UTC);

    uint8_t cur_buf[HOZ_INPUT_MAX];
    unsigned new_cov_inputs = 0u;
    uint32_t warm_entry = 0u;
    if ({iters}u >= 100u && HOZ_WHOLE_FIRMWARE != 0u) {{
        const uint32_t boot_steps = ({steps}u * 12u < 150000u) ? 150000u : ({steps}u * 12u > 400000u ? 400000u : {steps}u * 12u);
        hoz_fast_reset(&state, boot_steps);
        state.fuzz_mode = true;
        state.boot_probe = true;
        state.warm_ready = false;
        state.boot_top_len = 0u;
        state.boot_trap_mark = state.trap_count;
        state.irq_enabled = (HOZ_IRQ_COUNT > 0u) || (HOZ_SYSTICK_HANDLER != 0u);
        state.irq_period = 2000u;
        state.next_irq_step = state.irq_period;
        state.max_irqs = 2048u;
        state.irq_count = HOZ_IRQ_COUNT;
        state.irq_handlers = HOZ_IRQ_COUNT > 0u ? hoz_irq_handlers : NULL;
        state.irq_vec_nums = HOZ_IRQ_COUNT > 0u ? hoz_irq_vecs : NULL;
        state.systick_handler = HOZ_SYSTICK_HANDLER;
        hoz_attach_synthesized_mmio(&state, corpus_data[0], corpus_len[0]);
        (void)hoz_run(&state, 0x{entry:X}u);
        if (state.warm_ready && state.warm_entry != 0u) {{
            state.failed = false;
            state.budget_exhausted = false;
            state.boot_probe = false;
            state.fail_reason = 0u;
            state.fault_kind = 0u;
            warm_snap = state;
            warm_snap_valid = true;
            warm_entry = state.warm_entry;
            memset(warm_snap.sram_dirty, 0, sizeof(warm_snap.sram_dirty));
            hoz_snapshot_mmio_models(&state);
        }}
    }}
    const unsigned hoz_irq_n = HOZ_IRQ_COUNT;
    unsigned warm_enabled_cnt = 0u;
    if (warm_snap_valid && hoz_irq_n > 0u) {{
        for (unsigned probe = 0u; probe < hoz_irq_n && warm_enabled_cnt < 64u; ++probe) {{
            const uint16_t vec = hoz_irq_vecs[probe];
            if (vec >= 16u && vec < 272u &&
                (warm_snap.nvic_iser[(vec - 16u) >> 5] & (UINT32_C(1) << ((vec - 16u) & 31u))) != 0u) {{
                ++warm_enabled_cnt;
            }}
        }}
    }}
    const unsigned warm_replay_mult = (warm_snap_valid && warm_enabled_cnt > 1u && warm_enabled_cnt <= 6u) ? warm_enabled_cnt : 1u;
    const unsigned cold_iters = ({iters}u >= 100u && warm_snap_valid) ? (({seed_count}u > 16u) ? {seed_count}u : 16u) : {iters}u;

    for (unsigned iter = 0u; iter < {iters}u; ++iter) {{
        if ({max_seconds}u > 0u && (iter & 255u) == 255u) {{
            struct timespec tnow;
            timespec_get(&tnow, TIME_UTC);
            if ((double)(tnow.tv_sec - t0.tv_sec) + (double)(tnow.tv_nsec - t0.tv_nsec) / 1e9
                > (double){max_seconds}u)
                break;
        }}
        unsigned cur_len = 0u;
        bool replay_seed = false;
        unsigned irq_pass = 0u;
        const bool cold_boot = (iter < cold_iters) || !warm_snap_valid;
        const bool pulse_probe = warm_snap_valid && iter >= cold_iters + {seed_count}u * warm_replay_mult &&
                                 (iter - (cold_iters + {seed_count}u * warm_replay_mult)) < 2u;
        const unsigned pulse_idx = pulse_probe ? (iter - (cold_iters + {seed_count}u * warm_replay_mult)) : 0u;
        if (iter < corpus_count && iter < cold_iters) {{
            cur_len = corpus_len[iter];
            memcpy(cur_buf, corpus_data[iter], cur_len);
        }} else if (warm_snap_valid && iter >= cold_iters && (iter - cold_iters) < {seed_count}u * warm_replay_mult) {{
            const unsigned rel = iter - cold_iters;
            const unsigned si = rel % {seed_count}u;
            irq_pass = rel / {seed_count}u;
            replay_seed = true;
            cur_len = corpus_len[si];
            memcpy(cur_buf, corpus_data[si], cur_len);
        }} else if (pulse_probe) {{
            static const uint8_t serial_probe[16] = {{
                0x21u, 0u, 0u, 0u, (uint8_t)'1', 0u, 0u, 0u,
                0x21u, 0u, 0u, 0u, 0x0Au, 0u, 0u, 0u
            }};
            cur_len = 16u;
            memcpy(cur_buf, serial_probe, cur_len);
        }} else {{
            const unsigned pick = (unsigned)(next_u64() % corpus_count);
            cur_len = mutate_case(corpus_data[pick], corpus_len[pick], cur_buf);
        }}
        memset(state.cov_map, 0, sizeof(state.cov_map));
        (void)replay_seed;
        (void)irq_pass;
        if (cold_boot) {{
            hoz_fast_reset(&state, {steps}u);
            state.fuzz_mode = true;
            state.mmio_toggle_period = 0u;
            state.irq_enabled = (HOZ_IRQ_COUNT > 0u) || (HOZ_SYSTICK_HANDLER != 0u);
            state.irq_period = {irq_period}u + (cur_len > 0u ? (unsigned)cur_buf[0] : 0u);
            state.next_irq_step = state.irq_period;
            state.max_irqs = 2048u;
            state.irq_count = HOZ_IRQ_COUNT;
            state.irq_handlers = HOZ_IRQ_COUNT > 0u ? hoz_irq_handlers : NULL;
            state.irq_vec_nums = HOZ_IRQ_COUNT > 0u ? hoz_irq_vecs : NULL;
            state.systick_handler = HOZ_SYSTICK_HANDLER;
            hoz_attach_synthesized_mmio(&state, cur_buf, cur_len);
            if (HOZ_ARG_BUF_VA != 0u) {{
                hoz_state *const s = &state;
                const unsigned seed_n = cur_len > 512u ? 512u : cur_len;
                for (unsigned bi = 0u; bi < seed_n; ++bi) {{
                    hoz_seed_byte(s, (uint32_t)(HOZ_ARG_BUF_VA + bi), cur_buf[bi]);
                }}
                {set_ptr_stmt}
                {set_len_stmt}
            }}
            (void)hoz_run(&state, 0x{entry:X}u);
        }} else {{
            if (state.dirty_overflow) {{
                memset(state.memory, 0, sizeof(state.memory));
            }} else {{
                for (unsigned di = 0u; di < state.dirty_count; ++di) {{
                    state.memory[state.dirty_slots[di]].used = false;
                }}
            }}
            state.memory_used = 0u;
            state.dirty_count = 0u;
            state.dirty_overflow = false;
            if (iter == cold_iters) {{
                memcpy(state.sram, warm_snap.sram, sizeof(state.sram));
                state.sram_initialized = true;
                memset(state.sram_dirty, 0, sizeof(state.sram_dirty));
            }} else {{
                for (unsigned w = 0u; w < 4u; ++w) {{
                    const uint64_t mask = state.sram_dirty[w];
                    if (mask == 0ULL) continue;
                    for (unsigned bit = 0u; bit < 64u; ++bit) {{
                        if ((mask & (UINT64_C(1) << bit)) == 0ULL) continue;
                        const unsigned page = w * 64u + bit;
                        const uint32_t off = page << HOZ_SRAM_PAGE_SHIFT;
                        memcpy(&state.sram[off], &warm_snap.sram[off], 1u << HOZ_SRAM_PAGE_SHIFT);
                    }}
                    state.sram_dirty[w] = 0ULL;
                }}
            }}
            memcpy(state.registers, warm_snap.registers, sizeof(state.registers));
            memcpy(state.nvic_iser, warm_snap.nvic_iser, sizeof(state.nvic_iser));
            memcpy(state.hw_clk_written, warm_snap.hw_clk_written, sizeof(state.hw_clk_written));
            state.steps_left = {steps}u;
            state.steps_executed = 0u;
            state.depth = 0u;
            state.boot_probe = false;
            state.failed = false;
            state.budget_exhausted = false;
            state.fail_reason = 0u;
            state.fault_kind = 0u;
            state.prev_bb = 0u;
            state.fuzz_mode = true;
            state.irq_enabled = (HOZ_IRQ_COUNT > 0u) || (HOZ_SYSTICK_HANDLER != 0u);
            state.irqs_fired = 0u;
            state.irq_period = 600u + (cur_len > 0u ? (unsigned)cur_buf[0] : 0u);
            state.next_irq_step = state.irq_period;
            state.max_irqs = 2048u;
            state.irq_count = HOZ_IRQ_COUNT;
            state.irq_handlers = HOZ_IRQ_COUNT > 0u ? hoz_irq_handlers : NULL;
            state.irq_vec_nums = HOZ_IRQ_COUNT > 0u ? hoz_irq_vecs : NULL;
            state.systick_handler = HOZ_SYSTICK_HANDLER;
            state.mmio_toggle_period = 0u;
            state.mmio_fallback_ctr = 0u;
            hoz_restore_warm_mmio(&state, cur_buf, cur_len);
            if (state.irq_count > 0u && (replay_seed || pulse_probe || (iter & 7u) != 0u)) {{
                unsigned enabled_idxs[64];
                unsigned enabled_cnt = 0u;
                for (unsigned probe = 0u; probe < state.irq_count && enabled_cnt < 64u; ++probe) {{
                    const uint16_t vec = hoz_irq_vecs[probe];
                    if (vec >= 16u && vec < 272u &&
                        (state.nvic_iser[(vec - 16u) >> 5] & (UINT32_C(1) << ((vec - 16u) & 31u))) != 0u) {{
                        enabled_idxs[enabled_cnt++] = probe;
                    }}
                }}
                if (enabled_cnt > 0u) {{
                    unsigned nirqs = pulse_probe ? 2u : ((cur_len >= 16u) ? (cur_len / 8u) : 4u);
                    if (nirqs > 64u) nirqs = 64u;
                    const bool single_irq = pulse_probe ? (enabled_cnt > 1u) : (replay_seed ? (warm_replay_mult > 1u) : ((enabled_cnt > 1u) && ((iter & 3u) != 0u)));
                    const unsigned fixed_pos = pulse_probe ? 0u : (replay_seed ? (irq_pass % enabled_cnt) : ((iter >> 2) % enabled_cnt));
                    for (unsigned q = 0u; q < nirqs && !state.failed && !state.budget_exhausted; ++q) {{
                        const unsigned sel_pos = single_irq ? fixed_pos : (q % enabled_cnt);
                        hoz_call_irq(&state, hoz_irq_handlers[enabled_idxs[sel_pos]]);
                    }}
                }}
            }}
            if (pulse_probe) {{
                state.mmio_toggle_period = (pulse_idx == 0u) ? 4800u : 8000u;
                state.mmio_fallback_ctr = 0u;
                state.steps_left = 200000u;
                for (unsigned mi = 0u; mi < state.mmio_model_count; ++mi) {{
                    if (!state.mmio_models[mi].has_written && state.mmio_models[mi].kind == HOZ_MMIO_MASK_SATISFY) {{
                        state.mmio_models[mi].read_count = 0ULL;
                    }}
                }}
            }}
            for (unsigned r = 0u; r < 2u && !state.failed && !state.budget_exhausted && state.steps_left > 1000u; ++r) {{
                (void)hoz_run(&state, warm_entry);
                if (r == 0u && !state.failed && !state.budget_exhausted && state.steps_left > 1000u) {{
                    if (HOZ_SYSTICK_HANDLER != 0u && (state.hw_clk_written[9] & 3u) == 3u) {{
                        const uint32_t saved_left = state.steps_left;
                        const uint32_t saved_exec = state.steps_executed;
                        for (unsigned t = 0u; t < 20u && !state.failed; ++t) {{
                            state.steps_left = 2000u;
                            hoz_call_irq(&state, HOZ_SYSTICK_HANDLER);
                        }}
                        state.steps_left = saved_left > 1u ? saved_left - 1u : 1u;
                        state.steps_executed = saved_exec + 1u;
                        state.budget_exhausted = false;
                    }}
                    hoz_on_wfi(&state);
                }}
            }}
        }}

        if (state.failed && !state.budget_exhausted && state.fault_kind != 0u) {{
            record_crash(iter, cur_buf, cur_len);
        }}

        bool added_cov = false;
        for (unsigned e = 0u; e < 65536u; ++e) {{
            const uint8_t c = state.cov_map[e];
            if (c != 0u) {{
                const uint8_t b = bucket_u8(c);
                if ((virgin_edges[e] & b) != b) {{
                    virgin_edges[e] |= b;
                    added_cov = true;
                }}
            }}
        }}
        if (added_cov && iter >= corpus_count && corpus_count < HOZ_CORPUS_CAP) {{
            memcpy(corpus_data[corpus_count], cur_buf, cur_len);
            corpus_len[corpus_count] = cur_len;
            ++corpus_count;
            ++new_cov_inputs;
        }}
    }}

    timespec_get(&t1, TIME_UTC);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (secs <= 1e-6) secs = 1e-6;
    const unsigned long elapsed_ms = (unsigned long)(secs * 1000.0 + 0.5);
    const double rate = (double){iters}u / secs;

    unsigned unique_edges = 0u;
    for (unsigned e = 0u; e < 65536u; ++e) {{
        if (virgin_edges[e] != 0u) ++unique_edges;
    }}
    unsigned covered_bbs = 0u;
    for (unsigned i = 0u; i < HOZ_BB_COUNT; ++i) {{
        if ((state.bb_seen[i >> 6] & (UINT64_C(1) << (i & 63u))) != 0ULL) ++covered_bbs;
    }}

    printf("FAST_FUZZ_SUMMARY {iters}u %lu %.1f %u %u %u %u %u %u\n",
           elapsed_ms ? elapsed_ms : 1ul, rate, corpus_count, new_cov_inputs,
           unique_edges, covered_bbs, total_crashes, unique_crashes);
    printf("COVERED_BBS");
    for (unsigned i = 0u; i < HOZ_BB_COUNT; ++i) {{
        if ((state.bb_seen[i >> 6] & (UINT64_C(1) << (i & 63u))) != 0ULL) {{
            printf(" %x", hoz_bb_pcs[i]);
        }}
    }}
    printf("\n");
    for (unsigned i = 0u; i < unique_crashes; ++i) {{
        printf("CRASH %u %x %x %u ", (unsigned)crashes[i].kind, crashes[i].pc, crashes[i].addr, crashes[i].iter);
        for (unsigned j = 0u; j < crashes[i].len; ++j) printf("%02x", crashes[i].data[j]);
        printf("\n");
    }}
    return 0;
}}
"#,
    )
    .ok();
    c
}

fn emit_subsystem_header(infos: &[ExportedFunctionInfo], entry: u64) -> String {
    let mut h = String::from(
        "#ifndef HOZ_SUBSYSTEM_H\n#define HOZ_SUBSYSTEM_H\n\n#include \"hoz_machine.h\"\n\n",
    );
    writeln!(h, "#define HOZ_SUBSYSTEM_ENTRY UINT32_C(0x{entry:X})\n").ok();
    for info in infos {
        writeln!(
            h,
            "/* {} (0x{:X}, {} insns) */",
            sanitize_comment(&info.original_name),
            info.address,
            info.instruction_count
        )
        .ok();
    }
    h.push_str("\nuint64_t hoz_subsystem_exec(hoz_state *s, uint32_t entry, const uint8_t *fuzz_buf, unsigned fuzz_len, uint32_t max_steps);\n\n#endif\n");
    h
}

fn emit_subsystem_c() -> String {
    String::from(
        r#"#include "subsystem.h"

uint64_t hoz_subsystem_exec(hoz_state *s, uint32_t entry, const uint8_t *fuzz_buf, unsigned fuzz_len, uint32_t max_steps) {
    hoz_fast_reset(s, max_steps);
    hoz_attach_synthesized_mmio(s, fuzz_buf, fuzz_len);
    return hoz_run(s, entry);
}
"#,
    )
}

fn emit_reproducer_c(entry: u64, payload: &[u8]) -> String {
    let mut c = String::from(
        "#include \"subsystem.h\"\n#include <stdio.h>\n\nstatic hoz_state state;\nstatic const uint8_t repro_payload[] = {\n    ",
    );
    for (i, b) in payload.iter().enumerate() {
        if i > 0 {
            c.push_str(if i % 16 == 0 { ",\n    " } else { ", " });
        }
        write!(c, "0x{b:02X}").ok();
    }
    if payload.is_empty() {
        c.push_str("0x00");
    }
    writeln!(
        c,
        "\n}};\n\nint main(void) {{\n    const uint64_t ret = hoz_subsystem_exec(&state, 0x{entry:X}u, repro_payload, {}u, {STEP_BUDGET}u);\n    printf(\"repro ret=0x%llx failed=%d\\n\", (unsigned long long)ret, state.failed ? 1 : 0);\n    return state.failed ? 1 : 0;\n}}",
        payload.len()
    )
    .ok();
    c
}

fn range_macro(name: &str, ranges: &[(u64, u64)]) -> String {
    if ranges.is_empty() {
        return format!("#define {name}(a) (false)\n");
    }
    let terms: Vec<String> = ranges
        .iter()
        .map(|&(s, e)| {
            let s32 = s as u32;
            let e32 = e.min(u64::from(u32::MAX)) as u32;
            if s32 == 0 {
                format!("((a) <= UINT32_C(0x{e32:X}))")
            } else {
                format!("(((a) >= UINT32_C(0x{s32:X})) && ((a) <= UINT32_C(0x{e32:X})))")
            }
        })
        .collect();
    format!("#define {name}(a) ({})\n", terms.join(" || "))
}

pub(super) fn export(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    out_dir: &Path,
    options: &ExportCOptions,
) -> Result<ExportCReport, String> {
    let arch = analysis.layout.architecture;
    let (discovered, mut registers) = collect_function_addresses(analysis, options)?;
    let addresses: BTreeSet<_> = discovered.keys().copied().collect();
    let entry = options
        .function_filter
        .as_ref()
        .and_then(|f| f.first().copied())
        .map(|va| normalize_target(arch, va))
        .filter(|va| addresses.contains(va))
        .or_else(|| analysis.layout.entry.filter(|va| addresses.contains(va)))
        .unwrap_or_else(|| *addresses.iter().next().expect("non-empty addresses"));
    std::fs::create_dir_all(out_dir).map_err(|e| format!("Create {}: {e}", out_dir.display()))?;

    let use_fast_rehost = options.fast_rehost.is_some();
    let multi_tu = discovered.len() > 48;
    let use_block_steps = multi_tu || options.fast_compile || use_fast_rehost;
    let chunk_limit = if multi_tu { 8usize } else { usize::MAX };
    const MAX_CHUNK_BYTES: u64 = 128 * 1024;

    let mut funcs_writer = BufWriter::new(
        std::fs::File::create(out_dir.join("funcs.c"))
            .map_err(|e| format!("Write funcs.c: {e}"))?,
    );
    funcs_writer
        .write_all(b"#include \"funcs.h\"\n\n")
        .map_err(|e| format!("Write funcs.c: {e}"))?;

    let mut infos: Vec<ExportedFunctionInfo> = Vec::with_capacity(discovered.len());
    let mut chunk_files: Vec<String> = Vec::new();
    let mut chunk_idx = 0usize;
    let mut in_chunk = 0usize;
    let mut chunk_writer: Option<BufWriter<std::fs::File>> = None;
    let mut bb_pcs: Vec<u64> = Vec::new();

    let image_memory = matches!(
        arch,
        Architecture::Arm | Architecture::Thumb | Architecture::Rl78
    )
    .then(|| AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout));

    for (&va, &mode) in &discovered {
        let f = lift_single_bare_function(analysis, va, mode, image_memory.as_ref(), false)?;
        let to_chunk = multi_tu && va != entry;
        if to_chunk && chunk_writer.is_none() {
            let cname = format!("funcs_{chunk_idx}.c");
            let mut w = BufWriter::new(
                std::fs::File::create(out_dir.join(&cname))
                    .map_err(|e| format!("Write {cname}: {e}"))?,
            );
            w.write_all(b"#include \"funcs.h\"\n\n")
                .map_err(|e| format!("Write {cname}: {e}"))?;
            chunk_writer = Some(w);
            chunk_files.push(cname);
        }
        let target_writer: &mut dyn std::io::Write = if to_chunk {
            chunk_writer.as_mut().expect("chunk writer")
        } else {
            &mut funcs_writer
        };
        if let Some(types) = types.filter(|types| !types.data_object_types.is_empty())
            && let Ok(code) =
                crate::ssa_decompile::decompile_ssa(analysis, f.prep.address, Some(types))
            && code.hir.parameters.iter().any(|parameter| {
                crate::native_types::object_parameter_type(parameter, types).is_some()
            })
        {
            writeln!(
                target_writer,
                "/* Target {} */",
                sanitize_comment(code.signature.trim_end_matches(" {"))
            )
            .map_err(|e| format!("Write funcs: {e}"))?;
        }
        let info = emit_bare_function(
            analysis,
            &addresses,
            &f,
            &mut registers,
            &options.mmio_symbols,
            use_block_steps,
            use_fast_rehost.then_some(&mut bb_pcs),
            target_writer,
        )?;
        infos.push(info);
        drop(f);
        if to_chunk {
            in_chunk += 1;
            let chunk_bytes = chunk_writer
                .as_mut()
                .and_then(|w| std::io::Seek::stream_position(w).ok())
                .unwrap_or(0);
            if in_chunk >= chunk_limit || chunk_bytes >= MAX_CHUNK_BYTES {
                if let Some(mut w) = chunk_writer.take() {
                    w.flush().map_err(|e| format!("Flush chunk: {e}"))?;
                }
                chunk_idx += 1;
                in_chunk = 0;
            }
        }
    }
    if let Some(mut w) = chunk_writer.take() {
        w.flush().map_err(|e| format!("Flush chunk: {e}"))?;
    }

    let mut funcs_h =
        String::from("#ifndef HOZ_FUNCS_H\n#define HOZ_FUNCS_H\n#include \"hoz_machine.h\"\n\n");
    for info in &infos {
        writeln!(funcs_h, "uint64_t {}(hoz_state *s);", info.c_name).ok();
    }
    funcs_h.push_str("\n#endif\n");

    funcs_writer
        .write_all(b"uint64_t hoz_run(hoz_state *s, uint32_t va) {\n    if (s->failed || s->budget_exhausted || s->depth >= HOZ_MAX_DEPTH) {\n        if (!s->budget_exhausted) { s->failed = true; if (s->fail_reason == 0u) s->fail_reason = 1u; }\n        return 0;\n    }\n    ++s->depth;\n    if (s->boot_probe && !s->warm_ready && s->depth <= 3u) {\n        bool take = false;\n        if (s->trap_count > s->boot_trap_mark && s->steps_executed >= 500u) {\n            take = true;\n        } else if (s->steps_executed >= 4000u) {\n            bool found = false;\n            for (unsigned k = 0u; k < s->boot_top_len; ++k) {\n                if (s->boot_top_vas[k] == va) {\n                    found = true;\n                    if (++s->boot_top_counts[k] >= 2u) take = true;\n                    break;\n                }\n            }\n            if (!found && s->boot_top_len < 32u) {\n                s->boot_top_vas[s->boot_top_len] = va;\n                s->boot_top_counts[s->boot_top_len] = 1u;\n                ++s->boot_top_len;\n            }\n        }\n        if (take) {\n            s->warm_ready = true;\n            s->warm_entry = va;\n            s->failed = true;\n            --s->depth;\n            return 0;\n        }\n    }\n    uint64_t result = 0;\n    switch (va) {\n")
        .map_err(|e| format!("Write hoz_run: {e}"))?;
    for info in &infos {
        writeln!(
            funcs_writer,
            "    case 0x{:X}u: result = {}(s); break;",
            info.address, info.c_name
        )
        .map_err(|e| format!("Write hoz_run: {e}"))?;
    }
    funcs_writer
        .write_all(b"    default: if (!s->fuzz_mode) { s->failed = true; s->fail_reason = 3u; } break;\n    }\n    --s->depth;\n    return result;\n}\n")
        .map_err(|e| format!("Write hoz_run: {e}"))?;
    funcs_writer
        .flush()
        .map_err(|e| format!("Flush funcs.c: {e}"))?;
    drop(funcs_writer);

    let entry_function = Some(format!("hoz_fn_{entry:X}"));
    let harness_total = options.differential_vectors.len();
    let bench_iters = options.native_fuzz_iters.filter(|&n| n > 0);
    let dict_tokens = if options.fast_rehost.is_some() {
        extract_auto_dictionary(analysis)
    } else {
        Vec::new()
    };
    let (main_name, main_c) = if let Some(fr) = &options.fast_rehost {
        if let Some(p) = fr.ptr_reg.as_deref() {
            registers.ensure_reg(p);
        }
        if let Some(l) = fr.len_reg.as_deref() {
            registers.ensure_reg(l);
        }
        if fr.arg_buf_va.is_some() {
            registers.ensure_reg(if arch == Architecture::Arm64 {
                "x0"
            } else {
                "r0"
            });
            registers.ensure_reg(if arch == Architecture::Arm64 {
                "x1"
            } else {
                "r1"
            });
            registers.ensure_reg(stack_register(arch));
        }
        (
            "fuzz_engine.c",
            emit_fuzz_engine_c(
                fr,
                &registers,
                entry,
                &bb_pcs,
                &addresses,
                &dict_tokens,
                options.mmio_models.as_ref(),
                analysis.layout.endian,
            ),
        )
    } else if harness_total == 0 && bench_iters.is_none() {
        (
            "main.c",
            format!(
                "#include \"hoz_machine.h\"\n#include <stdio.h>\nstatic hoz_state state;\n{}\nint main(int argc, char **argv) {{\n    if (argc > 1 && strcmp(argv[1], \"--diff-stream\") == 0) return hoz_run_diff_stream();\n    hoz_reset(&state, {STEP_BUDGET}u);\n    hoz_attach_synthesized_mmio(&state, NULL, 0u);\n    (void)hoz_run(&state, 0x{entry:X}u);\n    return state.failed ? 1 : 0;\n}}\n",
                emit_diff_stream_helper()
            ),
        )
    } else {
        (
            "harness.c",
            emit_harness(
                &registers,
                &addresses,
                &options.differential_vectors,
                entry,
                bench_iters,
            )?,
        )
    };
    let target = options
        .binary_name
        .as_deref()
        .map(sanitize_c_ident)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rebuilt".into());
    if target.eq_ignore_ascii_case("Makefile") || target == "all" {
        return Err(format!(
            "Executable target '{target}' is reserved by the Makefile."
        ));
    }
    let subsystem_enabled = options.subsystem_mode || options.mmio_models.is_some();
    let extra_c = if subsystem_enabled {
        " subsystem.c"
    } else {
        ""
    };
    let chunks_list = if chunk_files.is_empty() {
        String::new()
    } else {
        format!(" {}", chunk_files.join(" "))
    };
    let opt_flag = if options.fast_rehost.is_some() {
        if discovered.len() > 1024 {
            "-O0"
        } else {
            "-O1"
        }
    } else if options.fast_compile || discovered.len() > 128 {
        "-O0"
    } else if multi_tu {
        "-O1"
    } else {
        "-O2"
    };
    let makefile = format!(
        "CC ?= cc\nCFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wno-type-limits {opt_flag}\nLDFLAGS ?= -lm\nTARGET = {target}\nSRCS = {main_name} funcs.c{chunks_list} hoz_memory.c mmio_shim.c{extra_c}\n\nall: $(TARGET)\n\n$(TARGET): $(SRCS) hoz_runtime.h hoz_machine.h funcs.h\n\t$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)\n"
    );
    let mut reset = initial_registers(analysis);
    if let Some(fr) = &options.fast_rehost
        && fr.initial_sp != 0
    {
        reset.insert(stack_register(arch).to_owned(), fr.initial_sp);
        if matches!(arch, Architecture::Arm | Architecture::Thumb) {
            reset.insert("lr".to_owned(), 0xFFFF_FFFE);
        }
    }
    for reg in reset.keys() {
        registers.ensure_reg(reg);
    }
    let runtime = generate_runtime_h(analysis.layout.endian == Endian::Little);
    let use_flat_sram = u8::from(matches!(arch, Architecture::Arm | Architecture::Thumb));
    let (mmio_macro, flash_macro, ram_macro) = if let Some(fr) = &options.fast_rehost {
        let mut mmio_r = fr.mmio_ranges.clone();
        if mmio_r.is_empty() {
            mmio_r.extend([(0x4000_0000, 0x5FFF_FFFF), (0xE000_0000, 0xE00F_FFFF)]);
        }
        let mut ram_r = fr.ram_ranges.clone();
        if ram_r.is_empty() {
            ram_r.push((0x2000_0000, 0x3FFF_FFFF));
        }
        // Include bit-band SRAM alias and stack window in RAM macro so valid stack/bit-band writes never false-fault
        ram_r.push((0x2200_0000, 0x23FF_FFFF));
        if fr.stack_max > fr.stack_min {
            ram_r.push((fr.stack_min, fr.stack_max));
        }
        let flash_r = if fr.flash_ranges.is_empty() {
            vec![(0x0000_0000, 0x0FFF_FFFF)]
        } else {
            fr.flash_ranges.clone()
        };
        (
            range_macro("HOZ_IS_MMIO_ADDR", &mmio_r),
            range_macro("HOZ_IS_FLASH_ADDR", &flash_r),
            range_macro("HOZ_IS_RAM_ADDR", &ram_r),
        )
    } else {
        (
            "#define HOZ_IS_MMIO_ADDR(a) (false)\n".to_owned(),
            "#define HOZ_IS_FLASH_ADDR(a) (false)\n".to_owned(),
            "#define HOZ_IS_RAM_ADDR(a) (true)\n".to_owned(),
        )
    };
    let sram_base = analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.writable && (0x2000_0000..0x4000_0000).contains(&s.address))
        .map(|s| s.address & !0xFFFF)
        .min()
        .unwrap_or(0x2000_0000);
    let machine = format!(
        "#define HOZ_REGISTER_COUNT {}\n#define HOZ_USE_FLAT_SRAM {use_flat_sram}u\n#define HOZ_SRAM_BASE 0x{sram_base:08X}u\n{mmio_macro}{flash_macro}{ram_macro}{}",
        registers.slots.len(),
        include_str!("bare_machine.h")
    );
    let mmio_shim = emit_mmio_shim_c(options.mmio_models.as_ref(), &registers);
    let globals_bytes = memory::write_snapshot(analysis, out_dir, &registers, &reset)?;
    let mut files = vec!["hoz_memory.c".into(), "funcs.c".into()];
    files.extend(chunk_files.iter().cloned());
    for (name, bytes) in [
        ("hoz_runtime.h", runtime),
        ("hoz_machine.h", machine),
        ("funcs.h", funcs_h),
        ("mmio_shim.c", mmio_shim),
        (main_name, main_c),
        ("Makefile", makefile),
    ] {
        std::fs::write(out_dir.join(name), bytes).map_err(|e| format!("Write {name}: {e}"))?;
        files.push(name.to_owned());
    }
    if subsystem_enabled {
        let sub_h = emit_subsystem_header(&infos, entry);
        let sub_c = emit_subsystem_c();
        let bare_h = String::from("#include \"hoz_machine.h\"\n");
        for (name, bytes) in [
            ("subsystem.h", sub_h),
            ("subsystem.c", sub_c),
            ("bare_machine.h", bare_h),
        ] {
            std::fs::write(out_dir.join(name), bytes).map_err(|e| format!("Write {name}: {e}"))?;
            files.push(name.to_owned());
        }
        for (id, payload) in &options.reproducer_inputs {
            let safe = sanitize_c_ident(id);
            let rname = format!("repro_{safe}.c");
            std::fs::write(out_dir.join(&rname), emit_reproducer_c(entry, payload))
                .map_err(|e| format!("Write {rname}: {e}"))?;
            files.push(rname);
        }
    }

    let closure_count = infos.len();
    let mmio_models_embedded = options.mmio_models.as_ref().map(|m| m.entries.len());
    let mut report = ExportCReport {
        output_dir: out_dir.display().to_string(),
        architecture: arch.label().into(),
        format: analysis.layout.format.into(),
        endian: if analysis.layout.endian == Endian::Little {
            "little"
        } else {
            "big"
        }
        .into(),
        idiomatic_clean_count: infos
            .iter()
            .filter(|f| f.status == "idiomatic_clean")
            .count(),
        runtime_assisted_count: infos
            .iter()
            .filter(|f| f.status == "runtime_assisted")
            .count(),
        files,
        functions: infos,
        strings_recovered: analysis.strings.len(),
        globals_bytes,
        relocations_applied: 0,
        unresolved_imports: Vec::new(),
        requested_functions: Vec::new(),
        entry_function,
        compile_checked: options.verify_compile,
        compile_ok: None,
        compile_stderr: None,
        harness_vectors_total: (harness_total > 0).then_some(harness_total),
        harness_vectors_passed: None,
        differential_ok: None,
        harness_output: None,
        native_execs_per_sec: None,
        subsystem_closure_count: Some(closure_count),
        mmio_models_embedded,
        register_slots: registers.slots.clone(),
    };

    if options.verify_compile {
        if multi_tu || use_fast_rehost {
            // Compile each <= 12-function chunk into `.o` sequentially to cap `cc` Peak RSS < 120 MiB
            let mut objs: Vec<String> = Vec::new();
            let mut compile_errs = String::new();
            let mut all_ok = true;
            let mut tu_sources: Vec<String> = vec![
                main_name.to_owned(),
                "funcs.c".to_owned(),
                "hoz_memory.c".to_owned(),
                "mmio_shim.c".to_owned(),
            ];
            tu_sources.extend(chunk_files.iter().cloned());
            if subsystem_enabled {
                tu_sources.push("subsystem.c".to_owned());
            }
            let cc = std::env::var("CC")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cc".into());
            for src in &tu_sources {
                let obj = format!("{src}.o");
                let tu_opt =
                    if src == "fuzz_engine.c" || src == "mmio_shim.c" || src == "hoz_memory.c" {
                        "-O2"
                    } else {
                        opt_flag
                    };
                match Command::new(&cc)
                    .args([
                        "-std=c11",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-type-limits",
                        tu_opt,
                        "-c",
                        src,
                        "-o",
                        &obj,
                    ])
                    .current_dir(out_dir)
                    .output()
                {
                    Ok(out) => {
                        if !out.status.success() {
                            all_ok = false;
                        }
                        if !out.stderr.is_empty() {
                            compile_errs.push_str(&String::from_utf8_lossy(&out.stderr));
                        }
                        objs.push(obj);
                    }
                    Err(error) => {
                        all_ok = false;
                        compile_errs.push_str(&format!("Failed to invoke cc on {src}: {error}\n"));
                    }
                }
            }
            if all_ok {
                let mut link_args = objs.clone();
                link_args.extend(["-o".to_owned(), target.clone(), "-lm".to_owned()]);
                match Command::new(&cc)
                    .args(&link_args)
                    .current_dir(out_dir)
                    .output()
                {
                    Ok(out) => {
                        report.compile_ok = Some(out.status.success());
                        if !out.stderr.is_empty() {
                            compile_errs.push_str(&String::from_utf8_lossy(&out.stderr));
                        }
                    }
                    Err(error) => {
                        report.compile_ok = Some(false);
                        compile_errs.push_str(&format!("Failed to link {target}: {error}\n"));
                    }
                }
            } else {
                report.compile_ok = Some(false);
            }
            if !compile_errs.is_empty() {
                report.compile_stderr = Some(compile_errs);
            }
        } else {
            let mut cc_args = vec![
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-type-limits",
                "-O2",
                main_name,
                "funcs.c",
                "hoz_memory.c",
                "mmio_shim.c",
            ];
            if subsystem_enabled {
                cc_args.push("subsystem.c");
            }
            cc_args.extend(["-o", &target, "-lm"]);
            let compiled = Command::new("cc")
                .args(&cc_args)
                .current_dir(out_dir)
                .output();
            match compiled {
                Ok(output) => {
                    report.compile_ok = Some(output.status.success());
                    if !output.stderr.is_empty() {
                        report.compile_stderr =
                            Some(String::from_utf8_lossy(&output.stderr).into_owned());
                    }
                }
                Err(error) => {
                    report.compile_ok = Some(false);
                    report.compile_stderr = Some(format!("Failed to invoke cc: {error}"));
                }
            }
        }
        if (harness_total > 0 || bench_iters.is_some()) && report.compile_ok == Some(true) {
            if harness_total > 0 {
                report.differential_ok = Some(false);
            }
            report.files.push(target.clone());
            let abs_out_dir = if out_dir.is_absolute() {
                out_dir.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(out_dir))
                    .unwrap_or_else(|_| out_dir.to_path_buf())
            };
            let harness_exe = if cfg!(windows) && abs_out_dir.join(format!("{target}.exe")).exists()
            {
                abs_out_dir.join(format!("{target}.exe"))
            } else {
                abs_out_dir.join(&target)
            };
            match Command::new(&harness_exe).current_dir(out_dir).output() {
                Ok(run) => {
                    let output = String::from_utf8_lossy(&run.stdout);
                    if harness_total > 0 {
                        let passed = output
                            .lines()
                            .filter(|line| line.starts_with("vector ") && line.ends_with(" PASS"))
                            .count();
                        report.harness_vectors_passed = Some(passed);
                        report.differential_ok =
                            Some(run.status.success() && passed == harness_total);
                    }
                    for line in output.lines() {
                        if let Some(rest) = line.strip_prefix("native_bench ") {
                            let parts: Vec<&str> = rest.split_whitespace().collect();
                            if parts.len() >= 3
                                && let Ok(rate) = parts[2].parse::<f64>()
                            {
                                report.native_execs_per_sec = Some(rate);
                            }
                        }
                    }
                    report.harness_output = Some(output.into_owned());
                }
                Err(error) => {
                    report.harness_output = Some(format!("Failed to execute harness: {error}"))
                }
            }
        }
    }
    report.files.push("manifest.json".into());
    std::fs::write(out_dir.join("manifest.json"), format_report_json(&report))
        .map_err(|e| format!("Write manifest.json: {e}"))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::RawOptions;

    #[test]
    fn bare_metal_fuzz_engine_emits_mqtt_varint_and_coap_mutators() {
        let registers = Registers::from_extra_names(Architecture::Thumb, BTreeSet::new());
        let fr_mqtt = FastRehostExportOptions {
            protocol_id: 13,
            ..Default::default()
        };
        let c_mqtt = emit_fuzz_engine_c(
            &fr_mqtt,
            &registers,
            0x0800_0000,
            &[0x0800_0000],
            &BTreeSet::from([0x0800_0000]),
            &[],
            None,
            Endian::Little,
        );
        assert!(c_mqtt.contains("HOZ_PROTOCOL_ID 13u"));
        assert!(c_mqtt.contains("HOZ_PROTOCOL_ID == 13u"));
        assert!(c_mqtt.contains("body[pos++] = 'M'"));

        let fr_coap = FastRehostExportOptions {
            protocol_id: 14,
            ..Default::default()
        };
        let c_coap = emit_fuzz_engine_c(
            &fr_coap,
            &registers,
            0x0800_0000,
            &[0x0800_0000],
            &BTreeSet::from([0x0800_0000]),
            &[],
            None,
            Endian::Little,
        );
        assert!(c_coap.contains("HOZ_PROTOCOL_ID 14u"));
        assert!(c_coap.contains("HOZ_PROTOCOL_ID == 14u"));
    }

    #[test]
    fn bare_metal_memory_helper_emits_unmapped_read_fault_kind_3() {
        let code: Vec<u8> = vec![0x00, 0x23, 0x1A, 0x68, 0x70, 0x47];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analysis");
        let registers = Registers::from_extra_names(Architecture::Thumb, BTreeSet::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("hoz_bm_mem_test_{}_{}", std::process::id(), 0x3u32));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("create tempdir");
        memory::write_snapshot(&analysis, &tmp_dir, &registers, &BTreeMap::new())
            .expect("write_snapshot");
        let mem_c = std::fs::read_to_string(tmp_dir.join("hoz_memory.c")).expect("hoz_memory.c");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(mem_c.contains("s->fault_kind = 3u;"));
        assert!(mem_c.contains("!HOZ_IS_FLASH_ADDR(address)"));
    }
}
