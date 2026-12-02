//! Multi-stage SSA + Structured Control-Flow Decompiler built atop `zeus-ir` and `zeus-types`.

use crate::aggregates::{constant_offset, resolve_member, scaled_operand};
use crate::apple_runtime::{self, SwiftAsyncLink};
use crate::call_graph::{self, CallGraphCoverage};
use crate::dispatch::VirtualCall;
use crate::exceptions;
use crate::fingerprints::{self, MatchedPrototype};
use crate::hir::{
    Comparison, Event, EventKind, ExprId, ExpressionKind, HirExpression, HirFunction,
    Instruction as HirInstruction, Jump, ParameterOrder, Predicate, Region, ReturnEvidence,
    StatementKind, cleanup_control_flow,
};
use crate::native_abi::{
    self, CallBindings, VarargKind, format_arg_index_for_import, parse_format_specifiers,
};
use crate::native_types::{self, FunctionTypes};
use crate::return_flow;
use crate::switches;
use crate::value_flow::{self, ValueFlow};
use crate::{LineKind, Pseudocode, identifier};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use zeus_analysis::analysis::{Analysis, ExceptionMechanism, ExceptionSite, Graph};
use zeus_formats::binary::pe_shared_runtime_frame;
use zeus_ir::{
    DomTree, MemorySsa, MiddleIr, Op, Space, VarNode, ZirFunction, ZirInsn, eliminate_phis,
    lift_blocks_with_frame_transfers, optimize, to_ssa,
};
use zeus_types::{
    CallingConvention, FunctionSignature, TypeFact, TypeKind, TypeLibrary, compute_layout,
    default_convention, floating_registers, param_registers,
};

type SsaKey = (Space, u64, u32);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalVarOverride {
    pub name: Option<String>,
    pub c_type: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalVarInfo {
    pub key: String,
    pub display_name: String,
    pub c_type: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecompileOptions {
    pub fold_arc: bool,
    pub display: crate::tokens::DisplayOverrides,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            fold_arc: true,
            display: crate::tokens::DisplayOverrides::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SsaDecompileResult {
    pub signature: String,
    pub pseudocode: Pseudocode,
    pub zir_instructions_before: usize,
    pub zir_instructions_after: usize,
    pub ssa_folded: usize,
    pub ssa_eliminated: usize,
    pub memory: MemorySsa,
    pub value_flow: Option<ValueFlow>,
    pub virtual_calls: Vec<VirtualCall>,
    pub call_graph: CallGraphCoverage,
    pub matched_prototype: Option<MatchedPrototype>,
    pub exception_sites: Option<Vec<ExceptionSite>>,
    pub hir: HirFunction,
    pub local_vars: Vec<LocalVarInfo>,
    pub deobf_report: Option<zeus_ir::deobf::DeobfReport>,
    pub arc_folded_calls: usize,
    pub resolved_witness_calls: usize,
    pub swift_async_links: Vec<SwiftAsyncLink>,
    pub zir_lines: Vec<(u64, String)>,
    pub ssa_lines: Vec<(u64, String)>,
    pub hir_lines: Vec<(u64, String)>,
}

const MAX_STAGE_IL_LINES: usize = 4096;

fn format_zir_stage_lines(func: &ZirFunction) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for block in &func.blocks {
        if out.len() >= MAX_STAGE_IL_LINES {
            break;
        }
        out.push((
            block.start_address,
            format!(
                "bb_{} @ 0x{:X}:  // preds={:?} succs={:?}",
                block.id, block.start_address, block.predecessors, block.successors
            ),
        ));
        for insn in &block.insns {
            if out.len() >= MAX_STAGE_IL_LINES {
                out.push((block.start_address, "  /* ... truncated ... */".into()));
                return out;
            }
            let out_part = insn
                .output
                .as_ref()
                .map_or_else(String::new, |v| format!("{v} = "));
            let inputs = insn
                .inputs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let note = insn
                .note
                .as_deref()
                .map_or_else(String::new, |n| format!("  // {n}"));
            out.push((
                insn.address,
                format!("  {out_part}{:?}({inputs}){note}", insn.op),
            ));
        }
    }
    out
}

fn format_hir_stage_lines(hir: &HirFunction) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for (stmt_id, parent_id, alt) in hir.walk() {
        if out.len() >= MAX_STAGE_IL_LINES {
            out.push((hir.address, "  /* ... truncated ... */".into()));
            break;
        }
        let stmt = &hir.statements[stmt_id];
        let indent = "  ".repeat(stmt.indent);
        let parent_tag = parent_id.map_or_else(String::new, |p| {
            format!(" ^{p}{}", if alt { ":else" } else { "" })
        });
        let summary = match &stmt.kind {
            StatementKind::Declaration { c_type, name, .. } => {
                format!("decl {c_type} {name}")
            }
            StatementKind::Instruction { instruction } => {
                let res = instruction
                    .result
                    .map_or_else(String::new, |id| format!("expr#{id} = "));
                let ops = instruction
                    .operands
                    .iter()
                    .map(|id| format!("expr#{id}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{res}{:?}({ops})  // {}", instruction.op, instruction.text)
            }
            StatementKind::Label { block } => format!("label bb_{}", block + 1),
            StatementKind::Jump { jump } => format!("jump {jump:?}"),
            StatementKind::ConditionalJump { test, jump } => {
                format!("br (expr#{}: {}) -> {jump:?}", test.expression, test.text)
            }
            StatementKind::Region {
                header,
                end_address,
                ..
            } => {
                let tag = match header {
                    Region::If { test } => format!("if (expr#{}: {})", test.expression, test.text),
                    Region::While { test } => {
                        format!("while (expr#{}: {})", test.expression, test.text)
                    }
                    Region::For { init, test, step } => {
                        format!(
                            "for ({init}; expr#{}: {}; {step})",
                            test.expression, test.text
                        )
                    }
                    Region::DoWhile => "do-while".into(),
                    Region::Switch { selector, text, .. } => {
                        format!("switch (expr#{selector}: {text})")
                    }
                    Region::Case {
                        values, is_default, ..
                    } => {
                        format!("case {:?} default={is_default}", values)
                    }
                    other => format!("{other:?}"),
                };
                format!("region {tag} .. 0x{end_address:X}")
            }
            other => format!("{other:?}"),
        };
        out.push((
            stmt.address,
            format!("{indent}[s#{stmt_id}{parent_tag}] {summary}"),
        ));
    }
    out
}

#[derive(Clone)]
struct NaturalLoop {
    header: usize,
    body: BTreeSet<usize>,
    exit: Option<usize>,
}

struct GuardChain {
    early: usize,
    continued: usize,
    consumed: Vec<usize>,
    test: Predicate,
    inverse: Predicate,
}

struct ExceptionPaths {
    normal: Vec<usize>,
    handlers: Vec<ExceptionHandlerPath>,
    continuation: Option<usize>,
}

struct ExceptionHandlerPath {
    blocks: Vec<usize>,
    normal_through: usize,
}

/// Decompile a recognized function through ZIR -> SSA -> optimization -> expression folding -> structured C.
pub fn decompile_ssa(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
) -> Result<SsaDecompileResult, String> {
    decompile_ssa_with_overrides(analysis, address, types, None)
}

/// Decompile a recognized function with optional per-function local variable renames & C type overrides.
pub fn decompile_ssa_with_overrides(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
) -> Result<SsaDecompileResult, String> {
    decompile_ssa_with_deobf(analysis, address, types, local_overrides, None)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerifiedDeobfOverrides {
    pub transforms: Vec<zeus_ir::deobf::ZirTransform>,
}

/// Decompile a recognized function with optional overrides and M14 adversarial deobfuscation passes.
pub fn decompile_ssa_with_deobf(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
) -> Result<SsaDecompileResult, String> {
    decompile_ssa_with_pipeline(analysis, address, types, local_overrides, deobf, None)
}

/// Decompile a recognized function with optional overrides, M14 deobfuscation passes, and M16.5 verified IR transforms.
pub fn decompile_ssa_with_pipeline(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
    verified: Option<&VerifiedDeobfOverrides>,
) -> Result<SsaDecompileResult, String> {
    decompile_ssa_with_options(
        analysis,
        address,
        types,
        local_overrides,
        deobf,
        verified,
        DecompileOptions::default(),
    )
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedSsaFunction {
    pub address: u64,
    pub name: String,
    pub zir: ZirFunction,
    pub switches: BTreeMap<u64, switches::Switch>,
    pub param_regs: Vec<String>,
    pub float_param_regs: Vec<String>,
    pub frame_alloc_bytes: u64,
    pub vararg_hints: BTreeMap<u64, Vec<VarargKind>>,
    pub has_sret_x8: bool,
}

struct PreparedSsaPipeline<'a> {
    function: &'a zeus_analysis::analysis::Function,
    graph: Graph,
    raw_blocks: Vec<(u64, &'a [zeus_arch::decode::Instruction], Vec<usize>)>,
    zir: ZirFunction,
    memory: MemorySsa,
    stats: zeus_ir::OptStats,
    before: usize,
    after: usize,
    zir_lines: Vec<(u64, String)>,
    ssa_lines: Vec<(u64, String)>,
    deobf_report: Option<zeus_ir::deobf::DeobfReport>,
    switches: BTreeMap<u64, switches::Switch>,
    decision_switches: BTreeMap<usize, switches::DecisionTreeSwitch>,
    inferred_types: FunctionTypes,
    calls: call_graph::CallGraph<'a>,
    known_signature: Option<&'a FunctionSignature>,
    parameter_order: ParameterOrder,
    unresolved_call_orders: BTreeSet<u64>,
    return_evidence: ReturnEvidence,
    no_scalar_range: bool,
    value_flow: Option<ValueFlow>,
    catch_scopes: Vec<exceptions::CatchScope<'a>>,
    protected_calls: BTreeMap<u64, exceptions::CatchEdge>,
    native_block_count: usize,
    dom: DomTree,
    ptr_bytes: u64,
    conv: CallingConvention,
    abi_regs: &'static [&'static str],
    matches: BTreeMap<u64, (String, &'a zeus_types::FingerprintedPrototype)>,
    frame_alloc_bytes: u64,
    vararg_hints: BTreeMap<u64, Vec<VarargKind>>,
}

fn normalize_import_name_for_vararg(raw: &str) -> &str {
    let s = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    let s = s.strip_prefix('_').unwrap_or(s);
    s.split('$').next().unwrap_or(s)
}

fn collect_vararg_format_hints(
    analysis: &Analysis,
    lifted: &ZirFunction,
    conv: CallingConvention,
    abi_regs: &[&str],
) -> BTreeMap<u64, Vec<VarargKind>> {
    let mut hints = BTreeMap::new();
    if lifted.blocks.is_empty() || abi_regs.is_empty() {
        return hints;
    }
    let canon_reg = |name: &str| -> String {
        match lifted.architecture {
            zeus_core::arch::Architecture::Arm64 => zeus_ir::arm64::canonical_register(name),
            zeus_core::arch::Architecture::X86_64 => match name {
                "eax" | "ax" | "al" => "rax".into(),
                "ebx" | "bx" | "bl" => "rbx".into(),
                "ecx" | "cx" | "cl" => "rcx".into(),
                "edx" | "dx" | "dl" => "rdx".into(),
                "esi" | "si" | "sil" => "rsi".into(),
                "edi" | "di" | "dil" => "rdi".into(),
                "ebp" | "bp" | "bpl" => "rbp".into(),
                "esp" | "sp" | "spl" => "rsp".into(),
                "r8d" | "r8w" | "r8b" => "r8".into(),
                "r9d" | "r9w" | "r9b" => "r9".into(),
                other => other.to_owned(),
            },
            _ => name.to_owned(),
        }
    };
    let _ = conv;
    let canon_abi: Vec<String> = abi_regs.iter().map(|r| canon_reg(r)).collect();

    let mut visited = vec![false; lifted.blocks.len()];
    let mut order = Vec::with_capacity(lifted.blocks.len());
    let mut dfs = vec![lifted.entry];
    while let Some(bid) = dfs.pop() {
        if bid >= lifted.blocks.len() || visited[bid] {
            continue;
        }
        visited[bid] = true;
        order.push(bid);
        for &succ in lifted.blocks[bid].successors.iter().rev() {
            if !visited.get(succ).copied().unwrap_or(true) {
                dfs.push(succ);
            }
        }
    }

    let mut out_vals: Vec<BTreeMap<String, Vec<u64>>> = vec![BTreeMap::new(); lifted.blocks.len()];
    for &bid in &order {
        let block = &lifted.blocks[bid];
        let mut reg_vals = if block.predecessors.len() == 1 {
            out_vals
                .get(block.predecessors[0])
                .cloned()
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        for insn in &block.insns {
            match insn.op {
                Op::Call => {
                    if let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
                        && let Some(name) = analysis.display_name(target.offset)
                        && let Some((fmt_idx, is_scanf)) =
                            format_arg_index_for_import(normalize_import_name_for_vararg(name))
                        && let Some(fmt_reg) = canon_abi.get(fmt_idx)
                        && let Some(vas) = reg_vals.get(fmt_reg)
                        && !vas.is_empty()
                    {
                        let mut agreed: Option<Vec<VarargKind>> = None;
                        let mut valid = true;
                        for &va in vas {
                            let s = analysis
                                .string_at(va)
                                .map(str::to_owned)
                                .or_else(|| lookup_short_rodata_cstring(analysis, va));
                            let Some(fmt_str) = s else {
                                valid = false;
                                break;
                            };
                            let specs = parse_format_specifiers(&fmt_str, is_scanf);
                            match &agreed {
                                None => agreed = Some(specs),
                                Some(prev) if prev == &specs => {}
                                Some(_) => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                        if valid && let Some(specs) = agreed {
                            hints.insert(insn.address, specs);
                        }
                    }
                    reg_vals.clear();
                }
                Op::CallInd => {
                    reg_vals.clear();
                }
                _ => {
                    if let Some(out) = &insn.output
                        && out.space == Space::Register
                        && let Some(out_name) = out.name.as_deref()
                    {
                        let key = canon_reg(out_name);
                        let resolved: Option<Vec<u64>> = match (insn.op, insn.inputs.as_slice()) {
                            (Op::Copy, [src]) if src.space == Space::Constant => {
                                Some(vec![src.offset])
                            }
                            (Op::Copy, [src]) if src.space == Space::Register => src
                                .name
                                .as_deref()
                                .and_then(|n| reg_vals.get(&canon_reg(n)).cloned()),
                            (Op::Add, [lhs, rhs])
                                if lhs.space == Space::Register && rhs.space == Space::Constant =>
                            {
                                lhs.name.as_deref().and_then(|n| {
                                    reg_vals.get(&canon_reg(n)).map(|vals| {
                                        vals.iter().map(|v| v.wrapping_add(rhs.offset)).collect()
                                    })
                                })
                            }
                            (Op::Sub, [lhs, rhs])
                                if lhs.space == Space::Register && rhs.space == Space::Constant =>
                            {
                                lhs.name.as_deref().and_then(|n| {
                                    reg_vals.get(&canon_reg(n)).map(|vals| {
                                        vals.iter().map(|v| v.wrapping_sub(rhs.offset)).collect()
                                    })
                                })
                            }
                            (Op::Select, [_, a, b]) => {
                                let eval_side = |v: &VarNode| -> Option<Vec<u64>> {
                                    if v.space == Space::Constant {
                                        Some(vec![v.offset])
                                    } else if v.space == Space::Register {
                                        v.name
                                            .as_deref()
                                            .and_then(|n| reg_vals.get(&canon_reg(n)).cloned())
                                    } else {
                                        None
                                    }
                                };
                                match (eval_side(a), eval_side(b)) {
                                    (Some(mut va), Some(vb)) if va.len() + vb.len() <= 4 => {
                                        va.extend(vb);
                                        Some(va)
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                        if let Some(vals) = resolved {
                            reg_vals.insert(key, vals);
                        } else {
                            reg_vals.remove(&key);
                        }
                    }
                }
            }
        }
        out_vals[bid] = reg_vals;
    }
    hints
}

fn estimate_frame_alloc_bytes(
    arch: zeus_core::arch::Architecture,
    raw_blocks: &[(u64, &[zeus_arch::decode::Instruction], Vec<usize>)],
) -> u64 {
    if arch == zeus_core::arch::Architecture::Wasm {
        return 0;
    }
    let frames = zeus_ir::frame::Frame::at_blocks(arch, raw_blocks);
    let mut min_sp = 0i64;
    for (idx, &(_, rows, _)) in raw_blocks.iter().enumerate() {
        let mut frame = frames.get(idx).copied().unwrap_or_default();
        if let Some(sp) = frame.sp_offset() {
            min_sp = min_sp.min(sp);
        }
        for row in rows {
            frame = frame.after(arch, row);
            if let Some(sp) = frame.sp_offset() {
                min_sp = min_sp.min(sp);
            }
        }
    }
    if min_sp < 0 {
        min_sp.unsigned_abs().min(4 * 1024 * 1024)
    } else {
        0
    }
}

pub(crate) fn prepare_ssa_function(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
) -> Result<PreparedSsaFunction, String> {
    let default_types = TypeLibrary::default();
    let debug = analysis.embedded_debug();
    let embedded_types = debug.zip(types).and_then(|(debug, configured)| {
        if configured.definitions.is_empty()
            && configured.functions.is_empty()
            && configured.fingerprints.is_empty()
        {
            return None;
        }
        let mut library = debug.types.clone();
        library.definitions.extend(configured.definitions.clone());
        library.functions.clone_from(&configured.functions);
        library.fingerprints.clone_from(&configured.fingerprints);
        Some(library)
    });
    let library = embedded_types
        .as_ref()
        .or_else(|| debug.map(|debug| &debug.types))
        .or(types)
        .unwrap_or(&default_types);
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let exception_sites = analysis.exception_sites(function);
    let pipe = prepare_ssa_pipeline(
        analysis,
        function,
        exception_sites.as_deref(),
        library,
        debug,
        None,
        None,
        true,
    )?;
    let float_regs = floating_registers(pipe.conv);
    let has_sret_x8 = pipe.calls.sret_x8.contains(&pipe.function.start)
        || call_graph::function_reads_live_in_x8(&pipe.zir);
    Ok(PreparedSsaFunction {
        address: pipe.function.start,
        name: pipe.function.name.clone(),
        zir: pipe.zir,
        switches: pipe.switches,
        param_regs: pipe.abi_regs.iter().map(|&s| s.to_owned()).collect(),
        float_param_regs: float_regs.iter().map(|&s| s.to_owned()).collect(),
        frame_alloc_bytes: pipe.frame_alloc_bytes,
        vararg_hints: pipe.vararg_hints,
        has_sret_x8,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_ssa_pipeline<'a>(
    analysis: &'a Analysis,
    function: &'a zeus_analysis::analysis::Function,
    exception_sites: Option<&'a [ExceptionSite]>,
    library: &'a TypeLibrary,
    debug: Option<&'a zeus_analysis::analysis::EmbeddedDwarf>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
    verified: Option<&VerifiedDeobfOverrides>,
    for_export: bool,
) -> Result<PreparedSsaPipeline<'a>, String> {
    let graph = Graph::for_pseudocode(analysis, function).map_err(str::to_owned)?;
    let arch = analysis.layout.architecture_at(function.start);

    let raw_blocks = graph.native_blocks(&analysis.instructions);
    let frame_alloc_bytes = estimate_frame_alloc_bytes(arch, &raw_blocks);

    let conv = default_convention(arch, analysis.layout.format);
    let ptr_bytes = u64::from(arch.bits() / 8).max(2);
    let debug_sig = |address| debug?.prototypes.get(&address);
    let matches = if for_export {
        BTreeMap::new()
    } else {
        fingerprints::resolve(analysis, library)
    };
    let configured_sig = |address| {
        let name = if address == function.start {
            Some(function.name.as_str())
        } else {
            analysis.display_name(address)
        };
        name.and_then(|name| library.get_function(name))
            .or_else(|| matches.get(&address).map(|(_, item)| &item.signature))
            .or_else(|| name.and_then(|name| library.get_function_with_builtins(name)))
    };
    let lookup_sig = |address| configured_sig(address).or_else(|| debug_sig(address));
    let debug_prototype =
        configured_sig(function.start).is_none() && debug_sig(function.start).is_some();
    let known_signature = lookup_sig(function.start);
    let conv = known_signature
        .map(|sig| sig.convention)
        .filter(|&c| c != CallingConvention::Unknown)
        .unwrap_or(conv);
    let abi_regs = param_registers(conv);
    let catch_scopes = exceptions::catch_scopes(exception_sites.unwrap_or(&[]));
    let transfers = exceptions::frame_transfers(&catch_scopes, &raw_blocks);
    let mut lifted = if arch == zeus_core::arch::Architecture::Wasm
        && raw_blocks
            .iter()
            .flat_map(|b| b.1.iter())
            .all(|ins| ins.sleigh.is_none())
    {
        let default_wasm = zeus_core::arch::WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        if let Some(wf) = wasm.func_by_va(function.start) {
            let start_idx = analysis
                .instructions
                .partition_point(|ins| ins.address < wf.va);
            let end_idx = analysis
                .instructions
                .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
            if end_idx > start_idx {
                zeus_ir::lift_wasm_function(
                    &function.name,
                    function.start,
                    &analysis.instructions[start_idx..end_idx],
                    wasm,
                )
            } else {
                let mut flat: Vec<_> = raw_blocks
                    .iter()
                    .flat_map(|b| b.1.iter().cloned())
                    .collect();
                flat.sort_by_key(|ins| ins.address);
                flat.dedup_by_key(|ins| ins.address);
                zeus_ir::lift_wasm_function(&function.name, function.start, &flat, wasm)
            }
        } else {
            let mut flat: Vec<_> = raw_blocks
                .iter()
                .flat_map(|b| b.1.iter().cloned())
                .collect();
            flat.sort_by_key(|ins| ins.address);
            flat.dedup_by_key(|ins| ins.address);
            zeus_ir::lift_wasm_function(&function.name, function.start, &flat, wasm)
        }
    } else {
        lift_blocks_with_frame_transfers(&function.name, arch, &raw_blocks, &transfers)
    };
    let protected_calls = exceptions::add_catch_edges(&mut lifted, &catch_scopes);
    let mut calls = call_graph::collect(analysis, function, &mut lifted, abi_regs, lookup_sig);
    calls.classify_prototypes(&lifted, library, conv);
    prune_noreturn_fallthrough(&mut lifted, &calls.noreturn, &protected_calls);
    let debug_void: BTreeSet<_> = std::iter::once(function.start)
        .chain(calls.arities.keys().copied())
        .filter(|address| {
            analysis.layout.debug_void_functions.contains(address)
                && !calls.signatures.contains_key(address)
        })
        .collect();
    for address in &debug_void {
        calls.inferred_layouts.remove(address);
        calls.layouts.remove(address);
    }
    let root_debug_void = debug_void.contains(&function.start);
    let value_flow = if for_export || !protected_calls.is_empty() || root_debug_void {
        None
    } else {
        value_flow::analyze(function.start, &lifted, conv, &calls)
    };
    let fixed_vararg_arities: BTreeMap<u64, usize> = calls
        .signatures
        .iter()
        .filter(|(_, s)| s.variadic)
        .map(|(&addr, sig)| (addr, sig.params.len()))
        .collect();
    let vararg_hints = collect_vararg_format_hints(analysis, &lifted, conv, abi_regs);
    let is_darwin = analysis.layout.format == "Mach-O";
    let bindings = CallBindings {
        convention: conv,
        is_darwin,
        layouts: &calls.layouts,
        stack_arguments: &calls.stack_arguments,
        arities: &calls.arities,
        variadic: &calls.variadic,
        fixed_vararg_arities: &fixed_vararg_arities,
        sret_x8: &calls.sret_x8,
        debug_void: &debug_void,
        vararg_hints: &vararg_hints,
    };
    for (&address, body) in &mut calls.bodies {
        bindings.prepare(address, body, false);
        to_ssa(body);
        optimize(body);
    }
    let before = lifted.instruction_count();
    let zir_lines = if for_export {
        Vec::new()
    } else {
        format_zir_stage_lines(&lifted)
    };
    let mut trial = false;
    let thumb_abi = !for_export
        && known_signature.is_none()
        && !root_debug_void
        && arch == zeus_core::arch::Architecture::Thumb
        && analysis.layout.elf_arm_vfp_abi;
    let MiddleIr {
        values: mut zir,
        memory,
    } = MiddleIr::lower_with_abi(lifted, |code| {
        trial = bindings.prepare(function.start, code, known_signature.is_none());
        if thumb_abi {
            crate::thumb_abi::prepare(code);
        }
    });
    let thumb_result = thumb_abi
        .then(|| crate::thumb_abi::resolve(analysis, function, &mut zir))
        .flatten();
    let mut float_return = trial && native_abi::choose_scalar_return(&mut zir).is_some();
    float_return |= matches!(&thumb_result, Some(ReturnEvidence::CallerUse { .. }));
    if known_signature.is_some_and(|sig| *sig.return_type == TypeKind::Void) {
        for instruction in zir.blocks.iter_mut().flat_map(|block| &mut block.insns) {
            if instruction.op == Op::Return {
                instruction.inputs.clear();
            }
        }
    }
    let return_evidence = if debug_prototype {
        if known_signature.is_some_and(|sig| *sig.return_type == TypeKind::Void) {
            ReturnEvidence::DebugVoid
        } else {
            ReturnEvidence::DebugPrototype
        }
    } else if known_signature.is_some() {
        ReturnEvidence::Declared
    } else if root_debug_void {
        ReturnEvidence::DebugVoid
    } else if let Some(evidence) = thumb_result {
        evidence
    } else {
        let mut evidence = native_abi::return_evidence(&zir);
        if let ReturnEvidence::Unresolved {
            register: Some(register),
        } = &evidence
            && let Some((refined, caller_float)) =
                return_flow::refine(analysis, function, &mut zir, conv, register)
        {
            evidence = refined;
            float_return |= caller_float;
        }
        evidence
    };
    let no_scalar_range = float_return
        || matches!(
            return_evidence,
            ReturnEvidence::DebugVoid
                | ReturnEvidence::VoidTailCall
                | ReturnEvidence::CallerDiscard { .. }
        );
    let stats = optimize(&mut zir);
    let mut deobf_report = None;
    if let Some(cfg) = deobf {
        let read_ro = |va: u64, len: usize| -> Option<Vec<u8>> {
            let section = analysis.layout.section(va)?;
            let end_va = va.checked_add(u64::try_from(len).ok()?.saturating_sub(1))?;
            if section.writable || !section.contains_file_address(end_va) {
                return None;
            }
            let bytes = analysis.bytes_at(va, len);
            (bytes.len() == len).then(|| bytes.to_vec())
        };
        let report = zeus_ir::deobf::deobfuscate_function(&mut zir, cfg, Some(&read_ro));
        if report.mba_rewrites > 0
            || report.opaque_branches_pruned > 0
            || report.cff_dispatchers_removed > 0
            || report.indirect_targets_resolved > 0
        {
            optimize(&mut zir);
        }
        deobf_report = Some(report);
    }
    if let Some(overrides_ir) = verified
        && !overrides_ir.transforms.is_empty()
    {
        let applied = zeus_ir::deobf::apply_zir_transforms(&mut zir, &overrides_ir.transforms);
        if applied > 0 {
            optimize(&mut zir);
            let rep = deobf_report.get_or_insert_with(Default::default);
            rep.passes_run += 1;
            rep.notes.push(format!("verified_zir_transforms={applied}"));
        }
    }
    let mut switches = switches::recover(analysis, &zir);
    if !switches.is_empty() {
        for jump in zir
            .blocks
            .iter_mut()
            .filter_map(|block| block.insns.last_mut())
        {
            if let Some(table) = switches.get(&jump.address)
                && jump.op == Op::BranchInd
            {
                // The structured switch carries its final destinations and uses the source selector.
                jump.inputs = vec![table.selector.clone()];
            }
        }
        optimize(&mut zir);
        if switches::fold_guards(&mut zir, &mut switches) {
            optimize(&mut zir);
        }
    }
    zeus_ir::frame::split_stack_slot_webs(&mut zir);
    let inferred_types = if for_export {
        FunctionTypes::empty(ptr_bytes)
    } else {
        native_types::infer(function.start, &zir, conv, known_signature, &calls, library)
    };
    let floating = floating_registers(conv);
    let bank_order_ambiguous = |names: &[&str]| {
        conv != CallingConvention::Win64
            && names.iter().any(|reg| abi_regs.contains(reg))
            && names.iter().any(|reg| floating.contains(reg))
    };
    let parameter_order = if known_signature.is_some() {
        ParameterOrder::Declared
    } else if bank_order_ambiguous(
        &inferred_types
            .parameters
            .iter()
            .filter_map(|param| param.register.as_deref())
            .collect::<Vec<_>>(),
    ) {
        ParameterOrder::UnresolvedBetweenBanks
    } else {
        ParameterOrder::RegisterOrder
    };
    let unresolved_call_orders: BTreeSet<_> = if for_export {
        BTreeSet::new()
    } else {
        calls
            .inferred_layouts
            .iter()
            .copied()
            .filter(|target| {
                bank_order_ambiguous(
                    &calls.layouts[target]
                        .arguments
                        .iter()
                        .filter_map(|arg| arg.location.register())
                        .collect::<Vec<_>>(),
                )
            })
            .collect()
    };
    let native_block_count = zir.blocks.len();
    let ssa_lines = if for_export {
        Vec::new()
    } else {
        format_zir_stage_lines(&zir)
    };
    eliminate_phis(&mut zir);
    let after = zir.instruction_count();
    let dom = DomTree::compute(&zir);
    let decision_switches = if for_export {
        BTreeMap::new()
    } else {
        switches::recover_decision_trees(&zir, &dom, &switches)
    };
    Ok(PreparedSsaPipeline {
        function,
        graph,
        raw_blocks,
        zir,
        memory,
        stats,
        before,
        after,
        zir_lines,
        ssa_lines,
        deobf_report,
        switches,
        decision_switches,
        inferred_types,
        calls,
        known_signature,
        parameter_order,
        unresolved_call_orders,
        return_evidence,
        no_scalar_range,
        value_flow,
        catch_scopes,
        protected_calls,
        native_block_count,
        dom,
        ptr_bytes,
        conv,
        abi_regs,
        matches,
        frame_alloc_bytes,
        vararg_hints,
    })
}

/// Decompile a recognized function with full pipeline options including Objective-C / Swift ARC folding toggle.
pub fn decompile_ssa_with_options(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
    verified: Option<&VerifiedDeobfOverrides>,
    options: DecompileOptions,
) -> Result<SsaDecompileResult, String> {
    let default_types = TypeLibrary::default();
    let debug = analysis.embedded_debug();
    let embedded_types = debug.zip(types).and_then(|(debug, configured)| {
        if configured.definitions.is_empty()
            && configured.functions.is_empty()
            && configured.fingerprints.is_empty()
        {
            return None;
        }
        let mut library = debug.types.clone();
        library.definitions.extend(configured.definitions.clone());
        library.functions.clone_from(&configured.functions);
        library.fingerprints.clone_from(&configured.fingerprints);
        Some(library)
    });
    let library = embedded_types
        .as_ref()
        .or_else(|| debug.map(|debug| &debug.types))
        .or(types)
        .unwrap_or(&default_types);
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let exception_sites = analysis.exception_sites(function);
    let PreparedSsaPipeline {
        function,
        graph,
        raw_blocks,
        zir,
        memory,
        stats,
        before,
        after,
        zir_lines,
        ssa_lines,
        deobf_report,
        switches,
        decision_switches,
        inferred_types,
        calls,
        known_signature,
        parameter_order,
        unresolved_call_orders,
        return_evidence,
        no_scalar_range,
        value_flow,
        catch_scopes,
        protected_calls,
        native_block_count,
        dom,
        ptr_bytes,
        conv: _,
        abi_regs,
        matches,
        frame_alloc_bytes: _,
        vararg_hints: _,
    } = prepare_ssa_pipeline(
        analysis,
        function,
        exception_sites.as_deref(),
        library,
        debug,
        deobf,
        verified,
        false,
    )?;

    let mut param_map: BTreeMap<String, String> = BTreeMap::new();
    let mut param_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();

    let signature = if let Some(sig) = known_signature {
        let mut param_list = Vec::new();
        for (i, (pname, pty)) in sig.params.iter().enumerate() {
            let register = inferred_types
                .parameters
                .get(i)
                .and_then(|param| param.register.as_deref());
            if let Some(reg) = register {
                param_map.insert(reg.to_owned(), pname.clone());
            }
            if let Some(fields) = struct_fields_for_type(pty, library, ptr_bytes) {
                param_structs.insert(pname.clone(), fields.clone());
                if let Some(reg) = register {
                    param_structs.insert(reg.to_owned(), fields);
                }
            }
            param_list.push(pname.clone());
        }
        format!(
            "function {}({}) {{",
            identifier(&function.name),
            param_list.join(", ")
        )
    } else {
        for (i, &reg) in abi_regs.iter().enumerate() {
            param_map.insert(reg.to_owned(), format!("arg{i}"));
        }
        for param in &inferred_types.parameters {
            if let Some(register) = &param.register {
                param_map.insert(register.clone(), param.name.clone());
            }
        }
        if let Some(library) = types {
            for param in &inferred_types.parameters {
                if let TypeFact::Concrete(ty) = &param.ty
                    && let Some(fields) = struct_fields_for_type(ty, library, ptr_bytes)
                {
                    if let Some(register) = &param.register {
                        param_structs.insert(register.clone(), fields.clone());
                    }
                    param_structs.insert(param.name.clone(), fields);
                }
            }
        }
        Pseudocode::signature(&function.name)
    };

    for aggregate in &inferred_types.aggregates {
        if aggregate
            .fields
            .iter()
            .all(|field| field.stride.is_none() && !field.overlaps)
            && aggregate
                .fields
                .windows(2)
                .any(|fields| fields[0].bytes != fields[1].bytes)
        {
            let fields: BTreeMap<_, _> = aggregate
                .fields
                .iter()
                .map(|field| (field.offset, format!("field_{:x}", field.offset)))
                .collect();
            param_structs
                .entry(aggregate.parameter.clone())
                .or_insert_with(|| fields.clone());
            param_structs
                .entry(aggregate.register.clone())
                .or_insert(fields);
        }
    }

    let mut param_var_overrides: Vec<(String, String, Option<String>)> = Vec::new();
    if let Some(overrides) = local_overrides {
        for (reg, pname) in &mut param_map {
            let orig = pname.clone();
            if let Some(ov) = overrides.get(&orig) {
                if let Some(new_name) = ov.name.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    let ident = identifier(new_name);
                    if let Some(fields) = param_structs.remove(&orig) {
                        param_structs.insert(ident.clone(), fields);
                    }
                    *pname = ident;
                }
                if let Some(cty) = ov
                    .c_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && let Some(fields) = struct_fields_from_c_type_str(cty, types, ptr_bytes)
                {
                    param_structs.insert(reg.clone(), fields.clone());
                    param_structs.insert(pname.clone(), fields);
                }
                param_var_overrides.push((
                    orig,
                    pname.clone(),
                    ov.c_type
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                ));
            }
        }
    }

    let use_counts = count_ssa_uses(&zir);
    let sp_fp_regs_used = collect_non_frame_uses(&zir);
    let stack_addrs = collect_stack_addrs(&zir);
    let (ssa_names, mut local_structs, raw_local_vars) = build_var_coalesce_map(
        &zir,
        &use_counts,
        &sp_fp_regs_used,
        &stack_addrs,
        local_overrides,
        types,
        ptr_bytes,
        &inferred_types,
    );
    let loops = find_natural_loops(&zir, &dom);
    // Register user-typed local struct bases alongside parameter structs
    for (k, v) in param_structs {
        local_structs.entry(k).or_insert(v);
    }

    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        native_block_count,
        protected_calls: &protected_calls,
        catch_scopes: &catch_scopes,
        inlined_exception_scopes: BTreeSet::new(),
        switches: &switches,
        decision_switches: &decision_switches,
        virtual_calls: &calls.virtual_calls,
        param_map,
        struct_fields: local_structs,
        ssa_names,
        use_counts,
        sp_fp_regs_used,
        stack_addrs,
        loops,
        active_loops: BTreeSet::new(),
        loop_exit_stack: Vec::new(),
        switch_loop_depth: None,
        emitted: BTreeSet::new(),
        stack_renames: inferred_types
            .parameters
            .iter()
            .filter_map(|parameter| {
                Some((
                    stack_slot_name(parameter.stack_offset?),
                    parameter.name.clone(),
                ))
            })
            .chain(build_stack_renames(&raw_local_vars))
            .collect(),
        word_writes: zero_extended_word_writes(&zir),
        events: Vec::new(),
        expressions: RefCell::new(Vec::new()),
        inferred_types: &inferred_types,
        type_library: library,
        call_signatures: &calls.signatures,
        unresolved_call_orders: &unresolved_call_orders,
        unresolved_return: matches!(return_evidence, ReturnEvidence::Unresolved { .. }),
        discarded_return: matches!(return_evidence, ReturnEvidence::CallerDiscard { .. }),
        fold_arc: options.fold_arc,
        arc_folded_calls: std::cell::Cell::new(0),
        resolved_witness_calls: std::cell::Cell::new(0),
    };
    ctx.emit_region(zir.entry, None, None, 1);

    let mut reachable: BTreeSet<_> = dom
        .idom
        .iter()
        .enumerate()
        .filter_map(|(id, reachable)| reachable.map(|_| id))
        .collect();
    let mut handlers: Vec<_> = exception_sites
        .iter()
        .flatten()
        .filter_map(|site| {
            zir.blocks
                .iter()
                .position(|block| block.start_address == site.landing_pad)
        })
        .collect();
    while let Some(id) = handlers.pop() {
        if reachable.insert(id) {
            handlers.extend(&zir.blocks[id].successors);
        }
    }
    for id in reachable {
        if !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    if !catch_scopes.is_empty() {
        structure_exception_calls(
            &mut ctx.events,
            &zir,
            &catch_scopes,
            &protected_calls,
            &ctx.inlined_exception_scopes,
        );
    }
    cleanup_control_flow(&mut ctx.events, |address, test| {
        invert_predicate(&ctx.expressions, address, test)
    });
    if let Some(sites) = &exception_sites {
        for site in sites {
            if let Some(cleanup) = exceptions::cleanup::recover(analysis, &raw_blocks, site) {
                ctx.structure_windows_cleanup(site, &cleanup);
            }
        }
        exceptions::cpp::structure(&mut ctx.events, analysis, &raw_blocks, sites);
        show_chained_seh_transfers(&mut ctx.events, function.start..function.end, sites);
    }
    let arc_folded_calls = ctx.arc_folded_calls.get();
    let resolved_witness_calls = ctx.resolved_witness_calls.get()
        + calls
            .virtual_calls
            .iter()
            .filter(|vc| vc.class.contains("::"))
            .count();
    let swift_async_links = apple_runtime::collect_swift_async_links(analysis, function.start);
    let mut hir = HirFunction::from_events(
        function.name.clone(),
        function.start,
        ctx.events,
        ctx.expressions.into_inner(),
    )?;
    hir.parameters = inferred_types.parameters;
    hir.return_type = match return_evidence {
        ReturnEvidence::DebugVoid | ReturnEvidence::VoidTailCall => {
            TypeFact::Concrete(TypeKind::Void)
        }
        ReturnEvidence::Unresolved { .. } | ReturnEvidence::CallerDiscard { .. } => {
            TypeFact::Unknown
        }
        _ => inferred_types.return_type,
    };
    hir.declared_signature = known_signature.is_some();
    hir.parameter_order = parameter_order;
    hir.return_evidence = return_evidence;
    hir.aggregate_layouts = inferred_types.aggregates;
    let raw_lines = hir.render();

    // Keep only local variables actually referenced in the post-cleanup output
    let split_stack_bases: BTreeSet<String> = raw_local_vars
        .iter()
        .filter_map(|v| {
            v.key
                .starts_with("local_")
                .then(|| v.key.split_once("_w").map(|(base, _)| base.to_owned()))
                .flatten()
        })
        .collect();
    let mut active_locals = Vec::new();
    let mut declarations = Vec::new();
    let mut seen_decl = BTreeSet::new();
    let func_start_addr = function.start;
    for info in raw_local_vars {
        let appeared = raw_lines
            .iter()
            .any(|l| line_uses_ident(&l.text, &info.display_name));
        if appeared {
            let is_split_web = info.key.starts_with("local_")
                && (info.key.contains("_w") || split_stack_bases.contains(&info.key));
            if seen_decl.insert(info.display_name.clone())
                && (!info.key.starts_with("local_") || is_split_web)
            {
                let text = format_c_decl(&info.c_type, &info.display_name);
                declarations.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: func_start_addr,
                    indent: 1,
                    kind: StatementKind::Declaration {
                        name: info.display_name.clone(),
                        c_type: info.c_type.clone(),
                        text,
                    },
                });
            }
            active_locals.push(info);
        }
    }
    if !declarations.is_empty() {
        declarations.append(&mut hir.body);
        hir.body = declarations;
    }
    let mut tok_ctx = crate::tokens::TokenizeContext::for_ssa(
        Some(analysis),
        Some(library),
        &hir,
        &active_locals,
    );
    for (orig_key, disp_name, c_type) in param_var_overrides {
        let existing_loc = tok_ctx
            .var_locations
            .get(&disp_name)
            .cloned()
            .or_else(|| tok_ctx.var_locations.get(&orig_key).cloned());
        tok_ctx
            .var_ids
            .insert(disp_name.clone(), (orig_key, c_type));
        if let Some(loc) = existing_loc {
            tok_ctx.var_locations.entry(disp_name).or_insert(loc);
        }
    }
    let lines = hir.render_with_provenance(&tok_ctx, &options.display);
    let hir_lines = format_hir_stage_lines(&hir);
    let review = lines
        .iter()
        .filter(|line| line.kind == LineKind::Review)
        .count();

    let instructions: usize = graph.nodes.iter().map(|n| n.instructions.len()).sum();
    let matched_prototype = matches
        .get(&function.start)
        .filter(|_| library.get_function(&function.name).is_none())
        .map(|(digest, entry)| MatchedPrototype {
            digest: digest.clone(),
            source_symbol: entry.source_symbol.clone(),
            normalized: entry
                .normalized
                .as_ref()
                .is_some_and(|shape| shape.digest == *digest),
        });
    Ok(SsaDecompileResult {
        signature: signature.clone(),
        pseudocode: Pseudocode {
            lines,
            instructions,
            blocks: graph.nodes.len(),
            review,
            signature: Some(signature),
        },
        zir_instructions_before: before,
        zir_instructions_after: after,
        ssa_folded: stats.folded,
        ssa_eliminated: stats.eliminated,
        memory,
        value_flow: if no_scalar_range { None } else { value_flow },
        virtual_calls: calls.virtual_calls,
        call_graph: calls.coverage,
        matched_prototype,
        exception_sites,
        hir,
        local_vars: active_locals,
        deobf_report,
        arc_folded_calls,
        resolved_witness_calls,
        swift_async_links,
        zir_lines,
        ssa_lines,
        hir_lines,
    })
}

/// Decompile a synthetic or devirtualized `ZirFunction` directly into structured C pseudocode.
pub fn decompile_zir_function(
    analysis: &Analysis,
    zir_in: &ZirFunction,
    types: Option<&TypeLibrary>,
) -> Result<SsaDecompileResult, String> {
    let arch = zir_in.architecture;
    let conv = default_convention(arch, analysis.layout.format);
    let ptr_bytes = u64::from(arch.bits() / 8).max(2);
    let abi_regs = param_registers(conv);
    let default_types = TypeLibrary::default();
    let library = types.unwrap_or(&default_types);

    let before = zir_in.instruction_count();
    let zir_lines = format_zir_stage_lines(zir_in);
    let mut zir = zir_in.clone();
    let memory = MemorySsa::build(&zir);
    if !zir.is_ssa {
        to_ssa(&mut zir);
    }
    let stats = optimize(&mut zir);

    let calls = call_graph::CallGraph::default();
    let fn_addr = zir
        .blocks
        .get(zir.entry)
        .map_or(0, |block| block.start_address);
    let inferred_types = native_types::infer(fn_addr, &zir, conv, None, &calls, library);
    let return_evidence = native_abi::return_evidence(&zir);
    let floating = floating_registers(conv);
    let parameter_order = if conv != CallingConvention::Win64
        && inferred_types
            .parameters
            .iter()
            .filter_map(|p| p.register.as_deref())
            .any(|r| abi_regs.contains(&r))
        && inferred_types
            .parameters
            .iter()
            .filter_map(|p| p.register.as_deref())
            .any(|r| floating.contains(&r))
    {
        ParameterOrder::UnresolvedBetweenBanks
    } else {
        ParameterOrder::RegisterOrder
    };

    let native_block_count = zir.blocks.len();
    let ssa_lines = format_zir_stage_lines(&zir);
    eliminate_phis(&mut zir);
    let after = zir.instruction_count();
    let dom = DomTree::compute(&zir);

    let mut param_map: BTreeMap<String, String> = BTreeMap::new();
    for (i, &reg) in abi_regs.iter().enumerate() {
        param_map.insert(reg.to_owned(), format!("arg{i}"));
    }
    for param in &inferred_types.parameters {
        if let Some(register) = &param.register {
            param_map.insert(register.clone(), param.name.clone());
        }
    }
    let signature = Pseudocode::signature(&zir.name);

    let use_counts = count_ssa_uses(&zir);
    let sp_fp_regs_used = collect_non_frame_uses(&zir);
    let stack_addrs = collect_stack_addrs(&zir);
    let (ssa_names, local_structs, raw_local_vars) = build_var_coalesce_map(
        &zir,
        &use_counts,
        &sp_fp_regs_used,
        &stack_addrs,
        None,
        types,
        ptr_bytes,
        &inferred_types,
    );
    let loops = find_natural_loops(&zir, &dom);
    let protected_calls = BTreeMap::new();
    let catch_scopes = Vec::new();
    let switches = BTreeMap::new();
    let decision_switches = BTreeMap::new();
    let unresolved_call_orders = BTreeSet::new();

    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        native_block_count,
        protected_calls: &protected_calls,
        catch_scopes: &catch_scopes,
        inlined_exception_scopes: BTreeSet::new(),
        switches: &switches,
        decision_switches: &decision_switches,
        virtual_calls: &calls.virtual_calls,
        param_map,
        struct_fields: local_structs,
        ssa_names,
        use_counts,
        sp_fp_regs_used,
        stack_addrs,
        loops,
        active_loops: BTreeSet::new(),
        loop_exit_stack: Vec::new(),
        switch_loop_depth: None,
        emitted: BTreeSet::new(),
        stack_renames: build_stack_renames(&raw_local_vars),
        word_writes: zero_extended_word_writes(&zir),
        events: Vec::new(),
        expressions: RefCell::new(Vec::new()),
        inferred_types: &inferred_types,
        type_library: library,
        call_signatures: &calls.signatures,
        unresolved_call_orders: &unresolved_call_orders,
        unresolved_return: matches!(return_evidence, ReturnEvidence::Unresolved { .. }),
        discarded_return: matches!(return_evidence, ReturnEvidence::CallerDiscard { .. }),
        fold_arc: true,
        arc_folded_calls: std::cell::Cell::new(0),
        resolved_witness_calls: std::cell::Cell::new(0),
    };
    ctx.emit_region(zir.entry, None, None, 1);
    let reachable: BTreeSet<_> = dom
        .idom
        .iter()
        .enumerate()
        .filter_map(|(id, r)| r.map(|_| id))
        .collect();
    for id in reachable {
        if !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    cleanup_control_flow(&mut ctx.events, |address, test| {
        invert_predicate(&ctx.expressions, address, test)
    });

    let arc_folded_calls = ctx.arc_folded_calls.get();
    let resolved_witness_calls = ctx.resolved_witness_calls.get();
    let mut hir = HirFunction::from_events(
        zir.name.clone(),
        fn_addr,
        ctx.events,
        ctx.expressions.into_inner(),
    )?;
    hir.parameters = inferred_types.parameters;
    hir.return_type = inferred_types.return_type;
    hir.declared_signature = false;
    hir.parameter_order = parameter_order;
    hir.return_evidence = return_evidence;
    hir.aggregate_layouts = inferred_types.aggregates;
    let raw_lines = hir.render();

    let mut active_locals = Vec::new();
    let mut declarations = Vec::new();
    let mut seen_decl = BTreeSet::new();
    for info in raw_local_vars {
        let appeared = raw_lines
            .iter()
            .any(|l| line_uses_ident(&l.text, &info.display_name));
        if appeared {
            if seen_decl.insert(info.display_name.clone()) && !info.key.starts_with("local_") {
                let text = format_c_decl(&info.c_type, &info.display_name);
                declarations.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: fn_addr,
                    indent: 1,
                    kind: StatementKind::Declaration {
                        name: info.display_name.clone(),
                        c_type: info.c_type.clone(),
                        text,
                    },
                });
            }
            active_locals.push(info);
        }
    }
    if !declarations.is_empty() {
        declarations.append(&mut hir.body);
        hir.body = declarations;
    }
    let tok_ctx = crate::tokens::TokenizeContext::for_ssa(
        Some(analysis),
        Some(library),
        &hir,
        &active_locals,
    );
    let lines = hir.render_with_provenance(&tok_ctx, &crate::tokens::DisplayOverrides::default());
    let hir_lines = format_hir_stage_lines(&hir);
    let review = lines
        .iter()
        .filter(|line| line.kind == LineKind::Review)
        .count();

    Ok(SsaDecompileResult {
        signature: signature.clone(),
        pseudocode: Pseudocode {
            lines,
            instructions: after,
            blocks: zir.blocks.len(),
            review,
            signature: Some(signature),
        },
        zir_instructions_before: before,
        zir_instructions_after: after,
        ssa_folded: stats.folded,
        ssa_eliminated: stats.eliminated,
        memory,
        value_flow: None,
        virtual_calls: Vec::new(),
        call_graph: calls.coverage,
        matched_prototype: None,
        exception_sites: None,
        hir,
        local_vars: active_locals,
        deobf_report: None,
        arc_folded_calls,
        resolved_witness_calls,
        swift_async_links: Vec::new(),
        zir_lines,
        ssa_lines,
        hir_lines,
    })
}

fn show_chained_seh_transfers(events: &mut Vec<Event>, body: Range<u64>, sites: &[ExceptionSite]) {
    let mut transfers: Vec<_> = sites
        .iter()
        .filter_map(|site| {
            let ExceptionMechanism::WindowsExcept { filter, .. } = site.mechanism else {
                return None;
            };
            if body.contains(&site.landing_pad) {
                return None;
            }
            let (index, event) = events.iter().enumerate().find(|(_, event)| {
                site.range.contains(&event.address)
                    && matches!(
                        event.kind,
                        EventKind::Statement(StatementKind::Instruction { .. })
                    )
            })?;
            Some((
                index,
                Event::new(
                    event.address,
                    event.indent,
                    EventKind::Statement(StatementKind::WindowsSehTransfer {
                        protected_range: site.range.clone(),
                        filter,
                        target: site.landing_pad,
                    }),
                ),
            ))
        })
        .collect();
    transfers.sort_by_key(|(index, _)| std::cmp::Reverse(*index));
    for (index, transfer) in transfers {
        events.insert(index, transfer);
    }
}

fn structure_exception_calls(
    events: &mut Vec<Event>,
    zir: &ZirFunction,
    scopes: &[exceptions::CatchScope<'_>],
    protected_calls: &BTreeMap<u64, exceptions::CatchEdge>,
    inlined_scopes: &BTreeSet<usize>,
) {
    // A scope that can't be rendered inline still carries its transfer to the native handler.
    for (&protected_call, edge) in protected_calls {
        if inlined_scopes.contains(&edge.scope) {
            continue;
        }
        let scope = &scopes[edge.scope];
        let Some(fragment) = scope.fragment(protected_call) else {
            continue;
        };
        let Some(regions) = scope
            .handlers
            .iter()
            .map(|site| exceptions::regions(site, fragment.end))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        let Some(handlers) = zir.blocks.iter().find_map(|block| {
            let [_, handlers @ ..] = block.successors.as_slice() else {
                return None;
            };
            if handlers.len() != scope.handlers.len() {
                return None;
            }
            block
                .insns
                .iter()
                .any(|insn| {
                    insn.address == protected_call && matches!(insn.op, Op::Call | Op::CallInd)
                })
                .then_some(handlers)
        }) else {
            continue;
        };
        if !handlers.iter().all(|&handler| events.iter().any(|event| matches!(event.kind, EventKind::Statement(StatementKind::Label { block }) if block == handler))) {
            continue;
        }
        let Some(at) = events.iter().position(|event| event.address == protected_call
            && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction })
                if matches!(instruction.op, Op::Call | Op::CallInd)))
        else { continue };
        let indent = events[at].indent;
        let same_scope = |event: &Event| {
            event.indent == indent
                && fragment.contains(&event.address)
                && matches!(
                    event.kind,
                    EventKind::Statement(StatementKind::Instruction { .. })
                )
        };
        let start = at
            - events[..at]
                .iter()
                .rev()
                .take_while(|event| same_scope(event))
                .count();
        let end = at
            + 1
            + events[at + 1..]
                .iter()
                .take_while(|event| same_scope(event))
                .count();
        // Other instructions in this LSDA range remain in the native normal
        // continuation. The reconstructed catch edge belongs to its sole call.
        let protected: Vec<_> = events[start..end]
            .iter()
            .cloned()
            .map(|mut event| {
                event.indent += regions.len();
                event
            })
            .collect();
        let count = regions.len();
        let mut replacement = Vec::new();
        for (depth, (entry, _)) in regions.iter().rev().enumerate() {
            replacement.push(Event::new(
                events[start].address,
                indent + depth,
                EventKind::Open(entry.clone()),
            ));
        }
        replacement.extend(protected);
        for (index, ((_, catch), (&handler, site))) in regions
            .into_iter()
            .zip(handlers.iter().zip(&scope.handlers))
            .enumerate()
        {
            let indent = indent + count - index - 1;
            replacement.extend([
                Event::new(fragment.end, indent, EventKind::Close(None)),
                Event::new(site.landing_pad, indent, EventKind::Open(catch)),
                Event::new(
                    site.landing_pad,
                    indent + 1,
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Block(handler),
                    }),
                ),
                Event::new(site.landing_pad, indent, EventKind::Close(None)),
            ]);
        }
        events.splice(start..end, replacement);
    }
}

fn line_uses_ident(text: &str, ident: &str) -> bool {
    let mut pos = 0;
    while let Some(idx) = text[pos..].find(ident) {
        let start = pos + idx;
        let end = start + ident.len();
        let prev_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == text.len()
            || !text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn first_call_argument(text: &str) -> Option<std::ops::Range<usize>> {
    let start = text.find('(')? + 1;
    let mut depth = 0usize;
    let mut quote = None;
    let mut escaped = false;
    for (offset, character) in text[start..].char_indices() {
        if let Some(end) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == end {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => return Some(start..start + offset),
            _ => {}
        }
    }
    None
}

fn format_c_decl(c_type: &str, name: &str) -> String {
    let trimmed = c_type.trim();
    if trimmed.ends_with('*') {
        format!("{trimmed}{name};")
    } else {
        format!("{trimmed} {name};")
    }
}

fn render_type_name(mut ty: &TypeKind) -> Option<String> {
    let mut pointers = 0;
    while let TypeKind::Pointer(pointee) = ty {
        ty = pointee;
        pointers += 1;
    }
    let name = match ty {
        TypeKind::Void => "void".to_owned(),
        TypeKind::Bool => "bool".to_owned(),
        TypeKind::Int { bits, signed } if matches!(bits, 8 | 16 | 32 | 64) => {
            let prefix = if *signed { "int" } else { "uint" };
            format!("{prefix}{bits}_t")
        }
        TypeKind::Float { bits: 32 } => "float".to_owned(),
        TypeKind::Float { bits: 64 } => "double".to_owned(),
        TypeKind::Named(name) => name.clone(),
        _ => return None,
    };
    Some(if pointers == 0 {
        name
    } else {
        format!("{name} {}", "*".repeat(pointers))
    })
}

fn struct_fields_for_type(
    ty: &TypeKind,
    lib: &TypeLibrary,
    ptr_bytes: u64,
) -> Option<BTreeMap<u64, String>> {
    let TypeKind::Pointer(inner) = ty else {
        return None;
    };
    let resolved = lib.resolve_alias(inner)?;
    let layout = compute_layout(resolved, lib, ptr_bytes).ok()?;
    if layout.fields.is_empty() {
        return None;
    }
    let mut map = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    for field in layout.fields {
        if map.insert(field.offset, field.name).is_some() {
            ambiguous.insert(field.offset);
        }
    }
    map.retain(|offset, _| !ambiguous.contains(offset));
    Some(map)
}

fn struct_fields_from_c_type_str(
    c_type: &str,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
) -> Option<BTreeMap<u64, String>> {
    let lib = types?;
    let mut tmp = lib.clone();
    let header = format!("typedef {c_type} __hoz_probe_t;");
    tmp.load_c_header(&header).ok()?;
    let ty = tmp.get("__hoz_probe_t")?.clone();
    struct_fields_for_type(&ty, &tmp, ptr_bytes)
}

fn prune_noreturn_fallthrough(
    lifted: &mut ZirFunction,
    noreturn: &BTreeSet<u64>,
    protected_calls: &BTreeMap<u64, exceptions::CatchEdge>,
) {
    if noreturn.is_empty() {
        return;
    }
    let mut cleared = Vec::new();
    for block in &mut lifted.blocks {
        let Some(cut_idx) = block.insns.iter().position(|insn| {
            insn.op == Op::Call
                && !protected_calls.contains_key(&insn.address)
                && insn
                    .inputs
                    .first()
                    .is_some_and(|t| t.space == Space::Constant && noreturn.contains(&t.offset))
        }) else {
            continue;
        };
        if block.insns[cut_idx].note.is_none() {
            block.insns[cut_idx].note = Some("noreturn".into());
        }
        // Keep a trailing synthetic Return if tail-call, otherwise prune unreachable fallthrough
        let keep_end = if block
            .insns
            .get(cut_idx + 1)
            .is_some_and(|i| i.op == Op::Return)
            && block.insns[cut_idx].note.as_deref() == Some("tail call")
        {
            cut_idx + 2
        } else {
            cut_idx + 1
        };
        block.insns.truncate(keep_end);
        let old_succs = std::mem::take(&mut block.successors);
        for succ in old_succs {
            cleared.push((block.id, succ));
        }
    }
    for (from, to) in cleared {
        if let Some(target) = lifted.blocks.get_mut(to) {
            target.predecessors.retain(|&p| p != from);
        }
    }
}

fn stack_slot_name(signed_off: i64) -> String {
    if signed_off < 0 {
        format!("local_{:x}", signed_off.unsigned_abs())
    } else {
        format!("arg_stack_{:x}", signed_off as u64)
    }
}

fn stack_node_name(node: &VarNode) -> String {
    node.name
        .clone()
        .unwrap_or_else(|| stack_slot_name(node.offset as i64))
}

fn is_frame_or_sp_name(name: &str) -> bool {
    matches!(
        name,
        "sp" | "rsp" | "esp" | "$sp" | "x29" | "fp" | "rbp" | "ebp"
    )
}

fn count_ssa_uses(zir: &ZirFunction) -> BTreeMap<SsaKey, usize> {
    let mut counts = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for input in &insn.inputs {
                if input.is_ssa_trackable() && input.version > 0 {
                    *counts
                        .entry((input.space, input.offset, input.version))
                        .or_default() += 1;
                }
            }
        }
    }
    counts
}

fn collect_non_frame_uses(zir: &ZirFunction) -> BTreeSet<SsaKey> {
    let mut used_outside = BTreeSet::new();
    let mut frame_dependencies: BTreeMap<SsaKey, Vec<SsaKey>> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            let inputs = insn
                .inputs
                .iter()
                .filter(|input| input.is_ssa_trackable() && input.version > 0)
                .map(|input| (input.space, input.offset, input.version));
            if let Some(out) = &insn.output
                && out.name.as_deref().is_some_and(is_frame_or_sp_name)
            {
                frame_dependencies
                    .entry((out.space, out.offset, out.version))
                    .or_default()
                    .extend(inputs);
            } else {
                used_outside.extend(inputs);
            }
        }
    }
    // Out-of-SSA edge copies with the same destination can each depend on a different
    // stack definition. Preserve every adjustment feeding a live address expression.
    let mut pending: Vec<_> = used_outside.iter().copied().collect();
    while let Some(name) = pending.pop() {
        if let Some(inputs) = frame_dependencies.get(&name) {
            for &input in inputs {
                if used_outside.insert(input) {
                    pending.push(input);
                }
            }
        }
    }
    used_outside
}

fn collect_stack_addrs(zir: &ZirFunction) -> BTreeMap<SsaKey, (i64, String)> {
    let mut map: BTreeMap<SsaKey, (i64, String)> = BTreeMap::new();
    for _ in 0..4 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if !out.is_ssa_trackable() || out.version == 0 {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                if map.contains_key(&out_key) {
                    continue;
                }
                match insn.op {
                    Op::Copy if insn.inputs.len() == 1 => {
                        let src = &insn.inputs[0];
                        if insn.note.as_deref() == Some("addr_of") && src.space == Space::Stack {
                            let signed = src.offset as i64;
                            map.insert(out_key, (signed, stack_node_name(src)));
                            changed = true;
                        } else if src.is_ssa_trackable()
                            && src.version > 0
                            && let Some(entry) =
                                map.get(&(src.space, src.offset, src.version)).cloned()
                        {
                            map.insert(out_key, entry);
                            changed = true;
                        }
                    }
                    Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                        let ptr = &insn.inputs[0];
                        let off = &insn.inputs[1];
                        if ptr.is_ssa_trackable()
                            && ptr.version > 0
                            && off.space == Space::Constant
                            && let Some(&(base_off, _)) =
                                map.get(&(ptr.space, ptr.offset, ptr.version))
                        {
                            let delta = off.offset as i64;
                            let next_off = if insn.op == Op::Add {
                                base_off.saturating_add(delta)
                            } else {
                                base_off.saturating_sub(delta)
                            };
                            map.insert(out_key, (next_off, stack_slot_name(next_off)));
                            changed = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }
    map
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn build_var_coalesce_map(
    zir: &ZirFunction,
    use_counts: &BTreeMap<SsaKey, usize>,
    sp_fp_regs_used: &BTreeSet<SsaKey>,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
    inferred_types: &FunctionTypes,
) -> (
    BTreeMap<SsaKey, String>,
    BTreeMap<String, BTreeMap<u64, String>>,
    Vec<LocalVarInfo>,
) {
    let n = zir.blocks.len();
    let mut def_set: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    let mut use_set: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    for (bid, block) in zir.blocks.iter().enumerate() {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    let k = (inp.space, inp.offset, inp.version);
                    if !def_set[bid].contains(&k) {
                        use_set[bid].insert(k);
                    }
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                def_set[bid].insert((out.space, out.offset, out.version));
            }
        }
    }

    let mut live_in: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    let mut live_out: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    for _ in 0..16 {
        let mut changed = false;
        for bid in (0..n).rev() {
            let mut new_out = BTreeSet::new();
            for &succ in &zir.blocks[bid].successors {
                if let Some(s_in) = live_in.get(succ) {
                    new_out.extend(s_in.iter().copied());
                }
            }
            let mut new_in = use_set[bid].clone();
            for k in &new_out {
                if !def_set[bid].contains(k) {
                    new_in.insert(*k);
                }
            }
            if new_out != live_out[bid] || new_in != live_in[bid] {
                live_out[bid] = new_out;
                live_in[bid] = new_in;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut interferes: BTreeSet<(SsaKey, SsaKey)> = BTreeSet::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        let mut cur = live_out[bid].clone();
        for insn in block.insns.iter().rev() {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                let dk = (out.space, out.offset, out.version);
                for &lk in &cur {
                    if lk != dk && lk.0 == dk.0 && lk.1 == dk.1 {
                        let pair = if dk < lk { (dk, lk) } else { (lk, dk) };
                        interferes.insert(pair);
                    }
                }
                cur.remove(&dk);
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    cur.insert((inp.space, inp.offset, inp.version));
                }
            }
        }
    }

    // Collect candidate register/temp SSA keys in deterministic RPO/appearance order and infer types
    let mut ordered_keys: Vec<SsaKey> = Vec::new();
    let mut seen_keys: BTreeSet<SsaKey> = BTreeSet::new();
    let mut key_bits: BTreeMap<SsaKey, u16> = BTreeMap::new();
    let mut key_fp: BTreeSet<SsaKey> = BTreeSet::new();
    let mut rpo = Vec::with_capacity(n);
    let mut vis = vec![false; n];
    fn dfs_rpo(zir: &ZirFunction, u: usize, vis: &mut [bool], out: &mut Vec<usize>) {
        if u >= zir.blocks.len() || vis[u] {
            return;
        }
        vis[u] = true;
        for &s in &zir.blocks[u].successors {
            dfs_rpo(zir, s, vis, out);
        }
        out.push(u);
    }
    dfs_rpo(zir, zir.entry, &mut vis, &mut rpo);
    rpo.reverse();
    for (bid, &seen) in vis.iter().enumerate() {
        if !seen {
            rpo.push(bid);
        }
    }

    for &bid in &rpo {
        for insn in &zir.blocks[bid].insns {
            let is_fp = matches!(
                insn.op,
                Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat
            ) || native_abi::scalar_vfp_width(insn).is_some();
            if let Some(out) = &insn.output
                && out.space == Space::Register
                && out.version > 0
            {
                let name = out.name.as_deref().unwrap_or("");
                let k = (out.space, out.offset, out.version);
                if is_frame_or_sp_name(name) && !sp_fp_regs_used.contains(&k) {
                    continue;
                }
                if stack_addrs.contains_key(&k) {
                    continue;
                }
                if matches!(insn.op, Op::Call | Op::CallInd)
                    && use_counts.get(&k).copied().unwrap_or(0) == 0
                {
                    continue;
                }
                key_bits
                    .entry(k)
                    .and_modify(|b| *b = (*b).max(out.size * 8))
                    .or_insert(out.size * 8);
                if is_fp {
                    key_fp.insert(k);
                }
                if seen_keys.insert(k) {
                    ordered_keys.push(k);
                }
            }
        }
    }

    // Propagate 64-bit widths through Phi/Copy nodes when any non-constant incoming edge is 64-bit.
    loop {
        let mut changed = false;
        for &bid in &rpo {
            for insn in &zir.blocks[bid].insns {
                if !matches!(insn.op, Op::Phi | Op::Copy) {
                    continue;
                }
                let Some(out) = &insn.output else {
                    continue;
                };
                if out.space != Space::Register || out.version == 0 {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                let Some(&cur_bits) = key_bits.get(&out_key) else {
                    continue;
                };
                if cur_bits >= 64 {
                    continue;
                }
                let max_in = insn
                    .inputs
                    .iter()
                    .filter(|inp| inp.space != Space::Constant && inp.version > 0)
                    .map(|inp| {
                        key_bits
                            .get(&(inp.space, inp.offset, inp.version))
                            .copied()
                            .unwrap_or(inp.size * 8)
                    })
                    .max()
                    .unwrap_or(0);
                if max_in > cur_bits {
                    key_bits.insert(out_key, max_in);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut base_groups: BTreeMap<(Space, u64), Vec<Vec<SsaKey>>> = BTreeMap::new();
    let mut canonical_key: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut canon_type: BTreeMap<String, String> = BTreeMap::new();
    let mut coalesced_types = BTreeMap::<String, TypeFact>::new();
    let mut canon_order: Vec<String> = Vec::new();
    let mut next_var_id = 0usize;

    for k in ordered_keys {
        let inferred = inferred_types
            .known_storage(k)
            .cloned()
            .map_or(TypeFact::Unknown, TypeFact::Concrete);
        let base = (k.0, k.1);
        let groups = base_groups.entry(base).or_default();
        let mut target_canon: Option<String> = None;
        for group in groups.iter_mut() {
            let pointer = matches!(inferred, TypeFact::Concrete(TypeKind::Pointer(_)));
            if key_bits[&group[0]] != key_bits[&k]
                || matches!(
                    coalesced_types[&canonical_key[&group[0]]],
                    TypeFact::Concrete(TypeKind::Pointer(_))
                ) != pointer
            {
                continue;
            }
            let conflict = group.iter().any(|&member| {
                let pair = if member < k { (member, k) } else { (k, member) };
                interferes.contains(&pair)
            });
            if !conflict {
                let existing = canonical_key[&group[0]].clone();
                let fact = coalesced_types[&existing].clone().join(inferred.clone());
                if fact == TypeFact::Conflict {
                    continue;
                }
                coalesced_types.insert(existing.clone(), fact);
                group.push(k);
                target_canon = Some(existing);
                break;
            }
        }
        let canon = match target_canon {
            Some(c) => c,
            None => {
                let c = format!("v{next_var_id}");
                next_var_id += 1;
                groups.push(vec![k]);
                canon_order.push(c.clone());
                coalesced_types.insert(c.clone(), inferred);
                c
            }
        };
        let default_ty = if key_fp.contains(&k) {
            if key_bits.get(&k).copied().unwrap_or(64) <= 32 {
                "float"
            } else {
                "double"
            }
        } else {
            match key_bits.get(&k).copied().unwrap_or(64) {
                8 => "uint8_t",
                16 => "uint16_t",
                32 => "int32_t",
                128 => "uint128_t",
                _ => "int64_t",
            }
        };
        canon_type
            .entry(canon.clone())
            .or_insert_with(|| default_ty.to_owned());
        canonical_key.insert(k, canon);
    }

    let mut ssa_names: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut local_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut local_vars: Vec<LocalVarInfo> = Vec::new();
    let mut canon_display: BTreeMap<String, String> = BTreeMap::new();

    for canon in canon_order {
        let ov = local_overrides.and_then(|m| m.get(&canon));
        let display_name = ov
            .and_then(|o| o.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(identifier)
            .unwrap_or_else(|| canon.clone());
        let c_type = ov
            .and_then(|o| o.c_type.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let inferred = match &coalesced_types[&canon] {
                    TypeFact::Concrete(ty) => render_type_name(ty),
                    _ => None,
                };
                inferred.unwrap_or_else(|| canon_type[&canon].clone())
            });
        if let Some(fields) = struct_fields_from_c_type_str(&c_type, types, ptr_bytes) {
            local_structs.insert(display_name.clone(), fields);
        }
        canon_display.insert(canon.clone(), display_name.clone());
        local_vars.push(LocalVarInfo {
            key: canon,
            display_name,
            c_type,
        });
    }

    for (ssa_k, canon) in &canonical_key {
        if let Some(disp) = canon_display.get(canon) {
            ssa_names.insert(*ssa_k, disp.clone());
        }
    }

    // Also include stack locals (inferring per-web types and applying user overrides)
    let mut stack_web_types: BTreeMap<String, String> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Store => {
                    if let (Some(ptr), Some(val)) = (insn.inputs.first(), insn.inputs.get(1))
                        && ptr.space == Space::Stack
                    {
                        let sname = stack_node_name(ptr);
                        let inferred = if val.is_ssa_trackable() && val.version > 0 {
                            inferred_types
                                .known_storage((val.space, val.offset, val.version))
                                .and_then(render_type_name)
                        } else {
                            None
                        };
                        let ty = inferred.unwrap_or_else(|| match val.size {
                            1 => "uint8_t".to_owned(),
                            2 => "uint16_t".to_owned(),
                            4 => {
                                if val.is_ssa_trackable()
                                    && val.version > 0
                                    && key_fp.contains(&(val.space, val.offset, val.version))
                                {
                                    "float".to_owned()
                                } else {
                                    "int32_t".to_owned()
                                }
                            }
                            16 => "uint128_t".to_owned(),
                            _ => {
                                if val.is_ssa_trackable()
                                    && val.version > 0
                                    && key_fp.contains(&(val.space, val.offset, val.version))
                                {
                                    "double".to_owned()
                                } else {
                                    "int64_t".to_owned()
                                }
                            }
                        });
                        stack_web_types.entry(sname).or_insert(ty);
                    }
                }
                Op::Load => {
                    if let (Some(ptr), Some(out)) = (insn.inputs.first(), insn.output.as_ref())
                        && ptr.space == Space::Stack
                    {
                        let sname = stack_node_name(ptr);
                        let inferred = if out.is_ssa_trackable() && out.version > 0 {
                            inferred_types
                                .known_storage((out.space, out.offset, out.version))
                                .and_then(render_type_name)
                        } else {
                            None
                        };
                        if let Some(ty) = inferred {
                            stack_web_types.insert(sname, ty);
                        } else {
                            stack_web_types.entry(sname).or_insert_with(|| {
                                match out.size {
                                    1 => "uint8_t",
                                    2 => "uint16_t",
                                    4 => "int32_t",
                                    16 => "uint128_t",
                                    _ => "int64_t",
                                }
                                .to_owned()
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut seen_stack_names = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    let sname = stack_node_name(node);
                    if seen_stack_names.insert(sname.clone()) {
                        let ov = local_overrides.and_then(|m| m.get(&sname));
                        let display_name = ov
                            .and_then(|o| o.name.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(identifier)
                            .unwrap_or_else(|| sname.clone());
                        let c_type = ov
                            .and_then(|o| o.c_type.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                stack_web_types
                                    .get(&sname)
                                    .cloned()
                                    .unwrap_or_else(|| "int64_t".to_owned())
                            });
                        if let Some(fields) =
                            struct_fields_from_c_type_str(&c_type, types, ptr_bytes)
                        {
                            local_structs.insert(display_name.clone(), fields);
                        }
                        local_vars.push(LocalVarInfo {
                            key: sname,
                            display_name,
                            c_type,
                        });
                    }
                }
            }
        }
    }

    (ssa_names, local_structs, local_vars)
}

fn build_stack_renames(vars: &[LocalVarInfo]) -> BTreeMap<String, String> {
    vars.iter()
        .filter(|v| v.key.starts_with("local_") && v.display_name != v.key)
        .map(|v| (v.key.clone(), v.display_name.clone()))
        .collect()
}

fn find_natural_loops(zir: &ZirFunction, dom: &DomTree) -> BTreeMap<usize, NaturalLoop> {
    let mut loops: BTreeMap<usize, NaturalLoop> = BTreeMap::new();
    for latch_block in &zir.blocks {
        for &header in &latch_block.successors {
            if header == latch_block.id || !dom.dominates(header, latch_block.id) {
                continue;
            }
            let mut body = BTreeSet::from([header]);
            let mut work = VecDeque::from([latch_block.id]);
            while let Some(node) = work.pop_front() {
                if body.insert(node)
                    && let Some(blk) = zir.blocks.get(node)
                {
                    for &pred in &blk.predecessors {
                        if !body.contains(&pred) {
                            work.push_back(pred);
                        }
                    }
                }
            }
            if let Some(existing) = loops.get_mut(&header) {
                existing.body.extend(body);
            } else {
                let exit = zir.blocks[header]
                    .successors
                    .iter()
                    .copied()
                    .find(|s| !body.contains(s));
                loops.insert(header, NaturalLoop { header, body, exit });
            }
        }
    }
    loops
}

fn is_pure_foldable(op: Op) -> bool {
    matches!(
        op,
        Op::Copy
            | Op::Load
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::UMulH
            | Op::SMulH
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::IntToFloat
            | Op::FloatToInt
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Not
            | Op::Neg
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::ZExt
            | Op::SExt
            | Op::Trunc
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe
            | Op::Select
            | Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_)
    )
}

fn zero_extended_word_writes(zir: &ZirFunction) -> BTreeSet<SsaKey> {
    use zeus_core::arch::Architecture;
    let is_gpr = |reg: &str| match zir.architecture {
        Architecture::Arm64 => {
            reg == "sp"
                || reg
                    .strip_prefix('x')
                    .is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n <= 30))
        }
        Architecture::X86_64 => zeus_arch::x86::operand_width(reg) == Some(64),
        _ => false,
    };
    let mut widths = BTreeMap::<SsaKey, u16>::new();
    for insn in zir.blocks.iter().flat_map(|block| &block.insns) {
        if let Some(output) = &insn.output
            && output.space == Space::Register
            && output.version > 0
            && output.name.as_deref().is_some_and(is_gpr)
        {
            let key = (output.space, output.offset, output.version);
            let width = widths.entry(key).or_default();
            *width = (*width).max(output.size);
        }
    }
    // Promote SSA Phi/Copy destinations to 64-bit when any incoming non-constant arm is 64-bit
    // (prevents spurious `(uint32_t)` truncation inside 64-bit loops seeded with e.g. `mov w0, #1`).
    loop {
        let mut changed = false;
        for insn in zir.blocks.iter().flat_map(|block| &block.insns) {
            if !matches!(insn.op, Op::Phi | Op::Copy) {
                continue;
            }
            let Some(output) = &insn.output else {
                continue;
            };
            if output.space != Space::Register || output.version == 0 {
                continue;
            }
            let out_key = (output.space, output.offset, output.version);
            if widths.get(&out_key).copied().unwrap_or(0) >= 8 {
                continue;
            }
            let any_wide_arm = insn.inputs.iter().any(|inp| {
                inp.space != Space::Constant
                    && inp.version > 0
                    && widths
                        .get(&(inp.space, inp.offset, inp.version))
                        .copied()
                        .unwrap_or(inp.size)
                        >= 8
            });
            if any_wide_arm {
                widths.insert(out_key, 8);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    widths
        .into_iter()
        .filter_map(|(key, width)| (width == 4).then_some(key))
        .collect()
}

#[derive(Clone)]
struct ScaledIndex {
    value: String,
    stride: u64,
}

#[derive(Clone)]
enum FoldExpr {
    Text(String),
    FieldBase {
        param: String,
        offset: u64,
        index: Option<ScaledIndex>,
        raw: String,
    },
    Scaled {
        index: ScaledIndex,
        raw: String,
    },
    StackSlot {
        name: String,
    },
    GlobalAddr {
        name: String,
    },
}

impl FoldExpr {
    fn as_value_str(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::FieldBase { raw, .. } | Self::Scaled { raw, .. } => raw.clone(),
            Self::StackSlot { name } => format!("&{name}"),
            Self::GlobalAddr { name } => format!("&{name}"),
        }
    }

    fn as_ptr_str(&self) -> &str {
        match self {
            Self::Text(s) => s,
            Self::FieldBase { raw, .. } | Self::Scaled { raw, .. } => raw,
            Self::StackSlot { name } => name,
            Self::GlobalAddr { name } => name,
        }
    }
}

#[derive(Clone)]
struct FoldedValue {
    display: FoldExpr,
    expression: ExprId,
}

struct FoldedDefinition {
    instruction: usize,
    memory_epoch: Option<usize>,
    registers: BTreeSet<u64>,
    value: FoldedValue,
}

impl FoldedValue {
    fn as_value_str(&self) -> String {
        self.display.as_value_str()
    }
}

type FoldedInputs = BTreeMap<(usize, usize), FoldedValue>;

struct Emitter<'a> {
    analysis: &'a Analysis,
    zir: &'a ZirFunction,
    dom: &'a DomTree,
    native_block_count: usize,
    protected_calls: &'a BTreeMap<u64, exceptions::CatchEdge>,
    catch_scopes: &'a [exceptions::CatchScope<'a>],
    inlined_exception_scopes: BTreeSet<usize>,
    switches: &'a BTreeMap<u64, switches::Switch>,
    decision_switches: &'a BTreeMap<usize, switches::DecisionTreeSwitch>,
    virtual_calls: &'a [VirtualCall],
    param_map: BTreeMap<String, String>,
    struct_fields: BTreeMap<String, BTreeMap<u64, String>>,
    ssa_names: BTreeMap<SsaKey, String>,
    use_counts: BTreeMap<SsaKey, usize>,
    sp_fp_regs_used: BTreeSet<SsaKey>,
    stack_addrs: BTreeMap<SsaKey, (i64, String)>,
    stack_renames: BTreeMap<String, String>,
    word_writes: BTreeSet<SsaKey>,
    loops: BTreeMap<usize, NaturalLoop>,
    active_loops: BTreeSet<usize>,
    loop_exit_stack: Vec<Option<usize>>,
    switch_loop_depth: Option<usize>,
    emitted: BTreeSet<usize>,
    events: Vec<Event>,
    expressions: RefCell<Vec<HirExpression>>,
    inferred_types: &'a FunctionTypes,
    type_library: &'a TypeLibrary,
    call_signatures: &'a BTreeMap<u64, &'a FunctionSignature>,
    unresolved_call_orders: &'a BTreeSet<u64>,
    unresolved_return: bool,
    discarded_return: bool,
    fold_arc: bool,
    arc_folded_calls: std::cell::Cell<usize>,
    resolved_witness_calls: std::cell::Cell<usize>,
}

impl<'a> Emitter<'a> {
    fn structure_windows_cleanup(
        &mut self,
        site: &ExceptionSite,
        cleanup: &exceptions::cleanup::Cleanup,
    ) {
        let Some(call) = self.events.iter().position(|event| {
            event.address == cleanup.protected_call
                && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction })
                    if matches!(instruction.op, Op::Call | Op::CallInd))
        }) else { return };
        let indent = self.events[call].indent;
        let flat = |event: &Event| {
            event.indent == indent
                && matches!(
                    event.kind,
                    EventKind::Statement(StatementKind::Instruction { .. })
                )
        };
        let start = call
            - self.events[..call]
                .iter()
                .rev()
                .take_while(|event| flat(event) && site.range.contains(&event.address))
                .count();
        let Some(cleanup_start) = self.events[call + 1..]
            .iter()
            .position(|event| cleanup.range.contains(&event.address))
            .map(|position| position + call + 1)
        else {
            return;
        };
        let flat_end = cleanup_start
            + self.events[cleanup_start..]
                .iter()
                .take_while(|event| flat(event) && cleanup.range.contains(&event.address))
                .count();
        use exceptions::cleanup::CleanupBody;
        let effect = match cleanup.body {
            CleanupBody::Inline => Op::Store,
            CleanupBody::Helper | CleanupBody::HelperWithFlag => Op::Call,
        };
        // Copies inserted on the ordinary edge can share the final instruction's
        // address. They execute after the native cleanup, even on that address.
        let Some(last_effect) = self.events[cleanup_start..flat_end].iter().rposition(|event| {
            event.address == *cleanup.range.end()
                && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction }) if instruction.op == effect)
        }) else { return };
        let cleanup_end = cleanup_start + last_effect + 1;
        if !self.events[start..cleanup_start].iter().all(flat) {
            return;
        }
        if cleanup.body == CleanupBody::HelperWithFlag {
            let [event] = &self.events[cleanup_start..cleanup_end] else {
                return;
            };
            let EventKind::Statement(StatementKind::Instruction { instruction }) = &event.kind
            else {
                return;
            };
            if instruction.op != Op::Call || instruction.operands.len() != 3 {
                return;
            }
            let Some(argument) = first_call_argument(&instruction.text) else {
                return;
            };
            let flag = self.expression(
                event.address,
                TypeFact::Concrete(TypeKind::Bool),
                ExpressionKind::WindowsAbnormalTermination,
            );
            let EventKind::Statement(StatementKind::Instruction { instruction }) =
                &mut self.events[cleanup_start].kind
            else {
                unreachable!("outlined cleanup was validated")
            };
            instruction.operands[1] = flag;
            instruction
                .text
                .replace_range(argument, "abnormal_termination()");
        }
        let mut arm = self.events[start..cleanup_end].to_vec();
        for event in &mut arm {
            event.indent += 1;
        }
        let cleanup_arm = arm.split_off(cleanup_start - start);
        self.events.splice(
            start..cleanup_end,
            std::iter::once(Event::new(
                site.range.start,
                indent,
                EventKind::Open(Region::WindowsTry {
                    exclusive_end: site.range.end,
                }),
            ))
            .chain(arm)
            .chain([
                Event::new(site.range.end, indent, EventKind::Close(None)),
                Event::new(
                    site.landing_pad,
                    indent,
                    EventKind::Open(Region::WindowsFinally {
                        landing_pad: site.landing_pad,
                        normal_start: *cleanup.range.start(),
                    }),
                ),
            ])
            .chain(cleanup_arm)
            .chain(std::iter::once(Event::new(
                site.landing_pad,
                indent,
                EventKind::Close(None),
            ))),
        );
    }

    fn emit(&mut self, address: u64, indent: usize, kind: EventKind) {
        self.events.push(Event::new(address, indent, kind));
    }

    fn statement(&mut self, address: u64, indent: usize, kind: StatementKind) {
        self.emit(address, indent, EventKind::Statement(kind));
    }

    fn open(&mut self, address: u64, indent: usize, header: Region) {
        self.emit(address, indent, EventKind::Open(header));
    }

    fn close(&mut self, address: u64, indent: usize) {
        self.emit(address, indent, EventKind::Close(None));
    }

    fn expression(&self, address: u64, ty: TypeFact, kind: ExpressionKind) -> ExprId {
        push_expression(&self.expressions, address, ty, kind)
    }

    fn operand_expression(&self, address: u64, var: &VarNode) -> ExprId {
        let bits = var.size.saturating_mul(8);
        let kind = if var.space == Space::Constant {
            ExpressionKind::Constant { value: var.offset }
        } else {
            ExpressionKind::Variable {
                name: self.fmt_var(var),
                space: var.space,
                offset: var.offset,
                version: var.version,
                bits,
            }
        };
        self.expression(address, self.inferred_types.for_value(var), kind)
    }

    fn operand_value(&self, address: u64, var: &VarNode) -> FoldedValue {
        FoldedValue {
            display: self.var_to_fold_expr(var),
            expression: self.operand_expression(address, var),
        }
    }

    fn current_loop_exit(&self) -> Option<usize> {
        self.loop_exit_stack.last().copied().flatten()
    }

    fn switch_inside_current_loop(&self) -> bool {
        self.switch_loop_depth == Some(self.loop_exit_stack.len())
    }

    fn push_block_label(&mut self, bid: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        self.statement(addr, 0, StatementKind::Label { block: bid });
    }

    fn push_edge_jump(&mut self, bid: usize, indent: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        self.statement(
            addr,
            indent,
            StatementKind::Jump {
                jump: self.edge_jump(bid),
            },
        );
    }

    fn edge_jump(&self, bid: usize) -> Jump {
        if self.active_loops.contains(&bid) {
            Jump::Continue
        } else if self.current_loop_exit() == Some(bid) && !self.switch_inside_current_loop() {
            Jump::Break
        } else {
            Jump::Block(bid)
        }
    }

    fn emit_region(
        &mut self,
        start: usize,
        stop_at: Option<usize>,
        guard_dom: Option<usize>,
        indent: usize,
    ) {
        let mut current = Some(start);
        while let Some(bid) = current {
            if Some(bid) == stop_at {
                break;
            }
            if bid != start && self.active_loops.contains(&bid) {
                self.push_edge_jump(bid, indent);
                break;
            }
            if bid != start && self.current_loop_exit() == Some(bid) {
                self.push_edge_jump(bid, indent);
                break;
            }
            if let Some(g) = guard_dom
                && bid != start
                && !self.dom.dominates(g, bid)
            {
                self.push_edge_jump(bid, indent);
                break;
            }
            if self.emitted.contains(&bid) {
                if bid != start {
                    self.push_edge_jump(bid, indent);
                }
                break;
            }
            current = self.emit_structured_block(bid, stop_at, indent);
        }
    }

    fn emit_structured_block(
        &mut self,
        bid: usize,
        stop_at: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        // Multi-block natural `while (cond) { ... }` loop
        if let Some(lp) = self.loops.get(&bid).cloned()
            && self.active_loops.insert(lp.header)
        {
            if let Some(exit) = lp.exit
                && self.zir.blocks[bid].successors.len() == 2
                && self.zir.blocks[bid]
                    .insns
                    .last()
                    .is_some_and(|insn| insn.op == Op::CBranch)
                && !self.emitted.contains(&bid)
            {
                self.emitted.insert(bid);
                self.push_block_label(bid);
                let fallthrough = self.zir.blocks[bid].successors[0];
                let taken = self.zir.blocks[bid].successors[1];
                let negate = taken == exit;
                let inside = if negate { fallthrough } else { taken };
                let header_addr = self.zir.blocks[bid].start_address;
                let branch_address = self.zir.blocks[bid]
                    .insns
                    .last()
                    .map_or(header_addr, |insn| insn.address);
                let cond = self.extract_branch_condition(bid, negate);

                if inside == bid
                    || (self.zir.blocks[inside].successors == [bid]
                        && self.zir.blocks[inside].predecessors == [bid]
                        && self.zir.blocks[inside].insns.iter().all(|insn| {
                            match (insn.op, insn.inputs.as_slice(), insn.output.as_ref()) {
                                (Op::Nop | Op::Branch, _, _) => true,
                                (Op::Copy, [source], Some(destination)) => {
                                    source.size == destination.size
                                        && self.fmt_var(source) == self.fmt_var(destination)
                                }
                                _ => false,
                            }
                        }))
                {
                    self.emitted.insert(inside);
                    self.open(header_addr, indent, Region::DoWhile);
                    self.emit_body(bid, indent + 1, true);
                    self.emit(branch_address, indent, EventKind::Close(Some(cond)));
                    self.active_loops.remove(&lp.header);
                    return Some(exit);
                }

                let header_start = self.events.len();
                self.emit_body(bid, indent, true);
                if self.events.len() == header_start {
                    self.open(header_addr, indent, Region::While { test: cond });
                } else {
                    let header = self.events.split_off(header_start);
                    let test = Predicate {
                        expression: self.expression(
                            header_addr,
                            TypeFact::Concrete(TypeKind::Bool),
                            ExpressionKind::Constant { value: 1 },
                        ),
                        text: "1".into(),
                        comparison: None,
                    };
                    self.open(header_addr, indent, Region::While { test });
                    self.events.extend(header.into_iter().map(|mut event| {
                        event.indent += 1;
                        event
                    }));
                    let exit_test = invert_predicate(&self.expressions, branch_address, cond);
                    self.statement(
                        branch_address,
                        indent + 1,
                        StatementKind::ConditionalJump {
                            test: exit_test,
                            jump: Jump::Break,
                        },
                    );
                }
                self.loop_exit_stack.push(Some(exit));
                if inside != bid {
                    self.emit_region(inside, Some(bid), Some(inside), indent + 1);
                }
                self.loop_exit_stack.pop();
                self.close(header_addr, indent);
                self.active_loops.remove(&lp.header);
                return Some(exit);
            }
            self.active_loops.remove(&lp.header);
        }

        if !self.emitted.insert(bid) {
            return None;
        }
        self.push_block_label(bid);
        let block = &self.zir.blocks[bid];
        if let Some((address, edge)) = self.protected_block(bid)
            && let [normal, handler_blocks @ ..] = block.successors.as_slice()
        {
            let scope = &self.catch_scopes[edge.scope];
            if matches!(
                scope.handlers[0].mechanism,
                ExceptionMechanism::WindowsExcept { .. }
            ) && self.active_loops.is_empty()
                && handler_blocks
                    .iter()
                    .copied()
                    .eq(edge.transfer..edge.transfer + scope.handlers.len())
                && let Some(paths) = if scope.handlers.len() == 1 {
                    self.windows_catch_paths(bid, *normal, edge, stop_at)
                } else {
                    self.nested_windows_catch_paths(bid, *normal, handler_blocks, stop_at)
                }
                && let Some(regions) = scope
                    .handlers
                    .iter()
                    .map(|site| exceptions::regions(site, scope.span.end))
                    .collect::<Option<Vec<_>>>()
            {
                let first = self.events.len();
                self.emit_body(bid, indent, false);
                if let Some(start) = self.events[first..].iter().position(|event| {
                    event.address == address
                        && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction }) if
                            matches!(instruction.op, Op::Call|Op::CallInd))
                }) {
                    let at = first + start;
                    let start = at - self.events[first..at].iter().rev().take_while(|event| {
                        scope.span.contains(&event.address)
                            && matches!(event.kind, EventKind::Statement(StatementKind::Instruction { .. }))
                    }).count();
                    let mut protected = self.events.split_off(start);
                    for event in &mut protected {
                        event.indent += regions.len();
                    }
                    let count = regions.len();
                    for (depth, (try_region, _)) in regions.iter().rev().enumerate() {
                        self.open(scope.span.start, indent + depth, try_region.clone());
                    }
                    self.events.extend(protected);
                    let mut from = 0;
                    for (index, (handler, ((_, catch_region), site))) in paths.handlers.into_iter()
                        .zip(regions.into_iter().zip(&scope.handlers)).enumerate()
                    {
                        let level = indent + count - index - 1;
                        for &block in &paths.normal[from..handler.normal_through] {
                            self.emitted.insert(block);
                            self.emit_body(block, level + 1, true);
                        }
                        from = handler.normal_through;
                        self.close(scope.span.end, level);
                        self.open(site.landing_pad, level, catch_region);
                        for block in handler.blocks {
                            self.emitted.insert(block);
                            self.emit_body(block, level + 1, true);
                        }
                        self.close(site.landing_pad, level);
                    }
                    self.inlined_exception_scopes.insert(edge.scope);
                    return paths.continuation;
                }
                return Some(*normal);
            }
            self.emit_body(bid, indent, false);
            return Some(*normal);
        }

        // Case 1: Self-loop (`do { ... } while (cond);`)
        if block.successors.contains(&bid)
            && block.successors.len() == 2
            && block
                .insns
                .last()
                .is_some_and(|insn| insn.op == Op::CBranch)
        {
            let exit = block.successors.iter().copied().find(|&s| s != bid);
            let cond = self.extract_branch_condition(bid, false);
            self.open(block.start_address, indent, Region::DoWhile);
            self.loop_exit_stack.push(exit);
            self.emit_body(bid, indent + 1, true);
            self.loop_exit_stack.pop();
            let end_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            self.emit(end_addr, indent, EventKind::Close(Some(cond)));
            return exit;
        }

        if let Some(branch_ind) = block.insns.last().filter(|i| i.op == Op::BranchInd) {
            let Some(table) = self.switches.get(&branch_ind.address) else {
                self.emit_body(bid, indent, false);
                return None;
            };
            let sel = branch_ind
                .inputs
                .first()
                .map(|v| self.fmt_var(v))
                .unwrap_or_else(|| "idx".into());
            let selector = branch_ind.inputs.first().map_or_else(
                || {
                    self.expression(
                        branch_ind.address,
                        TypeFact::Unknown,
                        ExpressionKind::Unknown,
                    )
                },
                |var| self.operand_expression(branch_ind.address, var),
            );
            let succs = &block.successors;
            let merge = self.find_multi_merge(bid, succs, stop_at).or_else(|| {
                table
                    .has_default
                    .then(|| self.find_linear_switch_exit(bid, succs, stop_at))
                    .flatten()
            });
            let mut arms = Vec::new();
            for &succ in succs {
                // Phi elimination may place incoming copies on an artificial edge block.
                let native_case = if succ >= self.native_block_count {
                    self.zir.blocks[succ].successors[0]
                } else {
                    succ
                };
                let case_addr = self.zir.blocks[native_case].start_address;
                let is_default = table.has_default && case_addr == table.bounds.out_of_range_target;
                let values = table.targets.get(&case_addr).map_or(&[][..], Vec::as_slice);
                if is_default || !values.is_empty() {
                    arms.push((succ, case_addr, values, is_default));
                }
            }
            arms.sort_by_key(|(_, _, values, is_default)| (*is_default, values.first().copied()));
            self.emit_body(bid, indent, true);
            self.open(
                branch_ind.address,
                indent,
                Region::Switch {
                    selector,
                    text: sel,
                    bounds: table.bounds.clone(),
                },
            );
            let outer_switch = self.switch_loop_depth.replace(self.loop_exit_stack.len());
            for (succ, case_addr, values, is_default) in arms {
                self.open(
                    case_addr,
                    indent + 1,
                    Region::Case {
                        values: values.to_vec(),
                        target: case_addr,
                        is_default,
                    },
                );
                let arm_start = self.events.len();
                if Some(succ) == merge {
                    // The break emitted below transfers control to the common successor.
                } else if self.active_loops.contains(&succ)
                    || self.current_loop_exit() == Some(succ)
                {
                    self.push_edge_jump(succ, indent + 2);
                } else if self.emitted.contains(&succ) || !self.dom.dominates(bid, succ) {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump {
                            jump: Jump::Block(succ),
                        },
                    );
                } else {
                    self.emit_region(succ, merge, Some(succ), indent + 2);
                }
                let ends_with_jump = self.events.len() > arm_start
                    && self.events.last().is_some_and(Event::terminates);
                if !ends_with_jump {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump { jump: Jump::Break },
                    );
                }
                self.close(case_addr, indent + 1);
            }
            self.switch_loop_depth = outer_switch;
            self.close(branch_ind.address, indent);
            return merge;
        }

        if let Some(dtree) = self.decision_switches.get(&bid) {
            self.emitted.extend(dtree.interior_blocks.iter().copied());
            let sel = strip_outer_parens(&self.var_to_fold_expr(&dtree.selector).as_value_str())
                .to_owned();
            let selector = self.operand_expression(block.start_address, &dtree.selector);
            let mut targets: Vec<usize> = dtree.cases.keys().copied().collect();
            if let Some(def) = dtree.default {
                targets.push(def);
            }
            let merge = self
                .find_multi_merge(bid, &targets, stop_at)
                .or_else(|| self.find_linear_switch_exit(bid, &targets, stop_at));

            let mut arms: Vec<(usize, u64, &[i64], bool)> = dtree
                .cases
                .iter()
                .map(|(&succ, vals)| {
                    (
                        succ,
                        self.zir.blocks[succ].start_address,
                        vals.as_slice(),
                        false,
                    )
                })
                .collect();
            if let Some(def) = dtree.default {
                arms.push((def, self.zir.blocks[def].start_address, &[], true));
            }
            arms.sort_by_key(|(_, _, vals, is_def)| (*is_def, vals.first().copied()));

            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            self.emit_body(bid, indent, true);
            self.open(
                term_addr,
                indent,
                Region::Switch {
                    selector,
                    text: sel,
                    bounds: dtree.bounds.clone(),
                },
            );
            let outer_switch = self.switch_loop_depth.replace(self.loop_exit_stack.len());
            for (succ, case_addr, values, is_default) in arms {
                self.open(
                    case_addr,
                    indent + 1,
                    Region::Case {
                        values: values.to_vec(),
                        target: case_addr,
                        is_default,
                    },
                );
                let arm_start = self.events.len();
                if Some(succ) == merge {
                    // Break transfers control to common merge point.
                } else if self.active_loops.contains(&succ)
                    || self.current_loop_exit() == Some(succ)
                {
                    self.push_edge_jump(succ, indent + 2);
                } else if self.emitted.contains(&succ) || !self.dom.dominates(bid, succ) {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump {
                            jump: Jump::Block(succ),
                        },
                    );
                } else {
                    self.emit_region(succ, merge, Some(succ), indent + 2);
                }
                let ends_with_jump = self.events.len() > arm_start
                    && self.events.last().is_some_and(Event::terminates);
                if !ends_with_jump {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump { jump: Jump::Break },
                    );
                }
                self.close(case_addr, indent + 1);
            }
            self.switch_loop_depth = outer_switch;
            self.close(term_addr, indent);
            return merge;
        }

        // Case 3: Two-way conditional branch (`if` / `if-else` / early-exit guard)
        if block.successors.len() == 2 {
            let guard = self.guard_chain(bid, stop_at);
            let (fallthrough, taken) = if let Some(chain) = &guard {
                self.emitted.extend(&chain.consumed);
                (chain.early, chain.continued)
            } else {
                (block.successors[0], block.successors[1])
            };
            let condition = |emitter: &Self, negate| match &guard {
                Some(chain) if negate => chain.inverse.clone(),
                Some(chain) => chain.test.clone(),
                None => emitter.extract_branch_condition(bid, negate),
            };
            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            let merge = self.find_merge(bid, fallthrough, taken, stop_at);

            self.emit_body(bid, indent, true);

            if (Some(taken) == merge || Some(taken) == stop_at)
                && fallthrough != taken
                && !self.emitted.contains(&fallthrough)
            {
                let cond = condition(self, true);
                let out = Some(taken);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(fallthrough, out, Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return out;
            }

            if (Some(fallthrough) == merge || Some(fallthrough) == stop_at)
                && taken != fallthrough
                && !self.emitted.contains(&taken)
            {
                let cond = condition(self, false);
                let out = Some(fallthrough);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, out, Some(taken), indent + 1);
                self.close(term_addr, indent);
                return out;
            }

            if let Some(m) = merge
                && m != taken
                && m != fallthrough
                && !self.emitted.contains(&taken)
                && !self.emitted.contains(&fallthrough)
            {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, Some(m), Some(taken), indent + 1);
                self.emit(term_addr, indent, EventKind::Else);
                self.emit_region(fallthrough, Some(m), Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return Some(m);
            }

            // Loop break/continue guards (`if (cond) { break; }` / `continue;`)
            if taken != fallthrough
                && !self.emitted.contains(&fallthrough)
                && (self.current_loop_exit() == Some(taken) || self.active_loops.contains(&taken))
            {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.push_edge_jump(taken, indent + 1);
                self.close(term_addr, indent);
                return Some(fallthrough);
            }
            if taken != fallthrough
                && !self.emitted.contains(&taken)
                && (self.current_loop_exit() == Some(fallthrough)
                    || self.active_loops.contains(&fallthrough))
            {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.push_edge_jump(fallthrough, indent + 1);
                self.close(term_addr, indent);
                return Some(taken);
            }

            // Dominated isolated early-exit arm (`return` / `noreturn` sink)
            if self.is_isolated_exit(taken, bid, fallthrough, stop_at) {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, None, Some(taken), indent + 1);
                self.close(term_addr, indent);
                return Some(fallthrough);
            }
            if self.is_isolated_exit(fallthrough, bid, taken, stop_at) {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(fallthrough, None, Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return Some(taken);
            }

            // If fallthrough is already emitted (or equals stop_at) while taken isn't, flip to keep taken inline
            if !self.emitted.contains(&taken)
                && (self.emitted.contains(&fallthrough) || Some(fallthrough) == stop_at)
            {
                let cond = condition(self, true);
                self.statement(
                    term_addr,
                    indent,
                    StatementKind::ConditionalJump {
                        test: cond,
                        jump: self.edge_jump(fallthrough),
                    },
                );
                return Some(taken);
            }

            let cond = condition(self, false);
            self.statement(
                term_addr,
                indent,
                StatementKind::ConditionalJump {
                    test: cond,
                    jump: self.edge_jump(taken),
                },
            );
            return Some(fallthrough);
        }

        // Case 4: Single successor or terminal block
        let has_succ = block.successors.len() == 1;
        self.emit_body(bid, indent, has_succ);
        if let Some(branch) = block.insns.last().filter(|insn| insn.op == Op::CBranch)
            && let [_, target] = branch.inputs.as_slice()
            && target.space == Space::Constant
            && self.is_windows_frame_branch(branch.address, target.offset)
            && block
                .successors
                .iter()
                .all(|&next| self.zir.blocks[next].start_address != target.offset)
        {
            self.statement(
                branch.address,
                indent,
                StatementKind::ConditionalJump {
                    test: self.extract_branch_condition(bid, false),
                    jump: Jump::Address(target.offset),
                },
            );
        }
        let next = block.successors.first().copied();
        if let Some(nxt) = next {
            if self.active_loops.contains(&nxt) {
                if self.switch_inside_current_loop() {
                    self.push_edge_jump(nxt, indent);
                }
                // Otherwise the enclosing loop emits an implicit back-edge.
                return None;
            }
            if self.current_loop_exit() == Some(nxt) {
                self.push_edge_jump(nxt, indent);
                return None;
            }
        }
        next
    }

    fn is_windows_frame_branch(&self, source: u64, target: u64) -> bool {
        self.analysis.layout.format == "PE"
            && pe_shared_runtime_frame(&self.analysis.bytes, &self.analysis.layout, source, target)
    }

    fn guard_chain(&self, bid: usize, stop_at: Option<usize>) -> Option<GuardChain> {
        let block = &self.zir.blocks[bid];
        if block.insns.last()?.op != Op::CBranch {
            return None;
        }
        for (&first, &early) in block.successors.iter().zip(block.successors.iter().rev()) {
            let mut continued = first;
            let mut consumed = Vec::new();
            let mut tests = vec![(bid, block.successors[1] != first)];
            let mut predecessor = bid;
            while continued != bid && continued != early && Some(continued) != stop_at {
                let child = &self.zir.blocks[continued];
                if child.predecessors != [predecessor]
                    || self.emitted.contains(&continued)
                    || self.loops.contains_key(&continued)
                    || child.insns.last().is_none_or(|insn| insn.op != Op::CBranch)
                {
                    break;
                }
                let [fallthrough, taken] = child.successors.as_slice() else {
                    break;
                };
                let (next, alternate_early) = if self.same_guard_edge(early, *taken) {
                    (*fallthrough, *taken)
                } else if self.same_guard_edge(early, *fallthrough) {
                    (*taken, *fallthrough)
                } else {
                    break;
                };
                let (_, inlined) = self.prepare_block_folding(continued);
                if child.insns[..child.insns.len() - 1]
                    .iter()
                    .enumerate()
                    .any(|(index, insn)| insn.op != Op::Nop && !inlined.contains(&index))
                {
                    break;
                }
                if next == bid || next == early || consumed.contains(&next) {
                    break;
                }
                tests.push((continued, *taken != next));
                consumed.push(continued);
                if alternate_early != early {
                    consumed.push(alternate_early);
                }
                predecessor = continued;
                continued = next;
            }
            if !consumed.is_empty() {
                return Some(GuardChain {
                    early,
                    continued,
                    consumed,
                    test: self.combine_guard_tests(&tests, false),
                    inverse: self.combine_guard_tests(&tests, true),
                });
            }
        }
        None
    }

    fn same_guard_edge(&self, left: usize, right: usize) -> bool {
        if left == right {
            return true;
        }
        let a = &self.zir.blocks[left];
        let b = &self.zir.blocks[right];
        if a.predecessors.len() != 1
            || b.predecessors.len() != 1
            || a.successors != b.successors
            || self.loops.contains_key(&left)
            || self.loops.contains_key(&right)
            || self.emitted.contains(&left)
            || self.emitted.contains(&right)
        {
            return false;
        }
        if a.successors.is_empty() {
            return a.insns.len() == 1
                && b.insns.len() == 1
                && a.insns[0].op == Op::Return
                && b.insns[0].op == Op::Return
                && a.insns[0].inputs == b.insns[0].inputs;
        }
        if a.successors.len() != 1 {
            return false;
        }
        // Phi lowering can split two edges to the same block. They can share a guard arm
        // when both edge blocks perform exactly the same copies to the same SSA storage.
        let transfers_only = |insn: &ZirInsn| matches!(insn.op, Op::Copy | Op::Branch | Op::Nop);
        a.insns.iter().all(transfers_only)
            && b.insns.iter().all(transfers_only)
            && a.insns
                .iter()
                .filter(|insn| insn.op == Op::Copy)
                .map(|insn| (&insn.output, &insn.inputs, &insn.note))
                .eq(b
                    .insns
                    .iter()
                    .filter(|insn| insn.op == Op::Copy)
                    .map(|insn| (&insn.output, &insn.inputs, &insn.note)))
    }

    fn combine_guard_tests(&self, tests: &[(usize, bool)], inverse: bool) -> Predicate {
        let mut predicates = tests
            .iter()
            .map(|&(bid, negate)| (bid, self.extract_branch_condition(bid, negate ^ inverse)));
        let (_, first) = predicates.next().expect("guard chain has a first test");
        predicates.fold(first, |left, (bid, right)| {
            let kind = if inverse {
                ExpressionKind::LogicalOr {
                    left: left.expression,
                    right: right.expression,
                }
            } else {
                ExpressionKind::LogicalAnd {
                    left: left.expression,
                    right: right.expression,
                }
            };
            let branch = self.zir.blocks[bid]
                .insns
                .last()
                .expect("conditional branch");
            let expression =
                self.expression(branch.address, TypeFact::Concrete(TypeKind::Bool), kind);
            let separator = if inverse { "||" } else { "&&" };
            Predicate {
                expression,
                text: format!("({}) {separator} ({})", left.text, right.text),
                comparison: None,
            }
        })
    }

    fn is_isolated_exit(
        &self,
        arm: usize,
        header: usize,
        other: usize,
        stop_at: Option<usize>,
    ) -> bool {
        if arm == other
            || Some(arm) == stop_at
            || self.emitted.contains(&arm)
            || !self.dom.dominates(header, arm)
        {
            return false;
        }
        let reach = self.reachable_within(arm, None);
        if reach.len() > 24
            || reach.contains(&other)
            || reach.contains(&header)
            || stop_at.is_some_and(|s| reach.contains(&s))
        {
            return false;
        }
        // Check no block reachable from `arm` exits `arm`'s dominance subgraph or jumps to an emitted block
        for &u in &reach {
            if self.emitted.contains(&u) || !self.dom.dominates(arm, u) {
                return false;
            }
            if let Some(blk) = self.zir.blocks.get(u) {
                for &succ in &blk.successors {
                    if !reach.contains(&succ) || self.emitted.contains(&succ) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn find_merge(
        &self,
        header: usize,
        left: usize,
        right: usize,
        stop_at: Option<usize>,
    ) -> Option<usize> {
        let left_reach = self.reachable_within(left, stop_at);
        let right_reach = self.reachable_within(right, stop_at);
        left_reach.iter().copied().find(|&cand| {
            cand != header && right_reach.contains(&cand) && self.dom.dominates(header, cand)
        })
    }

    fn protected_block(&self, block: usize) -> Option<(u64, exceptions::CatchEdge)> {
        self.zir.blocks[block].insns.iter().find_map(|insn| {
            if matches!(insn.op, Op::Call | Op::CallInd) {
                self.protected_calls
                    .get(&insn.address)
                    .map(|&edge| (insn.address, edge))
            } else {
                None
            }
        })
    }

    fn windows_catch_paths(
        &self,
        header: usize,
        first_normal: usize,
        edge: exceptions::CatchEdge,
        stop_at: Option<usize>,
    ) -> Option<ExceptionPaths> {
        let mut protected = BTreeSet::from([header]);
        let mut normal = Vec::new();
        let mut predecessor = header;
        let mut next = Some(first_normal);
        while let Some(block) = next {
            if normal.len() >= 64 || block == header || self.emitted.contains(&block) {
                return None;
            }
            let row = &self.zir.blocks[block];
            if Some(block) == stop_at || row.predecessors != [predecessor] {
                break;
            }
            let scoped_call = self
                .protected_block(block)
                .is_some_and(|(_, other)| other.scope == edge.scope);
            if row.insns.iter().any(|insn| match insn.op {
                Op::Call | Op::CallInd => !scoped_call,
                Op::Unimplemented | Op::BranchInd | Op::CBranch => true,
                Op::Load | Op::Store => !insn
                    .inputs
                    .first()
                    .is_some_and(|address| address.space == Space::Stack),
                _ => false,
            }) {
                return None;
            }
            next = match row.successors.as_slice() {
                [normal, transfer] if scoped_call && *transfer == edge.transfer => {
                    protected.insert(block);
                    Some(*normal)
                }
                [normal] if !scoped_call => Some(*normal),
                [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => None,
                _ => return None,
            };
            normal.push(block);
            predecessor = block;
        }
        let continuation = next;
        if continuation
            .is_some_and(|block| Some(block) != stop_at && !self.dom.dominates(header, block))
        {
            return None;
        }
        let handler_entry = &self.zir.blocks[edge.transfer];
        if handler_entry.predecessors.len() != protected.len()
            || handler_entry
                .predecessors
                .iter()
                .any(|pred| !protected.contains(pred))
        {
            return None;
        }
        let mut handler = Vec::new();
        let mut next = Some(edge.transfer);
        let mut predecessor = None;
        while next != continuation {
            let block = next?;
            if handler.len() >= 64 || self.emitted.contains(&block) || normal.contains(&block) {
                return None;
            }
            let row = &self.zir.blocks[block];
            if predecessor.is_some_and(|pred| row.predecessors != [pred]) {
                return None;
            }
            next = match row.successors.as_slice() {
                [successor]
                    if row
                        .insns
                        .last()
                        .is_none_or(|insn| !matches!(insn.op, Op::CBranch | Op::BranchInd)) =>
                {
                    Some(*successor)
                }
                [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => None,
                _ => return None,
            };
            handler.push(block);
            predecessor = Some(block);
        }
        Some(ExceptionPaths {
            handlers: vec![ExceptionHandlerPath {
                blocks: handler,
                normal_through: normal.len(),
            }],
            normal,
            continuation,
        })
    }

    fn nested_windows_catch_paths(
        &self,
        header: usize,
        first_normal: usize,
        transfers: &[usize],
        stop_at: Option<usize>,
    ) -> Option<ExceptionPaths> {
        let linear = |mut block| {
            let mut path = Vec::new();
            loop {
                if path.len() == 64 || self.emitted.contains(&block) || path.contains(&block) {
                    return None;
                }
                path.push(block);
                if Some(block) == stop_at {
                    return Some(path);
                }
                let row: &zeus_ir::ZirBlock = &self.zir.blocks[block];
                match row.successors.as_slice() {
                    [next]
                        if row
                            .insns
                            .last()
                            .is_none_or(|insn| !matches!(insn.op, Op::CBranch | Op::BranchInd)) =>
                    {
                        block = *next
                    }
                    [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => {
                        return Some(path);
                    }
                    _ => return None,
                }
            }
        };
        let frame_safe = |block| {
            let row: &zeus_ir::ZirBlock = &self.zir.blocks[block];
            row.insns.iter().all(|insn| match insn.op {
                Op::Unimplemented | Op::Call | Op::CallInd | Op::CBranch | Op::BranchInd => false,
                Op::Load | Op::Store => insn
                    .inputs
                    .first()
                    .is_some_and(|pointer| pointer.space == Space::Stack),
                _ => true,
            })
        };
        let mut normal = linear(first_normal)?;
        let mut handlers = Vec::new();
        let mut join_edges = BTreeMap::<usize, Vec<usize>>::new();
        let mut aligned_join = 0;
        for (index, &transfer) in transfers.iter().enumerate() {
            let mut path = linear(transfer)?;
            let (prefix, join) = path.iter().enumerate().find_map(|(prefix, handler)| {
                normal
                    .iter()
                    .position(|block| block == handler)
                    .map(|join| (prefix, join))
            })?;
            let continuation = normal[join];
            if prefix == 0
                || join < aligned_join
                || (Some(continuation) != stop_at && !self.dom.dominates(header, continuation))
            {
                return None;
            }
            path.truncate(prefix);
            let mut predecessor = header;
            for &block in &path {
                if self.zir.blocks[block].predecessors != [predecessor]
                    || (index + 1 < transfers.len() && !frame_safe(block))
                {
                    // An inner handler with another raising instruction needs
                    // the enclosing filter's range at that later instruction.
                    return None;
                }
                predecessor = block;
            }
            join_edges
                .entry(continuation)
                .or_default()
                .push(predecessor);
            aligned_join = join;
            handlers.push(ExceptionHandlerPath {
                blocks: path,
                normal_through: join,
            });
        }
        let continuation = normal[aligned_join];
        normal.truncate(aligned_join);
        let mut predecessor = header;
        for &block in &normal {
            let mut expected = join_edges.remove(&block).unwrap_or_default();
            expected.push(predecessor);
            if !frame_safe(block)
                || self.zir.blocks[block].predecessors.len() != expected.len()
                || self.zir.blocks[block]
                    .predecessors
                    .iter()
                    .any(|incoming| !expected.contains(incoming))
            {
                return None;
            }
            predecessor = block;
        }
        Some(ExceptionPaths {
            normal,
            handlers,
            continuation: Some(continuation),
        })
    }

    fn find_multi_merge(
        &self,
        header: usize,
        arms: &[usize],
        stop_at: Option<usize>,
    ) -> Option<usize> {
        if arms.len() < 2 {
            return None;
        }
        let mut sets: Vec<BTreeSet<usize>> = arms
            .iter()
            .map(|&a| self.reachable_within(a, stop_at).into_iter().collect())
            .collect();
        let first = sets.remove(0);
        self.reachable_within(arms[0], stop_at)
            .into_iter()
            .find(|&cand| {
                cand != header
                    && first.contains(&cand)
                    && sets.iter().all(|s| s.contains(&cand))
                    && self.dom.dominates(header, cand)
            })
    }

    /// A switch may have several returning arms and one shared linear suffix.
    /// Hoist the suffix only when every arm terminates or reaches that suffix.
    fn find_linear_switch_exit(
        &self,
        header: usize,
        arms: &[usize],
        stop_at: Option<usize>,
    ) -> Option<usize> {
        let mut visits = BTreeMap::<usize, usize>::new();
        for &arm in arms {
            let mut seen = BTreeSet::new();
            let mut block = arm;
            loop {
                if block == header
                    || self.emitted.contains(&block)
                    || self.current_loop_exit() == Some(block)
                    || self.active_loops.contains(&block)
                    || !self.dom.dominates(header, block)
                    || !seen.insert(block)
                {
                    return None;
                }
                let row = &self.zir.blocks[block];
                *visits.entry(block).or_default() += 1;
                if Some(block) == stop_at
                    || row.insns.last().is_some_and(|insn| insn.op == Op::Return)
                {
                    break;
                }
                let [next] = row.successors.as_slice() else {
                    return None;
                };
                if row
                    .insns
                    .last()
                    .is_some_and(|insn| matches!(insn.op, Op::BranchInd | Op::CBranch))
                {
                    return None;
                }
                block = *next;
            }
        }
        let mut roots = visits.iter().filter(|&(&id, &count)| {
            count > 1
                && self.zir.blocks[id]
                    .predecessors
                    .iter()
                    .all(|block| visits.get(block).is_none_or(|&visits| visits < 2))
        });
        let (&exit, _) = roots.next()?;
        roots.next().is_none().then_some(exit)
    }

    fn reachable_within(&self, start: usize, stop_at: Option<usize>) -> Vec<usize> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue = VecDeque::from([start]);
        while let Some(u) = queue.pop_front() {
            if !seen.insert(u) {
                continue;
            }
            order.push(u);
            if Some(u) == stop_at {
                continue;
            }
            if let Some(block) = self.zir.blocks.get(u) {
                for &v in &block.successors {
                    if !seen.contains(&v) {
                        queue.push_back(v);
                    }
                }
            }
        }
        order
    }

    fn prepare_block_folding(&self, bid: usize) -> (FoldedInputs, BTreeSet<usize>) {
        let block = &self.zir.blocks[bid];
        let mut definitions = BTreeMap::<SsaKey, FoldedDefinition>::new();
        let mut folded_uses = BTreeMap::<usize, usize>::new();
        let mut register_writes = BTreeMap::<u64, usize>::new();

        // Track memory dependencies of the entire folded expression.
        let mut last_mem_effect = 0usize;
        let mut folded_inputs_by_insn = FoldedInputs::new();

        for (idx, insn) in block.insns.iter().enumerate() {
            if insn.op.may_write_memory() {
                last_mem_effect = idx + 1;
            }
            let mut depends_on_memory = insn.op == Op::Load;
            let mut registers = BTreeSet::new();
            let resolved: Vec<_> = insn
                .inputs
                .iter()
                .enumerate()
                .map(|(slot, v)| {
                    if v.space == Space::Constant
                        && (native_abi::scalar_vfp_width(insn).is_some()
                            || slot < 2
                                && matches!(
                                    insn.op,
                                    Op::FAdd
                                        | Op::FSub
                                        | Op::FMul
                                        | Op::FDiv
                                        | Op::FCmp
                                        | Op::FloatToInt
                                        | Op::Arm64Flags(
                                            zeus_ir::arm64::FlagOperation::FloatCompare
                                        )
                                        | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
                                ))
                        && let Some(text) = format_float_bits(v)
                    {
                        return FoldedValue {
                            display: FoldExpr::Text(text),
                            expression: self.expression(
                                insn.address,
                                TypeFact::Concrete(TypeKind::Float { bits: v.size * 8 }),
                                ExpressionKind::Constant { value: v.offset },
                            ),
                        };
                    }
                    let key = (v.space, v.offset, v.version);
                    let widen_word = v.size == 8 && self.word_writes.contains(&key);
                    let mut resolved = if v.is_ssa_trackable()
                        && v.version > 0
                        && let Some(def) = definitions.get(&key)
                        && def
                            .memory_epoch
                            .is_none_or(|epoch| epoch == last_mem_effect)
                        && def.registers.iter().all(|reg| {
                            register_writes
                                .get(reg)
                                .is_none_or(|index| *index <= def.instruction)
                        }) {
                        depends_on_memory |= def.memory_epoch.is_some();
                        registers.extend(&def.registers);
                        *folded_uses.entry(def.instruction).or_default() += 1;
                        def.value.clone()
                    } else {
                        if v.space == Space::Register {
                            registers.insert(v.offset);
                        }
                        if widen_word {
                            let mut word = v.clone();
                            word.size = 4;
                            self.operand_value(insn.address, &word)
                        } else {
                            self.operand_value(insn.address, v)
                        }
                    };
                    if widen_word {
                        let literal = literal_copy(&self.expressions.borrow(), resolved.expression);
                        if let Some(value) = literal
                            .map(|value| u64::from(value as u32))
                            .filter(|&value| value <= i32::MAX as u64)
                        {
                            return self.operand_value(insn.address, &VarNode::constant(value, 8));
                        }
                        resolved = FoldedValue {
                            display: FoldExpr::Text(format!(
                                "(uint64_t)((uint32_t)({}))",
                                resolved.as_value_str()
                            )),
                            expression: self.expression(
                                insn.address,
                                TypeFact::Bits(64),
                                ExpressionKind::Operation {
                                    op: Op::ZExt,
                                    operands: vec![resolved.expression],
                                    note: None,
                                },
                            ),
                        };
                    }
                    resolved
                })
                .collect();

            for (slot, value) in resolved.iter().enumerate() {
                folded_inputs_by_insn.insert((idx, slot), value.clone());
            }

            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && is_pure_foldable(insn.op)
            {
                let key = (out.space, out.offset, out.version);
                let total_uses = self.use_counts.get(&key).copied().unwrap_or(0);
                if (total_uses == 1 || (out.space == Space::Temp && !depends_on_memory))
                    && let Some(display) = self.build_pure_expr(insn, &resolved)
                {
                    let ty = self.inferred_types.for_value(out);
                    let expression = self.expression(
                        insn.address,
                        ty,
                        ExpressionKind::Operation {
                            op: insn.op,
                            operands: resolved.iter().map(|value| value.expression).collect(),
                            note: insn.note.clone(),
                        },
                    );
                    definitions.insert(
                        key,
                        FoldedDefinition {
                            instruction: idx,
                            memory_epoch: depends_on_memory.then_some(last_mem_effect),
                            registers,
                            value: FoldedValue {
                                display,
                                expression,
                            },
                        },
                    );
                }
            }
            if let Some(out) = &insn.output
                && out.space == Space::Register
            {
                register_writes.insert(out.offset, idx);
            }
        }
        // A rendered local can represent multiple SSA versions. Keep a definition when any use
        // cannot inline it across a redefinition, memory effect, or basic-block boundary.
        let inline_at_def = folded_uses
            .into_iter()
            .filter_map(|(index, uses)| {
                let out = block.insns[index].output.as_ref()?;
                let total = self.use_counts.get(&(out.space, out.offset, out.version))?;
                (uses == *total).then_some(index)
            })
            .collect();
        (folded_inputs_by_insn, inline_at_def)
    }

    fn resolve_stack_name(&self, raw_slot: String) -> String {
        self.stack_renames
            .get(&raw_slot)
            .cloned()
            .unwrap_or(raw_slot)
    }

    fn var_to_fold_expr(&self, var: &VarNode) -> FoldExpr {
        if var.space == Space::Stack {
            return FoldExpr::StackSlot {
                name: self.resolve_stack_name(stack_node_name(var)),
            };
        }
        if var.is_ssa_trackable()
            && var.version > 0
            && let Some((_, sname)) = self.stack_addrs.get(&(var.space, var.offset, var.version))
        {
            return FoldExpr::StackSlot {
                name: self.resolve_stack_name(sname.clone()),
            };
        }
        if var.space == Space::Constant
            && var.offset >= 0x1000
            && self.analysis.string_at(var.offset).is_none()
            && lookup_short_rodata_cstring(self.analysis, var.offset).is_none()
            && let Some(sec) = self.analysis.layout.section(var.offset)
            && !sec.executable
        {
            let gname = self
                .analysis
                .display_name(var.offset)
                .map(identifier)
                .unwrap_or_else(|| format!("g_{:X}", var.offset));
            return FoldExpr::GlobalAddr { name: gname };
        }
        let raw = self.fmt_var(var);
        if self.struct_fields.contains_key(&raw) {
            return FoldExpr::FieldBase {
                param: raw.clone(),
                offset: 0,
                index: None,
                raw,
            };
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
            && self.struct_fields.contains_key(param)
        {
            return FoldExpr::FieldBase {
                param: param.clone(),
                offset: 0,
                index: None,
                raw,
            };
        }
        FoldExpr::Text(raw)
    }

    fn build_pure_expr(&self, insn: &ZirInsn, inputs: &[FoldedValue]) -> Option<FoldExpr> {
        let arg = |i: usize| {
            inputs
                .get(i)
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| "0".into())
        };
        match insn.op {
            Op::Copy => inputs.first().map(|value| value.display.clone()),
            Op::ZExt | Op::SExt | Op::Trunc => {
                Some(FoldExpr::Text(format_integer_conversion(insn, &arg(0))))
            }
            Op::IntToFloat => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                Some(FoldExpr::Text(format!("({ty})({})", arg(0))))
            }
            Op::FloatToInt => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let signed = insn.note.as_deref() != Some("unsigned");
                let prefix = if signed { "int" } else { "uint" };
                Some(FoldExpr::Text(format!("({prefix}{bits}_t)({})", arg(0))))
            }
            Op::Neg => Some(FoldExpr::Text(format!("-({})", arg(0)))),
            Op::Not => Some(FoldExpr::Text(format!("~({})", arg(0)))),
            Op::Load => {
                let text =
                    self.format_memory_target(&inputs.first()?.display, insn.output.as_ref()?);
                Some(FoldExpr::Text(text))
            }
            Op::Select if inputs.len() >= 3 => Some(FoldExpr::Text(format!(
                "({} ? {} : {})",
                arg(0),
                arg(1),
                arg(2)
            ))),
            Op::Add | Op::Sub if inputs.len() >= 2 => {
                let lhs = &inputs[0].display;
                let rhs = &inputs[1].display;
                let sym = binop_sym(insn.op);
                let raw = format!(
                    "({} {sym} {})",
                    self.address_bits(lhs),
                    self.address_bits(rhs)
                );
                let update = |base: &FoldExpr, other: &FoldExpr, operand| {
                    let FoldExpr::FieldBase {
                        param,
                        offset,
                        index,
                        ..
                    } = base
                    else {
                        return None;
                    };
                    let (offset, index) = if let Some(delta) = constant_offset(insn.op, operand) {
                        (offset.checked_add_signed(delta)?, index.clone())
                    } else if let FoldExpr::Scaled { index: scaled, .. } = other
                        && index.is_none()
                        && insn.op == Op::Add
                    {
                        (*offset, Some(scaled.clone()))
                    } else {
                        return None;
                    };
                    Some(FoldExpr::FieldBase {
                        param: param.clone(),
                        offset,
                        index,
                        raw: raw.clone(),
                    })
                };
                update(lhs, rhs, &insn.inputs[1])
                    .or_else(|| {
                        (insn.op == Op::Add)
                            .then(|| update(rhs, lhs, &insn.inputs[0]))
                            .flatten()
                    })
                    .or(Some(FoldExpr::Text(raw)))
            }
            Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::UMulH
            | Op::SMulH
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_) => Some(FoldExpr::Text(format_ir_intrinsic(
                insn,
                (0..inputs.len()).map(arg),
            ))),
            Op::FCmp if inputs.len() >= 2 => Some(FoldExpr::Text(format!(
                "({})",
                format_float_comparison(insn, &arg(0), &arg(1))
            ))),
            Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe
                if inputs.len() >= 2 =>
            {
                let sym = binop_sym(insn.op);
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn.inputs.first().map_or(8, |v| v.size);
                    Some(FoldExpr::Text(format!(
                        "({})",
                        normalize_cmp(&arg(0), sym, &arg(1), signed, w)
                    )))
                } else {
                    let left = format_shift_source(insn, arg(0));
                    let raw = format!("({left} {sym} {})", arg(1));
                    if let Some((operand, stride)) = scaled_operand(insn)
                        && insn.inputs[operand].size == insn.output.as_ref()?.size
                    {
                        let value = if operand == 0 { left } else { arg(operand) };
                        return Some(FoldExpr::Scaled {
                            index: ScaledIndex { value, stride },
                            raw,
                        });
                    }
                    Some(FoldExpr::Text(raw))
                }
            }
            _ => None,
        }
    }

    fn parameter_pointee(&self, name: &str) -> Option<&TypeKind> {
        let param = self
            .inferred_types
            .parameters
            .iter()
            .find(|p| p.name == name)?;
        let TypeFact::Concrete(TypeKind::Pointer(pointee)) = &param.ty else {
            return None;
        };
        self.type_library.resolve_alias(pointee)
    }

    fn address_bits(&self, expr: &FoldExpr) -> String {
        if let FoldExpr::FieldBase {
            param,
            offset: 0,
            index: None,
            raw,
        } = expr
            && self
                .parameter_pointee(param)
                .is_some_and(|ty| !matches!(ty, TypeKind::Void))
        {
            // Native address arithmetic is in bytes even for a declared pointer.
            return format!("(uintptr_t){raw}");
        }
        expr.as_value_str()
    }

    fn call_field_address(&self, target: u64, slot: usize, expr: &FoldExpr) -> Option<String> {
        let FoldExpr::FieldBase {
            param,
            offset,
            index: None,
            ..
        } = expr
        else {
            return None;
        };
        let (_, TypeKind::Pointer(expected)) =
            self.call_signatures.get(&target)?.params.get(slot)?
        else {
            return None;
        };
        let parent = self.parameter_pointee(param)?;
        let expected = self.type_library.resolve_alias(expected)?;
        if parent == expected && *offset == 0 {
            return None;
        }
        let (TypeKind::Struct { fields, .. } | TypeKind::Union { fields }) = parent else {
            return None;
        };
        let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
        let layout = compute_layout(parent, self.type_library, pointer_bytes).ok()?;
        let mut choices = fields
            .iter()
            .zip(layout.fields)
            .filter_map(|(field, shape)| {
                (shape.offset == *offset && self.type_library.resolve_alias(&field.ty)? == expected)
                    .then_some(&field.name)
            });
        let name = choices.next()?;
        choices
            .next()
            .is_none()
            .then(|| format!("&{param}->{name}"))
    }

    fn format_memory_target(&self, ptr: &FoldExpr, value: &VarNode) -> String {
        let bits = u32::from(value.size) * 8;
        let fp = match (self.inferred_types.for_value(value), bits) {
            (TypeFact::Concrete(TypeKind::Float { bits: 32 }), 32) => Some("float"),
            (TypeFact::Concrete(TypeKind::Float { bits: 64 }), 64) => Some("double"),
            _ => None,
        };
        let dereference = |raw: &str| match fp {
            Some(ty) => format!("*({ty} *)({raw})"),
            None => format_ptr_deref(raw, bits),
        };
        match ptr {
            FoldExpr::FieldBase {
                param,
                offset,
                index,
                ..
            } => {
                let pointee = self.parameter_pointee(param);
                let stride = index.as_ref().map(|index| index.stride);
                let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
                if let Some(pointee) = pointee
                    && let Some((name, _)) = resolve_member(
                        pointee,
                        *offset,
                        value.size,
                        stride,
                        self.type_library,
                        pointer_bytes,
                    )
                {
                    return if let Some(index) = index {
                        format!("{param}->{name}[{}]", index.value)
                    } else {
                        format!("{param}->{name}")
                    };
                }
                if pointee.is_none_or(|ty| matches!(ty, TypeKind::Void))
                    && index.is_none()
                    && let Some(fields) = self.struct_fields.get(param)
                    && let Some(field_name) = fields.get(offset)
                {
                    return format!("{param}->{field_name}");
                }
                dereference(ptr.as_ptr_str())
            }
            FoldExpr::StackSlot { name, .. } => name.clone(),
            FoldExpr::GlobalAddr { name } => {
                fp.map_or_else(|| name.clone(), |ty| format!("*({ty} *)&{name}"))
            }
            FoldExpr::Text(raw) | FoldExpr::Scaled { raw, .. } => dereference(raw),
        }
    }

    fn extract_branch_condition(&self, bid: usize, negate: bool) -> Predicate {
        let block = &self.zir.blocks[bid];
        if let Some((idx, branch)) = block
            .insns
            .iter()
            .enumerate()
            .rev()
            .find(|(_, insn)| insn.op == Op::CBranch)
            && let Some(var) = branch.inputs.first()
        {
            let (inputs, _) = self.prepare_block_folding(bid);
            let value = inputs
                .get(&(idx, 0))
                .cloned()
                .unwrap_or_else(|| self.operand_value(branch.address, var));
            let comparison = match self.expressions.borrow()[value.expression].kind {
                ExpressionKind::Operation {
                    op: Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe,
                    ..
                } => block.insns[..idx]
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, insn)| insn.output.as_ref() == Some(var))
                    .and_then(|(def_index, def)| {
                        Some(Comparison {
                            left: inputs.get(&(def_index, 0))?.as_value_str(),
                            right: inputs.get(&(def_index, 1))?.as_value_str(),
                            symbol: binop_sym(def.op),
                            signed: matches!(def.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe),
                            width: def.inputs.first()?.size,
                        })
                    }),
                _ => None,
            };
            let test = Predicate {
                expression: value.expression,
                text: strip_outer_parens(&value.as_value_str()).to_owned(),
                comparison,
            };
            return if negate {
                invert_predicate(&self.expressions, branch.address, test)
            } else {
                test
            };
        }
        Predicate {
            expression: self.expression(
                block.start_address,
                TypeFact::Unknown,
                ExpressionKind::Unknown,
            ),
            text: "cond".into(),
            comparison: None,
        }
    }

    fn emit_body(&mut self, bid: usize, indent: usize, skip_terminator: bool) {
        let (folded_inputs, inline_defs) = self.prepare_block_folding(bid);
        let block = &self.zir.blocks[bid];
        let insns = &block.insns;
        let last_idx = insns.len().saturating_sub(1);
        let is_exit_block = insns.last().is_some_and(|i| i.op == Op::Return);

        let mut skip_until = 0usize;
        for (idx, insn) in insns.iter().enumerate() {
            if idx < skip_until {
                continue;
            }
            if insn.op == Op::Nop {
                continue;
            }
            if skip_terminator
                && (insn.op == Op::CBranch
                    || (idx == last_idx && matches!(insn.op, Op::Branch | Op::BranchInd)))
            {
                continue;
            }
            if inline_defs.contains(&idx) || self.is_boilerplate_insn(bid, is_exit_block, insn) {
                continue;
            }
            if insn.op == Op::Store
                && let Some((consumed, call_text)) =
                    self.try_fold_memory_idiom(insns, idx, &folded_inputs)
            {
                let res = None;
                self.statement(
                    insn.address,
                    indent,
                    StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: Op::Call,
                            note: Some("folded_memory_idiom".into()),
                            result: res,
                            operands: Vec::new(),
                            text: call_text,
                            needs_review: false,
                            line_kind: LineKind::Statement,
                        },
                    },
                );
                skip_until = idx + consumed;
                continue;
            }

            if insn.op == Op::Branch
                && let Some(target) = insn.inputs.first().map(|value| value.offset)
            {
                let block = self
                    .zir
                    .blocks
                    .iter()
                    .find(|block| block.start_address == target);
                let jump = block.map(|block| self.edge_jump(block.id)).or_else(|| {
                    (self.analysis.display_name(target).is_none()
                        || self.is_windows_frame_branch(insn.address, target))
                    .then_some(Jump::Address(target))
                });
                if let Some(jump) = jump {
                    self.statement(insn.address, indent, StatementKind::Jump { jump });
                    continue;
                }
            }
            if let Some((text, line_kind)) = self.render_insn(idx, insn, &folded_inputs) {
                let result = insn
                    .output
                    .as_ref()
                    .map(|out| self.operand_expression(insn.address, out));
                let operands = insn
                    .inputs
                    .iter()
                    .enumerate()
                    .map(|(slot, var)| {
                        folded_inputs.get(&(idx, slot)).map_or_else(
                            || self.operand_expression(insn.address, var),
                            |value| value.expression,
                        )
                    })
                    .collect();
                self.statement(
                    insn.address,
                    indent,
                    StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: insn.op,
                            note: insn.note.clone(),
                            result,
                            operands,
                            text,
                            needs_review: line_kind == LineKind::Review,
                            line_kind,
                        },
                    },
                );
            }
        }
    }

    fn pointer_bytes(&self) -> u64 {
        u64::from(self.zir.architecture.bits() / 8).max(4)
    }

    fn try_fold_memory_idiom(
        &self,
        insns: &[ZirInsn],
        start: usize,
        folded: &FoldedInputs,
    ) -> Option<(usize, String)> {
        let extract_ptr = |idx: usize, slot: usize| -> Option<(String, i64)> {
            let var = insns.get(idx)?.inputs.get(slot)?;
            if var.space == Space::Stack {
                return Some(("__stack_frame".to_owned(), var.offset as i64));
            }
            if let Some(val) = folded.get(&(idx, slot)) {
                match &val.display {
                    FoldExpr::FieldBase {
                        param,
                        offset,
                        index: None,
                        ..
                    } => return Some((param.clone(), *offset as i64)),
                    FoldExpr::StackSlot { .. } => return None,
                    _ => {}
                }
            }
            let text = folded
                .get(&(idx, slot))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| self.var_to_fold_expr(var).as_value_str());
            parse_base_plus_offset(strip_outer_parens(&text))
        };

        let parse_fill_byte = |v: &VarNode| -> Option<u8> {
            if v.space != Space::Constant || !matches!(v.size, 1 | 2 | 4 | 8 | 16) {
                return None;
            }
            let b0 = (v.offset & 0xff) as u8;
            let bytes = v.size.min(8);
            for i in 1..bytes {
                if ((v.offset >> (i * 8)) & 0xff) as u8 != b0 {
                    return None;
                }
            }
            Some(b0)
        };

        let extract_load_src = |idx: usize| -> Option<(String, i64)> {
            let text = folded
                .get(&(idx, 1))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| {
                    insns
                        .get(idx)
                        .and_then(|i| i.inputs.get(1))
                        .map(|v| self.var_to_fold_expr(v).as_value_str())
                        .unwrap_or_default()
                });
            let inner = text.trim().strip_prefix('*')?;
            let inner = inner
                .trim()
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(inner)
                .trim();
            // Strip optional cast like `(uint64_t *)(...)` or `(int64_t *)...`
            let ptr_expr = if let Some(rest) = inner.strip_prefix('(')
                && let Some((_, after_cast)) = rest.split_once("*)")
            {
                strip_outer_parens(after_cast.trim())
            } else {
                strip_outer_parens(inner)
            };
            parse_base_plus_offset(ptr_expr)
        };

        let (dst_base, dst_start) = extract_ptr(start, 0)?;
        let first_val = insns[start].inputs.get(1)?;
        let first_size = i64::from(first_val.size);
        if !matches!(first_size, 4 | 8 | 16 | 32) {
            return None;
        }

        // 1. Try memset fold (consecutive stores of identical repeated byte >= 16 bytes)
        if let Some(fill_byte) = parse_fill_byte(first_val) {
            let mut end_off = dst_start + first_size;
            let mut count = 1usize;
            while let Some(next) = insns.get(start + count) {
                if next.op != Op::Store {
                    break;
                }
                let Some((nb, noff)) = extract_ptr(start + count, 0) else {
                    break;
                };
                let Some(nv) = next.inputs.get(1) else {
                    break;
                };
                if nb != dst_base || noff != end_off || parse_fill_byte(nv) != Some(fill_byte) {
                    break;
                }
                end_off += i64::from(nv.size);
                count += 1;
            }
            let total = end_off - dst_start;
            if count >= 2 && total >= 16 {
                let dst_expr = if dst_base == "__stack_frame" {
                    let sname =
                        self.resolve_stack_name(stack_node_name(insns[start].inputs.first()?));
                    format!("&{sname}")
                } else {
                    format_base_plus_offset(&dst_base, dst_start)
                };
                return Some((
                    count,
                    format!("memset({dst_expr}, 0x{fill_byte:02X}, {total});"),
                ));
            }
        }

        // 2. Try memcpy fold (consecutive stores from contiguous loads >= 16 bytes)
        if dst_base != "__stack_frame"
            && let Some((src_base, src_start)) = extract_load_src(start)
            && src_base != dst_base
        {
            let mut end_dst = dst_start + first_size;
            let mut end_src = src_start + first_size;
            let mut count = 1usize;
            while let Some(next) = insns.get(start + count) {
                if next.op != Op::Store {
                    break;
                }
                let Some((nb, noff)) = extract_ptr(start + count, 0) else {
                    break;
                };
                let Some((sb, soff)) = extract_load_src(start + count) else {
                    break;
                };
                let Some(nv) = next.inputs.get(1) else {
                    break;
                };
                if nb != dst_base || noff != end_dst || sb != src_base || soff != end_src {
                    break;
                }
                let sz = i64::from(nv.size);
                end_dst += sz;
                end_src += sz;
                count += 1;
            }
            let total = end_dst - dst_start;
            if count >= 2 && total >= 16 {
                let dst_expr = format_base_plus_offset(&dst_base, dst_start);
                let src_expr = format_base_plus_offset(&src_base, src_start);
                return Some((count, format!("memcpy({dst_expr}, {src_expr}, {total});")));
            }
        }

        None
    }

    fn is_boilerplate_insn(&self, bid: usize, is_exit_block: bool, insn: &ZirInsn) -> bool {
        if let Some(out) = &insn.output
            && let Some(name) = out.name.as_deref()
            && is_frame_or_sp_name(name)
            && out.version > 0
            && !self
                .sp_fp_regs_used
                .contains(&(out.space, out.offset, out.version))
        {
            return true;
        }
        // Suppress `&local_XX` address-materialization instructions once resolved by `stack_addrs`
        if let Some(out) = &insn.output
            && out.is_ssa_trackable()
            && out.version > 0
            && self
                .stack_addrs
                .contains_key(&(out.space, out.offset, out.version))
        {
            return true;
        }
        // Suppress entry callee-saved register spills to negative stack slots
        if bid == self.zir.entry
            && insn.op == Op::Store
            && insn.inputs.len() >= 2
            && insn.inputs[0].space == Space::Stack
            && (insn.inputs[0].offset as i64) < 0
            && insn.inputs[1].space == Space::Register
            && insn.inputs[1].version == 0
            && is_callee_saved_reg(insn.inputs[1].name.as_deref().unwrap_or(""))
        {
            return true;
        }
        // Suppress exit callee-saved register restores in Return blocks
        if is_exit_block
            && insn.op == Op::Load
            && insn
                .inputs
                .first()
                .is_some_and(|v| v.space == Space::Stack && (v.offset as i64) < 0)
            && insn
                .output
                .as_ref()
                .and_then(|v| v.name.as_deref())
                .is_some_and(is_callee_saved_reg)
        {
            return true;
        }
        false
    }

    fn render_insn(
        &self,
        idx: usize,
        insn: &ZirInsn,
        folded: &FoldedInputs,
    ) -> Option<(String, LineKind)> {
        let out = insn.output.as_ref().map(|v| self.fmt_var(v));
        let arg = |slot: usize| -> String {
            folded
                .get(&(idx, slot))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| {
                    insn.inputs
                        .get(slot)
                        .map(|v| self.var_to_fold_expr(v).as_value_str())
                        .unwrap_or_default()
                })
        };

        match insn.op {
            Op::Phi => {
                let dst = out?;
                let args: Vec<String> = insn.inputs.iter().map(|v| self.fmt_var(v)).collect();
                Some((
                    format!("{dst} = phi({});", args.join(", ")),
                    LineKind::Statement,
                ))
            }
            Op::Copy => {
                let dst = out?;
                let raw = arg(0);
                let src = strip_outer_parens(&raw);
                if dst == src {
                    return None;
                }
                Some((format!("{dst} = {src};"), LineKind::Statement))
            }
            Op::ZExt | Op::SExt | Op::Trunc => {
                let dst = out?;
                Some((
                    format!("{dst} = {};", format_integer_conversion(insn, &arg(0))),
                    LineKind::Statement,
                ))
            }
            Op::IntToFloat => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                Some((format!("{dst} = ({ty})({});", arg(0)), LineKind::Statement))
            }
            Op::FloatToInt => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let prefix = if insn.note.as_deref() == Some("unsigned") {
                    "uint"
                } else {
                    "int"
                };
                Some((
                    format!("{dst} = ({prefix}{bits}_t)({});", arg(0)),
                    LineKind::Statement,
                ))
            }
            Op::Load => {
                let dst = out?;
                let value = insn.output.as_ref()?;
                let rhs = if let Some(ptr) = folded.get(&(idx, 0)) {
                    self.format_memory_target(&ptr.display, value)
                } else {
                    self.format_memory_target(&self.var_to_fold_expr(insn.inputs.first()?), value)
                };
                Some((format!("{dst} = {rhs};"), LineKind::Statement))
            }
            Op::Store => {
                let raw = arg(1);
                let val = strip_outer_parens(&raw);
                let value = insn.inputs.get(1)?;
                let lhs = if let Some(ptr) = folded.get(&(idx, 0)) {
                    self.format_memory_target(&ptr.display, value)
                } else {
                    self.format_memory_target(&self.var_to_fold_expr(insn.inputs.first()?), value)
                };
                Some((format!("{lhs} = {val};"), LineKind::Statement))
            }
            Op::Select => {
                let dst = out?;
                Some((
                    format!("{dst} = {} ? {} : {};", arg(0), arg(1), arg(2)),
                    LineKind::Statement,
                ))
            }
            Op::FCmp => {
                let dst = out?;
                let cmp = format_float_comparison(
                    insn,
                    strip_outer_parens(&arg(0)),
                    strip_outer_parens(&arg(1)),
                );
                Some((format!("{dst} = {cmp};"), LineKind::Statement))
            }
            Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::X86Divide { .. }
            | Op::UMulH
            | Op::SMulH
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_) => {
                let dst = out?;
                let expr = format_ir_intrinsic(insn, (0..insn.inputs.len()).map(arg));
                Some((format!("{dst} = {expr};"), LineKind::Statement))
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe => {
                let dst = out?;
                let sym = binop_sym(insn.op);
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn.inputs.first().map_or(8, |v| v.size);
                    let cmp = normalize_cmp(
                        strip_outer_parens(&arg(0)),
                        sym,
                        strip_outer_parens(&arg(1)),
                        signed,
                        w,
                    );
                    Some((format!("{dst} = {cmp};"), LineKind::Statement))
                } else {
                    let left = format_shift_source(insn, arg(0));
                    Some((
                        format!("{dst} = {left} {sym} {};", arg(1)),
                        LineKind::Statement,
                    ))
                }
            }
            Op::Neg => {
                let dst = out?;
                Some((format!("{dst} = -({});", arg(0)), LineKind::Statement))
            }
            Op::Not => {
                let dst = out?;
                Some((format!("{dst} = ~({});", arg(0)), LineKind::Statement))
            }
            Op::Call => {
                let target_addr = insn.inputs.first()?.offset;
                let raw_name = self.analysis.display_name(target_addr);
                let callee = raw_name
                    .map(identifier)
                    .unwrap_or_else(|| format!("sub_{target_addr:X}"));
                let args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| {
                        let expr = folded.get(&(idx, slot)).map_or_else(
                            || self.var_to_fold_expr(&insn.inputs[slot]),
                            |value| value.display.clone(),
                        );
                        self.call_field_address(target_addr, slot - 1, &expr)
                            .unwrap_or_else(|| strip_outer_parens(&expr.as_value_str()).to_owned())
                    })
                    .collect();
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                if self.fold_arc
                    && let Some(action) = raw_name.and_then(apple_runtime::classify_arc_call)
                {
                    self.arc_folded_calls.set(self.arc_folded_calls.get() + 1);
                    return apple_runtime::render_arc_folded_call(
                        action,
                        &args,
                        out.as_deref(),
                        keep_lhs,
                    );
                }
                if let Some(rendered) = raw_name.and_then(|n| {
                    apple_runtime::try_render_swift_runtime_call(n, &args, out.as_deref(), keep_lhs)
                }) {
                    return Some(rendered);
                }
                let abi_order = if self.unresolved_call_orders.contains(&target_addr) {
                    " /* ABI register order */"
                } else {
                    ""
                };
                let call_expr = if insn.note.as_deref() == Some("resolved virtual call")
                    && let Some(vc) = self
                        .virtual_calls
                        .iter()
                        .find(|vc| vc.address == insn.address)
                {
                    if vc.class.contains("::") {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                        format!(
                            "{}({}) /* witness +0x{:X} */",
                            vc.class,
                            args.join(", "),
                            vc.slot
                        )
                    } else if let Some(recv) = args.first() {
                        let method = raw_name.map(identifier).unwrap_or_else(|| {
                            format!("slot_{}", vc.slot / self.pointer_bytes().max(1))
                        });
                        format!(
                            "{recv}->vptr->{}::{method}({}) /* +0x{:X} */",
                            vc.class,
                            args.join(", "),
                            vc.slot
                        )
                    } else {
                        format!("{callee}({}){abi_order}", args.join(", "))
                    }
                } else {
                    format!("{callee}({}){abi_order}", args.join(", "))
                };
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {call_expr};"),
                    _ => format!("{call_expr};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CallInd => {
                let target = arg(0);
                let args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                if let Some((line, kind, resolved_witness)) =
                    apple_runtime::try_render_apple_indirect_call(
                        self.analysis,
                        &target,
                        &args,
                        out.as_deref(),
                        keep_lhs,
                        self.pointer_bytes(),
                    )
                {
                    if resolved_witness {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                    }
                    return Some((line, kind));
                }
                if let Some((recv, slot)) = detect_vtable_call_expr(
                    &target,
                    args.first().map(String::as_str),
                    self.pointer_bytes(),
                ) {
                    let call_expr = format!("{recv}->vptr->slot_{slot}({})", args.join(", "));
                    let line = match (keep_lhs, out) {
                        (true, Some(dst)) => format!("{dst} = {call_expr};"),
                        _ => format!("{call_expr};"),
                    };
                    return Some((line, LineKind::Statement));
                }
                let cand_comment = insn
                    .note
                    .as_deref()
                    .and_then(|n| {
                        n.strip_prefix("wasm_call_indirect:")
                            .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                    })
                    .and_then(|rest| {
                        let mut parts = rest.split(':');
                        let tbl = parts.next()?.parse::<u32>().ok()?;
                        let ty = parts.next()?.parse::<u32>().ok()?;
                        let wasm = self.analysis.layout.wasm.as_deref()?;
                        let names: Vec<String> = wasm
                            .call_indirect_candidates(tbl, ty)
                            .into_iter()
                            .filter_map(|(_, va)| self.analysis.display_name(va).map(identifier))
                            .collect();
                        (!names.is_empty())
                            .then(|| format!(" /* candidates: {} */", names.join(", ")))
                    })
                    .unwrap_or_default();
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => {
                        format!(
                            "{dst} = call_indirect({target}, [{}]);{cand_comment}",
                            args.join(", ")
                        )
                    }
                    _ => format!(
                        "call_indirect({target}, [{}]);{cand_comment}",
                        args.join(", ")
                    ),
                };
                Some((line, LineKind::Review))
            }
            Op::Branch => {
                let target = insn.inputs.first()?.offset;
                let name = self.analysis.display_name(target)?;
                Some((format!("return {}();", identifier(name)), LineKind::Control))
            }
            Op::BranchInd => {
                let target = arg(0);
                if let Some((line, kind, resolved_witness)) =
                    apple_runtime::try_render_apple_indirect_tail_call(
                        self.analysis,
                        &target,
                        self.pointer_bytes(),
                    )
                {
                    if resolved_witness {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                    }
                    return Some((line, kind));
                }
                Some((format!("jump_indirect({target});"), LineKind::Review))
            }
            Op::Return => {
                if insn.inputs.is_empty() {
                    let text = if self.discarded_return {
                        "return; // integer result unused by recovered direct callers"
                    } else {
                        "return;"
                    };
                    return Some((text.into(), LineKind::Control));
                }
                let raw = arg(0);
                let val = strip_outer_parens(&raw);
                let formatted = if matches!(val, "0xFFFFFFFFFFFFFFFF" | "0xFFFFFFFF") {
                    "-1"
                } else {
                    val
                };
                let note = if self.unresolved_return {
                    " // return value unresolved"
                } else {
                    ""
                };
                let extra = if insn.note.as_deref() == Some(crate::thumb_abi::EXIT_VALUES) {
                    let values = insn
                        .inputs
                        .iter()
                        .enumerate()
                        .skip(1)
                        .map(|(index, value)| {
                            format!(
                                "{} = {}",
                                value.name.as_deref().unwrap_or("value"),
                                arg(index)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" /* VFP registers at return {values} */")
                } else {
                    String::new()
                };
                Some((
                    format!("return {formatted};{extra}{note}"),
                    LineKind::Control,
                ))
            }
            Op::X86InvalidOpcode => Some(("__builtin_trap();".into(), LineKind::Control)),
            Op::X86Breakpoint => Some(("__debugbreak();".into(), LineKind::Control)),
            Op::X86Direction(set) => Some((
                if set {
                    "std();".into()
                } else {
                    "cld();".into()
                },
                LineKind::Statement,
            )),
            Op::X86String {
                op,
                repeat,
                elem_bytes,
            } => Some((
                format_x86_string(op, repeat, elem_bytes),
                LineKind::Statement,
            )),
            Op::Unimplemented => {
                let note = insn.note.clone().unwrap_or_else(|| "op".into());
                Some((format!("unlifted({note:?});"), LineKind::Review))
            }
            Op::Clobber => {
                let dst = out?;
                let value = insn.note.as_deref()?;
                Some((format!("{dst} = {value};"), LineKind::Statement))
            }
            Op::CallOther => {
                let raw_name = insn
                    .note
                    .as_deref()
                    .and_then(|n| n.strip_prefix("pcodeop:"))
                    .or(insn.note.as_deref())
                    .unwrap_or("pcodeop");
                if raw_name == "wasm_unreachable" {
                    return Some((
                        "__builtin_trap(); // wasm unreachable".into(),
                        LineKind::Control,
                    ));
                }
                if raw_name == "wasm_throw" || raw_name == "wasm_throw_ref" {
                    let args: Vec<String> = (0..insn.inputs.len())
                        .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                        .collect();
                    return Some((
                        format!("__builtin_{raw_name}({});", args.join(", ")),
                        LineKind::Control,
                    ));
                }
                let mapped_name_owned: String;
                let mapped_name = match raw_name {
                    "wasm_memory_copy" => "memcpy",
                    "wasm_memory_fill" => "memset",
                    other
                        if other.starts_with("wasm_v128_")
                            || other.starts_with("wasm_i8x16_")
                            || other.starts_with("wasm_i16x8_")
                            || other.starts_with("wasm_i32x4_")
                            || other.starts_with("wasm_i64x2_")
                            || other.starts_with("wasm_f32x4_")
                            || other.starts_with("wasm_f64x2_")
                            || other == "wasm_mem_load"
                            || other == "wasm_mem_store" =>
                    {
                        mapped_name_owned = other.strip_prefix("wasm_").unwrap_or(other).to_owned();
                        mapped_name_owned.as_str()
                    }
                    other => other,
                };
                let args: Vec<String> = (0..insn.inputs.len())
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let call_expr = format!("{}({})", identifier(mapped_name), args.join(", "));
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {call_expr};"),
                    _ => format!("{call_expr};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CBranch | Op::Nop => None,
        }
    }

    fn fmt_var(&self, var: &VarNode) -> String {
        if var.space == Space::Stack {
            let sname = self.resolve_stack_name(stack_node_name(var));
            return format!("&{sname}");
        }
        if var.space == Space::Constant {
            if var.offset >= 0x1000 {
                if let Some(text) = self.analysis.string_at(var.offset) {
                    return format_c_string_literal(text);
                }
                if let Some(short) = lookup_short_rodata_cstring(self.analysis, var.offset) {
                    return format_c_string_literal(&short);
                }
                if let Some(sym) = self.analysis.display_name(var.offset) {
                    return format!("&{}", identifier(sym));
                }
                if let Some(func) = self
                    .analysis
                    .function(var.offset)
                    .filter(|f| f.start == var.offset)
                {
                    return format!("&{}", identifier(&func.name));
                }
                if let Some(sec) = self.analysis.layout.section(var.offset)
                    && !sec.executable
                {
                    return format!("&g_{:X}", var.offset);
                }
            }
            return format!("{var}");
        }
        if var.is_ssa_trackable() && var.version > 0 {
            let key = (var.space, var.offset, var.version);
            if let Some((_, sname)) = self.stack_addrs.get(&key) {
                return format!("&{}", self.resolve_stack_name(sname.clone()));
            }
            if let Some(clean) = self.ssa_names.get(&key) {
                return clean.clone();
            }
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
        {
            return param.clone();
        }
        if self.zir.architecture == zeus_core::arch::Architecture::Arm64
            && var.space == Space::Register
            && let Some(index) = var.name.as_deref().and_then(|name| name.strip_prefix('v'))
            && index.parse::<u8>().is_ok_and(|index| index <= 31)
        {
            let prefix = match var.size {
                1 => 'b',
                2 => 'h',
                4 => 's',
                8 => 'd',
                _ => 'q',
            };
            return if var.version == 0 {
                format!("{prefix}{index}")
            } else {
                format!("{prefix}{index}_{}", var.version)
            };
        }
        format!("{var}")
    }
}

fn format_ptr_deref(raw: &str, bits: u32) -> String {
    let inner = strip_outer_parens(raw);
    let ty = match bits {
        8 => "uint8_t",
        16 => "uint16_t",
        32 => "uint32_t",
        128 => "uint128_t",
        _ => "uint64_t",
    };
    let simple = inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if simple {
        format!("*({ty} *){inner}")
    } else {
        format!("*({ty} *)({inner})")
    }
}

fn is_numeric_lit(s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix('-').unwrap_or(t);
    !t.is_empty()
        && (t.starts_with("0x") || t.starts_with("0X") || t.chars().all(|c| c.is_ascii_digit()))
}

fn flip_cmp_sym(op: &str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        "==" => "==",
        "!=" => "!=",
        _ => "!=",
    }
}

fn push_expression(
    arena: &RefCell<Vec<HirExpression>>,
    address: u64,
    ty: TypeFact,
    kind: ExpressionKind,
) -> ExprId {
    let mut arena = arena.borrow_mut();
    let id = arena.len();
    arena.push(HirExpression { address, ty, kind });
    id
}

fn literal_copy(expressions: &[HirExpression], mut id: ExprId) -> Option<u64> {
    for _ in 0..16 {
        match &expressions.get(id)?.kind {
            ExpressionKind::Constant { value } => return Some(*value),
            ExpressionKind::Operation {
                op: Op::Copy,
                operands,
                note: None,
            } => {
                let [operand] = operands.as_slice() else {
                    return None;
                };
                id = *operand;
            }
            _ => return None,
        }
    }
    None
}

fn invert_predicate(
    arena: &RefCell<Vec<HirExpression>>,
    address: u64,
    mut test: Predicate,
) -> Predicate {
    test.text = if let Some(comparison) = &mut test.comparison {
        comparison.symbol = match comparison.symbol {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            "<=" => ">",
            ">=" => "<",
            ">" => "<=",
            _ => unreachable!("integer comparison"),
        };
        normalize_cmp(
            &comparison.left,
            comparison.symbol,
            &comparison.right,
            comparison.signed,
            comparison.width,
        )
    } else {
        format!("!({})", test.text)
    };
    test.expression = push_expression(
        arena,
        address,
        TypeFact::Concrete(TypeKind::Bool),
        ExpressionKind::LogicalNot {
            operand: test.expression,
        },
    );
    test
}

fn format_cmp_const(s: &str, signed: bool, _width: u16) -> &str {
    if signed && matches!(s, "0xFFFFFFFFFFFFFFFF" | "0xFFFFFFFF") {
        "-1"
    } else {
        s
    }
}

fn normalize_cmp(lhs: &str, op: &str, rhs: &str, signed: bool, width: u16) -> String {
    let (l, op_out, r) = if is_numeric_lit(lhs) && !is_numeric_lit(rhs) {
        (rhs, flip_cmp_sym(op), lhs)
    } else {
        (lhs, op, rhs)
    };
    let r_fmt = format_cmp_const(r, signed, width);
    if !signed
        && matches!(op_out, "<" | "<=" | ">" | ">=")
        && !is_numeric_lit(l)
        && !l.starts_with("(uint")
    {
        let bits = match width {
            1 => 8,
            2 => 16,
            4 => 32,
            _ => 64,
        };
        let r_cast = if is_numeric_lit(r_fmt.trim()) || r_fmt.starts_with("(uint") {
            r_fmt.to_owned()
        } else {
            format!("(uint{bits}_t)({r_fmt})")
        };
        return format!("(uint{bits}_t)({l}) {op_out} {r_cast}");
    }
    format!("{l} {op_out} {r_fmt}")
}

fn is_callee_saved_reg(name: &str) -> bool {
    matches!(
        name,
        "x19"
            | "x20"
            | "x21"
            | "x22"
            | "x23"
            | "x24"
            | "x25"
            | "x26"
            | "x27"
            | "x28"
            | "x29"
            | "x30"
            | "lr"
            | "fp"
            | "rbx"
            | "rbp"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
            | "r4"
            | "r5"
            | "r6"
            | "r7"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "ra"
            | "s0"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "s5"
            | "s6"
            | "s7"
            | "s8"
            | "s9"
            | "s10"
            | "s11"
    )
}

fn format_c_string_literal(text: &str) -> String {
    let trimmed = if text.chars().count() > 48 {
        let mut s: String = text.chars().take(45).collect();
        s.push_str("...");
        s
    } else {
        text.to_owned()
    };
    format!("{trimmed:?}")
}

fn lookup_short_rodata_cstring(analysis: &Analysis, address: u64) -> Option<String> {
    let sec = analysis.layout.section(address)?;
    if sec.executable || sec.writable {
        return None;
    }
    let name_lower = sec.name.to_ascii_lowercase();
    if !(name_lower.contains("cstring")
        || name_lower.contains("rodata")
        || name_lower.contains(".str"))
    {
        return None;
    }
    let off = analysis.layout.file_offset(address)?;
    let slice = analysis
        .bytes
        .get(off..off.saturating_add(48).min(analysis.bytes.len()))?;
    let nul = slice.iter().position(|&b| b == 0)?;
    if nul == 0 && !name_lower.contains("cstring") {
        return None;
    }
    let raw = &slice[..nul];
    if raw
        .iter()
        .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
    {
        Some(String::from_utf8_lossy(raw).into_owned())
    } else {
        None
    }
}

fn format_shift_source(insn: &ZirInsn, value: String) -> String {
    let prefix = match insn.op {
        Op::AShr => "int",
        Op::LShr | Op::Shl => "uint",
        _ => return value,
    };
    let bits = insn
        .output
        .as_ref()
        .or(insn.inputs.first())
        .map_or(64, |value| u32::from(value.size) * 8);
    format!("({prefix}{bits}_t)({value})")
}

fn format_integer_conversion(insn: &ZirInsn, value: &str) -> String {
    let input = insn
        .inputs
        .first()
        .map_or(64, |value| u32::from(value.size) * 8);
    let output = insn
        .output
        .as_ref()
        .map_or(64, |value| u32::from(value.size) * 8);
    let prefix = if insn.op == Op::SExt { "int" } else { "uint" };
    if input < output && insn.op != Op::Trunc {
        format!("({prefix}{output}_t)(({prefix}{input}_t)({value}))")
    } else {
        format!("({prefix}{output}_t)({value})")
    }
}

fn format_float_bits(value: &VarNode) -> Option<String> {
    match value.size {
        4 => {
            let bits = value.offset as u32;
            let number = f32::from_bits(bits);
            Some(if number.is_finite() {
                format!("{number:?}f")
            } else {
                format!("float_from_bits(0x{bits:08X})")
            })
        }
        8 => {
            let bits = value.offset;
            let number = f64::from_bits(bits);
            Some(if number.is_finite() {
                format!("{number:?}")
            } else {
                format!("double_from_bits(0x{bits:016X})")
            })
        }
        _ => None,
    }
}

fn format_float_comparison(insn: &ZirInsn, a: &str, b: &str) -> String {
    match insn.note.as_deref().unwrap_or("==") {
        "unordered" => format!("isunordered({a}, {b})"),
        "ordered" => format!("!isunordered({a}, {b})"),
        comparison => format!("{a} {comparison} {b}"),
    }
}

fn format_x86_string(
    op: zeus_ir::X86StringOp,
    repeat: zeus_ir::X86Repeat,
    elem_bytes: u8,
) -> String {
    match (op, repeat) {
        (zeus_ir::X86StringOp::Movs, zeus_ir::X86Repeat::Rep) => {
            format!("memcpy(rdi, rsi, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Stos, zeus_ir::X86Repeat::Rep) => {
            format!("memset(rdi, al, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Cmps, zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne) => {
            format!("memcmp(rdi, rsi, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Scas, zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne) => {
            format!("memchr_scan(rdi, al, rcx * {elem_bytes});")
        }
        _ => {
            let prefix = match repeat {
                zeus_ir::X86Repeat::None => "",
                zeus_ir::X86Repeat::Rep => "rep_",
                zeus_ir::X86Repeat::Repe => "repe_",
                zeus_ir::X86Repeat::Repne => "repne_",
            };
            let stem = match op {
                zeus_ir::X86StringOp::Movs => "movs",
                zeus_ir::X86StringOp::Stos => "stos",
                zeus_ir::X86StringOp::Lods => "lods",
                zeus_ir::X86StringOp::Scas => "scas",
                zeus_ir::X86StringOp::Cmps => "cmps",
            };
            let suffix = match elem_bytes {
                1 => "b",
                2 => "w",
                4 => "d",
                8 => "q",
                _ => "",
            };
            format!("{prefix}{stem}{suffix}();")
        }
    }
}

fn detect_vtable_call_expr<'a>(
    target: &str,
    first_arg: Option<&'a str>,
    ptr_bytes: u64,
) -> Option<(&'a str, u64)> {
    let recv = first_arg?.trim();
    if recv.is_empty() {
        return None;
    }
    let clean = strip_outer_parens(target.trim());
    // Pattern: `*((uint64_t *)(*(uint64_t *)recv + off))` or `*(...*(recv)...)`
    if !clean.contains(recv) || !clean.starts_with('*') {
        return None;
    }
    // Count pointer dereferences: at least 2 (`vptr = *this`, `fn = *(vptr + off)`)
    if clean.matches('*').count() < 2 {
        return None;
    }
    let inner_off = clean
        .rsplit_once(" + ")
        .and_then(|(_, tail)| {
            let num = tail.trim_end_matches([')', ' ']);
            if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                num.parse::<u64>().ok()
            }
        })
        .unwrap_or(0);
    let slot = inner_off / ptr_bytes.max(4);
    Some((recv, slot))
}

fn parse_base_plus_offset(expr: &str) -> Option<(String, i64)> {
    let trimmed = expr.trim();
    if let Some((base, off_str)) = trimmed.rsplit_once(" + ") {
        let off = parse_c_int(off_str)?;
        return Some((base.trim().to_owned(), off));
    }
    if let Some((base, off_str)) = trimmed.rsplit_once(" - ") {
        let off = parse_c_int(off_str)?;
        return Some((base.trim().to_owned(), -off));
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !trimmed.is_empty()
    {
        return Some((trimmed.to_owned(), 0));
    }
    None
}

fn parse_c_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

fn format_base_plus_offset(base: &str, offset: i64) -> String {
    if offset == 0 {
        base.to_owned()
    } else if offset > 0 {
        format!("(char *){base} + {offset}")
    } else {
        format!("(char *){base} - {}", offset.unsigned_abs())
    }
}

fn format_ir_intrinsic(insn: &ZirInsn, inputs: impl Iterator<Item = String>) -> String {
    use zeus_ir::simd::VectorOp;
    if let Some(bytes) = native_abi::scalar_vfp_width(insn) {
        let mut args: Vec<_> = inputs.collect();
        let name = match insn.op {
            Op::Vector(VectorOp::FSqrt(_)) => "sqrt",
            Op::Vector(VectorOp::FMSub(_)) if args.len() == 3 => {
                args[2] = format!("-({})", args[2]);
                "fma"
            }
            Op::Vector(VectorOp::FNMAdd(_)) if args.len() == 3 => {
                args[0] = format!("-({})", args[0]);
                "fma"
            }
            _ => "fma",
        };
        let suffix = if bytes == 4 { "f" } else { "" };
        return format!("{name}{suffix}({})", args.join(", "));
    }
    let name = match insn.op {
        Op::Arm64Flags(kind) => kind.name().to_owned(),
        Op::Arm64Condition(kind) => format!("arm64_{}", kind.suffix()),
        Op::X86Flags(kind) => kind.name().to_owned(),
        Op::X86Condition(kind) => format!("x86_{}", kind.suffix()),
        Op::X86Divide { signed } => format!(
            "x86_{}div{}",
            if signed { "i" } else { "" },
            insn.inputs[0].size * 8,
        ),
        Op::UAddCarry => format!("carry_out_u{}", insn.inputs[0].size * 8),
        Op::UMulH => format!("umulh_u{}", insn.inputs[0].size * 8),
        Op::SMulH => format!("smulh_i{}", insn.inputs[0].size * 8),
        Op::InsertBits => format!("insert_{}_bits", usize::from(insn.inputs[1].size) * 8),
        Op::Vector(operation) => operation.name(),
        _ => unreachable!("expected a ZIR intrinsic"),
    };
    let operands = inputs.collect::<Vec<_>>().join(", ");
    format!("{name}({operands})")
}

fn binop_sym(op: Op) -> &'static str {
    match op {
        Op::Add | Op::FAdd => "+",
        Op::Sub | Op::FSub => "-",
        Op::Mul | Op::FMul => "*",
        Op::UDiv | Op::SDiv | Op::FDiv => "/",
        Op::URem | Op::SRem => "%",
        Op::And => "&",
        Op::Or => "|",
        Op::Xor => "^",
        Op::Shl => "<<",
        Op::LShr | Op::AShr => ">>",
        Op::Eq => "==",
        Op::Ne => "!=",
        Op::ULt | Op::SLt => "<",
        Op::ULe | Op::SLe => "<=",
        _ => "?",
    }
}

fn strip_outer_parens(s: &str) -> &str {
    if s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        let mut depth = 0usize;
        for (i, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < s.len() {
                        return s;
                    }
                }
                _ => {}
            }
        }
        return &s[1..s.len() - 1];
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};
    use zeus_ir::{ZirBlock, ZirFunction, ZirInsn};

    #[test]
    fn ssa_decompiler_structures_diamond_if_else_and_folds_constants() {
        let code: &[u8] = &[
            0x83, 0xff, 0x00, // cmp edi, 0
            0x74, 0x09, // je +9 (0x400E)
            0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, 10
            0x83, 0xc0, 0x05, // add eax, 5
            0xc3, // ret
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();

        let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
        let rendered = result.pseudocode.text("check");
        assert!(
            result.ssa_folded >= 1,
            "expected constant folding:\n{rendered}"
        );
        assert!(
            rendered.contains("0xF") || rendered.contains("15"),
            "{rendered}"
        );
        assert!(rendered.contains("return 1;"), "{rendered}");
    }

    #[test]
    fn ssa_decompiler_applies_c_header_signatures_to_signal_survey() {
        let analysis = Analysis::analyze(
            Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
            None,
            None,
        )
        .unwrap();
        let mut types = TypeLibrary::default();
        types
            .load_c_header(
                "int summarize_readings(const int *samples, unsigned int count); int normalize_sample(int raw);",
            )
            .unwrap();
        let addr = analysis.by_name("_summarize_readings").unwrap();
        let result = decompile_ssa(&analysis, addr, Some(&types)).unwrap();
        assert_eq!(
            result.signature,
            "function _summarize_readings(samples, count) {"
        );
        let text = result.pseudocode.text("_summarize_readings");
        assert!(text.contains("samples"), "{text}");
        assert!(
            text.contains("_normalize_sample(") && !text.contains("_normalize_sample()"),
            "expected recovered ABI call argument:\n{text}"
        );

        // Verify `_main` now lifts cleanly with ZERO unlifted lines!
        let main_addr = analysis.by_name("_main").unwrap();
        let main_res = decompile_ssa(&analysis, main_addr, Some(&types)).unwrap();
        let main_text = main_res.pseudocode.text("_main");
        assert!(
            !main_text.contains("unlifted("),
            "expected 0 unlifted lines in _main:\n{main_text}"
        );
    }

    #[test]
    fn ssa_decompiler_recovers_struct_pointer_fields() {
        // x86-64:
        //   mov rax, qword ptr [rdi + 8]  ; 48 8B 47 08
        //   ret                           ; C3
        let code: &[u8] = &[0x48, 0x8B, 0x47, 0x08, 0xC3];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x6000,
                endian: None,
            }),
        )
        .unwrap();
        let fn_name = &analysis.functions[0].name;
        let mut types = TypeLibrary::default();
        types
            .load_c_header(&format!(
                "struct packet {{ uint32_t tag; uint64_t payload; }}; uint64_t {fn_name}(struct packet *pkt);"
            ))
            .unwrap();
        let res = decompile_ssa(&analysis, 0x6000, Some(&types)).unwrap();
        let rendered = res.pseudocode.text(fn_name);
        assert!(
            rendered.contains("pkt->payload"),
            "expected struct field deref `pkt->payload`, got:\n{rendered}"
        );
    }

    #[test]
    fn natural_loop_finder_identifies_multi_block_while_loop() {
        let mut zir = ZirFunction {
            name: "sum_loop".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                // block 0: header checks rcx < rdx else exit block 2
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::ULt,
                            output: Some(VarNode::temp(1, 1)),
                            inputs: vec![VarNode::reg("rcx", 8), VarNode::reg("rdx", 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![VarNode::temp(1, 1), VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![1],
                    successors: vec![2, 1],
                },
                // block 1: body increments rcx, jumps back to block 0
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Add,
                            output: Some(VarNode::reg("rcx", 8)),
                            inputs: vec![VarNode::reg("rcx", 8), VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1000, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0],
                    successors: vec![0],
                },
                // block 2: exit returns rax
                ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    insns: vec![ZirInsn {
                        address: 0x1020,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rax", 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![],
                },
            ],
        };
        let dom = zeus_ir::to_ssa(&mut zir);
        let loops = find_natural_loops(&zir, &dom);
        assert!(loops.contains_key(&0));
        assert_eq!(loops[&0].exit, Some(2));
        assert!(loops[&0].body.contains(&1));
    }

    #[test]
    fn ssa_decompiler_supports_local_var_rename_and_struct_type_override() {
        // x86-64 (two uses of rbx -> explicit local variable):
        //   mov rbx, qword ptr [rdi]      ; 48 8B 1F
        //   mov rax, qword ptr [rbx + 8]  ; 48 8B 43 08
        //   add rax, qword ptr [rbx]      ; 48 03 03
        //   ret                           ; C3
        let code: &[u8] = &[
            0x48, 0x8B, 0x1F, 0x48, 0x8B, 0x43, 0x08, 0x48, 0x03, 0x03, 0xC3,
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x7000,
                endian: None,
            }),
        )
        .unwrap();
        let mut types = TypeLibrary::default();
        types
            .load_c_header("struct frame { uint64_t hdr; uint64_t payload; };")
            .unwrap();
        let base_res = decompile_ssa(&analysis, 0x7000, Some(&types)).unwrap();
        assert!(
            !base_res.local_vars.is_empty(),
            "expected local_vars, got code:\n{}",
            base_res.pseudocode.text("f")
        );
        let target_key = base_res.local_vars[0].key.clone();
        let overrides = BTreeMap::from([(
            target_key,
            LocalVarOverride {
                name: Some("frm".into()),
                c_type: Some("struct frame *".into()),
            },
        )]);
        let typed = decompile_ssa_with_overrides(&analysis, 0x7000, Some(&types), Some(&overrides))
            .unwrap();
        let rendered = typed.pseudocode.text("f");
        assert!(
            rendered.contains("frm") && rendered.contains("frm->payload"),
            "expected local struct override in:\n{rendered}"
        );
    }

    #[test]
    fn ssa_decompiler_renders_x86_float_arithmetic_cleanly() {
        // addsd xmm0, xmm1       ; F2 0F 58 C1
        // cvttsd2si rax, xmm0    ; F2 48 0F 2C C0
        // ret                    ; C3
        let code: &[u8] = &[0xF2, 0x0F, 0x58, 0xC1, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0xC3];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x8000,
                endian: None,
            }),
        )
        .unwrap();
        let res = decompile_ssa(&analysis, 0x8000, None).unwrap();
        let rendered = res.pseudocode.text("fp");
        assert!(
            rendered.contains("+") && rendered.contains("int64_t"),
            "expected double FP lifting:\n{rendered}"
        );
    }

    #[test]
    fn ssa_decompiler_eliminates_duplicate_gotos_and_renders_c_derefs() {
        let analysis = Analysis::analyze(
            Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
            None,
            None,
        )
        .unwrap();
        let main_addr = analysis.by_name("_main").unwrap();
        let res = decompile_ssa(&analysis, main_addr, None).unwrap();
        let rendered = res.pseudocode.text("_main");
        assert!(!rendered.contains("load32("), "{rendered}");
        assert!(!rendered.contains("store32("), "{rendered}");
        let lines: Vec<&str> = rendered.lines().collect();
        for w in lines.windows(2) {
            if w[0].trim().starts_with("goto ") {
                assert_ne!(w[0].trim(), w[1].trim(), "duplicate goto:\n{rendered}");
            }
        }
    }

    #[test]
    fn arm64_phi_width_promotion_and_unsigned_loop_comparison() {
        // Simulates an ARM64 64-bit loop accumulator whose pre-loop seed is a 32-bit `mov w0, #1`
        // and whose exit test is `cmp x8, #1; b.hi` (Op::ULt inverted / Op::ULe).
        let rv = |name: &str, off: u64, sz: u16, ver: u32| {
            let mut v = VarNode::reg(name, sz);
            v.offset = off;
            v.version = ver;
            v
        };
        let w0_seed = rv("x0", 0, 4, 1);
        let x0_phi = rv("x0", 0, 4, 2);
        let x0_next = rv("x0", 0, 8, 3);
        let x9 = rv("x9", 72, 8, 1);
        let x8 = rv("x8", 64, 8, 1);
        let t_cond = VarNode::temp(1, 1);

        let zir = ZirFunction {
            name: "phi64_ule".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Copy,
                            output: Some(w0_seed.clone()),
                            inputs: vec![VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![],
                    successors: vec![1],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Phi,
                            output: Some(x0_phi.clone()),
                            inputs: vec![w0_seed.clone(), x0_next.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Add,
                            output: Some(x0_next.clone()),
                            inputs: vec![x0_phi.clone(), x9.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1018,
                            op: Op::ULe,
                            output: Some(t_cond.clone()),
                            inputs: vec![x8.clone(), VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x101c,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![t_cond, VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0, 1],
                    successors: vec![2, 1],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1030,
                    insns: vec![ZirInsn {
                        address: 0x1030,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x0_next],
                        note: None,
                    }],
                    predecessors: vec![1],
                    successors: vec![],
                },
            ],
        };
        let empty = Analysis::analyze(
            Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let res = decompile_zir_function(&empty, &zir, None).unwrap();
        let rendered = res.pseudocode.text("phi64_ule");
        assert!(
            !rendered.contains("(uint32_t)"),
            "64-bit Phi must not be truncated to (uint32_t):\n{rendered}"
        );
        assert!(
            rendered.contains("(uint64_t)("),
            "Op::ULe must preserve unsigned comparison cast:\n{rendered}"
        );
    }
}
