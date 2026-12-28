//! Multi-stage SSA + Structured Control-Flow Decompiler built atop `zeus-ir` and `zeus-types`.

pub(super) use crate::aggregates::{
    constant_offset, resolve_indexed_struct_member, resolve_member, scaled_operand,
};
pub(super) use crate::apple_runtime::{self, SwiftAsyncLink};
pub(super) use crate::call_graph::{self, CallGraphCoverage};
pub(super) use crate::dispatch::VirtualCall;
pub(super) use crate::exceptions;
pub(super) use crate::fingerprints::{self, MatchedPrototype};
pub(super) use crate::hir::printer::{
    binop_sym, c_int_type, flip_cmp_sym, invert_cmp_sym, normalize_cmp_typed, render_expr,
    render_for_clause, render_instruction, render_predicate, strip_outer_parens,
};
pub(super) use crate::hir::{
    Comparison, Event, EventKind, ExprId, ExpressionKind, HirExpression, HirFunction,
    Instruction as HirInstruction, Jump, ParameterOrder, Predicate, PredicateTree, Region,
    ReturnEvidence, StatementKind, cleanup_control_flow,
};
pub(super) use crate::native_abi::{
    self, CallBindings, VarargKind, format_arg_index_for_import, parse_format_specifiers,
};
pub(super) use crate::native_types::{self, FunctionTypes};
pub(super) use crate::provenance::{FunctionProvenance, ProvenanceInput, build_provenance};
pub(super) use crate::return_flow;
pub(super) use crate::sailr::{SailrStats, count_block_gotos, pre_structure_cfg};
pub(super) use crate::switches;
pub(super) use crate::value_flow::{self, ValueFlow};
pub(super) use crate::{LineKind, Pseudocode, identifier};
pub(super) use serde::{Deserialize, Serialize};
pub(super) use std::cell::RefCell;
pub(super) use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
pub(super) use std::ops::Range;
pub(super) use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
pub(super) use std::time::{Duration, Instant};
pub(super) use zeus_analysis::analysis::{Analysis, ExceptionMechanism, ExceptionSite, Graph};
pub(super) use zeus_formats::binary::pe_shared_runtime_frame;
pub(super) use zeus_ir::{
    DomTree, MemorySsa, MiddleIr, Op, Space, VarNode, ZirFunction, ZirInsn, eliminate_phis,
    lift_blocks_with_call_deltas, lift_blocks_with_frame_transfers, optimize, to_ssa,
};
pub(super) use zeus_types::{
    CallingConvention, FunctionSignature, TypeFact, TypeKind, TypeLibrary, compute_layout,
    default_convention, floating_registers, param_registers,
};

mod emitter;
mod emitter_cfg;
mod emitter_expr;
mod pipeline;
mod stack_cfg;
pub(crate) mod types_structs;

#[cfg(test)]
mod tests;

use emitter::Emitter;
#[allow(unused_imports)]
use pipeline::*;
pub(crate) use pipeline::{
    PreparedSsaFunction, default_type_library, prepare_ssa_function,
    prepare_ssa_function_with_summaries,
};
pub use pipeline::{decompile_ssa_with_options, decompile_zir_function, extract_interproc_summary};
use stack_cfg::*;
#[allow(unused_imports)]
pub(crate) use stack_cfg::{
    is_frame_or_sp_name, pointee_type_from_c_type_str, render_type_name, stack_node_name,
    struct_fields_from_c_type_str,
};
use types_structs::*;
#[allow(unused_imports)]
pub(crate) use types_structs::{
    c_preamble_std_prototype, coerce_for_target, collect_struct_field_types,
    compact_struct_def_lines, elide_identity_scalar_casts, expr_c_type, extract_struct_def_name,
    find_matching_open_paren, fuse_pointer_store_cast, is_c_preamble_std_func,
    preceding_explicit_cast, rewrite_bw_or_sub_expr, simplify_redundant_assign_rhs,
    try_format_typed_ptr_index,
};

pub(crate) fn resolve_single_jump_thunk_symbol(
    analysis: &Analysis,
    target_addr: u64,
) -> Option<&str> {
    let mut cur = target_addr;
    let mut visited = [0u64; 4];
    for hop in 0..visited.len() {
        if visited[..hop].contains(&cur) {
            break;
        }
        visited[hop] = cur;
        let func = analysis
            .function(cur)
            .filter(|f| f.start == cur && f.end.saturating_sub(f.start) <= 16)?;
        let entry = analysis.function_entry_instructions(func, 2).ok()?;
        let jmp = match entry.as_ref() {
            [j] => Some(j),
            [e, j] if e.mnemonic == "endbr64" => Some(j),
            _ => None,
        };
        let direct = jmp
            .filter(|j| j.flow == zeus_arch::decode::Flow::Jump)
            .and_then(|j| j.target)?;
        if direct == cur {
            break;
        }
        if let Some(raw) = analysis.display_name(direct).or_else(|| {
            analysis
                .layout
                .elf_got_imports
                .get(&direct)
                .map(String::as_str)
        }) && !raw.starts_with("sub_")
        {
            return Some(raw);
        }
        cur = direct;
    }
    None
}

pub(super) type SsaKey = (Space, u64, u32);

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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecompileStatus {
    #[default]
    Complete,
    Partial,
    BudgetExceeded,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterprocBudget {
    #[default]
    Full,
    Sweep,
}

#[derive(Clone, Debug)]
pub struct DecompileOptions {
    pub fold_arc: bool,
    pub enable_sailr: bool,
    pub display: crate::tokens::DisplayOverrides,
    pub deadline_ms: Option<u64>,
    pub interproc: InterprocBudget,
    /// Materialize referenced `.rodata` tables as `static const uint8_t` byte arrays.
    /// Disabled by default in interactive decompilation; enabled for standalone C compilation.
    pub inline_rodata_arrays: bool,
    /// Emit span-tagged AST tokens on each line. Disabled during bulk sweep for zero tokenization overhead.
    pub emit_tokens: bool,
    /// Compute interprocedural/intraprocedural value-range analysis (`ValueFlow`).
    pub include_value_flow: bool,
    /// Retain formatted ZIR and SSA instruction listings on `SsaDecompileResult`.
    pub emit_stage_lines: bool,
    /// Optional cooperative cancellation token checked across pipeline, coalescing, and cleanup stages.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl PartialEq for DecompileOptions {
    fn eq(&self, other: &Self) -> bool {
        self.fold_arc == other.fold_arc
            && self.enable_sailr == other.enable_sailr
            && self.display == other.display
            && self.deadline_ms == other.deadline_ms
            && self.interproc == other.interproc
            && self.inline_rodata_arrays == other.inline_rodata_arrays
            && self.emit_tokens == other.emit_tokens
            && self.include_value_flow == other.include_value_flow
            && self.emit_stage_lines == other.emit_stage_lines
            && self.cancel.as_ref().map(Arc::as_ptr) == other.cancel.as_ref().map(Arc::as_ptr)
    }
}

impl Eq for DecompileOptions {}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            fold_arc: true,
            enable_sailr: true,
            display: crate::tokens::DisplayOverrides::default(),
            deadline_ms: Some(5_000),
            interproc: InterprocBudget::Full,
            inline_rodata_arrays: false,
            emit_tokens: true,
            include_value_flow: true,
            emit_stage_lines: true,
            cancel: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SsaDecompileResult {
    pub signature: String,
    pub pseudocode: Pseudocode,
    pub status: DecompileStatus,
    pub budget_reason: Option<String>,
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
    pub provenance: FunctionProvenance,
    pub sailr_stats: SailrStats,
}

pub(super) const MAX_STAGE_IL_LINES: usize = 4096;

pub(super) fn profile_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("ZEUS_DECOMPILE_PROFILE").is_some())
}

pub(super) struct StageTimer {
    pub(super) addr: u64,
    pub(super) stage: &'static str,
    pub(super) start: Instant,
}

impl StageTimer {
    fn enter(addr: u64, stage: &'static str) -> Option<Self> {
        if profile_enabled() {
            eprintln!("[profile 0x{addr:X}] -> {stage}");
            Some(Self {
                addr,
                stage,
                start: Instant::now(),
            })
        } else {
            None
        }
    }
}

impl Drop for StageTimer {
    fn drop(&mut self) {
        eprintln!(
            "[profile 0x{:X}] <- {} ({} ms)",
            self.addr,
            self.stage,
            self.start.elapsed().as_millis()
        );
    }
}

pub(super) fn format_zir_stage_lines(func: &ZirFunction) -> Vec<(u64, String)> {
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

pub(super) fn format_hir_stage_lines(hir: &HirFunction) -> Vec<(u64, String)> {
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
            StatementKind::Declaration { c_type, name } => {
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
                let rendered = render_instruction(&hir.expressions, instruction);
                format!("{res}{:?}({ops})  // {rendered}", instruction.op)
            }
            StatementKind::Label { block } => format!("label bb_{}", block + 1),
            StatementKind::Jump { jump } => format!("jump {jump:?}"),
            StatementKind::ConditionalJump { test, jump } => {
                let txt = render_predicate(&hir.expressions, test);
                format!("br (expr#{}: {txt}) -> {jump:?}", test.expression)
            }
            StatementKind::Region {
                header,
                end_address,
                ..
            } => {
                let tag = match header {
                    Region::If { test } => {
                        let txt = render_predicate(&hir.expressions, test);
                        format!("if (expr#{}: {txt})", test.expression)
                    }
                    Region::While { test } => {
                        let txt = render_predicate(&hir.expressions, test);
                        format!("while (expr#{}: {txt})", test.expression)
                    }
                    Region::For { init, test, step } => {
                        let init_txt = render_for_clause(&hir.expressions, init);
                        let test_txt = render_predicate(&hir.expressions, test);
                        let step_txt = render_for_clause(&hir.expressions, step);
                        format!(
                            "for ({init_txt}; expr#{}: {test_txt}; {step_txt})",
                            test.expression
                        )
                    }
                    Region::DoWhile => "do-while".into(),
                    Region::Switch { selector, .. } => {
                        let txt = render_expr(&hir.expressions, *selector);
                        format!("switch (expr#{selector}: {txt})")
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
pub(crate) struct NaturalLoop {
    pub header: usize,
    pub body: BTreeSet<usize>,
    pub exit: Option<usize>,
}

pub(super) struct GuardChain {
    pub(super) early: usize,
    pub(super) continued: usize,
    pub(super) consumed: Vec<usize>,
    pub(super) test: Predicate,
    pub(super) inverse: Predicate,
}

pub(super) struct ExceptionPaths {
    pub(super) normal: Vec<usize>,
    pub(super) handlers: Vec<ExceptionHandlerPath>,
    pub(super) continuation: Option<usize>,
}

pub(super) struct ExceptionHandlerPath {
    pub(super) blocks: Vec<usize>,
    pub(super) normal_through: usize,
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

/// Decompile a recognized function with optional overrides and adversarial deobfuscation passes.
pub fn decompile_ssa_with_deobf(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
) -> Result<SsaDecompileResult, String> {
    decompile_ssa_with_pipeline(analysis, address, types, local_overrides, deobf, None)
}

/// Decompile a recognized function with optional overrides, deobfuscation passes, and verified IR transforms.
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
