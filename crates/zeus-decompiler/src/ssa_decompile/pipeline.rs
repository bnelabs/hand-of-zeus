use super::*;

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
    pub returns_void: bool,
}

pub(super) struct PreparedSsaPipeline<'a, 'b> {
    pub(super) function: &'a zeus_analysis::analysis::Function,
    pub(super) graph: Graph,
    pub(super) raw_blocks: Vec<(u64, &'b [zeus_arch::decode::Instruction], Vec<usize>)>,
    pub(super) zir: ZirFunction,
    pub(super) memory: MemorySsa,
    pub(super) stats: zeus_ir::OptStats,
    pub(super) before: usize,
    pub(super) after: usize,
    pub(super) zir_lines: Vec<(u64, String)>,
    pub(super) ssa_lines: Vec<(u64, String)>,
    pub(super) deobf_report: Option<zeus_ir::deobf::DeobfReport>,
    pub(super) switches: BTreeMap<u64, switches::Switch>,
    pub(super) decision_switches: BTreeMap<usize, switches::DecisionTreeSwitch>,
    pub(super) inferred_types: FunctionTypes,
    pub(super) calls: call_graph::CallGraph<'a>,
    pub(super) known_signature: Option<&'a FunctionSignature>,
    pub(super) parameter_order: ParameterOrder,
    pub(super) unresolved_call_orders: BTreeSet<u64>,
    pub(super) return_evidence: ReturnEvidence,
    pub(super) no_scalar_range: bool,
    pub(super) value_flow: Option<ValueFlow>,
    pub(super) catch_scopes: Vec<exceptions::CatchScope<'a>>,
    pub(super) protected_calls: BTreeMap<u64, exceptions::CatchEdge>,
    pub(super) native_block_count: usize,
    pub(super) dom: DomTree,
    pub(super) ptr_bytes: u64,
    pub(super) conv: CallingConvention,
    pub(super) abi_regs: &'static [&'static str],
    pub(super) matches: BTreeMap<u64, (String, &'a zeus_types::FingerprintedPrototype)>,
    pub(super) frame_alloc_bytes: u64,
    pub(super) vararg_hints: BTreeMap<u64, Vec<VarargKind>>,
    pub(super) prov_input: ProvenanceInput,
    pub(super) cross_jump_reverted: usize,
    pub(super) partial_reason: Option<String>,
    pub(super) unimplemented_insns: usize,
    pub(super) unresolved_indirect_branches: usize,
    pub(super) has_return_insn: bool,
    pub(super) void_by_clobber_or_uninit: bool,
    pub(super) uefi_calls: BTreeMap<u64, crate::uefi::UefiResolvedCall>,
}

fn is_decode_stub_mnemonic(mnem: &str) -> bool {
    matches!(
        mnem,
        ".byte" | ".word" | "mips16" | "i8" | "rr" | "extend" | "extend.i8"
    )
}

fn collect_expr_live_addrs(
    expressions: &[HirExpression],
    expr_id: ExprId,
    out: &mut BTreeSet<u64>,
    depth: usize,
) {
    if depth > 48 {
        return;
    }
    let Some(expr) = expressions.get(expr_id) else {
        return;
    };
    if expr.address != 0 {
        out.insert(expr.address);
    }
    match &expr.kind {
        ExpressionKind::Operation { operands, .. } => {
            for &op in operands {
                collect_expr_live_addrs(expressions, op, out, depth + 1);
            }
        }
        ExpressionKind::Cast { operand, .. } => {
            collect_expr_live_addrs(expressions, *operand, out, depth + 1);
        }
        ExpressionKind::Call { args, .. } => {
            for &a in args {
                collect_expr_live_addrs(expressions, a, out, depth + 1);
            }
        }
        ExpressionKind::LogicalAnd { left, right } | ExpressionKind::LogicalOr { left, right } => {
            collect_expr_live_addrs(expressions, *left, out, depth + 1);
            collect_expr_live_addrs(expressions, *right, out, depth + 1);
        }
        ExpressionKind::LogicalNot { operand } => {
            collect_expr_live_addrs(expressions, *operand, out, depth + 1);
        }
        ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            collect_expr_live_addrs(expressions, *cond, out, depth + 1);
            collect_expr_live_addrs(expressions, *then_val, out, depth + 1);
            collect_expr_live_addrs(expressions, *else_val, out, depth + 1);
        }
        _ => {}
    }
}

fn collect_event_live_addrs(events: &[Event], expressions: &[HirExpression]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for ev in events {
        if ev.address != 0 {
            out.insert(ev.address);
        }
        match &ev.kind {
            EventKind::Statement(StatementKind::Instruction { instruction }) => {
                if let Some(res) = instruction.result {
                    collect_expr_live_addrs(expressions, res, &mut out, 0);
                }
                for &op in &instruction.operands {
                    collect_expr_live_addrs(expressions, op, &mut out, 0);
                }
            }
            EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                collect_expr_live_addrs(expressions, test.expression, &mut out, 0);
            }
            EventKind::Open(crate::hir::Region::If { test })
            | EventKind::Open(crate::hir::Region::While { test }) => {
                collect_expr_live_addrs(expressions, test.expression, &mut out, 0);
            }
            EventKind::Open(crate::hir::Region::For { init, test, step }) => {
                if init.op != crate::hir::ForAssignOp::Nop {
                    collect_expr_live_addrs(expressions, init.target, &mut out, 0);
                    collect_expr_live_addrs(expressions, init.value, &mut out, 0);
                }
                collect_expr_live_addrs(expressions, test.expression, &mut out, 0);
                if step.op != crate::hir::ForAssignOp::Nop {
                    collect_expr_live_addrs(expressions, step.target, &mut out, 0);
                    collect_expr_live_addrs(expressions, step.value, &mut out, 0);
                }
            }
            EventKind::Open(crate::hir::Region::Switch { selector, .. }) => {
                collect_expr_live_addrs(expressions, *selector, &mut out, 0);
            }
            EventKind::Close(Some(pt)) => {
                collect_expr_live_addrs(expressions, pt.expression, &mut out, 0);
            }
            _ => {}
        }
    }
    out
}

fn collect_hir_live_addrs(hir: &HirFunction) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for (stmt_id, _, _) in hir.walk() {
        let stmt = &hir.statements[stmt_id];
        if stmt.address != 0 {
            out.insert(stmt.address);
        }
        match &stmt.kind {
            StatementKind::Instruction { instruction } => {
                if let Some(res) = instruction.result {
                    collect_expr_live_addrs(&hir.expressions, res, &mut out, 0);
                }
                for &op in &instruction.operands {
                    collect_expr_live_addrs(&hir.expressions, op, &mut out, 0);
                }
            }
            StatementKind::ConditionalJump { test, .. } => {
                collect_expr_live_addrs(&hir.expressions, test.expression, &mut out, 0);
            }
            StatementKind::Region {
                header,
                alternative,
                post_test,
                ..
            } => {
                if let Some(alt) = alternative
                    && alt.address != 0
                {
                    out.insert(alt.address);
                }
                match header {
                    crate::hir::Region::If { test } | crate::hir::Region::While { test } => {
                        collect_expr_live_addrs(&hir.expressions, test.expression, &mut out, 0);
                    }
                    crate::hir::Region::For { init, test, step } => {
                        if init.op != crate::hir::ForAssignOp::Nop {
                            collect_expr_live_addrs(&hir.expressions, init.target, &mut out, 0);
                            collect_expr_live_addrs(&hir.expressions, init.value, &mut out, 0);
                        }
                        collect_expr_live_addrs(&hir.expressions, test.expression, &mut out, 0);
                        if step.op != crate::hir::ForAssignOp::Nop {
                            collect_expr_live_addrs(&hir.expressions, step.target, &mut out, 0);
                            collect_expr_live_addrs(&hir.expressions, step.value, &mut out, 0);
                        }
                    }
                    crate::hir::Region::Switch { selector, .. } => {
                        collect_expr_live_addrs(&hir.expressions, *selector, &mut out, 0);
                    }
                    _ => {}
                }
                if let Some(pt) = post_test {
                    collect_expr_live_addrs(&hir.expressions, pt.expression, &mut out, 0);
                }
            }
            _ => {}
        }
    }
    out
}

fn collect_candidate_indirect_branches(zir: &ZirFunction) -> BTreeSet<u64> {
    let mut addrs = BTreeSet::new();
    for block in &zir.blocks {
        if block.successors.len() <= 1
            && let Some(last) = block.insns.last()
            && last.op == Op::BranchInd
        {
            addrs.insert(last.address);
        }
    }
    addrs
}

fn count_unresolved_indirect_branches(
    zir: &ZirFunction,
    candidates: &BTreeSet<u64>,
    switches: &BTreeMap<u64, switches::Switch>,
    virtual_calls: &[crate::dispatch::VirtualCall],
) -> usize {
    let mut visited = vec![false; zir.blocks.len()];
    let mut queue = VecDeque::new();
    if zir.entry < zir.blocks.len() {
        visited[zir.entry] = true;
        queue.push_back(zir.entry);
    }
    let mut unresolved = BTreeSet::new();
    while let Some(bid) = queue.pop_front() {
        let block = &zir.blocks[bid];
        if block.successors.len() <= 1
            && let Some(last) = block.insns.last()
            && last.op == Op::BranchInd
            && !switches.contains_key(&last.address)
            && !virtual_calls.iter().any(|vc| vc.address == last.address)
        {
            unresolved.insert(last.address);
        }
        for insn in &block.insns {
            if candidates.contains(&insn.address)
                && !switches.contains_key(&insn.address)
                && !virtual_calls.iter().any(|vc| vc.address == insn.address)
                && (insn.op == Op::BranchInd
                    || (insn.op == Op::CallInd && insn.note.as_deref() == Some("tail call")))
            {
                unresolved.insert(insn.address);
            }
        }
        for &succ in &block.successors {
            if succ < visited.len() && !visited[succ] {
                visited[succ] = true;
                queue.push_back(succ);
            }
        }
    }
    unresolved.len()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_decompile_status(
    analysis: &Analysis,
    arch: zeus_core::arch::Architecture,
    func_start: u64,
    partial_reason: Option<String>,
    unimplemented_insns: usize,
    unresolved_indirect_branches: usize,
    has_return_insn: bool,
    pseudocode: &Pseudocode,
    provenance: &FunctionProvenance,
) -> (DecompileStatus, Option<String>) {
    let mut reasons: Vec<String> = Vec::new();
    let mut push_unique = |tag: String| {
        if !tag.is_empty() && !reasons.iter().any(|existing| existing == &tag) {
            reasons.push(tag);
        }
    };
    if let Some(reason) = partial_reason {
        for part in reason.split(';').map(str::trim) {
            push_unique(part.to_owned());
        }
    }
    if analysis.layout.elf_micromips
        && matches!(
            arch,
            zeus_core::arch::Architecture::Mips32 | zeus_core::arch::Architecture::Mips64
        )
    {
        push_unique("micromips_ase_unsupported".into());
    }
    if unimplemented_insns > 0 {
        push_unique(format!("unmodeled_instructions:{unimplemented_insns}"));
    }
    if provenance.summary.opaque > 0 {
        push_unique(format!("opaque_instructions:{}", provenance.summary.opaque));
    }
    if provenance.summary.unaccounted > 0 {
        push_unique(format!(
            "unaccounted_instructions:{}",
            provenance.summary.unaccounted
        ));
    }
    if pseudocode.review > 0 {
        push_unique(format!("needs_review_lines:{}", pseudocode.review));
    }
    if analysis.is_body_capped(func_start) {
        push_unique("function_decode_budget_capped".into());
    }
    if unresolved_indirect_branches > 0 {
        push_unique(format!(
            "unresolved_indirect_branches:{unresolved_indirect_branches}"
        ));
    }
    if pseudocode.lines.is_empty()
        && (pseudocode.instructions == 0
            || !has_return_insn
            || unimplemented_insns > 0
            || provenance.summary.opaque > 0
            || (provenance.summary.total_instructions > 0
                && provenance.summary.eliminated_never_executed
                    == provenance.summary.total_instructions))
    {
        push_unique("empty_body_unmodeled_or_decode_failed".into());
    }
    if reasons.is_empty() {
        (DecompileStatus::Complete, None)
    } else {
        (DecompileStatus::Partial, Some(reasons.join("; ")))
    }
}

pub(super) enum PipelineOutcome<'a, 'b> {
    Ready(Box<PreparedSsaPipeline<'a, 'b>>),
    BudgetExceeded {
        function: &'a zeus_analysis::analysis::Function,
        reason: String,
    },
}

pub(super) fn deadline_exceeded(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

pub(super) fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

pub(super) fn budget_exceeded_result(
    function: &zeus_analysis::analysis::Function,
    reason: String,
) -> SsaDecompileResult {
    let signature = Pseudocode::signature(&function.name);
    let line_text = format!("/* decompilation budget exceeded during {reason} */");
    let lines = vec![crate::Line {
        address: function.start,
        indent: 1,
        text: line_text,
        kind: LineKind::Review,
        tokens: Vec::new(),
    }];
    let hir = HirFunction {
        name: function.name.clone(),
        address: function.start,
        parameters: Vec::new(),
        return_type: TypeFact::Unknown,
        declared_signature: false,
        parameter_order: ParameterOrder::RegisterOrder,
        return_evidence: ReturnEvidence::Unresolved { register: None },
        aggregate_layouts: Vec::new(),
        stack_var_offsets: BTreeMap::new(),
        body: Vec::new(),
        statements: Vec::new(),
        expressions: Vec::new(),
    };
    let pseudocode = Pseudocode {
        lines,
        instructions: 0,
        blocks: 0,
        review: 1,
        signature: Some(signature.clone()),
    };
    let provenance = build_provenance(ProvenanceInput::default(), &hir, &pseudocode);
    SsaDecompileResult {
        signature,
        pseudocode,
        status: DecompileStatus::BudgetExceeded,
        budget_reason: Some(reason),
        zir_instructions_before: 0,
        zir_instructions_after: 0,
        ssa_folded: 0,
        ssa_eliminated: 0,
        memory: MemorySsa::default(),
        value_flow: None,
        virtual_calls: Vec::new(),
        call_graph: CallGraphCoverage::default(),
        matched_prototype: None,
        exception_sites: None,
        hir,
        local_vars: Vec::new(),
        deobf_report: None,
        arc_folded_calls: 0,
        resolved_witness_calls: 0,
        swift_async_links: Vec::new(),
        zir_lines: Vec::new(),
        ssa_lines: Vec::new(),
        hir_lines: Vec::new(),
        provenance,
        sailr_stats: SailrStats::default(),
    }
}

pub(super) fn collect_reachable_addrs(zir: &ZirFunction) -> BTreeSet<u64> {
    let mut visited = vec![false; zir.blocks.len()];
    let mut addrs = BTreeSet::new();
    let mut q = VecDeque::new();
    if zir.entry < zir.blocks.len() {
        visited[zir.entry] = true;
        q.push_back(zir.entry);
    }
    while let Some(bid) = q.pop_front() {
        for insn in &zir.blocks[bid].insns {
            if insn.address != 0 {
                addrs.insert(insn.address);
            }
        }
        for &succ in &zir.blocks[bid].successors {
            if succ < zir.blocks.len() && !visited[succ] {
                visited[succ] = true;
                q.push_back(succ);
            }
        }
    }
    addrs
}

pub(super) fn normalize_import_name_for_vararg(raw: &str) -> &str {
    let s = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    let s = s.strip_prefix('_').unwrap_or(s);
    s.split('$').next().unwrap_or(s)
}

pub(super) fn collect_vararg_format_hints(
    analysis: &Analysis,
    library: &TypeLibrary,
    lifted: &ZirFunction,
    conv: CallingConvention,
    abi_regs: &[&str],
    variadic: &mut BTreeSet<u64>,
    fixed_vararg_arities: &mut BTreeMap<u64, usize>,
) -> BTreeMap<u64, Vec<VarargKind>> {
    let mut hints = BTreeMap::new();
    if lifted.blocks.is_empty() || abi_regs.is_empty() {
        return hints;
    }
    let addr_mask = if lifted.architecture.bits() == 32 {
        0xFFFF_FFFFu64
    } else {
        u64::MAX
    };
    let canon_reg = |name: &str| -> String {
        match lifted.architecture {
            zeus_core::arch::Architecture::Arm64 => zeus_ir::arm64::canonical_register(name),
            zeus_core::arch::Architecture::Mips32 | zeus_core::arch::Architecture::Mips64 => {
                name.strip_prefix('$').unwrap_or(name).to_owned()
            }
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

    let mut out_vals: Vec<Option<BTreeMap<String, Vec<u64>>>> = vec![None; lifted.blocks.len()];
    for &bid in &order {
        let block = &lifted.blocks[bid];
        let mut reg_vals = if block.predecessors.len() == 1 {
            out_vals
                .get(block.predecessors[0])
                .and_then(|o| o.clone())
                .unwrap_or_default()
        } else if block.predecessors.len() > 1 {
            let mut merged: Option<BTreeMap<String, Vec<u64>>> = None;
            for &p in &block.predecessors {
                let Some(pm) = out_vals.get(p).and_then(|o| o.as_ref()) else {
                    continue;
                };
                merged = Some(match merged {
                    None => pm.clone(),
                    Some(mut acc) => {
                        acc.retain(|k, vals| {
                            let Some(pvals) = pm.get(k) else {
                                return false;
                            };
                            for &v in pvals {
                                if !vals.contains(&v) {
                                    vals.push(v);
                                }
                            }
                            vals.len() <= 4
                        });
                        acc
                    }
                });
            }
            merged.unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        for insn in &block.insns {
            match insn.op {
                Op::Call => {
                    if let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
                    {
                        let raw_import_name = analysis
                            .display_name(target.offset)
                            .or_else(|| {
                                analysis
                                    .layout
                                    .elf_got_imports
                                    .get(&target.offset)
                                    .map(String::as_str)
                            })
                            .or_else(|| {
                                super::resolve_single_jump_thunk_symbol(analysis, target.offset)
                            });
                        let import_fmt = raw_import_name.and_then(|name| {
                            let norm = normalize_import_name_for_vararg(name);
                            library
                                .get_function_with_builtins(name)
                                .or_else(|| library.get_function_with_builtins(norm))
                                .and_then(|sig| {
                                    sig.format_arg_index.map(|i| {
                                        let is_scanf = matches!(
                                            norm,
                                            "scanf"
                                                | "fscanf"
                                                | "sscanf"
                                                | "vscanf"
                                                | "vfscanf"
                                                | "vsscanf"
                                                | "scanf_s"
                                                | "fscanf_s"
                                                | "sscanf_s"
                                        );
                                        (usize::from(i), is_scanf)
                                    })
                                })
                                .or_else(|| format_arg_index_for_import(norm))
                        });
                        if let Some((fmt_idx, _is_scanf)) = import_fmt {
                            variadic.insert(target.offset);
                            fixed_vararg_arities
                                .entry(target.offset)
                                .or_insert(fmt_idx + 1);
                        }
                        let known_fmt = import_fmt.or_else(|| {
                            variadic
                                .contains(&target.offset)
                                .then(|| fixed_vararg_arities.get(&target.offset).copied())
                                .flatten()
                                .filter(|&arity| arity >= 1)
                                .map(|arity| (arity - 1, false))
                        });
                        if let Some((fmt_idx, is_scanf)) = known_fmt
                            && let Some(fmt_reg) = canon_abi.get(fmt_idx)
                            && let Some(vas) = reg_vals.get(fmt_reg)
                            && !vas.is_empty()
                        {
                            let mut agreed: Option<Vec<VarargKind>> = None;
                            let mut valid = true;
                            for &va in vas {
                                let Some(fmt_str) = analysis.string_or_rodata_at(va) else {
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
                        } else if known_fmt.is_none()
                            && conv == CallingConvention::SysVAmd64
                            && reg_vals
                                .get("rax")
                                .is_some_and(|vs| vs.len() == 1 && vs[0] == 0)
                        {
                            for (fmt_idx, fmt_reg) in canon_abi.iter().enumerate().take(4) {
                                if let Some(vas) = reg_vals.get(fmt_reg)
                                    && vas.len() == 1
                                    && let Some(fmt_str) = analysis.string_or_rodata_at(vas[0])
                                {
                                    let specs = parse_format_specifiers(&fmt_str, false);
                                    if specs.len() >= 2 {
                                        variadic.insert(target.offset);
                                        fixed_vararg_arities
                                            .entry(target.offset)
                                            .or_insert(fmt_idx + 1);
                                        hints.insert(insn.address, specs);
                                        break;
                                    }
                                }
                            }
                        } else if conv == CallingConvention::SysVAmd64
                            && variadic.contains(&target.offset)
                            && fixed_vararg_arities.get(&target.offset).copied()
                                == Some(abi_regs.len())
                            && let Some(sp_off) = insn
                                .note
                                .as_deref()
                                .and_then(|n| n.strip_prefix("call_sp:"))
                                .and_then(|s| s.parse::<i64>().ok())
                            && let Some(fmt_src) = block
                                .insns
                                .iter()
                                .rev()
                                .skip_while(|p| p.address != insn.address)
                                .skip(1)
                                .take(32)
                                .take_while(|p| {
                                    !matches!(
                                        p.op,
                                        Op::Call
                                            | Op::CallInd
                                            | Op::Branch
                                            | Op::CBranch
                                            | Op::Return
                                    )
                                })
                                .find_map(|p| {
                                    if p.op == Op::Store
                                        && let [addr_n, val_n] = p.inputs.as_slice()
                                        && addr_n.space == Space::Stack
                                        && addr_n.offset as i64 == sp_off
                                    {
                                        Some(val_n)
                                    } else {
                                        None
                                    }
                                })
                        {
                            let vas: Option<Vec<u64>> = if fmt_src.space == Space::Constant {
                                Some(vec![fmt_src.offset])
                            } else if fmt_src.space == Space::Register {
                                fmt_src
                                    .name
                                    .as_deref()
                                    .and_then(|n| reg_vals.get(&canon_reg(n)).cloned())
                            } else {
                                None
                            };
                            if let Some(vas) = vas
                                && vas.len() == 1
                                && let Some(fmt_str) = analysis.string_or_rodata_at(vas[0])
                            {
                                let mut specs = vec![VarargKind::CStr];
                                specs.extend(parse_format_specifiers(&fmt_str, false));
                                hints.insert(insn.address, specs);
                            }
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
                            (Op::Xor, [a, b]) if a.space == b.space && a.offset == b.offset => {
                                Some(vec![0])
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
                                        vals.iter()
                                            .map(|v| v.wrapping_add(rhs.offset) & addr_mask)
                                            .collect()
                                    })
                                })
                            }
                            (Op::Sub, [lhs, rhs])
                                if lhs.space == Space::Register && rhs.space == Space::Constant =>
                            {
                                lhs.name.as_deref().and_then(|n| {
                                    reg_vals.get(&canon_reg(n)).map(|vals| {
                                        vals.iter()
                                            .map(|v| v.wrapping_sub(rhs.offset) & addr_mask)
                                            .collect()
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
        out_vals[bid] = Some(reg_vals);
    }
    hints
}

pub(super) fn estimate_frame_alloc_bytes(
    arch: zeus_core::arch::Architecture,
    raw_blocks: &[(u64, &[zeus_arch::decode::Instruction], Vec<usize>)],
    call_deltas: &BTreeMap<u64, i64>,
    noreturn_targets: &BTreeSet<u64>,
) -> u64 {
    if arch == zeus_core::arch::Architecture::Wasm {
        return 0;
    }
    let frames = if arch == zeus_core::arch::Architecture::X86 {
        zeus_ir::frame::Frame::with_call_deltas(
            arch,
            raw_blocks,
            &[],
            call_deltas,
            noreturn_targets,
        )
    } else {
        zeus_ir::frame::Frame::at_blocks(arch, raw_blocks)
    };
    let mut min_sp = 0i64;
    for (idx, &(_, rows, _)) in raw_blocks.iter().enumerate() {
        let mut frame = frames.get(idx).copied().unwrap_or_default();
        if let Some(sp) = frame.sp_offset() {
            min_sp = min_sp.min(sp);
        }
        for row in rows {
            frame = frame.after_with_call_deltas(arch, row, call_deltas);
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

fn is_c11_keyword(s: &str) -> bool {
    matches!(
        s,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_Bool"
            | "_Complex"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
            | "bool"
            | "true"
            | "false"
            | "class"
            | "template"
            | "operator"
            | "namespace"
            | "new"
            | "delete"
    )
}

fn sanitize_c_member_name(raw: &str, used: &mut BTreeSet<String>, fallback_idx: usize) -> String {
    let mut base = identifier(raw);
    if base.is_empty() || base.starts_with(|c: char| c.is_ascii_digit()) {
        base = format!("f_{fallback_idx}");
    }
    if is_c11_keyword(&base) {
        base.push_str("_f");
    }
    if used.insert(base.clone()) {
        return base;
    }
    for n in 1..1000 {
        let cand = format!("{base}_{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    format!("f_{fallback_idx}")
}

fn format_multiline_typedef(kind: &str, c_ident: &str, parts: &[String]) -> String {
    let single = format!(
        "typedef {kind} {c_ident} {{ {} }} {c_ident};",
        parts.join(" ")
    );
    if single.len() <= 140 {
        return single;
    }
    let mut out = format!("typedef {kind} {c_ident} {{\n");
    let mut line = String::from("   ");
    for part in parts {
        if line.len() > 4 && line.len() + 1 + part.len() > 110 {
            out.push_str(&line);
            out.push('\n');
            line = String::from("   ");
        }
        line.push(' ');
        line.push_str(part);
    }
    if line.len() > 3 {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&format!("}} {c_ident};"));
    out
}

fn render_c11_type_expr(
    ty: &TypeKind,
    lib: &TypeLibrary,
    ptr_bytes: u64,
    defined_names: &BTreeSet<String>,
    fwd_structs: &BTreeSet<String>,
    fwd_unions: &BTreeSet<String>,
) -> (String, String) {
    match ty {
        TypeKind::Void => ("void".into(), String::new()),
        TypeKind::Bool => ("_Bool".into(), String::new()),
        TypeKind::Int { bits, signed } => {
            let prefix = if *signed { "int" } else { "uint" };
            let w = match bits {
                1..=8 => 8,
                9..=16 => 16,
                17..=32 => 32,
                _ => 64,
            };
            (format!("{prefix}{w}_t"), String::new())
        }
        TypeKind::Float { bits: 32 } => ("float".into(), String::new()),
        TypeKind::Float { bits: 64 } => ("double".into(), String::new()),
        TypeKind::Float { .. } => ("double".into(), String::new()),
        TypeKind::Pointer(inner) => {
            if let TypeKind::Named(tn) = inner.as_ref() {
                let tid = identifier(tn);
                if defined_names.contains(&tid) {
                    return (format!("{tid} *"), String::new());
                }
                if fwd_structs.contains(&tid) {
                    return (format!("struct {tid} *"), String::new());
                }
                if fwd_unions.contains(&tid) {
                    return (format!("union {tid} *"), String::new());
                }
                if let Some(resolved) = lib.resolve_alias(inner) {
                    return match resolved {
                        TypeKind::Struct { .. } | TypeKind::Union { .. } => {
                            ("void *".into(), String::new())
                        }
                        _ => {
                            let (base, _) = render_c11_type_expr(
                                resolved,
                                lib,
                                ptr_bytes,
                                defined_names,
                                fwd_structs,
                                fwd_unions,
                            );
                            if base.ends_with('*') {
                                (format!("{base}*"), String::new())
                            } else {
                                (format!("{base} *"), String::new())
                            }
                        }
                    };
                }
            }
            let (base, _) = render_c11_type_expr(
                inner,
                lib,
                ptr_bytes,
                defined_names,
                fwd_structs,
                fwd_unions,
            );
            if base == "void"
                || base.starts_with("uint")
                || base.starts_with("int")
                || base == "float"
                || base == "double"
                || base == "_Bool"
                || base.starts_with("struct ")
                || base.starts_with("union ")
                || defined_names.contains(&base)
            {
                if base.ends_with('*') {
                    (format!("{base}*"), String::new())
                } else {
                    (format!("{base} *"), String::new())
                }
            } else {
                ("void *".into(), String::new())
            }
        }
        TypeKind::Array { elem, len } => {
            let (base, inner_suffix) =
                render_c11_type_expr(elem, lib, ptr_bytes, defined_names, fwd_structs, fwd_unions);
            let n = if *len == 0 { 1 } else { *len };
            (base, format!("[{n}]{inner_suffix}"))
        }
        TypeKind::Named(name) => {
            let ident = identifier(name);
            if defined_names.contains(&ident) {
                (ident, String::new())
            } else if let Some(resolved) = lib.resolve_alias(ty)
                && !matches!(resolved, TypeKind::Struct { .. } | TypeKind::Union { .. })
                && !matches!(resolved, TypeKind::Named(n) if n == name)
            {
                render_c11_type_expr(
                    resolved,
                    lib,
                    ptr_bytes,
                    defined_names,
                    fwd_structs,
                    fwd_unions,
                )
            } else if let Ok(layout) = compute_layout(ty, lib, ptr_bytes) {
                let sz = layout.size.max(1);
                ("uint8_t".into(), format!("[{sz}]"))
            } else {
                ("uintptr_t".into(), String::new())
            }
        }
        TypeKind::Enum { bits, signed, .. } => {
            let prefix = if *signed { "int" } else { "uint" };
            let w = match bits {
                1..=8 => 8,
                9..=16 => 16,
                17..=32 => 32,
                _ => 64,
            };
            (format!("{prefix}{w}_t"), String::new())
        }
        _ => {
            if let Ok(layout) = compute_layout(ty, lib, ptr_bytes) {
                let sz = layout.size.max(1);
                ("uint8_t".into(), format!("[{sz}]"))
            } else {
                ("uintptr_t".into(), String::new())
            }
        }
    }
}

fn expand_scalar_library_typedef(c_type: &str, library: &TypeLibrary, ptr_bytes: u64) -> String {
    let trimmed = c_type.trim();
    if trimmed.contains(['(', '[', ',']) {
        return c_type.to_owned();
    }
    let is_const = trimmed.starts_with("const ");
    let no_const = trimmed.strip_prefix("const ").unwrap_or(trimmed).trim();
    let stars = no_const.chars().rev().take_while(|c| *c == '*').count();
    let core = no_const[..no_const.len() - stars].trim();
    if core.is_empty()
        || core.contains(' ')
        || matches!(
            core,
            "EFI_STATUS" | "EFI_HANDLE" | "EFI_EVENT" | "EFI_TPL" | "CHAR16"
        )
    {
        return c_type.to_owned();
    }
    let Some(ty) = library.definitions.get(core) else {
        return c_type.to_owned();
    };
    let Some(resolved) = library.resolve_alias(ty) else {
        return c_type.to_owned();
    };
    if matches!(
        resolved,
        TypeKind::Struct { .. } | TypeKind::Union { .. } | TypeKind::Enum { .. }
    ) {
        return c_type.to_owned();
    }
    let empty = BTreeSet::new();
    let (mut base, arr) =
        render_c11_type_expr(resolved, library, ptr_bytes, &empty, &empty, &empty);
    if !arr.is_empty() {
        return c_type.to_owned();
    }
    if is_const && !base.starts_with("const ") {
        base = format!("const {base}");
    }
    if stars > 0 {
        let star_str = "*".repeat(stars);
        if base.ends_with('*') {
            format!("{base}{star_str}")
        } else {
            format!("{base} {star_str}")
        }
    } else {
        base
    }
}

fn render_c11_library_type_defs(
    library: &TypeLibrary,
    root_words: &BTreeSet<String>,
    full_defs_needed: &BTreeSet<String>,
    already_defined: &BTreeSet<String>,
    ptr_bytes: u64,
) -> (Vec<String>, Vec<String>) {
    let is_skip_name = |raw_name: &str| {
        matches!(
            raw_name,
            "int8_t"
                | "uint8_t"
                | "int16_t"
                | "uint16_t"
                | "int32_t"
                | "uint32_t"
                | "int64_t"
                | "uint64_t"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "bool"
                | "void"
                | "char"
                | "short"
                | "int"
                | "long"
                | "float"
                | "double"
                | "EFI_STATUS"
                | "EFI_HANDLE"
                | "EFI_EVENT"
                | "EFI_TPL"
                | "EFI_GUID"
                | "EFI_TABLE_HEADER"
                | "EFI_SYSTEM_TABLE"
                | "EFI_BOOT_SERVICES"
                | "EFI_RUNTIME_SERVICES"
                | "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL"
                | "EFI_SIMPLE_TEXT_INPUT_PROTOCOL"
                | "CHAR16"
                | "EFI_PHYSICAL_ADDRESS"
                | "EFI_VIRTUAL_ADDRESS"
                | "EFI_LBA"
        )
    };
    let map_one_name = |raw_name: &str, name_map: &mut BTreeMap<String, String>| -> bool {
        if let Some(c) = name_map.get(raw_name) {
            return !c.is_empty();
        }
        if is_skip_name(raw_name) || !library.definitions.contains_key(raw_name) {
            return false;
        }
        let c_ident = identifier(raw_name);
        if !c_ident.is_empty() && !is_c11_keyword(&c_ident) && !already_defined.contains(&c_ident) {
            name_map.insert(raw_name.to_owned(), c_ident);
            true
        } else {
            false
        }
    };

    let mut name_map: BTreeMap<String, String> = BTreeMap::new();
    let mut fwd_only: BTreeSet<String> = BTreeSet::new();
    let mut need_full: BTreeSet<String> = BTreeSet::new();
    let mut order: Vec<String> = Vec::new();
    let mut visiting: BTreeSet<String> = BTreeSet::new();
    let mut visited_full: BTreeSet<String> = BTreeSet::new();

    for word in root_words {
        if map_one_name(word, &mut name_map) {
            fwd_only.insert(word.clone());
            if matches!(
                library.definitions.get(word),
                Some(
                    TypeKind::Enum { .. }
                        | TypeKind::Int { .. }
                        | TypeKind::Float { .. }
                        | TypeKind::Bool
                        | TypeKind::Pointer(_)
                )
            ) || (matches!(library.definitions.get(word), Some(TypeKind::Named(_)))
                && !matches!(
                    library
                        .definitions
                        .get(word)
                        .and_then(|t| library.resolve_alias(t)),
                    Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
                ))
            {
                need_full.insert(word.clone());
            }
        }
    }
    for name in full_defs_needed {
        if map_one_name(name, &mut name_map) {
            need_full.insert(name.clone());
        }
    }
    if fwd_only.is_empty() && need_full.is_empty() {
        return (Vec::new(), Vec::new());
    }
    // Expand `name_map` lazily with transitive type dependencies only (never iterating all shard defs).
    let mut nm_queue: Vec<String> = name_map.keys().cloned().collect();
    let mut nm_seen: BTreeSet<String> = nm_queue.iter().cloned().collect();
    let push_ty_deps = |ty: &TypeKind, q: &mut Vec<String>, seen: &mut BTreeSet<String>| {
        fn walk(t: &TypeKind, q: &mut Vec<String>, seen: &mut BTreeSet<String>, depth: u8) {
            if depth > 12 {
                return;
            }
            match t {
                TypeKind::Named(n) => {
                    if seen.insert(n.clone()) {
                        q.push(n.clone());
                    }
                }
                TypeKind::Pointer(inner) | TypeKind::Array { elem: inner, .. } => {
                    walk(inner, q, seen, depth + 1);
                }
                TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
                    for f in fields {
                        walk(&f.ty, q, seen, depth + 1);
                    }
                }
                TypeKind::Function(sig) => {
                    walk(&sig.return_type, q, seen, depth + 1);
                    for (_, pt) in &sig.params {
                        walk(pt, q, seen, depth + 1);
                    }
                }
                _ => {}
            }
        }
        walk(ty, q, seen, 0);
    };
    while let Some(cur) = nm_queue.pop() {
        if let Some(ty) = library.definitions.get(&cur) {
            push_ty_deps(ty, &mut nm_queue, &mut nm_seen);
            if let Some(res) = library.resolve_alias(ty) {
                push_ty_deps(res, &mut nm_queue, &mut nm_seen);
            }
        }
    }
    for cand in nm_seen {
        let _ = map_one_name(&cand, &mut name_map);
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_deps(
        name: &str,
        lib: &TypeLibrary,
        name_map: &BTreeMap<String, String>,
        fwd_only: &mut BTreeSet<String>,
        need_full: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        visited_full: &mut BTreeSet<String>,
        order: &mut Vec<String>,
        depth: u8,
    ) {
        if depth > 12 || visited_full.contains(name) || visiting.contains(name) {
            return;
        }
        let Some(ty) = lib.definitions.get(name) else {
            return;
        };
        visiting.insert(name.to_owned());
        #[allow(clippy::too_many_arguments)]
        fn scan_ty(
            ty: &TypeKind,
            by_value: bool,
            lib: &TypeLibrary,
            name_map: &BTreeMap<String, String>,
            fwd_only: &mut BTreeSet<String>,
            need_full: &mut BTreeSet<String>,
            visiting: &mut BTreeSet<String>,
            visited_full: &mut BTreeSet<String>,
            order: &mut Vec<String>,
            depth: u8,
        ) {
            match ty {
                TypeKind::Pointer(inner) => {
                    scan_ty(
                        inner,
                        false,
                        lib,
                        name_map,
                        fwd_only,
                        need_full,
                        visiting,
                        visited_full,
                        order,
                        depth + 1,
                    );
                }
                TypeKind::Array { elem, .. } => {
                    scan_ty(
                        elem,
                        by_value,
                        lib,
                        name_map,
                        fwd_only,
                        need_full,
                        visiting,
                        visited_full,
                        order,
                        depth + 1,
                    );
                }
                TypeKind::Named(target) if name_map.contains_key(target) => {
                    let is_agg = matches!(
                        lib.definitions
                            .get(target)
                            .and_then(|t| lib.resolve_alias(t)),
                        Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
                    );
                    if by_value || !is_agg {
                        need_full.insert(target.clone());
                        collect_deps(
                            target,
                            lib,
                            name_map,
                            fwd_only,
                            need_full,
                            visiting,
                            visited_full,
                            order,
                            depth + 1,
                        );
                    } else {
                        fwd_only.insert(target.clone());
                    }
                }
                TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
                    for f in fields {
                        scan_ty(
                            &f.ty,
                            by_value,
                            lib,
                            name_map,
                            fwd_only,
                            need_full,
                            visiting,
                            visited_full,
                            order,
                            depth + 1,
                        );
                    }
                }
                _ => {}
            }
        }
        // For typedef aliases directly targeting a struct/union (e.g. `typedef struct z_stream_s z_stream;`),
        // scan the resolved aggregate fields directly so we emit one clean `typedef struct z_stream { ... } z_stream;`.
        let effective_ty = if matches!(ty, TypeKind::Named(_))
            && matches!(
                lib.resolve_alias(ty),
                Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
            ) {
            lib.resolve_alias(ty).unwrap_or(ty)
        } else {
            ty
        };
        scan_ty(
            effective_ty,
            true,
            lib,
            name_map,
            fwd_only,
            need_full,
            visiting,
            visited_full,
            order,
            depth,
        );
        visiting.remove(name);
        visited_full.insert(name.to_owned());
        order.push(name.to_owned());
    }

    let seed_full: Vec<String> = need_full.iter().cloned().collect();
    for name in seed_full {
        collect_deps(
            &name,
            library,
            &name_map,
            &mut fwd_only,
            &mut need_full,
            &mut visiting,
            &mut visited_full,
            &mut order,
            0,
        );
    }

    // Promote compact pointer-referenced structs (e.g. `SDL_Color` inside `SDL_Palette`) so
    // pointer arithmetic on known element types compiles cleanly under C11.
    let promote_cands: Vec<String> = fwd_only
        .iter()
        .filter(|n| !need_full.contains(*n))
        .filter(|n| {
            library
                .definitions
                .get(*n)
                .and_then(|t| library.resolve_alias(t))
                .is_some_and(|t| {
                    matches!(t, TypeKind::Struct { fields, .. } if !fields.is_empty() && fields.len() <= 16)
                })
        })
        .cloned()
        .collect();
    for name in promote_cands {
        need_full.insert(name.clone());
        collect_deps(
            &name,
            library,
            &name_map,
            &mut fwd_only,
            &mut need_full,
            &mut visiting,
            &mut visited_full,
            &mut order,
            0,
        );
    }

    // Collect forward declarations (single-identifier `struct Foo;` / `union Foo;` matching track_f m_fwd).
    let mut fwd_structs: BTreeSet<String> = BTreeSet::new();
    let mut fwd_unions: BTreeSet<String> = BTreeSet::new();
    let mut fwds: Vec<String> = Vec::new();
    let all_names: BTreeSet<String> = fwd_only.union(&need_full).cloned().collect();
    for raw_name in &all_names {
        let Some(c_ident) = name_map.get(raw_name) else {
            continue;
        };
        let Some(ty) = library.definitions.get(raw_name) else {
            continue;
        };
        let resolved = library.resolve_alias(ty).unwrap_or(ty);
        match resolved {
            TypeKind::Struct { .. } => {
                fwd_structs.insert(c_ident.clone());
                fwds.push(format!("struct {c_ident};"));
            }
            TypeKind::Union { .. } => {
                fwd_unions.insert(c_ident.clone());
                fwds.push(format!("union {c_ident};"));
            }
            _ => {}
        }
    }

    let mut header_defs = fwds;
    let mut body_typedefs: Vec<String> = Vec::new();
    let mut emitted_full_bodies: BTreeSet<String> = BTreeSet::new();

    for raw_name in &order {
        if !need_full.contains(raw_name) {
            continue;
        }
        let Some(c_ident) = name_map.get(raw_name) else {
            continue;
        };
        let Some(ty) = library.definitions.get(raw_name) else {
            continue;
        };
        let effective = if matches!(ty, TypeKind::Named(_))
            && matches!(
                library.resolve_alias(ty),
                Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
            ) {
            library.resolve_alias(ty).unwrap_or(ty)
        } else {
            ty
        };
        match effective {
            TypeKind::Struct { fields, .. } => {
                let computed = compute_layout(effective, library, ptr_bytes).ok();
                let all_have_off = fields.iter().enumerate().all(|(i, f)| {
                    f.offset.is_some() || computed.as_ref().and_then(|l| l.fields.get(i)).is_some()
                });
                let mut items: Vec<(Option<u64>, bool, &zeus_types::Field)> = fields
                    .iter()
                    .enumerate()
                    .map(|(i, f)| {
                        let explicit = f.offset.is_some();
                        let off = f.offset.or_else(|| {
                            computed
                                .as_ref()
                                .and_then(|l| l.fields.get(i))
                                .map(|fl| fl.offset)
                        });
                        (off, explicit, f)
                    })
                    .collect();
                if all_have_off {
                    items.sort_by_key(|(off, _, _)| off.unwrap_or(0));
                }
                let mut used_fields = BTreeSet::new();
                let mut parts = Vec::new();
                let mut cursor = 0u64;
                let mut pad_idx = 0usize;
                for (idx, (off_opt, is_explicit, f)) in items.into_iter().enumerate() {
                    let fsz = compute_layout(&f.ty, library, ptr_bytes)
                        .ok()
                        .map(|l| l.size)
                        .unwrap_or(0);
                    let align = fsz.clamp(1, ptr_bytes.max(1));
                    let off = off_opt.unwrap_or_else(|| {
                        let rem = cursor % align;
                        if rem == 0 {
                            cursor
                        } else {
                            cursor.saturating_add(align - rem)
                        }
                    });
                    if f.bit_width.is_some() && off < cursor {
                        let fname = sanitize_c_member_name(&f.name, &mut used_fields, idx);
                        let bw = f.bit_width.unwrap_or(1).clamp(1, 32);
                        parts.push(format!("uint32_t {fname} : {bw};"));
                        continue;
                    }
                    if off > cursor {
                        let gap = off - cursor;
                        parts.push(format!("uint8_t _pad_{pad_idx}[{gap}];"));
                        pad_idx += 1;
                        cursor = off;
                    }
                    if off < cursor && is_explicit {
                        continue;
                    }
                    let fname = sanitize_c_member_name(&f.name, &mut used_fields, idx);
                    let (base_ty, arr_sfx) = if let TypeKind::Named(tn) = &f.ty
                        && matches!(
                            library.resolve_alias(&f.ty),
                            Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
                        ) {
                        let tid = identifier(tn);
                        if emitted_full_bodies.contains(&tid) {
                            (tid, String::new())
                        } else if fsz > 0 {
                            ("uint8_t".into(), format!("[{fsz}]"))
                        } else {
                            ("uintptr_t".into(), String::new())
                        }
                    } else {
                        render_c11_type_expr(
                            &f.ty,
                            library,
                            ptr_bytes,
                            &emitted_full_bodies,
                            &fwd_structs,
                            &fwd_unions,
                        )
                    };
                    if let Some(bw) = f.bit_width {
                        let bw_c = bw.clamp(1, 32);
                        parts.push(format!("uint32_t {fname} : {bw_c};"));
                        cursor = cursor.saturating_add(4);
                    } else {
                        parts.push(format!("{base_ty} {fname}{arr_sfx};"));
                        let adv = if fsz > 0 { fsz } else { ptr_bytes };
                        cursor = cursor.saturating_add(adv);
                    }
                }
                if parts.is_empty() {
                    parts.push("uint8_t _unused;".into());
                }
                header_defs.push(format_multiline_typedef("struct", c_ident, &parts));
                emitted_full_bodies.insert(c_ident.clone());
            }
            TypeKind::Union { fields } => {
                let mut used_fields = BTreeSet::new();
                let mut parts = Vec::new();
                for (idx, f) in fields.iter().enumerate() {
                    let fname = sanitize_c_member_name(&f.name, &mut used_fields, idx);
                    let (base_ty, arr_sfx) = render_c11_type_expr(
                        &f.ty,
                        library,
                        ptr_bytes,
                        &emitted_full_bodies,
                        &fwd_structs,
                        &fwd_unions,
                    );
                    parts.push(format!("{base_ty} {fname}{arr_sfx};"));
                }
                if parts.is_empty() {
                    parts.push("uint8_t _unused;".into());
                }
                header_defs.push(format_multiline_typedef("union", c_ident, &parts));
                emitted_full_bodies.insert(c_ident.clone());
            }
            TypeKind::Enum { .. } => {
                header_defs.push(format!(
                    "typedef enum {c_ident} {{ _{c_ident}_0 = 0 }} {c_ident};"
                ));
                emitted_full_bodies.insert(c_ident.clone());
            }
            TypeKind::Named(target) => {
                let tid = identifier(target);
                if tid != *c_ident && emitted_full_bodies.contains(&tid) {
                    body_typedefs.push(format!("typedef {tid} {c_ident};"));
                } else if library.resolve_alias(ty).is_none() {
                    // Forward-declared opaque struct typedef (e.g. `typedef struct ssl_ctx_st SSL_CTX;`).
                    header_defs.push(format!(
                        "typedef struct {c_ident} {{ uint8_t _unused; }} {c_ident};"
                    ));
                    emitted_full_bodies.insert(c_ident.clone());
                } else {
                    let (base_ty, arr_sfx) = render_c11_type_expr(
                        ty,
                        library,
                        ptr_bytes,
                        &emitted_full_bodies,
                        &fwd_structs,
                        &fwd_unions,
                    );
                    if base_ty == "uintptr_t" && arr_sfx.is_empty() {
                        header_defs.push(format!(
                            "typedef struct {c_ident} {{ uint8_t _unused; }} {c_ident};"
                        ));
                        emitted_full_bodies.insert(c_ident.clone());
                    } else {
                        body_typedefs.push(format!("typedef {base_ty} {c_ident}{arr_sfx};"));
                    }
                }
            }
            _ => {
                let (base_ty, arr_sfx) = render_c11_type_expr(
                    ty,
                    library,
                    ptr_bytes,
                    &emitted_full_bodies,
                    &fwd_structs,
                    &fwd_unions,
                );
                body_typedefs.push(format!("typedef {base_ty} {c_ident}{arr_sfx};"));
            }
        }
    }

    // Complete any forward-only struct/union typedefs with a valid C11 stub matching track_f m_def
    // so signatures like `void f(SDL_GPUCopyPass *p)` compile and parse cleanly.
    for raw_name in &fwd_only {
        let Some(c_ident) = name_map.get(raw_name) else {
            continue;
        };
        if emitted_full_bodies.contains(c_ident) {
            continue;
        }
        let Some(ty) = library.definitions.get(raw_name) else {
            continue;
        };
        match library.resolve_alias(ty).unwrap_or(ty) {
            TypeKind::Struct { .. } => {
                header_defs.push(format!(
                    "typedef struct {c_ident} {{ uint8_t _unused; }} {c_ident};"
                ));
                emitted_full_bodies.insert(c_ident.clone());
            }
            TypeKind::Union { .. } => {
                header_defs.push(format!(
                    "typedef union {c_ident} {{ uint8_t _unused; }} {c_ident};"
                ));
                emitted_full_bodies.insert(c_ident.clone());
            }
            _ => {}
        }
    }

    (header_defs, body_typedefs)
}

fn detect_go_multi_return(
    zir: &ZirFunction,
    conv: CallingConvention,
) -> Option<(&'static str, &'static str)> {
    let (r0, r1) = match conv {
        CallingConvention::GoAbiX64 => ("rax", "rbx"),
        CallingConvention::GoAbiArm64 => ("x0", "x1"),
        _ => return None,
    };
    let mut ret_blocks = 0usize;
    for block in &zir.blocks {
        let has_ret = block.insns.iter().any(|i| i.op == Op::Return);
        if !has_ret {
            continue;
        }
        ret_blocks += 1;
        let writes_r0 = block.insns.iter().any(|i| {
            i.output
                .as_ref()
                .and_then(|o| o.name.as_deref())
                .is_some_and(|n| n == r0)
        });
        let writes_r1 = block.insns.iter().any(|i| {
            i.output
                .as_ref()
                .and_then(|o| o.name.as_deref())
                .is_some_and(|n| n == r1)
        });
        if !writes_r0 || !writes_r1 {
            return None;
        }
    }
    (ret_blocks > 0).then_some((r0, r1))
}

pub(crate) fn default_type_library() -> &'static TypeLibrary {
    static DEFAULT: std::sync::OnceLock<TypeLibrary> = std::sync::OnceLock::new();
    DEFAULT.get_or_init(TypeLibrary::default)
}

pub(crate) fn prepare_ssa_function(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
) -> Result<PreparedSsaFunction, String> {
    prepare_ssa_function_with_summaries(analysis, address, types, None)
}

pub(crate) fn prepare_ssa_function_with_summaries(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    precomputed_summaries: Option<&HashMap<u64, zeus_core::db::StoredInterprocSummary>>,
) -> Result<PreparedSsaFunction, String> {
    let debug = analysis.embedded_debug();
    let debug_has_types = debug.is_some_and(|d| {
        !d.types.definitions.is_empty()
            || !d.types.functions.is_empty()
            || !d.types.fingerprints.is_empty()
            || !d.types.data_object_types.is_empty()
    });
    let embedded_types = if debug_has_types {
        debug.zip(types).and_then(|(debug, configured)| {
            if configured.definitions.is_empty()
                && configured.functions.is_empty()
                && configured.fingerprints.is_empty()
                && configured.data_object_types.is_empty()
            {
                return None;
            }
            let mut library = debug.types.clone();
            library.definitions.extend(configured.definitions.clone());
            library.functions.extend(configured.functions.clone());
            library.fingerprints.extend(configured.fingerprints.clone());
            library
                .data_object_types
                .extend(configured.data_object_types.clone());
            Some(library)
        })
    } else {
        None
    };
    let library = embedded_types
        .as_ref()
        .or_else(|| debug.filter(|_| debug_has_types).map(|d| &d.types))
        .or(types)
        .unwrap_or(default_type_library());
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let body = analysis
        .function_body(function, 24_000)
        .map_err(|e| format!("Failed to read function body: {e}"))?;
    let exception_sites = analysis.exception_sites(function);
    let PipelineOutcome::Ready(pipe) = prepare_ssa_pipeline(
        analysis,
        function,
        exception_sites.as_deref(),
        library,
        debug,
        None,
        None,
        true,
        true,
        false,
        false,
        None,
        None,
        precomputed_summaries,
        InterprocBudget::Full,
        Some(&body.instructions),
        Some(body.graph),
        None,
    )?
    else {
        return Err("Decompilation budget exceeded.".into());
    };
    let pipe = *pipe;
    let float_regs = floating_registers(pipe.conv);
    let has_sret_x8 = pipe.calls.sret_x8.contains(&pipe.function.start)
        || call_graph::function_reads_live_in_x8(&pipe.zir);
    let has_reachable_ret = pipe
        .zir
        .blocks
        .iter()
        .filter(|b| pipe.dom.idom.get(b.id).is_some_and(Option::is_some))
        .flat_map(|b| &b.insns)
        .any(|i| i.op == Op::Return);
    let all_rets_empty = has_reachable_ret
        && pipe
            .zir
            .blocks
            .iter()
            .filter(|b| pipe.dom.idom.get(b.id).is_some_and(Option::is_some))
            .flat_map(|b| &b.insns)
            .filter(|i| i.op == Op::Return)
            .all(|i| i.inputs.is_empty());
    let returns_void = matches!(
        pipe.return_evidence,
        ReturnEvidence::DebugVoid
            | ReturnEvidence::VoidTailCall
            | ReturnEvidence::CallerDiscard { .. }
    ) || all_rets_empty
        || pipe.void_by_clobber_or_uninit;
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
        returns_void,
    })
}

fn read_target_word(analysis: &Analysis, va: u64, ptr_bytes: usize) -> Option<u64> {
    let bytes = analysis.bytes_at(va, ptr_bytes);
    if bytes.len() != ptr_bytes {
        return None;
    }
    if ptr_bytes == 8 {
        let arr: [u8; 8] = bytes.try_into().ok()?;
        Some(match analysis.layout.endian {
            zeus_core::arch::Endian::Big => u64::from_be_bytes(arr),
            zeus_core::arch::Endian::Little => u64::from_le_bytes(arr),
        })
    } else {
        let arr: [u8; 4] = bytes.try_into().ok()?;
        Some(u64::from(match analysis.layout.endian {
            zeus_core::arch::Endian::Big => u32::from_be_bytes(arr),
            zeus_core::arch::Endian::Little => u32::from_le_bytes(arr),
        }))
    }
}

fn read_code_literal_pool_word(
    analysis: &Analysis,
    insn_addr: u64,
    slot_va: u64,
    load_bytes: u16,
) -> Option<u64> {
    let arch = analysis.layout.architecture_at(insn_addr);
    let enabled = matches!(
        arch,
        zeus_core::arch::Architecture::Thumb | zeus_core::arch::Architecture::Arm
    ) || (arch == zeus_core::arch::Architecture::Mips32
        && analysis.layout.elf_mips16)
        || arch == zeus_core::arch::Architecture::Xtensa;
    if !enabled || load_bytes != 4 || !slot_va.is_multiple_of(4) {
        return None;
    }
    if arch == zeus_core::arch::Architecture::Xtensa {
        // Xtensa l32r literal pools sit strictly behind the instruction (<= 256 KiB).
        if slot_va >= insn_addr || insn_addr.saturating_sub(slot_va) > 0x40000 {
            return None;
        }
    } else if slot_va < insn_addr || slot_va.saturating_sub(insn_addr) > 4096 {
        return None;
    }
    let sec = analysis.layout.section(slot_va)?;
    if !sec.executable || sec.writable {
        return None;
    }
    read_target_word(analysis, slot_va, 4)
}

fn read_mips_local_got(analysis: &Analysis, slot_va: u64, ptr_bytes: usize) -> Option<u64> {
    let (start, end) = analysis.layout.elf_mips_local_got_range?;
    let step = u64::try_from(ptr_bytes).ok()?;
    if step == 0 || slot_va < start || slot_va >= end || !slot_va.is_multiple_of(step) {
        return None;
    }
    read_target_word(analysis, slot_va, ptr_bytes)
}

fn seed_mips_pic_entry_t9(zir: &mut ZirFunction, function_start: u64) {
    if !matches!(
        zir.architecture,
        zeus_core::arch::Architecture::Mips32 | zeus_core::arch::Architecture::Mips64
    ) {
        return;
    }
    let Some(entry) = zir.blocks.get_mut(zir.entry) else {
        return;
    };
    let is_t9 = |v: &VarNode| {
        v.space == Space::Register && v.name.as_deref().is_some_and(|n| matches!(n, "t9" | "$t9"))
    };
    let mut reads_before_write = false;
    for insn in &entry.insns {
        if insn.inputs.iter().any(is_t9) {
            reads_before_write = true;
            break;
        }
        if insn.output.as_ref().is_some_and(is_t9) {
            break;
        }
    }
    if reads_before_write {
        let ptr_size = u16::from(zir.architecture.bits() / 8).max(4);
        entry.insns.insert(
            0,
            ZirInsn {
                address: 0,
                op: Op::Copy,
                output: Some(VarNode::reg("t9", ptr_size)),
                inputs: vec![VarNode::constant(function_start, ptr_size)],
                note: Some("mips_pic_entry_t9".into()),
            },
        );
    }
}

fn seed_mips_entry_gp(analysis: &Analysis, zir: &mut ZirFunction) {
    if !matches!(
        zir.architecture,
        zeus_core::arch::Architecture::Mips32 | zeus_core::arch::Architecture::Mips64
    ) {
        return;
    }
    let Some((local_start, _)) = analysis.layout.elf_mips_local_got_range else {
        return;
    };
    let ptr_size = u16::from(zir.architecture.bits() / 8).max(4);
    let Some(got_base) = local_start.checked_sub(2 * u64::from(ptr_size)) else {
        return;
    };
    if got_base < 0x1000 && (analysis.layout.elf_df1_pie || analysis.layout.elf_e_type == Some(3)) {
        return;
    }
    let gp_val = got_base.wrapping_add(0x7ff0);
    let Some(entry) = zir.blocks.get_mut(zir.entry) else {
        return;
    };
    let is_gp = |v: &VarNode| {
        v.space == Space::Register && v.name.as_deref().is_some_and(|n| matches!(n, "gp" | "$gp"))
    };
    let mut reads_before_write = false;
    for insn in &entry.insns {
        if insn.inputs.iter().any(is_gp) {
            reads_before_write = true;
            break;
        }
        if insn.output.as_ref().is_some_and(is_gp) {
            break;
        }
    }
    if reads_before_write {
        entry.insns.insert(
            0,
            ZirInsn {
                address: 0,
                op: Op::Copy,
                output: Some(VarNode::reg("gp", ptr_size)),
                inputs: vec![VarNode::constant(gp_val, ptr_size)],
                note: Some("mips_entry_gp".into()),
            },
        );
    }
}

fn read_readonly_pointer(analysis: &Analysis, slot_va: u64, ptr_bytes: usize) -> Option<u64> {
    if let Some(&target) = analysis.layout.elf_relative_targets.get(&slot_va)
        && target != 0
    {
        return Some(target);
    }
    if analysis
        .layout
        .section(slot_va)
        .is_some_and(|s| crate::dispatch::is_readonly_or_relro(&analysis.layout, s))
    {
        return read_target_word(analysis, slot_va, ptr_bytes).filter(|&v| v != 0);
    }
    None
}

fn resolve_indirect_slot_va(analysis: &Analysis, slot_va: u64, ptr_bytes: usize) -> Option<u64> {
    if let Some(&target) = analysis
        .layout
        .elf_ifuncs
        .get(&slot_va)
        .or_else(|| analysis.layout.elf_relative_targets.get(&slot_va))
    {
        return Some(target);
    }
    if analysis.layout.elf_got_imports.contains_key(&slot_va)
        || analysis.layout.pe_iat_slots.contains(&slot_va)
        || analysis.layout.pe_ordinal_imports.contains_key(&slot_va)
        || analysis
            .layout
            .section(slot_va)
            .is_some_and(|s| s.name == ".idata")
    {
        return Some(slot_va);
    }
    if let Some(target_va) = read_mips_local_got(analysis, slot_va, ptr_bytes)
        && target_va != 0
        && analysis
            .layout
            .section(target_va)
            .is_some_and(|s| s.executable)
        && analysis.function(target_va).is_some()
    {
        return Some(target_va);
    }
    if analysis
        .layout
        .section(slot_va)
        .is_some_and(|s| crate::dispatch::is_readonly_or_relro(&analysis.layout, s))
        && let Some(target_va) = read_target_word(analysis, slot_va, ptr_bytes)
        && target_va != 0
        && analysis
            .layout
            .section(target_va)
            .is_some_and(|s| s.executable)
        && analysis.function(target_va).is_some()
    {
        return Some(target_va);
    }
    None
}

pub(super) fn resolve_constant_indirect_calls(
    analysis: &Analysis,
    zir: &mut ZirFunction,
    exclude_branch_addrs: &BTreeSet<u64>,
) -> bool {
    let arch = zir.architecture;
    let ptr_bytes = usize::from(arch.bits() / 8).max(4);
    let ptr_size = u16::try_from(ptr_bytes).unwrap_or(8);
    let addr_mask = if ptr_bytes == 4 {
        0xFFFF_FFFFu64
    } else {
        u64::MAX
    };
    let entry_addr = zir.blocks.get(zir.entry).map_or(0, |b| b.start_address);
    let mut folded_local_got = false;

    let is_direct_call_target = |va: u64| -> bool {
        analysis.layout.is_import_or_got_slot(va)
            || analysis.display_name(va).is_some()
            || (analysis.layout.section(va).is_some_and(|s| s.executable)
                && analysis.function(va).is_some())
    };
    let is_direct_branch_target = |va: u64| -> bool {
        va != entry_addr
            && (analysis.layout.is_import_or_got_slot(va)
                || analysis.function(va).is_some_and(|f| f.start == va))
    };

    if zir.is_ssa {
        let mut ssa_defs: BTreeMap<SsaKey, ZirInsn> = BTreeMap::new();
        for block in &zir.blocks {
            for insn in &block.insns {
                if let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                {
                    ssa_defs.insert((out.space, out.offset, out.version), insn.clone());
                }
            }
        }
        fn eval_const(
            analysis: &Analysis,
            ptr_bytes: usize,
            var: &VarNode,
            ssa_defs: &BTreeMap<SsaKey, ZirInsn>,
            addr_mask: u64,
            depth: usize,
            visited: &mut BTreeSet<SsaKey>,
        ) -> Option<u64> {
            if depth == 0 {
                return None;
            }
            if var.space == Space::Constant {
                return Some(var.offset & addr_mask);
            }
            if !var.is_ssa_trackable() || var.version == 0 {
                return None;
            }
            let key = (var.space, var.offset, var.version);
            if !visited.insert(key) {
                return None;
            }
            let res = (|| {
                let def = ssa_defs.get(&key)?;
                match def.op {
                    Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => eval_const(
                        analysis,
                        ptr_bytes,
                        def.inputs.first()?,
                        ssa_defs,
                        addr_mask,
                        depth - 1,
                        visited,
                    ),
                    Op::Phi => {
                        let mut agreed: Option<u64> = None;
                        for inp in &def.inputs {
                            if inp.is_ssa_trackable()
                                && inp.version > 0
                                && (inp.space, inp.offset, inp.version) == key
                            {
                                continue;
                            }
                            let val = eval_const(
                                analysis,
                                ptr_bytes,
                                inp,
                                ssa_defs,
                                addr_mask,
                                depth - 1,
                                visited,
                            )?;
                            match agreed {
                                None => agreed = Some(val),
                                Some(prev) if prev == val => {}
                                Some(_) => return None,
                            }
                        }
                        agreed
                    }
                    Op::Add if def.inputs.len() >= 2 => Some(
                        eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[0],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?
                        .wrapping_add(eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[1],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?) & addr_mask,
                    ),
                    Op::Sub if def.inputs.len() >= 2 => Some(
                        eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[0],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?
                        .wrapping_sub(eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[1],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?) & addr_mask,
                    ),
                    Op::Or if def.inputs.len() >= 2 => Some(
                        (eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[0],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )? | eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[1],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?) & addr_mask,
                    ),
                    Op::Xor if def.inputs.len() >= 2 => Some(
                        (eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[0],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )? ^ eval_const(
                            analysis,
                            ptr_bytes,
                            &def.inputs[1],
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?) & addr_mask,
                    ),
                    Op::Load => {
                        let slot_va = eval_const(
                            analysis,
                            ptr_bytes,
                            def.inputs.first()?,
                            ssa_defs,
                            addr_mask,
                            depth - 1,
                            visited,
                        )?;
                        read_readonly_pointer(analysis, slot_va, ptr_bytes)
                            .or_else(|| read_mips_local_got(analysis, slot_va, ptr_bytes))
                            .or_else(|| {
                                read_code_literal_pool_word(
                                    analysis,
                                    def.address,
                                    slot_va,
                                    def.output.as_ref().map_or(4, |o| o.size),
                                )
                            })
                            .map(|v| v & addr_mask)
                    }
                    _ => None,
                }
            })();
            visited.remove(&key);
            res
        }
        fn resolve_ssa(
            analysis: &Analysis,
            ptr_bytes: usize,
            addr_mask: u64,
            var: &VarNode,
            ssa_defs: &BTreeMap<SsaKey, ZirInsn>,
            depth: usize,
        ) -> Option<u64> {
            if depth == 0 {
                return None;
            }
            let mut visited = BTreeSet::new();
            if let Some(va) = eval_const(
                analysis,
                ptr_bytes,
                var,
                ssa_defs,
                addr_mask,
                depth,
                &mut visited,
            ) {
                return Some(va);
            }
            if !var.is_ssa_trackable() || var.version == 0 {
                return None;
            }
            let def = ssa_defs.get(&(var.space, var.offset, var.version))?;
            match def.op {
                Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => resolve_ssa(
                    analysis,
                    ptr_bytes,
                    addr_mask,
                    def.inputs.first()?,
                    ssa_defs,
                    depth - 1,
                ),
                Op::Load => {
                    let mut v = BTreeSet::new();
                    let slot_va = eval_const(
                        analysis,
                        ptr_bytes,
                        def.inputs.first()?,
                        ssa_defs,
                        addr_mask,
                        depth - 1,
                        &mut v,
                    )?;
                    resolve_indirect_slot_va(analysis, slot_va, ptr_bytes)
                }
                _ => None,
            }
        }
        for block in &mut zir.blocks {
            for insn in &mut block.insns {
                if insn.op == Op::Load
                    && let Some(ptr) = insn.inputs.first()
                    && let Some(out) = &insn.output
                    && let Some(slot_va) = eval_const(
                        analysis,
                        ptr_bytes,
                        ptr,
                        &ssa_defs,
                        addr_mask,
                        8,
                        &mut BTreeSet::new(),
                    )
                    && let Some((val, note)) = read_mips_local_got(analysis, slot_va, ptr_bytes)
                        .map(|v| (v, "mips_local_got"))
                        .or_else(|| {
                            read_code_literal_pool_word(analysis, insn.address, slot_va, out.size)
                                .map(|v| (v, "literal_pool"))
                        })
                {
                    let out_size = out.size;
                    insn.op = Op::Copy;
                    insn.inputs = vec![VarNode::constant(val, out_size)];
                    insn.note = Some(note.into());
                    folded_local_got = true;
                } else if insn.op == Op::CallInd
                    && let Some(target_var) = insn.inputs.first()
                    && let Some(target_va) =
                        resolve_ssa(analysis, ptr_bytes, addr_mask, target_var, &ssa_defs, 8)
                    && is_direct_call_target(target_va)
                {
                    insn.op = Op::Call;
                    insn.inputs[0] = VarNode::constant(target_va, ptr_size);
                    insn.note = Some("resolved indirect call".into());
                } else if insn.op == Op::BranchInd
                    && !exclude_branch_addrs.contains(&insn.address)
                    && let Some(target_var) = insn.inputs.first()
                    && let Some(target_va) =
                        resolve_ssa(analysis, ptr_bytes, addr_mask, target_var, &ssa_defs, 8)
                    && is_direct_branch_target(target_va)
                {
                    insn.op = Op::Branch;
                    insn.inputs = vec![VarNode::constant(target_va, ptr_size)];
                    insn.note = None;
                }
            }
        }
        return folded_local_got;
    }

    // Pre-SSA RPO constant & indirect-slot propagation (preserves callee-saved regs across calls).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TrackedVal {
        Const(u64),
        ResolvedTarget(u64),
    }
    let var_key = |v: &VarNode| -> Option<String> {
        match v.space {
            Space::Register => {
                let name = v.name.as_deref()?;
                let canon = match arch {
                    zeus_core::arch::Architecture::Arm64 => {
                        zeus_ir::arm64::canonical_register(name)
                    }
                    zeus_core::arch::Architecture::Mips32
                    | zeus_core::arch::Architecture::Mips64 => {
                        name.strip_prefix('$').unwrap_or(name).to_owned()
                    }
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
                        "r10d" | "r10w" | "r10b" => "r10".into(),
                        "r11d" | "r11w" | "r11b" => "r11".into(),
                        "r12d" | "r12w" | "r12b" => "r12".into(),
                        "r13d" | "r13w" | "r13b" => "r13".into(),
                        "r14d" | "r14w" | "r14b" => "r14".into(),
                        "r15d" | "r15w" | "r15b" => "r15".into(),
                        other => other.to_owned(),
                    },
                    _ => name.to_owned(),
                };
                Some(format!("r:{canon}"))
            }
            Space::Temp => Some(format!("t:{}", v.offset)),
            _ => None,
        }
    };
    let is_callee_saved = |k: &str| -> bool {
        if k.starts_with("s:") {
            return true;
        }
        let Some(reg) = k.strip_prefix("r:") else {
            return false;
        };
        match arch {
            zeus_core::arch::Architecture::X86_64 => {
                matches!(reg, "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15")
            }
            zeus_core::arch::Architecture::Arm64 => matches!(
                reg,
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
            ),
            zeus_core::arch::Architecture::Mips32 | zeus_core::arch::Architecture::Mips64 => {
                matches!(
                    reg,
                    "s0" | "s1" | "s2" | "s3" | "s4" | "s5" | "s6" | "s7" | "fp" | "gp"
                )
            }
            zeus_core::arch::Architecture::Xtensa => reg == "a1",
            _ => false,
        }
    };
    let retain_after_call = |state: &mut BTreeMap<String, TrackedVal>, xtensa_win: u64| {
        if arch == zeus_core::arch::Architecture::Xtensa && matches!(xtensa_win, 4 | 8 | 12) {
            state.retain(|k, _| {
                if is_callee_saved(k) {
                    return true;
                }
                k.strip_prefix("r:a")
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|idx| idx < xtensa_win)
            });
        } else {
            state.retain(|k, _| is_callee_saved(k));
        }
    };
    let mut escaping_stack = BTreeSet::<i64>::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Load | Op::Store => {
                    for node in insn.inputs.iter().skip(1).chain(insn.output.iter()) {
                        if node.space == Space::Stack {
                            escaping_stack.insert(node.offset as i64);
                        }
                    }
                }
                _ => {
                    for node in insn.inputs.iter().chain(insn.output.iter()) {
                        if node.space == Space::Stack {
                            escaping_stack.insert(node.offset as i64);
                        }
                    }
                }
            }
        }
    }
    let n = zir.blocks.len();
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    let mut dfs = vec![zir.entry];
    while let Some(bid) = dfs.pop() {
        if bid >= n || visited[bid] {
            continue;
        }
        visited[bid] = true;
        order.push(bid);
        for &succ in zir.blocks[bid].successors.iter().rev() {
            if !visited.get(succ).copied().unwrap_or(true) {
                dfs.push(succ);
            }
        }
    }
    let mut out_state: Vec<Option<BTreeMap<String, TrackedVal>>> = vec![None; n];
    for _ in 0..8 {
        let mut changed = false;
        for &bid in &order {
            let mut state = if bid == zir.entry {
                BTreeMap::new()
            } else {
                let mut acc: Option<BTreeMap<String, TrackedVal>> = None;
                for &p in &zir.blocks[bid].predecessors {
                    if let Some(pm) = out_state.get(p).and_then(|o| o.as_ref()) {
                        acc = Some(match acc {
                            None => pm.clone(),
                            Some(mut cur) => {
                                cur.retain(|k, v| pm.get(k) == Some(v));
                                cur
                            }
                        });
                    }
                }
                acc.unwrap_or_default()
            };
            let lookup_val =
                |v: &VarNode, st: &BTreeMap<String, TrackedVal>| -> Option<TrackedVal> {
                    if v.space == Space::Constant {
                        return Some(TrackedVal::Const(v.offset & addr_mask));
                    }
                    var_key(v).and_then(|k| st.get(&k).copied())
                };
            let mut last_xtensa_win = 0u64;
            for insn in &zir.blocks[bid].insns {
                if insn.op == Op::CallOther
                    && insn.note.as_deref() == Some("pcodeop:xtensa_call_win")
                {
                    last_xtensa_win = insn
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map_or(0, |v| v.offset);
                    continue;
                }
                match insn.op {
                    Op::Call | Op::CallInd => {
                        retain_after_call(&mut state, last_xtensa_win);
                        last_xtensa_win = 0;
                    }
                    Op::Store => {
                        if let [ptr, val] = insn.inputs.as_slice()
                            && ptr.space == Space::Stack
                        {
                            let off = ptr.offset as i64;
                            if !escaping_stack.contains(&off) {
                                let skey = format!("s:{off}");
                                if let Some(tv) = lookup_val(val, &state) {
                                    state.insert(skey, tv);
                                } else {
                                    state.remove(&skey);
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(out) = &insn.output
                            && let Some(k) = var_key(out)
                        {
                            let new_val = match (insn.op, insn.inputs.as_slice()) {
                                (Op::Copy | Op::ZExt | Op::SExt | Op::Trunc, [src]) => {
                                    lookup_val(src, &state)
                                }
                                (Op::Add, [a, b]) => {
                                    match (lookup_val(a, &state), lookup_val(b, &state)) {
                                        (
                                            Some(TrackedVal::Const(x)),
                                            Some(TrackedVal::Const(y)),
                                        ) => Some(TrackedVal::Const(x.wrapping_add(y) & addr_mask)),
                                        (Some(v), Some(TrackedVal::Const(0)))
                                        | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                        _ => None,
                                    }
                                }
                                (Op::Or, [a, b]) => {
                                    match (lookup_val(a, &state), lookup_val(b, &state)) {
                                        (
                                            Some(TrackedVal::Const(x)),
                                            Some(TrackedVal::Const(y)),
                                        ) => Some(TrackedVal::Const((x | y) & addr_mask)),
                                        (Some(v), Some(TrackedVal::Const(0)))
                                        | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                        _ => None,
                                    }
                                }
                                (Op::Xor, [a, b]) => {
                                    match (lookup_val(a, &state), lookup_val(b, &state)) {
                                        (
                                            Some(TrackedVal::Const(x)),
                                            Some(TrackedVal::Const(y)),
                                        ) => Some(TrackedVal::Const((x ^ y) & addr_mask)),
                                        (Some(v), Some(TrackedVal::Const(0)))
                                        | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                        _ => None,
                                    }
                                }
                                (Op::Sub, [a, b]) => {
                                    match (lookup_val(a, &state), lookup_val(b, &state)) {
                                        (
                                            Some(TrackedVal::Const(x)),
                                            Some(TrackedVal::Const(y)),
                                        ) => Some(TrackedVal::Const(x.wrapping_sub(y) & addr_mask)),
                                        _ => None,
                                    }
                                }
                                (Op::Load, [ptr]) => {
                                    if ptr.space == Space::Stack {
                                        let off = ptr.offset as i64;
                                        if !escaping_stack.contains(&off) {
                                            state.get(&format!("s:{off}")).copied()
                                        } else {
                                            None
                                        }
                                    } else if let Some(TrackedVal::Const(slot_va)) =
                                        lookup_val(ptr, &state)
                                    {
                                        if let Some(val) =
                                            read_mips_local_got(analysis, slot_va, ptr_bytes)
                                        {
                                            Some(TrackedVal::Const(val & addr_mask))
                                        } else if let Some(target) =
                                            resolve_indirect_slot_va(analysis, slot_va, ptr_bytes)
                                        {
                                            Some(TrackedVal::ResolvedTarget(target))
                                        } else {
                                            read_readonly_pointer(analysis, slot_va, ptr_bytes)
                                                .map(|v| TrackedVal::Const(v & addr_mask))
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            if let Some(v) = new_val {
                                state.insert(k, v);
                            } else {
                                state.remove(&k);
                            }
                        }
                    }
                }
            }
            if out_state[bid].as_ref() != Some(&state) {
                out_state[bid] = Some(state);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for &bid in &order {
        let mut state = if bid == zir.entry {
            BTreeMap::new()
        } else {
            let mut acc: Option<BTreeMap<String, TrackedVal>> = None;
            for &p in &zir.blocks[bid].predecessors {
                if let Some(pm) = out_state.get(p).and_then(|o| o.as_ref()) {
                    acc = Some(match acc {
                        None => pm.clone(),
                        Some(mut cur) => {
                            cur.retain(|k, v| pm.get(k) == Some(v));
                            cur
                        }
                    });
                }
            }
            acc.unwrap_or_default()
        };
        let lookup_val = |v: &VarNode, st: &BTreeMap<String, TrackedVal>| -> Option<TrackedVal> {
            if v.space == Space::Constant {
                return Some(TrackedVal::Const(v.offset & addr_mask));
            }
            var_key(v).and_then(|k| st.get(&k).copied())
        };
        let mut last_xtensa_win = 0u64;
        for insn in &mut zir.blocks[bid].insns {
            if insn.op == Op::CallOther && insn.note.as_deref() == Some("pcodeop:xtensa_call_win") {
                last_xtensa_win = insn
                    .inputs
                    .first()
                    .filter(|v| v.space == Space::Constant)
                    .map_or(0, |v| v.offset);
                continue;
            }
            match insn.op {
                Op::CallInd => {
                    if let Some(target_var) = insn.inputs.first() {
                        let resolved = match lookup_val(target_var, &state) {
                            Some(TrackedVal::ResolvedTarget(t)) => Some(t),
                            Some(TrackedVal::Const(va)) if is_direct_call_target(va) => Some(va),
                            _ => None,
                        };
                        if let Some(target_va) = resolved {
                            insn.op = Op::Call;
                            insn.inputs[0] = VarNode::constant(target_va, ptr_size);
                            insn.note = None;
                        }
                    }
                    retain_after_call(&mut state, last_xtensa_win);
                    last_xtensa_win = 0;
                }
                Op::BranchInd => {
                    if !exclude_branch_addrs.contains(&insn.address)
                        && let Some(target_var) = insn.inputs.first()
                    {
                        let resolved = match lookup_val(target_var, &state) {
                            Some(TrackedVal::ResolvedTarget(t)) => Some(t),
                            Some(TrackedVal::Const(va)) if is_direct_branch_target(va) => Some(va),
                            _ => None,
                        };
                        if let Some(target_va) = resolved {
                            insn.op = Op::Branch;
                            insn.inputs = vec![VarNode::constant(target_va, ptr_size)];
                            insn.note = None;
                        }
                    }
                }
                Op::Call => {
                    retain_after_call(&mut state, last_xtensa_win);
                    last_xtensa_win = 0;
                }
                Op::Store => {
                    if let [ptr, val] = insn.inputs.as_slice()
                        && ptr.space == Space::Stack
                    {
                        let off = ptr.offset as i64;
                        if !escaping_stack.contains(&off) {
                            let skey = format!("s:{off}");
                            if let Some(tv) = lookup_val(val, &state) {
                                state.insert(skey, tv);
                            } else {
                                state.remove(&skey);
                            }
                        }
                    }
                }
                _ => {
                    if let Some(out) = &insn.output
                        && let Some(k) = var_key(out)
                    {
                        let out_size = out.size;
                        let new_val = match (insn.op, insn.inputs.as_slice()) {
                            (Op::Copy | Op::ZExt | Op::SExt | Op::Trunc, [src]) => {
                                lookup_val(src, &state)
                            }
                            (Op::Add, [a, b]) => {
                                match (lookup_val(a, &state), lookup_val(b, &state)) {
                                    (Some(TrackedVal::Const(x)), Some(TrackedVal::Const(y))) => {
                                        Some(TrackedVal::Const(x.wrapping_add(y) & addr_mask))
                                    }
                                    (Some(v), Some(TrackedVal::Const(0)))
                                    | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                    _ => None,
                                }
                            }
                            (Op::Or, [a, b]) => {
                                match (lookup_val(a, &state), lookup_val(b, &state)) {
                                    (Some(TrackedVal::Const(x)), Some(TrackedVal::Const(y))) => {
                                        Some(TrackedVal::Const((x | y) & addr_mask))
                                    }
                                    (Some(v), Some(TrackedVal::Const(0)))
                                    | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                    _ => None,
                                }
                            }
                            (Op::Xor, [a, b]) => {
                                match (lookup_val(a, &state), lookup_val(b, &state)) {
                                    (Some(TrackedVal::Const(x)), Some(TrackedVal::Const(y))) => {
                                        Some(TrackedVal::Const((x ^ y) & addr_mask))
                                    }
                                    (Some(v), Some(TrackedVal::Const(0)))
                                    | (Some(TrackedVal::Const(0)), Some(v)) => Some(v),
                                    _ => None,
                                }
                            }
                            (Op::Sub, [a, b]) => {
                                match (lookup_val(a, &state), lookup_val(b, &state)) {
                                    (Some(TrackedVal::Const(x)), Some(TrackedVal::Const(y))) => {
                                        Some(TrackedVal::Const(x.wrapping_sub(y) & addr_mask))
                                    }
                                    _ => None,
                                }
                            }
                            (Op::Load, [ptr]) => {
                                if ptr.space == Space::Stack {
                                    let off = ptr.offset as i64;
                                    if !escaping_stack.contains(&off) {
                                        state.get(&format!("s:{off}")).copied()
                                    } else {
                                        None
                                    }
                                } else if let Some(TrackedVal::Const(slot_va)) =
                                    lookup_val(ptr, &state)
                                {
                                    if let Some((val, note)) =
                                        read_mips_local_got(analysis, slot_va, ptr_bytes)
                                            .map(|v| (v, "mips_local_got"))
                                            .or_else(|| {
                                                read_code_literal_pool_word(
                                                    analysis,
                                                    insn.address,
                                                    slot_va,
                                                    out_size,
                                                )
                                                .map(|v| (v, "literal_pool"))
                                            })
                                    {
                                        let masked = val & addr_mask;
                                        insn.op = Op::Copy;
                                        insn.inputs = vec![VarNode::constant(masked, out_size)];
                                        insn.note = Some(note.into());
                                        folded_local_got = true;
                                        Some(TrackedVal::Const(masked))
                                    } else if let Some(target) =
                                        resolve_indirect_slot_va(analysis, slot_va, ptr_bytes)
                                    {
                                        Some(TrackedVal::ResolvedTarget(target))
                                    } else {
                                        read_readonly_pointer(analysis, slot_va, ptr_bytes)
                                            .map(|v| TrackedVal::Const(v & addr_mask))
                                    }
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        if let Some(v) = new_val {
                            state.insert(k, v);
                        } else {
                            state.remove(&k);
                        }
                    }
                }
            }
        }
    }
    folded_local_got
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_ssa_pipeline<'a, 'b>(
    analysis: &'a Analysis,
    function: &'a zeus_analysis::analysis::Function,
    exception_sites: Option<&'a [ExceptionSite]>,
    library: &'a TypeLibrary,
    debug: Option<&'a zeus_analysis::analysis::EmbeddedDwarf>,
    deobf: Option<&zeus_ir::deobf::DeobfConfig>,
    verified: Option<&VerifiedDeobfOverrides>,
    for_export: bool,
    enable_sailr: bool,
    include_value_flow: bool,
    emit_stage_lines: bool,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    precomputed_summaries: Option<&HashMap<u64, zeus_core::db::StoredInterprocSummary>>,
    interproc: InterprocBudget,
    insn_override: Option<&'b [zeus_arch::decode::Instruction]>,
    graph_override: Option<Graph>,
    uefi_ctx: Option<&crate::uefi::UefiModuleContext>,
) -> Result<PipelineOutcome<'a, 'b>, String>
where
    'a: 'b,
{
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    let is_sweep = interproc == InterprocBudget::Sweep;
    let mut partial_reason: Option<String> = None;
    let graph = match graph_override {
        Some(g) => g,
        None => {
            let _t_graph = StageTimer::enter(function.start, "graph");
            Graph::for_pseudocode(analysis, function).map_err(str::to_owned)?
        }
    };
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    if deadline_exceeded(deadline) {
        return Ok(PipelineOutcome::BudgetExceeded {
            function,
            reason: "graph".into(),
        });
    }
    let arch = analysis.layout.architecture_at(function.start);

    let instrs: &'b [zeus_arch::decode::Instruction] =
        insn_override.unwrap_or(&analysis.instructions);
    let raw_blocks = graph.native_blocks(instrs);
    let x86_frame_info = if matches!(
        arch,
        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
    ) {
        native_abi::collect_x86_call_frame_info(analysis, &raw_blocks)
    } else {
        native_abi::X86CallFrameInfo {
            deltas: BTreeMap::new(),
            noreturn: BTreeSet::new(),
        }
    };
    let mut frame_alloc_bytes = estimate_frame_alloc_bytes(
        arch,
        &raw_blocks,
        &x86_frame_info.deltas,
        &x86_frame_info.noreturn,
    );

    let default_conv = default_convention(arch, analysis.layout.format);
    let conv = if let Some(gm) = analysis.metadata.go_module.as_ref()
        && function.name != "entry"
        && !function.name.starts_with('_')
        && !function.name.ends_with("@plt")
        && !function.name.starts_with("runtime.asm")
        && !function.name.starts_with("runtime.morestack")
        && !function.name.ends_with(".abi0")
        && !function.name.starts_with("x_cgo_")
        && !function.name.contains(".cgo")
        && ((gm.max_pc > gm.min_pc && (gm.min_pc..gm.max_pc).contains(&function.start))
            || function.name.contains('.'))
    {
        match arch {
            zeus_core::arch::Architecture::X86_64 => CallingConvention::GoAbiX64,
            zeus_core::arch::Architecture::Arm64 => CallingConvention::GoAbiArm64,
            _ => default_conv,
        }
    } else {
        default_conv
    };
    let ptr_bytes = u64::from(arch.bits() / 8).max(2);
    let debug_sig = |address| debug?.prototypes.get(&address);
    let _t_fp = StageTimer::enter(function.start, "fingerprints");
    let matches = if for_export {
        BTreeMap::new()
    } else {
        fingerprints::resolve(analysis, library)
    };
    drop(_t_fp);
    let configured_sig = |address| {
        let name = if address == function.start {
            if function.name.starts_with("sub_") {
                analysis
                    .display_name(address)
                    .or(Some(function.name.as_str()))
            } else {
                Some(function.name.as_str())
            }
        } else {
            analysis
                .display_name(address)
                .or_else(|| {
                    analysis
                        .layout
                        .elf_got_imports
                        .get(&address)
                        .map(String::as_str)
                })
                .or_else(|| super::resolve_single_jump_thunk_symbol(analysis, address))
        };
        let lookup_builtins = |sym: &str| {
            library.get_function_with_builtins(sym).or_else(|| {
                sym.strip_suffix("_REAL")
                    .or_else(|| sym.strip_suffix("_DEFAULT"))
                    .and_then(|stripped| library.get_function_with_builtins(stripped))
            })
        };
        name.and_then(|name| library.get_function(name))
            .or_else(|| matches.get(&address).map(|(_, item)| &item.signature))
            .or_else(|| name.and_then(lookup_builtins))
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
    let _t_lift = StageTimer::enter(function.start, "lift");
    let mut lifted = if arch == zeus_core::arch::Architecture::Wasm
        && raw_blocks
            .iter()
            .flat_map(|b| b.1.iter())
            .all(|ins| ins.sleigh.is_none())
    {
        let default_wasm = zeus_core::arch::WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        if let Some(wf) = wasm.func_by_va(function.start) {
            let start_idx = instrs.partition_point(|ins| ins.address < wf.va);
            let end_idx = instrs.partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
            if end_idx > start_idx {
                zeus_ir::lift_wasm_function(
                    &function.name,
                    function.start,
                    &instrs[start_idx..end_idx],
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
    } else if matches!(
        arch,
        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
    ) {
        let mut z = lift_blocks_with_call_deltas(
            &function.name,
            arch,
            &raw_blocks,
            &transfers,
            &x86_frame_info.deltas,
            &x86_frame_info.noreturn,
        );
        native_abi::fold_x86_pic_thunk_calls(analysis, &mut z);
        z
    } else {
        let mut z = lift_blocks_with_frame_transfers(&function.name, arch, &raw_blocks, &transfers);
        native_abi::fold_x86_pic_thunk_calls(analysis, &mut z);
        z
    };
    drop(_t_lift);
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    if deadline_exceeded(deadline) {
        return Ok(PipelineOutcome::BudgetExceeded {
            function,
            reason: "lift".into(),
        });
    }
    let mut prov_input = ProvenanceInput::default();
    let mut unimplemented_insns = 0usize;
    let mut has_return_insn = false;
    if !for_export {
        let mut counted_unimpl = BTreeSet::new();
        for block in &lifted.blocks {
            for insn in &block.insns {
                if insn.op == Op::Unimplemented && counted_unimpl.insert(insn.address) {
                    unimplemented_insns += 1;
                }
            }
        }
        for &(_, rows, _) in &raw_blocks {
            for row in rows {
                if row.flow == zeus_arch::decode::Flow::Return {
                    has_return_insn = true;
                }
                if is_decode_stub_mnemonic(&row.mnemonic) && counted_unimpl.insert(row.address) {
                    unimplemented_insns += 1;
                }
            }
        }
    }
    if !for_export && !is_sweep {
        for &(_, rows, _) in &raw_blocks {
            for row in rows {
                prov_input
                    .decoded_insns
                    .push((row.address, row.mnemonic.clone()));
            }
        }
        prov_input.pre_opt_reachable_addrs = collect_reachable_addrs(&lifted);
        for block in &lifted.blocks {
            for insn in &block.insns {
                if insn.address == 0 {
                    continue;
                }
                if insn.op != Op::Nop {
                    prov_input.non_nop_lifted_addrs.insert(insn.address);
                }
                if matches!(insn.op, Op::Opaque | Op::Unimplemented) {
                    prov_input.opaque_addrs.insert(insn.address);
                }
            }
        }
    }
    let _t_cg = StageTimer::enter(function.start, "call_graph");
    if arch == zeus_core::arch::Architecture::Xtensa {
        let mut xtensa_entry_addrs = BTreeSet::new();
        for block in &lifted.blocks {
            for insn in &block.insns {
                if insn.op == Op::CallOther
                    && matches!(
                        insn.note.as_deref(),
                        Some("pcodeop:xtensa_entry" | "pcodeop:xtensa_retw")
                    )
                    && insn.address != 0
                {
                    xtensa_entry_addrs.insert(insn.address);
                    if frame_alloc_bytes == 0
                        && insn.note.as_deref() == Some("pcodeop:xtensa_entry")
                        && let Some(fs_var) = insn.inputs.first()
                    {
                        if fs_var.space == Space::Constant {
                            frame_alloc_bytes = fs_var.offset;
                        } else if let Some(def) = block.insns.iter().find(|d| {
                            d.output
                                .as_ref()
                                .is_some_and(|o| o.base_key() == fs_var.base_key())
                                && d.op == Op::Copy
                        }) && let Some(c) =
                            def.inputs.first().filter(|v| v.space == Space::Constant)
                        {
                            frame_alloc_bytes = c.offset;
                        }
                    }
                }
            }
        }
        if !is_sweep && !for_export {
            prov_input.boilerplate_addrs.extend(xtensa_entry_addrs);
        }
    }
    let protected_calls = exceptions::add_catch_edges(&mut lifted, &catch_scopes);
    seed_mips_pic_entry_t9(&mut lifted, function.start);
    seed_mips_entry_gp(analysis, &mut lifted);
    resolve_constant_indirect_calls(analysis, &mut lifted, &BTreeSet::new());
    let candidate_indirect_branches = collect_candidate_indirect_branches(&lifted);
    let go_morestack_addrs = if matches!(
        conv,
        CallingConvention::GoAbiX64 | CallingConvention::GoAbiArm64
    ) && protected_calls.is_empty()
    {
        strip_go_morestack_prologue(&mut lifted, analysis)
    } else {
        BTreeSet::new()
    };
    if !go_morestack_addrs.is_empty() {
        prov_input.boilerplate_addrs.extend(go_morestack_addrs);
    }
    let msvc_cookie_addrs = if enable_sailr && !for_export && protected_calls.is_empty() {
        strip_msvc_security_cookie_calls(&mut lifted, analysis)
    } else {
        BTreeSet::new()
    };
    if !msvc_cookie_addrs.is_empty() && !is_sweep && !for_export {
        prov_input.boilerplate_addrs.extend(msvc_cookie_addrs);
    }
    let cg_budget = if is_sweep || (for_export && precomputed_summaries.is_some()) {
        call_graph::CallGraphBudget::sweep()
    } else if analysis.is_fast_lazy() {
        call_graph::CallGraphBudget::lazy()
    } else {
        call_graph::CallGraphBudget::full()
    };
    let mut calls = call_graph::collect_with_budget(
        analysis,
        function,
        &mut lifted,
        abi_regs,
        lookup_sig,
        cg_budget,
        precomputed_summaries,
    );
    if precomputed_summaries.is_none()
        && analysis.interproc_summaries.is_none()
        && !is_sweep
        && !for_export
    {
        let (max_scc_nodes, sub_budget) = if analysis.is_fast_lazy() {
            (96, 512)
        } else {
            (48, crate::interproc::MAX_INTERPROC_LOCAL_INSNS)
        };
        let sub_sums = crate::interproc::compute_subgraph_summaries_with_bodies(
            analysis,
            function.start,
            Some(&lifted),
            &calls.bodies,
            &calls.truncated_bodies,
            max_scc_nodes,
            sub_budget,
        );
        for (target, sum) in sub_sums {
            if sum.noreturn {
                calls.noreturn.insert(target);
            }
            if target != function.start {
                if !calls.signatures.contains_key(&target)
                    && let Some(arity) = sum.arity
                {
                    calls.arities.entry(target).or_insert(usize::from(arity));
                }
                if sum.variadic {
                    calls.variadic.insert(target);
                }
                if sum.sret_x8 {
                    calls.sret_x8.insert(target);
                }
                if !sum.stack_args.is_empty() && !calls.signatures.contains_key(&target) {
                    calls
                        .stack_arguments
                        .entry(target)
                        .or_insert_with(|| sum.stack_args.clone());
                }
                calls.summaries.entry(target).or_insert(sum);
            }
        }
    }
    calls
        .noreturn
        .extend(x86_frame_info.noreturn.iter().copied());
    calls.classify_prototypes(&lifted, library, conv);
    prune_noreturn_fallthrough(&mut lifted, &calls.noreturn, &protected_calls);
    drop(_t_cg);
    let mut debug_void: BTreeSet<_> = std::iter::once(function.start)
        .chain(calls.arities.keys().copied())
        .chain(calls.signatures.keys().copied())
        .filter(|address| {
            (analysis.layout.debug_void_functions.contains(address)
                && !calls.signatures.contains_key(address))
                || (*address != function.start
                    && !calls.layouts.contains_key(address)
                    && (calls
                        .signatures
                        .get(address)
                        .is_some_and(|sig| *sig.return_type == TypeKind::Void)
                        || (!calls.signatures.contains_key(address)
                            && analysis
                                .interproc_summaries
                                .as_deref()
                                .and_then(|m| m.get(address))
                                .is_some_and(|s| !s.returns_value))))
        })
        .collect();
    for address in &debug_void {
        calls.inferred_layouts.remove(address);
        calls.layouts.remove(address);
    }
    let root_debug_void = debug_void.contains(&function.start);
    let _t_vf = StageTimer::enter(function.start, "value_flow");
    let value_flow = if !include_value_flow
        || for_export
        || is_sweep
        || !protected_calls.is_empty()
        || root_debug_void
    {
        None
    } else if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    } else if deadline_exceeded(deadline) {
        partial_reason.get_or_insert_with(|| "value_flow".into());
        None
    } else if analysis.is_fast_lazy() {
        value_flow::analyze_with_budget(function.start, &lifted, conv, &calls, 16, 2_000)
    } else {
        value_flow::analyze(function.start, &lifted, conv, &calls)
    };
    drop(_t_vf);
    let mut fixed_vararg_arities: BTreeMap<u64, usize> = calls
        .signatures
        .iter()
        .filter(|(_, s)| s.variadic)
        .map(|(&addr, sig)| (addr, sig.params.len()))
        .collect();
    for &addr in &calls.variadic {
        if let Some(&arity) = calls.arities.get(&addr) {
            fixed_vararg_arities.entry(addr).or_insert(arity);
        }
    }
    let vararg_hints = collect_vararg_format_hints(
        analysis,
        library,
        &lifted,
        conv,
        abi_regs,
        &mut calls.variadic,
        &mut fixed_vararg_arities,
    );
    let is_darwin = analysis.layout.format == "Mach-O";
    let uefi_is_entry = analysis.layout.is_uefi() && analysis.layout.entry == Some(function.start);
    let mut uefi_entry_arities = None;
    let mut uefi_entry_layouts = None;
    if uefi_is_entry && abi_regs.len() > 2 {
        let writes_reg = |name: &str| {
            lifted.blocks.iter().flat_map(|b| &b.insns).any(|i| {
                i.output
                    .as_ref()
                    .and_then(|o| o.name.as_deref())
                    .is_some_and(|n| n == name)
            })
        };
        if !writes_reg(abi_regs[2]) {
            let mut clamped = calls.arities.clone();
            for v in clamped.values_mut() {
                if *v > 2 {
                    *v = 2;
                }
            }
            uefi_entry_arities = Some(clamped);
            let mut clamped_layouts = calls.layouts.clone();
            for l in clamped_layouts.values_mut() {
                if l.arguments.len() > 2 {
                    l.arguments.truncate(2);
                }
            }
            uefi_entry_layouts = Some(clamped_layouts);
        }
    }
    let uefi_ind_arities: BTreeMap<u64, usize> = if let Some(u_ctx) = uefi_ctx
        && (!u_ctx.globals.is_empty() || uefi_is_entry)
    {
        let mut probe = lifted.clone();
        to_ssa(&mut probe);
        optimize(&mut probe);
        crate::uefi::resolve_uefi_vtable_calls_in_zir(&probe, u_ctx, uefi_is_entry, ptr_bytes)
            .into_iter()
            .map(|(addr, call)| (addr, call.method.param_count))
            .collect()
    } else {
        BTreeMap::new()
    };
    let bindings = CallBindings {
        convention: conv,
        is_darwin,
        layouts: uefi_entry_layouts.as_ref().unwrap_or(&calls.layouts),
        stack_arguments: &calls.stack_arguments,
        regparm_regs: &calls.regparm_regs,
        arities: uefi_entry_arities.as_ref().unwrap_or(&calls.arities),
        variadic: &calls.variadic,
        fixed_vararg_arities: &fixed_vararg_arities,
        sret_x8: &calls.sret_x8,
        go_write_barriers: &calls.go_write_barriers,
        debug_void: &debug_void,
        vararg_hints: &vararg_hints,
        indirect_call_arities: &uefi_ind_arities,
    };
    let thumb_abi = !for_export
        && known_signature.is_none()
        && !root_debug_void
        && arch == zeus_core::arch::Architecture::Thumb
        && analysis.layout.elf_arm_vfp_abi;
    let thumb_inputs = thumb_abi
        .then(|| crate::thumb_abi::recover_parameters(function.start, &lifted, &calls.bodies));
    let automotive_abi = !for_export
        && known_signature.is_none()
        && !root_debug_void
        && !crate::automotive_abi::result_registers(arch).is_empty();
    let callee_writes_float_return = |body: &ZirFunction| -> bool {
        let Some(fp_reg) = zeus_types::float_return_register(conv) else {
            return false;
        };
        let floating = zeus_types::floating_registers(conv);
        body.blocks.iter().flat_map(|b| &b.insns).any(|i| {
            i.output
                .as_ref()
                .and_then(|o| o.name.as_deref())
                .is_some_and(|n| n == fp_reg || floating.contains(&n))
        })
    };
    let mut inferred_void_callees: Vec<u64> = Vec::new();
    let mut tail_void_candidates: Vec<(u64, Vec<u64>)> = Vec::new();
    let _t_callees = StageTimer::enter(function.start, "callee_ssa_opt");
    for (&address, body) in &mut calls.bodies {
        if is_cancelled(cancel) {
            return Err("Request cancelled.".into());
        }
        if deadline_exceeded(deadline) {
            partial_reason.get_or_insert_with(|| "callee_ssa_opt".into());
            break;
        }
        bindings.prepare(address, body, false);
        to_ssa(body);
        if address != function.start
            && !calls.truncated_bodies.contains(&address)
            && !calls.signatures.contains_key(&address)
            && !calls.layouts.contains_key(&address)
            && !debug_void.contains(&address)
            && !callee_writes_float_return(body)
        {
            if native_abi::is_void_clobbered_or_uninit_return(body, conv) {
                inferred_void_callees.push(address);
            } else {
                let cdom = DomTree::compute(body);
                let mut saw_ret = false;
                let mut all_void_or_tail = true;
                let mut tail_targets: Vec<u64> = Vec::new();
                for block in &body.blocks {
                    if !cdom.idom.get(block.id).is_some_and(Option::is_some) {
                        continue;
                    }
                    for (idx, insn) in block.insns.iter().enumerate() {
                        if insn.op != Op::Return {
                            continue;
                        }
                        saw_ret = true;
                        let Some(ret_val) = insn.inputs.first() else {
                            continue;
                        };
                        let mut cur_val = ret_val;
                        let mut call_target: Option<u64> = None;
                        let mut j = idx;
                        while j > 0 {
                            j -= 1;
                            let prev = &block.insns[j];
                            match prev.op {
                                Op::Nop => continue,
                                Op::Copy => {
                                    if let Some(out) = &prev.output
                                        && out.base_key() == cur_val.base_key()
                                        && out.version == cur_val.version
                                        && let Some(src) = prev.inputs.first()
                                    {
                                        cur_val = src;
                                    }
                                    continue;
                                }
                                Op::Call => {
                                    let is_sleigh_helper = prev
                                        .note
                                        .as_deref()
                                        .is_some_and(|n| n.starts_with("__sleigh_l"));
                                    if !is_sleigh_helper
                                        && let Some(tgt) = prev.inputs.first()
                                        && tgt.space == Space::Constant
                                    {
                                        let ret_matches_call =
                                            prev.output.as_ref().is_none_or(|out| {
                                                out.base_key() == cur_val.base_key()
                                                    && out.version == cur_val.version
                                            }) || prev.note.as_deref() == Some("tail_call");
                                        if ret_matches_call {
                                            call_target = Some(tgt.offset);
                                        }
                                    }
                                    break;
                                }
                                _ => break,
                            }
                        }
                        if let Some(t) = call_target {
                            if !tail_targets.contains(&t) {
                                tail_targets.push(t);
                            }
                        } else {
                            all_void_or_tail = false;
                            break;
                        }
                    }
                    if !all_void_or_tail {
                        break;
                    }
                }
                if saw_ret && all_void_or_tail && !tail_targets.is_empty() {
                    tail_void_candidates.push((address, tail_targets));
                }
            }
        }
        optimize(body);
    }
    drop(_t_callees);
    if !inferred_void_callees.is_empty() {
        for addr in &inferred_void_callees {
            calls.inferred_layouts.remove(addr);
            calls.layouts.remove(addr);
        }
        debug_void.extend(inferred_void_callees);
    }
    if !tail_void_candidates.is_empty() {
        let mut checked_extra: BTreeSet<u64> = BTreeSet::new();
        for _ in 0..4 {
            let mut changed = false;
            for (addr, targets) in &tail_void_candidates {
                if debug_void.contains(addr) {
                    continue;
                }
                let mut all_targets_void = true;
                for &t in targets {
                    if debug_void.contains(&t)
                        || calls
                            .signatures
                            .get(&t)
                            .is_some_and(|s| *s.return_type == TypeKind::Void)
                    {
                        continue;
                    }
                    if !calls.bodies.contains_key(&t)
                        && !calls.signatures.contains_key(&t)
                        && !calls.layouts.contains_key(&t)
                        && checked_extra.insert(t)
                        && let Some(tf) = analysis.function(t)
                        && let Ok(tbody) = analysis.function_body(tf, 256)
                        && tbody.instructions.len() < 256
                    {
                        let arch_at = analysis.layout.architecture_at(tf.start);
                        let nblocks = tbody.graph.native_blocks(&tbody.instructions);
                        let mut tz = if matches!(
                            arch_at,
                            zeus_core::arch::Architecture::X86
                                | zeus_core::arch::Architecture::X86_64
                        ) {
                            let fi = native_abi::collect_x86_call_frame_info(analysis, &nblocks);
                            zeus_ir::lift_blocks_with_call_deltas(
                                &tf.name,
                                arch_at,
                                &nblocks,
                                &[],
                                &fi.deltas,
                                &fi.noreturn,
                            )
                        } else {
                            zeus_ir::lift_blocks(&tf.name, arch_at, &nblocks)
                        };
                        native_abi::fold_x86_pic_thunk_calls(analysis, &mut tz);
                        to_ssa(&mut tz);
                        if !callee_writes_float_return(&tz)
                            && native_abi::is_void_clobbered_or_uninit_return(&tz, conv)
                        {
                            debug_void.insert(t);
                            continue;
                        }
                    }
                    all_targets_void = false;
                }
                if all_targets_void {
                    calls.inferred_layouts.remove(addr);
                    calls.layouts.remove(addr);
                    debug_void.insert(*addr);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
    let bindings = CallBindings {
        convention: conv,
        is_darwin,
        layouts: uefi_entry_layouts.as_ref().unwrap_or(&calls.layouts),
        stack_arguments: &calls.stack_arguments,
        regparm_regs: &calls.regparm_regs,
        arities: uefi_entry_arities.as_ref().unwrap_or(&calls.arities),
        variadic: &calls.variadic,
        fixed_vararg_arities: &fixed_vararg_arities,
        sret_x8: &calls.sret_x8,
        go_write_barriers: &calls.go_write_barriers,
        debug_void: &debug_void,
        vararg_hints: &vararg_hints,
        indirect_call_arities: &uefi_ind_arities,
    };
    let before = lifted.instruction_count();
    let zir_lines = if !emit_stage_lines || for_export || is_sweep {
        Vec::new()
    } else {
        format_zir_stage_lines(&lifted)
    };
    let mut trial = false;
    let mut x86_pair_trial = false;
    let _t_mid = StageTimer::enter(function.start, "middle_ir");
    let (mut zir, memory) = if for_export {
        let mut code = lifted;
        trial = bindings.prepare(function.start, &mut code, known_signature.is_none());
        if !trial && known_signature.is_none() && native_abi::is_x86_pair_candidate(&code) {
            for insn in code.blocks.iter_mut().flat_map(|b| &mut b.insns) {
                if insn.op == Op::Return && insn.inputs.len() == 1 {
                    insn.inputs.push(VarNode::reg("edx", 4));
                }
            }
            x86_pair_trial = true;
        }
        if thumb_abi {
            crate::thumb_abi::prepare(&mut code);
        }
        if automotive_abi {
            crate::automotive_abi::prepare(&mut code);
        }
        to_ssa(&mut code);
        (code, MemorySsa::default())
    } else {
        let MiddleIr {
            values: zir,
            memory,
        } = MiddleIr::lower_with_abi(lifted, |code| {
            trial = bindings.prepare(function.start, code, known_signature.is_none());
            if !trial && known_signature.is_none() && native_abi::is_x86_pair_candidate(code) {
                for insn in code.blocks.iter_mut().flat_map(|b| &mut b.insns) {
                    if insn.op == Op::Return && insn.inputs.len() == 1 {
                        insn.inputs.push(VarNode::reg("edx", 4));
                    }
                }
                x86_pair_trial = true;
            }
            if thumb_abi {
                crate::thumb_abi::prepare(code);
            }
            if automotive_abi {
                crate::automotive_abi::prepare(code);
            }
        });
        (zir, memory)
    };
    drop(_t_mid);
    let (thumb_result, thumb_return_type) = thumb_abi
        .then(|| crate::thumb_abi::resolve(analysis, function, &mut zir))
        .flatten()
        .map_or((None, None), |(result, ty)| (Some(result), ty));
    let (automotive_result, automotive_return_type) = automotive_abi
        .then(|| crate::automotive_abi::resolve(analysis, function, &mut zir, conv))
        .flatten()
        .map_or((None, None), |(result, ty)| (Some(result), ty));
    let mut float_return = trial && native_abi::choose_scalar_return(&mut zir).is_some();
    let x86_pair_return =
        x86_pair_trial && !float_return && native_abi::finalize_x86_pair_return(&mut zir);
    float_return |= matches!(&thumb_result, Some(ReturnEvidence::VfpResult { .. }));
    float_return |= matches!(
        automotive_return_type,
        Some(TypeFact::Concrete(TypeKind::Float { .. }))
    );
    let mut void_by_clobber_or_uninit = false;
    if !float_return && !x86_pair_return && known_signature.is_none() {
        if for_export {
            void_by_clobber_or_uninit = native_abi::is_void_clobbered_or_uninit_return(&zir, conv);
            native_abi::clear_void_clobbered_returns_for_export(&mut zir, conv);
        } else {
            native_abi::clear_void_clobbered_returns(&mut zir, conv);
        }
    }
    if known_signature.is_some_and(|sig| *sig.return_type == TypeKind::Void) {
        for instruction in zir.blocks.iter_mut().flat_map(|block| &mut block.insns) {
            if instruction.op == Op::Return {
                instruction.inputs.clear();
            }
        }
    }
    let mut return_evidence = if debug_prototype {
        if known_signature.is_some_and(|sig| *sig.return_type == TypeKind::Void) {
            ReturnEvidence::DebugVoid
        } else {
            ReturnEvidence::DebugPrototype
        }
    } else if known_signature.is_some() {
        ReturnEvidence::Declared
    } else if root_debug_void {
        ReturnEvidence::DebugVoid
    } else if x86_pair_return {
        ReturnEvidence::RegisterPair {
            registers: ["eax".into(), "edx".into()],
            call_sites: Vec::new(),
            tail_callees: Vec::new(),
        }
    } else if let Some(evidence) = thumb_result.or(automotive_result) {
        evidence
    } else {
        let mut evidence = native_abi::return_evidence(&zir);
        if !is_sweep
            && !for_export
            && let ReturnEvidence::Unresolved {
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
    let mut no_scalar_range = float_return
        || matches!(
            return_evidence,
            ReturnEvidence::DebugVoid
                | ReturnEvidence::VoidTailCall
                | ReturnEvidence::CallerDiscard { .. }
                | ReturnEvidence::RegisterPair { .. }
        );
    let _t_opt = StageTimer::enter(function.start, "optimize");
    let stats = optimize(&mut zir);
    {
        let mut folded_idemp = false;
        for block in &mut zir.blocks {
            for insn in &mut block.insns {
                if matches!(insn.op, Op::Or | Op::And)
                    && insn.inputs.len() == 2
                    && insn.inputs[0] == insn.inputs[1]
                    && insn
                        .output
                        .as_ref()
                        .is_some_and(|o| o.size == insn.inputs[0].size)
                {
                    insn.op = Op::Copy;
                    insn.inputs.truncate(1);
                    folded_idemp = true;
                }
            }
        }
        if folded_idemp {
            optimize(&mut zir);
        }
    }
    if fold_rodata_float_loads(analysis, &mut zir) {
        optimize(&mut zir);
    }
    drop(_t_opt);
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    if deadline_exceeded(deadline) {
        return Ok(PipelineOutcome::BudgetExceeded {
            function,
            reason: "optimize".into(),
        });
    }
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
        let mut deobf_cfg = cfg.clone();
        if let Some(d) = deadline {
            let rem = d.saturating_duration_since(Instant::now());
            let share = rem
                .mul_f64(0.70)
                .min(rem.saturating_sub(std::time::Duration::from_millis(750)));
            let cap = Instant::now() + share;
            deobf_cfg.deadline = Some(deobf_cfg.deadline.map_or(cap, |prev| prev.min(cap)));
        }
        let report = zeus_ir::deobf::deobfuscate_function(&mut zir, &deobf_cfg, Some(&read_ro));
        if report.mba_rewrites > 0
            || report.opaque_branches_pruned > 0
            || report.cff_dispatchers_removed > 0
            || report.indirect_targets_resolved > 0
        {
            optimize(&mut zir);
        }
        deobf_report = Some(report);
        if deadline_exceeded(deadline) {
            return Ok(PipelineOutcome::BudgetExceeded {
                function,
                reason: "deobfuscate".into(),
            });
        }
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
    let _t_sw = StageTimer::enter(function.start, "switches");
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
    let switch_addrs: BTreeSet<u64> = switches.keys().copied().collect();
    if resolve_constant_indirect_calls(analysis, &mut zir, &switch_addrs) {
        optimize(&mut zir);
    }
    let unresolved_indirect_branches = count_unresolved_indirect_branches(
        &zir,
        &candidate_indirect_branches,
        &switches,
        &calls.virtual_calls,
    );
    let uefi_calls = if let Some(u_ctx) = uefi_ctx
        && (!u_ctx.globals.is_empty() || uefi_is_entry)
    {
        crate::uefi::resolve_uefi_vtable_calls_in_zir(&zir, u_ctx, uefi_is_entry, ptr_bytes)
    } else {
        BTreeMap::new()
    };
    drop(_t_sw);
    if !for_export && !is_sweep {
        prov_input.post_opt_reachable_addrs = collect_reachable_addrs(&zir);
    }
    let _t_canary = StageTimer::enter(function.start, "strip_stack_canaries");
    if enable_sailr && !for_export && protected_calls.is_empty() {
        let ptr_bytes = u16::try_from(ptr_bytes).unwrap_or(8);
        let can_be_void = known_signature.is_none()
            && !matches!(
                return_evidence,
                ReturnEvidence::DebugPrototype
                    | ReturnEvidence::Declared
                    | ReturnEvidence::CallerUse { .. }
                    | ReturnEvidence::VfpResult { .. }
                    | ReturnEvidence::RegisterPair { .. }
                    | ReturnEvidence::CallerStorage { .. }
            );
        let (canary_addrs, cleared_to_void) =
            strip_stack_canary_epilogues(&mut zir, analysis, ptr_bytes, can_be_void);
        if cleared_to_void {
            return_evidence = ReturnEvidence::DebugVoid;
            no_scalar_range = true;
        }
        if !canary_addrs.is_empty() {
            if !is_sweep {
                prov_input.boilerplate_addrs.extend(canary_addrs);
            }
            optimize(&mut zir);
        }
    }
    drop(_t_canary);
    let _t_cj = StageTimer::enter(function.start, "cross_jump_revert");
    let cross_jump_reverted = if enable_sailr && !for_export && protected_calls.is_empty() {
        let mut switch_targets = BTreeSet::new();
        for block in &zir.blocks {
            if block
                .insns
                .last()
                .is_some_and(|i| switches.contains_key(&i.address))
            {
                switch_targets.extend(block.successors.iter().copied());
            }
        }
        pre_structure_cfg(&mut zir, &switch_targets)
    } else {
        0
    };
    drop(_t_cj);
    let _t_webs = StageTimer::enter(function.start, "split_stack_slot_webs");
    zeus_ir::frame::split_stack_slot_webs(&mut zir);
    drop(_t_webs);
    let _t_types = StageTimer::enter(function.start, "native_types");
    let mut inferred_types = if for_export {
        FunctionTypes::empty(ptr_bytes)
    } else {
        native_types::infer_with_analysis(
            Some(analysis),
            function.start,
            &zir,
            conv,
            known_signature,
            &calls,
            library,
        )
    };
    if !for_export && known_signature.is_none() {
        inferred_types.apply_object_types(analysis, function.start, library);
        if !is_sweep && !analysis.is_fast_lazy() {
            inferred_types.apply_caller_types(analysis, function.start, conv, library);
        }
    }
    drop(_t_types);
    if let Some(ty) = thumb_return_type.or(automotive_return_type) {
        inferred_types.return_type = ty;
    }
    let has_thumb_floats = thumb_inputs
        .as_ref()
        .is_some_and(|(_, params)| !params.is_empty());
    if let Some((core, params)) = thumb_inputs
        && !params.is_empty()
    {
        inferred_types.parameters.retain(|param| {
            param
                .register
                .as_deref()
                .is_none_or(|register| crate::thumb_abi::observed_core_parameter(register, core))
        });
        inferred_types.parameters.extend(params);
    }
    if ((thumb_abi && matches!(return_evidence, ReturnEvidence::Unresolved { .. }))
        || (automotive_abi
            && zir.architecture == zeus_core::arch::Architecture::TriCore
            && matches!(
                return_evidence,
                ReturnEvidence::Unresolved { .. } | ReturnEvidence::CallerDiscard { .. }
            )))
        && let Some(storage) = crate::thumb_abi::caller_storage(
            analysis,
            function,
            &mut zir,
            &inferred_types.aggregates,
        )
    {
        return_evidence = storage;
        no_scalar_range = true;
    }
    let floating = floating_registers(conv);
    let bank_order_ambiguous = |names: &[&str]| {
        (conv == CallingConvention::TriCoreAbi
            && names.iter().any(|reg| reg.starts_with('a'))
            && names.iter().any(|reg| reg.starts_with('d')))
            || (conv != CallingConvention::Win64
                && names.iter().any(|reg| abi_regs.contains(reg))
                && names.iter().any(|reg| floating.contains(reg)))
    };
    let parameter_order = if known_signature.is_some() {
        ParameterOrder::Declared
    } else if (has_thumb_floats
        && inferred_types.parameters.iter().any(|param| {
            param
                .register
                .as_deref()
                .is_none_or(|register| abi_regs.contains(&register))
        }))
        || bank_order_ambiguous(
            &inferred_types
                .parameters
                .iter()
                .filter_map(|param| param.register.as_deref())
                .collect::<Vec<_>>(),
        )
    {
        ParameterOrder::UnresolvedBetweenBanks
    } else if has_thumb_floats
        && [32, 64].iter().all(|width| {
            inferred_types
                .parameters
                .iter()
                .any(|param| param.ty == TypeFact::Concrete(TypeKind::Float { bits: *width }))
        })
    {
        ParameterOrder::UnresolvedVfpOrder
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
    let ssa_lines = if !emit_stage_lines || for_export || is_sweep {
        Vec::new()
    } else {
        format_zir_stage_lines(&zir)
    };
    let _t_ephis = StageTimer::enter(function.start, "eliminate_phis");
    eliminate_phis(&mut zir);
    drop(_t_ephis);
    let after = zir.instruction_count();
    let _t_dom = StageTimer::enter(function.start, "dom_and_decision_switches");
    let (dom, decision_switches) = if for_export {
        (DomTree::default(), BTreeMap::new())
    } else {
        let dom = DomTree::compute(&zir);
        let decision_switches = switches::recover_decision_trees(&zir, &dom, &switches);
        (dom, decision_switches)
    };
    drop(_t_dom);
    if !for_export && !is_sweep {
        for block in &zir.blocks {
            for insn in &block.insns {
                if insn.address == 0 {
                    continue;
                }
                if insn.op != Op::Nop {
                    prov_input.post_opt_surviving_addrs.insert(insn.address);
                }
                if matches!(
                    insn.op,
                    Op::Branch | Op::CBranch | Op::X86Flags(_) | Op::Arm64Flags(_)
                ) {
                    prov_input.control_addrs.insert(insn.address);
                }
            }
        }
    }
    Ok(PipelineOutcome::Ready(Box::new(PreparedSsaPipeline {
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
        prov_input,
        cross_jump_reverted,
        partial_reason,
        unimplemented_insns,
        unresolved_indirect_branches,
        has_return_insn,
        void_by_clobber_or_uninit,
        uefi_calls,
    })))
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
    let debug = analysis.embedded_debug();
    let debug_has_types = debug.is_some_and(|d| {
        !d.types.definitions.is_empty()
            || !d.types.functions.is_empty()
            || !d.types.fingerprints.is_empty()
            || !d.types.data_object_types.is_empty()
    });
    let embedded_types = if debug_has_types {
        debug.zip(types).and_then(|(debug, configured)| {
            if configured.definitions.is_empty()
                && configured.functions.is_empty()
                && configured.fingerprints.is_empty()
                && configured.data_object_types.is_empty()
            {
                return None;
            }
            let mut library = debug.types.clone();
            library.definitions.extend(configured.definitions.clone());
            library.functions.extend(configured.functions.clone());
            library.fingerprints.extend(configured.fingerprints.clone());
            library
                .data_object_types
                .extend(configured.data_object_types.clone());
            Some(library)
        })
    } else {
        None
    };
    let library = embedded_types
        .as_ref()
        .or_else(|| debug.filter(|_| debug_has_types).map(|d| &d.types))
        .or(types)
        .unwrap_or(default_type_library());
    let deadline = options
        .deadline_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    let cancel = options.cancel.as_deref();
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    let cancel = options.cancel.as_deref();
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let uefi_ctx = if analysis.layout.is_uefi() {
        crate::uefi::discover_uefi_context(analysis)
    } else {
        crate::uefi::UefiModuleContext::default()
    };
    let uefi_overlay_types = if analysis.layout.is_uefi() {
        let mut lib = library.clone();
        uefi_ctx.populate_type_library(&mut lib, analysis.layout.bits);
        if analysis.layout.entry == Some(function.start)
            && !lib.functions.contains_key(&function.name)
            && debug
                .and_then(|d| d.prototypes.get(&function.start))
                .is_none()
        {
            let entry_conv = default_convention(
                analysis.layout.architecture_at(function.start),
                analysis.layout.format,
            );
            lib.insert_function(
                function.name.clone(),
                zeus_types::uefi::uefi_entry_signature(entry_conv, analysis.layout.bits),
            );
        }
        Some(lib)
    } else {
        None
    };
    let library = uefi_overlay_types.as_ref().unwrap_or(library);
    let mut wasm_ret2_typedef: Option<String> = None;
    let wasm_overlay_types = if analysis.layout.architecture == zeus_core::arch::Architecture::Wasm
        && let Some(wasm) = analysis.layout.wasm.as_deref()
    {
        let map_vt = |vt: zeus_core::arch::WasmValType| -> TypeKind {
            match vt {
                zeus_core::arch::WasmValType::I32 => TypeKind::Int {
                    bits: 32,
                    signed: false,
                },
                zeus_core::arch::WasmValType::I64 => TypeKind::Int {
                    bits: 64,
                    signed: false,
                },
                zeus_core::arch::WasmValType::F32 => TypeKind::Float { bits: 32 },
                zeus_core::arch::WasmValType::F64 => TypeKind::Float { bits: 64 },
                zeus_core::arch::WasmValType::V128 => TypeKind::Named("unsigned __int128".into()),
                zeus_core::arch::WasmValType::FuncRef | zeus_core::arch::WasmValType::ExternRef => {
                    TypeKind::Named("uintptr_t".into())
                }
            }
        };
        let wasm_ret2_info =
            |results: &[zeus_core::arch::WasmValType]| -> Option<(String, String)> {
                if results.len() != 2 {
                    return None;
                }
                let pair =
                    |vt: zeus_core::arch::WasmValType| -> Option<(&'static str, &'static str)> {
                        match vt {
                            zeus_core::arch::WasmValType::I32 => Some(("u32", "uint32_t")),
                            zeus_core::arch::WasmValType::I64 => Some(("u64", "uint64_t")),
                            zeus_core::arch::WasmValType::F32 => Some(("f32", "float")),
                            zeus_core::arch::WasmValType::F64 => Some(("f64", "double")),
                            _ => None,
                        }
                    };
                let (tag0, c0) = pair(results[0])?;
                let (tag1, c1) = pair(results[1])?;
                let ty_name = format!("wasm_ret_{tag0}_{tag1}_t");
                let guard = ty_name.to_ascii_uppercase();
                let def = format!(
                    "#ifndef {guard}_DEFINED\n#define {guard}_DEFINED\ntypedef struct {{ {c0} r0; {c1} r1; }} {ty_name};\n#endif"
                );
                Some((ty_name, def))
            };
        let build_sig = |ft: &zeus_core::arch::WasmFuncType| zeus_types::FunctionSignature {
            convention: CallingConvention::WasmAbi,
            return_type: Box::new(
                wasm_ret2_info(&ft.results)
                    .map(|(nm, _)| TypeKind::Named(nm))
                    .unwrap_or_else(|| ft.results.first().copied().map_or(TypeKind::Void, map_vt)),
            ),
            params: ft
                .params
                .iter()
                .enumerate()
                .map(|(i, &vt)| (format!("r{i}"), map_vt(vt)))
                .collect(),
            variadic: false,
            noreturn: false,
            format_arg_index: None,
        };
        let mut lib = library.clone();
        let mut inserted_any = false;
        if let Some(wf) = wasm.func_by_va(function.start)
            && let Some(ft) = wasm.func_type(wf.type_idx)
        {
            if let Some((_, def)) = wasm_ret2_info(&ft.results) {
                wasm_ret2_typedef = Some(def);
            }
            let sig = build_sig(ft);
            lib.insert_function(function.name.clone(), sig.clone());
            if wf.name != function.name {
                lib.insert_function(wf.name.clone(), sig.clone());
            }
            if let Some(disp) = analysis.display_name(function.start)
                && disp != function.name
                && disp != wf.name
            {
                lib.insert_function(disp.to_owned(), sig);
            }
            inserted_any = true;
        }
        for imp in &wasm.imports {
            if imp.kind != zeus_core::arch::WasmImportKind::Function {
                continue;
            }
            let Some(ft) = wasm.func_type(imp.type_idx) else {
                continue;
            };
            let sig = build_sig(ft);
            if let Some(va) = imp.va
                && let Some(disp) = analysis.display_name(va)
            {
                lib.insert_function(disp.to_owned(), sig.clone());
                inserted_any = true;
            }
            if !imp.name.is_empty() {
                lib.insert_function(imp.name.clone(), sig);
                inserted_any = true;
            }
        }
        inserted_any.then_some(lib)
    } else {
        None
    };
    let library = wasm_overlay_types.as_ref().unwrap_or(library);
    let exception_sites = analysis.exception_sites(function);
    let owned_body = if analysis.has_compact_instructions()
        || analysis.layout.format == "PE"
        || analysis.layout.format == "ELF"
        || (!analysis.has_loaded_body(function.start) && analysis.is_on_demand())
    {
        Some(analysis.function_body(function, 24_000)?)
    } else {
        None
    };
    let (owned_insns, owned_graph) = match owned_body {
        Some(body) => (Some(body.instructions), Some(body.graph)),
        None => (None, None),
    };
    let PreparedSsaPipeline {
        function,
        graph,
        raw_blocks,
        mut zir,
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
        frame_alloc_bytes: _,
        vararg_hints: _,
        mut prov_input,
        cross_jump_reverted,
        mut partial_reason,
        unimplemented_insns,
        unresolved_indirect_branches,
        has_return_insn,
        void_by_clobber_or_uninit: _,
        uefi_calls,
    } = match prepare_ssa_pipeline(
        analysis,
        function,
        exception_sites.as_deref(),
        library,
        debug,
        deobf,
        verified,
        false,
        options.enable_sailr,
        options.include_value_flow,
        options.emit_stage_lines,
        deadline,
        cancel,
        None,
        options.interproc,
        owned_insns.as_deref(),
        owned_graph,
        Some(&uefi_ctx),
    )? {
        PipelineOutcome::Ready(pipe) => *pipe,
        PipelineOutcome::BudgetExceeded { function, reason } => {
            return Ok(budget_exceeded_result(function, reason));
        }
    };

    let mut param_map: BTreeMap<String, String> = BTreeMap::new();
    let mut param_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut var_pointee_types: BTreeMap<String, TypeKind> = BTreeMap::new();
    let mut fixed_struct_arrays: BTreeMap<String, Vec<(u64, u64, usize, String)>> = BTreeMap::new();
    type LocalAggSpec<K> = (
        K,
        String,
        u64,
        BTreeMap<u64, String>,
        BTreeMap<(u64, u16), String>,
        Option<crate::aggregates::ArrayStructLayout>,
        Vec<(u64, u64, usize, String)>,
    );
    let mut deferred_heap_structs: Vec<(LocalAggSpec<SsaKey>, bool, usize)> = Vec::new();
    let mut stack_local_structs: Vec<LocalAggSpec<i64>> = Vec::new();
    let mut canonical_structs: BTreeMap<String, String> = BTreeMap::new();
    let norm_struct_key = |s: &str, self_name: &str| -> String {
        s.replace(self_name, "__SELF__")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let dedup_struct =
        |synth: &mut SynthesizedStructOutput, canon_map: &mut BTreeMap<String, String>| -> bool {
            let mut key = norm_struct_key(&synth.def, &synth.type_name);
            for ex in &synth.extra_defs {
                key.push('\n');
                key.push_str(&norm_struct_key(ex, &synth.type_name));
            }
            if let Some(existing) = canon_map.get(&key) {
                synth.type_name = existing.clone();
                false
            } else {
                canon_map.insert(key, synth.type_name.clone());
                true
            }
        };
    let mut global_structs: BTreeMap<u64, (u64, String, BTreeMap<u64, String>)> = BTreeMap::new();
    let mut global_union_fields: BTreeMap<u64, BTreeMap<(u64, u16), String>> = BTreeMap::new();
    let mut global_array_structs: BTreeMap<u64, crate::aggregates::ArrayStructLayout> =
        BTreeMap::new();
    let mut global_struct_defs: BTreeMap<u64, (String, String)> = BTreeMap::new();
    let mut global_fn_ptrs: BTreeMap<u64, String> = BTreeMap::new();

    let space_from_u8 = |code: u8| match code {
        0 => Space::Register,
        1 => Space::Ram,
        2 => Space::Stack,
        3 => Space::Constant,
        _ => Space::Temp,
    };

    let (mut synthesized_struct_defs, mut param_decls, mut ret_c_type, union_fields, array_structs) =
        if let Some(sig) = known_signature {
            let mut defs: Vec<String> = Vec::new();
            let mut pdecls: Vec<(String, String)> = Vec::new();
            let mut used_regs = BTreeSet::new();
            for (i, (pname, pty)) in sig.params.iter().enumerate() {
                let register = inferred_types
                    .parameters
                    .get(i)
                    .and_then(|param| param.register.as_deref())
                    .or_else(|| abi_regs.get(i).copied());
                if let Some(reg) = register {
                    param_map.insert(reg.to_owned(), pname.clone());
                    used_regs.insert(reg.to_owned());
                }
                if let Some(pointee) = pointee_type_from_ty(pty, library) {
                    var_pointee_types.insert(pname.clone(), pointee.clone());
                    if let Some(reg) = register {
                        var_pointee_types.insert(reg.to_owned(), pointee);
                    }
                }
                if let Some(fields) = struct_fields_for_type(pty, library, ptr_bytes) {
                    param_structs.insert(pname.clone(), fields.clone());
                    if let Some(reg) = register {
                        param_structs.insert(reg.to_owned(), fields);
                    }
                }
                let rendered_ty = render_type_name(pty)
                    .map(|t| {
                        let mut norm = normalize_c_type(&t);
                        if norm == "void" {
                            norm = "uint64_t".into();
                        }
                        if inferred_types.const_params.contains(pname)
                            && is_pointer_c_type(&norm)
                            && !norm.starts_with("const ")
                        {
                            format!("const {norm}")
                        } else {
                            norm
                        }
                    })
                    .unwrap_or_else(|| "uint64_t".into());
                pdecls.push((pname.clone(), rendered_ty));
            }
            let skip_extra_params = (analysis.layout.is_uefi()
                && analysis.layout.entry == Some(function.start))
                || analysis.layout.architecture == zeus_core::arch::Architecture::Wasm;
            for param in inferred_types.parameters.iter().skip(if skip_extra_params {
                inferred_types.parameters.len()
            } else {
                sig.params.len()
            }) {
                if let Some(reg) = param.register.as_deref()
                    && used_regs.insert(reg.to_owned())
                {
                    param_map.insert(reg.to_owned(), param.name.clone());
                }
                let mut rendered_ty = None;
                if let TypeFact::Concrete(ty) = &param.ty {
                    if let Some(pointee) = pointee_type_from_ty(ty, library) {
                        var_pointee_types.insert(param.name.clone(), pointee.clone());
                        if let Some(reg) = &param.register {
                            var_pointee_types.insert(reg.clone(), pointee);
                        }
                    }
                    if let Some(fields) = struct_fields_for_type(ty, library, ptr_bytes) {
                        param_structs.insert(param.name.clone(), fields.clone());
                        if let Some(reg) = &param.register {
                            param_structs.insert(reg.clone(), fields);
                        }
                    }
                    rendered_ty = render_type_name(ty).map(|t| normalize_c_type(&t));
                }
                let final_ty = match rendered_ty.as_deref() {
                    Some("void") | None => match param.ty {
                        TypeFact::Bits(128) => "unsigned __int128".into(),
                        TypeFact::Bits(b) if matches!(b, 8 | 16 | 32 | 64) => format!("uint{b}_t"),
                        _ => "uint64_t".into(),
                    },
                    Some(t) => t.to_owned(),
                };
                pdecls.push((param.name.clone(), final_ty));
            }
            let mut union_fields: BTreeMap<String, BTreeMap<(u64, u16), String>> = BTreeMap::new();
            let mut array_structs: BTreeMap<String, crate::aggregates::ArrayStructLayout> =
                BTreeMap::new();
            let mut synth_idx = 0usize;
            for aggregate in &inferred_types.aggregates {
                let qualifies = crate::aggregates::qualifies_for_struct_synthesis(aggregate);
                if !qualifies {
                    continue;
                }
                match aggregate.root_kind {
                    crate::aggregates::AggregateRootKind::Parameter => {
                        if param_structs.contains_key(&aggregate.parameter) {
                            continue;
                        }
                        let mut synth = build_synthesized_struct(
                            aggregate,
                            &inferred_types,
                            &function.name,
                            synth_idx,
                        );
                        if synth.non_ov.is_empty() && synth.unions.is_empty() {
                            continue;
                        }
                        if dedup_struct(&mut synth, &mut canonical_structs) {
                            synth_idx += 1;
                            defs.extend(synth.extra_defs);
                            defs.push(synth.def);
                        }
                        if !synth.fixed_arrays.is_empty() {
                            fixed_struct_arrays
                                .insert(aggregate.parameter.clone(), synth.fixed_arrays.clone());
                            fixed_struct_arrays
                                .insert(aggregate.register.clone(), synth.fixed_arrays);
                        }
                        if let Some(arr) = &aggregate.array_struct {
                            array_structs.insert(aggregate.parameter.clone(), arr.clone());
                            array_structs.insert(aggregate.register.clone(), arr.clone());
                        }
                        if !synth.unions.is_empty() {
                            union_fields.insert(aggregate.parameter.clone(), synth.unions.clone());
                            union_fields.insert(aggregate.register.clone(), synth.unions);
                        }
                        if !synth.non_ov.is_empty() {
                            param_structs
                                .entry(aggregate.parameter.clone())
                                .or_insert_with(|| synth.non_ov.clone());
                            param_structs
                                .entry(aggregate.register.clone())
                                .or_insert(synth.non_ov);
                        }
                    }
                    crate::aggregates::AggregateRootKind::HeapLocal {
                        ssa_space,
                        ssa_offset,
                        ssa_version,
                        from_load,
                    } => {
                        let mut synth = build_synthesized_struct(
                            aggregate,
                            &inferred_types,
                            &function.name,
                            synth_idx,
                        );
                        if synth.non_ov.is_empty() && synth.unions.is_empty() {
                            continue;
                        }
                        if dedup_struct(&mut synth, &mut canonical_structs) {
                            synth_idx += 1;
                            defs.extend(synth.extra_defs);
                            defs.push(synth.def);
                        }
                        let total_accesses: usize =
                            aggregate.fields.iter().map(|f| f.accesses.len()).sum();
                        deferred_heap_structs.push((
                            (
                                (space_from_u8(ssa_space), ssa_offset, ssa_version),
                                synth.type_name,
                                synth.byte_size,
                                synth.non_ov,
                                synth.unions,
                                if from_load {
                                    None
                                } else {
                                    aggregate.array_struct.clone()
                                },
                                synth.fixed_arrays,
                            ),
                            from_load,
                            total_accesses,
                        ));
                    }
                    crate::aggregates::AggregateRootKind::StackLocal { base_offset } => {
                        let mut synth = build_synthesized_struct(
                            aggregate,
                            &inferred_types,
                            &function.name,
                            synth_idx,
                        );
                        if synth.non_ov.is_empty() && synth.unions.is_empty() {
                            continue;
                        }
                        if dedup_struct(&mut synth, &mut canonical_structs) {
                            synth_idx += 1;
                            defs.extend(synth.extra_defs);
                            defs.push(synth.def);
                        }
                        stack_local_structs.push((
                            base_offset,
                            synth.type_name,
                            synth.byte_size,
                            synth.non_ov,
                            synth.unions,
                            aggregate.array_struct.clone(),
                            synth.fixed_arrays,
                        ));
                    }
                    crate::aggregates::AggregateRootKind::Global { address } => {
                        if analysis.layout.is_import_or_got_slot(address) {
                            continue;
                        }
                        let gname = analysis
                            .display_name(address)
                            .filter(|s| !s.starts_with('.'))
                            .map(identifier)
                            .unwrap_or_else(|| format!("g_{address:X}"));
                        if matches!(gname.as_str(), "stdin" | "stdout" | "stderr" | "errno") {
                            continue;
                        }
                        if aggregate.fields.len() == 1
                            && aggregate.fields[0].offset == 0
                            && aggregate.fields[0].callable
                            && aggregate.array_struct.is_none()
                            && aggregate.union_groups.is_empty()
                        {
                            global_fn_ptrs.insert(address, gname);
                            continue;
                        }
                        let mut synth = build_synthesized_struct(
                            aggregate,
                            &inferred_types,
                            &function.name,
                            synth_idx,
                        );
                        if synth.non_ov.is_empty() && synth.unions.is_empty() {
                            continue;
                        }
                        if dedup_struct(&mut synth, &mut canonical_structs) {
                            synth_idx += 1;
                            defs.extend(synth.extra_defs);
                            defs.push(synth.def);
                        }
                        if synth.byte_size < 8 {
                            continue;
                        }
                        global_structs
                            .insert(address, (synth.byte_size, gname.clone(), synth.non_ov));
                        if !synth.unions.is_empty() {
                            global_union_fields.insert(address, synth.unions);
                        }
                        if let Some(arr) = &aggregate.array_struct {
                            global_array_structs.insert(address, arr.clone());
                        }
                        global_struct_defs.insert(address, (gname, synth.type_name));
                    }
                }
            }
            let ret_ty = render_type_name(&sig.return_type)
                .map(|t| {
                    let trimmed = t.trim();
                    if trimmed == "void" {
                        "void".to_owned()
                    } else {
                        normalize_c_type(trimmed)
                    }
                })
                .unwrap_or_else(|| "uint64_t".into());
            (defs, pdecls, ret_ty, union_fields, array_structs)
        } else {
            let respect_pruned_params =
                matches!(
                    conv,
                    CallingConvention::SysVAmd64
                        | CallingConvention::Win64
                        | CallingConvention::GoAbiX64
                        | CallingConvention::GoAbiArm64
                ) && abi_regs.iter().all(|r| is_unmapped_live_in_reg_ident(r));
            if !respect_pruned_params {
                for (i, &reg) in abi_regs.iter().enumerate() {
                    param_map.insert(reg.to_owned(), format!("arg{i}"));
                }
            }
            for param in &inferred_types.parameters {
                if let Some(register) = &param.register {
                    param_map.insert(register.clone(), param.name.clone());
                    if zir.architecture == zeus_core::arch::Architecture::Thumb
                        && analysis.layout.elf_arm_vfp_abi
                        && param.ty == TypeFact::Concrete(TypeKind::Float { bits: 64 })
                        && let Some(double) = register
                            .strip_prefix('d')
                            .and_then(|s| s.parse::<u8>().ok())
                        && double < 8
                    {
                        let bits = format!("bit_cast<uint64_t>({})", param.name);
                        param_map
                            .insert(format!("s{}", double * 2), format!("((uint32_t)({bits}))"));
                        param_map.insert(
                            format!("s{}", double * 2 + 1),
                            format!("((uint32_t)({bits} >> 32))"),
                        );
                    }
                }
            }
            let thumb_float = |param: &crate::hir::HirParameter| {
                (zir.architecture == zeus_core::arch::Architecture::Thumb
                    && analysis.layout.elf_arm_vfp_abi)
                    .then_some(match param.ty {
                        TypeFact::Concrete(TypeKind::Float { bits: 32 }) => Some("float"),
                        TypeFact::Concrete(TypeKind::Float { bits: 64 }) => Some("double"),
                        _ => None,
                    })
                    .flatten()
            };
            let mut union_fields: BTreeMap<String, BTreeMap<(u64, u16), String>> = BTreeMap::new();
            let mut array_structs: BTreeMap<String, crate::aggregates::ArrayStructLayout> =
                BTreeMap::new();
            let mut synthesized_structs: BTreeMap<String, (String, String)> = BTreeMap::new();
            let mut extra_struct_defs: Vec<String> = Vec::new();
            let mut non_overlap_aggs: Vec<(
                &crate::aggregates::AggregateLayout,
                BTreeMap<u64, String>,
            )> = Vec::new();
            let mut synth_idx = 0usize;
            for aggregate in &inferred_types.aggregates {
                if !crate::aggregates::qualifies_for_struct_synthesis(aggregate) {
                    continue;
                }
                let mut synth =
                    build_synthesized_struct(aggregate, &inferred_types, &function.name, synth_idx);
                if synth.non_ov.is_empty() && synth.unions.is_empty() {
                    continue;
                }
                let is_unique = if matches!(
                    aggregate.root_kind,
                    crate::aggregates::AggregateRootKind::Global { .. }
                ) && aggregate.fields.len() == 1
                    && aggregate.fields[0].offset == 0
                    && aggregate.fields[0].callable
                    && aggregate.array_struct.is_none()
                    && aggregate.union_groups.is_empty()
                {
                    false
                } else {
                    dedup_struct(&mut synth, &mut canonical_structs)
                };
                if is_unique {
                    synth_idx += 1;
                }
                match aggregate.root_kind {
                    crate::aggregates::AggregateRootKind::Parameter => {
                        let def = synth.def;
                        let type_name = synth.type_name;
                        let non_ov = synth.non_ov;
                        let unions = synth.unions;
                        if is_unique {
                            extra_struct_defs.extend(synth.extra_defs);
                        }
                        synthesized_structs.insert(
                            aggregate.parameter.clone(),
                            (type_name, if is_unique { def } else { String::new() }),
                        );
                        if !synth.fixed_arrays.is_empty() {
                            fixed_struct_arrays
                                .insert(aggregate.parameter.clone(), synth.fixed_arrays.clone());
                            fixed_struct_arrays
                                .insert(aggregate.register.clone(), synth.fixed_arrays);
                        }
                        if let Some(arr) = &aggregate.array_struct {
                            array_structs.insert(aggregate.parameter.clone(), arr.clone());
                            array_structs.insert(aggregate.register.clone(), arr.clone());
                        }
                        if !unions.is_empty() {
                            union_fields.insert(aggregate.parameter.clone(), unions.clone());
                            union_fields.insert(aggregate.register.clone(), unions);
                        }
                        if !non_ov.is_empty() {
                            non_overlap_aggs.push((aggregate, non_ov));
                        }
                    }
                    crate::aggregates::AggregateRootKind::HeapLocal {
                        ssa_space,
                        ssa_offset,
                        ssa_version,
                        from_load,
                    } => {
                        if is_unique {
                            extra_struct_defs.extend(synth.extra_defs);
                            synthesized_structs.insert(
                                format!("__heap_{:X}_{synth_idx}", function.start),
                                (synth.type_name.clone(), synth.def),
                            );
                        }
                        let total_accesses: usize =
                            aggregate.fields.iter().map(|f| f.accesses.len()).sum();
                        deferred_heap_structs.push((
                            (
                                (space_from_u8(ssa_space), ssa_offset, ssa_version),
                                synth.type_name,
                                synth.byte_size,
                                synth.non_ov,
                                synth.unions,
                                if from_load {
                                    None
                                } else {
                                    aggregate.array_struct.clone()
                                },
                                synth.fixed_arrays,
                            ),
                            from_load,
                            total_accesses,
                        ));
                    }
                    crate::aggregates::AggregateRootKind::StackLocal { base_offset } => {
                        if is_unique {
                            extra_struct_defs.extend(synth.extra_defs);
                            synthesized_structs.insert(
                                format!("__stack_{:X}_{synth_idx}", function.start),
                                (synth.type_name.clone(), synth.def),
                            );
                        }
                        stack_local_structs.push((
                            base_offset,
                            synth.type_name,
                            synth.byte_size,
                            synth.non_ov,
                            synth.unions,
                            aggregate.array_struct.clone(),
                            synth.fixed_arrays,
                        ));
                    }
                    crate::aggregates::AggregateRootKind::Global { address } => {
                        if analysis.layout.is_import_or_got_slot(address) {
                            continue;
                        }
                        let gname = analysis
                            .display_name(address)
                            .filter(|s| !s.starts_with('.'))
                            .map(identifier)
                            .unwrap_or_else(|| format!("g_{address:X}"));
                        if matches!(gname.as_str(), "stdin" | "stdout" | "stderr" | "errno") {
                            continue;
                        }
                        if aggregate.fields.len() == 1
                            && aggregate.fields[0].offset == 0
                            && aggregate.fields[0].callable
                            && aggregate.array_struct.is_none()
                            && aggregate.union_groups.is_empty()
                        {
                            global_fn_ptrs.insert(address, gname);
                            continue;
                        }
                        if is_unique {
                            extra_struct_defs.extend(synth.extra_defs);
                            synthesized_structs.insert(
                                format!("__global_{address:X}_{synth_idx}"),
                                (synth.type_name.clone(), synth.def),
                            );
                        }
                        if synth.byte_size < 8 {
                            continue;
                        }
                        global_structs
                            .insert(address, (synth.byte_size, gname.clone(), synth.non_ov));
                        if !synth.unions.is_empty() {
                            global_union_fields.insert(address, synth.unions);
                        }
                        if let Some(arr) = &aggregate.array_struct {
                            global_array_structs.insert(address, arr.clone());
                        }
                        global_struct_defs.insert(address, (gname, synth.type_name));
                    }
                }
            }
            let rendered_parameter_type = |parameter: &crate::hir::HirParameter| -> String {
                if let Some(f) = thumb_float(parameter) {
                    return f.to_owned();
                }
                if let Some(ty) = native_types::object_parameter_type(parameter, library)
                    && let Some(rendered) = render_type_name(ty)
                {
                    let norm = normalize_c_type(&rendered);
                    if norm != "void" {
                        return norm;
                    }
                }
                let is_const = inferred_types.const_params.contains(&parameter.name);
                let prefix = if is_const { "const " } else { "" };
                if let Some((type_name, _)) = synthesized_structs.get(&parameter.name)
                    && !matches!(parameter.ty, TypeFact::Concrete(TypeKind::Pointer(ref inner)) if !matches!(**inner, TypeKind::Void))
                {
                    return format!("{prefix}struct {type_name} *");
                }
                if let TypeFact::Concrete(ty) = &parameter.ty
                    && let Some(rendered) = render_type_name(ty)
                {
                    let norm = normalize_c_type(&rendered);
                    if norm != "void" {
                        if matches!(ty, TypeKind::Pointer(_)) && !norm.starts_with("const ") {
                            return format!("{prefix}{norm}");
                        }
                        return norm;
                    }
                }
                if let TypeFact::Bits(bits) = parameter.ty
                    && matches!(bits, 8 | 16 | 32 | 64)
                {
                    let signed = parameter.register.as_deref().is_some_and(|reg| {
                        let node = VarNode::reg(reg, bits / 8);
                        inferred_types
                            .signedness
                            .get(&(node.space, node.offset, node.version))
                            .copied()
                            == Some(true)
                    });
                    let int_prefix = if signed { "int" } else { "uint" };
                    return format!("{int_prefix}{bits}_t");
                }
                "uint64_t".into()
            };
            for param in &inferred_types.parameters {
                if let TypeFact::Concrete(ty) = &param.ty {
                    if let Some(pointee) = pointee_type_from_ty(ty, library) {
                        var_pointee_types.insert(param.name.clone(), pointee.clone());
                        if let Some(register) = &param.register {
                            var_pointee_types.insert(register.clone(), pointee);
                        }
                    }
                    if let Some(fields) = struct_fields_for_type(ty, library, ptr_bytes) {
                        if let Some(register) = &param.register {
                            param_structs.insert(register.clone(), fields.clone());
                        }
                        param_structs.insert(param.name.clone(), fields);
                    }
                }
            }
            let pdecls: Vec<(String, String)> = inferred_types
                .parameters
                .iter()
                .map(|p| (p.name.clone(), rendered_parameter_type(p)))
                .collect();
            let mut defs = extra_struct_defs;
            defs.extend(
                synthesized_structs
                    .into_values()
                    .filter_map(|(_, def)| (!def.is_empty()).then_some(def)),
            );
            for (aggregate, fields) in non_overlap_aggs {
                param_structs
                    .entry(aggregate.parameter.clone())
                    .or_insert_with(|| fields.clone());
                param_structs
                    .entry(aggregate.register.clone())
                    .or_insert(fields);
            }
            let mut ret_ty = match &return_evidence {
                ReturnEvidence::DebugVoid
                | ReturnEvidence::VoidTailCall
                | ReturnEvidence::NoReachableReturn
                | ReturnEvidence::CallerDiscard { .. } => "void".into(),
                ReturnEvidence::RegisterPair { registers, .. }
                    if registers[0] == "eax" && registers[1] == "edx" =>
                {
                    "uint64_t".into()
                }
                _ => match &inferred_types.return_type {
                    TypeFact::Concrete(TypeKind::Void)
                        if matches!(
                            return_evidence,
                            ReturnEvidence::DebugPrototype | ReturnEvidence::Declared
                        ) =>
                    {
                        "void".into()
                    }
                    TypeFact::Concrete(ty) => render_type_name(ty)
                        .map(|t| {
                            let tr = t.trim();
                            if tr == "void" {
                                "uint64_t".into()
                            } else {
                                normalize_c_type(tr)
                            }
                        })
                        .unwrap_or_else(|| "uint64_t".into()),
                    TypeFact::Bits(bits) if matches!(bits, 8 | 16 | 32 | 64) => {
                        format!("uint{bits}_t")
                    }
                    _ => "uint64_t".into(),
                },
            };
            if known_signature.is_none()
                && matches!(
                    zir.architecture,
                    zeus_core::arch::Architecture::Arm64 | zeus_core::arch::Architecture::X86_64
                )
            {
                if ret_ty == "uint32_t" {
                    ret_ty = "uint64_t".into();
                } else if ret_ty == "int32_t" {
                    ret_ty = "int64_t".into();
                }
            }
            if known_signature.is_none()
                && matches!(
                    ret_ty.as_str(),
                    "uint64_t" | "int64_t" | "uint32_t" | "int32_t"
                )
                && matches!(
                    zir.architecture,
                    zeus_core::arch::Architecture::Arm64
                        | zeus_core::arch::Architecture::X86_64
                        | zeus_core::arch::Architecture::X86
                )
            {
                let mut defs_map: BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn> = BTreeMap::new();
                for block in &zir.blocks {
                    if dom.idom[block.id].is_none() {
                        continue;
                    }
                    for insn in &block.insns {
                        if let Some(out) = &insn.output
                            && out.version > 0
                        {
                            defs_map.insert((out.space, out.offset, out.version), insn);
                        }
                    }
                }
                fn check_bool_byte(
                    val: &zeus_ir::VarNode,
                    defs_map: &BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn>,
                    calls: &crate::call_graph::CallGraph<'_>,
                    depth: usize,
                ) -> Option<bool> {
                    if depth == 0 {
                        return None;
                    }
                    if val.size == 1 {
                        return Some(true);
                    }
                    if val.space == Space::Constant {
                        return if val.offset <= 1 { Some(false) } else { None };
                    }
                    let def = defs_map.get(&(val.space, val.offset, val.version))?;
                    match def.op {
                        Op::ZExt | Op::Copy => def
                            .inputs
                            .first()
                            .and_then(|v| check_bool_byte(v, defs_map, calls, depth - 1)),
                        Op::InsertBits
                            if def.inputs.len() >= 3
                                && def.inputs[1].size == 1
                                && def.inputs[2].space == Space::Constant
                                && def.inputs[2].offset == 0 =>
                        {
                            fn is_arith_accum(
                                val: &zeus_ir::VarNode,
                                defs_map: &BTreeMap<(Space, u64, u32), &zeus_ir::ZirInsn>,
                                depth: usize,
                            ) -> bool {
                                if depth == 0 || val.version == 0 {
                                    return false;
                                }
                                let Some(d) = defs_map.get(&(val.space, val.offset, val.version))
                                else {
                                    return false;
                                };
                                match d.op {
                                    Op::Add
                                    | Op::Sub
                                    | Op::Mul
                                    | Op::And
                                    | Op::Or
                                    | Op::Xor
                                    | Op::Shl
                                    | Op::LShr
                                    | Op::AShr => true,
                                    Op::Copy | Op::Trunc => d
                                        .inputs
                                        .first()
                                        .is_some_and(|i| is_arith_accum(i, defs_map, depth - 1)),
                                    _ => false,
                                }
                            }
                            if is_arith_accum(&def.inputs[1], defs_map, 4) {
                                None
                            } else {
                                Some(true)
                            }
                        }
                        Op::Phi if !def.inputs.is_empty() => {
                            let mut any_explicit = false;
                            for inp in &def.inputs {
                                any_explicit |= check_bool_byte(inp, defs_map, calls, depth - 1)?;
                            }
                            Some(any_explicit)
                        }
                        Op::Select if def.inputs.len() >= 3 => {
                            let t = check_bool_byte(&def.inputs[1], defs_map, calls, depth - 1)?;
                            let f = check_bool_byte(&def.inputs[2], defs_map, calls, depth - 1)?;
                            Some(t || f)
                        }
                        Op::Call => {
                            def.inputs
                                .first()
                                .filter(|t| t.space == Space::Constant)
                                .and_then(|t| {
                                    calls
                                        .signatures
                                        .get(&t.offset)
                                        .map(|sig| {
                                            matches!(
                                                *sig.return_type,
                                                zeus_types::TypeKind::Bool
                                                    | zeus_types::TypeKind::Int { bits: 8, .. }
                                            )
                                        })
                                        .or_else(|| {
                                            calls.summaries.get(&t.offset).map(|sum| {
                                                sum.returns_value && sum.return_bits == 8
                                            })
                                        })
                                })
                                .filter(|&ok| ok)
                                .map(|_| true)
                        }
                        _ => None,
                    }
                }
                let mut has_ret_val = false;
                let mut all_byte_like = true;
                let mut has_explicit_byte = false;
                for block in &zir.blocks {
                    if dom.idom[block.id].is_none() {
                        continue;
                    }
                    for insn in &block.insns {
                        if insn.op == Op::Return
                            && let Some(val) = insn.inputs.first()
                        {
                            has_ret_val = true;
                            match check_bool_byte(val, &defs_map, &calls, 16) {
                                Some(explicit) => has_explicit_byte |= explicit,
                                None => all_byte_like = false,
                            }
                        }
                    }
                }
                if has_ret_val && all_byte_like && has_explicit_byte {
                    ret_ty = "uint8_t".into();
                }
            }
            (defs, pdecls, ret_ty, union_fields, array_structs)
        };

    if known_signature.is_none() && ret_c_type == "uint8_t" {
        let mut ssa_use_counts: BTreeMap<(Space, u64, u32), usize> = BTreeMap::new();
        for block in &zir.blocks {
            for insn in &block.insns {
                for inp in &insn.inputs {
                    if inp.is_ssa_trackable() {
                        *ssa_use_counts
                            .entry((inp.space, inp.offset, inp.version))
                            .or_insert(0) += 1;
                    }
                }
            }
        }
        let mut ret_used_keys: BTreeSet<(Space, u64, u32)> = BTreeSet::new();
        for block in &zir.blocks {
            if dom.idom[block.id].is_none() {
                continue;
            }
            for insn in &block.insns {
                if insn.op == Op::Return
                    && let Some(val) = insn.inputs.first()
                    && val.is_ssa_trackable()
                {
                    ret_used_keys.insert((val.space, val.offset, val.version));
                }
            }
        }
        for block in &mut zir.blocks {
            for insn in &mut block.insns {
                if insn.op == Op::InsertBits
                    && insn.inputs.len() >= 3
                    && insn.inputs[1].size == 1
                    && insn.inputs[2].space == Space::Constant
                    && insn.inputs[2].offset == 0
                    && let Some(out) = &insn.output
                    && ret_used_keys.contains(&(out.space, out.offset, out.version))
                    && ssa_use_counts
                        .get(&(out.space, out.offset, out.version))
                        .copied()
                        == Some(1)
                {
                    let byte_val = insn.inputs[1].clone();
                    insn.op = Op::ZExt;
                    insn.inputs = vec![byte_val];
                }
            }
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
                    if let Some(pointee) = var_pointee_types.remove(&orig) {
                        var_pointee_types.insert(ident.clone(), pointee);
                    }
                    *pname = ident;
                }
                if let Some(cty) = ov
                    .c_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(fields) = struct_fields_from_c_type_str(cty, types, ptr_bytes) {
                        param_structs.insert(reg.clone(), fields.clone());
                        param_structs.insert(pname.clone(), fields);
                    }
                    if let Some(pointee) = pointee_type_from_c_type_str(cty, types) {
                        var_pointee_types.insert(reg.clone(), pointee.clone());
                        var_pointee_types.insert(pname.clone(), pointee);
                    }
                }
                param_var_overrides.push((
                    orig.clone(),
                    pname.clone(),
                    ov.c_type
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(normalize_c_type),
                ));
                if let Some((decl_name, decl_ty)) = param_decls.iter_mut().find(|(n, _)| n == &orig)
                {
                    *decl_name = pname.clone();
                    if let Some(cty) = ov
                        .c_type
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let norm = normalize_c_type(cty);
                        if norm != "void" {
                            *decl_ty = norm;
                        }
                    }
                }
            }
        }
    }

    let loops = find_natural_loops(&zir, &dom);
    crate::idioms::normalize_prebiased_loop_pointers(&mut zir, &loops);
    let use_counts = count_ssa_uses(&zir);
    let stack_addrs = collect_stack_addrs(&zir);
    let sp_fp_regs_used = collect_non_frame_uses(&zir, &stack_addrs);
    let stack_buffer_slots = collect_stack_buffer_slots(&zir, &stack_addrs);
    let callee_save_slots = collect_callee_save_slots(&zir, &stack_addrs, conv);
    let mut reserved_names: BTreeSet<String> = param_map.values().cloned().collect();
    reserved_names.insert(identifier(&function.name));
    let _t_coal = StageTimer::enter(function.start, "coalesce");
    let (ssa_names, mut local_structs, mut raw_local_vars, coal_partial) =
        crate::coalesce::build_var_coalesce_map(
            &zir,
            native_block_count,
            &loops,
            &use_counts,
            &sp_fp_regs_used,
            &stack_addrs,
            local_overrides,
            types,
            ptr_bytes,
            &inferred_types,
            &reserved_names,
            deadline,
            cancel,
        );
    drop(_t_coal);
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    if coal_partial {
        partial_reason.get_or_insert_with(|| "coalesce".into());
    }
    if deadline_exceeded(deadline) {
        return Ok(budget_exceeded_result(function, "coalesce".into()));
    }
    for info in &mut raw_local_vars {
        if let Some(off) = parse_stack_slot_offset(
            info.key
                .split_once("_w")
                .map_or(info.key.as_str(), |(b, _)| b),
        ) && let Some(&buf_len) = stack_buffer_slots.get(&off)
        {
            info.c_type = format!("uint8_t[{buf_len}]");
        } else {
            info.c_type = normalize_c_type(&info.c_type);
        }
    }
    let stack_renames: BTreeMap<String, String> = inferred_types
        .parameters
        .iter()
        .filter_map(|parameter| {
            Some((
                stack_slot_name(parameter.stack_offset?),
                parameter.name.clone(),
            ))
        })
        .chain(build_stack_renames(&raw_local_vars))
        .collect();
    let mut stack_buffer_names = BTreeSet::new();
    for &off in stack_buffer_slots.keys() {
        let raw_name = stack_slot_name(off);
        stack_buffer_names.insert(
            stack_renames
                .get(&raw_name)
                .cloned()
                .unwrap_or_else(|| raw_name.clone()),
        );
        stack_buffer_names.insert(raw_name);
    }
    // Register user-typed local struct bases alongside parameter structs
    for (k, v) in param_structs {
        local_structs.entry(k).or_insert(v);
    }
    for info in &raw_local_vars {
        if !stack_buffer_names.contains(&info.display_name)
            && let Some(pointee) =
                pointee_type_from_c_type_str(&info.c_type, types.or(Some(library)))
        {
            var_pointee_types
                .entry(info.display_name.clone())
                .or_insert(pointee);
        }
    }
    let mut union_fields = union_fields;
    let mut array_structs = array_structs;
    let mut typed_pointer_elems =
        build_typed_pointer_elems(&zir, &inferred_types, &param_map, &ssa_names);
    let mut int_only_vars: BTreeSet<String> = BTreeSet::new();
    let mut call_def_counts: BTreeMap<String, usize> = BTreeMap::new();
    {
        let resolve_coal_name = |v: &VarNode| -> Option<String> {
            if v.is_ssa_trackable()
                && v.version > 0
                && let Some(n) = ssa_names.get(&(v.space, v.offset, v.version))
            {
                return Some(n.clone());
            }
            None
        };
        for block in &zir.blocks {
            for insn in &block.insns {
                if insn.op == Op::Call
                    && let Some(out) = &insn.output
                    && let Some(n) = resolve_coal_name(out)
                {
                    *call_def_counts.entry(n).or_default() += 1;
                }
                if matches!(
                    insn.op,
                    Op::Mul
                        | Op::UDiv
                        | Op::SDiv
                        | Op::URem
                        | Op::SRem
                        | Op::Shl
                        | Op::LShr
                        | Op::AShr
                        | Op::IntToFloat
                        | Op::FloatToInt
                ) || (insn.op == Op::InsertBits
                    && insn.inputs.get(1).is_some_and(|v| v.size <= 2))
                {
                    if let Some(out) = &insn.output
                        && let Some(n) = resolve_coal_name(out)
                    {
                        int_only_vars.insert(n);
                    }
                    for inp in &insn.inputs {
                        if let Some(n) = resolve_coal_name(inp) {
                            int_only_vars.insert(n);
                        }
                    }
                }
            }
        }
    }
    let mut deferred_by_var: BTreeMap<String, Vec<(LocalAggSpec<SsaKey>, usize)>> = BTreeMap::new();
    for (entry, from_load, total_accesses) in deferred_heap_structs {
        if let Some(vname) = ssa_names.get(&entry.0).cloned()
            && !stack_buffer_names.contains(&vname)
            && !local_structs.contains_key(&vname)
            && !typed_pointer_elems
                .get(&vname)
                .is_some_and(|&(bytes, is_arr)| bytes > 1 || is_arr)
            && !inferred_types
                .parameters
                .iter()
                .any(|parameter| parameter.name == vname)
        {
            if from_load {
                let ptr_width_local = raw_local_vars
                    .iter()
                    .find(|i| i.display_name == vname)
                    .is_some_and(|i| {
                        is_pointer_c_type(&i.c_type)
                            || matches!(i.c_type.trim(), "uint64_t" | "int64_t" | "uintptr_t")
                    });
                if !ptr_width_local
                    || int_only_vars.contains(&vname)
                    || call_def_counts.get(&vname).copied().unwrap_or(0) > 8
                {
                    continue;
                }
            }
            deferred_by_var
                .entry(vname)
                .or_default()
                .push((entry, total_accesses));
        }
    }
    for (vname, mut candidates) in deferred_by_var {
        let best = if candidates.len() > 1 {
            candidates.sort_by_key(|c| std::cmp::Reverse((c.1, c.0.3.len())));
            let best_acc = candidates[0].1;
            let second_acc = candidates[1].1;
            let best_fields = &candidates[0].0.3;
            let is_auto_field_or_elem = |f: &str| {
                let base = f
                    .strip_suffix(']')
                    .and_then(|s| s.split_once('['))
                    .filter(|(_, idx)| !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(f, |(b, _)| b);
                base.strip_prefix("field_").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
            };
            let compat = |f1: &str, f2: &str| {
                f1 == f2
                    || f1.starts_with("u_")
                    || f2.starts_with("u_")
                    || ((f1.contains('[') || f2.contains('['))
                        && is_auto_field_or_elem(f1)
                        && is_auto_field_or_elem(f2))
            };
            let conflict = candidates[1..].iter().any(|(other, _)| {
                other
                    .3
                    .iter()
                    .any(|(off, fname)| best_fields.get(off).is_some_and(|bf| !compat(bf, fname)))
            });
            let dominant = best_acc >= 8 && best_acc >= second_acc.saturating_mul(4);
            if conflict && !dominant {
                continue;
            }
            candidates.into_iter().next().map(|(e, _)| e)
        } else {
            candidates.into_iter().next().map(|(e, _)| e)
        };
        let Some((_, type_name, _byte_size, non_ov, unions, arr_opt, f_arrs)) = best else {
            continue;
        };
        typed_pointer_elems.remove(&vname);
        var_pointee_types.remove(&vname);
        let ptr_ty = format!("struct {type_name} *");
        local_structs.entry(vname.clone()).or_insert(non_ov);
        if !unions.is_empty() {
            union_fields.entry(vname.clone()).or_insert(unions);
        }
        if let Some(arr) = arr_opt {
            array_structs.entry(vname.clone()).or_insert(arr);
        }
        if !f_arrs.is_empty() {
            fixed_struct_arrays.entry(vname.clone()).or_insert(f_arrs);
        }
        if let Some(info) = raw_local_vars.iter_mut().find(|i| i.display_name == vname) {
            info.c_type = ptr_ty;
        }
    }
    let mut stack_slot_fields: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut stack_slot_union_fields: BTreeMap<(String, u16), (String, String)> = BTreeMap::new();
    let mut stack_struct_locals: BTreeMap<String, String> = BTreeMap::new();
    let mut stack_struct_sizes: BTreeMap<String, usize> = BTreeMap::new();
    let estimate_struct_bytes = |type_name: &str, defs: &[String]| -> usize {
        let mut sizes: BTreeMap<String, usize> = BTreeMap::new();
        for def in defs {
            let trimmed = def.trim();
            let (is_union, rest) = if let Some(r) = trimmed.strip_prefix("union ") {
                (true, r)
            } else if let Some(r) = trimmed.strip_prefix("struct ") {
                (false, r)
            } else {
                continue;
            };
            let Some((hdr, body)) = rest.split_once('{') else {
                continue;
            };
            let name = hdr.trim().to_owned();
            let inner = body.rsplit_once('}').map_or(body, |(b, _)| b);
            let mut cur_bytes = 0usize;
            for raw_decl in inner.split(';') {
                let d = raw_decl
                    .trim()
                    .replace("__attribute__((packed))", "")
                    .trim()
                    .to_owned();
                if d.is_empty() {
                    continue;
                }
                let fsize = if let (Some(lb), Some(rb)) = (d.find('['), d.rfind(']'))
                    && lb < rb
                {
                    let count = d[lb + 1..rb].trim().parse::<usize>().unwrap_or(1);
                    let elem = if d.contains("uint16_t") || d.contains("int16_t") {
                        2
                    } else if d.contains("uint32_t") || d.contains("int32_t") || d.contains("float")
                    {
                        4
                    } else if d.contains("uint64_t")
                        || d.contains("int64_t")
                        || d.contains("double")
                    {
                        8
                    } else {
                        1
                    };
                    elem * count
                } else if d.contains("unsigned __int128") {
                    16
                } else if d.contains("uint64_t") || d.contains("int64_t") || d.contains("double") {
                    8
                } else if d.contains("uint32_t") || d.contains("int32_t") || d.contains("float") {
                    4
                } else if d.contains("uint16_t") || d.contains("int16_t") {
                    2
                } else if d.contains("uint8_t") || d.contains("int8_t") {
                    1
                } else if let Some(sub) = d
                    .strip_prefix("union ")
                    .or_else(|| d.strip_prefix("struct "))
                    .and_then(|s| s.split_whitespace().next())
                {
                    sizes.get(sub).copied().unwrap_or(8)
                } else {
                    8
                };
                let comma_extra = d.matches(',').count();
                let decl_bytes = fsize.saturating_mul(comma_extra + 1);
                if is_union {
                    cur_bytes = cur_bytes.max(fsize);
                } else {
                    cur_bytes = cur_bytes.saturating_add(decl_bytes);
                }
            }
            if cur_bytes > 0 {
                sizes.insert(name, cur_bytes);
            }
        }
        sizes.get(type_name).copied().unwrap_or(0)
    };
    for (base_offset, type_name, byte_size, non_ov, unions, arr_opt, f_arrs) in stack_local_structs
    {
        let base_raw = stack_slot_name(base_offset);
        let base_disp = stack_renames
            .get(&base_raw)
            .cloned()
            .unwrap_or_else(|| base_raw.clone());
        stack_buffer_names.remove(&base_disp);
        stack_buffer_names.remove(&base_raw);
        let dot_key = format!("&{base_disp}");
        local_structs
            .entry(dot_key.clone())
            .or_insert(non_ov.clone());
        local_structs
            .entry(base_disp.clone())
            .or_insert(non_ov.clone());
        for (&(rel_off, mbytes), ufname) in &unions {
            let slot_raw = stack_slot_name(base_offset.saturating_add(rel_off as i64));
            let slot_disp = stack_renames
                .get(&slot_raw)
                .cloned()
                .unwrap_or_else(|| slot_raw.clone());
            stack_slot_union_fields
                .entry((slot_disp.clone(), mbytes))
                .or_insert_with(|| (base_disp.clone(), ufname.clone()));
            stack_slot_union_fields
                .entry((slot_raw.clone(), mbytes))
                .or_insert_with(|| (base_disp.clone(), ufname.clone()));
            stack_slot_fields
                .entry(slot_disp)
                .or_insert_with(|| (base_disp.clone(), ufname.clone()));
            stack_slot_fields
                .entry(slot_raw)
                .or_insert_with(|| (base_disp.clone(), ufname.clone()));
            if let Some(rest) = ufname
                .split(".s_at_")
                .nth(1)
                .or_else(|| ufname.split(".at_").nth(1))
                && let Some((sub_hex, _)) = rest.split_once('_')
                && let Ok(sub_off) = u64::from_str_radix(sub_hex, 16)
            {
                let sub_raw = stack_slot_name(
                    base_offset.saturating_add(rel_off.saturating_add(sub_off) as i64),
                );
                let sub_disp = stack_renames
                    .get(&sub_raw)
                    .cloned()
                    .unwrap_or_else(|| sub_raw.clone());
                stack_slot_union_fields
                    .entry((sub_disp.clone(), mbytes))
                    .or_insert_with(|| (base_disp.clone(), ufname.clone()));
                stack_slot_union_fields
                    .entry((sub_raw.clone(), mbytes))
                    .or_insert_with(|| (base_disp.clone(), ufname.clone()));
                stack_slot_fields
                    .entry(sub_disp)
                    .or_insert_with(|| (base_disp.clone(), ufname.clone()));
                stack_slot_fields
                    .entry(sub_raw)
                    .or_insert_with(|| (base_disp.clone(), ufname.clone()));
            }
        }
        if !unions.is_empty() {
            union_fields
                .entry(dot_key.clone())
                .or_insert(unions.clone());
            union_fields.entry(base_disp.clone()).or_insert(unions);
        }
        if let Some(arr) = arr_opt {
            array_structs.entry(dot_key.clone()).or_insert(arr.clone());
            array_structs.entry(base_disp.clone()).or_insert(arr);
        }
        if !f_arrs.is_empty() {
            fixed_struct_arrays
                .entry(dot_key.clone())
                .or_insert(f_arrs.clone());
            fixed_struct_arrays
                .entry(base_disp.clone())
                .or_insert(f_arrs);
        }
        for (&skey, &(off, _)) in &stack_addrs {
            if off == base_offset
                && let Some(ptr_name) = ssa_names.get(&skey).cloned()
            {
                local_structs
                    .entry(ptr_name.clone())
                    .or_insert_with(|| non_ov.clone());
                if let Some(info) = raw_local_vars
                    .iter_mut()
                    .find(|i| i.display_name == ptr_name)
                {
                    info.c_type = format!("struct {type_name} *");
                }
            }
        }
        for (rel_off, fname) in non_ov {
            let slot_raw = stack_slot_name(base_offset.saturating_add(rel_off as i64));
            let slot_disp = stack_renames
                .get(&slot_raw)
                .cloned()
                .unwrap_or_else(|| slot_raw.clone());
            stack_slot_fields.insert(slot_disp, (base_disp.clone(), fname.clone()));
            stack_slot_fields.insert(slot_raw, (base_disp.clone(), fname));
        }
        let struct_c_ty = format!("struct {type_name}");
        let est_bytes = usize::try_from(byte_size)
            .ok()
            .filter(|&b| b > 0)
            .unwrap_or_else(|| estimate_struct_bytes(&type_name, &synthesized_struct_defs));
        if est_bytes > 0 {
            stack_struct_sizes.insert(struct_c_ty.clone(), est_bytes);
        }
        stack_struct_locals
            .entry(base_disp.clone())
            .or_insert_with(|| struct_c_ty.clone());
        if let Some(info) = raw_local_vars
            .iter_mut()
            .find(|i| i.display_name == base_disp)
        {
            info.c_type = struct_c_ty;
        }
    }
    let mut struct_field_types = collect_struct_field_types(&synthesized_struct_defs);
    let populate_lib_struct_fields = |dst: &mut BTreeMap<(String, String), String>,
                                      seeds: Vec<String>| {
        if library.definitions.is_empty() || seeds.is_empty() {
            return;
        }
        let mut worklist: Vec<String> = seeds;
        let mut visited: BTreeSet<String> = BTreeSet::new();
        while let Some(raw_name) = worklist.pop() {
            if !visited.insert(raw_name.clone()) {
                continue;
            }
            let Some(tkind) = library.definitions.get(&raw_name) else {
                continue;
            };
            let Some(resolved) = library.resolve_alias(tkind) else {
                continue;
            };
            let (kw, fields) = match resolved {
                TypeKind::Struct { fields, .. } => ("struct", fields),
                TypeKind::Union { fields } => ("union", fields),
                _ => continue,
            };
            let c_ident = identifier(&raw_name);
            let key_tag = format!("{kw} {c_ident}");
            for f in fields {
                let fname = identifier(&f.name);
                if fname.is_empty() {
                    continue;
                }
                if let Some(raw_fty) = super::stack_cfg::render_type_name(&f.ty) {
                    let fty = normalize_c_type(&raw_fty);
                    dst.entry((key_tag.clone(), fname.clone()))
                        .or_insert_with(|| fty.clone());
                    dst.entry((c_ident.clone(), fname)).or_insert(fty);
                }
                let mut cur = &f.ty;
                loop {
                    match cur {
                        TypeKind::Pointer(inner) | TypeKind::Array { elem: inner, .. } => {
                            cur = inner;
                        }
                        TypeKind::Named(n) => {
                            if !visited.contains(n) && library.definitions.contains_key(n) {
                                worklist.push(n.clone());
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
        }
    };
    let collect_seed_type_names = |ret_ty: &str,
                                   params: &[(String, String)],
                                   locals: &[LocalVarInfo],
                                   pointees: &BTreeMap<String, TypeKind>,
                                   k_sig: Option<&zeus_types::FunctionSignature>|
     -> Vec<String> {
        let mut out = Vec::new();
        let mut push_from_c = |s: &str| {
            for w in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !w.is_empty() && library.definitions.contains_key(w) {
                    out.push(w.to_owned());
                }
            }
        };
        fn push_tk(t: &TypeKind, lib: &TypeLibrary, out: &mut Vec<String>, d: u8) {
            if d > 6 {
                return;
            }
            match t {
                TypeKind::Named(n) if lib.definitions.contains_key(n) => out.push(n.clone()),
                TypeKind::Pointer(i) | TypeKind::Array { elem: i, .. } => {
                    push_tk(i, lib, out, d + 1);
                }
                _ => {}
            }
        }
        push_from_c(ret_ty);
        for (_, pty) in params {
            push_from_c(pty);
        }
        for info in locals {
            push_from_c(&info.c_type);
        }
        for pty in pointees.values() {
            push_tk(pty, library, &mut out, 0);
        }
        if let Some(sig) = k_sig {
            push_tk(&sig.return_type, library, &mut out, 0);
            for (_, pt) in &sig.params {
                push_tk(pt, library, &mut out, 0);
            }
        }
        out
    };
    let initial_type_seeds = collect_seed_type_names(
        &ret_c_type,
        &param_decls,
        &raw_local_vars,
        &var_pointee_types,
        known_signature,
    );
    populate_lib_struct_fields(&mut struct_field_types, initial_type_seeds);
    let packed_struct_fields = collect_packed_struct_fields(&synthesized_struct_defs);
    let packed_struct_fields_post = packed_struct_fields.clone();
    if known_signature.is_none()
        && conv == CallingConvention::SysVAmd64
        && call_graph::function_has_sret_rdi(&zir)
        && let Some((_, p0_ty)) = param_decls.first()
        && p0_ty.starts_with("struct ")
        && p0_ty.ends_with('*')
        && !p0_ty.starts_with("const ")
    {
        ret_c_type = p0_ty.clone();
    }
    let mut var_pointer_bias = BTreeMap::new();
    propagate_struct_metadata(
        &zir,
        &param_map,
        &ssa_names,
        library,
        ptr_bytes,
        &mut local_structs,
        &mut union_fields,
        &mut array_structs,
        &mut var_pointee_types,
        &mut var_pointer_bias,
    );
    propagate_copy_phi_struct_local_types(
        &zir,
        &param_decls,
        &param_map,
        &ssa_names,
        &inferred_types.parameters,
        &stack_buffer_names,
        &int_only_vars,
        &var_pointer_bias,
        &struct_field_types,
        &mut typed_pointer_elems,
        &mut local_structs,
        &mut union_fields,
        &mut array_structs,
        &mut fixed_struct_arrays,
        &mut var_pointee_types,
        &mut raw_local_vars,
    );
    let post_type_seeds = collect_seed_type_names(
        &ret_c_type,
        &param_decls,
        &raw_local_vars,
        &var_pointee_types,
        known_signature,
    );
    populate_lib_struct_fields(&mut struct_field_types, post_type_seeds);
    for buf_name in &stack_buffer_names {
        typed_pointer_elems.insert(buf_name.clone(), (1, true));
    }
    for info in &mut raw_local_vars {
        let expanded = expand_scalar_library_typedef(&info.c_type, library, ptr_bytes);
        if expanded != info.c_type {
            info.c_type = expanded;
        }
    }
    let mut var_c_types: BTreeMap<String, String> = BTreeMap::new();
    for (pname, pty) in &param_decls {
        var_c_types.insert(pname.clone(), normalize_c_type(pty));
    }
    for (reg, pname) in &param_map {
        if let Some(pty) = var_c_types.get(pname).cloned() {
            var_c_types.entry(reg.clone()).or_insert(pty);
        }
    }
    for info in &raw_local_vars {
        if stack_buffer_names.contains(&info.display_name) {
            var_c_types.insert(info.display_name.clone(), "uint8_t *".to_owned());
        } else {
            var_c_types
                .entry(info.display_name.clone())
                .or_insert_with(|| normalize_c_type(&info.c_type));
        }
    }

    for (gname, type_name) in global_struct_defs.values() {
        var_c_types
            .entry(gname.clone())
            .or_insert_with(|| format!("struct {type_name}"));
    }
    typed_pointer_elems.retain(|name, (elem_bytes, _)| {
        !var_c_types.get(name).is_some_and(|t| {
            let nt = normalize_c_type(t);
            nt == "void *"
                || nt == "const void *"
                || pointer_elem_size(&nt)
                    .is_some_and(|decl_bytes| decl_bytes != u64::from(*elem_bytes))
        })
    });
    for gname in global_fn_ptrs.values() {
        var_c_types.insert(gname.clone(), "fn_ptr_t".to_owned());
    }
    // Refine generic pointer return type to consistent struct pointer when all non-null returns agree.
    if known_signature.is_none() && matches!(ret_c_type.as_str(), "uint8_t *" | "void *") {
        let mut agreed_ret: Option<String> = None;
        let mut ok = true;
        for block in &zir.blocks {
            if dom.idom[block.id].is_none() {
                continue;
            }
            for insn in &block.insns {
                if insn.op != Op::Return {
                    continue;
                }
                let Some(val) = insn.inputs.first() else {
                    continue;
                };
                if val.space == Space::Constant && val.offset == 0 {
                    continue;
                }
                let name = if val.is_ssa_trackable() && val.version > 0 {
                    ssa_names
                        .get(&(val.space, val.offset, val.version))
                        .cloned()
                } else if val.space == Space::Register && val.version == 0 {
                    val.name.as_deref().and_then(|n| param_map.get(n).cloned())
                } else {
                    None
                };
                let Some(ty) = name.and_then(|n| var_c_types.get(&n)) else {
                    ok = false;
                    break;
                };
                let nt = normalize_c_type(ty);
                if nt.starts_with("struct ")
                    && nt.ends_with(" *")
                    && !nt.contains("(*)")
                    && !nt.contains('[')
                {
                    match &agreed_ret {
                        None => agreed_ret = Some(nt),
                        Some(prev) if prev == &nt => {}
                        Some(_) => {
                            ok = false;
                            break;
                        }
                    }
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        if ok && let Some(sty) = agreed_ret {
            ret_c_type = sty;
        }
    }
    // Propagate struct pointer type back to generic pointer parameters whose only uses are copies into that struct local.
    if known_signature.is_none() {
        let resolve_p = |v: &VarNode| -> Option<String> {
            if v.is_ssa_trackable() && v.version > 0 {
                ssa_names.get(&(v.space, v.offset, v.version)).cloned()
            } else if v.space == Space::Register && v.version == 0 {
                v.name.as_deref().and_then(|n| param_map.get(n).cloned())
            } else {
                None
            }
        };
        let mut p_copy_target: BTreeMap<String, Option<String>> = BTreeMap::new();
        for (pname, pty) in &param_decls {
            if matches!(normalize_c_type(pty).as_str(), "uint8_t *" | "void *")
                && !local_structs.contains_key(pname)
            {
                p_copy_target.insert(pname.clone(), None);
            }
        }
        if !p_copy_target.is_empty() {
            let mut disqualified: BTreeSet<String> = BTreeSet::new();
            for block in &zir.blocks {
                for insn in &block.insns {
                    for inp in &insn.inputs {
                        let Some(inm) = resolve_p(inp) else {
                            continue;
                        };
                        if !p_copy_target.contains_key(&inm) || disqualified.contains(&inm) {
                            continue;
                        }
                        if insn.op == Op::Copy
                            && let Some(out) = &insn.output
                            && let Some(onm) = resolve_p(out)
                            && let Some(oty) = var_c_types.get(&onm)
                        {
                            let ont = normalize_c_type(oty);
                            if ont.starts_with("struct ")
                                && ont.ends_with(" *")
                                && !ont.contains("(*)")
                                && !ont.contains('[')
                            {
                                match p_copy_target.get(&inm).and_then(|x| x.as_deref()) {
                                    None => {
                                        p_copy_target.insert(inm, Some(ont));
                                    }
                                    Some(prev) if prev == ont => {}
                                    Some(_) => {
                                        disqualified.insert(inm);
                                    }
                                }
                                continue;
                            }
                        }
                        disqualified.insert(inm);
                    }
                }
            }
            for (pname, target_opt) in p_copy_target {
                if disqualified.contains(&pname) {
                    continue;
                }
                if let Some(sty) = target_opt {
                    var_c_types.insert(pname.clone(), sty.clone());
                    for (reg, p) in &param_map {
                        if p == &pname {
                            var_c_types.insert(reg.clone(), sty.clone());
                        }
                    }
                    if let Some((_, pty)) = param_decls.iter_mut().find(|(p, _)| p == &pname) {
                        *pty = sty;
                    }
                }
            }
        }
    }
    // Promote homogeneous typed-pointer locals on 32-bit targets (e.g. bytecode uint16_t * / uint32_t * walkers).
    // 64-bit targets already run post-HIR `promote_deref_typed_pointers` with full assignment/callee type checks.
    if analysis.layout.bits == 32 {
        let mut excluded: BTreeSet<String> = BTreeSet::new();
        excluded.extend(local_structs.keys().cloned());
        excluded.extend(stack_buffer_names.iter().cloned());
        excluded.extend(global_fn_ptrs.values().cloned());
        excluded.extend(param_decls.iter().map(|(p, _)| p.clone()));
        let promoted = promote_homogeneous_typed_pointer_locals(
            &zir,
            &param_map,
            &ssa_names,
            &mut var_c_types,
            &mut typed_pointer_elems,
            &excluded,
        );
        for info in &mut raw_local_vars {
            if let Some(new_ty) = promoted.get(&info.display_name) {
                info.c_type = new_ty.clone();
            }
        }
    }
    {
        let mut fn_ptr_cands: BTreeSet<String> = BTreeSet::new();
        let mut disqualified_fp: BTreeSet<String> = BTreeSet::new();
        disqualified_fp.extend(local_structs.keys().cloned());
        disqualified_fp.extend(stack_buffer_names.iter().cloned());
        for (k, &(elem_bytes, is_array)) in &typed_pointer_elems {
            if elem_bytes > 1 || is_array {
                disqualified_fp.insert(k.clone());
            }
        }
        for (k, pt) in &var_pointee_types {
            if !matches!(
                pt,
                zeus_types::TypeKind::Void
                    | zeus_types::TypeKind::Int {
                        bits: 8,
                        signed: false
                    }
            ) {
                disqualified_fp.insert(k.clone());
            }
        }
        let var_name_of = |v: &VarNode| -> Option<String> {
            if v.is_ssa_trackable() && v.version > 0 {
                ssa_names
                    .get(&(v.space, v.offset, v.version))
                    .cloned()
                    .or_else(|| {
                        (v.version == 0)
                            .then_some(v.name.as_deref())
                            .flatten()
                            .and_then(|n| param_map.get(n).cloned())
                    })
            } else if v.space == Space::Register && v.version == 0 {
                v.name.as_deref().and_then(|n| param_map.get(n).cloned())
            } else {
                None
            }
        };
        for block in &zir.blocks {
            for insn in &block.insns {
                if (insn.op == Op::CallInd
                    || (insn.op == Op::BranchInd
                        && block.successors.len() <= 1
                        && !switches.contains_key(&insn.address)))
                    && let Some(target) = insn.inputs.first()
                    && let Some(name) = var_name_of(target)
                {
                    fn_ptr_cands.insert(name);
                }
                if matches!(insn.op, Op::Load | Op::Store)
                    && let Some(addr) = insn.inputs.first()
                    && let Some(name) = var_name_of(addr)
                {
                    disqualified_fp.insert(name);
                }
                let is_self_test = insn.op == Op::And
                    && insn.inputs.len() == 2
                    && insn.inputs[0] == insn.inputs[1];
                if !is_self_test
                    && matches!(
                        insn.op,
                        Op::Add
                            | Op::Sub
                            | Op::Mul
                            | Op::UDiv
                            | Op::SDiv
                            | Op::URem
                            | Op::SRem
                            | Op::And
                            | Op::Or
                            | Op::Xor
                            | Op::Shl
                            | Op::LShr
                            | Op::AShr
                            | Op::IntToFloat
                            | Op::FloatToInt
                            | Op::FAdd
                            | Op::FSub
                            | Op::FMul
                            | Op::FDiv
                            | Op::FCmp
                            | Op::Vector(_)
                    )
                {
                    for inp in &insn.inputs {
                        if let Some(name) = var_name_of(inp) {
                            disqualified_fp.insert(name);
                        }
                    }
                    if let Some(out) = &insn.output
                        && let Some(name) = var_name_of(out)
                    {
                        disqualified_fp.insert(name);
                    }
                }
                if matches!(insn.op, Op::ZExt | Op::SExt | Op::Trunc)
                    && insn
                        .output
                        .as_ref()
                        .is_some_and(|o| usize::from(o.size) != ptr_bytes as usize)
                {
                    for inp in &insn.inputs {
                        if let Some(name) = var_name_of(inp) {
                            disqualified_fp.insert(name);
                        }
                    }
                    if let Some(out) = &insn.output
                        && let Some(name) = var_name_of(out)
                    {
                        disqualified_fp.insert(name);
                    }
                }
            }
        }
        let promoted_fp: BTreeSet<String> = fn_ptr_cands
            .into_iter()
            .filter(|name| {
                if disqualified_fp.contains(name) {
                    return false;
                }
                if known_signature.is_some() && param_decls.iter().any(|(p, _)| p == name) {
                    return false;
                }
                !var_c_types.get(name).is_some_and(|t| {
                    t.contains("struct ")
                        || t.contains("union ")
                        || t.contains('[')
                        || matches!(t.trim(), "float" | "double" | "unsigned __int128")
                })
            })
            .collect();
        for name in &promoted_fp {
            var_c_types.insert(name.clone(), "fn_ptr_t".to_owned());
        }
        for (pname, pty) in &mut param_decls {
            if promoted_fp.contains(pname) {
                *pty = "fn_ptr_t".to_owned();
            }
        }
        for info in &mut raw_local_vars {
            if promoted_fp.contains(&info.display_name) {
                info.c_type = "fn_ptr_t".to_owned();
            }
        }
    }
    let local_struct_names: BTreeSet<String> = local_structs.keys().cloned().collect();

    let (rpo_order, rpo_pos, ipdom) = compute_rpo_and_ipdom(&zir);
    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        rpo_order,
        rpo_pos,
        ipdom,
        native_block_count,
        protected_calls: &protected_calls,
        catch_scopes: &catch_scopes,
        inlined_exception_scopes: BTreeSet::new(),
        switches: &switches,
        decision_switches: &decision_switches,
        virtual_calls: &calls.virtual_calls,
        param_map,
        struct_fields: local_structs,
        union_fields,
        array_structs,
        fixed_struct_arrays,
        stack_slot_fields,
        stack_slot_union_fields,
        global_structs,
        global_union_fields,
        global_array_structs,
        global_fn_ptrs: global_fn_ptrs.clone(),
        struct_field_types: struct_field_types.clone(),
        packed_struct_fields,
        var_pointee_types: var_pointee_types.clone(),
        var_pointer_bias,
        typed_pointer_elems,
        var_c_types,
        self_param_tys: param_decls.iter().map(|(_, ty)| ty.clone()).collect(),
        ret_c_type: ret_c_type.clone(),
        ssa_names,
        use_counts,
        sp_fp_regs_used,
        stack_addrs,
        stack_buffer_offsets: stack_buffer_slots,
        stack_buffer_names,
        callee_save_slots,
        loops,
        loop_header_stack: Vec::new(),
        loop_body_stack: Vec::new(),
        loop_exit_stack: Vec::new(),
        switch_loop_depth: None,
        emitted: BTreeSet::new(),
        stack_renames,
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
        boilerplate_addrs: RefCell::new(BTreeSet::new()),
        inlined_addrs: RefCell::new(BTreeSet::new()),
        dce_elided_addrs: RefCell::new(BTreeSet::new()),
        called_externs: RefCell::new(BTreeMap::new()),
        uefi_ctx: &uefi_ctx,
        uefi_calls: &uefi_calls,
        used_uefi: RefCell::new(crate::uefi::UsedUefiDecls::default()),
    };
    let _t_emit = StageTimer::enter(function.start, "emit_region");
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
    let rpo_fallback = ctx.rpo_order.clone();
    for id in rpo_fallback {
        if reachable.contains(&id) && !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    for id in reachable {
        if !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    drop(_t_emit);
    if !catch_scopes.is_empty() {
        structure_exception_calls(
            &mut ctx.events,
            &zir,
            &catch_scopes,
            &protected_calls,
            &ctx.inlined_exception_scopes,
        );
    }
    let track_prov = options.interproc != InterprocBudget::Sweep;
    let pre_cleanup_addrs =
        track_prov.then(|| collect_event_live_addrs(&ctx.events, &ctx.expressions.borrow()));
    let gotos_before = count_block_gotos(&ctx.events) + cross_jump_reverted;
    let _t_cleanup = StageTimer::enter(function.start, "cleanup_control_flow");
    let (eager_returns_folded, shared_tails_merged, cleanup_partial) = cleanup_control_flow(
        &mut ctx.events,
        &mut ctx.expressions.borrow_mut(),
        options.enable_sailr,
        deadline,
        cancel,
        invert_predicate,
    );
    drop(_t_cleanup);
    if is_cancelled(cancel) {
        return Err("Request cancelled.".into());
    }
    if cleanup_partial {
        partial_reason.get_or_insert_with(|| "cleanup_control_flow".into());
    }
    let gotos_after = count_block_gotos(&ctx.events);
    let sailr_stats = SailrStats {
        cross_jump_reverted,
        eager_returns_folded,
        shared_tails_merged,
        gotos_before,
        gotos_after,
    };
    if let Some(sites) = &exception_sites {
        for site in sites {
            if let Some(cleanup) = exceptions::cleanup::recover(analysis, &raw_blocks, site) {
                ctx.structure_windows_cleanup(site, &cleanup);
            }
        }
        exceptions::cpp::structure(&mut ctx.events, analysis, &raw_blocks, sites);
        show_chained_seh_transfers(&mut ctx.events, function.start..function.end, sites);
        let unmodeled_itanium = sites.iter().any(|site| {
            site.mechanism == zeus_analysis::analysis::ExceptionMechanism::Itanium
                && site.landing_pad != 0
                && !ctx.events.iter().any(|ev| match &ev.kind {
                    EventKind::Open(crate::hir::Region::Catch { landing_pad, .. })
                    | EventKind::Open(crate::hir::Region::ItaniumCleanup { landing_pad }) => {
                        *landing_pad == site.landing_pad
                    }
                    _ => false,
                })
        });
        if unmodeled_itanium {
            partial_reason.get_or_insert_with(|| "unmodeled_itanium_exception_handlers".into());
        }
    }
    if let Some(before) = pre_cleanup_addrs {
        let after = collect_event_live_addrs(&ctx.events, &ctx.expressions.borrow());
        let mut elided = ctx.dce_elided_addrs.borrow_mut();
        for addr in before.difference(&after) {
            elided.insert(*addr);
        }
    }
    let arc_folded_calls = ctx.arc_folded_calls.get();
    let resolved_witness_calls = ctx.resolved_witness_calls.get()
        + calls
            .virtual_calls
            .iter()
            .filter(|vc| vc.class.contains("::"))
            .count();
    let swift_async_links = apple_runtime::collect_swift_async_links(analysis, function.start);
    let mut stack_var_offsets = BTreeMap::new();
    for (&_key, (off, raw_name)) in &ctx.stack_addrs {
        let resolved = ctx.resolve_stack_name(raw_name.clone());
        stack_var_offsets.insert(format!("&{resolved}"), *off);
    }
    if options.interproc != InterprocBudget::Sweep {
        prov_input
            .boilerplate_addrs
            .extend(ctx.boilerplate_addrs.into_inner());
        prov_input.inlined_addrs = ctx.inlined_addrs.into_inner();
        prov_input.dce_elided_addrs = ctx.dce_elided_addrs.into_inner();
    } else {
        drop(ctx.boilerplate_addrs);
        drop(ctx.inlined_addrs);
        drop(ctx.dce_elided_addrs);
    }
    let (mut struct_fields_post, union_fields_post, global_structs_post, array_structs_post) = (
        ctx.struct_fields,
        ctx.union_fields,
        ctx.global_structs,
        ctx.array_structs,
    );
    let mut var_c_types = ctx.var_c_types;
    let called_externs = ctx.called_externs.into_inner();
    let mut used_uefi = ctx.used_uefi.into_inner();
    let mut stack_buffer_names = ctx.stack_buffer_names;
    let mut hir = HirFunction::from_events(
        function.name.clone(),
        function.start,
        ctx.events,
        ctx.expressions.into_inner(),
    )?;
    hir.stack_var_offsets = stack_var_offsets;
    hir.parameters = inferred_types.parameters;
    hir.return_type = match return_evidence {
        ReturnEvidence::DebugVoid
        | ReturnEvidence::VoidTailCall
        | ReturnEvidence::NoReachableReturn => TypeFact::Concrete(TypeKind::Void),
        ReturnEvidence::Unresolved { .. }
        | ReturnEvidence::CallerDiscard { .. }
        | ReturnEvidence::CallerStorage { .. } => TypeFact::Unknown,
        _ => inferred_types.return_type,
    };
    hir.declared_signature = known_signature.is_some();
    hir.parameter_order = parameter_order;
    hir.return_evidence = return_evidence;
    hir.aggregate_layouts = inferred_types.aggregates;
    sanitize_scalar_uses_of_struct_locals(&mut hir, &stack_struct_locals, &stack_buffer_names);
    let (pre_idents, _) = hir.collect_used_idents_and_value_return();
    let mut data_sym_idents: Option<std::collections::HashSet<String>> = None;
    for ident in &pre_idents {
        if !var_c_types.contains_key(ident.as_str())
            && (ident.starts_with("g_")
                || (!param_decls.iter().any(|(p, _)| p == ident)
                    && !raw_local_vars.iter().any(|r| r.display_name == *ident)
                    && !global_structs_post.values().any(|(_, gn, _)| gn == ident)
                    && data_sym_idents
                        .get_or_insert_with(|| {
                            analysis
                                .layout
                                .symbols
                                .iter()
                                .filter(|s| s.kind == zeus_core::arch::SymbolKind::Data)
                                .map(|s| identifier(&s.name))
                                .collect()
                        })
                        .contains(ident.as_str())))
        {
            var_c_types.insert(ident.clone(), "uint8_t *".into());
        } else if !param_decls.iter().any(|(p, _)| p == ident)
            && (is_unmapped_live_in_reg_ident(ident)
                || ident.starts_with("local_")
                || ident.starts_with("arg_stack_"))
            && (!var_c_types.contains_key(ident.as_str())
                || (is_unmapped_live_in_reg_ident(ident)
                    && !raw_local_vars.iter().any(|r| r.display_name == *ident)))
        {
            let ty = if is_simd_reg_ident(ident) {
                "unsigned __int128".into()
            } else {
                "uintptr_t".into()
            };
            var_c_types.insert(ident.clone(), ty);
        }
    }
    for (base_disp, struct_ty) in &stack_struct_locals {
        var_c_types.insert(base_disp.clone(), struct_ty.clone());
    }
    let mut stmt_texts = collect_hir_stmt_texts(&hir);
    demote_int_biased_byte_ptr_locals(
        &hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &ret_c_type,
        &struct_field_types,
        &identifier(&function.name),
        (analysis.layout.bits / 8) as u16,
        true,
    );
    promote_unsigned_biased_int_locals_with_texts(
        &hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &ret_c_type,
        &struct_field_types,
    );
    let self_fn_ident_pre = identifier(&function.name);
    let void_ptr_externs = collect_safe_void_ptr_externs(
        &hir,
        &stmt_texts,
        &called_externs,
        &var_c_types,
        &struct_field_types,
        &ret_c_type,
        &self_fn_ident_pre,
        &param_decls,
        library,
    );
    promote_semantic_local_types_with_texts(
        &hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &local_struct_names,
        &ret_c_type,
        &struct_field_types,
        &void_ptr_externs,
        (analysis.layout.bits / 8) as u16,
    );
    promote_deref_typed_pointers_with_texts(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &local_struct_names,
        &ret_c_type,
        &struct_field_types,
        &void_ptr_externs,
    );
    align_local_signedness_with_texts(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &ret_c_type,
        &struct_field_types,
    );
    narrow_32bit_cast_biased_locals(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &ret_c_type,
        &struct_field_types,
        &void_ptr_externs,
    );
    narrow_8bit_16bit_cast_biased_locals(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &ret_c_type,
        &struct_field_types,
    );
    promote_void_ptr_and_const_locals(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &local_struct_names,
        &ret_c_type,
        &struct_field_types,
        &void_ptr_externs,
    );
    if promote_typed_deref_byte_ptrs(
        &mut hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &ret_c_type,
        &void_ptr_externs,
    ) {
        stmt_texts = collect_hir_stmt_texts(&hir);
    }
    if swap_commutative_byte_index_subscripts(
        &mut hir,
        &mut var_c_types,
        &mut raw_local_vars,
        &mut param_decls,
        &stack_buffer_names,
        (analysis.layout.bits / 8) as u16,
    ) {
        stmt_texts = collect_hir_stmt_texts(&hir);
    }
    demote_int_biased_byte_ptr_locals(
        &hir,
        &stmt_texts,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &stack_buffer_names,
        &ret_c_type,
        &struct_field_types,
        &self_fn_ident_pre,
        (analysis.layout.bits / 8) as u16,
        true,
    );
    let void_ptr_externs_extra = collect_safe_void_ptr_externs(
        &hir,
        &stmt_texts,
        &called_externs,
        &var_c_types,
        &struct_field_types,
        &ret_c_type,
        &self_fn_ident_pre,
        &param_decls,
        library,
    );
    drop(stmt_texts);
    let mut void_ptr_externs = void_ptr_externs_extra;
    reconcile_hir_c11_types(
        &mut hir,
        &var_c_types,
        &ret_c_type,
        &struct_field_types,
        &void_ptr_externs,
    );
    let pre_compact_addrs =
        (options.interproc != InterprocBudget::Sweep).then(|| collect_hir_live_addrs(&hir));
    let compacted_addrs =
        crate::hir::cleanup::compact_hir_stores_and_copies(&mut hir, &var_c_types);
    let mut extra_compacted_addrs = BTreeSet::new();
    if let Some(before) = pre_compact_addrs {
        let after = collect_hir_live_addrs(&hir);
        extra_compacted_addrs.extend(before.difference(&after).copied());
    }
    let mut unprototyped_externs: BTreeSet<String> = BTreeSet::new();
    let mut int_returning_externs: BTreeSet<String> = BTreeSet::new();
    {
        let mut pre_externs = called_externs.clone();
        for expr in &hir.expressions {
            if let ExpressionKind::Call { target, .. } = &expr.kind {
                let clean = crate::identifier(target.trim_matches('"'));
                if !clean.is_empty() {
                    pre_externs
                        .entry(clean)
                        .or_insert_with(|| "uintptr_t".to_owned());
                }
            }
        }
        let mut pre_excluded: BTreeSet<&str> = BTreeSet::new();
        pre_excluded.insert(self_fn_ident_pre.as_str());
        for (p, _) in &param_decls {
            pre_excluded.insert(p.as_str());
        }
        for k in var_c_types.keys() {
            pre_excluded.insert(k.as_str());
        }
        for k in stack_struct_locals.keys() {
            pre_excluded.insert(k.as_str());
        }
        for (gname, _) in global_struct_defs.values() {
            pre_excluded.insert(gname.as_str());
        }
        for gname in global_fn_ptrs.values() {
            pre_excluded.insert(gname.as_str());
        }
        let builtin_sigs = default_type_library();
        for (cname, cty) in pre_externs {
            let sig_opt = library.get_function_with_builtins(&cname);
            let builtin_sig = builtin_sigs.get_function_with_builtins(&cname);
            if pre_excluded.contains(cname.as_str())
                || cname.starts_with("g_")
                || is_c_preamble_std_func(&cname)
                || cname.starts_with("__builtin_")
                || cname.starts_with("__atomic_")
                || inline_simd_helper_macro(&cname).is_some()
                || cname.starts_with("vector_")
                || cname.starts_with("_mm_")
                || cname.starts_with("arm64_")
                || cname.starts_with("arm_")
                || cname.starts_with("x86_")
                || cname.starts_with("intrinsic_")
                || matches!(
                    cname.as_str(),
                    "opaque"
                        | "block_invoke"
                        | "isunordered"
                        | "bit_cast"
                        | "sqrt"
                        | "sqrtf"
                        | "fma"
                        | "fmaf"
                        | "float_from_bits"
                        | "double_from_bits"
                        | "float_to_bits"
                        | "double_to_bits"
                        | "rol64"
                        | "ror64"
                        | "rol32"
                        | "ror32"
                        | "bswap32"
                        | "bswap64"
                        | "popcount"
                        | "ctz"
                        | "clz"
                )
            {
                continue;
            }
            if let Some(sig) = sig_opt {
                match sig.return_type.as_ref() {
                    zeus_types::TypeKind::Int { .. } | zeus_types::TypeKind::Bool => {
                        if !void_ptr_externs.contains(&cname) {
                            int_returning_externs.insert(cname.clone());
                        }
                    }
                    zeus_types::TypeKind::Pointer(inner)
                        if builtin_sig.is_some()
                            && (matches!(inner.as_ref(), zeus_types::TypeKind::Void)
                                || matches!(
                                    cname.as_str(),
                                    "__errno_location"
                                        | "__ctype_toupper_loc"
                                        | "__ctype_tolower_loc"
                                )) =>
                    {
                        void_ptr_externs.insert(cname.clone());
                    }
                    _ => {}
                }
                if builtin_sig.is_none() {
                    unprototyped_externs.insert(cname);
                }
                continue;
            }
            unprototyped_externs.insert(cname.clone());
            if !void_ptr_externs.contains(&cname) && matches!(cty.as_str(), "uintptr_t" | "int") {
                int_returning_externs.insert(cname);
            }
        }
    }
    let mut cast_var_types = var_c_types.clone();
    for (gname, type_name) in global_struct_defs.values() {
        let struct_ty = format!("struct {type_name}");
        let entry = cast_var_types
            .entry(gname.clone())
            .or_insert_with(|| struct_ty.clone());
        if entry == "uint8_t *" {
            *entry = struct_ty;
        }
    }
    let mut writable_global_cands: BTreeMap<String, u64> = BTreeMap::new();
    let mut rodata_global_cands: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    let mut typed_writable_globals: BTreeMap<u64, (String, usize)> = BTreeMap::new();
    let mut typed_rodata_globals: BTreeMap<u64, (String, usize)> = BTreeMap::new();
    {
        let (pre_cast_idents, _) = hir.collect_used_idents_and_value_return();
        let mut pre_rodata_map: BTreeMap<u64, String> = BTreeMap::new();
        for ident in &pre_cast_idents {
            if let Some(hex) = ident.strip_prefix("g_")
                && !hex.is_empty()
                && let Ok(addr) = u64::from_str_radix(hex, 16)
            {
                pre_rodata_map.entry(addr).or_insert_with(|| ident.clone());
            }
        }
        let pre_rodata_addrs: BTreeSet<u64> = pre_rodata_map.keys().copied().collect();
        for (addr, gname) in pre_rodata_map {
            if global_struct_defs.contains_key(&addr)
                || global_fn_ptrs.contains_key(&addr)
                || cast_var_types.get(&gname).is_some_and(|t| t != "uint8_t *")
            {
                continue;
            }
            if let Some(bytes) = read_rodata_table(analysis, addr, &pre_rodata_addrs)
                && !bytes.is_empty()
            {
                cast_var_types.insert(gname.clone(), "const uint8_t *".to_owned());
                if bytes.len() % 4 == 0 {
                    rodata_global_cands.insert(gname, (addr, bytes.len()));
                }
            } else {
                cast_var_types.insert(gname.clone(), "uint8_t *".to_owned());
                writable_global_cands.insert(gname, addr);
            }
        }
    }
    // Promote opaque `uint8_t *` fields of `struct auto_s_*` to `void *` when only ever
    // cast to non-fn pointer types and never dereferenced or used in pointer arithmetic.
    {
        let mut field_cast_hits: BTreeSet<(String, String)> = BTreeSet::new();
        let mut field_disq: BTreeSet<(String, String)> = BTreeSet::new();
        let mut scan_texts: Vec<String> = Vec::with_capacity(hir.statements.len());
        for st in &hir.statements {
            match &st.kind {
                StatementKind::Instruction { instruction } => {
                    scan_texts.push(instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    }))
                }
                StatementKind::ConditionalJump { test, .. } => {
                    scan_texts.push(crate::hir::printer::render_predicate(
                        &hir.expressions,
                        test,
                    ));
                }
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    match header {
                        Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                            scan_texts.push(crate::hir::printer::render_predicate(
                                &hir.expressions,
                                test,
                            ));
                        }
                        Region::Switch { selector, .. } => {
                            scan_texts.push(crate::hir::printer::render_expr(
                                &hir.expressions,
                                *selector,
                            ));
                        }
                        _ => {}
                    }
                    if let Some(pt) = post_test {
                        scan_texts
                            .push(crate::hir::printer::render_predicate(&hir.expressions, pt));
                    }
                }
                _ => {}
            }
        }
        for txt in &scan_texts {
            if !txt.contains("->field_") && !txt.contains(".field_") {
                continue;
            }
            for sep in ["->field_", ".field_"] {
                let mut from = 0usize;
                while let Some(rel) = txt[from..].find(sep) {
                    let sep_pos = from + rel;
                    let fname_start = sep_pos + 1 + usize::from(sep.starts_with("->"));
                    let fname_len = txt[fname_start..]
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    let fname = &txt[fname_start..fname_start + fname_len];
                    let base_end = txt[..sep_pos].trim_end();
                    let base_len = base_end
                        .bytes()
                        .rev()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    let base = &base_end[base_end.len() - base_len..];
                    let after = txt[fname_start + fname_len..].trim_start();
                    let before = base_end[..base_end.len() - base_len].trim_end();
                    from = fname_start + fname_len;
                    let Some(bty) = cast_var_types.get(base) else {
                        continue;
                    };
                    let sname = bty
                        .trim()
                        .trim_end_matches('*')
                        .trim()
                        .strip_prefix("const ")
                        .unwrap_or_else(|| bty.trim().trim_end_matches('*').trim())
                        .trim();
                    if !sname.starts_with("struct auto_s_") || sname.ends_with('*') {
                        continue;
                    }
                    let key = (sname.to_owned(), fname.to_owned());
                    if struct_field_types.get(&key).map(String::as_str) != Some("uint8_t *") {
                        continue;
                    }
                    let mut eff_b = before;
                    let mut eff_a = after;
                    while eff_b.ends_with('(') && eff_a.starts_with(')') {
                        eff_b = eff_b[..eff_b.len() - 1].trim_end();
                        eff_a = eff_a[1..].trim_start();
                    }
                    let bad_deref = (eff_b.ends_with('*')
                        && !eff_b[..eff_b.len() - 1]
                            .trim_end()
                            .chars()
                            .next_back()
                            .is_some_and(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']')
                            }))
                        || eff_a.starts_with(['[', '.'])
                        || eff_a.starts_with("->")
                        || (eff_a.starts_with('+') && !eff_a.starts_with("++"))
                        || (eff_a.starts_with('-') && !eff_a.starts_with("--"))
                        || eff_a.starts_with("++")
                        || eff_a.starts_with("--")
                        || eff_a.starts_with("+=")
                        || eff_a.starts_with("-=")
                        || eff_a.starts_with("<=")
                        || eff_a.starts_with(">=")
                        || (eff_a.starts_with('<') && !eff_a.starts_with("<<"))
                        || (eff_a.starts_with('>') && !eff_a.starts_with(">>"))
                        || (eff_b.ends_with('&') && !eff_b.ends_with("&&"));
                    if bad_deref {
                        field_disq.insert(key);
                        continue;
                    }
                    if eff_b.ends_with(')')
                        && let Some(op) = eff_b[..eff_b.len() - 1].rfind('(')
                    {
                        let cty = eff_b[op + 1..eff_b.len() - 1].trim();
                        if is_pointer_c_type(cty) && !cty.contains("(*)") && cty != "uint8_t *" {
                            field_cast_hits.insert(key);
                        } else if matches!(
                            cty,
                            "uintptr_t"
                                | "intptr_t"
                                | "uint64_t"
                                | "int64_t"
                                | "uint32_t"
                                | "int32_t"
                        ) {
                            field_disq.insert(key);
                        }
                    } else if eff_a.starts_with('=')
                        && !eff_a.starts_with("==")
                        && let Some(rhs_raw) = eff_a.strip_prefix('=')
                    {
                        let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
                        if let Some((cty, inner_raw)) = split_whole_ptr_cast(rhs_t)
                            && cty.trim() == "uint8_t *"
                        {
                            let inner = strip_outer_parens(inner_raw).trim();
                            if let Some(ity) =
                                expr_c_type_with_fields(inner, &cast_var_types, &struct_field_types)
                            {
                                let norm = normalize_c_type(&ity);
                                if norm.starts_with("const ") && is_pointer_c_type(&norm) {
                                    field_disq.insert(key);
                                } else if is_pointer_c_type(&norm)
                                    && !norm.contains("(*)")
                                    && norm != "uint8_t *"
                                {
                                    field_cast_hits.insert(key);
                                }
                            }
                        } else if let Some(rty) = expr_c_type_with_fields(
                            strip_outer_parens(rhs_t).trim(),
                            &cast_var_types,
                            &struct_field_types,
                        ) {
                            let norm = normalize_c_type(&rty);
                            if norm.starts_with("const ") && is_pointer_c_type(&norm) {
                                field_disq.insert(key);
                            }
                        }
                    }
                }
            }
        }
        for key in field_cast_hits {
            if field_disq.contains(&key) {
                continue;
            }
            let (sname, fname) = key;
            let short = sname.strip_prefix("struct ").unwrap_or(&sname);
            let mut updated_def = false;
            for (old_decl, new_decl) in [
                (format!("uint8_t *{fname};"), format!("void *{fname};")),
                (format!("uint8_t * {fname};"), format!("void *{fname};")),
                (format!("uint8_t *{fname},"), format!("void *{fname},")),
                (format!("uint8_t * {fname},"), format!("void *{fname},")),
            ] {
                for def in &mut synthesized_struct_defs {
                    if def.starts_with(&format!("struct {short} {{")) && def.contains(&old_decl) {
                        *def = def.replace(&old_decl, &new_decl);
                        updated_def = true;
                    }
                }
            }
            if updated_def {
                struct_field_types.insert((sname, fname), "void *".to_owned());
            }
        }
    }
    crate::hir::cleanup::simplify_redundant_casts(
        &mut hir,
        &cast_var_types,
        &struct_field_types,
        &ret_c_type,
        &void_ptr_externs,
        &int_returning_externs,
        &unprototyped_externs,
        (analysis.layout.bits / 8) as u16,
        analysis.layout.endian == zeus_core::arch::Endian::Little,
    );
    complete_pointer_only_struct_fields(
        &hir,
        &mut synthesized_struct_defs,
        &mut struct_fields_post,
        &mut struct_field_types,
        &cast_var_types,
        &stack_struct_locals,
        &global_struct_defs,
        &array_structs_post,
        (analysis.layout.bits / 8) as u16,
    );
    rewrite_struct_field_addr_casts(
        &mut hir,
        &cast_var_types,
        &struct_fields_post,
        &union_fields_post,
        &struct_field_types,
        &packed_struct_fields_post,
        &unprototyped_externs,
        (analysis.layout.bits / 8) as u16,
    );
    if promote_pointer_only_int_struct_fields(
        &mut hir,
        &mut synthesized_struct_defs,
        &mut struct_field_types,
        &cast_var_types,
        (analysis.layout.bits / 8) as u16,
    ) {
        crate::hir::cleanup::simplify_redundant_casts(
            &mut hir,
            &cast_var_types,
            &struct_field_types,
            &ret_c_type,
            &void_ptr_externs,
            &int_returning_externs,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
            analysis.layout.endian == zeus_core::arch::Endian::Little,
        );
    }
    if !writable_global_cands.is_empty() {
        let ptr_bytes_sz = usize::from((analysis.layout.bits / 8).max(4) as u16);
        let norm_g_elem = |raw: &str| -> Option<(String, usize)> {
            let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed == "void *" {
                return Some(("void *".to_owned(), ptr_bytes_sz));
            }
            let norm = crate::ssa_decompile::types_structs::normalize_c_type(&collapsed);
            match norm.as_str() {
                "uint16_t" | "int16_t" => Some((norm, 2)),
                "uint32_t" | "int32_t" | "float" => Some((norm, 4)),
                "uint64_t" | "int64_t" | "double" => Some((norm, 8)),
                "uint8_t *" | "int8_t *" | "char *" | "uint16_t *" | "int16_t *" | "uint32_t *"
                | "int32_t *" | "uint64_t *" | "int64_t *" => Some((norm, ptr_bytes_sz)),
                _ => None,
            }
        };
        let mut texts: Vec<String> = Vec::with_capacity(hir.statements.len());
        for st in &hir.statements {
            match &st.kind {
                StatementKind::Instruction { instruction } => {
                    if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
                        continue;
                    }
                    if let Some(ov) = &instruction.format_override {
                        texts.push(ov.clone());
                    } else {
                        texts.push(crate::hir::printer::render_instruction(
                            &hir.expressions,
                            instruction,
                        ));
                    }
                }
                StatementKind::ConditionalJump { test, .. } => {
                    texts.push(crate::hir::printer::render_predicate(
                        &hir.expressions,
                        test,
                    ));
                }
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    texts.push(crate::hir::printer::render_region_header(
                        &hir.expressions,
                        header,
                    ));
                    if let Some(pt) = post_test {
                        texts.push(crate::hir::printer::render_predicate(&hir.expressions, pt));
                    }
                }
                _ => {}
            }
        }
        let mut g_disq: BTreeSet<String> = BTreeSet::new();
        let mut g_tys: BTreeMap<String, BTreeSet<(String, usize)>> = BTreeMap::new();
        for txt in &texts {
            let bytes = txt.as_bytes();
            let mut i = 0usize;
            let mut in_q: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = in_q {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        in_q = None;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = Some(b);
                    i += 1;
                    continue;
                }
                if b.is_ascii_alphabetic() || b == b'_' {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let ident = &txt[start..i];
                    if !writable_global_cands.contains_key(ident) || g_disq.contains(ident) {
                        continue;
                    }
                    let before = txt[..start].trim_end();
                    let after = txt[i..].trim_start();
                    if before.ends_with('.') || before.ends_with("->") {
                        continue;
                    }
                    let (mut b_unw, mut a_unw) = (before, after);
                    let unwrap_parens = |bu: &mut &str, au: &mut &str| {
                        while bu.ends_with('(') && au.starts_with(')') {
                            *bu = bu[..bu.len() - 1].trim_end();
                            *au = au[1..].trim_start();
                        }
                    };
                    unwrap_parens(&mut b_unw, &mut a_unw);
                    if b_unw.ends_with('&') && !b_unw.ends_with("&&") {
                        b_unw = b_unw[..b_unw.len() - 1].trim_end();
                        unwrap_parens(&mut b_unw, &mut a_unw);
                    }
                    if let Some(after_uptr) = b_unw.strip_suffix("(uintptr_t)") {
                        b_unw = after_uptr.trim_end();
                        unwrap_parens(&mut b_unw, &mut a_unw);
                    } else if let Some(after_u64) = b_unw.strip_suffix("(uint64_t)") {
                        b_unw = after_u64.trim_end();
                        unwrap_parens(&mut b_unw, &mut a_unw);
                    }
                    let bad_postfix = a_unw.starts_with(['[', '.', '('])
                        || a_unw.starts_with("->")
                        || a_unw.starts_with("++")
                        || a_unw.starts_with("--");
                    if !bad_postfix
                        && let Some(prefix_before_cast) = b_unw.strip_suffix(')')
                        && let Some(open_p) = prefix_before_cast.rfind('(')
                    {
                        let cty = prefix_before_cast[open_p + 1..].trim();
                        let pre_cast = prefix_before_cast[..open_p].trim_end();
                        let pre_is_deref = pre_cast.ends_with('*')
                            && !pre_cast[..pre_cast.len() - 1]
                                .trim_end()
                                .chars()
                                .next_back()
                                .is_some_and(|c| {
                                    c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']')
                                });
                        if pre_is_deref
                            && let Some(pointee_raw) = cty.strip_suffix('*')
                            && !cty.contains("(*)")
                            && let Some(info) = norm_g_elem(pointee_raw)
                        {
                            g_tys.entry(ident.to_owned()).or_default().insert(info);
                            continue;
                        }
                    }
                    g_disq.insert(ident.to_owned());
                    continue;
                }
                i += 1;
            }
        }
        let mut promoted_any_global = false;
        for (gname, addr) in writable_global_cands {
            if !g_disq.contains(&gname)
                && let Some(tys) = g_tys.get(&gname)
                && tys.len() == 1
                && let Some((elem_ty, elem_sz)) = tys.iter().next()
            {
                let mut final_elem = elem_ty.clone();
                let mut final_sz = *elem_sz;
                let ptr_int_ok = (ptr_bytes_sz == 4 && final_elem == "uint32_t")
                    || (ptr_bytes_sz == 8 && final_elem == "uint64_t");
                if ptr_int_ok {
                    let deref_eq = format!("*{gname} = ");
                    let mut ptr_w = 0usize;
                    let mut bad_g = false;
                    for txt in &texts {
                        if !txt.contains(&gname) {
                            continue;
                        }
                        let t = txt.trim();
                        let rhs_opt = t
                            .strip_prefix(&deref_eq)
                            .or_else(|| t.strip_prefix(&format!("*(uint32_t *){gname} = ")))
                            .or_else(|| t.strip_prefix(&format!("*(uint64_t *){gname} = ")));
                        if let Some(rhs_raw) = rhs_opt {
                            let r = strip_outer_parens(rhs_raw.trim_end_matches(';').trim()).trim();
                            if let Some(after_u) = r.strip_prefix("(uintptr_t)") {
                                let inn = strip_outer_parens(after_u).trim();
                                if inn.starts_with("g_") && !inn.contains(' ') {
                                    ptr_w += 1;
                                    continue;
                                }
                            }
                        }
                        bad_g = true;
                        break;
                    }
                    if !bad_g && ptr_w >= 1 {
                        final_elem = "void *".to_owned();
                        final_sz = ptr_bytes_sz;
                        let pat_u = format!("*{gname} = (uintptr_t)");
                        let pat_u32 = format!("*(uint32_t *){gname} = (uintptr_t)");
                        let pat_u64 = format!("*(uint64_t *){gname} = (uintptr_t)");
                        let repl_u = format!("*{gname} = ");
                        for st in &mut hir.statements {
                            if let StatementKind::Instruction { instruction } = &mut st.kind {
                                let orig =
                                    instruction.format_override.clone().unwrap_or_else(|| {
                                        crate::hir::printer::render_instruction(
                                            &hir.expressions,
                                            instruction,
                                        )
                                    });
                                let next = orig
                                    .replace(&pat_u32, &repl_u)
                                    .replace(&pat_u64, &repl_u)
                                    .replace(&pat_u, &repl_u);
                                if next != orig {
                                    instruction.format_override = Some(next);
                                }
                            }
                        }
                    }
                }
                let count = (64usize / final_sz.max(1)).max(1);
                let ptr_ty = if final_elem.ends_with('*') {
                    format!("{final_elem}*")
                } else {
                    format!("{final_elem} *")
                };
                typed_writable_globals.insert(addr, (final_elem, count));
                cast_var_types.insert(gname, ptr_ty);
                promoted_any_global = true;
            }
        }
        if promoted_any_global {
            crate::hir::cleanup::simplify_redundant_casts(
                &mut hir,
                &cast_var_types,
                &struct_field_types,
                &ret_c_type,
                &void_ptr_externs,
                &int_returning_externs,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
                analysis.layout.endian == zeus_core::arch::Endian::Little,
            );
            rewrite_struct_field_addr_casts(
                &mut hir,
                &cast_var_types,
                &struct_fields_post,
                &union_fields_post,
                &struct_field_types,
                &packed_struct_fields_post,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
            );
        }
    }
    // Uniform-element rodata table promotion: e.g. `*(uint32_t *)(g_F2980 + ((uint64_t)v0 * 4))` -> `g_F2980[v0]`.
    if !rodata_global_cands.is_empty() {
        let mut stmt_texts = Vec::with_capacity(hir.statements.len());
        for st in &hir.statements {
            if let StatementKind::Instruction { instruction } = &st.kind {
                let txt = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                });
                stmt_texts.push(txt);
            }
        }
        let rodata_idx = build_ident_line_index(&stmt_texts);
        let parse_u32_table_idx = |after_gname: &str| -> Option<(usize, String)> {
            let rest = after_gname.strip_prefix(" + ")?;
            // Balance parens starting at depth 1 (just after `*(uint32_t *)(`).
            let mut d = 1usize;
            let mut close_opt = None;
            for (k, ch) in rest.char_indices() {
                match ch {
                    '(' => d += 1,
                    ')' => {
                        d -= 1;
                        if d == 0 {
                            close_opt = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close_pos = close_opt?;
            let inner_off =
                crate::hir::printer::strip_outer_parens(rest[..close_pos].trim()).trim();
            let raw_term = inner_off
                .strip_suffix(" * 4")
                .or_else(|| inner_off.strip_suffix(" << 2"))?
                .trim();
            let mut raw_idx = raw_term;
            // Strip unbalanced leading `(` left by `((uint64_t)x * 4)` slicing,
            // balanced outer parens, and optional `(uint64_t)` widening cast.
            loop {
                let mut s1 = raw_idx.trim();
                let opens = s1.bytes().filter(|&b| b == b'(').count();
                let closes = s1.bytes().filter(|&b| b == b')').count();
                if opens > closes && s1.starts_with('(') {
                    raw_idx = s1[1..].trim();
                    continue;
                }
                s1 = crate::hir::printer::strip_outer_parens(s1).trim();
                if let Some(after) = s1.strip_prefix("(uint64_t)") {
                    raw_idx = crate::hir::printer::strip_outer_parens(after.trim()).trim();
                } else if s1.len() < raw_idx.len() {
                    raw_idx = s1;
                } else {
                    break;
                }
            }
            if raw_idx.is_empty() {
                return None;
            }
            Some((" + ".len() + close_pos + 1, raw_idx.to_owned()))
        };
        for (gname, (addr, byte_len)) in rodata_global_cands {
            let pat = format!("*(uint32_t *)({gname} + ");
            let mut total_refs = 0usize;
            let mut matched_refs = 0usize;
            for &li in rodata_idx
                .get(gname.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let txt = &stmt_texts[li];
                let mut from = 0usize;
                while let Some(rel) = txt[from..].find(&gname) {
                    let pos = from + rel;
                    let after = &txt[pos + gname.len()..];
                    let before = &txt[..pos];
                    let b_ok = before
                        .bytes()
                        .next_back()
                        .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                    let a_ok = after
                        .bytes()
                        .next()
                        .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                    if b_ok && a_ok {
                        total_refs += 1;
                        if before.ends_with("*(uint32_t *)(")
                            && parse_u32_table_idx(after).is_some()
                        {
                            matched_refs += 1;
                        }
                    }
                    from = pos + gname.len();
                }
            }
            if total_refs > 0 && matched_refs == total_refs {
                let count = byte_len / 4;
                typed_rodata_globals.insert(addr, ("uint32_t".to_owned(), count));
                cast_var_types.insert(gname.clone(), "const uint32_t *".to_owned());
                let rewrite_rodata = |s: &str| -> String {
                    let mut out = s.to_owned();
                    let mut search_from = 0usize;
                    while let Some(rel) = out[search_from..].find(&pat) {
                        let pos = search_from + rel;
                        let after_gname_start = pos + "*(uint32_t *)(".len() + gname.len();
                        let Some((end_delta, raw_idx)) =
                            parse_u32_table_idx(&out[after_gname_start..])
                        else {
                            search_from = pos + pat.len();
                            continue;
                        };
                        let repl = format!("{gname}[{raw_idx}]");
                        let end = after_gname_start + end_delta;
                        out.replace_range(pos..end, &repl);
                        search_from = pos + repl.len();
                    }
                    out
                };
                for st in &mut hir.statements {
                    if let StatementKind::Instruction { instruction } = &mut st.kind
                        && let Some(ov) = &mut instruction.format_override
                        && ov.contains(&pat)
                    {
                        *ov = rewrite_rodata(ov);
                    }
                }
                for expr in &mut hir.expressions {
                    if let Some(ov) = &mut expr.format_override
                        && ov.contains(&pat)
                    {
                        *ov = rewrite_rodata(ov);
                    }
                }
            }
        }
    }
    fold_rodata_byte_array_indexing(&mut hir, &cast_var_types, &struct_field_types);
    // Uniform-stride pointer promotion (64-bit and 32-bit): e.g. `uint8_t *p` or `void *p`
    // used strictly with one uniform scalar deref type (`uint64_t`, `uint32_t`, `int32_t`, `uint16_t`)
    // and constant multiple-of-stride arithmetic -> `T *p` with scaled offsets.
    if matches!(analysis.layout.bits, 64 | 32) {
        let param_names: BTreeSet<&str> = param_decls.iter().map(|(p, _)| p.as_str()).collect();
        let u8_ptr_cands: Vec<(String, String)> = raw_local_vars
            .iter()
            .filter_map(|i| {
                let n = i.display_name.as_str();
                if n.starts_with("g_")
                    || param_names.contains(n)
                    || stack_buffer_names.contains(n)
                    || local_struct_names.contains(n)
                {
                    return None;
                }
                let ty = cast_var_types.get(n)?.trim();
                matches!(ty, "uint8_t *" | "void *").then(|| (n.to_owned(), ty.to_owned()))
            })
            .collect();
        let all_txts = if u8_ptr_cands.is_empty() {
            Vec::new()
        } else {
            collect_hir_stmt_texts(&hir)
        };
        let u8_ptr_idx = if u8_ptr_cands.is_empty() {
            std::collections::HashMap::new()
        } else {
            build_ident_line_index(&all_txts)
        };
        let parse_const_i64 = |tok: &str| -> Option<i64> {
            let t = tok.trim();
            t.strip_prefix("0x")
                .or_else(|| t.strip_prefix("0X"))
                .and_then(|h| i64::from_str_radix(h, 16).ok())
                .or_else(|| t.parse::<i64>().ok())
        };
        let eval_byte_delta = |expr: &str, stride: i64| -> Option<i64> {
            let mut sum = 0i64;
            let mut sign = 1i64;
            for tok in expr.split_whitespace() {
                if tok == "+" {
                    sign = 1;
                } else if tok == "-" {
                    sign = -1;
                } else {
                    let v = parse_const_i64(tok)?;
                    sum = sum.checked_add(sign * v)?;
                }
            }
            (sum % stride == 0).then_some(sum / stride)
        };
        let fmt_scaled = |p: &str, d: i64| -> String {
            if d == 0 {
                format!("*{p}")
            } else {
                format!("{p}[{d}]")
            }
        };
        const STRIDES: &[(&str, i64)] = &[
            ("uint64_t", 8),
            ("uint32_t", 4),
            ("int32_t", 4),
            ("uint16_t", 2),
        ];
        for (p, orig_ty) in u8_ptr_cands {
            let lines = u8_ptr_idx.get(p.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            if lines.is_empty() {
                continue;
            }
            let mut matched_stride: Option<(&'static str, i64, usize)> = None;
            for &(elem_ty, stride) in STRIDES {
                let deref_exact = format!("*({elem_ty} *){p}");
                let deref_off = format!("*({elem_ty} *)({p} ");
                let mut derefs = 0usize;
                let mut init_needs_cast = false;
                let mut ok = true;
                for &li in lines {
                    let t = all_txts[li].trim();
                    let mut from = 0usize;
                    while let Some(rel) = t[from..].find(&p) {
                        let pos = from + rel;
                        let end = pos + p.len();
                        let b_ok = t[..pos]
                            .bytes()
                            .next_back()
                            .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                        let a_ok = t[end..]
                            .bytes()
                            .next()
                            .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                        from = end;
                        if !(b_ok && a_ok) {
                            continue;
                        }
                        let before = t[..pos].trim_end();
                        let after = t[end..].trim_start();
                        if pos == 0 && t.starts_with(&format!("{p} = (uint8_t *)")) {
                            init_needs_cast = true;
                            continue;
                        }
                        if pos == 0 && t.starts_with(&format!("{p} = (void *)")) {
                            init_needs_cast = true;
                            continue;
                        }
                        if pos == 0 && t.starts_with(&format!("{p} = ({elem_ty} *)")) {
                            continue;
                        }
                        if pos == 0 && t.starts_with(&format!("{p} = {p} ")) {
                            let rest = t[format!("{p} = {p} ").len()..].trim_end_matches(';');
                            if eval_byte_delta(rest, stride).is_none() {
                                ok = false;
                                break;
                            }
                            continue;
                        }
                        if pos == 0 && t.starts_with(&format!("{p} = ")) {
                            let rhs = t[format!("{p} = ").len()..].trim_end_matches(';').trim();
                            if matches!(rhs, "0" | "NULL" | "0ULL" | "0U") {
                                continue;
                            }
                            if let Some(rty) =
                                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    rhs,
                                    &cast_var_types,
                                    &struct_field_types,
                                )
                            {
                                let nrt = rty.trim();
                                if nrt == "void *" || nrt == format!("{elem_ty} *") {
                                    continue;
                                }
                            }
                            if let Some(call_name) = rhs.split('(').next().map(str::trim)
                                && void_ptr_externs.contains(call_name)
                            {
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        if before == format!("{p} =") {
                            continue;
                        }
                        if pos == 0
                            && (t.starts_with(&format!("{p} += "))
                                || t.starts_with(&format!("{p} -= ")))
                        {
                            let lit = after
                                .strip_prefix("+=")
                                .or_else(|| after.strip_prefix("-="))
                                .unwrap_or("")
                                .trim_end_matches(';');
                            if parse_const_i64(lit).is_none_or(|v| v % stride != 0) {
                                ok = false;
                                break;
                            }
                            continue;
                        }
                        if before.ends_with(&format!("*({elem_ty} *)"))
                            && !after.starts_with(['+', '-', '['])
                        {
                            derefs += 1;
                            continue;
                        }
                        if before.ends_with(&format!("*({elem_ty} *)(")) {
                            if let Some(close) = after.find(')')
                                && eval_byte_delta(&after[..close], stride).is_some()
                            {
                                derefs += 1;
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        if elem_ty == "uint64_t" && before.ends_with("**)(") {
                            if let Some(close) = after.find(')')
                                && eval_byte_delta(&after[..close], stride).is_some()
                            {
                                derefs += 1;
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        if elem_ty == "uint64_t"
                            && before.ends_with("**)")
                            && !after.starts_with(['+', '-', '['])
                        {
                            if let Some(open) = before.rfind("*(")
                                && before[open + 2..before.len() - 1].ends_with('*')
                            {
                                derefs += 1;
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        let _ = (&deref_exact, &deref_off);
                        ok = false;
                        break;
                    }
                    if !ok {
                        break;
                    }
                }
                let min_derefs = if orig_ty == "void *" || !init_needs_cast {
                    1
                } else {
                    2
                };
                if ok && derefs >= min_derefs {
                    matched_stride = Some((elem_ty, stride, derefs));
                    break;
                }
            }
            if let Some((elem_ty, stride, _)) = matched_stride {
                let new_ptr_ty = format!("{elem_ty} *");
                cast_var_types.insert(p.clone(), new_ptr_ty.clone());
                var_c_types.insert(p.clone(), new_ptr_ty.clone());
                for info in &mut raw_local_vars {
                    if info.display_name == p {
                        info.c_type = new_ptr_ty.clone();
                    }
                }
                let rewrite_p = |s: &str| -> String {
                    let t = s.trim();
                    if let Some(rest) = t.strip_prefix(&format!("{p} = (uint8_t *)")) {
                        return format!("{p} = ({elem_ty} *){rest}");
                    }
                    if let Some(rest) = t.strip_prefix(&format!("{p} = (void *)")) {
                        return format!("{p} = ({elem_ty} *){rest}");
                    }
                    if let Some(rest) = t
                        .strip_prefix(&format!("{p} = {p} "))
                        .and_then(|r| r.strip_suffix(';'))
                        && let Some(d) = eval_byte_delta(rest, stride)
                    {
                        return if d == 0 {
                            String::new()
                        } else if d > 0 {
                            format!("{p} += {d};")
                        } else {
                            format!("{p} -= {};", -d)
                        };
                    }
                    if let Some(rest) = t
                        .strip_prefix(&format!("{p} += "))
                        .and_then(|r| r.strip_suffix(';'))
                        && let Some(v) = parse_const_i64(rest)
                        && v % stride == 0
                    {
                        return format!("{p} += {};", v / stride);
                    }
                    if let Some(rest) = t
                        .strip_prefix(&format!("{p} -= "))
                        .and_then(|r| r.strip_suffix(';'))
                        && let Some(v) = parse_const_i64(rest)
                        && v % stride == 0
                    {
                        return format!("{p} -= {};", v / stride);
                    }
                    let mut out = s.to_owned();
                    let pat_off = format!("*({elem_ty} *)({p} ");
                    while let Some(pos) = out.find(&pat_off) {
                        let rest = &out[pos + pat_off.len()..];
                        let Some(close) = rest.find(')') else {
                            break;
                        };
                        let Some(d) = eval_byte_delta(&rest[..close], stride) else {
                            break;
                        };
                        let end = pos + pat_off.len() + close + 1;
                        out.replace_range(pos..end, &fmt_scaled(&p, d));
                    }
                    let pat_exact = format!("*({elem_ty} *){p}");
                    let mut from = 0usize;
                    while let Some(rel) = out[from..].find(&pat_exact) {
                        let pos = from + rel;
                        let end = pos + pat_exact.len();
                        let a_ok = out[end..]
                            .bytes()
                            .next()
                            .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                        if a_ok {
                            out.replace_range(pos..end, &format!("*{p}"));
                            from = pos + p.len() + 1;
                        } else {
                            from = end;
                        }
                    }
                    if elem_ty == "uint64_t"
                        && let Some((lhs, rhs)) =
                            crate::ssa_decompile::types_structs::split_top_level_assign(out.trim())
                        && let Some(inner) = lhs.strip_prefix("*(")
                        && inner.ends_with(&format!("**){p}"))
                    {
                        let r_clean = rhs.trim().trim_end_matches(';').trim();
                        return format!("*{p} = (uintptr_t){r_clean};");
                    }
                    out
                };
                let mut deleted_p_sids = BTreeSet::new();
                for (sid, st) in hir.statements.iter_mut().enumerate() {
                    if let StatementKind::Instruction { instruction } = &mut st.kind {
                        let orig = instruction.format_override.clone().unwrap_or_else(|| {
                            crate::hir::printer::render_instruction(&hir.expressions, instruction)
                        });
                        if orig.contains(&p) {
                            let rw = rewrite_p(&orig);
                            if rw.is_empty() {
                                instruction.op = Op::Nop;
                                instruction.result = None;
                                instruction.operands.clear();
                                instruction.format_override = None;
                                deleted_p_sids.insert(sid);
                            } else if rw != orig {
                                instruction.format_override = Some(rw);
                            }
                        }
                    }
                }
                if !deleted_p_sids.is_empty() {
                    hir.body.retain(|sid| !deleted_p_sids.contains(sid));
                    for st in &mut hir.statements {
                        if let StatementKind::Region {
                            body, alternative, ..
                        } = &mut st.kind
                        {
                            body.retain(|sid| !deleted_p_sids.contains(sid));
                            if let Some(alt) = alternative {
                                alt.body.retain(|sid| !deleted_p_sids.contains(sid));
                            }
                        }
                    }
                }
            }
        }
    }
    // 8-byte pointer-out-param stack buffer unwrap: e.g. `uint8_t local_c0[8]` used strictly via
    // `*(uint64_t *)buf = 0`, `**(uint8_t **)buf`, `*(uint8_t *)(*(uint64_t *)buf + off)`, or bare `buf`
    // (as an out-param pointer) -> `uint8_t *buf` with `buf = 0`, `buf[0]`, `buf[off]`, and `&buf`.
    if analysis.layout.bits == 64 {
        let param_names: BTreeSet<&str> = param_decls.iter().map(|(p, _)| p.as_str()).collect();
        let buf8_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| {
                let n = i.display_name.as_str();
                i.c_type.trim() == "uint8_t[8]"
                    && !param_names.contains(n)
                    && !local_struct_names.contains(n)
                    && stack_buffer_names.contains(n)
            })
            .map(|i| i.display_name.clone())
            .collect();
        if !buf8_cands.is_empty() {
            let all_txts = collect_hir_stmt_texts(&hir);
            let buf8_idx = build_ident_line_index(&all_txts);
            for buf in buf8_cands {
                let p_zero = format!("*(uint64_t *){buf}");
                let p_dd = format!("**(uint8_t **){buf}");
                let p_off = format!("*(uint8_t *)(*(uint64_t *){buf} + ");
                let mut deref_hits = 0usize;
                let mut ok = true;
                for &li in buf8_idx.get(buf.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                    let txt = &all_txts[li];
                    if !txt.contains(&buf) {
                        continue;
                    }
                    let mut rest = txt.as_str();
                    while let Some(pos) = rest.find(&buf) {
                        let before = &txt[..txt.len() - rest.len() + pos];
                        let after = &rest[pos + buf.len()..];
                        let b_ok = before
                            .bytes()
                            .next_back()
                            .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                        let a_ok = after
                            .bytes()
                            .next()
                            .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                        rest = after;
                        if !(b_ok && a_ok) {
                            continue;
                        }
                        if before.ends_with("*(uint8_t *)(*(uint64_t *)")
                            && after.starts_with(" + ")
                        {
                            if let Some(c) = after[3..].find(')')
                                && !after[3..3 + c].contains('(')
                            {
                                deref_hits += 1;
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        if before.ends_with("**(uint8_t **)") {
                            deref_hits += 1;
                            continue;
                        }
                        if before.ends_with("*(uint64_t *)")
                            && after.trim_start().starts_with("= 0")
                        {
                            deref_hits += 1;
                            continue;
                        }
                        if before.trim_end().ends_with('&')
                            || before.trim_end().ends_with("*)")
                            || after.trim_start().starts_with('[')
                            || after.trim_start().starts_with(" + ")
                            || after.trim_start().starts_with(" - ")
                        {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                }
                if ok && deref_hits >= 2 {
                    stack_buffer_names.remove(&buf);
                    cast_var_types.insert(buf.clone(), "uint8_t *".to_owned());
                    var_c_types.insert(buf.clone(), "uint8_t *".to_owned());
                    for info in &mut raw_local_vars {
                        if info.display_name == buf {
                            info.c_type = "uint8_t *".to_owned();
                        }
                    }
                    let rewrite_buf = |s: &str| -> String {
                        let mut out = s.to_owned();
                        while let Some(pos) = out.find(&p_off) {
                            let rs = &out[pos + p_off.len()..];
                            let Some(c) = rs.find(')') else { break };
                            let off_expr = rs[..c].trim();
                            out.replace_range(
                                pos..pos + p_off.len() + c + 1,
                                &format!("{buf}[{off_expr}]"),
                            );
                        }
                        out = out.replace(&p_dd, &format!("{buf}[0]"));
                        let p_init = format!("{p_zero} = 0");
                        out = out.replace(&p_init, &format!("{buf} = 0"));
                        // Replace remaining bare word-boundary `buf` (not followed by `[` or ` = 0`) with `&buf`.
                        let mut rebuilt = String::with_capacity(out.len() + 4);
                        let bytes = out.as_bytes();
                        let mut idx = 0usize;
                        let mut in_q: Option<u8> = None;
                        while idx < bytes.len() {
                            let ch = bytes[idx];
                            if let Some(q) = in_q {
                                rebuilt.push(ch as char);
                                if ch == b'\\' && idx + 1 < bytes.len() {
                                    idx += 1;
                                    rebuilt.push(bytes[idx] as char);
                                } else if ch == q {
                                    in_q = None;
                                }
                                idx += 1;
                                continue;
                            }
                            if ch == b'"' || ch == b'\'' {
                                in_q = Some(ch);
                                rebuilt.push(ch as char);
                                idx += 1;
                                continue;
                            }
                            if out[idx..].starts_with(&buf) {
                                let b_ok = idx == 0
                                    || !(bytes[idx - 1].is_ascii_alphanumeric()
                                        || bytes[idx - 1] == b'_');
                                let end = idx + buf.len();
                                let a_ok = end >= bytes.len()
                                    || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                                if b_ok && a_ok {
                                    let after = &out[end..];
                                    if after.starts_with('[') || after.starts_with(" = 0") {
                                        rebuilt.push_str(&buf);
                                    } else {
                                        rebuilt.push('&');
                                        rebuilt.push_str(&buf);
                                    }
                                    idx = end;
                                    continue;
                                }
                            }
                            rebuilt.push(ch as char);
                            idx += 1;
                        }
                        rebuilt
                    };
                    for st in &mut hir.statements {
                        if let StatementKind::Instruction { instruction } = &mut st.kind {
                            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                                crate::hir::printer::render_instruction(
                                    &hir.expressions,
                                    instruction,
                                )
                            });
                            if orig.contains(&buf) {
                                let rw = rewrite_buf(&orig);
                                if rw != orig {
                                    instruction.format_override = Some(rw);
                                }
                            }
                        }
                    }
                    for expr in &mut hir.expressions {
                        if let Some(ov) = &mut expr.format_override
                            && ov.contains(&buf)
                        {
                            *ov = rewrite_buf(ov);
                        }
                    }
                }
            }
        }
    }
    // Retype `int8_t *` locals initialized from string literals (e.g. `v19 = (int8_t *)"..."`) to `char *`
    // so string literal and `getenv` assignments need zero casts and emit zero `-Wpointer-sign` warnings.
    {
        let mut excluded_rodata_addrs: BTreeSet<u64> = BTreeSet::new();
        excluded_rodata_addrs.extend(global_struct_defs.keys().copied());
        excluded_rodata_addrs.extend(global_fn_ptrs.keys().copied());
        excluded_rodata_addrs.extend(library.data_object_types.keys().copied());
        excluded_rodata_addrs.extend(uefi_ctx.globals.keys().copied());
        excluded_rodata_addrs.extend(used_uefi.guids.keys().copied());
        inline_safe_short_rodata_strings(&mut hir, analysis, &excluded_rodata_addrs);
    }
    let mut need_post_prop_simplify = propagate_stdlib_char_and_string_locals(
        &mut hir,
        &mut param_decls,
        &mut raw_local_vars,
        &mut cast_var_types,
        &mut var_c_types,
        &struct_field_types,
        &ret_c_type,
        &void_ptr_externs,
        &int_returning_externs,
        &unprototyped_externs,
        (analysis.layout.bits / 8) as u16,
        analysis.layout.endian == zeus_core::arch::Endian::Little,
    );
    need_post_prop_simplify |= elide_stack_buffer_array_decay_casts(
        &mut hir,
        &stack_buffer_names,
        &raw_local_vars,
        &cast_var_types,
        &unprototyped_externs,
    );
    if need_post_prop_simplify {
        crate::hir::cleanup::simplify_redundant_casts(
            &mut hir,
            &cast_var_types,
            &struct_field_types,
            &ret_c_type,
            &void_ptr_externs,
            &int_returning_externs,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
            analysis.layout.endian == zeus_core::arch::Endian::Little,
        );
    }
    {
        let param_names: BTreeSet<&str> = param_decls.iter().map(|(p, _)| p.as_str()).collect();
        let i8_cands: BTreeSet<String> = raw_local_vars
            .iter()
            .filter(|i| {
                let n = i.display_name.as_str();
                !param_names.contains(n) && i.c_type.trim() == "int8_t *"
            })
            .map(|i| i.display_name.clone())
            .collect();
        if !i8_cands.is_empty() {
            let mut hits: BTreeSet<String> = BTreeSet::new();
            for st in &hir.statements {
                if let StatementKind::Instruction { instruction } = &st.kind
                    && let Some(ov) = &instruction.format_override
                    && ov.contains(" = (int8_t *)\"")
                {
                    for v in &i8_cands {
                        if !hits.contains(v) && ov.contains(&format!("{v} = (int8_t *)\"")) {
                            hits.insert(v.clone());
                        }
                    }
                }
            }
            if !hits.is_empty() {
                for v in &hits {
                    cast_var_types.insert(v.clone(), "char *".to_owned());
                    var_c_types.insert(v.clone(), "char *".to_owned());
                    for info in &mut raw_local_vars {
                        if info.display_name == *v {
                            info.c_type = "char *".to_owned();
                        }
                    }
                }
                for st in &mut hir.statements {
                    if let StatementKind::Instruction { instruction } = &mut st.kind
                        && let Some(ov) = &mut instruction.format_override
                        && ov.contains(" = (int8_t *)")
                    {
                        for v in &hits {
                            let pat = format!("{v} = (int8_t *)\"");
                            if ov.contains(&pat) {
                                *ov = ov.replace(&pat, &format!("{v} = \""));
                            }
                            let pat_ge = format!("{v} = (int8_t *)(getenv(");
                            if ov.contains(&pat_ge)
                                && let Some(pos) = ov.find(&pat_ge)
                                && let Some(end_p) = ov[pos + pat_ge.len()..].find("))")
                            {
                                let arg_part =
                                    ov[pos + pat_ge.len()..pos + pat_ge.len() + end_p].to_owned();
                                let repl = format!("{v} = getenv({arg_part})");
                                ov.replace_range(pos..pos + pat_ge.len() + end_p + 2, &repl);
                            }
                        }
                    }
                }
            }
        }
    }
    {
        // Narrow `uint64_t` / `int64_t` locals to 32-bit when every assignment is provably
        // 32-bit (or on 32-bit targets where no 64-bit load/literal/shift is present).
        let param_names: BTreeSet<&str> = param_decls.iter().map(|(p, _)| p.as_str()).collect();
        let is_32bit_arch = analysis.layout.bits == 32;
        let narrow_cands: Vec<(String, String)> = raw_local_vars
            .iter()
            .filter_map(|i| {
                let n = i.display_name.as_str();
                if param_names.contains(n)
                    || stack_buffer_names.contains(n)
                    || local_struct_names.contains(n)
                {
                    return None;
                }
                let ty = cast_var_types.get(n)?.trim();
                matches!(ty, "uint64_t" | "int64_t").then(|| (n.to_owned(), ty.to_owned()))
            })
            .collect();
        if !narrow_cands.is_empty() {
            let n_txts = collect_hir_stmt_texts(&hir);
            let n_idx = build_ident_line_index(&n_txts);
            let mut narrowed: BTreeMap<String, &'static str> = BTreeMap::new();
            for (v, orig_ty) in narrow_cands {
                let lines = n_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]);
                if lines.is_empty() {
                    continue;
                }
                let mut assigns = 0usize;
                let mut ok = true;
                for &li in lines {
                    let t = n_txts[li].trim();
                    if t.contains(&format!("&{v}")) {
                        ok = false;
                        break;
                    }
                    if let Some((lhs_raw, rhs_raw)) =
                        crate::ssa_decompile::types_structs::split_top_level_assign(t)
                    {
                        let lhs = lhs_raw.trim();
                        let rhs = rhs_raw
                            .split("/*")
                            .next()
                            .unwrap_or(rhs_raw)
                            .trim_end_matches(';')
                            .trim();
                        if lhs == v {
                            assigns += 1;
                            if rhs.contains("*(uint64_t")
                                || rhs.contains("*(int64_t")
                                || rhs.contains("(uintptr_t)")
                                || rhs.contains("(uint64_t)")
                                || rhs.contains("(int64_t)")
                            {
                                ok = false;
                                break;
                            }
                            if let Some(lit) = rhs
                                .strip_prefix("0x")
                                .or_else(|| rhs.strip_prefix("0X"))
                                .and_then(|h| {
                                    u64::from_str_radix(
                                        h.trim_end_matches(['U', 'L', 'u', 'l']),
                                        16,
                                    )
                                    .ok()
                                })
                                .or_else(|| {
                                    rhs.trim_end_matches(['U', 'L', 'u', 'l'])
                                        .parse::<u64>()
                                        .ok()
                                })
                            {
                                if lit > u64::from(u32::MAX) {
                                    ok = false;
                                    break;
                                }
                                continue;
                            }
                            if let Some(rty) =
                                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    rhs,
                                    &cast_var_types,
                                    &struct_field_types,
                                )
                            {
                                if is_32bit_arch {
                                    if matches!(
                                        rty.trim(),
                                        "uint64_t" | "int64_t" | "float" | "double"
                                    ) {
                                        ok = false;
                                        break;
                                    }
                                    continue;
                                }
                                if orig_ty == "uint64_t"
                                    && matches!(
                                        rty.trim(),
                                        "uint32_t" | "uint16_t" | "uint8_t" | "bool" | "_Bool"
                                    )
                                {
                                    continue;
                                }
                                ok = false;
                                break;
                            }
                            if !is_32bit_arch {
                                ok = false;
                                break;
                            }
                        } else if t.contains(&format!("{v} <<"))
                            && !is_32bit_arch
                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                lhs,
                                &cast_var_types,
                                &struct_field_types,
                            )
                            .is_some_and(|lt| {
                                matches!(lt.trim(), "uint64_t" | "int64_t" | "uintptr_t")
                                    || crate::ssa_decompile::types_structs::is_pointer_c_type(&lt)
                            })
                        {
                            ok = false;
                            break;
                        }
                    } else if !is_32bit_arch && t.contains(&format!("{v} <<")) {
                        ok = false;
                        break;
                    }
                    if is_32bit_arch
                        && (t.contains(&format!("{v} >> 3"))
                            || t.contains(&format!("{v} >> 4"))
                            || t.contains(&format!("{v} >> 5"))
                            || t.contains(&format!("{v} >> 6"))
                            || t.contains(&format!("{v} << 3")))
                    {
                        ok = false;
                        break;
                    }
                }
                if ok && assigns >= 1 {
                    let target_ty = if orig_ty == "int64_t" {
                        "int32_t"
                    } else {
                        "uint32_t"
                    };
                    narrowed.insert(v, target_ty);
                }
            }
            if !narrowed.is_empty() {
                for (v, ty) in narrowed {
                    cast_var_types.insert(v.clone(), ty.to_owned());
                    var_c_types.insert(v.clone(), ty.to_owned());
                    for info in &mut raw_local_vars {
                        if info.display_name == v {
                            info.c_type = ty.to_owned();
                        }
                    }
                }
                crate::hir::cleanup::simplify_redundant_casts(
                    &mut hir,
                    &cast_var_types,
                    &struct_field_types,
                    &ret_c_type,
                    &void_ptr_externs,
                    &int_returning_externs,
                    &unprototyped_externs,
                    (analysis.layout.bits / 8) as u16,
                    analysis.layout.endian == zeus_core::arch::Endian::Little,
                );
            }
        }
    }
    {
        let post_demote_texts = collect_hir_stmt_texts(&hir);
        if demote_int_biased_byte_ptr_locals(
            &hir,
            &post_demote_texts,
            &mut cast_var_types,
            &mut raw_local_vars,
            &param_decls,
            &stack_buffer_names,
            &ret_c_type,
            &struct_field_types,
            &self_fn_ident_pre,
            (analysis.layout.bits / 8) as u16,
            false,
        ) {
            for info in &raw_local_vars {
                if let Some(ty) = cast_var_types.get(&info.display_name) {
                    var_c_types.insert(info.display_name.clone(), ty.clone());
                }
            }
            crate::hir::cleanup::simplify_redundant_casts(
                &mut hir,
                &cast_var_types,
                &struct_field_types,
                &ret_c_type,
                &void_ptr_externs,
                &int_returning_externs,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
                analysis.layout.endian == zeus_core::arch::Endian::Little,
            );
        }
    }
    retype_locals_post_hir(
        &mut hir,
        &param_decls,
        &mut raw_local_vars,
        &mut cast_var_types,
        &mut var_c_types,
        &mut struct_field_types,
        &ret_c_type,
        &void_ptr_externs,
        &int_returning_externs,
        &unprototyped_externs,
        (analysis.layout.bits / 8) as u16,
        analysis.layout.endian == zeus_core::arch::Endian::Little,
    );
    {
        let mut post_struct_changed = complete_pointer_only_struct_fields(
            &hir,
            &mut synthesized_struct_defs,
            &mut struct_fields_post,
            &mut struct_field_types,
            &cast_var_types,
            &stack_struct_locals,
            &global_struct_defs,
            &array_structs_post,
            (analysis.layout.bits / 8) as u16,
        );
        rewrite_struct_field_addr_casts(
            &mut hir,
            &cast_var_types,
            &struct_fields_post,
            &union_fields_post,
            &struct_field_types,
            &packed_struct_fields_post,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
        );
        post_struct_changed |= promote_pointer_only_int_struct_fields(
            &mut hir,
            &mut synthesized_struct_defs,
            &mut struct_field_types,
            &cast_var_types,
            (analysis.layout.bits / 8) as u16,
        );
        if post_struct_changed {
            crate::hir::cleanup::simplify_redundant_casts(
                &mut hir,
                &cast_var_types,
                &struct_field_types,
                &ret_c_type,
                &void_ptr_externs,
                &int_returning_externs,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
                analysis.layout.endian == zeus_core::arch::Endian::Little,
            );
        }
    }
    // Promote `uint8_t *` locals that are ONLY assigned pointers, passed to opaque calls /
    // vtable calls (`(*(fn_ptr_t **)v)`), or used in `v - const` (never byte-deref'd or byte-indexed)
    // to `void *`, eliminating `(uint8_t *)` casts on their pointer assignments.
    {
        let vp_texts = collect_hir_stmt_texts(&hir);
        let vp_idx = build_ident_line_index(&vp_texts);
        let u8_to_vp_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| {
                !param_decls.iter().any(|(p, _)| p == &i.display_name)
                    && i.c_type.trim() == "uint8_t *"
            })
            .map(|i| i.display_name.clone())
            .collect();
        let mut promoted_u8_to_vp: Vec<String> = Vec::new();
        for v in u8_to_vp_cands {
            let mut ptr_cast_assigns = 0usize;
            let mut ok = true;
            let mut saw_const = false;
            for &li in vp_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                let txt = vp_texts[li].trim();
                if txt.contains(&format!("*{v}"))
                    || txt.contains(&format!("{v}["))
                    || txt.contains(&format!("{v}->"))
                    || txt.contains(&format!("&{v}"))
                    || txt.contains(&format!("{v} +"))
                    || txt.contains(&format!("{v} -"))
                    || txt.contains(&format!("{v} +="))
                    || txt.contains(&format!("{v} -="))
                {
                    ok = false;
                    break;
                }
                if let Some((lhs, rhs)) = split_top_level_assign(txt)
                    && lhs.trim() == v
                {
                    let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                    if matches!(rt, "0" | "NULL") {
                        continue;
                    }
                    if let Some((ct, inn)) = split_whole_ptr_cast(rt)
                        && ct.trim() == "uint8_t *"
                    {
                        let inner = strip_outer_parens(inn).trim();
                        if let Some(ity) =
                            expr_c_type_with_fields(inner, &cast_var_types, &struct_field_types)
                            && is_pointer_c_type(&ity)
                            && !ity.contains("(*)")
                        {
                            if ity.trim_start().starts_with("const ") {
                                saw_const = true;
                            }
                            ptr_cast_assigns += 1;
                            continue;
                        }
                        ok = false;
                        break;
                    }
                    if let Some(ity) =
                        expr_c_type_with_fields(rt, &cast_var_types, &struct_field_types)
                        && is_pointer_c_type(&ity)
                        && !ity.contains("(*)")
                    {
                        if ity.trim_start().starts_with("const ") {
                            saw_const = true;
                        }
                        continue;
                    }
                    ok = false;
                    break;
                }
            }
            if ok && !saw_const && ptr_cast_assigns >= 2 {
                cast_var_types.insert(v.clone(), "void *".to_owned());
                var_c_types.insert(v.clone(), "void *".to_owned());
                for info in &mut raw_local_vars {
                    if info.display_name == v {
                        info.c_type = "void *".to_owned();
                    }
                }
                promoted_u8_to_vp.push(v);
            }
        }
        if !promoted_u8_to_vp.is_empty() {
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    let mut cur = orig.clone();
                    for v in &promoted_u8_to_vp {
                        let pat = format!("{v} = (uint8_t *)");
                        if let Some((lhs, _)) = split_top_level_assign(&cur)
                            && lhs.trim() == v
                            && cur.contains(&pat)
                        {
                            cur = cur.replace(&pat, &format!("{v} = "));
                        }
                    }
                    if cur != orig {
                        instruction.format_override = Some(cur);
                    }
                }
            }
        }
    }
    // Demote `void *` locals that are ONLY ever read via `(uintptr_t)v` (>= 2 times) back to
    // `uintptr_t` (e.g. `v5 = &arg0->field_94[0]; *v2 = (uintptr_t)v5; sum = *v2 - (uintptr_t)v5;`).
    {
        let uptr_texts = collect_hir_stmt_texts(&hir);
        let uptr_idx = build_ident_line_index(&uptr_texts);
        let vp_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| {
                !param_decls.iter().any(|(p, _)| p == &i.display_name)
                    && i.c_type.trim() == "void *"
            })
            .map(|i| i.display_name.clone())
            .collect();
        let mut demoted_uptr: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for v in vp_cands {
            let mut uptr_reads = 0usize;
            let mut assign_cnt = 0usize;
            let mut ptr_assign_reads: Vec<(String, String)> = Vec::new();
            let mut ok = true;
            for &li in uptr_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                let txt = uptr_texts[li].trim();
                if let Some((lhs, rhs)) = split_top_level_assign(txt) {
                    if lhs.trim() == v {
                        assign_cnt += 1;
                        continue;
                    }
                    let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                    if rt == v
                        && let Some(lty) = expr_c_type_with_fields(
                            lhs.trim(),
                            &cast_var_types,
                            &struct_field_types,
                        )
                        && is_pointer_c_type(&lty)
                        && !is_fn_ptr_c_type(&lty)
                    {
                        ptr_assign_reads.push((lhs.trim().to_owned(), lty));
                        continue;
                    }
                }
                let uptr_pat = format!("(uintptr_t){v}");
                let hits = txt.matches(&uptr_pat).count();
                if hits == 0 {
                    ok = false;
                    break;
                }
                let stripped = txt.replace(&uptr_pat, "__U__");
                let mut from = 0usize;
                let mut leftover = false;
                while let Some(rel) = stripped[from..].find(&v) {
                    let p = from + rel;
                    let e = p + v.len();
                    let b_ok = p == 0
                        || !(stripped.as_bytes()[p - 1].is_ascii_alphanumeric()
                            || stripped.as_bytes()[p - 1] == b'_');
                    let a_ok = e == stripped.len()
                        || !(stripped.as_bytes()[e].is_ascii_alphanumeric()
                            || stripped.as_bytes()[e] == b'_');
                    if b_ok && a_ok {
                        leftover = true;
                        break;
                    }
                    from = e;
                }
                if leftover {
                    ok = false;
                    break;
                }
                uptr_reads += hits;
            }
            if ok
                && assign_cnt == 1
                && uptr_reads >= 2
                && ptr_assign_reads.len() <= 1
                && uptr_reads > 1 + ptr_assign_reads.len()
            {
                cast_var_types.insert(v.clone(), "uintptr_t".to_owned());
                var_c_types.insert(v.clone(), "uintptr_t".to_owned());
                for info in &mut raw_local_vars {
                    if info.display_name == v {
                        info.c_type = "uintptr_t".to_owned();
                    }
                }
                demoted_uptr.push((v, ptr_assign_reads));
            }
        }
        if !demoted_uptr.is_empty() {
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    let mut cur = orig.clone();
                    for (v, ptr_reads) in &demoted_uptr {
                        if let Some((lhs, rhs)) = split_top_level_assign(&cur) {
                            if lhs.trim() == v {
                                let rt = rhs.trim_end_matches(';').trim();
                                if !rt.starts_with("(uintptr_t)") {
                                    cur = format!("{v} = (uintptr_t)({rt});");
                                }
                            } else if let Some((_, lty)) =
                                ptr_reads.iter().find(|(l, _)| l == lhs.trim())
                                && strip_outer_parens(rhs.trim_end_matches(';').trim()).trim() == v
                            {
                                cur = format!("{} = ({lty}){v};", lhs.trim());
                            }
                        }
                        let up = format!("(uintptr_t){v}");
                        if cur.contains(&up) {
                            cur = cur.replace(&up, v);
                        }
                    }
                    if cur != orig {
                        instruction.format_override = Some(cur);
                    }
                }
            }
        }
    }
    // Step 4: Post-HIR surgical pointer/return promotions (all domain-wide, ABI-preserving).
    {
        let mut s4_changed = false;
        let s4_texts = collect_hir_stmt_texts(&hir);
        let s4_idx = build_ident_line_index(&s4_texts);
        let has_word_s4 = |hay: &str, w: &str| {
            let mut sf = 0usize;
            while let Some(rel) = hay[sf..].find(w) {
                let p = sf + rel;
                let e = p + w.len();
                let b_ok = p == 0
                    || !(hay.as_bytes()[p - 1].is_ascii_alphanumeric()
                        || hay.as_bytes()[p - 1] == b'_');
                let a_ok = e == hay.len()
                    || !(hay.as_bytes()[e].is_ascii_alphanumeric() || hay.as_bytes()[e] == b'_');
                if b_ok && a_ok {
                    return true;
                }
                sf = e;
            }
            false
        };
        // 4a. Unprototyped-call carrier `uintptr_t v = (uintptr_t)struct_ptr + off; unproto(v);`
        // -> `const void *v = &struct_ptr->field;` (or `void *v = ...`).
        let uptr_carrier_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| {
                !param_decls.iter().any(|(p, _)| p == &i.display_name)
                    && matches!(i.c_type.trim(), "uintptr_t" | "uint64_t" | "int64_t")
            })
            .map(|i| i.display_name.clone())
            .collect();
        let mut promoted_carriers: Vec<(String, String, u64)> = Vec::new();
        for v in uptr_carrier_cands {
            let lines = s4_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            if lines.is_empty() {
                continue;
            }
            let mut src_info: Option<(String, u64, bool)> = None;
            let mut call_hits = 0usize;
            let mut ok = true;
            for &li in lines {
                let t = s4_texts[li].trim();
                if let Some((lhs, rhs)) = split_top_level_assign(t) {
                    if lhs.trim() == v {
                        let r = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                        if let Some(after_u) = r.strip_prefix("(uintptr_t)")
                            && let Some((b_raw, off_raw)) =
                                strip_outer_parens(after_u).trim().split_once(" + ")
                            && let Some(off) = parse_u64_lit_basic(off_raw.trim())
                            && off > 0
                        {
                            let base = strip_outer_parens(b_raw.trim()).trim();
                            if let Some(bty) = cast_var_types.get(base)
                                && bty.contains("struct ")
                                && bty.ends_with('*')
                                && !bty.contains("(*)")
                                && src_info.is_none()
                            {
                                src_info = Some((
                                    base.to_owned(),
                                    off,
                                    bty.trim_start().starts_with("const "),
                                ));
                                continue;
                            }
                        }
                        if unprototyped_externs.iter().any(|fnm| {
                            rhs.contains(&format!("{fnm}(")) && rhs.contains(&format!("({v})"))
                        }) {
                            call_hits += 1;
                            continue;
                        }
                        ok = false;
                        break;
                    }
                    if unprototyped_externs.iter().any(|fnm| {
                        rhs.contains(&format!("{fnm}(")) && rhs.contains(&format!("({v})"))
                    }) {
                        call_hits += 1;
                        continue;
                    }
                    ok = false;
                    break;
                }
                if unprototyped_externs
                    .iter()
                    .any(|fnm| t.contains(&format!("{fnm}(")) && t.contains(&format!("({v})")))
                {
                    call_hits += 1;
                    continue;
                }
                ok = false;
                break;
            }
            if ok
                && call_hits >= 1
                && let Some((base, off, is_const)) = src_info
            {
                let new_ty = if is_const { "const void *" } else { "void *" };
                cast_var_types.insert(v.clone(), new_ty.to_owned());
                var_c_types.insert(v.clone(), new_ty.to_owned());
                for info in &mut raw_local_vars {
                    if info.display_name == v {
                        info.c_type = new_ty.to_owned();
                    }
                }
                promoted_carriers.push((v, base, off));
                s4_changed = true;
            }
        }
        if !promoted_carriers.is_empty() {
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    let mut cur = orig.clone();
                    for (v, base, off) in &promoted_carriers {
                        if let Some((lhs, _)) = split_top_level_assign(&cur)
                            && lhs.trim() == v
                        {
                            cur = format!("{v} = (uint8_t *){base} + 0x{off:X};");
                        }
                    }
                    if cur != orig {
                        instruction.format_override = Some(cur);
                    }
                }
            }
        }
        // 4b. Single-cast `uint8_t *` param promotion: `v = (T *)arg;` (only use of `arg`).
        if known_signature.is_none() {
            let p_cands: Vec<(usize, String)> = param_decls
                .iter()
                .enumerate()
                .filter(|(_, (_, ty))| ty.trim() == "uint8_t *")
                .map(|(idx, (n, _))| (idx, n.clone()))
                .collect();
            for (pidx, pname) in p_cands {
                let lines = s4_idx.get(pname.as_str()).map(Vec::as_slice).unwrap_or(&[]);
                if lines.len() != 1 {
                    continue;
                }
                let t = s4_texts[lines[0]].trim();
                if let Some((lhs, rhs)) = split_top_level_assign(t)
                    && let Some((ct, inn)) = split_whole_ptr_cast(
                        strip_outer_parens(rhs.trim_end_matches(';').trim()).trim(),
                    )
                    && strip_outer_parens(inn).trim() == pname
                    && !ct.contains("(*)")
                    && !ct.trim_start().starts_with("const ")
                    && ct.trim() != "uint8_t *"
                    && expr_c_type_with_fields(lhs.trim(), &cast_var_types, &struct_field_types)
                        .is_some_and(|lt| lt.trim() == ct.trim())
                {
                    let nty = ct.trim().to_owned();
                    param_decls[pidx].1 = nty.clone();
                    cast_var_types.insert(pname.clone(), nty.clone());
                    var_c_types.insert(pname.clone(), nty);
                    let lhs_t = lhs.trim().to_owned();
                    for st in &mut hir.statements {
                        if let StatementKind::Instruction { instruction } = &mut st.kind {
                            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                                crate::hir::printer::render_instruction(
                                    &hir.expressions,
                                    instruction,
                                )
                            });
                            if let Some((l, r)) = split_top_level_assign(orig.trim())
                                && l.trim() == lhs_t
                                && r.contains(&pname)
                                && r.contains(&ct)
                            {
                                instruction.format_override = Some(format!("{lhs_t} = {pname};"));
                            }
                        }
                    }
                    s4_changed = true;
                }
            }
        }
        // 4c. Out-param `uint8_t *` local -> `void *` (only `= 0`, `&v` to unproto, `== 0`/`!= 0`,
        // `other_void = v;`, and `(T *)v`).
        let out_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| {
                !param_decls.iter().any(|(p, _)| p == &i.display_name)
                    && i.c_type.trim() == "uint8_t *"
            })
            .map(|i| i.display_name.clone())
            .collect();
        let mut out_promoted: Vec<String> = Vec::new();
        for v in out_cands {
            let lines = s4_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            if lines.is_empty() {
                continue;
            }
            let mut cast_reads = 0usize;
            let mut saw_addr = false;
            let mut ok = true;
            for &li in lines {
                let t = s4_texts[li].trim();
                if t.contains(&format!("*{v}"))
                    || t.contains(&format!("{v}["))
                    || t.contains(&format!("{v}->"))
                    || t.contains(&format!("{v} +"))
                    || t.contains(&format!("{v} -"))
                {
                    ok = false;
                    break;
                }
                if t.contains(&format!("&{v}"))
                    && unprototyped_externs
                        .iter()
                        .any(|fnm| t.contains(&format!("{fnm}(")))
                    && split_top_level_assign(t).is_none_or(|(lhs, _)| lhs.trim() != v)
                {
                    saw_addr = true;
                    continue;
                }
                if let Some((lhs, rhs)) = split_top_level_assign(t) {
                    let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                    if lhs.trim() == v {
                        if matches!(rt, "0" | "NULL") {
                            continue;
                        }
                        ok = false;
                        break;
                    }
                    if rt == v
                        && expr_c_type_with_fields(lhs.trim(), &cast_var_types, &struct_field_types)
                            .is_some_and(|lt| matches!(lt.trim(), "void *" | "const void *"))
                    {
                        continue;
                    }
                    if let Some((ct, inn)) = split_whole_ptr_cast(rt)
                        && strip_outer_parens(inn).trim() == v
                        && !ct.contains("(*)")
                        && !ct.trim_start().starts_with("const ")
                    {
                        cast_reads += 1;
                        continue;
                    }
                    ok = false;
                    break;
                }
                if t.contains(&format!("&{v}"))
                    && unprototyped_externs
                        .iter()
                        .any(|fnm| t.contains(&format!("{fnm}(")))
                {
                    saw_addr = true;
                    continue;
                }
                if t.contains(&format!("{v} == 0"))
                    || t.contains(&format!("{v} != 0"))
                    || t.contains(&format!("{v} == NULL"))
                    || t.contains(&format!("{v} != NULL"))
                {
                    continue;
                }
                if has_word_s4(t, &v) {
                    ok = false;
                    break;
                }
            }
            if ok && saw_addr && cast_reads >= 1 {
                cast_var_types.insert(v.clone(), "void *".to_owned());
                var_c_types.insert(v.clone(), "void *".to_owned());
                for info in &mut raw_local_vars {
                    if info.display_name == v {
                        info.c_type = "void *".to_owned();
                    }
                }
                out_promoted.push(v);
                s4_changed = true;
            }
        }
        if !out_promoted.is_empty() {
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    if let Some((lhs, rhs)) = split_top_level_assign(orig.trim())
                        && let Some((ct, inn)) = split_whole_ptr_cast(
                            strip_outer_parens(rhs.trim_end_matches(';').trim()).trim(),
                        )
                        && !ct.contains("(*)")
                        && !ct.trim_start().starts_with("const ")
                        && out_promoted
                            .iter()
                            .any(|v| v == strip_outer_parens(inn).trim())
                    {
                        let inner_v = strip_outer_parens(inn).trim();
                        instruction.format_override = Some(format!("{} = {inner_v};", lhs.trim()));
                    }
                }
            }
        }
        // 4d. `uint8_t *` -> `const void *` return type when every non-null return is the same
        // local carrier assigned only `(uint8_t *)const_ptr` / null, OR `void *` when every
        // non-null return is a non-const non-function pointer (cast to `uint8_t *` or bare),
        // and there is no recursive self-call.
        if known_signature.is_none()
            && ret_c_type.trim() == "uint8_t *"
            && !s4_texts.iter().any(|t| {
                !self_fn_ident_pre.is_empty() && t.contains(&format!("{self_fn_ident_pre}("))
            })
        {
            let mut non_u8_ptr_ret = 0usize;
            let mut ok_ret = true;
            let mut carrier_ret: Option<String> = None;
            let mut ok_carrier = true;
            for t in &s4_texts {
                let tn = t
                    .split("/*")
                    .next()
                    .unwrap_or(t)
                    .split("//")
                    .next()
                    .unwrap_or(t)
                    .trim();
                let Some(re) = tn
                    .strip_prefix("return ")
                    .map(|s| s.trim_end_matches(';').trim())
                else {
                    continue;
                };
                let rt = strip_outer_parens(re).trim();
                if matches!(rt, "0" | "NULL") {
                    continue;
                }
                if ok_carrier
                    && raw_local_vars.iter().any(|i| {
                        i.display_name == rt && matches!(i.c_type.trim(), "void *" | "uint8_t *")
                    })
                    && !param_decls.iter().any(|(p, _)| p == rt)
                {
                    match &carrier_ret {
                        None => carrier_ret = Some(rt.to_owned()),
                        Some(prev) if prev == rt => {}
                        _ => ok_carrier = false,
                    }
                } else {
                    ok_carrier = false;
                }
                let inner_ret_expr = if let Some((ct, inn)) = split_whole_ptr_cast(rt)
                    && ct.trim() == "uint8_t *"
                {
                    Some(strip_outer_parens(inn).trim())
                } else if !rt.contains('(') {
                    Some(rt)
                } else {
                    None
                };
                if let Some(inner) = inner_ret_expr
                    && let Some(ity) =
                        expr_c_type_with_fields(inner, &cast_var_types, &struct_field_types)
                    && is_pointer_c_type(&ity)
                    && !ity.contains("(*)")
                    && !ity.trim_start().starts_with("const ")
                {
                    if ity.trim() != "uint8_t *" {
                        non_u8_ptr_ret += 1;
                    }
                    continue;
                }
                ok_ret = false;
            }
            let mut fired_const_carrier = false;
            if ok_carrier && let Some(ret_v) = carrier_ret {
                let mut const_assigns = 0usize;
                let mut ok_v = true;
                for &li in s4_idx.get(ret_v.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                    let raw_t = s4_texts[li].trim();
                    let t = raw_t
                        .split("/*")
                        .next()
                        .unwrap_or(raw_t)
                        .split("//")
                        .next()
                        .unwrap_or(raw_t)
                        .trim();
                    if raw_t.contains(&format!("*{ret_v}"))
                        || raw_t.contains(&format!("{ret_v}["))
                        || raw_t.contains(&format!("{ret_v}->"))
                        || raw_t.contains(&format!("{ret_v} +"))
                        || raw_t.contains(&format!("{ret_v} -"))
                        || (raw_t.contains("free(") && has_word_s4(raw_t, &ret_v))
                    {
                        ok_v = false;
                        break;
                    }
                    if t.starts_with("return ") {
                        let re = t
                            .strip_prefix("return ")
                            .unwrap_or("")
                            .trim_end_matches(';')
                            .trim();
                        if strip_outer_parens(re).trim() == ret_v {
                            continue;
                        }
                        ok_v = false;
                        break;
                    }
                    let clean_stmt = raw_t.split("//").next().unwrap_or(raw_t).trim();
                    if let Some((lhs, rhs)) = split_top_level_assign(clean_stmt)
                        && lhs.trim() == ret_v
                    {
                        let r_clean = rhs
                            .split("/*")
                            .next()
                            .unwrap_or(rhs)
                            .split("//")
                            .next()
                            .unwrap_or(rhs)
                            .trim()
                            .trim_end_matches(';')
                            .trim();
                        let rt = strip_outer_parens(r_clean).trim();
                        if matches!(rt, "0" | "NULL") {
                            continue;
                        }
                        if let Some((ct, inn)) = split_whole_ptr_cast(rt)
                            && ct.trim() == "uint8_t *"
                        {
                            let inner = strip_outer_parens(inn).trim();
                            if let Some(ity) =
                                expr_c_type_with_fields(inner, &cast_var_types, &struct_field_types)
                                && is_pointer_c_type(&ity)
                                && !ity.contains("(*)")
                                && ity.trim_start().starts_with("const ")
                            {
                                const_assigns += 1;
                                continue;
                            }
                        }
                        ok_v = false;
                        break;
                    }
                    ok_v = false;
                    break;
                }
                if ok_v && const_assigns >= 1 {
                    ret_c_type = "const void *".to_owned();
                    cast_var_types.insert(ret_v.clone(), "const void *".to_owned());
                    var_c_types.insert(ret_v.clone(), "const void *".to_owned());
                    for info in &mut raw_local_vars {
                        if info.display_name == ret_v {
                            info.c_type = "const void *".to_owned();
                        }
                    }
                    let pat = format!("{ret_v} = (uint8_t *)");
                    let repl = format!("{ret_v} = ");
                    for st in &mut hir.statements {
                        if let StatementKind::Instruction { instruction } = &mut st.kind {
                            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                                crate::hir::printer::render_instruction(
                                    &hir.expressions,
                                    instruction,
                                )
                            });
                            if orig.contains(&pat)
                                && split_top_level_assign(orig.trim())
                                    .is_some_and(|(lhs, _)| lhs.trim() == ret_v)
                            {
                                instruction.format_override = Some(orig.replace(&pat, &repl));
                            }
                        }
                    }
                    s4_changed = true;
                    fired_const_carrier = true;
                }
            }
            if !fired_const_carrier && ok_ret && non_u8_ptr_ret >= 1 {
                ret_c_type = "void *".to_owned();
                s4_changed = true;
            }
        }
        if s4_changed {
            rewrite_struct_field_addr_casts(
                &mut hir,
                &cast_var_types,
                &struct_fields_post,
                &union_fields_post,
                &struct_field_types,
                &packed_struct_fields_post,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
            );
            crate::hir::cleanup::simplify_redundant_casts(
                &mut hir,
                &cast_var_types,
                &struct_field_types,
                &ret_c_type,
                &void_ptr_externs,
                &int_returning_externs,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
                analysis.layout.endian == zeus_core::arch::Endian::Little,
            );
        }
    }
    // Promote local `uint64_t *` / `int64_t *` holders that only take the address of
    // `uint8_t *` / `void *` objects (e.g. `v = (uint64_t *)&arg0->field_10; ... *(uint8_t **)v`)
    // to `uint8_t **` / `void **` so both redundant casts disappear.
    {
        let pp_texts = collect_hir_stmt_texts(&hir);
        let pp_idx = build_ident_line_index(&pp_texts);
        let param_set: BTreeSet<&str> = param_decls.iter().map(|(n, _)| n.as_str()).collect();
        let pp_cands: Vec<String> = cast_var_types
            .iter()
            .filter(|(n, t)| {
                matches!(t.trim(), "uint64_t *" | "int64_t *")
                    && !param_set.contains(n.as_str())
                    && !stack_buffer_names.contains(n.as_str())
            })
            .map(|(n, _)| n.clone())
            .collect();
        for v in pp_cands {
            let Some(lines) = pp_idx.get(v.as_str()) else {
                continue;
            };
            let mut target_ptr_ty: Option<&'static str> = None;
            let mut cast_assigns = 0usize;
            let mut safe = true;
            for &li in lines {
                let t = pp_texts[li].trim();
                if t.contains(&format!("&{v}")) {
                    safe = false;
                    break;
                }
                if let Some((lhs, rhs_raw)) = split_top_level_assign(t)
                    && lhs.trim() == v
                {
                    let rhs = rhs_raw.trim().trim_end_matches(';').trim();
                    if rhs == "0" || rhs == "NULL" {
                        continue;
                    }
                    let inner_addr = rhs
                        .strip_prefix("(uint64_t *)&")
                        .or_else(|| rhs.strip_prefix("(int64_t *)&"))
                        .or_else(|| rhs.strip_prefix("(uint64_t *) &"))
                        .or_else(|| rhs.strip_prefix("(int64_t *) &"))
                        .map(str::trim);
                    if let Some(inner) = inner_addr
                        && let Some(ity) =
                            expr_c_type_with_fields(inner, &cast_var_types, &struct_field_types)
                        && let Some(norm) = match ity.trim() {
                            "uint8_t *" => Some("uint8_t *"),
                            "void *" => Some("void *"),
                            _ => None,
                        }
                    {
                        if target_ptr_ty.is_some_and(|prev| prev != norm) {
                            safe = false;
                            break;
                        }
                        target_ptr_ty = Some(norm);
                        cast_assigns += 1;
                        continue;
                    }
                    safe = false;
                    break;
                }
                // Non-assignment line: require every occurrence of `v` to be `*(uint8_t **)v`,
                // `*(void **)v`, or bare `*v` in a safe pointer context.
                let mut rest_idx = 0usize;
                let vb = v.as_bytes();
                let tb = t.as_bytes();
                while let Some(rel) = t[rest_idx..].find(&v) {
                    let pos = rest_idx + rel;
                    let end = pos + vb.len();
                    rest_idx = end;
                    let prev_ok =
                        pos == 0 || !(tb[pos - 1].is_ascii_alphanumeric() || tb[pos - 1] == b'_');
                    let next_ok =
                        end == tb.len() || !(tb[end].is_ascii_alphanumeric() || tb[end] == b'_');
                    if !prev_ok || !next_ok {
                        continue;
                    }
                    let before = t[..pos].trim_end();
                    let after = t[end..].trim_start();
                    let is_typed_deref =
                        before.ends_with("*(uint8_t **)") || before.ends_with("*(void **)");
                    let is_plain_deref = before.ends_with('*')
                        && !before.ends_with("*/")
                        && !before.ends_with("->")
                        && after.starts_with([')', ',', ';', '=']);
                    if is_typed_deref {
                        continue;
                    }
                    if is_plain_deref {
                        // Only safe for equality checks or call args, not integer math.
                        if after.starts_with("==") || after.starts_with("!=") {
                            continue;
                        }
                        if after.starts_with([')', ',']) {
                            continue;
                        }
                    }
                    safe = false;
                    break;
                }
                if !safe {
                    break;
                }
            }
            if !safe || cast_assigns == 0 {
                continue;
            }
            let Some(pty) = target_ptr_ty else {
                continue;
            };
            let new_ty = format!("{pty}*");
            cast_var_types.insert(v.clone(), new_ty.clone());
            var_c_types.insert(v.clone(), new_ty.clone());
            if let Some(info) = raw_local_vars.iter_mut().find(|i| i.display_name == v) {
                info.c_type = new_ty;
            }
            let typed_deref_pat = if pty == "void *" {
                format!("*(void **){v}")
            } else {
                format!("*(uint8_t **){v}")
            };
            let repl_deref = format!("*{v}");
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    if !orig.contains(&v) {
                        continue;
                    }
                    let mut next = orig.clone();
                    if let Some((lhs, _)) = split_top_level_assign(next.trim())
                        && lhs.trim() == v
                    {
                        for pat in [
                            "(uint64_t *)&",
                            "(int64_t *)&",
                            "(uint64_t *) &",
                            "(int64_t *) &",
                        ] {
                            if let Some(pos) = next.find(pat) {
                                next.replace_range(pos..pos + pat.len(), "&");
                                break;
                            }
                        }
                    }
                    if next.contains(&typed_deref_pat) {
                        next = next.replace(&typed_deref_pat, &repl_deref);
                    }
                    if next != orig {
                        instruction.format_override = Some(next);
                    }
                }
            }
        }
    }
    fold_vtable_slot_loads(
        &mut hir,
        &cast_var_types,
        &struct_field_types,
        (analysis.layout.bits / 8) as u16,
    );
    if known_signature.is_none()
        && (analysis.layout.bits / 8) == 8
        && narrow_32bit_only_params_post_hir(
            &mut hir,
            &mut param_decls,
            &mut cast_var_types,
            &mut var_c_types,
            &struct_field_types,
            &ret_c_type,
            &self_fn_ident_pre,
            &unprototyped_externs,
        )
    {
        retype_locals_post_hir(
            &mut hir,
            &param_decls,
            &mut raw_local_vars,
            &mut cast_var_types,
            &mut var_c_types,
            &mut struct_field_types,
            &ret_c_type,
            &void_ptr_externs,
            &int_returning_externs,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
            analysis.layout.endian == zeus_core::arch::Endian::Little,
        );
        crate::hir::cleanup::simplify_redundant_casts(
            &mut hir,
            &cast_var_types,
            &struct_field_types,
            &ret_c_type,
            &void_ptr_externs,
            &int_returning_externs,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
            analysis.layout.endian == zeus_core::arch::Endian::Little,
        );
    }
    if prune_int_assigned_void_ptr_externs(
        &mut hir,
        &mut void_ptr_externs,
        &mut int_returning_externs,
        &cast_var_types,
        &struct_field_types,
        &ret_c_type,
    ) {
        crate::hir::cleanup::simplify_redundant_casts(
            &mut hir,
            &cast_var_types,
            &struct_field_types,
            &ret_c_type,
            &void_ptr_externs,
            &int_returning_externs,
            &unprototyped_externs,
            (analysis.layout.bits / 8) as u16,
            analysis.layout.endian == zeus_core::arch::Endian::Little,
        );
    }
    fold_rodata_byte_array_indexing(&mut hir, &cast_var_types, &struct_field_types);
    if options.interproc != InterprocBudget::Sweep {
        prov_input.dce_elided_addrs.extend(compacted_addrs);
        prov_input.dce_elided_addrs.extend(extra_compacted_addrs);
    }
    let _t_render = StageTimer::enter(hir.address, "hir_render_and_locals");
    let _rust_slices = crate::idioms::fold_rust_slice_pairs_hir(&mut hir, analysis);
    let (_rust_panics, needs_rust_panic_macros) =
        crate::idioms::fold_rust_panicking_calls_hir(&mut hir, &mut prov_input.boilerplate_addrs);
    let (mut used_idents, has_value_return, reachable_exprs) =
        hir.collect_used_idents_value_return_and_exprs();

    let mut active_locals = Vec::new();
    let mut declarations = Vec::new();
    let mut rodata_decls = Vec::new();
    let mut seen_decl = BTreeSet::new();
    let func_start_addr = function.start;
    let mut max_arg: Option<usize> = None;
    for ident in &used_idents {
        if let Some(rest) = ident.strip_prefix("arg")
            && let Ok(idx) = rest.parse::<usize>()
            && idx < 16
        {
            max_arg = Some(max_arg.map_or(idx, |cur| cur.max(idx)));
        }
    }
    if let Some(max_n) = max_arg
        && !(analysis.layout.is_uefi() && analysis.layout.entry == Some(function.start))
    {
        for idx in 0..=max_n {
            let name = format!("arg{idx}");
            let already_declared = param_decls.iter().any(|(p, _)| p == &name);
            if !already_declared && (used_idents.contains(&name) || idx >= param_decls.len()) {
                param_decls.push((name, "uint64_t".into()));
            }
        }
    }
    if ret_c_type == "void" && known_signature.is_none() && has_value_return {
        ret_c_type = "uint64_t".into();
        for stmt in &mut hir.statements {
            if let StatementKind::Instruction { instruction } = &mut stmt.kind
                && instruction.op == Op::Return
            {
                let rendered = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                });
                if let Some(new_stmt) = reconcile_stmt_override(
                    &rendered,
                    Op::Return,
                    &var_c_types,
                    &struct_field_types,
                    &ret_c_type,
                    &BTreeSet::new(),
                ) && new_stmt != rendered
                {
                    instruction.format_override = Some(new_stmt);
                }
            }
        }
    }
    let mut rodata_map: BTreeMap<u64, String> = BTreeMap::new();
    for ident in &used_idents {
        if let Some(hex) = ident.strip_prefix("g_")
            && !hex.is_empty()
            && let Ok(addr) = u64::from_str_radix(hex, 16)
        {
            rodata_map.entry(addr).or_insert_with(|| ident.clone());
        }
    }
    let rodata_addrs: BTreeSet<u64> = rodata_map.keys().copied().collect();
    let mut defined_global_idents: BTreeSet<String> = BTreeSet::new();
    for (&addr, (gname, type_name)) in &global_struct_defs {
        if used_idents.contains(gname.as_str()) {
            defined_global_idents.insert(gname.clone());
            let decl_line = format!("static struct {type_name} {gname}; /* global @ 0x{addr:X} */");
            rodata_decls.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(decl_line),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
        }
    }
    for gname in global_fn_ptrs.values() {
        if used_idents.contains(gname.as_str()) {
            defined_global_idents.insert(gname.clone());
        }
    }
    let mut writable_globals: Vec<(u64, String)> = Vec::new();
    for (addr, gname) in rodata_map {
        if global_struct_defs.contains_key(&addr)
            || global_fn_ptrs.contains_key(&addr)
            || library.data_object_types.contains_key(&addr)
            || uefi_ctx.globals.contains_key(&addr)
            || used_uefi.guids.contains_key(&addr)
            || seen_decl.contains(&gname)
        {
            continue;
        }
        defined_global_idents.insert(gname.clone());
        if let Some(bytes) = read_rodata_table(analysis, addr, &rodata_addrs)
            && !bytes.is_empty()
        {
            let decl_line = if options.inline_rodata_arrays {
                match typed_rodata_globals.get(&addr).map(|(t, _)| t.as_str()) {
                    Some("uint32_t") if bytes.len() >= 4 => {
                        let vals: Vec<String> = bytes
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|c| {
                                let v = match analysis.layout.endian {
                                    zeus_core::arch::Endian::Big => u32::from_be_bytes(*c),
                                    zeus_core::arch::Endian::Little => u32::from_le_bytes(*c),
                                };
                                format!("0x{v:X}u")
                            })
                            .collect();
                        format!(
                            "static const uint32_t {gname}[{}] = {{ {} }};",
                            vals.len(),
                            vals.join(", ")
                        )
                    }
                    Some("uint16_t") if bytes.len() >= 2 => {
                        let vals: Vec<String> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| {
                                let v = match analysis.layout.endian {
                                    zeus_core::arch::Endian::Big => u16::from_be_bytes(*c),
                                    zeus_core::arch::Endian::Little => u16::from_le_bytes(*c),
                                };
                                format!("0x{v:X}u")
                            })
                            .collect();
                        format!(
                            "static const uint16_t {gname}[{}] = {{ {} }};",
                            vals.len(),
                            vals.join(", ")
                        )
                    }
                    Some("uint64_t") if bytes.len() >= 8 => {
                        let vals: Vec<String> = bytes
                            .as_chunks::<8>()
                            .0
                            .iter()
                            .map(|c| {
                                let v = match analysis.layout.endian {
                                    zeus_core::arch::Endian::Big => u64::from_be_bytes(*c),
                                    zeus_core::arch::Endian::Little => u64::from_le_bytes(*c),
                                };
                                format!("0x{v:X}ULL")
                            })
                            .collect();
                        format!(
                            "static const uint64_t {gname}[{}] = {{ {} }};",
                            vals.len(),
                            vals.join(", ")
                        )
                    }
                    _ => {
                        let elems = bytes
                            .iter()
                            .map(|b| format!("0x{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!(
                            "static const uint8_t {gname}[{}] = {{ {elems} }};",
                            bytes.len()
                        )
                    }
                }
            } else {
                let preview = format_rodata_preview(&bytes);
                if let Some((elem_ty, count)) = typed_rodata_globals.get(&addr) {
                    format!(
                        "#define {gname} (*(const {elem_ty} (*)[{count}])0x{addr:X}ULL) /* rodata @ 0x{addr:X} ({} bytes): {preview} */",
                        bytes.len()
                    )
                } else {
                    format!(
                        "#define {gname} (*(const uint8_t (*)[{}])0x{addr:X}ULL) /* rodata @ 0x{addr:X} ({} bytes): {preview} */",
                        bytes.len(),
                        bytes.len()
                    )
                }
            };
            rodata_decls.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(decl_line),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
        } else {
            writable_globals.push((addr, gname));
        }
    }
    {
        let mut byte_writable_globals: Vec<String> = Vec::new();
        for (addr, g) in writable_globals {
            if let Some(got_sym) = analysis.layout.elf_got_imports.get(&addr) {
                let demangled = zeus_formats::demangle::demangle(got_sym);
                let note = match demangled {
                    Some(ref d) if d != got_sym => format!("/* GOT -> {d} ({got_sym}) */"),
                    _ => format!("/* GOT -> {got_sym} */"),
                };
                let elem_ty = typed_writable_globals
                    .get(&addr)
                    .map_or("uintptr_t", |(t, _)| t.as_str());
                let decl_line = format!("extern {elem_ty} {g}[1]; {note}");
                rodata_decls.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: func_start_addr,
                    indent: 1,
                    kind: StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: Op::Nop,
                            note: None,
                            result: None,
                            operands: Vec::new(),
                            format_override: Some(decl_line),
                            needs_review: false,
                            line_kind: LineKind::Statement,
                        },
                    },
                });
            } else if let Some(&rel_tgt) = analysis.layout.elf_relative_targets.get(&addr) {
                let sym = analysis
                    .display_name(rel_tgt)
                    .map(|n| format!("/* reloc -> {n} (0x{rel_tgt:X}) */"))
                    .unwrap_or_else(|| format!("/* reloc -> 0x{rel_tgt:X} */"));
                let elem_ty = typed_writable_globals
                    .get(&addr)
                    .map_or("uintptr_t", |(t, _)| t.as_str());
                let decl_line = format!("extern {elem_ty} {g}[1]; {sym}");
                rodata_decls.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: func_start_addr,
                    indent: 1,
                    kind: StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: Op::Nop,
                            note: None,
                            result: None,
                            operands: Vec::new(),
                            format_override: Some(decl_line),
                            needs_review: false,
                            line_kind: LineKind::Statement,
                        },
                    },
                });
            } else if let Some((elem_ty, count)) = typed_writable_globals.get(&addr) {
                let decl_line = format!("static {elem_ty} {g}[{count}];");
                rodata_decls.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: func_start_addr,
                    indent: 1,
                    kind: StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: Op::Nop,
                            note: None,
                            result: None,
                            operands: Vec::new(),
                            format_override: Some(decl_line),
                            needs_review: false,
                            line_kind: LineKind::Statement,
                        },
                    },
                });
            } else {
                byte_writable_globals.push(g);
            }
        }
        let mut cur_items: Vec<String> = Vec::new();
        let mut cur_len = "static uint8_t ;".len();
        let mut flush_globals = |cur_items: &mut Vec<String>, cur_len: &mut usize| {
            if cur_items.is_empty() {
                return;
            }
            let decl_line = format!("static uint8_t {};", cur_items.join(", "));
            rodata_decls.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(decl_line),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
            cur_items.clear();
            *cur_len = "static uint8_t ;".len();
        };
        for g in byte_writable_globals {
            let item = format!("{g}[64]");
            let add_len = item.len() + if cur_items.is_empty() { 0 } else { 2 };
            if !cur_items.is_empty() && cur_len + add_len > 160 {
                flush_globals(&mut cur_items, &mut cur_len);
            }
            cur_len += item.len() + if cur_items.is_empty() { 0 } else { 2 };
            cur_items.push(item);
        }
        flush_globals(&mut cur_items, &mut cur_len);
    }
    // Demote synthesized stack frame union/struct locals that have zero remaining `.field` / `->field`
    // member accesses (e.g., Rust frames collapsed into `memcpy` + `&local` byte buffers).
    if !stack_struct_locals.is_empty() {
        let mut rendered_hir_chunks: Vec<String> =
            Vec::with_capacity(hir.statements.len() + hir.expressions.len() + 8);
        for eid in 0..hir.expressions.len() {
            rendered_hir_chunks.push(render_expr(&hir.expressions, eid));
        }
        for st in &hir.statements {
            if let StatementKind::Instruction { instruction } = &st.kind {
                rendered_hir_chunks.push(crate::hir::printer::render_instruction(
                    &hir.expressions,
                    instruction,
                ));
            }
        }
        let has_member_access = |ident: &str| -> bool {
            rendered_hir_chunks.iter().any(|chunk| {
                let bytes = chunk.as_bytes();
                let mut pos = 0usize;
                while let Some(rel) = chunk[pos..].find(ident) {
                    let start = pos + rel;
                    let end = start + ident.len();
                    let left_ok = start == 0
                        || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
                    if left_ok {
                        let rest = chunk[end..].trim_start();
                        if rest.starts_with('.') || rest.starts_with("->") {
                            return true;
                        }
                        if rest.starts_with(')')
                            && chunk[..start].trim_end().ends_with("(&")
                            && rest[1..].trim_start().starts_with("->")
                        {
                            return true;
                        }
                    }
                    pos = start + ident.len().max(1);
                }
                false
            })
        };
        let to_demote: Vec<(String, String)> = stack_struct_locals
            .iter()
            .filter(|(base_disp, struct_ty)| {
                struct_ty.starts_with("struct auto_s_")
                    && used_idents.contains(base_disp.as_str())
                    && !has_member_access(base_disp)
                    && !param_decls
                        .iter()
                        .any(|(_, pty)| pty.contains(struct_ty.as_str()))
                    && !rendered_hir_chunks
                        .iter()
                        .any(|chunk| chunk.contains(struct_ty.as_str()))
                    && !raw_local_vars.iter().any(|info| {
                        info.c_type.trim().starts_with(struct_ty.as_str())
                            && info.display_name != **base_disp
                            && used_idents.contains(info.display_name.as_str())
                    })
            })
            .map(|(b, s)| (b.clone(), s.clone()))
            .collect();
        for (base_disp, struct_ty) in to_demote {
            let arr_bytes = stack_struct_sizes
                .get(&struct_ty)
                .copied()
                .unwrap_or(16)
                .max(8);
            let arr_ty = format!("uint8_t[{arr_bytes}]");
            stack_struct_locals.insert(base_disp.clone(), arr_ty.clone());
            var_c_types.insert(base_disp.clone(), arr_ty.clone());
            let needle = format!("*(uint64_t *)&{base_disp}");
            for expr in &mut hir.expressions {
                if let Some(ov) = &mut expr.format_override
                    && ov.contains(&needle)
                {
                    *ov = ov.replace(&needle, &base_disp);
                }
            }
            for stmt in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut stmt.kind
                    && let Some(ov) = &mut instruction.format_override
                    && ov.contains(&needle)
                {
                    *ov = ov.replace(&needle, &base_disp);
                }
            }
            for info in &mut raw_local_vars {
                if info.display_name == base_disp {
                    info.c_type = arr_ty.clone();
                }
            }
        }
    }
    for info in raw_local_vars {
        let appeared = used_idents.contains(info.display_name.as_str());
        let is_param = param_decls.iter().any(|(p, _)| p == &info.display_name);
        if appeared && !is_param {
            if let Some(off) = parse_stack_slot_offset(
                info.key
                    .split_once("_w")
                    .map_or(info.key.as_str(), |(b, _)| b),
            ) {
                hir.stack_var_offsets
                    .entry(format!("&{}", info.display_name))
                    .or_insert(off);
            }
            if seen_decl.insert(info.display_name.clone()) {
                declarations.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: func_start_addr,
                    indent: 1,
                    kind: StatementKind::Declaration {
                        name: info.display_name.clone(),
                        c_type: if info.c_type.contains('[') {
                            info.c_type.clone()
                        } else if matches!(info.c_type.trim(), "void *" | "const void *") {
                            match var_c_types.get(&info.display_name).map(|t| t.trim()) {
                                Some("void *" | "const void *") | None => info.c_type.clone(),
                                Some(other) => normalize_c_type(other),
                            }
                        } else {
                            normalize_c_type(&info.c_type)
                        },
                    },
                });
            }
            active_locals.push(info);
        }
    }
    for (base_disp, struct_ty) in &stack_struct_locals {
        let is_param = param_decls.iter().any(|(p, _)| p == base_disp);
        if !is_param
            && used_idents.contains(base_disp.as_str())
            && seen_decl.insert(base_disp.clone())
        {
            if let Some(off) = parse_stack_slot_offset(base_disp) {
                hir.stack_var_offsets
                    .entry(format!("&{base_disp}"))
                    .or_insert(off);
            }
            declarations.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Declaration {
                    name: base_disp.clone(),
                    c_type: struct_ty.clone(),
                },
            });
        }
    }
    let is_dynamic_helper_op = |op: Op| {
        matches!(
            op,
            Op::Opaque
                | Op::Vector(_)
                | Op::FCmp
                | Op::Arm64Flags(_)
                | Op::Arm64Condition(_)
                | Op::X86Flags(_)
                | Op::X86Condition(_)
                | Op::X86String { .. }
                | Op::X86Divide { .. }
                | Op::UMulH
                | Op::SMulH
        )
    };
    let mut collect_helper_words = |text: &str| {
        for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if matches!(
                w,
                "opaque"
                    | "isunordered"
                    | "bit_cast"
                    | "sqrt"
                    | "sqrtf"
                    | "fma"
                    | "fmaf"
                    | "float_from_bits"
                    | "double_from_bits"
                    | "float_to_bits"
                    | "double_to_bits"
            ) || w.starts_with("vector_")
                || w.starts_with("_mm_")
                || w.starts_with("arm64_")
                || w.starts_with("arm_")
                || w.starts_with("x86_")
                || w.starts_with("intrinsic_")
            {
                used_idents.insert(w.to_owned());
            }
        }
    };
    for (eid, expr) in hir.expressions.iter().enumerate() {
        if let ExpressionKind::Operation { op, .. } = &expr.kind
            && is_dynamic_helper_op(*op)
        {
            if *op == Op::Opaque {
                collect_helper_words("opaque");
            } else {
                collect_helper_words(&render_expr(&hir.expressions, eid));
            }
        }
    }
    for stmt in &hir.statements {
        if let StatementKind::Instruction { instruction } = &stmt.kind
            && is_dynamic_helper_op(instruction.op)
        {
            if instruction.op == Op::Opaque {
                collect_helper_words("opaque");
            } else {
                collect_helper_words(&crate::hir::printer::render_instruction(
                    &hir.expressions,
                    instruction,
                ));
            }
        }
    }
    let resolved_fn_name = if analysis.layout.is_uefi()
        && analysis.layout.entry == Some(function.start)
        && function.name == "entry"
    {
        "_ModuleEntryPoint"
    } else if function.name.starts_with("sub_") {
        analysis
            .display_name(function.start)
            .unwrap_or(function.name.as_str())
    } else {
        function.name.as_str()
    };
    let self_fn_ident = identifier(resolved_fn_name);
    let mut all_called_externs = called_externs;
    for (eid, expr) in hir.expressions.iter().enumerate() {
        if !reachable_exprs.get(eid).copied().unwrap_or(false) {
            continue;
        }
        if let ExpressionKind::Call { target, .. } = &expr.kind {
            let clean = crate::identifier(target.trim_matches('"'));
            if !clean.is_empty()
                && !matches!(
                    clean.as_str(),
                    "rust_panic"
                        | "rust_panic_bounds_check"
                        | "rust_panic_slice_index"
                        | "rust_panic_unwrap"
                        | "rust_panic_expect"
                )
            {
                all_called_externs
                    .entry(clean)
                    .or_insert_with(|| "uintptr_t".to_owned());
            }
        }
    }
    for ident in &used_idents {
        if ident == "__debugbreak" {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "void".to_owned());
        } else if matches!(
            ident.as_str(),
            "__inbyte"
                | "__inword"
                | "__indword"
                | "__outbyte"
                | "__outword"
                | "__outdword"
                | "__rdtsc"
                | "unlifted"
                | "rv_csrrw"
                | "rv_csrrs"
                | "rv_csrrc"
                | "rv_csrrwi"
                | "rv_csrrsi"
                | "rv_csrrci"
                | "rv_ecall"
                | "rv_ebreak"
                | "rv_mulhsu"
                | "rv_fcvt_s_d"
                | "rv_fcvt_d_s"
        ) || ident.starts_with("__xtensa_")
        {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "uintptr_t".to_owned());
        } else if ident.starts_with("wasm_") {
            let ret_ty = if matches!(
                ident.as_str(),
                "wasm_global_set"
                    | "wasm_memory_init"
                    | "wasm_data_drop"
                    | "wasm_elem_drop"
                    | "wasm_table_set"
                    | "wasm_table_copy"
                    | "wasm_table_fill"
                    | "wasm_table_init"
                    | "wasm_throw"
                    | "wasm_throw_ref"
            ) {
                "void"
            } else if ident.starts_with("wasm_f32_")
                && !matches!(
                    ident.as_str(),
                    "wasm_f32_eq"
                        | "wasm_f32_ne"
                        | "wasm_f32_lt"
                        | "wasm_f32_gt"
                        | "wasm_f32_le"
                        | "wasm_f32_ge"
                )
            {
                "float"
            } else if ident.starts_with("wasm_f64_")
                && !matches!(
                    ident.as_str(),
                    "wasm_f64_eq"
                        | "wasm_f64_ne"
                        | "wasm_f64_lt"
                        | "wasm_f64_gt"
                        | "wasm_f64_le"
                        | "wasm_f64_ge"
                )
            {
                "double"
            } else if matches!(
                ident.as_str(),
                "wasm_i64_trunc_sat_f32_s" | "wasm_i64_trunc_sat_f64_s"
            ) {
                "int64_t"
            } else if ident.starts_with("wasm_i64_") {
                "uint64_t"
            } else if matches!(
                ident.as_str(),
                "wasm_i32_trunc_sat_f32_s" | "wasm_i32_trunc_sat_f64_s"
            ) {
                "int32_t"
            } else if ident.starts_with("wasm_i32_") {
                "uint32_t"
            } else {
                "uintptr_t"
            };
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| ret_ty.to_owned());
        } else if zir.architecture == zeus_core::arch::Architecture::Wasm
            && (ident.starts_with("v128_")
                || ident.starts_with("i8x16_")
                || ident.starts_with("i16x8_")
                || ident.starts_with("i32x4_")
                || ident.starts_with("i64x2_")
                || ident.starts_with("f32x4_")
                || ident.starts_with("f64x2_")
                || matches!(ident.as_str(), "mem_load" | "mem_store"))
        {
            let ret_ty = if ident == "mem_store" || ident.ends_with("_store") {
                "void"
            } else if ident.ends_with("_all_true")
                || ident == "v128_any_true"
                || ident.ends_with("_bitmask")
                || ident == "mem_load"
                || ident.contains("_extract_lane")
            {
                "uintptr_t"
            } else {
                "unsigned __int128"
            };
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| ret_ty.to_owned());
        } else if ident == "opaque"
            || ident == "block_invoke"
            || (ident != &self_fn_ident
                && !seen_decl.contains(ident)
                && !param_decls.iter().any(|(p, _)| p == ident)
                && ident
                    .strip_prefix("sub_")
                    .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())))
        {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "uintptr_t".to_owned());
        } else if ident.starts_with("_mm_") {
            all_called_externs.entry(ident.clone()).or_insert_with(|| {
                if ident == "_mm_movemask_epi8" {
                    "int".to_owned()
                } else {
                    "unsigned __int128".to_owned()
                }
            });
        } else if ident.starts_with("vector_")
            || ident.starts_with("arm64_")
            || ident.starts_with("arm_")
            || ident.starts_with("thumb_")
            || ident.starts_with("mips_")
            || ident.starts_with("riscv_")
            || ident.starts_with("xtensa_")
            || ident.starts_with("__xtensa_")
            || ident.starts_with("tricore_")
            || ident.starts_with("ppc_")
            || ident.starts_with("rh850_")
            || ident.starts_with("x86_")
            || ident.starts_with("intrinsic_")
            || ident == "unlifted"
            || matches!(
                ident.as_str(),
                "bit_cast"
                    | "rol64"
                    | "ror64"
                    | "rol32"
                    | "ror32"
                    | "bswap32"
                    | "bswap64"
                    | "popcount"
                    | "ctz"
                    | "clz"
            )
        {
            all_called_externs.entry(ident.clone()).or_insert_with(|| {
                if ident.contains("splat")
                    || ident.contains("vec")
                    || ident.contains("_f32")
                    || ident.contains("_f64")
                    || ident.starts_with("vector_")
                        && !ident.contains("get_")
                        && !ident.contains("lane")
                {
                    "unsigned __int128".to_owned()
                } else {
                    "uintptr_t".to_owned()
                }
            });
        } else if matches!(ident.as_str(), "float_from_bits" | "sqrtf" | "fmaf") {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "float".to_owned());
        } else if matches!(ident.as_str(), "double_from_bits" | "sqrt" | "fma") {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "double".to_owned());
        } else if ident == "float_to_bits" {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "uint32_t".to_owned());
        } else if ident == "double_to_bits" {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "uint64_t".to_owned());
        } else if ident == "isunordered" {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "int".to_owned());
        } else if matches!(
            ident.as_str(),
            "memcpy" | "memset" | "memmove" | "memcmp" | "strlen" | "abort"
        ) && ident != &self_fn_ident
            && !seen_decl.contains(ident)
            && !param_decls.iter().any(|(p, _)| p == ident)
            && !defined_global_idents.contains(ident)
        {
            all_called_externs
                .entry(ident.clone())
                .or_insert_with(|| "void *".to_owned());
        }
    }
    let mut ext_uintptr: Vec<String> = Vec::new();
    let mut ext_void_ptr: Vec<String> = Vec::new();
    let mut ext_void: Vec<String> = Vec::new();
    let mut ext_int: Vec<String> = Vec::new();
    let mut ext_float: Vec<String> = Vec::new();
    let mut ext_double: Vec<String> = Vec::new();
    let mut ext_u128: Vec<String> = Vec::new();
    let mut std_libc_externs: Vec<&'static str> = Vec::new();
    let mut inline_vector_macros: Vec<String> = Vec::new();
    let mut weak_wrapper_macros: Vec<String> = Vec::new();
    let mut declared_externs: BTreeSet<String> = BTreeSet::new();
    if zir.architecture == zeus_core::arch::Architecture::Wasm
        && (used_idents.contains("wasm_global_get") || used_idents.contains("wasm_global_set"))
    {
        let wasm = analysis.layout.wasm.as_deref();
        let cap = wasm.map_or(64usize, |w| w.globals.len().next_power_of_two().max(64));
        let mask = cap - 1;
        let inits: Vec<String> = wasm
            .map(|w| {
                w.globals
                    .iter()
                    .enumerate()
                    .filter(|(_, g)| g.init_value != 0)
                    .map(|(i, g)| format!("[{i}] = 0x{:X}ULL", g.init_value))
                    .collect()
            })
            .unwrap_or_default();
        let globals_decl = if inits.is_empty() {
            format!("static uint64_t wasm_globals[{cap}];")
        } else {
            format!(
                "static uint64_t wasm_globals[{cap}] = {{ {} }};",
                inits.join(", ")
            )
        };
        inline_vector_macros.push(globals_decl);
        if used_idents.contains("wasm_global_get") {
            declared_externs.insert("wasm_global_get".to_owned());
            inline_vector_macros.push(format!(
                "#define wasm_global_get(idx) (wasm_globals[(uint32_t)(idx) & {mask}u])"
            ));
        }
        if used_idents.contains("wasm_global_set") {
            declared_externs.insert("wasm_global_set".to_owned());
            inline_vector_macros.push(format!(
                "#define wasm_global_set(idx, val) ((void)(wasm_globals[(uint32_t)(idx) & {mask}u] = (uint64_t)(val)))"
            ));
        }
    }
    let mut wasm_div_helpers: Vec<&'static str> = Vec::new();
    if zir.architecture == zeus_core::arch::Architecture::Wasm {
        const WASM_DIV_HELPERS: &[(&str, &str)] = &[
            (
                "wasm_div_s32",
                "static inline int32_t wasm_div_s32(int32_t a, int32_t b) {\n    if (b == 0 || (a == (-2147483647 - 1) && b == -1)) __builtin_trap();\n    return a / b;\n}",
            ),
            (
                "wasm_rem_s32",
                "static inline int32_t wasm_rem_s32(int32_t a, int32_t b) {\n    if (b == 0) __builtin_trap();\n    if (a == (-2147483647 - 1) && b == -1) return 0;\n    return a % b;\n}",
            ),
            (
                "wasm_div_u32",
                "static inline uint32_t wasm_div_u32(uint32_t a, uint32_t b) {\n    if (b == 0) __builtin_trap();\n    return a / b;\n}",
            ),
            (
                "wasm_rem_u32",
                "static inline uint32_t wasm_rem_u32(uint32_t a, uint32_t b) {\n    if (b == 0) __builtin_trap();\n    return a % b;\n}",
            ),
            (
                "wasm_div_s64",
                "static inline int64_t wasm_div_s64(int64_t a, int64_t b) {\n    if (b == 0 || (a == (-9223372036854775807LL - 1) && b == -1)) __builtin_trap();\n    return a / b;\n}",
            ),
            (
                "wasm_rem_s64",
                "static inline int64_t wasm_rem_s64(int64_t a, int64_t b) {\n    if (b == 0) __builtin_trap();\n    if (a == (-9223372036854775807LL - 1) && b == -1) return 0;\n    return a % b;\n}",
            ),
            (
                "wasm_div_u64",
                "static inline uint64_t wasm_div_u64(uint64_t a, uint64_t b) {\n    if (b == 0) __builtin_trap();\n    return a / b;\n}",
            ),
            (
                "wasm_rem_u64",
                "static inline uint64_t wasm_rem_u64(uint64_t a, uint64_t b) {\n    if (b == 0) __builtin_trap();\n    return a % b;\n}",
            ),
        ];
        for &(name, def) in WASM_DIV_HELPERS {
            if used_idents.contains(name) {
                declared_externs.insert(name.to_owned());
                wasm_div_helpers.push(def);
            }
        }
    }
    for (cname, mut cty) in all_called_externs {
        if cname == self_fn_ident
            || cname.starts_with("__builtin_")
            || cname.starts_with("__atomic_")
            || cname.starts_with("wasm_ret_")
            || matches!(
                cname.as_str(),
                "wasm_global_get"
                    | "wasm_global_set"
                    | "wasm_div_s32"
                    | "wasm_rem_s32"
                    | "wasm_div_u32"
                    | "wasm_rem_u32"
                    | "wasm_div_s64"
                    | "wasm_rem_s64"
                    | "wasm_div_u64"
                    | "wasm_rem_u64"
            )
            || param_decls.iter().any(|(p, _)| p == &cname)
            || seen_decl.contains(&cname)
            || defined_global_idents.contains(&cname)
            || !used_idents.contains(&cname)
        {
            continue;
        }
        if is_c_preamble_std_func(&cname) {
            if let Some(proto) = c_preamble_std_prototype(&cname) {
                std_libc_externs.push(proto);
            }
            continue;
        }
        declared_externs.insert(cname.clone());
        if let Some(macro_def) = inline_simd_helper_macro(&cname) {
            inline_vector_macros.push(macro_def);
            continue;
        }
        if void_ptr_externs.contains(&cname) {
            cty = "void *".to_owned();
        }
        let format_weak_macro = |fallback: &str| -> String {
            let single =
                format!("#define {cname}(...) (({cname}) ? ({cname})(__VA_ARGS__) : {fallback})");
            if single.len() <= 180 {
                single
            } else {
                format!(
                    "#define {cname}(...) \\\n    (({cname}) \\\n    ? ({cname})(__VA_ARGS__) \\\n    : {fallback})"
                )
            }
        };
        match cty.as_str() {
            "void *" => {
                ext_void_ptr.push(format!("*{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0"));
            }
            "void" => {
                ext_void.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("(void)0"));
            }
            "int" => {
                ext_int.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0"));
            }
            "float" => {
                ext_float.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0.0f"));
            }
            "double" => {
                ext_double.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0.0"));
            }
            "uint64_t" => {
                ext_uintptr.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0"));
            }
            "unsigned __int128" => {
                ext_u128.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0"));
            }
            _ => {
                ext_uintptr.push(format!("{cname} ( )"));
                weak_wrapper_macros.push(format_weak_macro("0"));
            }
        }
    }
    for proto in std_libc_externs {
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(proto.to_owned()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    for macro_line in inline_vector_macros {
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(macro_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    for (ret_kw, list) in [
        ("__attribute__((weak)) extern uintptr_t", &ext_uintptr),
        ("__attribute__((weak)) extern void", &ext_void_ptr),
        ("__attribute__((weak)) extern void", &ext_void),
        ("__attribute__((weak)) extern int", &ext_int),
        ("__attribute__((weak)) extern float", &ext_float),
        ("__attribute__((weak)) extern double", &ext_double),
        ("__attribute__((weak)) extern unsigned __int128", &ext_u128),
    ] {
        let mut cur: Vec<&str> = Vec::new();
        let base_len = ret_kw.len() + 2;
        let mut cur_len = base_len;
        let mut flush_ext = |cur: &mut Vec<&str>, cur_len: &mut usize| {
            if cur.is_empty() {
                return;
            }
            let decl_line = if cur.len() == 1 && base_len + cur[0].len() > 200 {
                format!("{ret_kw}\n    {};", cur[0])
            } else {
                format!("{ret_kw} {};", cur.join(", "))
            };
            rodata_decls.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(decl_line),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
            cur.clear();
            *cur_len = base_len;
        };
        for item in list {
            let add_len = item.len() + if cur.is_empty() { 0 } else { 2 };
            if !cur.is_empty() && cur_len + add_len > 160 {
                flush_ext(&mut cur, &mut cur_len);
            }
            cur_len += item.len() + if cur.is_empty() { 0 } else { 2 };
            cur.push(item.as_str());
        }
        flush_ext(&mut cur, &mut cur_len);
    }
    for macro_line in weak_wrapper_macros {
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(macro_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    let mut typed_global_decls: Vec<(String, String)> = Vec::new();
    let mut typed_global_idents: BTreeSet<String> = BTreeSet::new();
    let mut body_arrow_fields: BTreeSet<String> = BTreeSet::new();
    for stmt in &hir.statements {
        if let StatementKind::Instruction { instruction } = &stmt.kind
            && let Some(ov) = &instruction.format_override
        {
            for seg in ov.split("->").skip(1) {
                let fname: String = seg
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() {
                    body_arrow_fields.insert(fname);
                }
            }
        }
    }
    for expr in &hir.expressions {
        if let Some(ov) = &expr.format_override {
            for seg in ov.split("->").skip(1) {
                let fname: String = seg
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() {
                    body_arrow_fields.insert(fname);
                }
            }
            for seg in ov.split('.').skip(1) {
                let fname: String = seg
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() {
                    body_arrow_fields.insert(fname);
                }
            }
        }
        if let ExpressionKind::FieldAccess { field, .. } = &expr.kind {
            let root = field.split('.').next().unwrap_or(field.as_str());
            if !root.is_empty() {
                body_arrow_fields.insert(root.to_owned());
            }
        }
        if let ExpressionKind::Variable { name, .. } = &expr.kind {
            for seg in name.split("->").skip(1) {
                let fname: String = seg
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() {
                    body_arrow_fields.insert(fname);
                }
            }
            for seg in name.split('.').skip(1) {
                let fname: String = seg
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() {
                    body_arrow_fields.insert(fname);
                }
            }
        }
    }
    // Prune auto-synthesized pointer-only structs whose fields are never accessed via `->` or `.`
    // (e.g. a base pointer only used in scaled byte arithmetic `*(uint64_t *)((uint8_t *)v + ...)`).
    {
        let mut protected_structs: BTreeSet<String> = BTreeSet::new();
        let mark_words = |text: &str, out: &mut BTreeSet<String>| {
            for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if w.starts_with("auto_s_") {
                    out.insert(w.to_owned());
                }
            }
        };
        mark_words(&ret_c_type, &mut protected_structs);
        for (_, pty) in &param_decls {
            mark_words(pty, &mut protected_structs);
        }
        for sty in stack_struct_locals.values() {
            mark_words(sty, &mut protected_structs);
        }
        for (_, tname) in global_struct_defs.values() {
            protected_structs.insert(tname.clone());
        }
        for def in &synthesized_struct_defs {
            let own = def
                .lines()
                .next()
                .and_then(extract_struct_def_name)
                .unwrap_or("");
            for w in def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if w.starts_with("auto_s_") && w != own {
                    protected_structs.insert(w.to_owned());
                }
            }
        }
        // Map auto_s_* -> vars holding `struct auto_s_* *` or `const struct auto_s_* *`.
        let mut vars_of_struct: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for info in &active_locals {
            let ty = info.c_type.trim();
            let stripped = ty.strip_prefix("const ").unwrap_or(ty);
            if let Some(rest) = stripped.strip_prefix("struct ")
                && let Some(sname) = rest.strip_suffix(" *")
                && sname.starts_with("auto_s_")
                && !protected_structs.contains(sname)
            {
                vars_of_struct
                    .entry(sname.to_owned())
                    .or_default()
                    .push(info.display_name.clone());
            } else if stripped.starts_with("struct ") && !stripped.ends_with(" *") {
                mark_words(stripped, &mut protected_structs);
            }
        }
        let mut all_body_texts = Vec::new();
        for st in &hir.statements {
            match &st.kind {
                StatementKind::Instruction { instruction } => {
                    let s = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    all_body_texts.push(s);
                }
                StatementKind::ConditionalJump { test, .. } => {
                    all_body_texts.push(crate::hir::printer::render_predicate(
                        &hir.expressions,
                        test,
                    ));
                }
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    all_body_texts.push(crate::hir::printer::render_region_header(
                        &hir.expressions,
                        header,
                    ));
                    if let Some(pt) = post_test {
                        all_body_texts
                            .push(crate::hir::printer::render_predicate(&hir.expressions, pt));
                    }
                }
                _ => {}
            }
        }
        for expr in &hir.expressions {
            if let Some(ov) = &expr.format_override {
                all_body_texts.push(ov.clone());
            }
        }
        let mut accessed_structs: BTreeSet<String> = BTreeSet::new();
        for (sname, vars) in &vars_of_struct {
            let cast_pat = format!("(struct {sname} *)");
            let ccast_pat = format!("(const struct {sname} *)");
            let mut has_access = false;
            for txt in &all_body_texts {
                for v in vars {
                    if txt.contains(&format!("{v}->"))
                        || txt.contains(&format!("{v}."))
                        || txt.contains(&format!("{v}["))
                    {
                        has_access = true;
                        break;
                    }
                }
                if !has_access
                    && (txt.contains(&format!("{cast_pat}->"))
                        || txt.contains(&format!("({cast_pat}"))
                        || txt.contains(")->"))
                {
                    if let Some(pos) = txt.find(&cast_pat) {
                        let after = &txt[pos + cast_pat.len()..];
                        if after.trim_start().starts_with('(') && txt.contains(")->") {
                            has_access = true;
                        }
                    }
                    if !has_access && let Some(pos) = txt.find(&ccast_pat) {
                        let after = &txt[pos + ccast_pat.len()..];
                        if after.trim_start().starts_with('(') && txt.contains(")->") {
                            has_access = true;
                        }
                    }
                }
                if has_access {
                    break;
                }
            }
            if has_access {
                accessed_structs.insert(sname.clone());
            }
        }
        let dead_structs: BTreeSet<String> = vars_of_struct
            .keys()
            .filter(|s| !accessed_structs.contains(*s) && !protected_structs.contains(*s))
            .cloned()
            .collect();
        if !dead_structs.is_empty() {
            let replace_struct_ptrs = |s: &str| -> String {
                let mut out = s.to_owned();
                for sname in &dead_structs {
                    out = out.replace(&format!("(const struct {sname} *)"), "(const uint8_t *)");
                    out = out.replace(&format!("(struct {sname} *)"), "(uint8_t *)");
                    out = out.replace(&format!("const struct {sname} *"), "const uint8_t *");
                    out = out.replace(&format!("struct {sname} *"), "uint8_t *");
                }
                out
            };
            for info in &mut active_locals {
                info.c_type = replace_struct_ptrs(&info.c_type);
            }
            for vty in cast_var_types.values_mut() {
                *vty = replace_struct_ptrs(vty);
            }
            for vty in var_c_types.values_mut() {
                *vty = replace_struct_ptrs(vty);
            }
            for st in &mut hir.statements {
                match &mut st.kind {
                    StatementKind::Declaration { c_type, .. } => {
                        *c_type = replace_struct_ptrs(c_type);
                    }
                    StatementKind::Instruction { instruction } => {
                        if let Some(ov) = &mut instruction.format_override {
                            *ov = replace_struct_ptrs(ov);
                        }
                    }
                    _ => {}
                }
            }
            for expr in &mut hir.expressions {
                if let Some(ov) = &mut expr.format_override {
                    *ov = replace_struct_ptrs(ov);
                }
                if let ExpressionKind::Cast { target_type, .. } = &mut expr.kind {
                    *target_type = replace_struct_ptrs(target_type);
                }
            }
            for sname in &dead_structs {
                used_idents.remove(sname);
            }
            crate::hir::cleanup::simplify_redundant_casts(
                &mut hir,
                &cast_var_types,
                &struct_field_types,
                &ret_c_type,
                &void_ptr_externs,
                &int_returning_externs,
                &unprototyped_externs,
                (analysis.layout.bits / 8) as u16,
                analysis.layout.endian == zeus_core::arch::Endian::Little,
            );
        }
    }
    // Prune synthesized structs that are never referenced in parameters, return type, locals, globals, or body.
    let mut stdlib_fwds: Vec<String> = Vec::new();
    let kept_struct_defs: Vec<String> = {
        let mut type_pos_idents: BTreeSet<String> = BTreeSet::new();
        let mut seed_type_words = |text: &str| {
            for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !w.is_empty() {
                    type_pos_idents.insert(w.to_owned());
                }
            }
        };
        seed_type_words(&ret_c_type);
        for (_, pty) in &param_decls {
            seed_type_words(pty);
        }
        for info in &active_locals {
            seed_type_words(&info.c_type);
        }
        for (base_disp, sty) in &stack_struct_locals {
            if used_idents.contains(base_disp.as_str()) {
                seed_type_words(sty);
            }
        }
        let seed_cast_type_idents = |ov: &str, lib: &TypeLibrary, out: &mut BTreeSet<String>| {
            let bytes = ov.as_bytes();
            let mut i = 0usize;
            let mut in_q: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = in_q {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        in_q = None;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = Some(b);
                    i += 1;
                    continue;
                }
                if b == b'(' {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    for pfx in ["const ", "struct ", "union ", "enum "] {
                        if ov[j..].starts_with(pfx) {
                            j += pfx.len();
                            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                        }
                    }
                    let start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    if j > start {
                        let tok = &ov[start..j];
                        let mut k = j;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        let mut saw_star = false;
                        while k < bytes.len() && bytes[k] == b'*' {
                            saw_star = true;
                            k += 1;
                            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                                k += 1;
                            }
                        }
                        if saw_star
                            && k < bytes.len()
                            && bytes[k] == b')'
                            && lib.definitions.contains_key(tok)
                        {
                            out.insert(tok.to_owned());
                        }
                    }
                }
                i += 1;
            }
        };
        let mut extra_cast_types: BTreeSet<String> = BTreeSet::new();
        for (eid, expr) in hir.expressions.iter().enumerate() {
            if reachable_exprs.get(eid).copied().unwrap_or(false) {
                if let ExpressionKind::Cast { target_type, .. } = &expr.kind {
                    seed_type_words(target_type);
                }
                if let Some(ov) = &expr.format_override {
                    seed_cast_type_idents(ov, library, &mut extra_cast_types);
                }
            }
        }
        for st in &hir.statements {
            if let StatementKind::Instruction { instruction } = &st.kind
                && let Some(ov) = &instruction.format_override
            {
                seed_cast_type_idents(ov, library, &mut extra_cast_types);
            }
        }
        for tok in extra_cast_types {
            seed_type_words(&tok);
        }
        for (&gaddr, gty) in &library.data_object_types {
            if uefi_ctx.globals.contains_key(&gaddr) || uefi_ctx.known_guids.contains_key(&gaddr) {
                continue;
            }
            let fallback_ident = format!("g_{gaddr:X}");
            let matched_ident = analysis
                .display_name(gaddr)
                .map(identifier)
                .filter(|gident| used_idents.contains(gident))
                .or_else(|| {
                    used_idents
                        .contains(&fallback_ident)
                        .then_some(fallback_ident)
                });
            if let Some(gident) = matched_ident
                && !defined_global_idents.contains(&gident)
                && typed_global_idents.insert(gident.clone())
                && let Some(tname) = render_type_name(gty)
            {
                let norm = normalize_c_type(&tname);
                seed_type_words(&norm);
                typed_global_decls.push((gident, norm));
            }
        }
        let mut needed_types: BTreeSet<String> = used_idents.iter().cloned().collect();
        for &sid in &rodata_decls {
            if let Some(crate::hir::StatementKind::Instruction { instruction }) =
                hir.statements.get(sid).map(|s| &s.kind)
                && let Some(ov) = &instruction.format_override
            {
                seed_type_words(ov);
                for w in ov.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !w.is_empty() {
                        needed_types.insert(w.to_owned());
                    }
                }
            }
        }
        needed_types.extend(type_pos_idents.iter().cloned());
        loop {
            let mut changed = false;
            for def in &synthesized_struct_defs {
                let head = def.lines().next().unwrap_or("");
                if let Some(tname) = extract_struct_def_name(head)
                    && needed_types.contains(tname)
                {
                    for w in def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                        if !w.is_empty() && needed_types.insert(w.to_owned()) {
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let filtered: Vec<String> = synthesized_struct_defs
            .into_iter()
            .filter(|def| {
                def.lines()
                    .next()
                    .and_then(extract_struct_def_name)
                    .is_some_and(|tname| needed_types.contains(tname))
            })
            .collect();
        for def in &filtered {
            for w in def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !w.is_empty() {
                    type_pos_idents.insert(w.to_owned());
                }
            }
        }
        // Forward-declare structs referenced by later/self definitions before their own definition.
        let mut defined_so_far = BTreeSet::new();
        let mut need_fwd = BTreeSet::new();
        let struct_def_names: BTreeSet<&str> = filtered
            .iter()
            .filter_map(|d| {
                let h = d.lines().next().unwrap_or("");
                h.starts_with("struct ")
                    .then(|| extract_struct_def_name(h))
                    .flatten()
            })
            .collect();
        for def in &filtered {
            let own_name = def
                .lines()
                .next()
                .and_then(extract_struct_def_name)
                .unwrap_or("");
            for w in def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if w.starts_with("auto_s_")
                    && w != own_name
                    && !defined_so_far.contains(w)
                    && struct_def_names.contains(w)
                {
                    need_fwd.insert(w.to_owned());
                }
            }
            if !own_name.is_empty() {
                defined_so_far.insert(own_name.to_owned());
            }
        }
        let mut emitted_global_fn_ptrs = Vec::new();
        for (&addr, gname) in &global_fn_ptrs {
            if used_idents.contains(gname.as_str()) {
                emitted_global_fn_ptrs.push(format!(
                    "static fn_ptr_t {gname}; /* global @ 0x{addr:X} */"
                ));
            }
        }
        let needs_fn_ptr_typedef = !emitted_global_fn_ptrs.is_empty()
            || type_pos_idents.contains("fn_ptr_t")
            || used_idents.contains("fn_ptr_t")
            || hir.statements.iter().any(|s| match &s.kind {
                StatementKind::Declaration { c_type, .. } => c_type.contains("fn_ptr_t"),
                StatementKind::Instruction { instruction } => instruction
                    .format_override
                    .as_deref()
                    .is_some_and(|ov| ov.contains("fn_ptr_t")),
                _ => false,
            })
            || hir.expressions.iter().enumerate().any(|(eid, e)| {
                reachable_exprs.get(eid).copied().unwrap_or(false)
                    && (matches!(
                        &e.kind,
                        ExpressionKind::Cast { target_type, .. } if target_type.contains("fn_ptr_t")
                    ) || e
                        .format_override
                        .as_deref()
                        .is_some_and(|ov| ov.contains("fn_ptr_t")))
            });
        let (lib_type_defs, lib_body_typedefs) = if !library.definitions.is_empty() {
            let mut full_defs_needed: BTreeSet<String> = BTreeSet::new();
            for word in &type_pos_idents {
                if let Some(ty) = library.definitions.get(word)
                    && let Some(TypeKind::Struct { fields, .. } | TypeKind::Union { fields }) =
                        library.resolve_alias(ty)
                    && fields
                        .iter()
                        .any(|f| body_arrow_fields.contains(&identifier(&f.name)))
                {
                    full_defs_needed.insert(word.clone());
                }
            }
            for (_, gty_str) in &typed_global_decls {
                let clean = gty_str
                    .trim_start_matches("const ")
                    .trim_start_matches("struct ")
                    .trim_start_matches("union ")
                    .trim_end_matches([' ', '*']);
                if library.definitions.contains_key(clean) {
                    full_defs_needed.insert(clean.to_owned());
                }
            }
            render_c11_library_type_defs(
                library,
                &type_pos_idents,
                &full_defs_needed,
                &defined_so_far,
                ptr_bytes,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let mut out_defs = Vec::with_capacity(
            lib_type_defs.len()
                + filtered.len()
                + emitted_global_fn_ptrs.len()
                + usize::from(!need_fwd.is_empty())
                + usize::from(needs_fn_ptr_typedef),
        );
        let mut lib_defined_names: BTreeSet<String> = BTreeSet::new();
        for def in &lib_type_defs {
            for w in def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !w.is_empty() {
                    lib_defined_names.insert(w.to_owned());
                }
            }
        }
        // Synthesize valid C11 stub typedefs for opaque pointer types (e.g. SDL_GPUCopyPass,
        // SDL_Texture, SDL_Surface, SSL_CTX) missing from `library.definitions`.
        let mut opaque_ptr_stubs: Vec<String> = Vec::new();
        let mut emitted_opaque_names: BTreeSet<String> = BTreeSet::new();
        let mut maybe_add_opaque = |raw_ty: &str| {
            if !raw_ty.contains('*') || raw_ty.contains(['(', '[']) {
                return;
            }
            let ident = raw_ty
                .trim_start_matches("const ")
                .trim_start_matches("volatile ")
                .trim_start_matches("struct ")
                .trim_start_matches("union ")
                .trim_end_matches([' ', '*'])
                .trim();
            if ident.is_empty()
                || ident.contains(' ')
                || ident.starts_with(|c: char| c.is_ascii_digit())
                || is_c11_keyword(ident)
                || matches!(
                    ident,
                    "int8_t"
                        | "uint8_t"
                        | "int16_t"
                        | "uint16_t"
                        | "int32_t"
                        | "uint32_t"
                        | "int64_t"
                        | "uint64_t"
                        | "size_t"
                        | "ssize_t"
                        | "ptrdiff_t"
                        | "intptr_t"
                        | "uintptr_t"
                        | "wchar_t"
                        | "void"
                        | "char"
                        | "short"
                        | "int"
                        | "long"
                        | "float"
                        | "double"
                        | "FILE"
                        | "DIR"
                        | "fn_ptr_t"
                        | "go_funcval_t"
                        | "go_ret2_t"
                        | "auto_s"
                        | "EFI_STATUS"
                        | "EFI_HANDLE"
                        | "EFI_EVENT"
                        | "EFI_TPL"
                        | "EFI_GUID"
                        | "EFI_TABLE_HEADER"
                        | "EFI_SYSTEM_TABLE"
                        | "EFI_BOOT_SERVICES"
                        | "EFI_RUNTIME_SERVICES"
                        | "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL"
                        | "EFI_SIMPLE_TEXT_INPUT_PROTOCOL"
                )
                || defined_so_far.contains(ident)
                || lib_defined_names.contains(ident)
                || emitted_opaque_names.contains(ident)
                || library.definitions.get(ident).is_some_and(|t| {
                    matches!(
                        library.resolve_alias(t),
                        Some(
                            TypeKind::Int { .. }
                                | TypeKind::Float { .. }
                                | TypeKind::Bool
                                | TypeKind::Pointer(_)
                                | TypeKind::Void
                                | TypeKind::Enum { .. }
                        )
                    )
                })
            {
                return;
            }
            emitted_opaque_names.insert(ident.to_owned());
            opaque_ptr_stubs.push(format!(
                "typedef struct {ident} {{ uint8_t _unused; }} {ident};"
            ));
        };
        for raw_ty in std::iter::once(ret_c_type.as_str())
            .chain(param_decls.iter().map(|(_, t)| t.as_str()))
            .chain(active_locals.iter().map(|l| l.c_type.as_str()))
            .chain(typed_global_decls.iter().map(|(_, t)| t.as_str()))
        {
            maybe_add_opaque(raw_ty);
        }
        // Also scan synthesized struct definitions (`struct auto_s_*`) for pointer fields such as `SSL_CTX *field_30;`.
        for def in &filtered {
            if let Some(body_start) = def.find('{')
                && let Some(body_end) = def.rfind('}')
            {
                for field_decl in def[body_start + 1..body_end].split(';') {
                    let ft = field_decl.trim();
                    if let Some((ty_part, _)) = ft.split_once('*') {
                        let candidate = format!("{} *", ty_part.trim());
                        maybe_add_opaque(&candidate);
                    }
                }
            }
        }
        lib_defined_names.extend(emitted_opaque_names.iter().cloned());
        stdlib_fwds.extend(lib_body_typedefs.into_iter().filter(|td| {
            let last = td
                .trim_end_matches(';')
                .split_whitespace()
                .last()
                .unwrap_or("");
            !emitted_opaque_names.contains(last) && !lib_defined_names.contains(last)
        }));
        for std_name in zeus_types::stdlib::builtin_stdlib_types().keys() {
            let is_posix_std_type = matches!(
                std_name.as_str(),
                "FILE"
                    | "stat"
                    | "tm"
                    | "timespec"
                    | "timeval"
                    | "sockaddr"
                    | "sockaddr_in"
                    | "sockaddr_in6"
                    | "iovec"
                    | "pollfd"
                    | "sigaction"
                    | "rlimit"
                    | "addrinfo"
                    | "utsname"
                    | "dirent"
                    | "epoll_event"
                    | "kevent"
                    | "div_t"
                    | "ldiv_t"
                    | "mbstate_t"
            ) || std_name.starts_with("pthread_");
            if !is_posix_std_type
                && type_pos_idents.contains(std_name.as_str())
                && !defined_so_far.contains(std_name.as_str())
                && !lib_defined_names.contains(std_name.as_str())
            {
                stdlib_fwds.push(format!("typedef struct {std_name} {std_name};"));
            }
        }
        out_defs.extend(lib_type_defs);
        out_defs.extend(opaque_ptr_stubs);
        if !need_fwd.is_empty() {
            let fwd_list: Vec<String> = need_fwd
                .into_iter()
                .map(|n| format!("struct {n};"))
                .collect();
            out_defs.push(fwd_list.join(" "));
        }
        let filtered: Vec<String> = filtered
            .into_iter()
            .map(|def| {
                if library.definitions.is_empty() {
                    return def;
                }
                // Expand scalar/pointer library typedefs (e.g. `uInt`, `Bytef`, `uLong`) inside
                // synthesized `struct auto_s_*` / `union auto_s_*` bodies because those typedefs
                // are not emitted before `fn_header`.
                let mut out = String::with_capacity(def.len());
                let bytes = def.as_bytes();
                let mut i = 0usize;
                while i < bytes.len() {
                    if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                        let start = i;
                        i += 1;
                        while i < bytes.len()
                            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                        {
                            i += 1;
                        }
                        let tok = &def[start..i];
                        if let Some(ty) = library.definitions.get(tok)
                            && let Some(resolved) = library.resolve_alias(ty)
                            && !matches!(
                                resolved,
                                TypeKind::Struct { .. }
                                    | TypeKind::Union { .. }
                                    | TypeKind::Enum { .. }
                            )
                        {
                            let empty = BTreeSet::new();
                            let (base, arr) = render_c11_type_expr(
                                resolved, library, ptr_bytes, &empty, &empty, &empty,
                            );
                            if arr.is_empty() && !base.is_empty() {
                                out.push_str(&base);
                                continue;
                            }
                        }
                        out.push_str(tok);
                    } else {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                }
                out
            })
            .collect();
        out_defs.extend(filtered);
        if needs_fn_ptr_typedef {
            out_defs.push("typedef uintptr_t (*fn_ptr_t)();".to_owned());
        }
        out_defs.extend(emitted_global_fn_ptrs);
        out_defs
    };
    let mut body_prefix_typedefs: Vec<usize> = Vec::new();
    for typedef_line in stdlib_fwds {
        body_prefix_typedefs.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(typedef_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    if !body_prefix_typedefs.is_empty() {
        body_prefix_typedefs.append(&mut rodata_decls);
        rodata_decls = body_prefix_typedefs;
    }
    let mut need_try = false;
    let mut need_cleanup = false;
    let mut need_catch = false;
    let mut need_win_try = false;
    let mut need_win_finally = false;
    for stmt in &hir.statements {
        if let StatementKind::Region { header, .. } = &stmt.kind {
            match header {
                crate::hir::Region::Try { .. } | crate::hir::Region::WindowsCppTry { .. } => {
                    need_try = true;
                }
                crate::hir::Region::ItaniumCleanup { .. } => need_cleanup = true,
                crate::hir::Region::Catch { .. } | crate::hir::Region::WindowsCppCatch { .. } => {
                    need_catch = true;
                }
                crate::hir::Region::WindowsTry { .. } => need_win_try = true,
                crate::hir::Region::WindowsFinally { .. } => need_win_finally = true,
                _ => {}
            }
        }
    }
    for (needed, macro_line) in [
        (need_try, "#define try"),
        (need_cleanup, "#define cleanup"),
        (need_catch, "#define catch(...) if (0)"),
        (need_win_try, "#define __try"),
        (need_win_finally, "#define __finally"),
        (needs_rust_panic_macros, "#define rust_panic(...) ((void)0)"),
        (
            needs_rust_panic_macros,
            "#define rust_panic_bounds_check(...) ((void)0)",
        ),
        (
            needs_rust_panic_macros,
            "#define rust_panic_slice_index(...) ((void)0)",
        ),
        (
            needs_rust_panic_macros,
            "#define rust_panic_unwrap(...) ((void)0)",
        ),
        (
            needs_rust_panic_macros,
            "#define rust_panic_expect(...) ((void)0)",
        ),
    ] {
        if needed {
            rodata_decls.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(macro_line.to_owned()),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
        }
    }
    let is_go_abi_fn = matches!(
        conv,
        CallingConvention::GoAbiX64 | CallingConvention::GoAbiArm64
    );
    let mut emit_go_funcval_typedef = false;
    let mut emit_go_ret2_typedef = false;
    if is_go_abi_fn
        && known_signature.is_none()
        && matches!(ret_c_type.as_str(), "uint64_t" | "int64_t" | "uintptr_t")
    {
        let ptr_sz = usize::from((analysis.layout.bits / 8).max(4) as u16);
        let is_rodata_funcval = |addr: u64| -> bool {
            if !analysis.layout.section(addr).is_some_and(|s| !s.executable) {
                return false;
            }
            read_target_word(analysis, addr, ptr_sz)
                .is_some_and(|tgt| analysis.layout.section(tgt).is_some_and(|s| s.executable))
        };
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum GoRetKind {
            Funcval,
            Null,
            Call,
            Other,
        }
        let classify_str_ret = |expr: &str| -> GoRetKind {
            let mut s = expr.trim();
            loop {
                if let Some(rest) = s
                    .strip_prefix("(uintptr_t)")
                    .or_else(|| s.strip_prefix("(uint64_t)"))
                    .or_else(|| s.strip_prefix("(int64_t)"))
                    .or_else(|| s.strip_prefix("(void *)"))
                    .or_else(|| s.strip_prefix("(go_funcval_t)"))
                {
                    s = rest.trim();
                } else if s.starts_with('(') && s.ends_with(')') {
                    let inner = &s[1..s.len() - 1];
                    let mut depth = 0i32;
                    let mut balanced = true;
                    for ch in inner.chars() {
                        match ch {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth < 0 {
                                    balanced = false;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if balanced && depth == 0 {
                        s = inner.trim();
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if s == "0" || s == "NULL" {
                return GoRetKind::Null;
            }
            if let Some(hex) = s.strip_prefix("g_")
                && !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(addr) = u64::from_str_radix(hex, 16)
            {
                return if is_rodata_funcval(addr) {
                    GoRetKind::Funcval
                } else {
                    GoRetKind::Other
                };
            }
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(addr) = u64::from_str_radix(hex, 16)
            {
                return if is_rodata_funcval(addr) {
                    GoRetKind::Funcval
                } else {
                    GoRetKind::Other
                };
            }
            if s.contains('(') && s.ends_with(')') {
                return GoRetKind::Call;
            }
            GoRetKind::Other
        };
        let parse_expr_funcval = |eid: usize| -> GoRetKind {
            let mut cur = eid;
            for _ in 0..4 {
                let Some(e) = hir.expressions.get(cur) else {
                    return GoRetKind::Other;
                };
                if let Some(ov) = e.format_override.as_deref() {
                    return classify_str_ret(ov);
                }
                match &e.kind {
                    ExpressionKind::Cast { operand, .. } | ExpressionKind::AddrOf { operand } => {
                        cur = *operand
                    }
                    ExpressionKind::Constant { value } => {
                        if *value == 0 {
                            return GoRetKind::Null;
                        }
                        return if is_rodata_funcval(*value) {
                            GoRetKind::Funcval
                        } else {
                            GoRetKind::Other
                        };
                    }
                    ExpressionKind::Variable { name, .. } => {
                        if let Some(hex) = name.strip_prefix("g_")
                            && !hex.is_empty()
                            && let Ok(addr) = u64::from_str_radix(hex, 16)
                        {
                            return if is_rodata_funcval(addr) {
                                GoRetKind::Funcval
                            } else {
                                GoRetKind::Other
                            };
                        }
                        return GoRetKind::Other;
                    }
                    ExpressionKind::Call { .. } => return GoRetKind::Call,
                    _ => return GoRetKind::Other,
                }
            }
            GoRetKind::Other
        };
        let mut funcval_hits = 0usize;
        let mut other_hits = 0usize;
        let mut ret_stmt_ids = Vec::new();
        for (sid, stmt) in hir.statements.iter().enumerate() {
            if let StatementKind::Instruction { instruction } = &stmt.kind
                && instruction.op == Op::Return
            {
                let kind = if let Some(ov) = instruction.format_override.as_deref() {
                    let inner = ov
                        .trim()
                        .strip_prefix("return ")
                        .and_then(|r| r.strip_suffix(';'))
                        .unwrap_or(ov.trim());
                    classify_str_ret(inner)
                } else if let Some(&op_eid) = instruction.operands.first() {
                    parse_expr_funcval(op_eid)
                } else {
                    continue;
                };
                match kind {
                    GoRetKind::Funcval => {
                        funcval_hits += 1;
                        ret_stmt_ids.push(sid);
                    }
                    GoRetKind::Null => {
                        ret_stmt_ids.push(sid);
                    }
                    GoRetKind::Call => {
                        ret_stmt_ids.push(sid);
                    }
                    GoRetKind::Other => {
                        other_hits += 1;
                    }
                }
            }
        }
        if funcval_hits > 0 && other_hits == 0 {
            ret_c_type = "go_funcval_t".to_owned();
            emit_go_funcval_typedef = true;
            for sid in ret_stmt_ids {
                let Some(StatementKind::Instruction { instruction }) =
                    hir.statements.get_mut(sid).map(|s| &mut s.kind)
                else {
                    continue;
                };
                if let Some(ov) = instruction.format_override.clone() {
                    let trimmed = ov.trim();
                    if let Some(rest) = trimmed.strip_prefix("return ")
                        && let Some(inner) = rest.strip_suffix(';')
                    {
                        let inner_t = inner.trim();
                        if inner_t == "0" || inner_t == "NULL" {
                            instruction.format_override =
                                Some("return (go_funcval_t){ 0 };".to_owned());
                        } else if !inner_t.starts_with("(go_funcval_t)") {
                            instruction.format_override = Some(format!(
                                "return (go_funcval_t){{ (uintptr_t)({inner_t}) }};"
                            ));
                        }
                    }
                } else if let Some(&eid) = instruction.operands.first() {
                    let is_null = matches!(
                        hir.expressions.get(eid).map(|e| &e.kind),
                        Some(ExpressionKind::Constant { value: 0 })
                    );
                    if is_null {
                        instruction.format_override =
                            Some("return (go_funcval_t){ 0 };".to_owned());
                    } else {
                        let rendered = crate::hir::printer::render_expr(&hir.expressions, eid);
                        instruction.format_override = Some(format!(
                            "return (go_funcval_t){{ (uintptr_t)({rendered}) }};"
                        ));
                    }
                }
            }
        } else if let Some((r0_name, r1_name)) = detect_go_multi_return(&zir, conv) {
            let _ = (r0_name, r1_name);
            emit_go_ret2_typedef = false;
        }
    }
    let header_ret_type = if emit_go_funcval_typedef {
        ret_c_type.clone()
    } else {
        expand_scalar_library_typedef(&ret_c_type, library, ptr_bytes)
    };
    let header_param_decls: Vec<(String, String)> = param_decls
        .iter()
        .map(|(n, t)| {
            (
                n.clone(),
                expand_scalar_library_typedef(t, library, ptr_bytes),
            )
        })
        .collect();
    let fn_header = format_fn_header(&header_ret_type, &self_fn_ident, &header_param_decls);
    let uefi_typedefs = if analysis.layout.is_uefi() {
        let mut extra_words: BTreeSet<String> = BTreeSet::new();
        for text in std::iter::once(header_ret_type.as_str())
            .chain(header_param_decls.iter().map(|(_, t)| t.as_str()))
            .chain(active_locals.iter().map(|l| l.c_type.as_str()))
        {
            for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if w.starts_with("EFI_") {
                    extra_words.insert(w.to_owned());
                }
            }
        }
        // Record any UEFI globals/GUIDs referenced by name in the final rendered body.
        for (&va, (kind, gname)) in &uefi_ctx.globals {
            if used_idents.contains(gname.as_str()) {
                used_uefi.record_global(va, *kind, gname.clone());
                seen_decl.insert(gname.clone());
            }
        }
        for (&va, (gname, gbytes)) in &uefi_ctx.known_guids {
            if used_idents.contains(*gname) {
                used_uefi.record_guid(va, (*gname).to_owned(), *gbytes, true);
                seen_decl.insert((*gname).to_owned());
            }
        }
        for (ident, _, _) in used_uefi.guids.values() {
            seen_decl.insert(ident.clone());
        }
        for (_, gname) in used_uefi.globals.values() {
            seen_decl.insert(gname.clone());
        }
        used_uefi.render_preamble_typedefs(analysis.layout.bits, &extra_words)
    } else {
        Vec::new()
    };
    let signature = {
        let mut parts = Vec::new();
        if emit_go_funcval_typedef {
            parts.push("typedef struct go_funcval_t { uintptr_t fn; } go_funcval_t;".to_owned());
        }
        if emit_go_ret2_typedef {
            parts.push("typedef struct { uint64_t r0, r1; } go_ret2_t;".to_owned());
        }
        if let Some(def) = wasm_ret2_typedef {
            parts.push(def);
        }
        parts.extend(uefi_typedefs);
        parts.extend(kept_struct_defs);
        parts.extend(wasm_div_helpers.into_iter().map(ToOwned::to_owned));
        parts.push(fn_header);
        parts.join("\n")
    };
    let pseudocode_signature = signature.clone();
    // Declare any referenced unmapped live-in hardware registers or TLS bases (`fs_base`, `rax`, `xmm0`, ...)
    let mut unmapped_regs: Vec<String> = Vec::new();
    let mut unmapped_simd_regs: Vec<String> = Vec::new();
    let mut unresolved_live_regs: Vec<String> = Vec::new();
    let mut unresolved_live_simd_regs: Vec<String> = Vec::new();
    let mut std_stream_globals: Vec<String> = Vec::new();
    let mut ext_data_globals: Vec<String> = Vec::new();
    for ident in &used_idents {
        if !seen_decl.contains(ident) && !param_decls.iter().any(|(p, _)| p == ident) {
            if matches!(ident.as_str(), "stdin" | "stdout" | "stderr" | "errno") {
                seen_decl.insert(ident.clone());
                std_stream_globals.push(ident.clone());
            } else if is_unmapped_live_in_reg_ident_for_arch(ident, zir.architecture)
                || matches!(ident.as_str(), "exception_object" | "exception_selector")
                || ident.starts_with("local_")
                || ident.starts_with("arg_stack_")
            {
                seen_decl.insert(ident.clone());
                let is_unresolved_live_reg =
                    is_unmapped_live_in_reg_ident_for_arch(ident, zir.architecture)
                        && !matches!(ident.as_str(), "fs_base" | "gs_base" | "tp" | "tpidr_el0");
                if is_simd_reg_ident(ident) {
                    if is_unresolved_live_reg {
                        unresolved_live_simd_regs.push(ident.clone());
                    } else {
                        unmapped_simd_regs.push(ident.clone());
                    }
                } else if is_unresolved_live_reg {
                    unresolved_live_regs.push(ident.clone());
                } else {
                    unmapped_regs.push(ident.clone());
                }
            } else if !defined_global_idents.contains(ident)
                && !declared_externs.contains(ident)
                && !typed_global_idents.contains(ident)
                && analysis.layout.symbols.iter().any(|s| {
                    s.kind == zeus_core::arch::SymbolKind::Data && identifier(&s.name) == *ident
                })
            {
                seen_decl.insert(ident.clone());
                ext_data_globals.push(ident.clone());
            }
        }
    }
    let uefi_global_decls = if analysis.layout.is_uefi() {
        used_uefi.render_global_decls()
    } else {
        Vec::new()
    };
    for decl_line in uefi_global_decls {
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(decl_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    typed_global_decls.sort();
    for (gident, gty) in typed_global_decls {
        if !seen_decl.insert(gident.clone()) {
            continue;
        }
        let decl_line = format!("extern {gty} {gident};");
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(decl_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    std_stream_globals.sort();
    for chunk in std_stream_globals.chunks(10) {
        let decl_line = format!("extern uintptr_t {};", chunk.join(", "));
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(decl_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    ext_data_globals.sort();
    for chunk in ext_data_globals.chunks(10) {
        let items = chunk
            .iter()
            .map(|name| format!("{name}[]"))
            .collect::<Vec<_>>()
            .join(", ");
        let decl_line = format!("extern uint8_t {items};");
        rodata_decls.push(hir.statements.len());
        hir.statements.push(crate::hir::HirStatement {
            address: func_start_addr,
            indent: 1,
            kind: StatementKind::Instruction {
                instruction: HirInstruction {
                    op: Op::Nop,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(decl_line),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        });
    }
    unmapped_regs.sort();
    unmapped_simd_regs.sort();
    unresolved_live_regs.sort();
    unresolved_live_simd_regs.sort();
    for (decl_ty, list, suffix) in [
        ("uintptr_t", &unmapped_regs, ""),
        ("unsigned __int128", &unmapped_simd_regs, ""),
        (
            "uintptr_t",
            &unresolved_live_regs,
            " /* unresolved live-in register */",
        ),
        (
            "unsigned __int128",
            &unresolved_live_simd_regs,
            " /* unresolved live-in register */",
        ),
    ] {
        for chunk in list.chunks(10) {
            let decl_line = format!(
                "{decl_ty} {};{suffix}",
                chunk
                    .iter()
                    .map(|r| format!("{r} = 0"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            declarations.push(hir.statements.len());
            hir.statements.push(crate::hir::HirStatement {
                address: func_start_addr,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(decl_line),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            });
        }
    }
    if !unresolved_live_regs.is_empty() || !unresolved_live_simd_regs.is_empty() {
        let mut all_unresolved = unresolved_live_regs;
        all_unresolved.extend(unresolved_live_simd_regs);
        all_unresolved.sort();
        all_unresolved.dedup();
        let tag = format!("unresolved_live_registers:{}", all_unresolved.join(","));
        match &mut partial_reason {
            Some(existing) if !existing.is_empty() => {
                existing.push_str("; ");
                existing.push_str(&tag);
            }
            _ => partial_reason = Some(tag),
        }
    }
    if !rodata_decls.is_empty() || !declarations.is_empty() {
        let mut top = rodata_decls;
        top.append(&mut declarations);
        top.append(&mut hir.body);
        hir.body = top;
    }
    for idx in 0..hir.expressions.len() {
        if let Some(ov) = hir.expressions[idx].format_override.clone() {
            let mut updated = ov.clone();
            if updated.contains('?') {
                updated = reconcile_nested_ternaries_in_stmt(
                    &updated,
                    &cast_var_types,
                    &struct_field_types,
                );
            }
            if !self_fn_ident.is_empty()
                && !header_param_decls.is_empty()
                && updated.contains(self_fn_ident.as_str())
            {
                updated = coerce_self_recursive_call_args(
                    &updated,
                    &self_fn_ident,
                    &header_param_decls,
                    &cast_var_types,
                    &struct_field_types,
                );
            }
            if updated != ov {
                hir.expressions[idx].format_override = Some(updated);
            }
        } else if !self_fn_ident.is_empty()
            && !header_param_decls.is_empty()
            && matches!(
                hir.expressions[idx].kind,
                crate::hir::ExpressionKind::Call { .. }
            )
        {
            let rendered = crate::hir::printer::render_expr(&hir.expressions, idx);
            if rendered.contains(self_fn_ident.as_str()) {
                let updated = coerce_self_recursive_call_args(
                    &rendered,
                    &self_fn_ident,
                    &header_param_decls,
                    &cast_var_types,
                    &struct_field_types,
                );
                if updated != rendered {
                    hir.expressions[idx].format_override = Some(updated);
                }
            }
        }
    }
    for stmt in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut stmt.kind {
            if matches!(instruction.op, Op::Nop | Op::Phi) && instruction.format_override.is_none()
            {
                continue;
            }
            let rendered = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let needs_tern = rendered.contains('?');
            let needs_self = !self_fn_ident.is_empty()
                && !header_param_decls.is_empty()
                && rendered.contains(self_fn_ident.as_str());
            let needs_ret = instruction.op == Op::Return && header_ret_type != "void";
            if !needs_tern && !needs_self && !needs_ret {
                continue;
            }
            let mut updated = rendered.clone();
            if needs_tern {
                updated = reconcile_nested_ternaries_in_stmt(
                    &updated,
                    &cast_var_types,
                    &struct_field_types,
                );
            }
            if needs_self {
                updated = coerce_self_recursive_call_args(
                    &updated,
                    &self_fn_ident,
                    &header_param_decls,
                    &cast_var_types,
                    &struct_field_types,
                );
            }
            if needs_ret
                && let Some(new_ret) = reconcile_stmt_override(
                    &updated,
                    Op::Return,
                    &cast_var_types,
                    &struct_field_types,
                    &header_ret_type,
                    &void_ptr_externs,
                )
            {
                updated = new_ret;
            }
            if updated != rendered {
                instruction.format_override = Some(updated);
            }
        }
    }
    let lines =
        if !options.emit_tokens && options.display == crate::tokens::DisplayOverrides::default() {
            hir.render_plain()
        } else {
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
            hir.render_with_provenance(&tok_ctx, &options.display)
        };
    drop(_t_render);
    let hir_lines = if options.interproc == InterprocBudget::Sweep {
        Vec::new()
    } else {
        format_hir_stage_lines(&hir)
    };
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
    let pseudocode = Pseudocode {
        lines,
        instructions,
        blocks: graph.nodes.len(),
        review,
        signature: Some(pseudocode_signature),
    };
    let provenance = if options.interproc == InterprocBudget::Sweep {
        FunctionProvenance::default()
    } else {
        build_provenance(prov_input, &hir, &pseudocode)
    };
    let (status, budget_reason) = finalize_decompile_status(
        analysis,
        zir.architecture,
        function.start,
        partial_reason,
        unimplemented_insns,
        unresolved_indirect_branches,
        has_return_insn,
        &pseudocode,
        &provenance,
    );
    Ok(SsaDecompileResult {
        signature,
        pseudocode,
        status,
        budget_reason,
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
        provenance,
        sailr_stats,
    })
}

pub(super) fn type_fact_bits(ty: &TypeFact, default_bits: u8) -> u16 {
    let ptr_bits = u16::from(default_bits.max(32));
    match ty {
        TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => *b,
        TypeFact::Concrete(TypeKind::Void) => 0,
        TypeFact::Concrete(TypeKind::Bool) => 8,
        TypeFact::Concrete(TypeKind::Int { bits, .. } | TypeKind::Float { bits }) => *bits,
        TypeFact::Concrete(TypeKind::Pointer(_)) => ptr_bits,
        _ => ptr_bits,
    }
}

/// Extract a compact persistent interprocedural summary from a finished SSA decompilation.
pub fn extract_interproc_summary(
    analysis: &Analysis,
    res: &SsaDecompileResult,
    va: u64,
) -> zeus_core::db::StoredInterprocSummary {
    let arity = u8::try_from(res.hir.parameters.len()).ok();
    let variadic = res.signature.contains("...)");
    let noreturn = analysis.noreturn_functions.contains(&va)
        || matches!(res.hir.return_evidence, ReturnEvidence::NoReachableReturn);
    let sret_x8 = res
        .hir
        .parameters
        .iter()
        .any(|p| p.register.as_deref() == Some("x8"));
    let returns_value = !matches!(res.hir.return_type, TypeFact::Concrete(TypeKind::Void));
    let return_bits = type_fact_bits(&res.hir.return_type, analysis.layout.bits);
    let stack_args = res
        .hir
        .parameters
        .iter()
        .filter_map(|p| {
            p.stack_offset
                .map(|off| (off, type_fact_bits(&p.ty, analysis.layout.bits).max(8)))
        })
        .collect();
    let param_types = res
        .hir
        .parameters
        .iter()
        .map(|p| crate::tokens::format_type_fact(&p.ty).unwrap_or_else(|| "uint64_t".into()))
        .collect();
    let return_type =
        crate::tokens::format_type_fact(&res.hir.return_type).unwrap_or_else(|| "void".into());
    let param_regs: Vec<String> = res
        .hir
        .parameters
        .iter()
        .map(|p| p.register.clone().unwrap_or_default())
        .collect();
    let ptr_bytes = u16::from(analysis.layout.bits / 8).max(4);
    let mut param_widths = Vec::with_capacity(res.hir.parameters.len());
    let mut param_ptr_mask = 0u64;
    for (i, p) in res.hir.parameters.iter().enumerate() {
        let bits = type_fact_bits(&p.ty, analysis.layout.bits);
        let width = (bits / 8).max(1).min(ptr_bytes);
        param_widths.push(width);
        if i < 64 && matches!(p.ty, TypeFact::Concrete(TypeKind::Pointer(_))) {
            param_ptr_mask |= 1u64 << i;
        }
    }
    let return_reg = if !returns_value {
        String::new()
    } else if analysis.layout.architecture == zeus_core::arch::Architecture::Arm64 {
        "x0".into()
    } else if matches!(
        analysis.layout.architecture,
        zeus_core::arch::Architecture::Arm | zeus_core::arch::Architecture::Thumb
    ) {
        "r0".into()
    } else if matches!(
        analysis.layout.architecture,
        zeus_core::arch::Architecture::RiscV64 | zeus_core::arch::Architecture::RiscV32
    ) {
        "a0".into()
    } else {
        "rax".into()
    };
    zeus_core::db::StoredInterprocSummary {
        va,
        arity,
        variadic,
        noreturn,
        sret_x8,
        returns_value,
        return_bits,
        stack_args,
        param_types,
        return_type,
        param_regs,
        param_widths,
        param_ptr_mask,
        return_reg,
        stack_delta: 0,
        preserved_regs: Vec::new(),
    }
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
    let library = types.unwrap_or(default_type_library());

    let before = zir_in.instruction_count();
    let zir_lines = format_zir_stage_lines(zir_in);
    let mut zir = zir_in.clone();
    let memory = MemorySsa::build(&zir);
    if !zir.is_ssa {
        to_ssa(&mut zir);
    }
    let mut prov_input = ProvenanceInput {
        pre_opt_reachable_addrs: collect_reachable_addrs(&zir),
        ..Default::default()
    };
    let mut unimplemented_insns = 0usize;
    let mut has_return_insn = false;
    let mut counted_unimpl = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.op == Op::Return {
                has_return_insn = true;
            }
            if insn.op == Op::Unimplemented && counted_unimpl.insert(insn.address) {
                unimplemented_insns += 1;
            }
            if insn.address != 0 {
                prov_input
                    .decoded_insns
                    .push((insn.address, format!("{:?}", insn.op)));
                if insn.op != Op::Nop {
                    prov_input.non_nop_lifted_addrs.insert(insn.address);
                }
                if matches!(insn.op, Op::Opaque | Op::Unimplemented) {
                    prov_input.opaque_addrs.insert(insn.address);
                }
            }
        }
    }
    let _t_opt = StageTimer::enter(
        zir.blocks.get(zir.entry).map_or(0, |b| b.start_address),
        "optimize",
    );
    let stats = optimize(&mut zir);
    drop(_t_opt);
    prov_input.post_opt_reachable_addrs = collect_reachable_addrs(&zir);
    let cross_jump_reverted = pre_structure_cfg(&mut zir, &BTreeSet::new());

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
    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.address == 0 {
                continue;
            }
            if insn.op != Op::Nop {
                prov_input.post_opt_surviving_addrs.insert(insn.address);
            }
            if matches!(
                insn.op,
                Op::Branch | Op::CBranch | Op::X86Flags(_) | Op::Arm64Flags(_)
            ) {
                prov_input.control_addrs.insert(insn.address);
            }
        }
    }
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
    let mut param_decls: Vec<(String, String)> = inferred_types
        .parameters
        .iter()
        .map(|p| {
            let ty = match &p.ty {
                TypeFact::Concrete(kind) => render_type_name(kind)
                    .map(|t| normalize_c_type(&t))
                    .filter(|t| t != "void")
                    .unwrap_or_else(|| "uint64_t".into()),
                TypeFact::Bits(b) if matches!(b, 8 | 16 | 32 | 64) => format!("uint{b}_t"),
                _ => "uint64_t".into(),
            };
            (p.name.clone(), ty)
        })
        .collect();
    let mut ret_c_type = match &inferred_types.return_type {
        TypeFact::Concrete(TypeKind::Void)
            if matches!(
                return_evidence,
                ReturnEvidence::DebugVoid | ReturnEvidence::VoidTailCall
            ) =>
        {
            "void".into()
        }
        TypeFact::Concrete(kind) => render_type_name(kind)
            .map(|t| {
                let tr = t.trim();
                if tr == "void" {
                    "uint64_t".into()
                } else {
                    normalize_c_type(tr)
                }
            })
            .unwrap_or_else(|| "uint64_t".into()),
        TypeFact::Bits(b) if matches!(b, 8 | 16 | 32 | 64) => format!("uint{b}_t"),
        _ => "uint64_t".into(),
    };

    let loops = find_natural_loops(&zir, &dom);
    crate::idioms::normalize_prebiased_loop_pointers(&mut zir, &loops);
    let use_counts = count_ssa_uses(&zir);
    let stack_addrs = collect_stack_addrs(&zir);
    let sp_fp_regs_used = collect_non_frame_uses(&zir, &stack_addrs);
    let stack_buffer_slots = collect_stack_buffer_slots(&zir, &stack_addrs);
    let callee_save_slots = collect_callee_save_slots(&zir, &stack_addrs, conv);
    let mut reserved_names: BTreeSet<String> = param_map.values().cloned().collect();
    reserved_names.insert(identifier(&zir.name));
    let (ssa_names, local_structs, mut raw_local_vars, _) = crate::coalesce::build_var_coalesce_map(
        &zir,
        native_block_count,
        &loops,
        &use_counts,
        &sp_fp_regs_used,
        &stack_addrs,
        None,
        types,
        ptr_bytes,
        &inferred_types,
        &reserved_names,
        None,
        None,
    );
    for info in &mut raw_local_vars {
        if let Some(off) = parse_stack_slot_offset(
            info.key
                .split_once("_w")
                .map_or(info.key.as_str(), |(b, _)| b),
        ) && let Some(&buf_len) = stack_buffer_slots.get(&off)
        {
            info.c_type = format!("uint8_t[{buf_len}]");
        } else {
            info.c_type = normalize_c_type(&info.c_type);
        }
    }
    let stack_renames = build_stack_renames(&raw_local_vars);
    let mut stack_buffer_names = BTreeSet::new();
    for &off in stack_buffer_slots.keys() {
        let raw_name = stack_slot_name(off);
        stack_buffer_names.insert(
            stack_renames
                .get(&raw_name)
                .cloned()
                .unwrap_or_else(|| raw_name.clone()),
        );
        stack_buffer_names.insert(raw_name);
    }
    let protected_calls = BTreeMap::new();
    let catch_scopes = Vec::new();
    let switches = BTreeMap::new();
    let decision_switches = BTreeMap::new();
    let unresolved_call_orders = BTreeSet::new();

    let mut typed_pointer_elems =
        build_typed_pointer_elems(&zir, &inferred_types, &param_map, &ssa_names);
    for buf_name in &stack_buffer_names {
        typed_pointer_elems.insert(buf_name.clone(), (1, true));
    }
    let mut var_c_types: BTreeMap<String, String> = BTreeMap::new();
    for (pname, pty) in &param_decls {
        var_c_types.insert(pname.clone(), normalize_c_type(pty));
    }
    for (reg, pname) in &param_map {
        if let Some(pty) = var_c_types.get(pname).cloned() {
            var_c_types.entry(reg.clone()).or_insert(pty);
        }
    }
    for info in &raw_local_vars {
        if stack_buffer_names.contains(&info.display_name) {
            var_c_types.insert(info.display_name.clone(), "uint8_t *".to_owned());
        } else {
            var_c_types
                .entry(info.display_name.clone())
                .or_insert_with(|| normalize_c_type(&info.c_type));
        }
    }

    let (rpo_order, rpo_pos, ipdom) = compute_rpo_and_ipdom(&zir);
    let empty_uefi_ctx = crate::uefi::UefiModuleContext::default();
    let empty_uefi_calls = BTreeMap::new();
    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        rpo_order,
        rpo_pos,
        ipdom,
        native_block_count,
        protected_calls: &protected_calls,
        catch_scopes: &catch_scopes,
        inlined_exception_scopes: BTreeSet::new(),
        switches: &switches,
        decision_switches: &decision_switches,
        virtual_calls: &calls.virtual_calls,
        param_map,
        struct_fields: local_structs,
        union_fields: BTreeMap::new(),
        array_structs: BTreeMap::new(),
        fixed_struct_arrays: BTreeMap::new(),
        stack_slot_fields: BTreeMap::new(),
        stack_slot_union_fields: BTreeMap::new(),
        global_structs: BTreeMap::new(),
        global_union_fields: BTreeMap::new(),
        global_array_structs: BTreeMap::new(),
        global_fn_ptrs: BTreeMap::new(),
        struct_field_types: BTreeMap::new(),
        packed_struct_fields: BTreeSet::new(),
        var_pointee_types: BTreeMap::new(),
        var_pointer_bias: BTreeMap::new(),
        typed_pointer_elems,
        var_c_types,
        self_param_tys: Vec::new(),
        ret_c_type: ret_c_type.clone(),
        ssa_names,
        use_counts,
        sp_fp_regs_used,
        stack_addrs,
        stack_buffer_offsets: stack_buffer_slots,
        stack_buffer_names,
        callee_save_slots,
        loops,
        loop_header_stack: Vec::new(),
        loop_body_stack: Vec::new(),
        loop_exit_stack: Vec::new(),
        switch_loop_depth: None,
        emitted: BTreeSet::new(),
        stack_renames,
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
        boilerplate_addrs: RefCell::new(BTreeSet::new()),
        inlined_addrs: RefCell::new(BTreeSet::new()),
        dce_elided_addrs: RefCell::new(BTreeSet::new()),
        called_externs: RefCell::new(BTreeMap::new()),
        uefi_ctx: &empty_uefi_ctx,
        uefi_calls: &empty_uefi_calls,
        used_uefi: RefCell::new(crate::uefi::UsedUefiDecls::default()),
    };
    ctx.emit_region(zir.entry, None, None, 1);
    let reachable: BTreeSet<_> = dom
        .idom
        .iter()
        .enumerate()
        .filter_map(|(id, r)| r.map(|_| id))
        .collect();
    let rpo_fallback = ctx.rpo_order.clone();
    for id in rpo_fallback {
        if reachable.contains(&id) && !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    for id in reachable {
        if !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    let pre_cleanup_addrs = collect_event_live_addrs(&ctx.events, &ctx.expressions.borrow());
    let gotos_before = count_block_gotos(&ctx.events) + cross_jump_reverted;
    let (eager_returns_folded, shared_tails_merged, _) = cleanup_control_flow(
        &mut ctx.events,
        &mut ctx.expressions.borrow_mut(),
        true,
        None,
        None,
        invert_predicate,
    );
    {
        let after = collect_event_live_addrs(&ctx.events, &ctx.expressions.borrow());
        let mut elided = ctx.dce_elided_addrs.borrow_mut();
        for addr in pre_cleanup_addrs.difference(&after) {
            elided.insert(*addr);
        }
    }
    let gotos_after = count_block_gotos(&ctx.events);
    let sailr_stats = SailrStats {
        cross_jump_reverted,
        eager_returns_folded,
        shared_tails_merged,
        gotos_before,
        gotos_after,
    };

    let arc_folded_calls = ctx.arc_folded_calls.get();
    let resolved_witness_calls = ctx.resolved_witness_calls.get();
    let mut stack_var_offsets = BTreeMap::new();
    for (&_key, (off, raw_name)) in &ctx.stack_addrs {
        let resolved = ctx.resolve_stack_name(raw_name.clone());
        stack_var_offsets.insert(format!("&{resolved}"), *off);
    }
    prov_input
        .boilerplate_addrs
        .extend(ctx.boilerplate_addrs.into_inner());
    prov_input.inlined_addrs = ctx.inlined_addrs.into_inner();
    prov_input.dce_elided_addrs = ctx.dce_elided_addrs.into_inner();
    let (_struct_fields_post, _union_fields_post) = (ctx.struct_fields, ctx.union_fields);
    let mut var_c_types = ctx.var_c_types;
    let _called_externs = ctx.called_externs.into_inner();
    let mut hir = HirFunction::from_events(
        zir.name.clone(),
        fn_addr,
        ctx.events,
        ctx.expressions.into_inner(),
    )?;
    hir.stack_var_offsets = stack_var_offsets;
    hir.parameters = inferred_types.parameters;
    hir.return_type = inferred_types.return_type;
    hir.declared_signature = false;
    hir.parameter_order = parameter_order;
    hir.return_evidence = return_evidence;
    hir.aggregate_layouts = inferred_types.aggregates;
    align_local_signedness(
        &mut hir,
        &mut var_c_types,
        &mut raw_local_vars,
        &param_decls,
        &ret_c_type,
        empty_field_types(),
    );
    reconcile_hir_c11_types(
        &mut hir,
        &var_c_types,
        &ret_c_type,
        empty_field_types(),
        &BTreeSet::new(),
    );
    let pre_compact_addrs = collect_hir_live_addrs(&hir);
    let compacted_addrs =
        crate::hir::cleanup::compact_hir_stores_and_copies(&mut hir, &var_c_types);
    let post_compact_addrs = collect_hir_live_addrs(&hir);
    crate::hir::cleanup::simplify_redundant_casts(
        &mut hir,
        &var_c_types,
        empty_field_types(),
        &ret_c_type,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        u16::from(zir.architecture.bits() / 8),
        true,
    );
    prov_input.dce_elided_addrs.extend(compacted_addrs);
    prov_input
        .dce_elided_addrs
        .extend(pre_compact_addrs.difference(&post_compact_addrs).copied());
    let _t_render = StageTimer::enter(hir.address, "hir_render_and_locals");
    let (used_idents, has_value_return) = hir.collect_used_idents_and_value_return();

    let mut active_locals = Vec::new();
    let mut declarations = Vec::new();
    let mut seen_decl = BTreeSet::new();
    let mut max_arg: Option<usize> = None;
    for ident in &used_idents {
        if let Some(rest) = ident.strip_prefix("arg")
            && let Ok(idx) = rest.parse::<usize>()
            && idx < 16
        {
            max_arg = Some(max_arg.map_or(idx, |cur| cur.max(idx)));
        }
    }
    if let Some(max_n) = max_arg
        && !(analysis.layout.is_uefi() && analysis.layout.entry == Some(fn_addr))
    {
        for idx in 0..=max_n {
            let name = format!("arg{idx}");
            let already_declared = param_decls.iter().any(|(p, _)| p == &name);
            if !already_declared && (used_idents.contains(&name) || idx >= param_decls.len()) {
                param_decls.push((name, "uint64_t".into()));
            }
        }
    }
    if ret_c_type == "void" && has_value_return {
        ret_c_type = "uint64_t".into();
    }
    let signature = format_fn_header(&ret_c_type, &identifier(&zir.name), &param_decls);
    for info in raw_local_vars {
        let appeared = used_idents.contains(info.display_name.as_str());
        if appeared {
            if let Some(off) = parse_stack_slot_offset(
                info.key
                    .split_once("_w")
                    .map_or(info.key.as_str(), |(b, _)| b),
            ) {
                hir.stack_var_offsets
                    .entry(format!("&{}", info.display_name))
                    .or_insert(off);
            }
            if seen_decl.insert(info.display_name.clone()) {
                declarations.push(hir.statements.len());
                hir.statements.push(crate::hir::HirStatement {
                    address: fn_addr,
                    indent: 1,
                    kind: StatementKind::Declaration {
                        name: info.display_name.clone(),
                        c_type: if info.c_type.contains('[') {
                            info.c_type.clone()
                        } else if matches!(info.c_type.trim(), "void *" | "const void *") {
                            match var_c_types.get(&info.display_name).map(|t| t.trim()) {
                                Some("void *" | "const void *") | None => info.c_type.clone(),
                                Some(other) => normalize_c_type(other),
                            }
                        } else {
                            normalize_c_type(&info.c_type)
                        },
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

    let pseudocode = Pseudocode {
        lines,
        instructions: after,
        blocks: zir.blocks.len(),
        review,
        signature: Some(signature.clone()),
    };
    let provenance = build_provenance(prov_input, &hir, &pseudocode);
    let unresolved_indirect_branches =
        count_unresolved_indirect_branches(&zir, &BTreeSet::new(), &switches, &[]);
    let entry_addr = zir.blocks.get(zir.entry).map_or(0, |b| b.start_address);
    let (status, budget_reason) = finalize_decompile_status(
        analysis,
        arch,
        entry_addr,
        None,
        unimplemented_insns,
        unresolved_indirect_branches,
        has_return_insn,
        &pseudocode,
        &provenance,
    );
    Ok(SsaDecompileResult {
        signature,
        pseudocode,
        status,
        budget_reason,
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
        provenance,
        sailr_stats,
    })
}

pub(super) fn show_chained_seh_transfers(
    events: &mut Vec<Event>,
    body: Range<u64>,
    sites: &[ExceptionSite],
) {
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

pub(super) fn structure_exception_calls(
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

fn fold_rodata_float_loads(analysis: &Analysis, zir: &mut ZirFunction) -> bool {
    let mut fp_consumed: BTreeSet<(Space, u64, u32)> = BTreeSet::new();
    let mut f32_to_f64: BTreeMap<(Space, u64, u32), (u64, u16)> = BTreeMap::new();
    let mut ro_loads: BTreeMap<(Space, u64, u32), (u64, u16)> = BTreeMap::new();

    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.op == Op::Load
                && let [ptr] = insn.inputs.as_slice()
                && ptr.space == Space::Constant
                && let Some(out) = insn.output.as_ref()
                && out.is_ssa_trackable()
                && out.version > 0
                && matches!(out.size, 4 | 8)
                && let Some(sec) = analysis.layout.section(ptr.offset)
                && !sec.writable
                && let Some(end) = ptr.offset.checked_add(u64::from(out.size) - 1)
                && sec.contains_file_address(end)
            {
                ro_loads.insert((out.space, out.offset, out.version), (ptr.offset, out.size));
            }
        }
    }
    if ro_loads.is_empty() {
        return false;
    }

    for block in &zir.blocks {
        for insn in &block.insns {
            let is_fp_use = matches!(
                insn.op,
                Op::FAdd
                    | Op::FSub
                    | Op::FMul
                    | Op::FDiv
                    | Op::FCmp
                    | Op::FloatToInt
                    | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
                    | Op::Arm64Flags(zeus_ir::arm64::FlagOperation::FloatCompare)
            ) || (insn.op == Op::Copy
                && insn
                    .output
                    .as_ref()
                    .and_then(|o| o.name.as_deref())
                    .is_some_and(|n| n.starts_with("st")));
            if is_fp_use {
                for inp in &insn.inputs {
                    if inp.is_ssa_trackable() && inp.version > 0 {
                        fp_consumed.insert((inp.space, inp.offset, inp.version));
                    }
                }
            }
            if insn.op == Op::CallOther
                && insn.note.as_deref() == Some("pcodeop:float2float")
                && let [src] = insn.inputs.as_slice()
                && let Some(out) = insn.output.as_ref()
                && out.size == 8
                && src.size == 4
                && src.is_ssa_trackable()
                && src.version > 0
                && let Some(&(va, 4)) = ro_loads.get(&(src.space, src.offset, src.version))
            {
                f32_to_f64.insert((out.space, out.offset, out.version), (va, 4));
            }
        }
    }

    let read_f64 = |va: u64, size: u16| -> Option<u64> {
        let bytes = analysis.bytes_at(va, usize::from(size));
        if bytes.len() != usize::from(size) {
            return None;
        }
        let val = match size {
            4 => {
                let raw: [u8; 4] = bytes.try_into().ok()?;
                let bits = match analysis.layout.endian {
                    zeus_core::arch::Endian::Little => u32::from_le_bytes(raw),
                    zeus_core::arch::Endian::Big => u32::from_be_bytes(raw),
                };
                f64::from(f32::from_bits(bits))
            }
            8 => {
                let raw: [u8; 8] = bytes.try_into().ok()?;
                let bits = match analysis.layout.endian {
                    zeus_core::arch::Endian::Little => u64::from_le_bytes(raw),
                    zeus_core::arch::Endian::Big => u64::from_be_bytes(raw),
                };
                f64::from_bits(bits)
            }
            _ => return None,
        };
        val.is_finite().then(|| val.to_bits())
    };

    let mut changed = false;
    for block in &mut zir.blocks {
        for insn in &mut block.insns {
            let Some(out) = insn.output.as_ref() else {
                continue;
            };
            if !out.is_ssa_trackable() || out.version == 0 {
                continue;
            }
            let k = (out.space, out.offset, out.version);
            if let Some(&(va, 4)) = f32_to_f64.get(&k)
                && let Some(bits) = read_f64(va, 4)
            {
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(bits, 8)];
                insn.note = Some("rodata_float".into());
                changed = true;
            } else if insn.op == Op::Load
                && let Some(&(va, 8)) = ro_loads.get(&k)
                && fp_consumed.contains(&k)
                && let Some(bits) = read_f64(va, 8)
            {
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(bits, 8)];
                insn.note = Some("rodata_float".into());
                changed = true;
            }
        }
    }
    changed
}

pub(super) fn inline_simd_helper_macro(name: &str) -> Option<String> {
    match name {
        "__inbyte" => Some("#define __inbyte(port) ((uint8_t)((void)(port), 0))".to_owned()),
        "__inword" => Some("#define __inword(port) ((uint16_t)((void)(port), 0))".to_owned()),
        "__indword" => Some("#define __indword(port) ((uint32_t)((void)(port), 0))".to_owned()),
        "__outbyte" => Some("#define __outbyte(port, val) ((void)(port), (void)(val))".to_owned()),
        "__outword" => Some("#define __outword(port, val) ((void)(port), (void)(val))".to_owned()),
        "__outdword" => Some("#define __outdword(port, val) ((void)(port), (void)(val))".to_owned()),
        "__rdtsc" => Some("#define __rdtsc() ((uint64_t)0)".to_owned()),
        "unlifted" => Some("#define unlifted(...) ((void)0)".to_owned()),
        "__xtensa_rsr" => Some("#define __xtensa_rsr(sr) ((uint32_t)((void)(sr), 0))".to_owned()),
        "__xtensa_wsr" => {
            Some("#define __xtensa_wsr(sr, val) ((void)(sr), (void)(val))".to_owned())
        }
        "__xtensa_xsr" => {
            Some("#define __xtensa_xsr(sr, val) ((uint32_t)((void)(sr), (val)))".to_owned())
        }
        "__xtensa_rur" => Some("#define __xtensa_rur(ur) ((uint32_t)((void)(ur), 0))".to_owned()),
        "__xtensa_wur" => {
            Some("#define __xtensa_wur(ur, val) ((void)(ur), (void)(val))".to_owned())
        }
        "__xtensa_rsil" => {
            Some("#define __xtensa_rsil(lvl) ((uint32_t)((void)(lvl), 0))".to_owned())
        }
        "__xtensa_waiti" => Some("#define __xtensa_waiti(lvl) ((void)(lvl))".to_owned()),
        "__xtensa_rotw" => Some("#define __xtensa_rotw(cnt) ((void)(cnt))".to_owned()),
        "__xtensa_break" => Some("#define __xtensa_break(...) ((void)0)".to_owned()),
        "__xtensa_syscall" => Some("#define __xtensa_syscall() ((void)0)".to_owned()),
        "__xtensa_rfi" => Some("#define __xtensa_rfi(lvl) ((void)(lvl))".to_owned()),
        "__xtensa_memw" => Some("#define __xtensa_memw() ((void)0)".to_owned()),
        "__xtensa_nsau" => Some("#define __xtensa_nsau(x) ((uint32_t)((x) ? __builtin_clz((uint32_t)(x)) : 32))".to_owned()),
        "__xtensa_clamps" => Some("#define __xtensa_clamps(x, b) ((int32_t)((void)(b), (x)))".to_owned()),
        "__xtensa_s32c1i" => {
            Some("#define __xtensa_s32c1i(ptr, val) ((uint32_t)((void)(ptr), (val)))".to_owned())
        }
        "rv_csrrw" | "rv_csrrwi" => {
            Some(format!("#define {name}(csr, val) ((uint32_t)((void)(csr), (val)))"))
        }
        "rv_csrrs" | "rv_csrrc" | "rv_csrrsi" | "rv_csrrci" => {
            Some(format!("#define {name}(csr, val) ((uint32_t)((void)(csr), (void)(val), 0))"))
        }
        "rv_ecall" | "rv_ebreak" => Some(format!("#define {name}() ((void)0)")),
        "rv_mulhsu" => Some(
            "#define rv_mulhsu(a, b) ((uint64_t)(((__int128)(int64_t)(a) * (__int128)(uint64_t)(b)) >> 64))".to_owned(),
        ),
        "rv_fcvt_s_d" => Some("#define rv_fcvt_s_d(x) ((float)(double)(x))".to_owned()),
        "rv_fcvt_d_s" => Some("#define rv_fcvt_d_s(x) ((double)(float)(x))".to_owned()),
        "wasm_memory_size" => Some("#define wasm_memory_size() ((uint32_t)1)".to_owned()),
        "wasm_memory_grow" => {
            Some("#define wasm_memory_grow(delta) ((uint32_t)((void)(delta), (uint32_t)-1))".to_owned())
        }
        "wasm_ref_is_null" => {
            Some("#define wasm_ref_is_null(r) ((uint32_t)((r) == UINT32_MAX))".to_owned())
        }
        "wasm_f32_eq" => Some("#define wasm_f32_eq(a, b) ((uint32_t)((float)(a) == (float)(b)))".to_owned()),
        "wasm_f32_ne" => Some("#define wasm_f32_ne(a, b) ((uint32_t)((float)(a) != (float)(b)))".to_owned()),
        "wasm_f32_lt" => Some("#define wasm_f32_lt(a, b) ((uint32_t)((float)(a) < (float)(b)))".to_owned()),
        "wasm_f32_gt" => Some("#define wasm_f32_gt(a, b) ((uint32_t)((float)(a) > (float)(b)))".to_owned()),
        "wasm_f32_le" => Some("#define wasm_f32_le(a, b) ((uint32_t)((float)(a) <= (float)(b)))".to_owned()),
        "wasm_f32_ge" => Some("#define wasm_f32_ge(a, b) ((uint32_t)((float)(a) >= (float)(b)))".to_owned()),
        "wasm_f64_eq" => Some("#define wasm_f64_eq(a, b) ((uint32_t)((double)(a) == (double)(b)))".to_owned()),
        "wasm_f64_ne" => Some("#define wasm_f64_ne(a, b) ((uint32_t)((double)(a) != (double)(b)))".to_owned()),
        "wasm_f64_lt" => Some("#define wasm_f64_lt(a, b) ((uint32_t)((double)(a) < (double)(b)))".to_owned()),
        "wasm_f64_gt" => Some("#define wasm_f64_gt(a, b) ((uint32_t)((double)(a) > (double)(b)))".to_owned()),
        "wasm_f64_le" => Some("#define wasm_f64_le(a, b) ((uint32_t)((double)(a) <= (double)(b)))".to_owned()),
        "wasm_f64_ge" => Some("#define wasm_f64_ge(a, b) ((uint32_t)((double)(a) >= (double)(b)))".to_owned()),
        "wasm_f32_abs" => Some("#define wasm_f32_abs(x) ((float)__builtin_fabsf((float)(x)))".to_owned()),
        "wasm_f32_neg" => Some("#define wasm_f32_neg(x) (-(float)(x))".to_owned()),
        "wasm_f32_ceil" => Some("#define wasm_f32_ceil(x) ((float)__builtin_ceilf((float)(x)))".to_owned()),
        "wasm_f32_floor" => Some("#define wasm_f32_floor(x) ((float)__builtin_floorf((float)(x)))".to_owned()),
        "wasm_f32_trunc" => Some("#define wasm_f32_trunc(x) ((float)__builtin_truncf((float)(x)))".to_owned()),
        "wasm_f32_nearest" => Some("#define wasm_f32_nearest(x) ((float)__builtin_rintf((float)(x)))".to_owned()),
        "wasm_f32_sqrt" => Some("#define wasm_f32_sqrt(x) ((float)__builtin_sqrtf((float)(x)))".to_owned()),
        "wasm_f32_min" => Some("#define wasm_f32_min(a, b) ((float)__builtin_fminf((float)(a), (float)(b)))".to_owned()),
        "wasm_f32_max" => Some("#define wasm_f32_max(a, b) ((float)__builtin_fmaxf((float)(a), (float)(b)))".to_owned()),
        "wasm_f32_copysign" => Some("#define wasm_f32_copysign(a, b) ((float)__builtin_copysignf((float)(a), (float)(b)))".to_owned()),
        "wasm_f32_demote_f64" => Some("#define wasm_f32_demote_f64(x) ((float)(double)(x))".to_owned()),
        "wasm_f64_abs" => Some("#define wasm_f64_abs(x) ((double)__builtin_fabs((double)(x)))".to_owned()),
        "wasm_f64_neg" => Some("#define wasm_f64_neg(x) (-(double)(x))".to_owned()),
        "wasm_f64_ceil" => Some("#define wasm_f64_ceil(x) ((double)__builtin_ceil((double)(x)))".to_owned()),
        "wasm_f64_floor" => Some("#define wasm_f64_floor(x) ((double)__builtin_floor((double)(x)))".to_owned()),
        "wasm_f64_trunc" => Some("#define wasm_f64_trunc(x) ((double)__builtin_trunc((double)(x)))".to_owned()),
        "wasm_f64_nearest" => Some("#define wasm_f64_nearest(x) ((double)__builtin_rint((double)(x)))".to_owned()),
        "wasm_f64_sqrt" => Some("#define wasm_f64_sqrt(x) ((double)__builtin_sqrt((double)(x)))".to_owned()),
        "wasm_f64_min" => Some("#define wasm_f64_min(a, b) ((double)__builtin_fmin((double)(a), (double)(b)))".to_owned()),
        "wasm_f64_max" => Some("#define wasm_f64_max(a, b) ((double)__builtin_fmax((double)(a), (double)(b)))".to_owned()),
        "wasm_f64_copysign" => Some("#define wasm_f64_copysign(a, b) ((double)__builtin_copysign((double)(a), (double)(b)))".to_owned()),
        "wasm_f64_promote_f32" => Some("#define wasm_f64_promote_f32(x) ((double)(float)(x))".to_owned()),
        "wasm_i32_trunc_sat_f32_s" => Some("#define wasm_i32_trunc_sat_f32_s(x) (((float)(x) != (float)(x)) ? (int32_t)0 : ((float)(x) >= 2147483648.0f ? INT32_MAX : ((float)(x) < -2147483648.0f ? INT32_MIN : (int32_t)(float)(x))))".to_owned()),
        "wasm_i32_trunc_sat_f32_u" => Some("#define wasm_i32_trunc_sat_f32_u(x) (((float)(x) != (float)(x) || (float)(x) <= -1.0f) ? (uint32_t)0 : ((float)(x) >= 4294967296.0f ? UINT32_MAX : (uint32_t)(float)(x)))".to_owned()),
        "wasm_i32_trunc_sat_f64_s" => Some("#define wasm_i32_trunc_sat_f64_s(x) (((double)(x) != (double)(x)) ? (int32_t)0 : ((double)(x) >= 2147483647.0 ? INT32_MAX : ((double)(x) <= -2147483648.0 ? INT32_MIN : (int32_t)(double)(x))))".to_owned()),
        "wasm_i32_trunc_sat_f64_u" => Some("#define wasm_i32_trunc_sat_f64_u(x) (((double)(x) != (double)(x) || (double)(x) <= -1.0) ? (uint32_t)0 : ((double)(x) >= 4294967295.0 ? UINT32_MAX : (uint32_t)(double)(x)))".to_owned()),
        "wasm_i64_trunc_sat_f32_s" => Some("#define wasm_i64_trunc_sat_f32_s(x) (((float)(x) != (float)(x)) ? (int64_t)0 : ((float)(x) >= 9223372036854775808.0f ? INT64_MAX : ((float)(x) < -9223372036854775808.0f ? INT64_MIN : (int64_t)(float)(x))))".to_owned()),
        "wasm_i64_trunc_sat_f32_u" => Some("#define wasm_i64_trunc_sat_f32_u(x) (((float)(x) != (float)(x) || (float)(x) <= -1.0f) ? (uint64_t)0 : ((float)(x) >= 18446744073709551616.0f ? UINT64_MAX : (uint64_t)(float)(x)))".to_owned()),
        "wasm_i64_trunc_sat_f64_s" => Some("#define wasm_i64_trunc_sat_f64_s(x) (((double)(x) != (double)(x)) ? (int64_t)0 : ((double)(x) >= 9223372036854775808.0 ? INT64_MAX : ((double)(x) < -9223372036854775808.0 ? INT64_MIN : (int64_t)(double)(x))))".to_owned()),
        "wasm_i64_trunc_sat_f64_u" => Some("#define wasm_i64_trunc_sat_f64_u(x) (((double)(x) != (double)(x) || (double)(x) <= -1.0) ? (uint64_t)0 : ((double)(x) >= 18446744073709551616.0 ? UINT64_MAX : (uint64_t)(double)(x)))".to_owned()),
        "wasm_i32_clz" => Some("#define wasm_i32_clz(x) ((uint32_t)((uint32_t)(x) ? __builtin_clz((uint32_t)(x)) : 32))".to_owned()),
        "wasm_i32_ctz" => Some("#define wasm_i32_ctz(x) ((uint32_t)((uint32_t)(x) ? __builtin_ctz((uint32_t)(x)) : 32))".to_owned()),
        "wasm_i32_popcnt" => Some("#define wasm_i32_popcnt(x) ((uint32_t)__builtin_popcount((uint32_t)(x)))".to_owned()),
        "wasm_i32_rotl" => Some("#define wasm_i32_rotl(x, s) (((uint32_t)(x) << ((uint32_t)(s) & 31u)) | ((uint32_t)(x) >> ((-(uint32_t)(s)) & 31u)))".to_owned()),
        "wasm_i32_rotr" => Some("#define wasm_i32_rotr(x, s) (((uint32_t)(x) >> ((uint32_t)(s) & 31u)) | ((uint32_t)(x) << ((-(uint32_t)(s)) & 31u)))".to_owned()),
        "wasm_i64_clz" => Some("#define wasm_i64_clz(x) ((uint64_t)((uint64_t)(x) ? __builtin_clzll((uint64_t)(x)) : 64))".to_owned()),
        "wasm_i64_ctz" => Some("#define wasm_i64_ctz(x) ((uint64_t)((uint64_t)(x) ? __builtin_ctzll((uint64_t)(x)) : 64))".to_owned()),
        "wasm_i64_popcnt" => Some("#define wasm_i64_popcnt(x) ((uint64_t)__builtin_popcountll((uint64_t)(x)))".to_owned()),
        "wasm_i64_rotl" => Some("#define wasm_i64_rotl(x, s) (((uint64_t)(x) << ((uint64_t)(s) & 63u)) | ((uint64_t)(x) >> ((-(uint64_t)(s)) & 63u)))".to_owned()),
        "wasm_i64_rotr" => Some("#define wasm_i64_rotr(x, s) (((uint64_t)(x) >> ((uint64_t)(s) & 63u)) | ((uint64_t)(x) << ((-(uint64_t)(s)) & 63u)))".to_owned()),
        "float_to_bits" => Some(
            "#define float_to_bits(x) ((union { float f; uint32_t u; }){ .f = (float)(x) }.u)".to_owned(),
        ),
        "float_from_bits" => Some(
            "#define float_from_bits(x) ((union { uint32_t u; float f; }){ .u = (uint32_t)(x) }.f)".to_owned(),
        ),
        "double_to_bits" => Some(
            "#define double_to_bits(x) ((union { double d; uint64_t u; }){ .d = (double)(x) }.u)".to_owned(),
        ),
        "double_from_bits" => Some(
            "#define double_from_bits(x) ((union { uint64_t u; double d; }){ .u = (uint64_t)(x) }.d)".to_owned(),
        ),
        "isunordered" => Some(
            "#define isunordered(x, y) (((x) != (x)) || ((y) != (y)))".to_owned(),
        ),
        "fabs" => Some("#define fabs(x) ((x) < 0.0 ? -(x) : (x))".to_owned()),
        "rint" => Some("#define rint(x) ((double)(int64_t)(x))".to_owned()),
        "_mm_add_epi64" => Some(
            "#define _mm_add_epi64(a, b) ( \\\n    ((unsigned __int128)((uint64_t)(a) + (uint64_t)(b))) | \\\n    ((unsigned __int128)((uint64_t)((unsigned __int128)(a) >> 64) \\\n    + (uint64_t)((unsigned __int128)(b) >> 64)) << 64))".to_owned(),
        ),
        "_mm_sub_epi64" => Some(
            "#define _mm_sub_epi64(a, b) ( \\\n    ((unsigned __int128)((uint64_t)(a) - (uint64_t)(b))) | \\\n    ((unsigned __int128)((uint64_t)((unsigned __int128)(a) >> 64) \\\n    - (uint64_t)((unsigned __int128)(b) >> 64)) << 64))".to_owned(),
        ),
        "_mm_add_epi32" => Some(
            "#define _mm_add_epi32(a, b) ( \\\n    ((unsigned __int128)(uint32_t)((uint32_t)(a) + (uint32_t)(b))) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 32) \\\n    + (uint32_t)((unsigned __int128)(b) >> 32)) << 32) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 64) \\\n    + (uint32_t)((unsigned __int128)(b) >> 64)) << 64) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 96) \\\n    + (uint32_t)((unsigned __int128)(b) >> 96)) << 96))".to_owned(),
        ),
        "_mm_sub_epi32" => Some(
            "#define _mm_sub_epi32(a, b) ( \\\n    ((unsigned __int128)(uint32_t)((uint32_t)(a) - (uint32_t)(b))) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 32) \\\n    - (uint32_t)((unsigned __int128)(b) >> 32)) << 32) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 64) \\\n    - (uint32_t)((unsigned __int128)(b) >> 64)) << 64) | \\\n    ((unsigned __int128)(uint32_t)((uint32_t)((unsigned __int128)(a) >> 96) \\\n    - (uint32_t)((unsigned __int128)(b) >> 96)) << 96))".to_owned(),
        ),
        "_mm_add_epi16" => Some(
            "#define _mm_add_epi16(a, b) ( \\\n    ((unsigned __int128)(uint16_t)((uint16_t)(a) + (uint16_t)(b))) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 16) + (uint16_t)((unsigned __int128)(b) >> 16)) << 16) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 32) + (uint16_t)((unsigned __int128)(b) >> 32)) << 32) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 48) + (uint16_t)((unsigned __int128)(b) >> 48)) << 48) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 64) + (uint16_t)((unsigned __int128)(b) >> 64)) << 64) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 80) + (uint16_t)((unsigned __int128)(b) >> 80)) << 80) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 96) + (uint16_t)((unsigned __int128)(b) >> 96)) << 96) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 112) + (uint16_t)((unsigned __int128)(b) >> 112)) << 112))".to_owned(),
        ),
        "_mm_sub_epi16" => Some(
            "#define _mm_sub_epi16(a, b) ( \\\n    ((unsigned __int128)(uint16_t)((uint16_t)(a) - (uint16_t)(b))) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 16) - (uint16_t)((unsigned __int128)(b) >> 16)) << 16) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 32) - (uint16_t)((unsigned __int128)(b) >> 32)) << 32) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 48) - (uint16_t)((unsigned __int128)(b) >> 48)) << 48) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 64) - (uint16_t)((unsigned __int128)(b) >> 64)) << 64) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 80) - (uint16_t)((unsigned __int128)(b) >> 80)) << 80) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 96) - (uint16_t)((unsigned __int128)(b) >> 96)) << 96) | \\\n    ((unsigned __int128)(uint16_t)((uint16_t)((unsigned __int128)(a) >> 112) - (uint16_t)((unsigned __int128)(b) >> 112)) << 112))".to_owned(),
        ),
        "_mm_cmpeq_epi32" => Some(
            "#define _mm_cmpeq_epi32(a, b) ( \\\n    ((uint32_t)(a) == (uint32_t)(b) ? (unsigned __int128)0xFFFFFFFFULL : 0) | \\\n    ((uint32_t)((unsigned __int128)(a) >> 32) == (uint32_t)((unsigned __int128)(b) >> 32) ? ((unsigned __int128)0xFFFFFFFFULL << 32) : 0) | \\\n    ((uint32_t)((unsigned __int128)(a) >> 64) == (uint32_t)((unsigned __int128)(b) >> 64) ? ((unsigned __int128)0xFFFFFFFFULL << 64) : 0) | \\\n    ((uint32_t)((unsigned __int128)(a) >> 96) == (uint32_t)((unsigned __int128)(b) >> 96) ? ((unsigned __int128)0xFFFFFFFFULL << 96) : 0))".to_owned(),
        ),
        "_mm_cmpgt_epi32" => Some(
            "#define _mm_cmpgt_epi32(a, b) ( \\\n    ((int32_t)(uint32_t)(a) > (int32_t)(uint32_t)(b) ? (unsigned __int128)0xFFFFFFFFULL : 0) | \\\n    ((int32_t)(uint32_t)((unsigned __int128)(a) >> 32) > (int32_t)(uint32_t)((unsigned __int128)(b) >> 32) ? ((unsigned __int128)0xFFFFFFFFULL << 32) : 0) | \\\n    ((int32_t)(uint32_t)((unsigned __int128)(a) >> 64) > (int32_t)(uint32_t)((unsigned __int128)(b) >> 64) ? ((unsigned __int128)0xFFFFFFFFULL << 64) : 0) | \\\n    ((int32_t)(uint32_t)((unsigned __int128)(a) >> 96) > (int32_t)(uint32_t)((unsigned __int128)(b) >> 96) ? ((unsigned __int128)0xFFFFFFFFULL << 96) : 0))".to_owned(),
        ),
        "_mm_unpacklo_epi32" => Some(
            "#define _mm_unpacklo_epi32(a, b) ( \\\n    ((unsigned __int128)(uint32_t)(a)) | \\\n    ((unsigned __int128)(uint32_t)(b) << 32) | \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(a) >> 32) << 64) | \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(b) >> 32) << 96))".to_owned(),
        ),
        "_mm_unpackhi_epi32" => Some(
            "#define _mm_unpackhi_epi32(a, b) ( \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(a) >> 64)) | \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(b) >> 64) << 32) | \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(a) >> 96) << 64) | \\\n    ((unsigned __int128)(uint32_t)((unsigned __int128)(b) >> 96) << 96))".to_owned(),
        ),
        "_mm_unpacklo_epi16" => Some(
            "#define _mm_unpacklo_epi16(a, b) ( \\\n    ((unsigned __int128)(uint16_t)(a)) | \\\n    ((unsigned __int128)(uint16_t)(b) << 16) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 16) << 32) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 16) << 48) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 32) << 64) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 32) << 80) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 48) << 96) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 48) << 112))".to_owned(),
        ),
        "_mm_unpackhi_epi16" => Some(
            "#define _mm_unpackhi_epi16(a, b) ( \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 64)) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 64) << 16) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 80) << 32) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 80) << 48) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 96) << 64) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 96) << 80) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(a) >> 112) << 96) | \\\n    ((unsigned __int128)(uint16_t)((unsigned __int128)(b) >> 112) << 112))".to_owned(),
        ),
        "_mm_shufflelo_epi16" => Some(
            "#define _mm_shufflelo_epi16(v, imm) ( \\\n    (((unsigned __int128)(v) >> (((imm) & 3) * 16)) & 0xFFFFULL) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 2) & 3) * 16)) & 0xFFFFULL) << 16) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 4) & 3) * 16)) & 0xFFFFULL) << 32) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 6) & 3) * 16)) & 0xFFFFULL) << 48) | \\\n    ((unsigned __int128)(v) & ~(((unsigned __int128)1 << 64) - 1)))".to_owned(),
        ),
        "_mm_sll_epi64" => Some(
            "#define _mm_sll_epi64(a, b) ((uint64_t)(b) >= 64 ? (unsigned __int128)0 : ( \\\n    ((unsigned __int128)((uint64_t)(a) << (uint64_t)(b))) | \\\n    ((unsigned __int128)((uint64_t)((unsigned __int128)(a) >> 64) << (uint64_t)(b)) << 64)))".to_owned(),
        ),
        "_mm_srl_epi64" => Some(
            "#define _mm_srl_epi64(a, b) ((uint64_t)(b) >= 64 ? (unsigned __int128)0 : ( \\\n    ((unsigned __int128)((uint64_t)(a) >> (uint64_t)(b))) | \\\n    ((unsigned __int128)((uint64_t)((unsigned __int128)(a) >> 64) >> (uint64_t)(b)) << 64)))".to_owned(),
        ),
        "vector_splat_u8" => Some(
            "#define vector_splat_u8(v) (((unsigned __int128)(uint8_t)(v)) * (((unsigned __int128)0x0101010101010101ULL << 64) | 0x0101010101010101ULL))".to_owned(),
        ),
        "vector_splat_u16" => Some(
            "#define vector_splat_u16(v) (((unsigned __int128)(uint16_t)(v)) * (((unsigned __int128)0x0001000100010001ULL << 64) | 0x0001000100010001ULL))".to_owned(),
        ),
        "vector_splat_u32" => Some(
            "#define vector_splat_u32(v) (((unsigned __int128)(uint32_t)(v)) * (((unsigned __int128)0x0000000100000001ULL << 64) | 0x0000000100000001ULL))".to_owned(),
        ),
        "vector_splat_u64" => Some(
            "#define vector_splat_u64(v) (((unsigned __int128)(uint64_t)(v) << 64) | (uint64_t)(v))".to_owned(),
        ),
        "vector_movemask_u8" => Some(
            "#define vector_movemask_u8(v) ( \\\n    ((uint32_t)((((((uint64_t)(unsigned __int128)(v)) & 0x8080808080808080ULL) \\\n    * 0x0002040810204081ULL) >> 56))) | \\\n    ((uint32_t)((((((uint64_t)((unsigned __int128)(v) >> 64)) & 0x8080808080808080ULL) \\\n    * 0x0002040810204081ULL) >> 56)) << 8))".to_owned(),
        ),
        "_mm_movemask_epi8" => Some(
            "#define _mm_movemask_epi8(v) ((int)( \\\n    ((uint32_t)((((((uint64_t)(unsigned __int128)(v)) & 0x8080808080808080ULL) \\\n    * 0x0002040810204081ULL) >> 56))) | \\\n    ((uint32_t)((((((uint64_t)((unsigned __int128)(v) >> 64)) & 0x8080808080808080ULL) \\\n    * 0x0002040810204081ULL) >> 56)) << 8)))".to_owned(),
        ),
        "_mm_shuffle_epi32" => Some(
            "#define _mm_shuffle_epi32(v, imm) ( \\\n    (((unsigned __int128)(v) >> (((imm) & 3) * 32)) & 0xFFFFFFFFULL) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 2) & 3) * 32)) & 0xFFFFFFFFULL) << 32) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 4) & 3) * 32)) & 0xFFFFFFFFULL) << 64) | \\\n    ((((unsigned __int128)(v) >> ((((imm) >> 6) & 3) * 32)) & 0xFFFFFFFFULL) << 96))".to_owned(),
        ),
        "_mm_slli_si128" => Some(
            "#define _mm_slli_si128(v, n) (((n) >= 16) ? (unsigned __int128)0 : (((unsigned __int128)(v)) << ((n) * 8)))".to_owned(),
        ),
        "_mm_srli_si128" => Some(
            "#define _mm_srli_si128(v, n) (((n) >= 16) ? (unsigned __int128)0 : (((unsigned __int128)(v)) >> ((n) * 8)))".to_owned(),
        ),
        "_mm_and_si128" => Some(
            "#define _mm_and_si128(a, b) (((unsigned __int128)(a)) & ((unsigned __int128)(b)))".to_owned(),
        ),
        "_mm_or_si128" => Some(
            "#define _mm_or_si128(a, b) (((unsigned __int128)(a)) | ((unsigned __int128)(b)))".to_owned(),
        ),
        "_mm_xor_si128" => Some(
            "#define _mm_xor_si128(a, b) (((unsigned __int128)(a)) ^ ((unsigned __int128)(b)))".to_owned(),
        ),
        "_mm_andnot_si128" => Some(
            "#define _mm_andnot_si128(a, b) ((~((unsigned __int128)(a))) & ((unsigned __int128)(b)))".to_owned(),
        ),
        "_mm_unpacklo_epi64" => Some(
            "#define _mm_unpacklo_epi64(a, b) (((unsigned __int128)(uint64_t)(a)) | ((unsigned __int128)(uint64_t)(b) << 64))".to_owned(),
        ),
        "_mm_unpackhi_epi64" => Some(
            "#define _mm_unpackhi_epi64(a, b) (((unsigned __int128)(uint64_t)((unsigned __int128)(a) >> 64)) | ((unsigned __int128)(uint64_t)((unsigned __int128)(b) >> 64) << 64))".to_owned(),
        ),
        "_mm_load_si128" => Some(
            "#define _mm_load_si128(p) (*(const unsigned __int128 *)(const void *)(p))".to_owned(),
        ),
        "_mm_loadu_si128" => Some(
            "#define _mm_loadu_si128(p) (*(const unsigned __int128 *)(const void *)(p))".to_owned(),
        ),
        "_mm_loadl_epi64" => Some(
            "#define _mm_loadl_epi64(p) ((unsigned __int128)(*(const uint64_t *)(const void *)(p)))".to_owned(),
        ),
        "_mm_movelh_ps" => Some(
            "#define _mm_movelh_ps(a, b) (((unsigned __int128)(uint64_t)(a)) | ((unsigned __int128)(uint64_t)(b) << 64))".to_owned(),
        ),
        "_mm_movehl_ps" => Some(
            "#define _mm_movehl_ps(a, b) (((unsigned __int128)(uint64_t)((unsigned __int128)(b) >> 64)) | ((unsigned __int128)(uint64_t)((unsigned __int128)(a) >> 64) << 64))".to_owned(),
        ),
        "_mm_loadh_ps" => Some(
            "#define _mm_loadh_ps(a, p) (((unsigned __int128)(uint64_t)(a)) | ((unsigned __int128)(*(const uint64_t *)(const void *)(p)) << 64))".to_owned(),
        ),
        "_mm_storel_ps" => Some(
            "#define _mm_storel_ps(p, a) (*(uint64_t *)(void *)(p) = (uint64_t)(a))".to_owned(),
        ),
        "_mm_cvtsi32_si128" => Some(
            "#define _mm_cvtsi32_si128(v) ((unsigned __int128)(uint32_t)(uintptr_t)(v))".to_owned(),
        ),
        "_InterlockedExchangeAdd" => Some(
            "#define _InterlockedExchangeAdd(p, v) __atomic_fetch_add((p), (v), __ATOMIC_ACQ_REL)".to_owned(),
        ),
        _ if name.starts_with("vector_shuffle_u32_") => {
            let hex = name.strip_prefix("vector_shuffle_u32_")?;
            let imm = u8::from_str_radix(hex, 16).ok()?;
            let s0 = (imm & 3) * 32;
            let s1 = ((imm >> 2) & 3) * 32;
            let s2 = ((imm >> 4) & 3) * 32;
            let s3 = ((imm >> 6) & 3) * 32;
            if imm == 0 {
                Some(
                    "#define vector_shuffle_u32_00(v) (((unsigned __int128)(uint32_t)(v)) * (((unsigned __int128)0x0000000100000001ULL << 64) | 0x0000000100000001ULL))".to_owned(),
                )
            } else {
                Some(format!(
                    "#define {name}(v) ( \\\n    (((unsigned __int128)(v) >> {s0}) & 0xFFFFFFFFULL) | \\\n    ((((unsigned __int128)(v) >> {s1}) & 0xFFFFFFFFULL) << 32) | \\\n    ((((unsigned __int128)(v) >> {s2}) & 0xFFFFFFFFULL) << 64) | \\\n    ((((unsigned __int128)(v) >> {s3}) & 0xFFFFFFFFULL) << 96))"
                ))
            }
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn retype_locals_post_hir(
    hir: &mut HirFunction,
    param_decls: &[(String, String)],
    raw_local_vars: &mut [LocalVarInfo],
    cast_var_types: &mut BTreeMap<String, String>,
    var_c_types: &mut BTreeMap<String, String>,
    struct_field_types: &mut BTreeMap<(String, String), String>,
    ret_c_type: &str,
    void_ptr_externs: &BTreeSet<String>,
    int_returning_externs: &BTreeSet<String>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
    is_little_endian: bool,
) {
    let param_names: BTreeSet<String> = param_decls.iter().map(|(p, _)| p.clone()).collect();
    let collect_texts = |h: &HirFunction| -> Vec<String> {
        h.statements
            .iter()
            .filter_map(|st| match &st.kind {
                StatementKind::Instruction { instruction } => {
                    Some(instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&h.expressions, instruction)
                    }))
                }
                StatementKind::ConditionalJump { test, .. } => {
                    Some(crate::hir::printer::render_predicate(&h.expressions, test))
                }
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    let mut s = crate::hir::printer::render_region_header(&h.expressions, header);
                    if let Some(pt) = post_test {
                        s.push(' ');
                        s.push_str(&crate::hir::printer::render_predicate(&h.expressions, pt));
                    }
                    Some(s)
                }
                _ => None,
            })
            .collect()
    };
    let has_word = |hay: &str, w: &str| -> bool {
        let mut from = 0usize;
        while let Some(rel) = hay[from..].find(w) {
            let pos = from + rel;
            let end = pos + w.len();
            let b_ok = pos == 0
                || (!hay.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && hay.as_bytes()[pos - 1] != b'_');
            let a_ok = end == hay.len()
                || (!hay.as_bytes()[end].is_ascii_alphanumeric() && hay.as_bytes()[end] != b'_');
            if b_ok && a_ok {
                return true;
            }
            from = pos + w.len();
        }
        false
    };
    let replace_word = |hay: &str, w: &str, repl: &str| -> String {
        let mut out = String::with_capacity(hay.len());
        let mut cur = 0usize;
        while let Some(rel) = hay[cur..].find(w) {
            let pos = cur + rel;
            let end = pos + w.len();
            let b_ok = pos == 0
                || (!hay.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && hay.as_bytes()[pos - 1] != b'_');
            let a_ok = end == hay.len()
                || (!hay.as_bytes()[end].is_ascii_alphanumeric() && hay.as_bytes()[end] != b'_');
            out.push_str(&hay[cur..pos]);
            if b_ok && a_ok {
                out.push_str(repl);
            } else {
                out.push_str(w);
            }
            cur = end;
        }
        out.push_str(&hay[cur..]);
        out
    };
    let parse_u64_lit_local = |tok: &str| -> Option<u64> {
        let t = tok.trim();
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .or_else(|| t.parse::<u64>().ok())
    };
    let is_safe_bare_call_arg = |before: &str, after: &str| -> bool {
        if !(after.starts_with(',') || after.starts_with(')')) {
            return false;
        }
        let mut depth = 0i32;
        let bytes = before.as_bytes();
        let mut open_pos = None;
        let mut k = bytes.len();
        while k > 0 {
            k -= 1;
            match bytes[k] {
                b')' => depth += 1,
                b'(' => {
                    if depth == 0 {
                        open_pos = Some(k);
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        let Some(op) = open_pos else {
            return false;
        };
        let fname = before[..op]
            .trim_end()
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        !fname.is_empty()
            && (unprototyped_externs.contains(fname)
                || matches!(fname, "memcpy" | "memmove" | "memset" | "memcmp" | "free"))
    };
    let rewrite_all_insns = |h: &mut HirFunction, f: &dyn Fn(&str) -> String| {
        for st in &mut h.statements {
            if let StatementKind::Instruction { instruction } = &mut st.kind {
                let orig = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&h.expressions, instruction)
                });
                let next = f(&orig);
                if next != orig {
                    instruction.format_override = Some(next);
                }
            }
        }
    };

    let all_stmt_texts = collect_texts(hir);
    let all_stmt_ident_idx = build_ident_line_index(&all_stmt_texts);
    let non_insn_texts: Vec<String> = hir
        .statements
        .iter()
        .filter_map(|st| match &st.kind {
            StatementKind::ConditionalJump { test, .. } => Some(
                crate::hir::printer::render_predicate(&hir.expressions, test),
            ),
            StatementKind::Region {
                header, post_test, ..
            } => {
                let mut s = crate::hir::printer::render_region_header(&hir.expressions, header);
                if let Some(pt) = post_test {
                    s.push(' ');
                    s.push_str(&crate::hir::printer::render_predicate(&hir.expressions, pt));
                }
                Some(s)
            }
            _ => None,
        })
        .collect();
    let non_insn_ident_idx = build_ident_line_index(&non_insn_texts);

    let ptr_retype_cands: Vec<String> = raw_local_vars
        .iter()
        .filter(|i| !param_names.contains(&i.display_name) && i.c_type.trim() == "uint8_t *")
        .map(|i| i.display_name.clone())
        .collect();
    let mut retyped_any = false;
    let mutating_libc_fns: &[&str] = &[
        "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "sprintf",
        "snprintf", "free",
    ];
    for v in &ptr_retype_cands {
        let mut deref_w: Option<u16> = None;
        let mut deref_u_hits = 0usize;
        let mut deref_s_hits = 0usize;
        let mut any_deref = false;
        let mut any_arith = false;
        let mut any_write_through = false;
        let mut scaled_arith_ok = true;
        let mut scaled_offsets: Vec<u64> = Vec::new();
        let mut struct_src_ty: Option<String> = None;
        let mut struct_assign_hits = 0usize;
        let mut opaque_src_const = false;
        let mut opaque_src_hits = 0usize;
        let mut const_u8_src_hits = 0usize;
        let mut ok_const_u8 = true;
        let mut ok_struct = true;
        let mut ok_opaque = true;
        let mut ok_same_w = true;
        let addr_pat = format!("&{v}");
        let idx_pat = format!("{v}[");
        let mut all_assign_rhs: Vec<String> = Vec::new();
        // If `v` appears in non-instruction predicates, only keep ok_same_w if all such uses are null compares.
        let non_insn_lines = non_insn_ident_idx
            .get(v.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let non_insn_has_v = !non_insn_lines.is_empty();
        if non_insn_has_v {
            let safe_non_insn = non_insn_lines.iter().all(|&li| {
                let t = &non_insn_texts[li];
                let stripped = t
                    .replace(&format!("{v} == 0"), "")
                    .replace(&format!("{v} != 0"), "")
                    .replace(&format!("{v} == NULL"), "")
                    .replace(&format!("{v} != NULL"), "");
                !has_word(&stripped, v)
            });
            if !safe_non_insn {
                ok_same_w = false;
                ok_struct = false;
                ok_opaque = false;
            }
        }
        for &li in all_stmt_ident_idx
            .get(v.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let txt = &all_stmt_texts[li];
            if has_word(txt, &addr_pat) {
                ok_const_u8 = false;
                ok_struct = false;
                ok_opaque = false;
                ok_same_w = false;
                break;
            }
            if txt.contains(&idx_pat) {
                ok_struct = false;
                ok_opaque = false;
                ok_same_w = false;
                if let Some(pos) = txt.find(&idx_pat)
                    && let Some(cb) = txt[pos..].find(']')
                {
                    let aft = txt[pos + cb + 1..].trim_start();
                    if (aft.starts_with('=') && !aft.starts_with("=="))
                        || aft.starts_with("+=")
                        || aft.starts_with("-=")
                        || aft.starts_with("++")
                        || aft.starts_with("--")
                    {
                        any_write_through = true;
                        ok_const_u8 = false;
                    }
                }
            }
            if txt.contains(&format!("{v}++")) || txt.contains(&format!("{v}--")) {
                ok_struct = false;
                ok_opaque = false;
                ok_same_w = false;
                scaled_arith_ok = false;
            }
            for op_assign in ["+=", "-="] {
                let pat_op = format!("{v} {op_assign} ");
                if let Some(pos) = txt.find(&pat_op) {
                    let rhs_tok = txt[pos + pat_op.len()..]
                        .split([';', ',', ')'])
                        .next()
                        .unwrap_or("")
                        .trim();
                    if let Some(k) = parse_u64_lit_local(rhs_tok) {
                        scaled_offsets.push(k);
                    } else {
                        scaled_arith_ok = false;
                    }
                    ok_struct = false;
                    ok_opaque = false;
                }
            }
            if txt.contains(&format!("{v} + ")) || txt.contains(&format!("{v} - ")) {
                any_arith = true;
                ok_opaque = false;
            }
            let mut cur = 0usize;
            while let Some(rel) = txt[cur..].find(v.as_str()) {
                let pos = cur + rel;
                let end = pos + v.len();
                let b_ok = pos == 0
                    || (!txt.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && txt.as_bytes()[pos - 1] != b'_');
                let a_ok = end == txt.len()
                    || (!txt.as_bytes()[end].is_ascii_alphanumeric()
                        && txt.as_bytes()[end] != b'_');
                cur = end;
                if !(b_ok && a_ok) {
                    continue;
                }
                let before = txt[..pos].trim_end();
                let after = txt[end..].trim_start();
                if (before.ends_with('*') || before.ends_with("*)") || before.ends_with("*)("))
                    && let Some(eq_pos) = txt.find('=')
                    && eq_pos > end
                    && !txt[eq_pos..].starts_with("==")
                    && txt[..eq_pos].contains(v.as_str())
                    && txt.trim_start().starts_with('*')
                {
                    any_write_through = true;
                    ok_const_u8 = false;
                }
                for mfn in mutating_libc_fns {
                    if let Some(cp) = before.rfind(&format!("{mfn}("))
                        && !before[cp + mfn.len() + 1..].contains(')')
                    {
                        let arg_chunk = &before[cp + mfn.len() + 1..];
                        if !arg_chunk.contains(',') {
                            ok_const_u8 = false;
                        }
                    }
                }
                if before.ends_with('*')
                    && !before[..before.len() - 1]
                        .trim_end()
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']'))
                {
                    any_deref = true;
                    ok_opaque = false;
                    ok_same_w = false;
                }
                let mut matched_w = false;
                let is_paren_add = before.ends_with('(') && after.starts_with("+ ");
                let mut paren_off_opt: Option<u64> = None;
                let before_for_cast = if is_paren_add {
                    if let Some(r_close) = after[2..].find(')') {
                        paren_off_opt = parse_u64_lit_local(after[2..2 + r_close].trim());
                    }
                    before[..before.len() - 1].trim_end()
                } else {
                    before
                };
                for (ty, wb, is_signed) in [
                    ("uint64_t *", 8u16, false),
                    ("int64_t *", 8u16, true),
                    ("uint32_t *", 4u16, false),
                    ("int32_t *", 4u16, true),
                    ("uint16_t *", 2u16, false),
                    ("int16_t *", 2u16, true),
                ] {
                    if before_for_cast.ends_with(&format!("*({ty})")) {
                        if is_paren_add {
                            if let Some(off_val) = paren_off_opt {
                                if off_val % u64::from(wb) != 0 {
                                    ok_same_w = false;
                                } else {
                                    scaled_offsets.push(off_val);
                                }
                            } else {
                                ok_same_w = false;
                            }
                        }
                        any_deref = true;
                        ok_opaque = false;
                        if deref_w.is_some_and(|prev| prev != wb) {
                            ok_same_w = false;
                        } else {
                            deref_w = Some(wb);
                            if is_signed {
                                deref_s_hits += 1;
                            } else {
                                deref_u_hits += 1;
                            }
                        }
                        matched_w = true;
                        break;
                    }
                }
                if before_for_cast.ends_with("*(uint8_t *)")
                    || before_for_cast.ends_with("*(int8_t *)")
                {
                    any_deref = true;
                    ok_opaque = false;
                    ok_same_w = false;
                }
                if matched_w
                    || after.starts_with('[')
                    || after.starts_with("+= ")
                    || after.starts_with("-= ")
                {
                    continue;
                }
                let is_null_cmp = after.starts_with("== 0")
                    || after.starts_with("!= 0")
                    || after.starts_with("== NULL")
                    || after.starts_with("!= NULL");
                if is_null_cmp {
                    continue;
                }
                let is_assign_lhs = after.starts_with("= ") && !after.starts_with("==");
                if is_assign_lhs {
                    let rhs = after[2..].trim().trim_end_matches(';').trim();
                    all_assign_rhs.push(rhs.to_owned());
                    if let Some(inner) = rhs.strip_prefix("(uint8_t *)") {
                        let in_t = inner.trim().trim_start_matches('(').trim_end_matches(')');
                        let base_in = in_t.split(['+', '-', '[']).next().unwrap_or(in_t).trim();
                        if let Some(sty) = cast_var_types.get(base_in) {
                            let st = sty.trim();
                            if st == "const uint8_t *"
                                || st == "const char *"
                                || st.starts_with("const uint8_t[")
                            {
                                const_u8_src_hits += 1;
                            } else if !matches!(st, "uint8_t *" | "char *")
                                && !st.starts_with("uint8_t[")
                            {
                                ok_const_u8 = false;
                            }
                            if in_t == base_in
                                && st.starts_with("struct auto_s_")
                                && st.ends_with('*')
                            {
                                if struct_src_ty.as_deref().is_some_and(|p| p != st) {
                                    ok_struct = false;
                                } else {
                                    struct_src_ty = Some(st.to_owned());
                                    struct_assign_hits += 1;
                                }
                                opaque_src_hits += 1;
                            } else if in_t == base_in && st.ends_with('*') && !st.contains("(*)") {
                                ok_struct = false;
                                if st.starts_with("const ") {
                                    opaque_src_const = true;
                                }
                                opaque_src_hits += 1;
                            } else {
                                ok_struct = false;
                                ok_opaque = false;
                            }
                        } else {
                            ok_const_u8 = false;
                            ok_struct = false;
                            ok_opaque = false;
                        }
                    } else if !matches!(rhs, "0" | "NULL") {
                        let rhs_base = rhs.split(['+', '-', '[']).next().unwrap_or(rhs).trim();
                        let rhs_is_u8 = cast_var_types
                            .get(rhs_base)
                            .is_some_and(|t| matches!(t.trim(), "uint8_t *" | "const uint8_t *"));
                        if !rhs_is_u8 {
                            ok_const_u8 = false;
                        }
                        ok_struct = false;
                        ok_opaque = false;
                    }
                    continue;
                }
                // Bare call argument to unprototyped weak extern or `void *` libc call is safe for `T *`.
                if is_safe_bare_call_arg(before, after) {
                    ok_opaque = false;
                    ok_struct = false;
                    continue;
                }
                ok_opaque = false;
                ok_struct = false;
                ok_same_w = false;
                if !before.ends_with("*(uint8_t *)")
                    && !before.ends_with("*(const uint8_t *)")
                    && !before.ends_with("*(int8_t *)")
                    && !before.ends_with("(uint8_t *)")
                    && !after.starts_with("+ ")
                    && !after.starts_with("- ")
                    && !after.starts_with("== ")
                    && !after.starts_with("!= ")
                    && !after.starts_with("< ")
                    && !after.starts_with("> ")
                    && !after.starts_with("<= ")
                    && !after.starts_with(">= ")
                {
                    ok_const_u8 = false;
                }
            }
        }
        // Priority 1: Uniform-width pointer promotion (`uint8_t *` -> `T *`).
        let total_derefs = deref_u_hits + deref_s_hits;
        if ok_same_w
            && scaled_arith_ok
            && total_derefs >= 2
            && let Some(wb) = deref_w
            && scaled_offsets.iter().all(|o| o % u64::from(wb) == 0)
        {
            let (maj_ty, _maj_scalar, min_ty, min_scalar) = match (wb, deref_u_hits >= deref_s_hits)
            {
                (8, true) => ("uint64_t *", "uint64_t", "int64_t *", "int64_t"),
                (8, false) => ("int64_t *", "int64_t", "uint64_t *", "uint64_t"),
                (4, true) => ("uint32_t *", "uint32_t", "int32_t *", "int32_t"),
                (4, false) => ("int32_t *", "int32_t", "uint32_t *", "uint32_t"),
                (2, true) => ("uint16_t *", "uint16_t", "int16_t *", "int16_t"),
                _ => ("int16_t *", "int16_t", "uint16_t *", "uint16_t"),
            };
            let assign_casts_needed = all_assign_rhs
                .iter()
                .filter(|r| {
                    !matches!(r.as_str(), "0" | "NULL") && !r.starts_with(&format!("({maj_ty})"))
                })
                .count();
            let maj_hits = deref_u_hits.max(deref_s_hits);
            if maj_hits >= 2
                && (assign_casts_needed == 0 || total_derefs > assign_casts_needed + 1)
                && !all_assign_rhs.iter().any(|r| r.contains("const "))
            {
                let maj_deref_pat = format!("*({maj_ty}){v}");
                let min_deref_pat = format!("*({min_ty}){v}");
                let maj_off_pat = format!("*({maj_ty})({v} + ");
                let min_off_pat = format!("*({min_ty})({v} + ");
                let repl_deref = format!("*{v}");
                cast_var_types.insert(v.clone(), maj_ty.to_owned());
                var_c_types.insert(v.clone(), maj_ty.to_owned());
                for info in raw_local_vars.iter_mut() {
                    if info.display_name == *v {
                        info.c_type = maj_ty.to_owned();
                    }
                }
                let rewrite_off = |src: &str, pat: &str, is_min: bool| -> String {
                    let mut out = src.to_owned();
                    let mut sf = 0usize;
                    while let Some(rel) = out[sf..].find(pat) {
                        let pos = sf + rel;
                        let o_start = pos + pat.len();
                        if let Some(c_rel) = out[o_start..].find(')')
                            && let Some(off_val) =
                                parse_u64_lit_local(&out[o_start..o_start + c_rel])
                            && off_val % u64::from(wb) == 0
                        {
                            let idx = off_val / u64::from(wb);
                            let base_acc = if idx == 0 {
                                format!("*{v}")
                            } else {
                                format!("{v}[{idx}]")
                            };
                            let is_lhs = out[..pos].trim().is_empty()
                                && out[o_start + c_rel + 1..].trim_start().starts_with('=')
                                && !out[o_start + c_rel + 1..].trim_start().starts_with("==");
                            let repl = if is_min && !is_lhs {
                                format!("({min_scalar}){base_acc}")
                            } else {
                                base_acc
                            };
                            out.replace_range(pos..o_start + c_rel + 1, &repl);
                            sf = pos + repl.len();
                            continue;
                        }
                        sf = o_start;
                    }
                    out
                };
                rewrite_all_insns(hir, &|orig: &str| {
                    let mut cur = orig.to_owned();
                    if cur.contains(&maj_off_pat) {
                        cur = rewrite_off(&cur, &maj_off_pat, false);
                    }
                    if cur.contains(&min_off_pat) {
                        cur = rewrite_off(&cur, &min_off_pat, true);
                    }
                    if cur.contains(&maj_deref_pat) {
                        cur = replace_word(&cur, &maj_deref_pat, &repl_deref);
                    }
                    if cur.contains(&min_deref_pat) {
                        let is_lhs = cur.trim_start().starts_with(&min_deref_pat)
                            && cur
                                .trim_start()
                                .strip_prefix(&min_deref_pat)
                                .is_some_and(|r| {
                                    let rt = r.trim_start();
                                    rt.starts_with('=') && !rt.starts_with("==")
                                });
                        let repl = if is_lhs {
                            repl_deref.clone()
                        } else {
                            format!("({min_scalar})*{v}")
                        };
                        cur = replace_word(&cur, &min_deref_pat, &repl);
                    }
                    for op_a in ["+=", "-="] {
                        let op_pat = format!("{v} {op_a} ");
                        if cur.trim_start().starts_with(&op_pat)
                            && let Some(pos) = cur.find(&op_pat)
                        {
                            let rest_end = cur[pos + op_pat.len()..]
                                .find(';')
                                .unwrap_or(cur.len() - (pos + op_pat.len()));
                            let lit = cur[pos + op_pat.len()..pos + op_pat.len() + rest_end].trim();
                            if let Some(k) = parse_u64_lit_local(lit)
                                && k % u64::from(wb) == 0
                            {
                                let repl = format!("{v} {op_a} {}", k / u64::from(wb));
                                cur.replace_range(pos..pos + op_pat.len() + rest_end, &repl);
                            }
                        }
                    }
                    let asgn_pat = format!("{v} = ");
                    if let Some(pos) = cur.find(&asgn_pat)
                        && cur[..pos].trim().is_empty()
                    {
                        let semi = cur[pos + asgn_pat.len()..].ends_with(';');
                        let rhs_raw = cur[pos + asgn_pat.len()..]
                            .trim()
                            .trim_end_matches(';')
                            .trim();
                        if !matches!(rhs_raw, "0" | "NULL")
                            && !rhs_raw.starts_with(&format!("({maj_ty})"))
                        {
                            let inner = rhs_raw
                                .strip_prefix("(uint8_t *)")
                                .unwrap_or(rhs_raw)
                                .trim();
                            let new_rhs = format!("({maj_ty}){inner}");
                            cur = if semi {
                                format!("{v} = {new_rhs};")
                            } else {
                                format!("{v} = {new_rhs}")
                            };
                        }
                    }
                    cur
                });
                retyped_any = true;
                continue;
            }
        }
        // Priority 1b: Read-only `uint8_t *` initialized from `const uint8_t *` -> `const uint8_t *`.
        if ok_const_u8 && !any_write_through && const_u8_src_hits >= 1 {
            cast_var_types.insert(v.clone(), "const uint8_t *".to_owned());
            var_c_types.insert(v.clone(), "const uint8_t *".to_owned());
            for info in raw_local_vars.iter_mut() {
                if info.display_name == *v {
                    info.c_type = "const uint8_t *".to_owned();
                }
            }
            let pat = format!("{v} = (uint8_t *)");
            let repl = format!("{v} = ");
            rewrite_all_insns(hir, &|orig: &str| {
                if orig.contains(&pat) {
                    orig.replace(&pat, &repl)
                } else {
                    orig.to_owned()
                }
            });
            retyped_any = true;
            continue;
        }
        // Priority 2: Opaque `uint8_t *` -> `void *` / `const void *`.
        if ok_opaque && !any_deref && !any_arith && opaque_src_hits >= 1 {
            let new_ty = if opaque_src_const {
                "const void *"
            } else {
                "void *"
            };
            cast_var_types.insert(v.clone(), new_ty.to_owned());
            var_c_types.insert(v.clone(), new_ty.to_owned());
            for info in raw_local_vars.iter_mut() {
                if info.display_name == *v {
                    info.c_type = new_ty.to_owned();
                }
            }
            let pat = format!("{v} = (uint8_t *)");
            let repl = format!("{v} = ");
            rewrite_all_insns(hir, &|orig: &str| {
                if orig.contains(&pat) {
                    orig.replace(&pat, &repl)
                } else {
                    orig.to_owned()
                }
            });
            retyped_any = true;
            continue;
        }
        // Priority 3: Struct-copy local with zero deref/arith.
        if ok_struct
            && !any_deref
            && !any_arith
            && struct_assign_hits >= 1
            && let Some(sty) = struct_src_ty
        {
            cast_var_types.insert(v.clone(), sty.clone());
            var_c_types.insert(v.clone(), sty.clone());
            for info in raw_local_vars.iter_mut() {
                if info.display_name == *v {
                    info.c_type = sty.clone();
                }
            }
            let pat = format!("{v} = (uint8_t *)");
            let repl = format!("{v} = ");
            rewrite_all_insns(hir, &|orig: &str| {
                if orig.contains(&pat) {
                    orig.replace(&pat, &repl)
                } else {
                    orig.to_owned()
                }
            });
            retyped_any = true;
        }
    }

    // Pass 1B+: Promote existing `void *` locals whose non-null initializers are all `const` pointers
    // (including `(uint8_t *)const_ptr` and ternary `(cond) ? 0 : (uint8_t *)const_ptr`) to `const void *`.
    {
        let vp_texts = collect_texts(hir);
        let vp_idx = build_ident_line_index(&vp_texts);
        let vp_cands: Vec<String> = raw_local_vars
            .iter()
            .filter(|i| !param_names.contains(&i.display_name) && i.c_type.trim() == "void *")
            .map(|i| i.display_name.clone())
            .collect();
        let is_const_ptr_rhs_atom = |atom: &str, vt: &BTreeMap<String, String>| -> bool {
            let a = atom
                .split("/*")
                .next()
                .unwrap_or(atom)
                .split("//")
                .next()
                .unwrap_or(atom)
                .trim();
            let a = crate::hir::printer::strip_outer_parens(a).trim();
            if matches!(a, "0" | "NULL") {
                return true;
            }
            let a = a
                .strip_prefix("(uint8_t *)")
                .or_else(|| a.strip_prefix("(const uint8_t *)"))
                .or_else(|| a.strip_prefix("(char *)"))
                .or_else(|| a.strip_prefix("(const char *)"))
                .or_else(|| a.strip_prefix("(const void *)"))
                .map(|r| crate::hir::printer::strip_outer_parens(r).trim())
                .unwrap_or(a);
            if a.starts_with('"') || (a.starts_with("strerror(") && a.ends_with(')')) {
                return true;
            }
            crate::ssa_decompile::types_structs::expr_c_type_with_fields(a, vt, struct_field_types)
                .is_some_and(|t| {
                    t.trim_start().starts_with("const ")
                        && crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                })
        };
        let mut const_promoted: Vec<String> = Vec::new();
        for v in vp_cands {
            let mut const_hits = 0usize;
            let mut ok = true;
            for &li in vp_idx.get(v.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                let txt = vp_texts[li].trim();
                if (txt.starts_with("return ") && has_word(txt, &v))
                    || (txt.contains("free(") && has_word(txt, &v))
                    || txt.contains(&format!("*{v}"))
                    || txt.contains(&format!("{v}["))
                    || txt.contains(&format!("{v}->"))
                {
                    ok = false;
                    break;
                }
                let uses_in_arg0 = |hay: &str, mfn: &str, ident: &str| -> bool {
                    let needle = format!("{mfn}(");
                    let mut sf = 0usize;
                    while let Some(rel) = hay[sf..].find(&needle) {
                        let pos = sf + rel;
                        let b_ok = pos == 0
                            || !(hay.as_bytes()[pos - 1].is_ascii_alphanumeric()
                                || hay.as_bytes()[pos - 1] == b'_');
                        let arg_start = pos + needle.len();
                        if b_ok {
                            let mut depth = 0usize;
                            let mut arg_end = hay.len();
                            for (off, b) in hay[arg_start..].bytes().enumerate() {
                                match b {
                                    b'(' => depth += 1,
                                    b')' => {
                                        if depth == 0 {
                                            arg_end = arg_start + off;
                                            break;
                                        }
                                        depth -= 1;
                                    }
                                    b',' if depth == 0 => {
                                        arg_end = arg_start + off;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            if has_word(&hay[arg_start..arg_end], ident) {
                                return true;
                            }
                        }
                        sf = arg_start;
                    }
                    false
                };
                for mfn in mutating_libc_fns {
                    if uses_in_arg0(txt, mfn, &v) {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                if let Some((lhs, rhs)) = split_top_level_assign(txt)
                    && lhs.trim() == v
                {
                    let rt =
                        crate::hir::printer::strip_outer_parens(rhs.trim_end_matches(';').trim())
                            .trim();
                    if let Some((_, arms)) = rt.split_once('?')
                        && let Some((a1, a2)) = arms.split_once(':')
                    {
                        if is_const_ptr_rhs_atom(a1, cast_var_types)
                            && is_const_ptr_rhs_atom(a2, cast_var_types)
                        {
                            if !matches!(a1.trim(), "0" | "NULL")
                                || !matches!(a2.trim(), "0" | "NULL")
                            {
                                const_hits += 1;
                            }
                            continue;
                        }
                        ok = false;
                        break;
                    }
                    if matches!(rt, "0" | "NULL") {
                        continue;
                    }
                    if is_const_ptr_rhs_atom(rt, cast_var_types) {
                        const_hits += 1;
                        continue;
                    }
                    ok = false;
                    break;
                }
            }
            if ok && const_hits >= 1 {
                cast_var_types.insert(v.clone(), "const void *".to_owned());
                var_c_types.insert(v.clone(), "const void *".to_owned());
                for info in raw_local_vars.iter_mut() {
                    if info.display_name == v {
                        info.c_type = "const void *".to_owned();
                    }
                }
                const_promoted.push(v);
            }
        }
        if !const_promoted.is_empty() {
            rewrite_all_insns(hir, &|orig: &str| {
                let mut cur = orig.to_owned();
                for v in &const_promoted {
                    if let Some((lhs, _)) = split_top_level_assign(&cur)
                        && lhs.trim() == v
                    {
                        let pat = format!("{v} = (uint8_t *)");
                        if cur.contains(&pat) {
                            cur = cur.replace(&pat, &format!("{v} = "));
                        }
                        if cur.contains("? (uint8_t *)") {
                            cur = cur.replace("? (uint8_t *)", "? ");
                        }
                        if cur.contains(": (uint8_t *)") {
                            cur = cur.replace(": (uint8_t *)", ": ");
                        }
                    }
                }
                cur
            });
            retyped_any = true;
        }
    }

    // Pass 1C: Narrow `uint64_t` / `int64_t` locals strictly used as 32-bit values,
    // and align `uint32_t` <-> `int32_t` signedness when strictly unambiguous.
    let all_stmt_texts_int = collect_texts(hir);
    let all_stmt_int_idx = build_ident_line_index(&all_stmt_texts_int);
    let int_cands: Vec<(String, String)> = raw_local_vars
        .iter()
        .filter(|i| {
            !param_names.contains(&i.display_name)
                && matches!(
                    i.c_type.trim(),
                    "uint64_t" | "int64_t" | "uintptr_t" | "uint32_t" | "int32_t"
                )
        })
        .map(|i| (i.display_name.clone(), i.c_type.trim().to_owned()))
        .collect();
    for (v, old_ty) in int_cands {
        if matches!(old_ty.as_str(), "uint64_t" | "int64_t" | "uintptr_t") {
            let mut u32_casts = 0usize;
            let mut i32_casts = 0usize;
            let mut safe = true;
            let mut has_unprototyped_call_assign = false;
            let mut has_return_v = false;
            let ret_is_int = matches!(
                ret_c_type.trim(),
                "int32_t" | "uint32_t" | "int64_t" | "uint64_t" | "int" | "unsigned int"
            );
            let ret_is_64 = matches!(ret_c_type.trim(), "int64_t" | "uint64_t");
            let parse_call_ident = |expr: &str| -> Option<String> {
                let e = crate::hir::printer::strip_outer_parens(expr).trim();
                let (name, _) = e.split_once('(')?;
                let n = name.trim();
                (!n.is_empty()
                    && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && e.ends_with(')'))
                .then(|| n.to_owned())
            };
            let mut saw_u64_cast_on_v = false;
            for &li in all_stmt_int_idx
                .get(v.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let txt = &all_stmt_texts_int[li];
                if txt.contains(&format!("(uint64_t){v}")) {
                    saw_u64_cast_on_v = true;
                }
                if txt.contains(&format!("&{v}"))
                    || txt.contains(&format!("(uintptr_t){v}"))
                    || txt.contains(&format!("(int64_t){v}"))
                    || txt.contains(&format!("*){v}"))
                    || txt.contains(&format!("*){v} "))
                    || txt.contains(&format!("{v} << 3"))
                    || txt.contains(&format!("{v} << 4"))
                    || txt.contains(&format!("{v} << 5"))
                    || txt.contains(&format!("{v} << 6"))
                    || txt.contains(&format!("{v} >> 3"))
                    || txt.contains(&format!("{v} >> 4"))
                    || txt.contains(&format!("{v} >> 5"))
                    || txt.contains(&format!("{v} >> 6"))
                {
                    safe = false;
                    break;
                }
                if txt.contains(&format!("return {v};")) {
                    if !ret_is_int {
                        safe = false;
                        break;
                    }
                    has_return_v = true;
                }
                let t = txt.trim();
                if let Some(rest) = t.strip_prefix(&format!("{v} = ")) {
                    let rhs = rest.trim_end_matches(';').trim();
                    let rhs_cast_32 = rhs.starts_with("(int32_t)")
                        || rhs.starts_with("(uint32_t)")
                        || rhs.starts_with("*(int32_t *)")
                        || rhs.starts_with("*(uint32_t *)")
                        || rhs.starts_with("*(uint16_t *)")
                        || rhs.starts_with("*(int16_t *)")
                        || rhs.starts_with("*(uint8_t *)")
                        || rhs.starts_with("*(int8_t *)");
                    let rhs_ty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        rhs,
                        cast_var_types,
                        struct_field_types,
                    );
                    let is_32_rhs = rhs_cast_32
                        || rhs_ty.as_deref().is_some_and(|rt| {
                            matches!(
                                rt.trim(),
                                "uint8_t"
                                    | "int8_t"
                                    | "uint16_t"
                                    | "int16_t"
                                    | "uint32_t"
                                    | "int32_t"
                                    | "bool"
                                    | "char"
                                    | "int"
                                    | "unsigned int"
                            )
                        })
                        || rhs.parse::<u64>().is_ok_and(|n| n <= u64::from(u32::MAX))
                        || rhs
                            .strip_prefix("0x")
                            .and_then(|h| u64::from_str_radix(h, 16).ok())
                            .is_some_and(|n| n <= u64::from(u32::MAX));
                    let is_safe_call = !is_32_rhs
                        && parse_call_ident(rhs).as_deref().is_some_and(|fname| {
                            let in_int_ext = int_returning_externs.contains(fname);
                            let in_unproto = unprototyped_externs.contains(fname);
                            let bad_name = matches!(
                                fname,
                                "malloc"
                                    | "calloc"
                                    | "realloc"
                                    | "aligned_alloc"
                                    | "memcpy"
                                    | "memmove"
                                    | "memset"
                                    | "memchr"
                                    | "strchr"
                                    | "strrchr"
                                    | "strstr"
                                    | "strpbrk"
                                    | "strtok"
                                    | "strcpy"
                                    | "strncpy"
                                    | "strcat"
                                    | "strncat"
                                    | "getenv"
                                    | "strerror"
                                    | "strdup"
                                    | "strndup"
                            );
                            if in_unproto {
                                has_unprototyped_call_assign = true;
                            }
                            (in_int_ext || in_unproto)
                                && !void_ptr_externs.contains(fname)
                                && !bad_name
                        });
                    let is_safe_arith = !is_32_rhs
                        && !is_safe_call
                        && !rhs.contains(['&', '"', '(', ')'])
                        && rhs
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .filter(|w| !w.is_empty())
                            .all(|w| {
                                if let Ok(n) = w.parse::<u64>() {
                                    return n <= u64::from(u32::MAX);
                                }
                                if let Some(h) =
                                    w.strip_prefix("0x").or_else(|| w.strip_prefix("0X"))
                                {
                                    return u64::from_str_radix(h, 16)
                                        .is_ok_and(|n| n <= u64::from(u32::MAX));
                                }
                                cast_var_types.get(w).is_some_and(|wt| {
                                    matches!(
                                        wt.trim(),
                                        "uint8_t"
                                            | "int8_t"
                                            | "uint16_t"
                                            | "int16_t"
                                            | "uint32_t"
                                            | "int32_t"
                                            | "bool"
                                            | "char"
                                            | "int"
                                            | "unsigned int"
                                    )
                                })
                            });
                    if !is_32_rhs && !is_safe_call && !is_safe_arith {
                        safe = false;
                        break;
                    }
                }
                u32_casts += txt.matches(&format!("(uint32_t){v}")).count();
                i32_casts += txt.matches(&format!("(int32_t){v}")).count();
            }
            if has_return_v && ret_is_64 && has_unprototyped_call_assign {
                let mut all_ret_preceded_by_narrow = true;
                let mut saw_ret = false;
                for (li, t) in all_stmt_texts_int.iter().enumerate() {
                    if t.trim() == format!("return {v};") {
                        saw_ret = true;
                        let ok_prev =
                            li > 0
                                && split_top_level_assign(all_stmt_texts_int[li - 1].trim())
                                    .is_some_and(|(pl, pr)| {
                                        pl.trim() == v
                                            && expr_c_type_with_fields(
                                                pr.trim_end_matches(';').trim(),
                                                cast_var_types,
                                                struct_field_types,
                                            )
                                            .is_some_and(|pt| {
                                                matches!(
                                                    pt.trim(),
                                                    "uint8_t"
                                                        | "int8_t"
                                                        | "uint16_t"
                                                        | "int16_t"
                                                        | "uint32_t"
                                                        | "int32_t"
                                                )
                                            })
                                    });
                        if !ok_prev {
                            all_ret_preceded_by_narrow = false;
                            break;
                        }
                    }
                }
                if !saw_ret || !all_ret_preceded_by_narrow {
                    safe = false;
                }
            }
            // Allow `(uint64_t)v` when narrowing `int64_t` -> `int32_t` (identical sign extension).
            let target_ty = if i32_casts > u32_casts {
                "int32_t"
            } else {
                "uint32_t"
            };
            if saw_u64_cast_on_v && !(old_ty == "int64_t" && target_ty == "int32_t") {
                safe = false;
            }
            if safe && (u32_casts + i32_casts >= 1) && target_ty != old_ty {
                cast_var_types.insert(v.clone(), target_ty.to_owned());
                var_c_types.insert(v.clone(), target_ty.to_owned());
                for info in raw_local_vars.iter_mut() {
                    if info.display_name == v {
                        info.c_type = target_ty.to_owned();
                    }
                }
                retyped_any = true;
            }
        } else {
            let opp_cast = if old_ty == "uint32_t" {
                format!("(int32_t){v}")
            } else {
                format!("(uint32_t){v}")
            };
            let same_cast = if old_ty == "uint32_t" {
                format!("(uint32_t){v}")
            } else {
                format!("(int32_t){v}")
            };
            let mut opp_hits = 0usize;
            let mut same_hits = 0usize;
            let mut bare_sign_sensitive = false;
            for &li in all_stmt_int_idx
                .get(v.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let txt = &all_stmt_texts_int[li];
                opp_hits += txt.matches(&opp_cast).count();
                same_hits += txt.matches(&same_cast).count();
                let masked = txt.replace(&opp_cast, "__CAST_V__");
                let has_cmp_w = |needle: &str| {
                    let mut sf = 0usize;
                    while let Some(rel) = masked[sf..].find(needle) {
                        let p = sf + rel;
                        let prev_ok = p == 0
                            || !(masked.as_bytes()[p - 1].is_ascii_alphanumeric()
                                || masked.as_bytes()[p - 1] == b'_');
                        let end = p + needle.len();
                        let next_ok = end == masked.len()
                            || !(masked.as_bytes()[end].is_ascii_alphanumeric()
                                || masked.as_bytes()[end] == b'_');
                        let left_is_v = needle.starts_with(v.as_str());
                        if (left_is_v && prev_ok) || (!left_is_v && next_ok) {
                            return true;
                        }
                        sf = end;
                    }
                    false
                };
                if has_cmp_w(&format!("{v} >>"))
                    || has_cmp_w(&format!("{v} /"))
                    || has_cmp_w(&format!("{v} %"))
                    || has_cmp_w(&format!("{v} <"))
                    || has_cmp_w(&format!("{v} >"))
                    || has_cmp_w(&format!("< {v}"))
                    || has_cmp_w(&format!("> {v}"))
                    || masked.contains(&format!("return {v};"))
                    || has_cmp_w(&format!("&{v}"))
                {
                    bare_sign_sensitive = true;
                    break;
                }
            }
            if !bare_sign_sensitive && opp_hits >= 1 && same_hits == 0 {
                let new_ty = if old_ty == "uint32_t" {
                    "int32_t"
                } else {
                    "uint32_t"
                };
                cast_var_types.insert(v.clone(), new_ty.to_owned());
                var_c_types.insert(v.clone(), new_ty.to_owned());
                for info in raw_local_vars.iter_mut() {
                    if info.display_name == v {
                        info.c_type = new_ty.to_owned();
                    }
                }
                retyped_any = true;
            }
        }
    }
    if retyped_any {
        crate::hir::cleanup::simplify_redundant_casts(
            hir,
            cast_var_types,
            struct_field_types,
            ret_c_type,
            void_ptr_externs,
            int_returning_externs,
            unprototyped_externs,
            pointer_bytes,
            is_little_endian,
        );
    }
}

fn stdlib_string_param_slot_type(callee: &str, slot: usize) -> Option<&'static str> {
    match (callee, slot) {
        ("vsnprintf" | "snprintf", 0) => Some("char *"),
        ("vsnprintf" | "snprintf", 2) => Some("const char *"),
        ("sprintf", 0) => Some("char *"),
        ("sprintf", 1) => Some("const char *"),
        ("vasprintf" | "asprintf", 0) => Some("char **"),
        ("vasprintf" | "asprintf", 1) => Some("const char *"),
        ("printf" | "puts" | "perror", 0) => Some("const char *"),
        ("fprintf", 1) => Some("const char *"),
        (
            "stat" | "lstat" | "access" | "unlink" | "remove" | "open" | "chdir" | "mkdir"
            | "rmdir" | "opendir" | "getgrnam" | "getpwnam",
            0,
        ) => Some("const char *"),
        ("mempcpy", 0) => Some("void *"),
        ("mempcpy", 1) => Some("const void *"),
        ("mempcpy", 2) => Some("size_t"),
        (
            "strcmp" | "strncmp" | "strcasecmp" | "strncasecmp" | "strcoll" | "strstr" | "strpbrk"
            | "strspn" | "strcspn",
            0 | 1,
        ) => Some("const char *"),
        (
            "strlen" | "strnlen" | "strdup" | "strndup" | "getenv" | "system" | "atoi" | "atol"
            | "atoll" | "atof",
            0,
        ) => Some("const char *"),
        ("strchr" | "strrchr" | "strchrnul" | "index" | "rindex", 0) => Some("const char *"),
        (
            "strcpy" | "strncpy" | "strcat" | "strncat" | "stpcpy" | "stpncpy" | "strtok"
            | "strxfrm",
            0,
        ) => Some("char *"),
        (
            "strcpy" | "strncpy" | "strcat" | "strncat" | "stpcpy" | "stpncpy" | "strtok"
            | "strxfrm",
            1,
        ) => Some("const char *"),
        ("strtol" | "strtoul" | "strtoll" | "strtoull" | "strtod" | "strtof" | "strtold", 0) => {
            Some("const char *")
        }
        ("strtol" | "strtoul" | "strtoll" | "strtoull" | "strtod" | "strtof" | "strtold", 1) => {
            Some("char **")
        }
        ("fputs", 0) => Some("const char *"),
        ("fgets", 0) => Some("char *"),
        _ => None,
    }
}

fn stdlib_string_return_type(callee: &str) -> Option<&'static str> {
    match callee {
        "strchr" | "strrchr" | "strchrnul" | "strstr" | "strpbrk" | "strtok" | "strcpy"
        | "strncpy" | "strcat" | "strncat" | "stpcpy" | "stpncpy" | "strdup" | "strndup"
        | "getenv" | "strerror" | "fgets" | "index" | "rindex" => Some("char *"),
        "mempcpy" | "memcpy" | "memmove" | "memset" | "memchr" | "malloc" | "calloc"
        | "realloc" => Some("void *"),
        _ => None,
    }
}

fn build_ident_line_index(texts: &[String]) -> std::collections::HashMap<&str, Vec<usize>> {
    let mut index: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (line_idx, txt) in texts.iter().enumerate() {
        let bytes = txt.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let s = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let tok = &txt[s..i];
                let entry = index.entry(tok).or_default();
                if entry.last().copied() != Some(line_idx) {
                    entry.push(line_idx);
                }
                continue;
            }
            i += 1;
        }
    }
    index
}

pub(super) fn has_ident_word(hay: &str, w: &str) -> bool {
    let bytes = hay.as_bytes();
    let wb = w.as_bytes();
    if wb.is_empty() {
        return false;
    }
    let mut i = 0usize;
    let mut in_q: Option<u8> = None;
    while i + wb.len() <= bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
            i += 1;
            continue;
        }
        if &bytes[i..i + wb.len()] == wb {
            let end = i + wb.len();
            let b_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let a_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if b_ok && a_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn replace_ident_word(hay: &str, w: &str, repl: &str) -> String {
    let bytes = hay.as_bytes();
    let wb = w.as_bytes();
    if wb.is_empty() {
        return hay.to_owned();
    }
    let mut out = String::with_capacity(hay.len());
    let mut cur = 0usize;
    while cur < bytes.len() {
        if bytes[cur] == b'"' || bytes[cur] == b'\'' {
            let q_start = cur;
            let q = bytes[cur];
            cur += 1;
            while cur < bytes.len() {
                let b = bytes[cur];
                cur += 1;
                if b == b'\\' && cur < bytes.len() {
                    cur += 1;
                    continue;
                }
                if b == q {
                    break;
                }
            }
            out.push_str(&hay[q_start..cur]);
            continue;
        }
        if bytes[cur..].starts_with(wb) {
            let end = cur + wb.len();
            let b_ok =
                cur == 0 || !(bytes[cur - 1].is_ascii_alphanumeric() || bytes[cur - 1] == b'_');
            let a_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if b_ok && a_ok {
                out.push_str(repl);
                cur = end;
                continue;
            }
        }
        let ch = hay[cur..].chars().next().unwrap_or('\0');
        out.push(ch);
        cur += ch.len_utf8();
    }
    out
}

pub(super) fn strip_cast_around_ident_in_text(
    text: &str,
    cast_prefix: &str,
    ident: &str,
) -> String {
    let mut out = text.to_owned();
    let direct = format!("{cast_prefix}{ident}");
    let paren = format!("{cast_prefix}({ident})");
    if out.contains(&paren) {
        let mut rebuilt = String::with_capacity(out.len());
        let mut cur = 0usize;
        let pb = paren.as_bytes();
        let bytes = out.as_bytes();
        while let Some(rel) = bytes[cur..].windows(pb.len()).position(|win| win == pb) {
            let pos = cur + rel;
            let end = pos + pb.len();
            let b_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphabetic();
            if b_ok {
                rebuilt.push_str(&out[cur..pos]);
                rebuilt.push_str(ident);
                cur = end;
            } else {
                rebuilt.push_str(&out[cur..end]);
                cur = end;
            }
        }
        rebuilt.push_str(&out[cur..]);
        out = rebuilt;
    }
    if out.contains(&direct) {
        let mut rebuilt = String::with_capacity(out.len());
        let mut cur = 0usize;
        let db = direct.as_bytes();
        let bytes = out.as_bytes();
        while let Some(rel) = bytes[cur..].windows(db.len()).position(|win| win == db) {
            let pos = cur + rel;
            let end = pos + db.len();
            let a_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            let b_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphabetic();
            if a_ok && b_ok {
                rebuilt.push_str(&out[cur..pos]);
                rebuilt.push_str(ident);
                cur = end;
            } else {
                rebuilt.push_str(&out[cur..end]);
                cur = end;
            }
        }
        rebuilt.push_str(&out[cur..]);
        out = rebuilt;
    }
    out
}

fn find_ident_call_arg_slot(text: &str, ident_pos: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut slot = 0usize;
    let mut k = ident_pos;
    let mut open_pos = None;
    let mut in_q: Option<u8> = None;
    while k > 0 {
        k -= 1;
        let b = bytes[k];
        if let Some(q) = in_q {
            if b == q && (k == 0 || bytes[k - 1] != b'\\') {
                in_q = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = Some(b),
            b')' | b']' => depth += 1,
            b'(' | b'[' => {
                if depth == 0 && b == b'(' {
                    open_pos = Some(k);
                    break;
                }
                depth -= 1;
            }
            b',' if depth == 0 => slot += 1,
            _ => {}
        }
    }
    let op = open_pos?;
    let before = text[..op].trim_end();
    let len = before
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if len == 0 {
        return None;
    }
    let cname = &before[before.len() - len..];
    if matches!(
        cname,
        "if" | "while" | "for" | "switch" | "return" | "sizeof"
    ) {
        return None;
    }
    Some((cname.to_owned(), slot))
}

fn collect_hir_texts_for_rodata(hir: &HirFunction) -> Vec<String> {
    let mut out = Vec::with_capacity(hir.statements.len() + 8);
    for st in &hir.statements {
        match &st.kind {
            StatementKind::Instruction { instruction } => {
                if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
                    continue;
                }
                out.push(instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                }));
            }
            StatementKind::ConditionalJump { test, .. } => {
                out.push(crate::hir::printer::render_predicate(
                    &hir.expressions,
                    test,
                ));
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                out.push(crate::hir::printer::render_region_header(
                    &hir.expressions,
                    header,
                ));
                if let Some(pt) = post_test {
                    out.push(crate::hir::printer::render_predicate(&hir.expressions, pt));
                }
            }
            _ => {}
        }
    }
    out
}

fn inline_safe_short_rodata_strings(
    hir: &mut HirFunction,
    analysis: &Analysis,
    excluded_addrs: &BTreeSet<u64>,
) {
    let has_g_prefix = hir.expressions.iter().any(|e| match &e.kind {
        ExpressionKind::Variable { name, .. } => name.starts_with("g_"),
        _ => e
            .format_override
            .as_deref()
            .is_some_and(|s| s.contains("g_")),
    }) || hir.statements.iter().any(|st| match &st.kind {
        StatementKind::Instruction { instruction } => instruction
            .format_override
            .as_deref()
            .is_some_and(|s| s.contains("g_")),
        _ => false,
    });
    if !has_g_prefix {
        return;
    }
    let texts = collect_hir_texts_for_rodata(hir);
    let rodata_line_idx = build_ident_line_index(&texts);
    let mut g_idents: BTreeMap<String, u64> = BTreeMap::new();
    for txt in &texts {
        let bytes = txt.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let s = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let id = &txt[s..i];
                if let Some(hex) = id.strip_prefix("g_")
                    && !hex.is_empty()
                    && hex.bytes().all(|c| c.is_ascii_hexdigit())
                    && let Ok(addr) = u64::from_str_radix(hex, 16)
                    && !excluded_addrs.contains(&addr)
                {
                    g_idents.entry(id.to_owned()).or_insert(addr);
                }
                continue;
            }
            i += 1;
        }
    }
    if g_idents.is_empty() {
        return;
    }

    let is_c_str_byte = |b: u8| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t');
    let mut inline_map: BTreeMap<String, String> = BTreeMap::new();
    for (gname, addr) in g_idents {
        let Some(sec) = analysis.layout.section(addr) else {
            continue;
        };
        if sec.executable || sec.writable || is_metadata_section_name(&sec.name) {
            continue;
        }
        let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
        let Some(payload) = analysis.bytes.get(analysis.layout.slice.clone()) else {
            continue;
        };
        let sec_bytes = sec.bytes(payload);
        let Some(start_off) = addr
            .checked_sub(sec.address)
            .and_then(|d| d.checked_mul(unit))
            .and_then(|o| usize::try_from(o).ok())
        else {
            continue;
        };
        let Some(slice) =
            sec_bytes.get(start_off..start_off.saturating_add(65).min(sec_bytes.len()))
        else {
            continue;
        };
        let Some(nul) = slice.iter().position(|&b| b == 0) else {
            continue;
        };
        if nul == 0 || nul > 64 || !slice[..nul].iter().all(|&b| is_c_str_byte(b)) {
            continue;
        }
        let Ok(str_val) = std::str::from_utf8(&slice[..nul]) else {
            continue;
        };
        let entry_matches = analysis
            .string_entry_at(addr)
            .is_some_and(|e| e.encoding != "UTF-16" && e.text == str_val);
        let mut all_refs_safe = true;
        let mut saw_ref = false;
        let mut saw_c_str_call = false;
        for &li in rodata_line_idx
            .get(gname.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let txt = &texts[li];
            let bytes = txt.as_bytes();
            let mut i = 0usize;
            let mut in_q: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = in_q {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        in_q = None;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = Some(b);
                    i += 1;
                    continue;
                }
                if bytes[i..].starts_with(gname.as_bytes()) {
                    let end = i + gname.len();
                    let b_ok =
                        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                    let a_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                    if b_ok && a_ok {
                        saw_ref = true;
                        let mut before = txt[..i].trim_end();
                        let mut after = txt[end..].trim_start();
                        while before.ends_with('(') && after.starts_with(')') {
                            before = before[..before.len() - 1].trim_end();
                            after = after[1..].trim_start();
                        }
                        let mut cast_stripped_before = before;
                        for cp in [
                            "(const char *)",
                            "(char *)",
                            "(const uint8_t *)",
                            "(uint8_t *)",
                            "(const int8_t *)",
                            "(int8_t *)",
                            "(uintptr_t)",
                        ] {
                            if let Some(rest) = cast_stripped_before.strip_suffix(cp) {
                                cast_stripped_before = rest.trim_end();
                                break;
                            }
                        }
                        let bad_before = cast_stripped_before.ends_with('&')
                            || cast_stripped_before.ends_with('*')
                            || cast_stripped_before.ends_with('+')
                            || cast_stripped_before.ends_with('-')
                            || cast_stripped_before.ends_with('.')
                            || cast_stripped_before.ends_with("->");
                        let bad_after = after.starts_with('[')
                            || after.starts_with('+')
                            || after.starts_with('-')
                            || after.starts_with('.')
                            || after.starts_with("->")
                            || (after.starts_with('=') && !after.starts_with("=="));
                        if bad_before || bad_after {
                            all_refs_safe = false;
                            break;
                        }
                        if let Some((callee, slot)) = find_ident_call_arg_slot(txt, i)
                            && matches!(
                                stdlib_string_param_slot_type(&callee, slot),
                                Some("const char *")
                            )
                        {
                            saw_c_str_call = true;
                        }
                        i = end;
                        continue;
                    }
                }
                i += 1;
            }
            if !all_refs_safe {
                break;
            }
        }
        // Require either string scanner confirmation or direct use in a known C-string slot
        // (and avoid packed tables where another non-empty ASCII string immediately follows).
        let standalone_end = sec_bytes.get(start_off + nul + 1).is_none_or(|&b| b == 0);
        if saw_ref
            && all_refs_safe
            && (entry_matches || saw_c_str_call)
            && (entry_matches || standalone_end)
        {
            inline_map.insert(gname, format_c_string_literal(str_val));
        }
    }

    if inline_map.is_empty() {
        return;
    }

    let rewrite_str = |src: &str| -> String {
        if !src.contains("g_") {
            return src.to_owned();
        }
        let mut s = src.to_owned();
        for (gname, lit) in &inline_map {
            if !s.contains(gname.as_str()) {
                continue;
            }
            for cp in [
                "(const char *)",
                "(char *)",
                "(const uint8_t *)",
                "(uint8_t *)",
                "(const int8_t *)",
                "(int8_t *)",
            ] {
                let p1 = format!("{cp}{gname}");
                let p2 = format!("{cp}({gname})");
                if s.contains(&p1) {
                    s = s.replace(&p1, lit);
                }
                if s.contains(&p2) {
                    s = s.replace(&p2, lit);
                }
            }
            s = replace_ident_word(&s, gname, lit);
        }
        s
    };

    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            if let Some(ov) = &instruction.format_override
                && !ov.contains("g_")
            {
                continue;
            }
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            if !orig.contains("g_") {
                continue;
            }
            let next = rewrite_str(&orig);
            if next != orig {
                instruction.format_override = Some(next);
            }
        }
    }
    for expr in &mut hir.expressions {
        if let Some(ov) = &mut expr.format_override
            && ov.contains("g_")
        {
            let next = rewrite_str(ov);
            if next != *ov {
                *ov = next;
            }
        }
    }
}

fn split_inline_assign_clauses(stmt: &str) -> Vec<&str> {
    let t = stmt.trim();
    let mut out = Vec::new();
    let parts = if let Some(after_if) = t.strip_prefix("if (") {
        let mut depth = 1usize;
        let mut close = None;
        let bytes = after_if.as_bytes();
        let mut in_q: Option<u8> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_q = Some(b);
            } else if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            i += 1;
        }
        if let Some(c) = close {
            let rest = after_if[c + 1..].trim();
            if let Some((a, b)) = rest.split_once(" else ") {
                vec![a.trim(), b.trim()]
            } else {
                vec![rest]
            }
        } else {
            vec![t]
        }
    } else {
        vec![t]
    };
    for p in parts {
        let p = p.trim();
        if !p.is_empty() {
            out.push(p);
        }
    }
    out
}

fn elide_stack_buffer_array_decay_casts(
    hir: &mut HirFunction,
    stack_buffer_names: &BTreeSet<String>,
    raw_local_vars: &[LocalVarInfo],
    cast_var_types: &BTreeMap<String, String>,
    unprototyped_externs: &BTreeSet<String>,
) -> bool {
    let buf_elems: Vec<(String, String)> = raw_local_vars
        .iter()
        .filter(|i| {
            stack_buffer_names.contains(&i.display_name)
                && i.c_type.contains('[')
                && !i.c_type.contains("][")
        })
        .filter_map(|i| {
            let elem = i.c_type.split('[').next()?.trim();
            matches!(elem, "uint8_t" | "int8_t" | "char")
                .then(|| (i.display_name.clone(), elem.to_owned()))
        })
        .collect();
    if buf_elems.is_empty() {
        return false;
    }

    let is_compat_ptr_ty = |var: &str, elem: &str| -> bool {
        let Some(ty) = cast_var_types.get(var) else {
            return false;
        };
        let n = ty.split_whitespace().collect::<Vec<_>>().join(" ");
        let base = n.strip_prefix("const ").unwrap_or(&n).trim();
        base == "void *" || base == format!("{elem} *")
    };

    let rewrite_line = |src: &str| -> String {
        let mut s = src.to_owned();
        for (buf, elem) in &buf_elems {
            let addr_pat = format!("(&{buf})");
            if !s.contains(&addr_pat) {
                continue;
            }
            for cast_ty in [
                format!("({elem} *)"),
                format!("(const {elem} *)"),
                "(void *)".to_owned(),
                "(const void *)".to_owned(),
            ] {
                let p = format!("{cast_ty}{addr_pat}");
                if s.contains(&p) {
                    s = s.replace(&p, buf);
                }
            }
            let uptr_addr = format!("(uintptr_t){addr_pat}");
            // 1. `(uintptr_t)p == (uintptr_t)(&buf)` / `!=` -> `p == buf` / `!=`
            for cmp in [" != ", " == "] {
                let rhs_pat = format!("{cmp}{uptr_addr}");
                while let Some(pos) = s.find(&rhs_pat) {
                    let before = s[..pos].trim_end();
                    let fl = before
                        .bytes()
                        .rev()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    let ident = &before[before.len() - fl..];
                    let pre_ident = before[..before.len() - fl].trim_end();
                    if fl > 0 && pre_ident.ends_with("(uintptr_t)") && is_compat_ptr_ty(ident, elem)
                    {
                        let rep_start = pre_ident.len() - "(uintptr_t)".len();
                        let repl = format!("{ident}{cmp}{buf}");
                        s.replace_range(rep_start..pos + rhs_pat.len(), &repl);
                    } else {
                        break;
                    }
                }
                let lhs_pat = format!("{uptr_addr}{cmp}");
                while let Some(pos) = s.find(&lhs_pat) {
                    let after_start = pos + lhs_pat.len();
                    let after = s[after_start..].trim_start();
                    if let Some(rest) = after.strip_prefix("(uintptr_t)") {
                        let r_trim = rest.trim_start();
                        let fl = r_trim
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            .count();
                        let ident = &r_trim[..fl];
                        if fl > 0 && is_compat_ptr_ty(ident, elem) {
                            let ws1 = s[after_start..].len() - after.len();
                            let ws2 = rest.len() - r_trim.len();
                            let rep_end = after_start + ws1 + "(uintptr_t)".len() + ws2 + fl;
                            let repl = format!("{buf}{cmp}{ident}");
                            s.replace_range(pos..rep_end, &repl);
                            continue;
                        }
                    }
                    break;
                }
            }
            // 2. `(uintptr_t)(&buf) + off` -> `buf + off` inside known byte-ptr call args
            let add_pat = format!("{uptr_addr} + ");
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&add_pat) {
                let pos = search_from + rel;
                let safe_call = find_ident_call_arg_slot(&s, pos).is_some_and(|(cname, slot)| {
                    (matches!(
                        (cname.as_str(), slot),
                        ("vsnprintf" | "snprintf" | "sprintf", 0)
                            | ("memcpy" | "memmove" | "memset" | "memcmp" | "mempcpy", 0)
                            | ("memcpy" | "memmove" | "memcmp" | "mempcpy", 1)
                    )) || unprototyped_externs.contains(&cname)
                });
                if safe_call {
                    s.replace_range(pos..pos + uptr_addr.len(), buf);
                    search_from = pos + buf.len();
                } else {
                    search_from = pos + add_pat.len();
                }
            }
        }
        s
    };

    let mut changed = false;
    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let next = rewrite_line(&orig);
            if next != orig {
                instruction.format_override = Some(next);
                changed = true;
            }
        }
    }
    for expr in &mut hir.expressions {
        if let Some(ov) = &mut expr.format_override {
            let next = rewrite_line(ov);
            if next != *ov {
                *ov = next;
                changed = true;
            }
        }
    }
    changed
}

#[allow(clippy::too_many_arguments)]
pub(super) fn propagate_stdlib_char_and_string_locals(
    hir: &mut HirFunction,
    param_decls: &mut [(String, String)],
    raw_local_vars: &mut [LocalVarInfo],
    cast_var_types: &mut BTreeMap<String, String>,
    var_c_types: &mut BTreeMap<String, String>,
    struct_field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
    void_ptr_externs: &BTreeSet<String>,
    int_returning_externs: &BTreeSet<String>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
    is_little_endian: bool,
) -> bool {
    let _ = (
        struct_field_types,
        int_returning_externs,
        pointer_bytes,
        is_little_endian,
    );
    let mut changed_any = false;
    let mut promoted_to_char_ptr: BTreeSet<String> = BTreeSet::new();
    let mut promoted_to_const_char_ptr: BTreeSet<String> = BTreeSet::new();
    let mut promoted_to_char_pp: BTreeSet<String> = BTreeSet::new();
    let mut promoted_to_byte_ptr: BTreeMap<String, &'static str> = BTreeMap::new();

    let is_disqualifying_cast_before = |before: &str, allow_char_pp: bool| -> bool {
        let bt = before.trim_end_matches('(').trim_end();
        if bt.ends_with("->") {
            return true;
        }
        if let Some(no_paren) = bt.strip_suffix(')')
            && let Some(op) = no_paren.rfind('(')
        {
            let cty = no_paren[op + 1..].trim();
            let pre = no_paren[..op].trim_end();
            let is_deref = pre.ends_with('*');
            if is_deref {
                return !matches!(
                    cty,
                    "uint8_t *"
                        | "int8_t *"
                        | "char *"
                        | "const uint8_t *"
                        | "const int8_t *"
                        | "const char *"
                );
            }
            if allow_char_pp {
                return false;
            }
            let norm = cty.split_whitespace().collect::<Vec<_>>().join(" ");
            if norm.ends_with('*')
                && !matches!(
                    norm.as_str(),
                    "char *"
                        | "const char *"
                        | "int8_t *"
                        | "const int8_t *"
                        | "void *"
                        | "const void *"
                        | "uint8_t *"
                        | "const uint8_t *"
                )
            {
                return true;
            }
        }
        false
    };

    let get_cur_type =
        |name: &str, params: &[(String, String)], locals: &[LocalVarInfo]| -> Option<String> {
            if let Some((_, ty)) = params.iter().find(|(p, _)| p == name) {
                return Some(ty.trim().to_owned());
            }
            locals
                .iter()
                .find(|i| i.display_name == name)
                .map(|i| i.c_type.trim().to_owned())
        };

    let set_var_type = |name: &str,
                        new_ty: &str,
                        params: &mut [(String, String)],
                        locals: &mut [LocalVarInfo],
                        cast_vt: &mut BTreeMap<String, String>,
                        var_vt: &mut BTreeMap<String, String>| {
        if let Some((_, ty)) = params.iter_mut().find(|(p, _)| p == name) {
            *ty = new_ty.to_owned();
        }
        for info in locals.iter_mut() {
            if info.display_name == name {
                info.c_type = new_ty.to_owned();
            }
        }
        cast_vt.insert(name.to_owned(), new_ty.to_owned());
        var_vt.insert(name.to_owned(), new_ty.to_owned());
    };

    // Pass 1: Fixed-point promotion for `int8_t *` / `const int8_t *` / `int8_t **` params and locals.
    for _iter in 0..4 {
        let candidates: Vec<(String, String, bool)> = param_decls
            .iter()
            .filter(|(_, ty)| matches!(ty.trim(), "int8_t *" | "const int8_t *" | "int8_t **"))
            .map(|(n, ty)| (n.clone(), ty.trim().to_owned(), true))
            .chain(
                raw_local_vars
                    .iter()
                    .filter(|i| {
                        !param_decls.iter().any(|(p, _)| p == &i.display_name)
                            && matches!(
                                i.c_type.trim(),
                                "int8_t *" | "const int8_t *" | "int8_t **"
                            )
                    })
                    .map(|i| (i.display_name.clone(), i.c_type.trim().to_owned(), false)),
            )
            .collect();
        if candidates.is_empty() {
            break;
        }
        let texts = collect_hir_texts_for_rodata(hir);
        let texts_idx = build_ident_line_index(&texts);
        let mut iter_changed = false;
        for (name, cur_ty, is_param) in candidates {
            let is_pp = cur_ty == "int8_t **";
            let is_const = cur_ty.starts_with("const ");
            let mut evidence = false;
            let mut disqualified = false;
            let mut written_through = false;
            let mut assigned_from_const = false;
            for &li in texts_idx
                .get(name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let txt = &texts[li];
                for clause in split_inline_assign_clauses(txt) {
                    if let Some((lhs_raw, rhs_raw)) = clause.split_once(" = ") {
                        let lhs = lhs_raw.trim();
                        let rhs = rhs_raw.trim_end_matches(';').trim();
                        if lhs == name {
                            let rhs_inner = strip_outer_parens(rhs).trim();
                            let rhs_no_i8 = rhs_inner
                                .strip_prefix("(int8_t *)")
                                .or_else(|| rhs_inner.strip_prefix("(const int8_t *)"))
                                .or_else(|| rhs_inner.strip_prefix("(char *)"))
                                .or_else(|| rhs_inner.strip_prefix("(const char *)"))
                                .or_else(|| rhs_inner.strip_prefix("(int8_t **)"))
                                .or_else(|| rhs_inner.strip_prefix("(char **)"))
                                .map(|r| strip_outer_parens(r).trim())
                                .unwrap_or(rhs_inner);
                            if rhs_no_i8.starts_with('"') {
                                evidence = true;
                                if is_param {
                                    assigned_from_const = false;
                                }
                            } else if let Some(open) = rhs_no_i8.find('(') {
                                let cname = rhs_no_i8[..open].trim();
                                let returns_void_ptr = is_c_preamble_std_func(cname)
                                    || void_ptr_externs.contains(cname);
                                if matches!(stdlib_string_return_type(cname), Some("char *"))
                                    || (!is_pp
                                        && returns_void_ptr
                                        && !unprototyped_externs.contains(cname)
                                        && matches!(
                                            cname,
                                            "mempcpy" | "memcpy" | "memmove" | "memset"
                                        ))
                                {
                                    evidence = true;
                                }
                            } else if let Some(rty) =
                                get_cur_type(rhs_no_i8, param_decls, raw_local_vars)
                            {
                                if is_pp && rty == "char **" {
                                    evidence = true;
                                } else if !is_pp
                                    && matches!(rty.as_str(), "char *" | "const char *")
                                {
                                    evidence = true;
                                    if rty == "const char *" {
                                        assigned_from_const = true;
                                    }
                                }
                            } else if !is_pp
                                && rhs_no_i8
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                                && var_c_types.get(rhs_no_i8).is_some_and(|rt| {
                                    rt.contains("uint8_t[") || rt.contains("char[")
                                })
                            {
                                evidence = true;
                            }
                        } else if has_ident_word(lhs, &name)
                            && (lhs.starts_with('*') || lhs.starts_with(&format!("{name}[")))
                        {
                            written_through = true;
                        }
                        // Backward propagation: `char_pp_var = int8_pp_param`
                        if is_pp
                            && let Some(lty) = get_cur_type(lhs, param_decls, raw_local_vars)
                            && lty == "char **"
                            && rhs
                                .strip_prefix("(int8_t **)")
                                .map(str::trim)
                                .unwrap_or(rhs)
                                == name
                        {
                            evidence = true;
                        }
                        // Also check `v_pp[0] = arg0;` where `v_pp` is `char **`.
                        if !is_pp
                            && let Some((base, _)) = lhs.split_once('[')
                            && get_cur_type(base.trim(), param_decls, raw_local_vars).as_deref()
                                == Some("char **")
                            && rhs.strip_prefix("(int8_t *)").map(str::trim).unwrap_or(rhs) == name
                        {
                            evidence = true;
                        }
                    }
                }
                let bytes = txt.as_bytes();
                let mut cur = 0usize;
                let mut in_q: Option<u8> = None;
                while cur < bytes.len() {
                    let b = bytes[cur];
                    if let Some(q) = in_q {
                        if b == b'\\' && cur + 1 < bytes.len() {
                            cur += 2;
                            continue;
                        }
                        if b == q {
                            in_q = None;
                        }
                        cur += 1;
                        continue;
                    }
                    if b == b'"' || b == b'\'' {
                        in_q = Some(b);
                        cur += 1;
                        continue;
                    }
                    if bytes[cur..].starts_with(name.as_bytes()) {
                        let end = cur + name.len();
                        let b_ok = cur == 0
                            || !(bytes[cur - 1].is_ascii_alphanumeric() || bytes[cur - 1] == b'_');
                        let a_ok = end == bytes.len()
                            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                        if b_ok && a_ok {
                            let before = txt[..cur].trim_end();
                            let after = txt[end..].trim_start();
                            if after.starts_with("->") || before.ends_with("->") {
                                disqualified = true;
                                break;
                            }
                            if is_disqualifying_cast_before(before, is_pp) {
                                disqualified = true;
                                break;
                            }
                            if let Some((callee, slot)) = find_ident_call_arg_slot(txt, cur)
                                && let Some(expected) = stdlib_string_param_slot_type(&callee, slot)
                                && ((is_pp && expected == "char **")
                                    || (!is_pp && matches!(expected, "char *" | "const char *")))
                            {
                                evidence = true;
                            }
                            cur = end;
                            continue;
                        }
                    }
                    cur += 1;
                }
                if disqualified {
                    break;
                }
            }
            if disqualified || !evidence {
                continue;
            }
            if is_pp {
                set_var_type(
                    &name,
                    "char **",
                    param_decls,
                    raw_local_vars,
                    cast_var_types,
                    var_c_types,
                );
                promoted_to_char_pp.insert(name);
            } else if is_const || (assigned_from_const && !written_through) {
                set_var_type(
                    &name,
                    "const char *",
                    param_decls,
                    raw_local_vars,
                    cast_var_types,
                    var_c_types,
                );
                promoted_to_const_char_ptr.insert(name);
            } else {
                set_var_type(
                    &name,
                    "char *",
                    param_decls,
                    raw_local_vars,
                    cast_var_types,
                    var_c_types,
                );
                promoted_to_char_ptr.insert(name);
            }
            iter_changed = true;
            changed_any = true;
        }
        if !iter_changed {
            break;
        }
    }

    // Rewrite redundant casts on newly promoted `char *` / `const char *` / `char **` vars.
    if !promoted_to_char_ptr.is_empty()
        || !promoted_to_const_char_ptr.is_empty()
        || !promoted_to_char_pp.is_empty()
    {
        let var_c_types_snap = var_c_types.clone();
        let unproto_snap = unprototyped_externs.clone();
        let void_ext_snap = void_ptr_externs.clone();
        let rewrite_promoted_chars = |src: &str| -> String {
            let mut s = src.to_owned();
            for v in &promoted_to_char_ptr {
                s = strip_cast_around_ident_in_text(&s, "(char *)", v);
                s = strip_cast_around_ident_in_text(&s, "(const char *)", v);
                s = strip_cast_around_ident_in_text(&s, "(int8_t *)", v);
                let pat = format!("{v} = (int8_t *)");
                while let Some(pos) = s.find(&pat) {
                    let rhs_start = pos + pat.len();
                    let rhs_end = s[rhs_start..].find(';').map_or(s.len(), |r| rhs_start + r);
                    let rhs_expr = strip_outer_parens(s[rhs_start..rhs_end].trim()).trim();
                    let call_name = rhs_expr
                        .find('(')
                        .map(|o| rhs_expr[..o].trim())
                        .unwrap_or("");
                    let safe_unwrapped = if !call_name.is_empty() && rhs_expr.ends_with(')') {
                        !unproto_snap.contains(call_name)
                            && (matches!(stdlib_string_return_type(call_name), Some("char *"))
                                || ((is_c_preamble_std_func(call_name)
                                    || void_ext_snap.contains(call_name))
                                    && matches!(
                                        call_name,
                                        "mempcpy" | "memcpy" | "memmove" | "memset"
                                    )))
                    } else if rhs_expr.starts_with('"') || matches!(rhs_expr, "0" | "NULL") {
                        true
                    } else {
                        var_c_types_snap.get(rhs_expr).is_some_and(|rt| {
                            matches!(rt.trim(), "char *" | "void *" | "uint8_t[")
                                || rt.contains("char[")
                        })
                    };
                    if safe_unwrapped {
                        let repl = format!("{v} = ");
                        s.replace_range(pos..rhs_start, &repl);
                    } else {
                        let repl = format!("{v} = (char *)");
                        s.replace_range(pos..rhs_start, &repl);
                    }
                }
            }
            for v in &promoted_to_const_char_ptr {
                s = strip_cast_around_ident_in_text(&s, "(const char *)", v);
                s = strip_cast_around_ident_in_text(&s, "(const int8_t *)", v);
                s = strip_cast_around_ident_in_text(&s, "(int8_t *)", v);
                let pat = format!("{v} = (const int8_t *)");
                if s.contains(&pat) {
                    s = s.replace(&pat, &format!("{v} = "));
                }
            }
            for v in &promoted_to_char_pp {
                s = strip_cast_around_ident_in_text(&s, "(char **)", v);
                s = strip_cast_around_ident_in_text(&s, "(int8_t **)", v);
                let pat = format!("{v} = (int8_t **)");
                while let Some(pos) = s.find(&pat) {
                    let rhs_start = pos + pat.len();
                    let rhs_end = s[rhs_start..].find(';').map_or(s.len(), |r| rhs_start + r);
                    let rhs_expr = strip_outer_parens(s[rhs_start..rhs_end].trim()).trim();
                    let safe_strip = matches!(rhs_expr, "0" | "NULL")
                        || var_c_types_snap
                            .get(rhs_expr)
                            .is_some_and(|rt| matches!(rt.trim(), "char **" | "void *"));
                    let repl = if safe_strip {
                        format!("{v} = ")
                    } else {
                        format!("{v} = (char **)")
                    };
                    s.replace_range(pos..rhs_start, &repl);
                }
                // `v[0] = (int8_t *)arg0;` -> `v[0] = (char *)arg0;` (or `arg0` if non-const char *)
                let elem_pat = format!("{v}[0] = (int8_t *)");
                while let Some(pos) = s.find(&elem_pat) {
                    let rhs_start = pos + elem_pat.len();
                    let rhs_end = s[rhs_start..].find(';').map_or(s.len(), |r| rhs_start + r);
                    let rhs_expr = strip_outer_parens(s[rhs_start..rhs_end].trim()).trim();
                    let repl = if var_c_types_snap
                        .get(rhs_expr)
                        .is_some_and(|rt| rt.trim() == "char *")
                    {
                        format!("{v}[0] = ")
                    } else {
                        format!("{v}[0] = (char *)")
                    };
                    s.replace_range(pos..rhs_start, &repl);
                }
            }
            s
        };
        for st in &mut hir.statements {
            if let StatementKind::Instruction { instruction } = &mut st.kind {
                let orig = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                });
                let next = rewrite_promoted_chars(&orig);
                if next != orig {
                    instruction.format_override = Some(next);
                }
            }
        }
        for expr in &mut hir.expressions {
            if let Some(ov) = &mut expr.format_override {
                let next = rewrite_promoted_chars(ov);
                if next != *ov {
                    *ov = next;
                }
            }
        }
    }

    // Pass 2: Closure-sound promotion for `int64_t` / `uint64_t` / `uintptr_t` locals assigned only
    // string literals (`const char *`) or byte pointers (`const char *` / `const uint8_t *`).
    fn split_top_level_add_sub(s: &str) -> Option<(&str, &'static str, &str)> {
        let b = s.as_bytes();
        let mut depth = 0usize;
        let mut in_q: Option<u8> = None;
        let mut i = 0usize;
        let mut found: Option<(usize, &'static str)> = None;
        while i < b.len() {
            let ch = b[i];
            if let Some(q) = in_q {
                if ch == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if ch == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            match ch {
                b'"' | b'\'' => in_q = Some(ch),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b' ' if depth == 0 && s[i..].starts_with(" + ") => {
                    found = Some((i, " + "));
                    i += 3;
                    continue;
                }
                b' ' if depth == 0 && s[i..].starts_with(" - ") => {
                    found = Some((i, " - "));
                    i += 3;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        let (pos, op) = found?;
        Some((s[..pos].trim(), op, s[pos + op.len()..].trim()))
    }
    fn strip_ptr_cast(s: &str) -> &str {
        let t = strip_outer_parens(s).trim();
        for pfx in ["(uintptr_t)", "(uint64_t)", "(int64_t)"] {
            if let Some(r) = t.strip_prefix(pfx) {
                return strip_outer_parens(r).trim();
            }
        }
        t
    }
    let is_known_byte_ptr_var = |n: &str, var_vt: &BTreeMap<String, String>| -> bool {
        var_vt.get(n).is_some_and(|t| {
            let nt = t.trim();
            matches!(
                nt,
                "char *"
                    | "const char *"
                    | "uint8_t *"
                    | "const uint8_t *"
                    | "int8_t *"
                    | "const int8_t *"
            ) || nt.starts_with("uint8_t[")
                || nt.starts_with("const uint8_t[")
                || nt.starts_with("char[")
                || nt.starts_with("const char[")
                || nt.starts_with("int8_t[")
        })
    };
    let is_global_byte_ident = |n: &str, var_vt: &BTreeMap<String, String>| -> bool {
        n.starts_with("g_")
            && !var_vt.get(n).is_some_and(|t| {
                let nt = t.trim();
                nt.starts_with("struct ")
                    || nt.contains("uint32_t")
                    || nt.contains("uint64_t")
                    || nt.contains("int32_t")
                    || nt.contains("int64_t")
                    || nt.contains("float")
                    || nt.contains("double")
            })
    };
    let ret_is_int = !ret_c_type.contains('*') && ret_c_type.trim() != "void";
    let all_int_cands: BTreeSet<String> = raw_local_vars
        .iter()
        .filter(|i| {
            !param_decls.iter().any(|(p, _)| p == &i.display_name)
                && (matches!(i.c_type.trim(), "int64_t" | "uint64_t" | "uintptr_t")
                    || (pointer_bytes == 4 && matches!(i.c_type.trim(), "int32_t" | "uint32_t")))
        })
        .map(|i| i.display_name.clone())
        .collect();
    if all_int_cands.is_empty() {
        return changed_any;
    }
    let texts_p2 = collect_hir_texts_for_rodata(hir);
    let texts_p2_idx = build_ident_line_index(&texts_p2);
    let mut viable_p2: BTreeSet<String> = all_int_cands.clone();
    let mut dep_edges_p2: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cand_meta_p2: BTreeMap<String, (bool, bool, bool, bool, bool)> = BTreeMap::new();
    // Phase 2a: Collect direct evidence & dependencies; prune invalid candidates to a fixed point.
    for v in &all_int_cands {
        let mut str_assigns = 0usize;
        let mut ptr_assigns = 0usize;
        let mut all_assigns_str = true;
        let mut all_assigns_ptr = true;
        let mut saw_c_str_use = false;
        let mut saw_u8_deref = false;
        let mut bad_for_str = false;
        let mut bad_for_ptr = false;
        let mut deps: BTreeSet<String> = BTreeSet::new();
        for &li in texts_p2_idx
            .get(v.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let txt = &texts_p2[li];
            for clause in split_inline_assign_clauses(txt) {
                if let Some((lhs_raw, rhs_raw)) = clause.split_once(" = ") {
                    let lhs = lhs_raw.trim();
                    let rhs_no_cmt = rhs_raw
                        .split("/*")
                        .next()
                        .unwrap_or(rhs_raw)
                        .trim_end_matches(';')
                        .trim();
                    let rhs = rhs_no_cmt;
                    if lhs == v {
                        let r_inner = strip_outer_parens(rhs).trim();
                        let r_no_uptr = strip_ptr_cast(r_inner);
                        if r_no_uptr.starts_with('"') && r_no_uptr.ends_with('"') {
                            str_assigns += 1;
                            ptr_assigns += 1;
                        } else if matches!(r_inner, "0" | "NULL" | "0ULL" | "0U") {
                            // ok for both
                        } else if is_known_byte_ptr_var(r_no_uptr, var_c_types)
                            || is_global_byte_ident(r_no_uptr, var_c_types)
                        {
                            ptr_assigns += 1;
                            if !var_c_types
                                .get(r_no_uptr)
                                .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"))
                            {
                                all_assigns_str = false;
                            }
                        } else if all_int_cands.contains(r_no_uptr) {
                            ptr_assigns += 1;
                            all_assigns_str = false;
                            if r_no_uptr != v {
                                deps.insert(r_no_uptr.to_owned());
                            }
                        } else if let Some((lu, op, ru)) = split_top_level_add_sub(r_inner) {
                            all_assigns_str = false;
                            let lb = strip_ptr_cast(lu);
                            let rb = strip_ptr_cast(ru);
                            let l_known = is_global_byte_ident(lb, var_c_types)
                                || is_known_byte_ptr_var(lb, var_c_types);
                            let r_known = is_global_byte_ident(rb, var_c_types)
                                || is_known_byte_ptr_var(rb, var_c_types);
                            let l_cand = all_int_cands.contains(lb);
                            let r_cand = all_int_cands.contains(rb);
                            if l_known || (op == " + " && r_known) {
                                ptr_assigns += 1;
                            } else if l_cand {
                                ptr_assigns += 1;
                                if lb != v {
                                    deps.insert(lb.to_owned());
                                }
                            } else if op == " + " && r_cand {
                                ptr_assigns += 1;
                                if rb != v {
                                    deps.insert(rb.to_owned());
                                }
                            } else {
                                all_assigns_ptr = false;
                            }
                        } else {
                            all_assigns_str = false;
                            all_assigns_ptr = false;
                        }
                        continue;
                    }
                    // Also require RHS uses assigning `v` (bare) to another `int64_t`/`uint64_t` var
                    // to pull that destination into our closure (never allow `int_var = ptr_var`).
                    if strip_outer_parens(rhs).trim() == v {
                        let dst = lhs.trim();
                        if all_int_cands.contains(dst) && dst != v {
                            deps.insert(dst.to_owned());
                        } else if !is_known_byte_ptr_var(dst, var_c_types)
                            && !dst.contains(['*', '[', '.', '-'])
                            && dst.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            bad_for_ptr = true;
                        }
                    }
                }
                let ct = clause.trim();
                if ct.starts_with(&format!("{v} +=")) || ct.starts_with(&format!("{v} -=")) {
                    bad_for_str = true;
                    continue;
                }
                if has_ident_word(ct, &format!("&{v}")) {
                    bad_for_str = true;
                    bad_for_ptr = true;
                    break;
                }
                if ret_is_int
                    && (ct == format!("return {v};") || ct.contains(&format!("return {v};")))
                {
                    bad_for_str = true;
                    bad_for_ptr = true;
                    break;
                }
            }
            let bytes = txt.as_bytes();
            let vb = v.as_bytes();
            let mut cur = 0usize;
            let mut in_q: Option<u8> = None;
            while cur < bytes.len() {
                let b = bytes[cur];
                if let Some(q) = in_q {
                    if b == b'\\' && cur + 1 < bytes.len() {
                        cur += 2;
                        continue;
                    }
                    if b == q {
                        in_q = None;
                    }
                    cur += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = Some(b);
                    cur += 1;
                    continue;
                }
                if bytes[cur..].starts_with(vb) {
                    let end = cur + vb.len();
                    let b_ok = cur == 0
                        || !(bytes[cur - 1].is_ascii_alphanumeric() || bytes[cur - 1] == b'_');
                    let a_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                    if b_ok && a_ok {
                        let before = txt[..cur].trim_end();
                        let after = txt[end..].trim_start();
                        let arith_bad = before.ends_with(['*', '/', '%', '&', '|', '^', '~'])
                            || before.ends_with("<<")
                            || before.ends_with(">>")
                            || after.starts_with(['*', '/', '%', '&', '|', '^'])
                            || after.starts_with("<<")
                            || after.starts_with(">>");
                        if arith_bad
                            && !(before.ends_with("*(uint8_t *)")
                                || before.ends_with("*(uint8_t *)(")
                                || before.ends_with("*(int8_t *)")
                                || before.ends_with("*(int8_t *)(")
                                || before.ends_with("*(uint16_t *)")
                                || before.ends_with("*(uint32_t *)")
                                || before.ends_with("*(int32_t *)")
                                || before.ends_with("*(uint64_t *)")
                                || before.ends_with("*(int64_t *)")
                                || before.ends_with("&&")
                                || after.starts_with("&&")
                                || before.ends_with("||")
                                || after.starts_with("||"))
                        {
                            bad_for_str = true;
                            bad_for_ptr = true;
                        }
                        if before.ends_with("*(uint8_t *)")
                            || before.ends_with("*(uint8_t *)(")
                            || before.ends_with("*(int8_t *)")
                            || before.ends_with("*(int8_t *)(")
                        {
                            bad_for_str = true;
                            saw_u8_deref = true;
                            if after.starts_with('=') && !after.starts_with("==") {
                                bad_for_ptr = true;
                            }
                        } else if (after.starts_with(['<', '>']) && !after.starts_with("->"))
                            || (before.ends_with(['<', '>']) && !before.ends_with("->"))
                        {
                            bad_for_str = true;
                            bad_for_ptr = true;
                        }
                        if let Some((callee, slot)) = find_ident_call_arg_slot(txt, cur)
                            && matches!(
                                stdlib_string_param_slot_type(&callee, slot),
                                Some("const char *")
                            )
                        {
                            saw_c_str_use = true;
                        }
                        cur = end;
                        continue;
                    }
                }
                cur += 1;
            }
        }
        if bad_for_ptr || !all_assigns_ptr || ptr_assigns == 0 {
            viable_p2.remove(v);
        } else {
            dep_edges_p2.insert(v.clone(), deps);
            cand_meta_p2.insert(
                v.clone(),
                (
                    !bad_for_str && all_assigns_str && str_assigns >= 1,
                    saw_c_str_use,
                    saw_u8_deref,
                    str_assigns >= 1,
                    ptr_assigns >= 1,
                ),
            );
        }
    }
    // Fixed-point prune: if `v` depends on any non-viable candidate, remove `v`.
    loop {
        let mut removed = Vec::new();
        for v in &viable_p2 {
            if let Some(deps) = dep_edges_p2.get(v)
                && deps.iter().any(|d| !viable_p2.contains(d))
            {
                removed.push(v.clone());
            }
        }
        if removed.is_empty() {
            break;
        }
        for r in removed {
            viable_p2.remove(&r);
        }
    }
    // Propagate `const char *` preference across mutual closure edges (e.g., `ret <-> ptr`).
    let mut cstr_set: BTreeSet<String> = viable_p2
        .iter()
        .filter(|v| {
            cand_meta_p2
                .get(*v)
                .is_some_and(|&(is_str, saw_cstr, _, _, _)| is_str || saw_cstr)
        })
        .cloned()
        .collect();
    loop {
        let mut add = Vec::new();
        for v in &viable_p2 {
            if cstr_set.contains(v) {
                continue;
            }
            if dep_edges_p2
                .get(v)
                .is_some_and(|ds| ds.iter().any(|d| cstr_set.contains(d)))
            {
                add.push(v.clone());
            }
        }
        if add.is_empty() {
            break;
        }
        for a in add {
            cstr_set.insert(a);
        }
    }
    for v in &viable_p2 {
        let new_ty = if cstr_set.contains(v) {
            "const char *"
        } else {
            "const uint8_t *"
        };
        set_var_type(
            v,
            new_ty,
            param_decls,
            raw_local_vars,
            cast_var_types,
            var_c_types,
        );
        promoted_to_byte_ptr.insert(v.clone(), new_ty);
        changed_any = true;
    }

    if !promoted_to_byte_ptr.is_empty() {
        let bp_snap = promoted_to_byte_ptr.clone();
        let var_vt_snap = var_c_types.clone();
        let rewrite_bp = |src: &str| -> String {
            let mut s = src.to_owned();
            for (v, ty) in &bp_snap {
                if !has_ident_word(&s, v) {
                    continue;
                }
                let pat_str = format!("{v} = (uintptr_t)\"");
                if s.contains(&pat_str) {
                    s = s.replace(&pat_str, &format!("{v} = \""));
                }
                let pat_g = format!("{v} = (uintptr_t)g_");
                if s.contains(&pat_g) {
                    s = s.replace(&pat_g, &format!("{v} = g_"));
                }
                let assign_pfx = format!("{v} = ");
                if let Some(pos) = s.find(&assign_pfx) {
                    let rhs_start = pos + assign_pfx.len();
                    if let Some(semi_rel) = s[rhs_start..].find(';') {
                        let rhs = s[rhs_start..rhs_start + semi_rel].trim();
                        if let Some((lu, op, ru)) = split_top_level_add_sub(rhs) {
                            let l_clean = strip_outer_parens(lu).trim();
                            let r_clean = strip_outer_parens(ru).trim();
                            let l_base = l_clean.strip_prefix("(uintptr_t)").map(str::trim);
                            let r_base = r_clean.strip_prefix("(uintptr_t)").map(str::trim);
                            let is_bp_base = |b: &str| {
                                is_global_byte_ident(b, &var_vt_snap)
                                    || is_known_byte_ptr_var(b, &var_vt_snap)
                                    || bp_snap.contains_key(b)
                            };
                            if let Some(base) = r_base.filter(|b| op == " + " && is_bp_base(b)) {
                                let off_clean = l_clean
                                    .strip_prefix("(uint64_t)")
                                    .map(|x| strip_outer_parens(x).trim())
                                    .unwrap_or(l_clean);
                                let new_rhs = format!("{base} + {off_clean}");
                                s.replace_range(rhs_start..rhs_start + semi_rel, &new_rhs);
                            } else if let Some(base) = l_base.filter(|b| is_bp_base(b)) {
                                let off_clean = r_clean
                                    .strip_prefix("(uint64_t)")
                                    .map(|x| strip_outer_parens(x).trim())
                                    .unwrap_or(r_clean);
                                let new_rhs = format!("{base}{op}{off_clean}");
                                s.replace_range(rhs_start..rhs_start + semi_rel, &new_rhs);
                            }
                        }
                    }
                }
                if *ty == "const char *" {
                    s = strip_cast_around_ident_in_text(&s, "(const char *)", v);
                    s = strip_cast_around_ident_in_text(&s, "(int8_t *)", v);
                    s = strip_cast_around_ident_in_text(&s, "(const int8_t *)", v);
                }
                for deref_p in [
                    "*(uint8_t *)(uintptr_t)",
                    "*(int8_t *)(uintptr_t)",
                    "*(uint8_t *)",
                    "*(int8_t *)",
                ] {
                    let pat_d = format!("{deref_p}{v}");
                    if s.contains(&pat_d) {
                        let mut rebuilt = String::with_capacity(s.len());
                        let mut cur = 0usize;
                        let sb = s.as_bytes();
                        while let Some(rel) = s[cur..].find(&pat_d) {
                            let p = cur + rel;
                            let e = p + pat_d.len();
                            let a_ok =
                                e == sb.len() || !(sb[e].is_ascii_alphanumeric() || sb[e] == b'_');
                            if a_ok {
                                rebuilt.push_str(&s[cur..p]);
                                rebuilt.push('*');
                                rebuilt.push_str(v);
                                cur = e;
                            } else {
                                rebuilt.push_str(&s[cur..e]);
                                cur = e;
                            }
                        }
                        rebuilt.push_str(&s[cur..]);
                        s = rebuilt;
                    }
                    let pat_add = format!("{deref_p}({v} + ");
                    while let Some(p) = s.find(&pat_add) {
                        let idx_start = p + pat_add.len();
                        let mut d = 1usize;
                        let mut close = None;
                        for (k, ch) in s[idx_start..].char_indices() {
                            match ch {
                                '(' => d += 1,
                                ')' => {
                                    d -= 1;
                                    if d == 0 {
                                        close = Some(idx_start + k);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let Some(cpos) = close else { break };
                        let idx_expr = s[idx_start..cpos].trim().to_owned();
                        let repl = format!("{v}[{idx_expr}]");
                        s.replace_range(p..cpos + 1, &repl);
                    }
                    let pat_sub = format!("{deref_p}({v} - ");
                    while let Some(p) = s.find(&pat_sub) {
                        let idx_start = p + pat_sub.len();
                        let mut d = 1usize;
                        let mut close = None;
                        for (k, ch) in s[idx_start..].char_indices() {
                            match ch {
                                '(' => d += 1,
                                ')' => {
                                    d -= 1;
                                    if d == 0 {
                                        close = Some(idx_start + k);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let Some(cpos) = close else { break };
                        let idx_expr = s[idx_start..cpos].trim().to_owned();
                        let repl = format!("*({v} - {idx_expr})");
                        s.replace_range(p..cpos + 1, &repl);
                    }
                }
            }
            s
        };
        for st in &mut hir.statements {
            if let StatementKind::Instruction { instruction } = &mut st.kind {
                let orig = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                });
                let next = rewrite_bp(&orig);
                if next != orig {
                    instruction.format_override = Some(next);
                }
            }
        }
        for expr in &mut hir.expressions {
            if let Some(ov) = &mut expr.format_override {
                let next = rewrite_bp(ov);
                if next != *ov {
                    *ov = next;
                }
            }
        }
    }

    // Pass 2c: `void *` / `const void *` pointer-carrier promotion (e.g. `ret = (uintptr_t)arg0; ... return (uint8_t *)ret;`).
    {
        let mut promoted_void_ptrs: BTreeMap<String, &'static str> = BTreeMap::new();
        let ret_is_nonconst_obj_ptr = ret_c_type.trim().ends_with('*')
            && !ret_c_type.trim().starts_with("const ")
            && !ret_c_type.contains("(*)");
        for v in &all_int_cands {
            if promoted_to_byte_ptr.contains_key(v) {
                continue;
            }
            let lines = texts_p2_idx
                .get(v.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if lines.is_empty() {
                continue;
            }
            let mut ptr_assigns = 0usize;
            let mut saw_const_src = false;
            let mut ok = true;
            for &li in lines {
                let txt = &texts_p2[li];
                let t_nc = txt
                    .split("/*")
                    .next()
                    .unwrap_or(txt)
                    .split("//")
                    .next()
                    .unwrap_or(txt)
                    .trim();
                for clause in split_inline_assign_clauses(t_nc) {
                    let ct = clause.trim();
                    if let Some((lhs_raw, rhs_raw)) = ct.split_once(" = ") {
                        let lhs = lhs_raw.trim();
                        let rhs = rhs_raw.trim_end_matches(';').trim();
                        if lhs == v {
                            let r_in = strip_outer_parens(rhs).trim();
                            if matches!(r_in, "0" | "NULL" | "0ULL" | "0U") {
                                continue;
                            }
                            if let Some(after_u) = r_in.strip_prefix("(uintptr_t)") {
                                let src_e = strip_outer_parens(after_u).trim();
                                let src_base = src_e
                                    .split_once(" + ")
                                    .filter(|(_, off)| parse_u64_lit_basic(off.trim()).is_some())
                                    .map_or(src_e, |(b, _)| strip_outer_parens(b).trim());
                                if let Some(sty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        src_base,
                                        var_c_types,
                                        &BTreeMap::new(),
                                    )
                                    && crate::ssa_decompile::types_structs::is_pointer_c_type(&sty)
                                    && !sty.contains("(*)")
                                {
                                    ptr_assigns += 1;
                                    if sty.trim_start().starts_with("const ") {
                                        saw_const_src = true;
                                    }
                                    continue;
                                }
                            }
                            ok = false;
                            break;
                        }
                        if has_ident_word(rhs, v) {
                            let r_t = strip_outer_parens(rhs).trim();
                            let cast_to_nonconst_obj_ptr =
                                split_whole_ptr_cast(r_t).is_some_and(|(ct, inn)| {
                                    strip_outer_parens(inn).trim() == v
                                        && !ct.contains("(*)")
                                        && !ct.trim_start().starts_with("const ")
                                        && var_c_types.get(lhs).is_some_and(|lt| {
                                            is_pointer_c_type(lt)
                                                && !lt.contains("(*)")
                                                && !lt.trim_start().starts_with("const ")
                                        })
                                });
                            if cast_to_nonconst_obj_ptr {
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        continue;
                    }
                    if let Some(ret_expr) = ct.strip_prefix("return ") {
                        let re = strip_outer_parens(ret_expr.trim_end_matches(';').trim()).trim();
                        let is_self = re == v
                            || (ret_is_nonconst_obj_ptr
                                && re.starts_with('(')
                                && re.ends_with(v)
                                && re[..re.len() - v.len()].trim_end().ends_with("*)"));
                        if !is_self {
                            ok = false;
                            break;
                        }
                        continue;
                    }
                    if ct.contains(&format!("{v} == 0"))
                        || ct.contains(&format!("{v} != 0"))
                        || ct.contains(&format!("{v} == NULL"))
                        || ct.contains(&format!("{v} != NULL"))
                    {
                        continue;
                    }
                    ok = false;
                    break;
                }
                if !ok {
                    break;
                }
            }
            if ok && ptr_assigns >= 1 {
                let new_ty = if saw_const_src {
                    "const void *"
                } else {
                    "void *"
                };
                set_var_type(
                    v,
                    new_ty,
                    param_decls,
                    raw_local_vars,
                    cast_var_types,
                    var_c_types,
                );
                promoted_void_ptrs.insert(v.clone(), new_ty);
                changed_any = true;
            }
        }
        if !promoted_void_ptrs.is_empty() {
            let rewrite_vp = |src: &str| -> String {
                let mut s = src.to_owned();
                for (v, ty) in &promoted_void_ptrs {
                    if !has_ident_word(&s, v) {
                        continue;
                    }
                    let pat = format!("{v} = (uintptr_t)");
                    let pat2 = format!("{v} = ((uintptr_t)");
                    if s.contains(&pat) || s.contains(&pat2) {
                        if let Some((lhs_s, rhs_s)) = split_top_level_assign(&s)
                            && lhs_s.trim() == v
                        {
                            let r_in =
                                strip_outer_parens(rhs_s.trim_end_matches(';').trim()).trim();
                            if let Some(after_u) = r_in.strip_prefix("(uintptr_t)") {
                                let inner = strip_outer_parens(after_u).trim();
                                if let Some((b_raw, off_raw)) = inner.split_once(" + ")
                                    && parse_u64_lit_basic(off_raw.trim()).is_some()
                                {
                                    let b = strip_outer_parens(b_raw).trim();
                                    s = format!("{v} = (uint8_t *){b} + {};", off_raw.trim());
                                } else {
                                    s = format!("{v} = {inner};");
                                }
                            }
                        } else if s.contains(&pat) {
                            s = s.replace(&pat, &format!("{v} = "));
                        }
                    }
                    if *ty == "void *"
                        && let Some((lhs_s, rhs_s)) = split_top_level_assign(&s)
                        && let Some((ct, inn)) = split_whole_ptr_cast(
                            strip_outer_parens(rhs_s.trim_end_matches(';').trim()).trim(),
                        )
                        && strip_outer_parens(inn).trim() == v
                        && !ct.contains("(*)")
                        && !ct.trim_start().starts_with("const ")
                    {
                        s = format!("{} = {v};", lhs_s.trim());
                    }
                    if *ty == "void *"
                        && ret_is_nonconst_obj_ptr
                        && s.trim_start().starts_with("return (")
                        && let Some((head, tail)) = s.split_once("//")
                    {
                        let ht = head.trim();
                        if ht.ends_with(&format!("*){v};")) || ht.ends_with(&format!("*) {v};")) {
                            s = format!("return {v}; //{tail}");
                        }
                    } else if *ty == "void *"
                        && ret_is_nonconst_obj_ptr
                        && s.trim_start().starts_with("return (")
                    {
                        let ht = s.trim();
                        if ht.ends_with(&format!("*){v};")) || ht.ends_with(&format!("*) {v};")) {
                            s = format!("return {v};");
                        }
                    }
                }
                s
            };
            for st in &mut hir.statements {
                if let StatementKind::Instruction { instruction } = &mut st.kind {
                    let orig = instruction.format_override.clone().unwrap_or_else(|| {
                        crate::hir::printer::render_instruction(&hir.expressions, instruction)
                    });
                    let next = rewrite_vp(&orig);
                    if next != orig {
                        instruction.format_override = Some(next);
                    }
                }
            }
        }
    }

    changed_any
}

fn swap_commutative_byte_index_subscripts(
    hir: &mut HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [LocalVarInfo],
    param_decls: &mut [(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    pointer_bytes: u16,
) -> bool {
    let texts = collect_hir_stmt_texts(hir);
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let idx_int_ok = |ty: &str| {
        if pointer_bytes == 4 {
            matches!(ty.trim(), "uint32_t" | "int32_t" | "uintptr_t")
        } else {
            matches!(ty.trim(), "uint64_t" | "int64_t" | "uintptr_t")
        }
    };
    let is_byte_ptr_local = |name: &str| {
        !name.starts_with("g_")
            && !stack_buffer_names.contains(name)
            && !param_decls.iter().any(|(p, _)| p == name)
            && raw_local_vars.iter().any(|r| r.display_name == name)
            && var_c_types
                .get(name)
                .is_some_and(|t| matches!(t.trim(), "uint8_t *" | "char *" | "int8_t *"))
    };
    for txt in &texts {
        let b = txt.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                let s = i;
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let lhs = &txt[s..i];
                if b.get(i) == Some(&b'[')
                    && let Some(cb) = txt[i + 1..].find(']')
                {
                    let inner = txt[i + 1..i + 1 + cb].trim();
                    if !inner.is_empty()
                        && inner
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                        && is_byte_ptr_local(lhs)
                        && var_c_types.get(inner).is_some_and(|t| idx_int_ok(t))
                    {
                        pairs.insert((lhs.to_owned(), inner.to_owned()));
                    }
                    i += cb + 2;
                    continue;
                }
                continue;
            }
            i += 1;
        }
    }
    if pairs.is_empty() {
        return false;
    }
    let has_word = |hay: &str, w: &str| -> bool {
        let mut from = 0usize;
        while let Some(rel) = hay[from..].find(w) {
            let p = from + rel;
            let e = p + w.len();
            let b_ok = p == 0
                || !(hay.as_bytes()[p - 1].is_ascii_alphanumeric()
                    || hay.as_bytes()[p - 1] == b'_');
            let a_ok = e == hay.len()
                || !(hay.as_bytes()[e].is_ascii_alphanumeric() || hay.as_bytes()[e] == b'_');
            if b_ok && a_ok {
                return true;
            }
            from = e;
        }
        false
    };
    let mut accepted: Vec<(String, String, bool)> = Vec::new();
    let mut used_idx: BTreeSet<String> = BTreeSet::new();
    let mut used_base: BTreeSet<String> = BTreeSet::new();
    for (idx_v, base_v) in pairs {
        if used_idx.contains(&idx_v) || used_base.contains(&base_v) {
            continue;
        }
        let mut idx_ok = true;
        let mut base_ok = true;
        let mut base_mutated = false;
        for txt in &texts {
            if has_word(txt, &idx_v) {
                if has_word(txt, &format!("&{idx_v}"))
                    || txt.contains(&format!("{idx_v}->"))
                    || txt.contains(&format!("*{idx_v}"))
                {
                    idx_ok = false;
                    break;
                }
                let idx_br = format!("{idx_v}[");
                let mut from = 0usize;
                while let Some(rel) = txt[from..].find(&idx_br) {
                    let pos = from + rel;
                    let b_ok = pos == 0
                        || !(txt.as_bytes()[pos - 1].is_ascii_alphanumeric()
                            || txt.as_bytes()[pos - 1] == b'_');
                    if b_ok {
                        let rest = &txt[pos + idx_br.len()..];
                        if let Some(cb) = rest.find(']') {
                            if rest[..cb].trim() != base_v {
                                idx_ok = false;
                                break;
                            }
                            let aft = rest[cb + 1..].trim_start();
                            if (aft.starts_with('=') && !aft.starts_with("=="))
                                || aft.starts_with("+=")
                                || aft.starts_with("-=")
                            {
                                base_mutated = true;
                            }
                        } else {
                            idx_ok = false;
                            break;
                        }
                    }
                    from = pos + idx_br.len();
                }
                if !idx_ok {
                    break;
                }
                let trimmed = txt.trim();
                if let Some((lhs, rhs)) = split_top_level_assign(trimmed)
                    && lhs.trim() == idx_v
                {
                    let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                    let ok_rhs = matches!(rt, "0" | "0U" | "0ULL" | "NULL")
                        || rt == format!("{idx_v} + 1")
                        || rt == format!("{idx_v} - 1")
                        || rt.starts_with("(uint8_t *)")
                        || rt.starts_with("(char *)");
                    if !ok_rhs {
                        idx_ok = false;
                        break;
                    }
                }
            }
            if has_word(txt, &base_v) {
                if has_word(txt, &format!("&{base_v}"))
                    || txt.contains(&format!("{base_v}->"))
                    || txt.contains(&format!("{base_v} <<"))
                    || txt.contains(&format!("{base_v} >>"))
                    || txt.contains(&format!("{base_v} /"))
                    || txt.contains(&format!("{base_v} %"))
                    || txt.contains(&format!("return {base_v};"))
                {
                    base_ok = false;
                    break;
                }
                let stripped = txt
                    .replace(&format!("{idx_v}[{base_v}]"), "")
                    .replace(&format!("{base_v} == 0"), "")
                    .replace(&format!("{base_v} != 0"), "")
                    .replace(&format!("{base_v} == NULL"), "")
                    .replace(&format!("{base_v} != NULL"), "")
                    .replace(&format!("*(uint8_t *)({base_v} + "), "")
                    .replace(&format!("*(int8_t *)({base_v} + "), "");
                // Ensure remaining occurrences of `base_v` are inside `*(uint8_t *)(base_v + ...)` or `*(int8_t *)(base_v + ...)`.
                if has_word(&stripped, &base_v) {
                    base_ok = false;
                    break;
                }
            }
        }
        if idx_ok && base_ok {
            used_idx.insert(idx_v.clone());
            used_base.insert(base_v.clone());
            accepted.push((idx_v, base_v, base_mutated));
        }
    }
    if accepted.is_empty() {
        return false;
    }
    let idx_new_ty = if pointer_bytes == 4 {
        "uint32_t"
    } else {
        "uint64_t"
    };
    for (idx_v, base_v, base_mutated) in &accepted {
        let base_new_ty = if *base_mutated {
            "uint8_t *"
        } else {
            "const uint8_t *"
        };
        var_c_types.insert(idx_v.clone(), idx_new_ty.to_owned());
        for info in raw_local_vars.iter_mut() {
            if info.display_name == *idx_v {
                info.c_type = idx_new_ty.to_owned();
            } else if info.display_name == *base_v {
                info.c_type = base_new_ty.to_owned();
            }
        }
        var_c_types.insert(base_v.clone(), base_new_ty.to_owned());
        for (p, pt) in param_decls.iter_mut() {
            if p == base_v {
                *pt = base_new_ty.to_owned();
            }
        }
    }
    let rewrite_s = |src: &str| -> String {
        let mut s = src.to_owned();
        for (idx_v, base_v, _) in &accepted {
            let pat = format!("{idx_v}[{base_v}]");
            if s.contains(&pat) {
                s = s.replace(&pat, &format!("{base_v}[{idx_v}]"));
            }
            let dpat = format!("*(uint8_t *)({base_v} + ");
            while let Some(pos) = s.find(&dpat) {
                let start = pos + dpat.len();
                let mut d = 1usize;
                let mut close = None;
                for (k, ch) in s[start..].char_indices() {
                    match ch {
                        '(' => d += 1,
                        ')' => {
                            d -= 1;
                            if d == 0 {
                                close = Some(start + k);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(cpos) = close else { break };
                let off_e = s[start..cpos].trim().to_owned();
                let repl = format!("{base_v}[{off_e}]");
                s.replace_range(pos..cpos + 1, &repl);
            }
            let cpat = format!("(uintptr_t){idx_v} == ");
            if s.contains(&cpat) {
                s = s.replace(&cpat, &format!("{idx_v} == "));
            }
            let cpat2 = format!("(uintptr_t){idx_v} != ");
            if s.contains(&cpat2) {
                s = s.replace(&cpat2, &format!("{idx_v} != "));
            }
        }
        s
    };
    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let next = rewrite_s(&orig);
            if next != orig {
                instruction.format_override = Some(next);
            }
        }
    }
    for expr in &mut hir.expressions {
        if let Some(ov) = &expr.format_override {
            let next = rewrite_s(ov);
            if next != *ov {
                expr.format_override = Some(next);
            }
        }
    }
    true
}

fn fold_rodata_byte_array_indexing(
    hir: &mut HirFunction,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) {
    let is_byte_global = |g: &str| -> bool {
        let Some(hex) = g.strip_prefix("g_") else {
            return false;
        };
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        match var_c_types.get(g).map(|t| t.trim()) {
            Some("const uint8_t *" | "uint8_t *" | "const char *" | "char *") => true,
            Some(other) => other.starts_with("const uint8_t[") || other.starts_with("uint8_t["),
            None => true,
        }
    };
    let is_int_idx = |expr: &str| -> bool {
        let e = strip_outer_parens(expr).trim();
        let e = e
            .strip_prefix("(uintptr_t)")
            .or_else(|| e.strip_prefix("(uint64_t)"))
            .or_else(|| e.strip_prefix("(uint32_t)"))
            .map(|r| strip_outer_parens(r).trim())
            .unwrap_or(e);
        if e.is_empty() {
            return false;
        }
        if parse_u64_lit_basic(e).is_some() {
            return true;
        }
        expr_c_type_with_fields(e, var_c_types, field_types)
            .as_deref()
            .is_some_and(|t| !is_pointer_c_type(t) && !t.starts_with("struct "))
    };
    let strip_uptr_or_u8_addr = |term: &str| -> Option<String> {
        let t = strip_outer_parens(term).trim();
        let inner = t
            .strip_prefix("(uintptr_t)")
            .or_else(|| t.strip_prefix("(uint8_t *)"))
            .or_else(|| t.strip_prefix("(const uint8_t *)"))
            .map(|r| strip_outer_parens(r).trim())?;
        let g = inner.strip_prefix('&').map(str::trim)?;
        is_byte_global(g).then(|| g.to_owned())
    };
    let clean_idx_term = |term: &str| -> String {
        let t = strip_outer_parens(term).trim();
        for pfx in ["(uintptr_t)", "(uint64_t)", "(int64_t)"] {
            if let Some(rest) = t.strip_prefix(pfx) {
                return strip_outer_parens(rest).trim().to_owned();
            }
        }
        t.to_owned()
    };
    let rewrite = |src: &str| -> String {
        if !src.contains("&g_") {
            return src.to_owned();
        }
        let mut s = src.to_owned();
        let mut sf = 0usize;
        while let Some(rel) = s[sf..].find("*(") {
            let start = sf + rel;
            let after_star = start + 2;
            // Shape A: `*((uint8_t *)(&g_HEX) + idx)` or `*((const uint8_t *)(&g_HEX) + idx)`.
            if s.as_bytes().get(after_star) == Some(&b'(')
                && let Some(outer_close) = find_matching_paren_simple(&s, start + 1)
            {
                let inner_expr = s[start + 2..outer_close].trim();
                if let Some((lhs, rhs)) = inner_expr.split_once(" + ") {
                    let hit_a = if let Some(g) = strip_uptr_or_u8_addr(lhs)
                        && is_int_idx(rhs)
                    {
                        Some(format!("{g}[{}]", clean_idx_term(rhs)))
                    } else if let Some(g) = strip_uptr_or_u8_addr(rhs)
                        && is_int_idx(lhs)
                    {
                        Some(format!("{g}[{}]", clean_idx_term(lhs)))
                    } else {
                        None
                    };
                    if let Some(repl) = hit_a {
                        s.replace_range(start..=outer_close, &repl);
                        sf = start + repl.len();
                        continue;
                    }
                }
            }
            // Shape B: `*(uint8_t *)((uintptr_t)(&g_HEX) + idx)` etc.
            let dbl = s.as_bytes().get(after_star) == Some(&b'(');
            let cast_open = if dbl { after_star } else { after_star - 1 };
            let Some(cast_close) = find_matching_paren_simple(&s, cast_open) else {
                sf = after_star;
                continue;
            };
            let cty = s[cast_open + 1..cast_close].trim();
            if !matches!(cty, "uint8_t *" | "const uint8_t *") {
                sf = after_star;
                continue;
            }
            let after_cast = cast_close + 1;
            let ws = s[after_cast..].len() - s[after_cast..].trim_start().len();
            let arg_open = after_cast + ws;
            if s.as_bytes().get(arg_open) != Some(&b'(') {
                sf = after_star;
                continue;
            }
            let Some(arg_close) = find_matching_paren_simple(&s, arg_open) else {
                sf = after_star;
                continue;
            };
            let total_end = if dbl {
                let tail = arg_close + 1;
                let ws2 = s[tail..].len() - s[tail..].trim_start().len();
                if s.as_bytes().get(tail + ws2) != Some(&b')') {
                    sf = after_star;
                    continue;
                }
                tail + ws2 + 1
            } else {
                arg_close + 1
            };
            let inner = s[arg_open + 1..arg_close].trim();
            let hit = if let Some((lhs, rhs)) = inner.split_once(" + ") {
                if let Some(g) = strip_uptr_or_u8_addr(lhs)
                    && is_int_idx(rhs)
                {
                    Some(format!("{g}[{}]", clean_idx_term(rhs)))
                } else if let Some(g) = strip_uptr_or_u8_addr(rhs)
                    && is_int_idx(lhs)
                {
                    Some(format!("{g}[{}]", clean_idx_term(lhs)))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(repl) = hit {
                s.replace_range(start..total_end, &repl);
                sf = start + repl.len();
            } else {
                sf = after_star;
            }
        }
        s
    };
    let mut pred_eids: Vec<ExprId> = Vec::new();
    fn collect_pred_eids(p: &Predicate, out: &mut Vec<ExprId>) {
        let mut work = vec![p];
        while let Some(cur) = work.pop() {
            if let Some(cmp) = &cur.comparison {
                out.push(cmp.left);
                out.push(cmp.right);
            }
            out.push(cur.expression);
            if let Some(tree) = &cur.tree {
                match tree {
                    PredicateTree::And(items) | PredicateTree::Or(items) => {
                        work.extend(items.iter());
                    }
                }
            }
        }
    }
    for st in &mut hir.statements {
        match &mut st.kind {
            StatementKind::Instruction { instruction } => {
                let orig = instruction.format_override.clone().unwrap_or_else(|| {
                    crate::hir::printer::render_instruction(&hir.expressions, instruction)
                });
                let next = rewrite(&orig);
                if next != orig {
                    instruction.format_override = Some(next);
                }
            }
            StatementKind::ConditionalJump { test, .. } => collect_pred_eids(test, &mut pred_eids),
            StatementKind::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        collect_pred_eids(test, &mut pred_eids);
                    }
                    Region::Switch { selector, .. } => pred_eids.push(*selector),
                    _ => {}
                }
                if let Some(pt) = post_test {
                    collect_pred_eids(pt, &mut pred_eids);
                }
            }
            _ => {}
        }
    }
    for eid in pred_eids {
        let rendered = crate::hir::printer::render_expr(&hir.expressions, eid);
        if rendered.contains("&g_") {
            let next = rewrite(&rendered);
            if next != rendered
                && let Some(e) = hir.expressions.get_mut(eid)
            {
                e.format_override = Some(next);
            }
        }
    }
    for expr in &mut hir.expressions {
        if let Some(ov) = &expr.format_override {
            let next = rewrite(ov);
            if next != *ov {
                expr.format_override = Some(next);
            }
        }
    }
}

fn find_matching_paren_simple(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    for (i, &b) in bytes[open_idx..].iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + i);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_u64_lit_basic(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

#[allow(clippy::too_many_arguments)]
fn narrow_32bit_only_params_post_hir(
    hir: &mut HirFunction,
    param_decls: &mut [(String, String)],
    cast_var_types: &mut BTreeMap<String, String>,
    var_c_types: &mut BTreeMap<String, String>,
    struct_field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
    self_fn_ident: &str,
    unprototyped_externs: &BTreeSet<String>,
) -> bool {
    let texts = collect_hir_stmt_texts(hir);
    let idx = build_ident_line_index(&texts);
    let ret_is_64 = matches!(ret_c_type.trim(), "uint64_t" | "int64_t" | "uintptr_t");
    let mut changed = false;
    let is_32_or_less_ty = |t: &str| {
        matches!(
            t.trim(),
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "bool"
                | "char"
                | "int"
                | "unsigned int"
        )
    };
    for pdecl in param_decls.iter_mut() {
        let pname = pdecl.0.clone();
        let pty = pdecl.1.trim().to_owned();
        if !matches!(pty.as_str(), "uint64_t" | "int64_t") {
            continue;
        }
        let Some(lines) = idx.get(pname.as_str()) else {
            continue;
        };
        let mut u32_casts = 0usize;
        let mut i32_casts = 0usize;
        let mut safe = true;
        for &li in lines {
            let txt = &texts[li];
            if txt.contains(&format!("&{pname}"))
                || txt.contains(&format!("(uintptr_t){pname}"))
                || txt.contains(&format!("(intptr_t){pname}"))
                || txt.contains(&format!("(uint64_t){pname}"))
                || txt.contains(&format!("(int64_t){pname}"))
                || txt.contains(&format!("*){pname}"))
                || txt.contains(&format!("{pname}["))
                || txt.contains(&format!("*{pname}"))
                || txt.contains(&format!("{pname}->"))
                || (!self_fn_ident.is_empty() && txt.contains(&format!("{self_fn_ident}(")))
                || (ret_is_64 && txt.trim() == format!("return {pname};"))
            {
                safe = false;
                break;
            }
            if txt.contains(&format!("{pname} <<")) || txt.contains(&format!("{pname} >>")) {
                safe = false;
                break;
            }
            let u_pat = format!("(uint32_t){pname}");
            let i_pat = format!("(int32_t){pname}");
            u32_casts += txt.matches(&u_pat).count();
            i32_casts += txt.matches(&i_pat).count();
            let trimmed = txt.trim();
            if let Some((lhs, rhs)) = split_top_level_assign(trimmed) {
                if lhs.trim() == pname {
                    safe = false;
                    break;
                }
                let lhs_ty =
                    expr_c_type_with_fields(lhs.trim(), cast_var_types, struct_field_types);
                let rhs_clean = rhs.trim_end_matches(';').trim();
                let rhs_narrow_ok = rhs_clean == pname
                    || rhs_clean == format!("(uint32_t){pname}")
                    || rhs_clean == format!("(int32_t){pname}")
                    || rhs_clean.contains(&format!("(uint32_t){pname}"))
                    || rhs_clean.contains(&format!("(int32_t){pname}"))
                    || lhs_ty.as_deref().is_some_and(is_32_or_less_ty);
                if !rhs_narrow_ok {
                    safe = false;
                    break;
                }
            } else {
                // Predicate / call / return line: strip explicit `(uint32_t)pname` / `(int32_t)pname`,
                // `(uint32_t)(... pname ...)` casts, `(pname * 1|2|4|8)`, and bare args to unprototyped calls.
                let mut masked = txt.replace(&u_pat, "__N__").replace(&i_pat, "__N__");
                for sc in [" * 1)", " * 2)", " * 4)", " * 8)"] {
                    masked = masked.replace(&format!("({pname}{sc}"), "__N__");
                }
                for cast_p in ["(uint32_t)(", "(int32_t)("] {
                    while let Some(pos) = masked.find(cast_p) {
                        let open = pos + cast_p.len() - 1;
                        if let Some(close) = find_matching_paren_simple(&masked, open) {
                            masked.replace_range(pos..=close, "__N__");
                        } else {
                            break;
                        }
                    }
                }
                // Strip bare `pname` when it appears directly as an argument to an unprototyped extern call.
                for ext in unprototyped_externs {
                    if !masked.contains(ext.as_str()) {
                        continue;
                    }
                    let pat_call = format!("{ext}(");
                    if let Some(cp) = masked.find(&pat_call)
                        && let Some(close) = find_matching_paren_simple(&masked, cp + ext.len())
                    {
                        let inner_args = masked[cp + ext.len() + 1..close].to_owned();
                        let updated: Vec<String> = inner_args
                            .split(',')
                            .map(|a| {
                                if a.trim() == pname {
                                    " __N__".to_owned()
                                } else {
                                    a.to_owned()
                                }
                            })
                            .collect();
                        masked.replace_range(cp + ext.len() + 1..close, &updated.join(","));
                    }
                }
                if masked.contains(&pname) {
                    let mut from = 0usize;
                    while let Some(rel) = masked[from..].find(&pname) {
                        let p = from + rel;
                        let e = p + pname.len();
                        let b_ok = p == 0
                            || !(masked.as_bytes()[p - 1].is_ascii_alphanumeric()
                                || masked.as_bytes()[p - 1] == b'_');
                        let a_ok = e == masked.len()
                            || !(masked.as_bytes()[e].is_ascii_alphanumeric()
                                || masked.as_bytes()[e] == b'_');
                        if b_ok && a_ok {
                            safe = false;
                            break;
                        }
                        from = e;
                    }
                    if !safe {
                        break;
                    }
                }
            }
        }
        if safe && (u32_casts + i32_casts >= 1) {
            let new_ty = if i32_casts > u32_casts {
                "int32_t"
            } else {
                "uint32_t"
            };
            pdecl.1 = new_ty.to_owned();
            cast_var_types.insert(pname.clone(), new_ty.to_owned());
            var_c_types.insert(pname, new_ty.to_owned());
            changed = true;
        }
    }
    changed
}

fn prune_int_assigned_void_ptr_externs(
    hir: &mut HirFunction,
    void_ptr_externs: &mut BTreeSet<String>,
    int_returning_externs: &mut BTreeSet<String>,
    cast_var_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
) -> bool {
    if void_ptr_externs.is_empty() {
        return false;
    }
    let builtin_sigs = default_type_library();
    let texts = collect_hir_stmt_texts(hir);
    let ret_is_ptr = is_pointer_c_type(ret_c_type) && !ret_c_type.contains("(*)");
    let mut to_prune: Vec<String> = Vec::new();
    for cname in void_ptr_externs.iter() {
        if is_c_preamble_std_func(cname)
            || matches!(
                cname.as_str(),
                "__errno_location" | "__ctype_toupper_loc" | "__ctype_tolower_loc"
            )
            || builtin_sigs
                .get_function_with_builtins(cname)
                .is_some_and(|sig| {
                    matches!(sig.return_type.as_ref(), zeus_types::TypeKind::Pointer(_))
                })
        {
            continue;
        }
        let call_pat = format!("{cname}(");
        let mut int_assigns = 0usize;
        let mut bad = false;
        for txt in &texts {
            if !txt.contains(&call_pat) {
                continue;
            }
            let t = txt.trim();
            if ret_is_ptr && t.contains("return ") && t.contains(&call_pat) {
                bad = true;
                break;
            }
            if let Some((lhs, rhs)) = split_top_level_assign(t) {
                let rhs_t = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                let is_uptr_call = rhs_t
                    .strip_prefix("(uintptr_t)")
                    .map(|r| strip_outer_parens(r.trim()).trim())
                    .is_some_and(|r| r.starts_with(&call_pat));
                let is_bare_call = rhs_t.starts_with(&call_pat);
                if (is_uptr_call || is_bare_call)
                    && expr_c_type_with_fields(lhs.trim(), cast_var_types, field_types)
                        .as_deref()
                        .is_some_and(|lt| !is_pointer_c_type(lt))
                {
                    int_assigns += 1;
                    continue;
                }
                bad = true;
                break;
            }
            if t.starts_with(&call_pat) && t.ends_with(");") {
                continue;
            }
            bad = true;
            break;
        }
        if !bad && int_assigns >= 1 {
            to_prune.push(cname.clone());
        }
    }
    if to_prune.is_empty() {
        return false;
    }
    for cname in &to_prune {
        void_ptr_externs.remove(cname);
        int_returning_externs.insert(cname.clone());
    }
    let rewrite = |src: &str| -> String {
        let mut s = src.to_owned();
        for cname in &to_prune {
            let p1 = format!("(uintptr_t)({cname}(");
            while let Some(pos) = s.find(&p1) {
                let outer_open = pos + "(uintptr_t)".len();
                if let Some(outer_close) = find_matching_paren_simple(&s, outer_open) {
                    let inner = s[outer_open + 1..outer_close].to_owned();
                    s.replace_range(pos..=outer_close, &inner);
                } else {
                    break;
                }
            }
        }
        s
    };
    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let next = rewrite(&orig);
            if next != orig {
                instruction.format_override = Some(next);
            }
        }
    }
    true
}

fn fold_vtable_slot_loads(
    hir: &mut HirFunction,
    cast_var_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    pointer_bytes: u16,
) {
    let (word_ty, word_sz) = if pointer_bytes == 4 {
        ("uint32_t", 4u64)
    } else {
        ("uint64_t", 8u64)
    };
    let pat = format!("(fn_ptr_t)*({word_ty} *)(*({word_ty} *)");
    let rewrite = |src: &str| -> String {
        if !src.contains(&pat) {
            return src.to_owned();
        }
        let mut s = src.to_owned();
        let mut sf = 0usize;
        while let Some(rel) = s[sf..].find(&pat) {
            let pos = sf + rel;
            let rest = &s[pos + pat.len()..];
            let Some((base_raw, tail)) = rest.split_once(" + ") else {
                sf = pos + pat.len();
                continue;
            };
            let Some((off_raw, _)) = tail.split_once(')') else {
                sf = pos + pat.len();
                continue;
            };
            let base = strip_outer_parens(base_raw.trim()).trim();
            let Some(off) = parse_u64_lit_basic(off_raw.trim()) else {
                sf = pos + pat.len();
                continue;
            };
            if off % word_sz != 0 {
                sf = pos + pat.len();
                continue;
            }
            let is_ptr_base = expr_c_type_with_fields(base, cast_var_types, field_types)
                .as_deref()
                .is_some_and(|t| is_pointer_c_type(t) && !is_fn_ptr_c_type(t));
            if !is_ptr_base {
                sf = pos + pat.len();
                continue;
            }
            let end = pos + pat.len() + base_raw.len() + " + ".len() + off_raw.len() + 1;
            let repl = format!("(*(fn_ptr_t **){base})[{}]", off / word_sz);
            s.replace_range(pos..end, &repl);
            sf = pos + repl.len();
        }
        s
    };
    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let next = rewrite(&orig);
            if next != orig {
                instruction.format_override = Some(next);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_pointer_only_struct_fields(
    hir: &HirFunction,
    synthesized_struct_defs: &mut [String],
    struct_fields_post: &mut BTreeMap<String, BTreeMap<u64, String>>,
    struct_field_types: &mut BTreeMap<(String, String), String>,
    cast_var_types: &BTreeMap<String, String>,
    stack_struct_locals: &BTreeMap<String, String>,
    global_struct_defs: &BTreeMap<u64, (String, String)>,
    array_structs: &BTreeMap<String, crate::aggregates::ArrayStructLayout>,
    pointer_bytes: u16,
) -> bool {
    let texts = collect_hir_stmt_texts(hir);
    let mut blocked: BTreeSet<String> = BTreeSet::new();
    for sty in stack_struct_locals.values() {
        blocked.insert(sty.trim_start_matches("struct ").trim().to_owned());
    }
    for (_, tname) in global_struct_defs.values() {
        blocked.insert(tname.clone());
    }
    for (vname, ty) in cast_var_types {
        let t = ty.trim();
        if let Some(rest) = t.strip_prefix("struct ") {
            let base = rest
                .trim_start_matches("const ")
                .split([' ', '*', '['])
                .next()
                .unwrap_or("");
            let is_subscripted = array_structs.contains_key(vname)
                && texts.iter().any(|ln| ln.contains(&format!("{vname}[")));
            if !t.contains('*') || is_subscripted {
                blocked.insert(base.to_owned());
            }
        }
    }
    let scalar_sz = |ty: &str| -> Option<u64> {
        match ty.trim() {
            "uint8_t" | "int8_t" => Some(1),
            "uint16_t" | "int16_t" => Some(2),
            "uint32_t" | "int32_t" => Some(4),
            "uint64_t" | "int64_t" => Some(8),
            _ => None,
        }
    };
    type ParsedField = (u64, u64, String, String);
    let parse_struct_def = |def: &str| -> Option<(String, Vec<ParsedField>)> {
        let rest = def.trim().strip_prefix("struct ")?;
        let (name_raw, body_raw) = rest.split_once('{')?;
        let sname = name_raw.trim().to_owned();
        if !sname.starts_with("auto_s_") || blocked.contains(&sname) {
            return None;
        }
        let body = body_raw
            .trim()
            .strip_suffix("};")?
            .trim()
            .replace('\n', " ");
        if body.contains("union ") || body.contains("struct ") && !body.contains('*') {
            return None;
        }
        let mut fields: Vec<(u64, u64, String, String)> = Vec::new();
        let mut cur_off = 0u64;
        for decl in body.split(';') {
            let d = decl.trim();
            if d.is_empty() {
                continue;
            }
            if d.contains("(*)") {
                let sz = u64::from(pointer_bytes);
                let align = sz.max(1);
                cur_off = cur_off.div_ceil(align) * align;
                let fname = d
                    .split("(*")
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                if fname.is_empty() {
                    return None;
                }
                fields.push((cur_off, sz, fname, d.to_owned()));
                cur_off += sz;
                continue;
            }
            let (ty_part, names_part) = if let Some(star) = d.rfind('*') {
                (d[..=star].trim().to_owned(), d[star + 1..].trim())
            } else {
                let sp = d.rfind(' ')?;
                (d[..sp].trim().to_owned(), d[sp + 1..].trim())
            };
            let is_ptr_ty = ty_part.ends_with('*') || ty_part == "fn_ptr_t";
            let (elem_sz, elem_align) = if is_ptr_ty {
                let sz = u64::from(pointer_bytes);
                (sz, sz)
            } else {
                let sz = scalar_sz(&ty_part)?;
                (sz, sz)
            };
            for raw_item in names_part.split(',') {
                let item = raw_item.trim();
                let (item_ptr_prefix, item_clean) = if let Some(r) = item.strip_prefix('*') {
                    ("*", r.trim())
                } else {
                    ("", item)
                };
                let (fname, arr_cnt) = if let Some(lb) = item_clean.find('[') {
                    let rb = item_clean.find(']')?;
                    let cnt = item_clean[lb + 1..rb].trim().parse::<u64>().ok()?;
                    (&item_clean[..lb], cnt)
                } else {
                    (item_clean, 1u64)
                };
                let (fsz, falign) = if !item_ptr_prefix.is_empty() {
                    let p = u64::from(pointer_bytes);
                    (p * arr_cnt, p)
                } else {
                    (elem_sz * arr_cnt, elem_align)
                };
                cur_off = cur_off.div_ceil(falign) * falign;
                if !fname.starts_with("pad_") {
                    let full_decl = if arr_cnt > 1 {
                        format!("{ty_part}{item_ptr_prefix} {fname}[{arr_cnt}]")
                    } else if !item_ptr_prefix.is_empty() {
                        format!("{ty_part} *{fname}")
                    } else if ty_part.ends_with('*') {
                        format!("{ty_part}{fname}")
                    } else {
                        format!("{ty_part} {fname}")
                    };
                    fields.push((cur_off, fsz, fname.to_owned(), full_decl));
                }
                cur_off += fsz;
            }
        }
        Some((sname, fields))
    };
    let mut parsed: BTreeMap<String, (usize, Vec<ParsedField>)> = BTreeMap::new();
    for (idx, def) in synthesized_struct_defs.iter().enumerate() {
        if let Some((sname, fields)) = parse_struct_def(def) {
            parsed.insert(sname, (idx, fields));
        }
    }
    if parsed.is_empty() {
        return false;
    }
    let mut additions: BTreeMap<String, BTreeMap<u64, (u64, String)>> = BTreeMap::new();
    let mut conflicts: BTreeSet<(String, u64)> = BTreeSet::new();
    for txt in &texts {
        if !(txt.contains("(uint8_t *)") || txt.contains("(uintptr_t)")) || !txt.contains(" + ") {
            continue;
        }
        let mut sf = 0usize;
        while let Some(rel) = txt[sf..].find("*(") {
            let start = sf + rel;
            let after_star = start + 2;
            let dbl = txt.as_bytes().get(after_star) == Some(&b'(');
            let cast_open = if dbl { after_star } else { after_star - 1 };
            let Some(cast_close) = find_matching_paren_simple(txt, cast_open) else {
                sf = after_star;
                continue;
            };
            let cast_ty = txt[cast_open + 1..cast_close].trim();
            let Some(elem_ty) = cast_ty.strip_suffix('*').map(str::trim) else {
                sf = after_star;
                continue;
            };
            let Some(esz) = scalar_sz(elem_ty) else {
                sf = after_star;
                continue;
            };
            let after_cast = cast_close + 1;
            let ws = txt[after_cast..].len() - txt[after_cast..].trim_start().len();
            let arg_open = after_cast + ws;
            if txt.as_bytes().get(arg_open) != Some(&b'(') {
                sf = after_star;
                continue;
            }
            let Some(arg_close) = find_matching_paren_simple(txt, arg_open) else {
                sf = after_star;
                continue;
            };
            let inner = txt[arg_open + 1..arg_close].trim();
            if let Some((base_part, off_raw)) = inner.split_once(" + ")
                && let Some(off) = parse_u64_lit_basic(off_raw.trim())
                && off <= 0x4000
                && off % esz == 0
            {
                let bp = strip_outer_parens(base_part.trim()).trim();
                let bp = bp
                    .strip_prefix("(uint8_t *)")
                    .or_else(|| bp.strip_prefix("(uintptr_t)"));
                let base_opt = bp.map(|r| strip_outer_parens(r.trim()).trim());
                if let Some(base) = base_opt
                    && let Some(bty) = cast_var_types.get(base)
                    && let Some(sname) = bty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .and_then(|s| s.strip_prefix("struct "))
                    && let Some((_, existing)) = parsed.get(sname)
                {
                    let overlaps = existing
                        .iter()
                        .any(|(eo, es, _, _)| off < eo + es && off + esz > *eo);
                    if !overlaps && !conflicts.contains(&(sname.to_owned(), off)) {
                        let entry = additions.entry(sname.to_owned()).or_default();
                        if let Some((prev_sz, _)) = entry.get(&off) {
                            if *prev_sz != esz {
                                entry.remove(&off);
                                conflicts.insert((sname.to_owned(), off));
                            }
                        } else {
                            let new_overlaps = entry
                                .iter()
                                .any(|(ao, (as_, _))| off < ao + as_ && off + esz > *ao);
                            if !new_overlaps {
                                entry.insert(off, (esz, elem_ty.to_owned()));
                            }
                        }
                    }
                }
            }
            sf = after_star;
        }
    }
    if additions.is_empty() {
        return false;
    }
    let mut updated_any = false;
    for (sname, new_fields) in additions {
        if new_fields.is_empty() {
            continue;
        }
        let Some((def_idx, mut fields)) = parsed.remove(&sname) else {
            continue;
        };
        for (&off, &(sz, ref ty)) in &new_fields {
            let fname = format!("field_{off:x}");
            let decl = format!("{ty} {fname}");
            fields.push((off, sz, fname.clone(), decl));
            struct_field_types.insert((format!("struct {sname}"), fname.clone()), ty.clone());
            struct_field_types.insert((sname.clone(), fname.clone()), ty.clone());
            for (vname, vty) in cast_var_types {
                if vty.trim() == format!("struct {sname} *")
                    || vty.trim() == format!("const struct {sname} *")
                {
                    struct_fields_post
                        .entry(vname.clone())
                        .or_default()
                        .insert(off, fname.clone());
                }
            }
        }
        fields.sort_by_key(|(off, _, _, _)| *off);
        let mut parts: Vec<String> = Vec::new();
        let mut cur = 0u64;
        for (off, sz, _, decl) in fields {
            if off > cur {
                let pad = off - cur;
                if pad == 1 {
                    parts.push(format!("uint8_t pad_{cur:x}"));
                } else {
                    parts.push(format!("uint8_t pad_{cur:x}[{pad}]"));
                }
            }
            parts.push(decl);
            cur = off + sz;
        }
        synthesized_struct_defs[def_idx] = format!("struct {sname} {{ {}; }};", parts.join("; "));
        updated_any = true;
    }
    updated_any
}

fn promote_pointer_only_int_struct_fields(
    hir: &mut HirFunction,
    synthesized_struct_defs: &mut [String],
    struct_field_types: &mut BTreeMap<(String, String), String>,
    cast_var_types: &BTreeMap<String, String>,
    pointer_bytes: u16,
) -> bool {
    let ptr_int_tys: &[&str] = if pointer_bytes == 4 {
        &["uint32_t", "int32_t"]
    } else {
        &["uint64_t", "int64_t"]
    };
    let texts = collect_hir_stmt_texts(hir);
    let mut data_hits: BTreeSet<(String, String)> = BTreeSet::new();
    let mut fn_hits: BTreeSet<(String, String)> = BTreeSet::new();
    let mut disq: BTreeSet<(String, String)> = BTreeSet::new();
    for txt in &texts {
        if !txt.contains("->field_") && !txt.contains(".field_") {
            continue;
        }
        for sep in ["->field_", ".field_"] {
            let mut from = 0usize;
            while let Some(rel) = txt[from..].find(sep) {
                let sep_pos = from + rel;
                let fname_start = sep_pos + 1 + usize::from(sep.starts_with("->"));
                let fname_len = txt[fname_start..]
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                let fname = &txt[fname_start..fname_start + fname_len];
                let base_end = txt[..sep_pos].trim_end();
                let base_len = base_end
                    .bytes()
                    .rev()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                let base = &base_end[base_end.len() - base_len..];
                let after = txt[fname_start + fname_len..].trim_start();
                let before = base_end[..base_end.len() - base_len].trim_end();
                from = fname_start + fname_len;
                let Some(bty) = cast_var_types.get(base) else {
                    continue;
                };
                let sname = bty
                    .trim()
                    .trim_end_matches('*')
                    .trim()
                    .strip_prefix("const ")
                    .unwrap_or_else(|| bty.trim().trim_end_matches('*').trim())
                    .trim();
                if !sname.starts_with("struct auto_s_") || sname.ends_with('*') {
                    continue;
                }
                let key = (sname.to_owned(), fname.to_owned());
                let Some(cur_fty) = struct_field_types.get(&key) else {
                    continue;
                };
                if !ptr_int_tys.contains(&cur_fty.trim()) {
                    continue;
                }
                if after.starts_with("= ") && !after.starts_with("==") {
                    let rhs = after[2..].trim().trim_end_matches(';').trim();
                    let r_clean = strip_outer_parens(rhs).trim();
                    if matches!(r_clean, "0" | "NULL" | "0U" | "0ULL") {
                        continue;
                    }
                    if let Some(after_u) = r_clean.strip_prefix("(uintptr_t)") {
                        let inner = strip_outer_parens(after_u).trim();
                        if inner.starts_with("&sub_") {
                            fn_hits.insert(key);
                            continue;
                        }
                        if inner.starts_with("g_")
                            || expr_c_type_with_fields(inner, cast_var_types, struct_field_types)
                                .as_deref()
                                .is_some_and(|t| is_pointer_c_type(t) && !is_fn_ptr_c_type(t))
                        {
                            data_hits.insert(key);
                            continue;
                        }
                    }
                    disq.insert(key);
                } else if after.starts_with("== 0")
                    || after.starts_with("!= 0")
                    || after.starts_with("== NULL")
                    || after.starts_with("!= NULL")
                {
                    continue;
                } else if !before.ends_with('(') && !before.ends_with(',') {
                    disq.insert(key);
                }
            }
        }
    }
    let mut promoted: Vec<(String, String, &'static str)> = Vec::new();
    for key in data_hits.union(&fn_hits) {
        if disq.contains(key) {
            continue;
        }
        let is_fn = fn_hits.contains(key) && !data_hits.contains(key);
        let new_ty = if is_fn { "uintptr_t (*)()" } else { "void *" };
        let short = key.0.strip_prefix("struct ").unwrap_or(&key.0);
        let mut updated = false;
        let new_decl = if is_fn {
            format!("uintptr_t (*{})();", key.1)
        } else {
            format!("void *{};", key.1)
        };
        let prefix = format!("struct {short} {{");
        for def in synthesized_struct_defs.iter_mut() {
            if !def.starts_with(&prefix) || !def.contains(&key.1) {
                continue;
            }
            let Some((_, rest)) = def.split_once('{') else {
                continue;
            };
            let Some((body, _)) = rest.rsplit_once('}') else {
                continue;
            };
            let mut out_parts: Vec<String> = Vec::new();
            let mut hit_this = false;
            for stmt in body.split(';') {
                let st = stmt.trim();
                if st.is_empty() {
                    continue;
                }
                let matched_old = ptr_int_tys.iter().find(|old| {
                    st.starts_with(*old)
                        && st[old.len()..].starts_with(' ')
                        && st[old.len()..].split(',').any(|item| item.trim() == key.1)
                });
                if let Some(old_ty) = matched_old {
                    let items: Vec<&str> = st[old_ty.len()..]
                        .split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .collect();
                    if items.len() == 1 {
                        out_parts.push(new_decl.trim_end_matches(';').to_owned());
                    } else {
                        for it in items {
                            if it == key.1 {
                                out_parts.push(new_decl.trim_end_matches(';').to_owned());
                            } else {
                                out_parts.push(format!("{old_ty} {it}"));
                            }
                        }
                    }
                    hit_this = true;
                } else {
                    out_parts.push(st.to_owned());
                }
            }
            if hit_this {
                *def = format!("struct {short} {{ {}; }};", out_parts.join("; "));
                updated = true;
            }
        }
        if updated {
            struct_field_types.insert(key.clone(), new_ty.to_owned());
            struct_field_types.insert((short.to_owned(), key.1.clone()), new_ty.to_owned());
            promoted.push((key.0.clone(), key.1.clone(), new_ty));
        }
    }
    if promoted.is_empty() {
        return false;
    }
    let rewrite = |src: &str| -> String {
        let mut s = src.to_owned();
        for (_, fname, _) in &promoted {
            for sep in ["->", "."] {
                let pat = format!("{sep}{fname} = (uintptr_t)");
                if s.contains(&pat) {
                    s = s.replace(&pat, &format!("{sep}{fname} = "));
                }
            }
        }
        s
    };
    for st in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut st.kind {
            let orig = instruction.format_override.clone().unwrap_or_else(|| {
                crate::hir::printer::render_instruction(&hir.expressions, instruction)
            });
            let next = rewrite(&orig);
            if next != orig {
                instruction.format_override = Some(next);
            }
        }
    }
    true
}
