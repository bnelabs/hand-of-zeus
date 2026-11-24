//! Multi-stage SSA + Structured Control-Flow Decompiler built atop `zeus-ir` and `zeus-types`.

use crate::{Line, LineKind, Pseudocode, identifier};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::analysis::{Analysis, EdgeKind, Graph};
use zeus_ir::{
    DomTree, Op, Space, VarNode, ZirFunction, ZirInsn, attach_call_arguments, eliminate_phis,
    lift_blocks, optimize, to_ssa,
};
use zeus_types::{TypeKind, TypeLibrary, compute_layout, default_convention, param_registers};

type SsaKey = (Space, u64, u32);

#[derive(Clone, Debug)]
pub struct SsaDecompileResult {
    pub signature: String,
    pub pseudocode: Pseudocode,
    pub zir_instructions_before: usize,
    pub zir_instructions_after: usize,
    pub ssa_folded: usize,
    pub ssa_eliminated: usize,
}

#[derive(Clone)]
struct NaturalLoop {
    header: usize,
    body: BTreeSet<usize>,
    exit: Option<usize>,
}

/// Decompile a recognized function through ZIR -> SSA -> optimization -> expression folding -> structured C.
pub fn decompile_ssa(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
) -> Result<SsaDecompileResult, String> {
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let graph = Graph::for_pseudocode(analysis, function).map_err(str::to_owned)?;
    let arch = analysis.layout.architecture;

    let mut raw_blocks = Vec::with_capacity(graph.nodes.len());
    for (idx, node) in graph.nodes.iter().enumerate() {
        let first = graph.edges.partition_point(|e| e.from < idx);
        let mut succs: Vec<usize> = Vec::new();
        let mut fallthrough = None;
        let mut taken = Vec::new();
        for edge in graph.edges[first..].iter().take_while(|e| e.from == idx) {
            if matches!(edge.kind, EdgeKind::Fallthrough) {
                fallthrough = Some(edge.to);
            } else {
                taken.push(edge.to);
            }
        }
        if let Some(ft) = fallthrough {
            succs.push(ft);
        }
        for t in taken {
            if !succs.contains(&t) {
                succs.push(t);
            }
        }
        raw_blocks.push((
            node.address,
            &analysis.instructions[node.instructions.clone()],
            succs,
        ));
    }

    let conv = default_convention(arch, analysis.layout.format);
    let abi_regs = param_registers(conv);
    let ptr_bytes = u64::from(arch.bits() / 8).max(4);
    let default_types = TypeLibrary::default();
    let lookup_sig = |name: &str| {
        types
            .and_then(|t| t.get_function_with_builtins(name))
            .or_else(|| default_types.get_function_with_builtins(name))
    };

    let mut zir = lift_blocks(&function.name, arch, &raw_blocks);
    let mut callee_arities = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.op == Op::Call
                && let Some(target) = insn
                    .inputs
                    .first()
                    .filter(|v| v.space == Space::Constant)
                    .map(|v| v.offset)
                && let Some(name) = analysis.display_name(target)
                && let Some(sig) = lookup_sig(name)
            {
                let darwin_arm64_vararg = sig.variadic
                    && arch == zeus_core::arch::Architecture::Arm64
                    && analysis.layout.format == "Mach-O";
                let count = if sig.variadic && !darwin_arm64_vararg {
                    sig.params.len().max(2)
                } else {
                    sig.params.len()
                };
                callee_arities.insert(target, count);
            }
        }
    }
    attach_call_arguments(&mut zir, abi_regs, &callee_arities);

    let before = zir.instruction_count();
    let _ = to_ssa(&mut zir);
    let stats = optimize(&mut zir);
    eliminate_phis(&mut zir);
    let after = zir.instruction_count();
    let dom = DomTree::compute(&zir);

    let mut param_map: BTreeMap<String, String> = BTreeMap::new();
    let mut param_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let signature = if let Some(sig) = lookup_sig(&function.name) {
        let mut param_list = Vec::new();
        for (i, (pname, pty)) in sig.params.iter().enumerate() {
            if let Some(&reg) = abi_regs.get(i) {
                param_map.insert(reg.to_owned(), pname.clone());
            }
            if let Some(lib) = types
                && let Some(fields) = struct_fields_for_type(pty, lib, ptr_bytes)
            {
                param_structs.insert(pname.clone(), fields);
                if let Some(&reg) = abi_regs.get(i) {
                    param_structs.insert(reg.to_owned(), param_structs[pname].clone());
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
        Pseudocode::signature(&function.name)
    };

    let use_counts = count_ssa_uses(&zir);
    let sp_frame_regs_used = collect_non_sp_uses(&zir);
    let loops = find_natural_loops(&zir, &dom);
    let strings_by_addr: BTreeMap<u64, String> = analysis
        .strings
        .iter()
        .map(|s| (s.address, s.text.clone()))
        .collect();

    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        param_map,
        param_structs,
        use_counts,
        sp_frame_regs_used,
        strings_by_addr,
        loops,
        active_loops: BTreeSet::new(),
        emitted: BTreeSet::new(),
        block_line_starts: BTreeMap::new(),
        lines: Vec::new(),
        review: 0,
    };
    ctx.emit_region(zir.entry, None, None, 1);

    for id in 0..zir.blocks.len() {
        if !ctx.emitted.contains(&id) {
            ctx.emit_labeled_block(id, 1);
        }
    }
    ctx.ensure_goto_labels();

    let instructions: usize = graph.nodes.iter().map(|n| n.instructions.len()).sum();
    Ok(SsaDecompileResult {
        signature: signature.clone(),
        pseudocode: Pseudocode {
            lines: ctx.lines,
            instructions,
            blocks: graph.nodes.len(),
            review: ctx.review,
            signature: Some(signature),
        },
        zir_instructions_before: before,
        zir_instructions_after: after,
        ssa_folded: stats.folded,
        ssa_eliminated: stats.eliminated,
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
    let resolved = match inner.as_ref() {
        TypeKind::Named(name) => lib.get(name)?,
        other => other,
    };
    let layout = compute_layout(resolved, lib, ptr_bytes).ok()?;
    if layout.fields.is_empty() {
        return None;
    }
    let map = layout
        .fields
        .into_iter()
        .map(|f| (f.offset, f.name))
        .collect();
    Some(map)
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

fn collect_non_sp_uses(zir: &ZirFunction) -> BTreeSet<SsaKey> {
    let mut used_outside_sp = BTreeSet::new();
    let is_sp_def = |insn: &ZirInsn| -> bool {
        insn.output
            .as_ref()
            .and_then(|v| v.name.as_deref())
            .is_some_and(|n| matches!(n, "sp" | "rsp" | "esp" | "$sp"))
    };
    for block in &zir.blocks {
        for insn in &block.insns {
            if is_sp_def(insn) {
                continue;
            }
            for input in &insn.inputs {
                if input.is_ssa_trackable() && input.version > 0 {
                    used_outside_sp.insert((input.space, input.offset, input.version));
                }
            }
        }
    }
    used_outside_sp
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
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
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
    )
}

#[derive(Clone)]
enum FoldExpr {
    Text(String),
    FieldBase {
        param: String,
        offset: u64,
        raw: String,
    },
}

impl FoldExpr {
    fn as_str(&self) -> &str {
        match self {
            Self::Text(s) => s,
            Self::FieldBase { raw, .. } => raw,
        }
    }
}

struct Emitter<'a> {
    analysis: &'a Analysis,
    zir: &'a ZirFunction,
    dom: &'a DomTree,
    param_map: BTreeMap<String, String>,
    param_structs: BTreeMap<String, BTreeMap<u64, String>>,
    use_counts: BTreeMap<SsaKey, usize>,
    sp_frame_regs_used: BTreeSet<SsaKey>,
    strings_by_addr: BTreeMap<u64, String>,
    loops: BTreeMap<usize, NaturalLoop>,
    active_loops: BTreeSet<usize>,
    emitted: BTreeSet<usize>,
    block_line_starts: BTreeMap<usize, usize>,
    lines: Vec<Line>,
    review: usize,
}

impl<'a> Emitter<'a> {
    fn push(&mut self, address: u64, indent: usize, text: String, kind: LineKind) {
        if kind == LineKind::Review {
            self.review += 1;
        }
        self.lines.push(Line {
            address,
            indent,
            text,
            kind,
        });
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
                let addr = self.zir.blocks[bid].start_address;
                self.push(addr, indent, "continue;".into(), LineKind::Control);
                break;
            }
            if let Some(g) = guard_dom
                && bid != start
                && !self.dom.dominates(g, bid)
            {
                let addr = self.zir.blocks[bid].start_address;
                self.push(
                    addr,
                    indent,
                    format!("goto block_{};", bid + 1),
                    LineKind::Control,
                );
                break;
            }
            if self.emitted.contains(&bid) {
                if bid != start {
                    let addr = self.zir.blocks[bid].start_address;
                    self.push(
                        addr,
                        indent,
                        format!("goto block_{};", bid + 1),
                        LineKind::Control,
                    );
                }
                break;
            }
            current = self.emit_structured_block(bid, stop_at, indent);
        }
    }

    fn emit_labeled_block(&mut self, bid: usize, indent: usize) {
        if !self.emitted.insert(bid) {
            return;
        }
        let block = &self.zir.blocks[bid];
        let start_idx = self.lines.len();
        self.block_line_starts.insert(bid, start_idx);
        self.push(
            block.start_address,
            0,
            format!("block_{}:", bid + 1),
            LineKind::Block,
        );
        self.emit_body(bid, indent, false);
        // If this block falls through linearly into a block that isn't immediately next, or back to an emitted block
        if block.successors.len() == 1
            && !block
                .insns
                .last()
                .is_some_and(|i| matches!(i.op, Op::Branch | Op::BranchInd | Op::Return))
        {
            let next = block.successors[0];
            if self.active_loops.contains(&next) {
                self.push(
                    block.start_address,
                    indent,
                    "continue;".into(),
                    LineKind::Control,
                );
            } else if next != bid + 1 || self.emitted.contains(&next) {
                self.push(
                    block.start_address,
                    indent,
                    format!("goto block_{};", next + 1),
                    LineKind::Control,
                );
            }
        }
    }

    fn ensure_goto_labels(&mut self) {
        let mut needed: BTreeSet<usize> = BTreeSet::new();
        for line in &self.lines {
            let t = line.text.trim();
            if let Some(rest) = t.strip_prefix("goto block_")
                && let Some(num) = rest.strip_suffix(';')
                && let Ok(one_based) = num.parse::<usize>()
                && let Some(bid) = one_based.checked_sub(1)
            {
                needed.insert(bid);
            } else if let Some(idx) = t.find("goto block_") {
                let tail = &t[idx + "goto block_".len()..];
                if let Some(num) = tail.strip_suffix(';')
                    && let Ok(one_based) = num.parse::<usize>()
                    && let Some(bid) = one_based.checked_sub(1)
                {
                    needed.insert(bid);
                }
            }
        }
        let mut insertions: Vec<(usize, Line)> = Vec::new();
        for bid in needed {
            if let Some(&line_idx) = self.block_line_starts.get(&bid)
                && !self
                    .lines
                    .get(line_idx)
                    .is_some_and(|l| l.kind == LineKind::Block)
            {
                let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
                insertions.push((
                    line_idx,
                    Line {
                        address: addr,
                        indent: 0,
                        text: format!("block_{}:", bid + 1),
                        kind: LineKind::Block,
                    },
                ));
            }
        }
        insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (idx, line) in insertions {
            self.lines.insert(idx, line);
        }
    }

    fn emit_structured_block(
        &mut self,
        bid: usize,
        stop_at: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        // Check multi-block natural `while (cond) { ... }` loop before consuming `bid`
        if let Some(lp) = self.loops.get(&bid).cloned()
            && self.active_loops.insert(lp.header)
        {
            if let Some(exit) = lp.exit
                && self.zir.blocks[bid].successors.len() == 2
                && !self.emitted.contains(&bid)
            {
                self.emitted.insert(bid);
                self.block_line_starts
                    .entry(bid)
                    .or_insert(self.lines.len());
                let fallthrough = self.zir.blocks[bid].successors[0];
                let taken = self.zir.blocks[bid].successors[1];
                let negate = taken == exit;
                let inside = if negate { fallthrough } else { taken };
                let header_addr = self.zir.blocks[bid].start_address;
                let cond = self.extract_branch_condition(bid, negate);

                // Emit any non-condition setup insns in header before loop header
                self.emit_body(bid, indent, true);
                self.push(
                    header_addr,
                    indent,
                    format!("while ({cond}) {{"),
                    LineKind::Control,
                );
                if inside != bid {
                    self.emit_region(inside, Some(bid), Some(inside), indent + 1);
                }
                self.push(header_addr, indent, "}".into(), LineKind::Control);
                self.active_loops.remove(&lp.header);
                return Some(exit);
            }
            self.active_loops.remove(&lp.header);
        }

        if !self.emitted.insert(bid) {
            return None;
        }
        self.block_line_starts
            .entry(bid)
            .or_insert(self.lines.len());
        let block = &self.zir.blocks[bid];

        // Case 1: Self-loop (`do { ... } while (cond);`)
        if block.successors.contains(&bid) && block.successors.len() == 2 {
            let exit = block.successors.iter().copied().find(|&s| s != bid);
            let cond = self.extract_branch_condition(bid, false);
            self.push(
                block.start_address,
                indent,
                "do {".into(),
                LineKind::Control,
            );
            self.emit_body(bid, indent + 1, true);
            let end_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            self.push(
                end_addr,
                indent,
                format!("}} while ({cond});"),
                LineKind::Control,
            );
            return exit;
        }

        // Case 2: Switch/Case over Indirect Branch with multiple jump-table targets
        if block.successors.len() >= 2
            && let Some(branch_ind) = block.insns.last().filter(|i| i.op == Op::BranchInd)
        {
            let sel = branch_ind
                .inputs
                .first()
                .map(|v| self.fmt_var(v))
                .unwrap_or_else(|| "idx".into());
            let succs = block.successors.clone();
            let merge = self.find_multi_merge(bid, &succs, stop_at);
            self.emit_body(bid, indent, true);
            self.push(
                branch_ind.address,
                indent,
                format!("switch ({sel}) {{"),
                LineKind::Control,
            );
            for (case_idx, &succ) in succs.iter().enumerate() {
                if Some(succ) == merge {
                    continue;
                }
                let case_addr = self.zir.blocks[succ].start_address;
                self.push(
                    case_addr,
                    indent + 1,
                    format!("case {case_idx}: {{"),
                    LineKind::Control,
                );
                let arm_start = self.lines.len();
                if self.active_loops.contains(&succ) {
                    self.push(case_addr, indent + 2, "continue;".into(), LineKind::Control);
                } else if self.emitted.contains(&succ) || !self.dom.dominates(bid, succ) {
                    self.push(
                        case_addr,
                        indent + 2,
                        format!("goto block_{};", succ + 1),
                        LineKind::Control,
                    );
                } else {
                    self.emit_region(succ, merge, Some(succ), indent + 2);
                }
                let ends_with_jump = self.lines.len() > arm_start
                    && self.lines.last().is_some_and(|l| {
                        let t = l.text.trim();
                        t == "continue;" || t.starts_with("goto ") || t.starts_with("return ")
                    });
                if !ends_with_jump {
                    self.push(case_addr, indent + 2, "break;".into(), LineKind::Control);
                }
                self.push(case_addr, indent + 1, "}".into(), LineKind::Control);
            }
            self.push(branch_ind.address, indent, "}".into(), LineKind::Control);
            return merge;
        }

        // Case 3: Two-way conditional branch (`if` / `if-else`)
        if block.successors.len() == 2 {
            let fallthrough = block.successors[0];
            let taken = block.successors[1];
            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            let merge = self.find_merge(bid, fallthrough, taken, stop_at);

            self.emit_body(bid, indent, true);

            if Some(taken) == merge && fallthrough != taken && !self.emitted.contains(&fallthrough)
            {
                let cond = self.extract_branch_condition(bid, true);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(fallthrough, merge, Some(fallthrough), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return merge;
            }

            if Some(fallthrough) == merge && taken != fallthrough && !self.emitted.contains(&taken)
            {
                let cond = self.extract_branch_condition(bid, false);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(taken, merge, Some(taken), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return merge;
            }

            if let Some(m) = merge
                && m != taken
                && m != fallthrough
                && !self.emitted.contains(&taken)
                && !self.emitted.contains(&fallthrough)
            {
                let cond = self.extract_branch_condition(bid, false);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(taken, Some(m), Some(taken), indent + 1);
                self.push(term_addr, indent, "} else {".into(), LineKind::Control);
                self.emit_region(fallthrough, Some(m), Some(fallthrough), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(m);
            }

            let cond = self.extract_branch_condition(bid, false);
            self.push(
                term_addr,
                indent,
                format!("if ({cond}) goto block_{};", taken + 1),
                LineKind::Control,
            );
            return Some(fallthrough);
        }

        // Case 4: Single successor or terminal block
        self.emit_body(bid, indent, false);
        let next = block.successors.first().copied();
        if let Some(nxt) = next
            && self.active_loops.contains(&nxt)
        {
            // Implicit back-edge of an enclosing `while (...) { ... }` loop
            return None;
        }
        next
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

    fn prepare_block_folding(
        &self,
        bid: usize,
        skip_cbranch: bool,
    ) -> (
        BTreeMap<usize, FoldExpr>,
        BTreeSet<usize>,
        BTreeMap<SsaKey, FoldExpr>,
    ) {
        let block = &self.zir.blocks[bid];
        let mut env: BTreeMap<SsaKey, FoldExpr> = BTreeMap::new();
        let mut inline_at_def: BTreeSet<usize> = BTreeSet::new();
        let mut def_index_map: BTreeMap<SsaKey, (usize, Op)> = BTreeMap::new();

        // Track last side effect index so we never fold a Load across a Store/Call
        let mut last_mem_effect = 0usize;
        let mut def_mem_epoch: BTreeMap<SsaKey, usize> = BTreeMap::new();
        let mut folded_inputs_by_insn: BTreeMap<usize, FoldExpr> = BTreeMap::new();

        let skipped_cond_var = if skip_cbranch {
            block
                .insns
                .iter()
                .rev()
                .find(|i| i.op == Op::CBranch)
                .and_then(|i| i.inputs.first())
                .cloned()
        } else {
            None
        };

        for (idx, insn) in block.insns.iter().enumerate() {
            if matches!(insn.op, Op::Store | Op::Call | Op::CallInd) {
                last_mem_effect = idx + 1;
            }
            if let Some(ref cond) = skipped_cond_var
                && insn.output.as_ref() == Some(cond)
            {
                inline_at_def.insert(idx);
            }

            // Resolve this instruction's inputs using in-block single-use expressions when valid
            let resolved: Vec<FoldExpr> = insn
                .inputs
                .iter()
                .map(|v| {
                    if v.is_ssa_trackable()
                        && v.version > 0
                        && let Some(&(def_idx, def_op)) =
                            def_index_map.get(&(v.space, v.offset, v.version))
                        && let Some(expr) = env.get(&(v.space, v.offset, v.version))
                    {
                        let safe_load = def_op != Op::Load
                            || def_mem_epoch.get(&(v.space, v.offset, v.version))
                                == Some(&last_mem_effect);
                        if safe_load {
                            inline_at_def.insert(def_idx);
                            return expr.clone();
                        }
                    }
                    self.var_to_fold_expr(v)
                })
                .collect();

            if !resolved.is_empty() {
                for (slot_i, r) in resolved.iter().enumerate() {
                    let _ = folded_inputs_by_insn.insert(idx * 16 + slot_i, r.clone());
                }
            }

            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && is_pure_foldable(insn.op)
            {
                let key = (out.space, out.offset, out.version);
                let total_uses = self.use_counts.get(&key).copied().unwrap_or(0);
                // Only auto-inline temps or single-use SSA variables inside the same block
                if (total_uses == 1 || out.space == Space::Temp)
                    && let Some(rhs_expr) = self.build_pure_expr(insn, &resolved)
                {
                    def_index_map.insert(key, (idx, insn.op));
                    def_mem_epoch.insert(key, last_mem_effect);
                    env.insert(key, rhs_expr);
                }
            }
        }
        (folded_inputs_by_insn, inline_at_def, env)
    }

    fn var_to_fold_expr(&self, var: &VarNode) -> FoldExpr {
        let raw = self.fmt_var(var);
        if var.space == Space::Register && var.version == 0 && self.param_structs.contains_key(&raw)
        {
            return FoldExpr::FieldBase {
                param: raw.clone(),
                offset: 0,
                raw,
            };
        }
        if var.space == Space::Register
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
            && var.version == 0
            && self.param_structs.contains_key(param)
        {
            return FoldExpr::FieldBase {
                param: param.clone(),
                offset: 0,
                raw,
            };
        }
        FoldExpr::Text(raw)
    }

    fn build_pure_expr(&self, insn: &ZirInsn, inputs: &[FoldExpr]) -> Option<FoldExpr> {
        let arg = |i: usize| inputs.get(i).map(|e| e.as_str()).unwrap_or("0");
        match insn.op {
            Op::Copy => inputs.first().cloned(),
            Op::ZExt => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                Some(FoldExpr::Text(format!("(uint{bits}_t)({})", arg(0))))
            }
            Op::SExt => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                Some(FoldExpr::Text(format!("(int{bits}_t)({})", arg(0))))
            }
            Op::Trunc => {
                let bits = insn.output.as_ref().map_or(32, |v| u32::from(v.size) * 8);
                Some(FoldExpr::Text(format!("(uint{bits}_t)({})", arg(0))))
            }
            Op::Neg => Some(FoldExpr::Text(format!("-({})", arg(0)))),
            Op::Not => Some(FoldExpr::Text(format!("~({})", arg(0)))),
            Op::Load => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let text = self.format_load_target(inputs.first()?, bits);
                Some(FoldExpr::Text(text))
            }
            Op::Select if inputs.len() >= 3 => Some(FoldExpr::Text(format!(
                "({} ? {} : {})",
                arg(0),
                arg(1),
                arg(2)
            ))),
            Op::Add | Op::Sub if inputs.len() >= 2 => {
                if let Some(FoldExpr::FieldBase { param, offset, .. }) = inputs.first()
                    && let Some(const_node) = insn.inputs.get(1)
                    && const_node.space == Space::Constant
                {
                    let new_off = if insn.op == Op::Add {
                        offset.saturating_add(const_node.offset)
                    } else {
                        offset.saturating_sub(const_node.offset)
                    };
                    let sym = if insn.op == Op::Add { "+" } else { "-" };
                    return Some(FoldExpr::FieldBase {
                        param: param.clone(),
                        offset: new_off,
                        raw: format!("{} {sym} {}", arg(0), arg(1)),
                    });
                }
                let sym = if insn.op == Op::Add { "+" } else { "-" };
                Some(FoldExpr::Text(format!("({} {sym} {})", arg(0), arg(1))))
            }
            Op::Mul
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
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe
                if inputs.len() >= 2 =>
            {
                let sym = binop_sym(insn.op);
                Some(FoldExpr::Text(format!("({} {sym} {})", arg(0), arg(1))))
            }
            _ => None,
        }
    }

    fn format_load_target(&self, ptr: &FoldExpr, bits: u32) -> String {
        if let FoldExpr::FieldBase { param, offset, .. } = ptr
            && let Some(fields) = self.param_structs.get(param)
            && let Some(field_name) = fields.get(offset)
        {
            return format!("{param}->{field_name}");
        }
        format!("load{bits}({})", ptr.as_str())
    }

    fn format_store_stmt(&self, ptr: &FoldExpr, val: &str, bits: u32) -> String {
        if let FoldExpr::FieldBase { param, offset, .. } = ptr
            && let Some(fields) = self.param_structs.get(param)
            && let Some(field_name) = fields.get(offset)
        {
            return format!("{param}->{field_name} = {val};");
        }
        format!("store{bits}({}, {val});", ptr.as_str())
    }

    fn extract_branch_condition(&self, bid: usize, negate: bool) -> String {
        let block = &self.zir.blocks[bid];
        let (folded_inputs, _, env) = self.prepare_block_folding(bid, true);
        let fmt_node = |node: &VarNode| -> String {
            if node.is_ssa_trackable()
                && node.version > 0
                && let Some(expr) = env.get(&(node.space, node.offset, node.version))
            {
                return expr
                    .as_str()
                    .trim_matches(|c| c == '(' || c == ')')
                    .to_owned();
            }
            self.fmt_var(node)
        };
        if let Some((cb_idx, cbranch)) = block
            .insns
            .iter()
            .enumerate()
            .rev()
            .find(|(_, i)| i.op == Op::CBranch)
            && let Some(cond_var) = cbranch.inputs.first()
        {
            if let Some((def_idx, def)) = block
                .insns
                .iter()
                .enumerate()
                .rev()
                .find(|(_, i)| i.output.as_ref() == Some(cond_var))
                && def.inputs.len() == 2
            {
                let l = folded_inputs
                    .get(&(def_idx * 16))
                    .map(|e| e.as_str().to_owned())
                    .unwrap_or_else(|| fmt_node(&def.inputs[0]));
                let r = folded_inputs
                    .get(&(def_idx * 16 + 1))
                    .map(|e| e.as_str().to_owned())
                    .unwrap_or_else(|| fmt_node(&def.inputs[1]));
                let op = match (def.op, negate) {
                    (Op::Eq, false) | (Op::Ne, true) => "==",
                    (Op::Ne, false) | (Op::Eq, true) => "!=",
                    (Op::SLt | Op::ULt, false) => "<",
                    (Op::SLt | Op::ULt, true) => ">=",
                    (Op::SLe | Op::ULe, false) => "<=",
                    (Op::SLe | Op::ULe, true) => ">",
                    _ => "!=",
                };
                return format!("{l} {op} {r}");
            }
            let _ = cb_idx;
            let v = fmt_node(cond_var);
            return if negate { format!("!({v})") } else { v };
        }
        "cond".into()
    }

    fn emit_body(&mut self, bid: usize, indent: usize, skip_terminator: bool) {
        let (folded_inputs, inline_defs, _) = self.prepare_block_folding(bid, skip_terminator);
        let block = &self.zir.blocks[bid];
        let insns = &block.insns;
        let last_idx = insns.len().saturating_sub(1);
        let is_exit_block = insns.last().is_some_and(|i| i.op == Op::Return);

        for (idx, insn) in insns.iter().enumerate() {
            if insn.op == Op::Nop {
                continue;
            }
            if skip_terminator
                && (insn.op == Op::CBranch || (idx == last_idx && matches!(insn.op, Op::BranchInd)))
            {
                continue;
            }
            if inline_defs.contains(&idx) || self.is_boilerplate_insn(bid, is_exit_block, insn) {
                continue;
            }

            if let Some((text, kind)) = self.render_insn(idx, insn, &folded_inputs) {
                self.push(insn.address, indent, text, kind);
            }
        }
    }

    fn is_boilerplate_insn(&self, bid: usize, is_exit_block: bool, insn: &ZirInsn) -> bool {
        // Suppress dead `sp = sp +/- frame_size` adjustments when `sp_N` is not used outside sp ops
        if let Some(out) = &insn.output
            && let Some(name) = out.name.as_deref()
            && matches!(name, "sp" | "rsp" | "esp" | "$sp")
            && out.version > 0
            && !self
                .sp_frame_regs_used
                .contains(&(out.space, out.offset, out.version))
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
        folded: &BTreeMap<usize, FoldExpr>,
    ) -> Option<(String, LineKind)> {
        let out = insn.output.as_ref().map(|v| self.fmt_var(v));
        let arg = |slot: usize| -> String {
            folded
                .get(&(idx * 16 + slot))
                .map(|e| e.as_str().to_owned())
                .unwrap_or_else(|| {
                    insn.inputs
                        .get(slot)
                        .map(|v| self.fmt_var(v))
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
                Some((format!("{dst} = {src};"), LineKind::Statement))
            }
            Op::ZExt | Op::SExt | Op::Trunc => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let cast = if insn.op == Op::SExt {
                    format!("int{bits}_t")
                } else {
                    format!("uint{bits}_t")
                };
                Some((
                    format!("{dst} = ({cast})({});", arg(0)),
                    LineKind::Statement,
                ))
            }
            Op::Load => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let rhs = if let Some(ptr) = folded.get(&(idx * 16)) {
                    self.format_load_target(ptr, bits)
                } else {
                    format!("load{bits}({})", arg(0))
                };
                Some((format!("{dst} = {rhs};"), LineKind::Statement))
            }
            Op::Store => {
                let raw = arg(1);
                let val = strip_outer_parens(&raw);
                let bits = insn.inputs.get(1).map_or(64, |v| u32::from(v.size) * 8);
                let stmt = if let Some(ptr) = folded.get(&(idx * 16)) {
                    self.format_store_stmt(ptr, val, bits)
                } else {
                    format!("store{bits}({}, {val});", arg(0))
                };
                Some((stmt, LineKind::Statement))
            }
            Op::Select => {
                let dst = out?;
                Some((
                    format!("{dst} = {} ? {} : {};", arg(0), arg(1), arg(2)),
                    LineKind::Statement,
                ))
            }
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
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe => {
                let dst = out?;
                let sym = binop_sym(insn.op);
                Some((
                    format!("{dst} = {} {sym} {};", arg(0), arg(1)),
                    LineKind::Statement,
                ))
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
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let call_expr = format!("{callee}({})", args.join(", "));
                let line = match out {
                    Some(dst) => format!("{dst} = {call_expr};"),
                    None => format!("{call_expr};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CallInd => {
                let target = insn.note.clone().unwrap_or_else(|| arg(0));
                let args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let line = match out {
                    Some(dst) => {
                        format!("{dst} = call_indirect({target:?}, [{}]);", args.join(", "))
                    }
                    None => format!("call_indirect({target:?}, [{}]);", args.join(", ")),
                };
                Some((line, LineKind::Review))
            }
            Op::Branch => {
                let target = insn.inputs.first()?.offset;
                let block_hit = self.zir.blocks.iter().find(|b| b.start_address == target);
                if let Some(b) = block_hit
                    && self.active_loops.contains(&b.id)
                {
                    return Some(("continue;".into(), LineKind::Control));
                }
                let label = block_hit
                    .map(|b| format!("block_{}", b.id + 1))
                    .unwrap_or_else(|| format!("0x{target:X}"));
                Some((format!("goto {label};"), LineKind::Control))
            }
            Op::BranchInd => {
                let note = insn.note.clone().unwrap_or_default();
                Some((format!("jump_indirect({note:?});"), LineKind::Review))
            }
            Op::Return => {
                let raw = arg(0);
                let val = strip_outer_parens(&raw);
                Some((format!("return {val};"), LineKind::Control))
            }
            Op::Unimplemented => {
                let note = insn.note.clone().unwrap_or_else(|| "op".into());
                Some((format!("unlifted({note:?});"), LineKind::Review))
            }
            Op::CBranch | Op::Nop => None,
        }
    }

    fn fmt_var(&self, var: &VarNode) -> String {
        if var.space == Space::Constant {
            if var.offset >= 0x1000 {
                if let Some(text) = self.strings_by_addr.get(&var.offset) {
                    return format_c_string_literal(text);
                }
                if let Some(short) = lookup_short_rodata_cstring(self.analysis, var.offset) {
                    return format_c_string_literal(&short);
                }
                if let Some(sym) = self.analysis.display_name(var.offset) {
                    return format!("&{}", identifier(sym));
                }
            }
            return format!("{var}");
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
        {
            return param.clone();
        }
        format!("{var}")
    }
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

fn binop_sym(op: Op) -> &'static str {
    match op {
        Op::Add => "+",
        Op::Sub => "-",
        Op::Mul => "*",
        Op::UDiv | Op::SDiv => "/",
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
        let dom = to_ssa(&mut zir);
        let loops = find_natural_loops(&zir, &dom);
        assert!(loops.contains_key(&0));
        assert_eq!(loops[&0].exit, Some(2));
        assert!(loops[&0].body.contains(&1));
    }
}
