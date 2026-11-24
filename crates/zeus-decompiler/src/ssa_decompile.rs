//! Multi-stage SSA + Structured Control-Flow Decompiler built atop `zeus-ir` and `zeus-types`.

use crate::{Line, LineKind, Pseudocode, identifier};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::{Analysis, EdgeKind, Graph};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks, optimize, to_ssa};
use zeus_types::{TypeLibrary, default_convention, param_registers};

#[derive(Clone, Debug)]
pub struct SsaDecompileResult {
    pub signature: String,
    pub pseudocode: Pseudocode,
    pub zir_instructions_before: usize,
    pub zir_instructions_after: usize,
    pub ssa_folded: usize,
    pub ssa_eliminated: usize,
}

/// Decompile a recognized function through ZIR -> SSA -> optimization passes -> structured C AST.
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

    // Build `(start_address, &[Instruction], successors)` blocks for ZIR lifting
    let mut raw_blocks = Vec::with_capacity(graph.nodes.len());
    for (idx, node) in graph.nodes.iter().enumerate() {
        let first = graph.edges.partition_point(|e| e.from < idx);
        let mut succs: Vec<usize> = Vec::new();
        // Order: fallthrough first (index 0), taken second (index 1) for predictable structuring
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

    let mut zir = lift_blocks(&function.name, arch, &raw_blocks);
    let before = zir.instruction_count();
    let dom = to_ssa(&mut zir);
    let stats = optimize(&mut zir);
    let after = zir.instruction_count();

    let conv = default_convention(arch, analysis.layout.format);
    let abi_regs = param_registers(conv);

    // Map entry-version ABI parameter registers (`version == 0`) to signature param names or `argN`
    let mut param_map: BTreeMap<String, String> = BTreeMap::new();
    let signature = if let Some(sig) = types.and_then(|t| t.get_function(&function.name)) {
        let mut param_list = Vec::new();
        for (i, (pname, _)) in sig.params.iter().enumerate() {
            if let Some(&reg) = abi_regs.get(i) {
                param_map.insert(reg.to_owned(), pname.clone());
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

    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        param_map,
        emitted: BTreeSet::new(),
        lines: Vec::new(),
        review: 0,
    };
    ctx.emit_region(zir.entry, None, 1);

    // Emit any remaining unreachable/unstructured blocks cleanly with block labels
    for id in 0..zir.blocks.len() {
        if !ctx.emitted.contains(&id) {
            ctx.emit_labeled_block(id, 1);
        }
    }

    let instructions: usize = graph.nodes.iter().map(|n| n.instructions.len()).sum();
    Ok(SsaDecompileResult {
        signature,
        pseudocode: Pseudocode {
            lines: ctx.lines,
            instructions,
            blocks: graph.nodes.len(),
            review: ctx.review,
        },
        zir_instructions_before: before,
        zir_instructions_after: after,
        ssa_folded: stats.folded,
        ssa_eliminated: stats.eliminated,
    })
}

struct Emitter<'a> {
    analysis: &'a Analysis,
    zir: &'a ZirFunction,
    dom: &'a DomTree,
    param_map: BTreeMap<String, String>,
    emitted: BTreeSet<usize>,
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

    fn emit_region(&mut self, start: usize, stop_at: Option<usize>, indent: usize) {
        let mut current = Some(start);
        while let Some(bid) = current {
            if Some(bid) == stop_at || self.emitted.contains(&bid) {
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
        self.push(
            block.start_address,
            0,
            format!("block_{}:", bid + 1),
            LineKind::Block,
        );
        self.emit_body(bid, indent, false);
    }

    fn emit_structured_block(
        &mut self,
        bid: usize,
        stop_at: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        if !self.emitted.insert(bid) {
            return None;
        }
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

        // Case 2: Two-way conditional branch — try structured `if / else` diamond or `if` triangle
        if block.successors.len() == 2 {
            let fallthrough = block.successors[0];
            let taken = block.successors[1];
            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);

            // Find common merge block dominated by `bid` (not equal to `bid`)
            let merge = self.find_merge(bid, fallthrough, taken, stop_at);

            self.emit_body(bid, indent, true);

            // Triangle: `if (cond) { fallthrough }` where `taken == merge`
            if Some(taken) == merge && fallthrough != taken && !self.emitted.contains(&fallthrough)
            {
                let cond = self.extract_branch_condition(bid, true);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(fallthrough, merge, indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return merge;
            }

            // Triangle: `if (cond) { taken }` where `fallthrough == merge`
            if Some(fallthrough) == merge && taken != fallthrough && !self.emitted.contains(&taken)
            {
                let cond = self.extract_branch_condition(bid, false);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(taken, merge, indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return merge;
            }

            // Full Diamond: `if (cond) { taken } else { fallthrough }` converging at `merge`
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
                self.emit_region(taken, Some(m), indent + 1);
                self.push(term_addr, indent, "} else {".into(), LineKind::Control);
                self.emit_region(fallthrough, Some(m), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(m);
            }

            // Fallback: emit explicit conditional goto
            let cond = self.extract_branch_condition(bid, false);
            self.push(
                term_addr,
                indent,
                format!("if ({cond}) goto block_{};", taken + 1),
                LineKind::Control,
            );
            return Some(fallthrough);
        }

        // Case 3: Single successor or terminal block
        self.emit_body(bid, indent, false);
        block.successors.first().copied()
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
        // Immediate merge: first node reachable from both arms, dominated by header
        for &cand in &left_reach {
            if cand != header && right_reach.contains(&cand) && self.dom.dominates(header, cand) {
                return Some(cand);
            }
        }
        None
    }

    fn reachable_within(&self, start: usize, stop_at: Option<usize>) -> Vec<usize> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue = std::collections::VecDeque::from([start]);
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

    fn extract_branch_condition(&self, bid: usize, negate: bool) -> String {
        let block = &self.zir.blocks[bid];
        if let Some(cbranch) = block.insns.iter().rev().find(|i| i.op == Op::CBranch)
            && let Some(cond_var) = cbranch.inputs.first()
        {
            // Find the defining comparison instruction in the same block if present
            if let Some(def) = block
                .insns
                .iter()
                .rev()
                .find(|i| i.output.as_ref() == Some(cond_var))
                && def.inputs.len() == 2
            {
                let l = self.fmt_var(&def.inputs[0]);
                let r = self.fmt_var(&def.inputs[1]);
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
            let v = self.fmt_var(cond_var);
            return if negate { format!("!({v})") } else { v };
        }
        "cond".into()
    }

    fn emit_body(&mut self, bid: usize, indent: usize, skip_cbranch: bool) {
        let block = &self.zir.blocks[bid];
        // Identify condition temp consumed by CBranch so we don't print a redundant temp line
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

        for insn in &block.insns {
            if insn.op == Op::Nop {
                continue;
            }
            if skip_cbranch && insn.op == Op::CBranch {
                continue;
            }
            if let Some(ref cond) = skipped_cond_var
                && insn.output.as_ref() == Some(cond)
            {
                continue;
            }
            if let Some((text, kind)) = self.render_insn(insn) {
                self.push(insn.address, indent, text, kind);
            }
        }
    }

    fn render_insn(&self, insn: &ZirInsn) -> Option<(String, LineKind)> {
        let out = insn.output.as_ref().map(|v| self.fmt_var(v));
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
                let src = self.fmt_var(insn.inputs.first()?);
                Some((format!("{dst} = {src};"), LineKind::Statement))
            }
            Op::Load => {
                let dst = out?;
                let ptr = self.fmt_var(insn.inputs.first()?);
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                Some((format!("{dst} = load{bits}({ptr});"), LineKind::Statement))
            }
            Op::Store => {
                let ptr = self.fmt_var(insn.inputs.first()?);
                let val = self.fmt_var(insn.inputs.get(1)?);
                let bits = insn.inputs.get(1).map_or(64, |v| u32::from(v.size) * 8);
                Some((format!("store{bits}({ptr}, {val});"), LineKind::Statement))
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
                let l = self.fmt_var(insn.inputs.first()?);
                let r = self.fmt_var(insn.inputs.get(1)?);
                let sym = match insn.op {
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
                };
                Some((format!("{dst} = {l} {sym} {r};"), LineKind::Statement))
            }
            Op::Neg => {
                let dst = out?;
                let v = self.fmt_var(insn.inputs.first()?);
                Some((format!("{dst} = -({v});"), LineKind::Statement))
            }
            Op::Not => {
                let dst = out?;
                let v = self.fmt_var(insn.inputs.first()?);
                Some((format!("{dst} = ~({v});"), LineKind::Statement))
            }
            Op::Call => {
                let target_addr = insn.inputs.first()?.offset;
                let callee = self
                    .analysis
                    .display_name(target_addr)
                    .map(identifier)
                    .unwrap_or_else(|| format!("sub_{target_addr:X}"));
                let line = match out {
                    Some(dst) => format!("{dst} = {callee}();"),
                    None => format!("{callee}();"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CallInd => {
                let target = insn
                    .note
                    .clone()
                    .unwrap_or_else(|| self.fmt_var(insn.inputs.first().unwrap()));
                let line = match out {
                    Some(dst) => format!("{dst} = call_indirect({target:?});"),
                    None => format!("call_indirect({target:?});"),
                };
                Some((line, LineKind::Review))
            }
            Op::Branch => {
                let target = insn.inputs.first()?.offset;
                let label = self
                    .zir
                    .blocks
                    .iter()
                    .find(|b| b.start_address == target)
                    .map(|b| format!("block_{}", b.id + 1))
                    .unwrap_or_else(|| format!("0x{target:X}"));
                Some((format!("goto {label};"), LineKind::Control))
            }
            Op::BranchInd => {
                let note = insn.note.clone().unwrap_or_default();
                Some((format!("jump_indirect({note:?});"), LineKind::Review))
            }
            Op::Return => {
                let val = self.fmt_var(insn.inputs.first()?);
                Some((format!("return {val};"), LineKind::Control))
            }
            Op::Unimplemented => {
                let note = insn.note.clone().unwrap_or_else(|| "op".into());
                Some((format!("unlifted({note:?});"), LineKind::Review))
            }
            Op::CBranch | Op::Nop | Op::ZExt | Op::SExt | Op::Trunc => None,
        }
    }

    fn fmt_var(&self, var: &VarNode) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn ssa_decompiler_structures_diamond_if_else_and_folds_constants() {
        // x86-64:
        //   cmp edi, 0
        //   je  else_branch
        //   mov eax, 10
        //   add eax, 5
        //   ret
        // else_branch:
        //   mov eax, 1
        //   ret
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
            .load_c_header("int summarize_readings(const int *samples, unsigned int count);")
            .unwrap();
        let addr = analysis.by_name("_summarize_readings").unwrap();
        let result = decompile_ssa(&analysis, addr, Some(&types)).unwrap();
        assert_eq!(
            result.signature,
            "function _summarize_readings(samples, count) {"
        );
        let text = result.pseudocode.text("_summarize_readings");
        assert!(text.contains("samples"), "{text}");
        assert!(text.contains("_normalize_sample()"), "{text}");
    }
}
