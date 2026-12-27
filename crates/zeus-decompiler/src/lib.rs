pub mod aggregates;
pub mod apple_runtime;
mod automotive_abi;
mod call_graph;
mod coalesce;
mod dispatch;
mod exceptions;
pub mod export_c;
mod fingerprints;
pub mod hir;
pub mod hir_eval;
mod idioms;
pub mod interproc;
pub mod provenance;
pub mod sailr;
pub use call_graph::CallGraphCoverage;
pub use export_c::{
    DifferentialVector, ExportCOptions, ExportCReport, ExportMemory, ExportedFunctionInfo,
    FastRehostExportOptions, bare_metal_initial_registers, bare_metal_register,
    export_compilable_c_project, supports_bare_metal_export,
};
pub use fingerprints::{MatchedPrototype, add_prototype_fingerprints};
pub use hir_eval::{HirEvalConfig, HirEvalOutcome, HirEvalStop, HirMemory, eval_hir};
pub use provenance::{
    EliminationReason, Fate, FunctionProvenance, InstructionProvenance, ProvenanceSummary,
};
pub use sailr::SailrStats;
mod lift;
mod native_abi;
mod native_types;
pub mod return_flow;
pub mod ssa_decompile;
pub mod switches;
mod thumb_abi;
pub mod tokens;
pub mod uefi;
pub mod value_flow;

pub use ssa_decompile::{
    DecompileOptions, DecompileStatus, InterprocBudget, LocalVarInfo, LocalVarOverride,
    SsaDecompileResult, VerifiedDeobfOverrides, decompile_ssa, decompile_ssa_with_deobf,
    decompile_ssa_with_options, decompile_ssa_with_overrides, decompile_ssa_with_pipeline,
    decompile_zir_function, extract_interproc_summary,
};
pub use tokens::{
    ConstFormat, DisplayOverrides, Token, TokenKind, TokenizeContext, tokenize_line,
    tokenize_signature,
};

use lift::{condition, lower};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use zeus_analysis::analysis::{Analysis, EdgeKind, Graph};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Architecture;
use zeus_ir::frame::Frame;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineKind {
    Statement,
    Control,
    Block,
    Review,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub address: u64,
    pub indent: usize,
    pub text: String,
    pub kind: LineKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<Token>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pseudocode {
    pub lines: Vec<Line>,
    pub instructions: usize,
    pub blocks: usize,
    pub review: usize,
    pub signature: Option<String>,
}

impl Pseudocode {
    fn line_with_ctx(
        &mut self,
        address: u64,
        indent: usize,
        text: String,
        kind: LineKind,
        ctx: &TokenizeContext,
    ) {
        let tokens = tokenize_line(&text, address, kind, ctx);
        self.lines.push(Line {
            address,
            indent,
            text,
            kind,
            tokens,
        });
    }

    pub fn signature(name: &str) -> String {
        format!("uint64_t {}(void) {{", identifier(name))
    }

    pub fn text(&self, name: &str) -> String {
        let mut output = self
            .signature
            .clone()
            .unwrap_or_else(|| Self::signature(name));
        output.push('\n');
        for line in &self.lines {
            let _ = writeln!(output, "{}{}", "    ".repeat(line.indent), line.text);
        }
        output.push_str("}\n");
        output
    }
}

pub fn identifier(name: &str) -> String {
    fn compact_ident(mut out: String) -> String {
        if out.len() > 80 {
            let mut h: u32 = 0x811c_9dc5;
            for b in out.bytes() {
                h ^= u32::from(b);
                h = h.wrapping_mul(0x0100_0193);
            }
            let prefix = out[..68].trim_end_matches('_');
            out = format!("{prefix}_{h:08x}");
        }
        out
    }
    let mut s = name.trim();
    let had_plt = s.contains("@plt");
    loop {
        if let Some(stripped) = s.strip_suffix("@plt.sec") {
            s = stripped;
        } else if let Some(stripped) = s.strip_suffix("@plt") {
            s = stripped;
        } else if let Some(stripped) = s.strip_suffix("$stub") {
            s = stripped;
        } else {
            break;
        }
    }
    if let Some((prefix, _)) = s.split_once('@')
        && !prefix.is_empty()
    {
        s = prefix;
    }

    let mut chars = s.chars();
    if chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
    {
        return compact_ident(s.to_owned());
    }

    let mut out = String::with_capacity(s.len());
    let mut pending_sep = false;
    let go_generic = s.contains("go.shape.") || (s.contains('[') && s.contains(','));
    let mut it = s.chars().peekable();
    while let Some(ch) = it.next() {
        if go_generic && ch == ',' {
            if pending_sep && !out.is_empty() {
                out.push('_');
            }
            out.push_str("_comma_");
            pending_sep = false;
            continue;
        }
        if ch == '(' && it.peek() == Some(&'*') {
            it.next();
            if it
                .peek()
                .is_some_and(|next| next.is_ascii_alphabetic() || *next == '_')
            {
                if !out.is_empty() {
                    out.push_str("__ptr_");
                } else {
                    out.push_str("ptr_");
                }
                pending_sep = false;
                continue;
            }
            if !out.is_empty() {
                pending_sep = true;
            }
            continue;
        }
        if ch == '_' || ch.is_ascii_alphanumeric() {
            if pending_sep && !out.is_empty() {
                out.push('_');
            }
            pending_sep = false;
            out.push(ch);
        } else if !out.is_empty() {
            pending_sep = true;
        }
    }

    if out.is_empty() {
        return if had_plt {
            "plt_stub".into()
        } else {
            "sub_unnamed".into()
        };
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "sym_");
    }
    compact_ident(out)
}

#[deprecated(note = "use decompile_ssa or decompile_ssa_with_options instead")]
pub fn decompile(analysis: &Analysis, address: u64) -> Result<Pseudocode, &'static str> {
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let architecture = analysis.layout.architecture;
    let body = analysis
        .function_body(function, 24_000)
        .map_err(|_| "Function body unavailable for decompilation.")?;
    let graph = body.graph;
    let raw_blocks = graph.native_blocks(&body.instructions);
    let frames = Frame::at_blocks(architecture, &raw_blocks);
    let mut named_blocks = vec![false; graph.nodes.len()];
    let mut fallthrough = vec![false; graph.nodes.len()];
    fallthrough[0] = true;
    for edge in &graph.edges {
        if matches!(edge.kind, EdgeKind::Fallthrough) {
            fallthrough[edge.to] = true;
        } else {
            named_blocks[edge.to] = true;
        }
    }
    let tok_ctx = TokenizeContext::from_analysis(analysis);
    let mut result = Pseudocode {
        lines: Vec::new(),
        instructions: 0,
        blocks: graph.nodes.len(),
        review: 0,
        signature: None,
    };
    for (index, node) in graph.nodes.iter().enumerate() {
        let rows = &body.instructions[node.instructions.clone()];
        result.instructions += rows.len();
        let mut frame = frames[index];
        let first = graph.edges.partition_point(|edge| edge.from < index);
        let mut edges = graph.edges[first..]
            .iter()
            .take_while(|edge| edge.from == index);
        let self_loop = edges
            .clone()
            .any(|edge| edge.to == index && matches!(edge.kind, EdgeKind::Taken))
            && edges.any(|edge| matches!(edge.kind, EdgeKind::Fallthrough));
        if named_blocks[index] || !fallthrough[index] {
            result.line_with_ctx(
                node.address,
                0,
                format!("{}:", block_name(index)),
                LineKind::Block,
                &tok_ctx,
            );
        }
        let mut loop_condition = None;
        let is_arm_family = matches!(
            architecture,
            Architecture::Arm | Architecture::Thumb | Architecture::Arm64
        );
        if self_loop {
            // The terminal condition uses the frame after the block body.
            let (branch, body) = rows.split_last().expect("nonempty basic block");
            let final_frame = body
                .iter()
                .fold(frame, |frame, row| frame.after(architecture, row));
            let loop_prev = if is_arm_family {
                let mut active: Option<&Instruction> = None;
                let mut bi = 0usize;
                while bi < body.len() {
                    if architecture == Architecture::Thumb
                        && let Some((base_cond, slots)) = parse_thumb_it(&body[bi])
                    {
                        let inv_cond = lift::arm_invert_condition(&base_cond);
                        let avail = slots.len().min(body.len().saturating_sub(bi + 1));
                        let mut any_mod = false;
                        for (k, &is_then) in slots.iter().take(avail).enumerate() {
                            let sc = if is_then {
                                base_cond.as_str()
                            } else {
                                inv_cond.unwrap_or("ne")
                            };
                            let eff = normalize_thumb_it_insn(&body[bi + 1 + k], sc);
                            if lift::arm_flag_effect(&eff, true) != lift::FlagEffect::Preserves {
                                any_mod = true;
                            }
                        }
                        if any_mod {
                            active = None;
                        }
                        bi += 1 + avail;
                        continue;
                    }
                    update_arm_flags(&mut active, &body[bi], false);
                    bi += 1;
                }
                active
            } else {
                body.last()
            };
            loop_condition = condition(architecture, branch, loop_prev, final_frame);
            if loop_condition.is_some() {
                result.line_with_ctx(node.address, 1, "do {".into(), LineKind::Control, &tok_ctx);
            }
        }

        let mut active_flags: Option<&Instruction> = None;
        let mut i = 0usize;
        while i < rows.len() {
            let row = &rows[i];
            let previous = i.checked_sub(1).map(|p| &rows[p]);
            let effective_prev = if is_arm_family {
                active_flags
            } else {
                previous
            };
            let indent = 1 + usize::from(loop_condition.is_some());
            if i + 1 == rows.len()
                && let Some(condition) = &loop_condition
            {
                result.line_with_ctx(
                    row.address,
                    1,
                    format!("}} while ({condition});"),
                    LineKind::Control,
                    &tok_ctx,
                );
                break;
            }
            if architecture == Architecture::Thumb
                && let Some((base_cond, slots)) = parse_thumb_it(row)
            {
                let max_end = if loop_condition.is_some() {
                    rows.len().saturating_sub(1)
                } else {
                    rows.len()
                };
                let available = slots.len().min(max_end.saturating_sub(i + 1));
                if available > 0 {
                    let inv_cond = lift::arm_invert_condition(&base_cond);
                    frame = frame.after(architecture, row);
                    let mut runs: Vec<(bool, Vec<usize>, bool)> = Vec::new();
                    let mut any_it_modifies_flags = false;
                    for (k, &is_then) in slots.iter().take(available).enumerate() {
                        let slot_idx = i + 1 + k;
                        let slot_cond = if is_then {
                            base_cond.as_str()
                        } else {
                            inv_cond.unwrap_or("ne")
                        };
                        let eff = normalize_thumb_it_insn(&rows[slot_idx], slot_cond);
                        let modifies_flags =
                            lift::arm_flag_effect(&eff, true) != lift::FlagEffect::Preserves;
                        any_it_modifies_flags |= modifies_flags;
                        let start_new = match runs.last() {
                            None => true,
                            Some((prev_then, _, prev_modifies)) => {
                                *prev_then != is_then || *prev_modifies
                            }
                        };
                        if start_new {
                            runs.push((is_then, vec![slot_idx], modifies_flags));
                        } else if let Some((_, idxs, prev_modifies)) = runs.last_mut() {
                            idxs.push(slot_idx);
                            *prev_modifies |= modifies_flags;
                        }
                    }

                    let emit_slot = |slot_idx: usize,
                                     is_then: bool,
                                     slot_indent: usize,
                                     prev_row: Option<&Instruction>,
                                     cur_frame: &mut Frame,
                                     out: &mut Pseudocode|
                     -> lift::FlagEffect {
                        let slot_row = &rows[slot_idx];
                        let slot_cond = if is_then {
                            base_cond.as_str()
                        } else {
                            inv_cond.unwrap_or("ne")
                        };
                        let eff = normalize_thumb_it_insn(slot_row, slot_cond);
                        let effect = lift::arm_flag_effect(&eff, true);
                        let (text, kind) =
                            statement(analysis, &graph, architecture, &eff, prev_row, *cur_frame);
                        out.review += usize::from(kind == LineKind::Review);
                        out.line_with_ctx(slot_row.address, slot_indent, text, kind, &tok_ctx);
                        *cur_frame = cur_frame.after(architecture, slot_row);
                        effect
                    };

                    let mut cond_prev = effective_prev;
                    let mut r = 0usize;
                    while r < runs.len() {
                        let (is_then, ref idxs, modifies_flags) = runs[r];
                        let can_pair_else = is_then
                            && !modifies_flags
                            && runs.get(r + 1).is_some_and(|(nt, _, _)| !*nt);
                        if can_pair_else {
                            let (_, ref else_idxs, else_modifies) = runs[r + 1];
                            let then_expr = lift::arm_flag_condition(&base_cond, cond_prev)
                                .unwrap_or_else(|| format!("flags.{base_cond}"));
                            let open_addr = if r == 0 {
                                row.address
                            } else {
                                rows[idxs[0]].address
                            };
                            result.line_with_ctx(
                                open_addr,
                                indent,
                                format!("if ({then_expr}) {{"),
                                LineKind::Control,
                                &tok_ctx,
                            );
                            let mut inner_prev = cond_prev;
                            for &slot_idx in idxs {
                                let eff = emit_slot(
                                    slot_idx,
                                    true,
                                    indent + 1,
                                    inner_prev,
                                    &mut frame,
                                    &mut result,
                                );
                                match eff {
                                    lift::FlagEffect::Sets => inner_prev = Some(&rows[slot_idx]),
                                    lift::FlagEffect::Clobbers => inner_prev = None,
                                    lift::FlagEffect::Preserves => {}
                                }
                            }
                            result.line_with_ctx(
                                rows[else_idxs[0]].address,
                                indent,
                                "} else {".into(),
                                LineKind::Control,
                                &tok_ctx,
                            );
                            let mut else_prev = cond_prev;
                            for &slot_idx in else_idxs {
                                let eff = emit_slot(
                                    slot_idx,
                                    false,
                                    indent + 1,
                                    else_prev,
                                    &mut frame,
                                    &mut result,
                                );
                                match eff {
                                    lift::FlagEffect::Sets => else_prev = Some(&rows[slot_idx]),
                                    lift::FlagEffect::Clobbers => else_prev = None,
                                    lift::FlagEffect::Preserves => {}
                                }
                            }
                            let close_addr =
                                rows[*else_idxs.last().unwrap_or(&else_idxs[0])].address;
                            result.line_with_ctx(
                                close_addr,
                                indent,
                                "}".into(),
                                LineKind::Control,
                                &tok_ctx,
                            );
                            if else_modifies {
                                cond_prev = None;
                            }
                            r += 2;
                        } else {
                            let c = if is_then {
                                base_cond.as_str()
                            } else {
                                inv_cond.unwrap_or("ne")
                            };
                            let cond_expr = lift::arm_flag_condition(c, cond_prev)
                                .unwrap_or_else(|| format!("flags.{c}"));
                            let open_addr = if r == 0 {
                                row.address
                            } else {
                                rows[idxs[0]].address
                            };
                            result.line_with_ctx(
                                open_addr,
                                indent,
                                format!("if ({cond_expr}) {{"),
                                LineKind::Control,
                                &tok_ctx,
                            );
                            let mut inner_prev = cond_prev;
                            for &slot_idx in idxs {
                                let eff = emit_slot(
                                    slot_idx,
                                    is_then,
                                    indent + 1,
                                    inner_prev,
                                    &mut frame,
                                    &mut result,
                                );
                                match eff {
                                    lift::FlagEffect::Sets => inner_prev = Some(&rows[slot_idx]),
                                    lift::FlagEffect::Clobbers => inner_prev = None,
                                    lift::FlagEffect::Preserves => {}
                                }
                            }
                            let close_addr = rows[*idxs.last().unwrap_or(&idxs[0])].address;
                            result.line_with_ctx(
                                close_addr,
                                indent,
                                "}".into(),
                                LineKind::Control,
                                &tok_ctx,
                            );
                            if modifies_flags {
                                cond_prev = None;
                            }
                            r += 1;
                        }
                    }

                    if available < slots.len() {
                        result.review += 1;
                        result.line_with_ctx(
                            row.address,
                            indent,
                            format!(
                                "/* truncated IT block: lifted {available} of {} slots */",
                                slots.len()
                            ),
                            LineKind::Review,
                            &tok_ctx,
                        );
                    }
                    if any_it_modifies_flags {
                        active_flags = None;
                    }
                    i += 1 + available;
                    continue;
                }
            }
            let (text, kind) =
                statement(analysis, &graph, architecture, row, effective_prev, frame);
            result.review += usize::from(kind == LineKind::Review);
            result.line_with_ctx(row.address, indent, text, kind, &tok_ctx);
            if is_arm_family {
                update_arm_flags(&mut active_flags, row, false);
            }
            frame = frame.after(architecture, row);
            i += 1;
        }
    }
    Ok(result)
}

fn update_arm_flags<'a>(active: &mut Option<&'a Instruction>, row: &'a Instruction, in_it: bool) {
    match lift::arm_flag_effect(row, in_it) {
        lift::FlagEffect::Sets => *active = Some(row),
        lift::FlagEffect::Preserves => {}
        lift::FlagEffect::Clobbers => *active = None,
    }
}

fn parse_thumb_it(row: &Instruction) -> Option<(String, Vec<bool>)> {
    let mnem = row.mnemonic.trim_end_matches(".w");
    if !mnem.starts_with("it")
        || !(2..=5).contains(&mnem.len())
        || !mnem.as_bytes()[2..].iter().all(|&b| b == b't' || b == b'e')
    {
        return None;
    }
    let cond = row.operands.trim().to_ascii_lowercase();
    let has_else = mnem.as_bytes()[2..].contains(&b'e');
    if lift::arm_invert_condition(&cond).is_none() && !(cond == "al" && !has_else) {
        return None;
    }
    let mut slots = Vec::with_capacity(mnem.len() - 1);
    slots.push(true);
    for &b in &mnem.as_bytes()[2..] {
        slots.push(b == b't');
    }
    Some((cond, slots))
}

fn normalize_thumb_it_insn(row: &Instruction, slot_cond: &str) -> Instruction {
    let mut eff = row.clone();
    let mut base = eff.mnemonic.trim_end_matches(".w").to_owned();
    if eff.size <= 2 {
        match base.as_str() {
            "movs" | "adds" | "subs" | "ands" | "orrs" | "eors" | "bics" | "lsls" | "lsrs"
            | "asrs" | "negs" | "muls" => {
                base.pop();
                eff.mnemonic = base.clone();
            }
            _ => {}
        }
    }
    if let Some(prefix) = base.strip_suffix(slot_cond)
        && matches!(
            prefix,
            "mov"
                | "add"
                | "sub"
                | "and"
                | "orr"
                | "eor"
                | "bic"
                | "lsl"
                | "lsr"
                | "asr"
                | "neg"
                | "mul"
                | "mla"
                | "mls"
                | "ldr"
                | "ldrb"
                | "ldrh"
                | "ldrsb"
                | "ldrsh"
                | "ldrd"
                | "str"
                | "strb"
                | "strh"
                | "strd"
                | "clz"
                | "ubfx"
                | "sbfx"
                | "bfi"
                | "bfc"
                | "rbit"
                | "rev"
                | "rev16"
                | "revsh"
                | "cmp"
                | "cmn"
                | "tst"
                | "teq"
                | "push"
                | "pop"
                | "bx"
                | "bl"
                | "blx"
                | "b"
                | "nop"
                | "mvn"
                | "uxtb"
                | "uxth"
                | "sxtb"
                | "sxth"
                | "udiv"
                | "sdiv"
                | "adr"
        )
    {
        eff.mnemonic = prefix.to_owned();
    }
    let clean = eff.mnemonic.trim_end_matches(".w");
    if clean == "bx" && eff.operands.trim() == "lr" {
        eff.flow = Flow::Return;
    } else if clean == "bx" {
        eff.flow = Flow::Jump;
        eff.target = None;
    } else if clean == "pop" && eff.operands.contains("pc") {
        eff.flow = Flow::Return;
    } else if eff.flow == Flow::Conditional && clean == "b" && eff.target.is_some() {
        eff.flow = Flow::Jump;
    }
    eff
}

fn block_name(index: usize) -> String {
    format!("block_{}", index + 1)
}

fn destination(analysis: &Analysis, address: u64) -> String {
    analysis
        .symbol(address)
        .map_or_else(|| format!("0x{address:X}"), identifier)
}

fn statement(
    analysis: &Analysis,
    graph: &Graph,
    architecture: Architecture,
    row: &Instruction,
    previous: Option<&Instruction>,
    frame: Frame,
) -> (String, LineKind) {
    let control = |text| (text, LineKind::Control);
    let review = |text| (text, LineKind::Review);
    let unlifted = || review(format!("unlifted({:?});", assembly(row)));
    let jump = |target| match graph
        .nodes
        .binary_search_by_key(&target, |node| node.address)
    {
        Ok(index) => format!("goto {};", block_name(index)),
        Err(_) => format!("jump({});", destination(analysis, target)),
    };
    let identifiable = |target| {
        analysis
            .instruction_index(target)
            .and_then(|index| analysis.decode_instruction_at_index(index))
            .is_some_and(|row| row.address == target && row.mnemonic != ".byte")
    };
    let transfer = |target, text: String| {
        if identifiable(target) {
            control(text)
        } else {
            review(format!("{text} /* target outside decoded code */"))
        }
    };

    match row.flow {
        Flow::Linear => lower(architecture, row, previous, frame)
            .map_or_else(unlifted, |text| (text, LineKind::Statement)),
        Flow::Call => match row.target {
            Some(address) => transfer(
                address,
                format!("call({});", destination(analysis, address)),
            ),
            None => review(format!("call_indirect({:?});", row.operands)),
        },
        Flow::Jump => match row.target {
            Some(target) => transfer(target, jump(target)),
            None => review(format!("jump_indirect({:?});", row.operands)),
        },
        Flow::Conditional => {
            let Some(target) = row.target else {
                return unlifted();
            };
            match condition(architecture, row, previous, frame) {
                Some(test) => transfer(target, format!("if ({test}) {}", jump(target))),
                None => review(format!(
                    "if (unknown_condition({:?})) {}",
                    row.mnemonic,
                    jump(target)
                )),
            }
        }
        Flow::Return => {
            let register = match architecture {
                Architecture::Arm64 => "x0",
                Architecture::Arm | Architecture::Thumb => "r0",
                Architecture::X86 => "eax",
                Architecture::X86_64 => "rax",
                Architecture::RiscV32 | Architecture::RiscV64 => "a0",
                Architecture::Mips32 | Architecture::Mips64 => "$v0",
                Architecture::Avr => "r24",
                Architecture::Mos6502
                | Architecture::Z80
                | Architecture::Sm83
                | Architecture::Mcs51 => "a",
                Architecture::Wdc65816 => "c",
                Architecture::M68k => "d0",
                Architecture::PowerPc32
                | Architecture::PowerPc64
                | Architecture::PowerPcVle
                | Architecture::CellSpu => "r3",
                Architecture::SuperH
                | Architecture::Hexagon
                | Architecture::Ebpf
                | Architecture::Wasm => "r0",
                Architecture::Xtensa => "a2",
                Architecture::TriCore => "d2",
                Architecture::Rh850 => "r10",
                Architecture::Hcs12 => "d",
                Architecture::C166 => "r4",
                Architecture::Rx => "r1",
                Architecture::TiC28x => "acc",
                Architecture::GtmMcs => "r0",
                Architecture::Rl78 => "ax",
                Architecture::Sparc32 | Architecture::Sparc64 => "i0",
                Architecture::S390x => "r2",
                Architecture::Other(_) => return unlifted(),
            };
            match row.mnemonic.trim_end_matches(".w") {
                "ret" | "retaa" | "retab" | "exit" | "rts" | "rtl" | "blr" | "se_blr"
                    if row.operands.is_empty() =>
                {
                    control(format!("return {register};"))
                }
                "dispose" => control(format!("return {register};")),
                "ret" if matches!(architecture, Architecture::X86 | Architecture::X86_64) => {
                    control(format!(
                        "return_with_cleanup({register}, {});",
                        row.operands
                    ))
                }
                "bx" | "jr" | "c.jr" => control(format!("return {register};")),
                "pop" => control(format!("pop({}); return {register};", row.operands)),
                _ => unlifted(),
            }
        }
    }
}

fn assembly(row: &Instruction) -> String {
    if row.operands.is_empty() {
        row.mnemonic.clone()
    } else {
        format!("{} {}", row.mnemonic, row.operands)
    }
}

#[cfg(test)]
mod tests;
