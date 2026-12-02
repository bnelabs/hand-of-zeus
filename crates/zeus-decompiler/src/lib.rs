pub mod aggregates;
pub mod apple_runtime;
mod call_graph;
mod dispatch;
mod exceptions;
pub mod export_c;
mod fingerprints;
pub mod hir;
pub use call_graph::CallGraphCoverage;
pub use export_c::{
    ExportCOptions, ExportCReport, ExportedFunctionInfo, export_compilable_c_project,
};
pub use fingerprints::{MatchedPrototype, add_prototype_fingerprints};
mod lift;
mod native_abi;
mod native_types;
pub mod return_flow;
pub mod ssa_decompile;
pub mod switches;
mod thumb_abi;
pub mod tokens;
pub mod value_flow;

pub use ssa_decompile::{
    DecompileOptions, LocalVarInfo, LocalVarOverride, SsaDecompileResult, VerifiedDeobfOverrides,
    decompile_ssa, decompile_ssa_with_deobf, decompile_ssa_with_options,
    decompile_ssa_with_overrides, decompile_ssa_with_pipeline, decompile_zir_function,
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
        format!("function {}(...) {{", identifier(name))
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

fn identifier(name: &str) -> String {
    let mut chars = name.chars();
    if chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
    {
        name.to_owned()
    } else {
        format!("{name:?}")
    }
}

pub fn decompile(analysis: &Analysis, address: u64) -> Result<Pseudocode, &'static str> {
    let function = analysis
        .function(address)
        .ok_or("Select a recognized function.")?;
    let architecture = analysis.layout.architecture;
    let graph = Graph::for_pseudocode(analysis, function)?;
    let raw_blocks = graph.native_blocks(&analysis.instructions);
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
        let rows = &analysis.instructions[node.instructions.clone()];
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
        if self_loop {
            // The terminal condition uses the frame after the block body.
            let (branch, body) = rows.split_last().expect("nonempty basic block");
            let final_frame = body
                .iter()
                .fold(frame, |frame, row| frame.after(architecture, row));
            loop_condition = condition(architecture, branch, body.last(), final_frame);
            if loop_condition.is_some() {
                result.line_with_ctx(node.address, 1, "do {".into(), LineKind::Control, &tok_ctx);
            }
        }

        for (i, row) in rows.iter().enumerate() {
            let previous = i.checked_sub(1).map(|i| &rows[i]);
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
                continue;
            }
            let (text, kind) = statement(analysis, &graph, architecture, row, previous, frame);
            result.review += usize::from(kind == LineKind::Review);
            result.line_with_ctx(row.address, indent, text, kind, &tok_ctx);
            frame = frame.after(architecture, row);
        }
    }
    Ok(result)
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
        analysis.instruction_index(target).is_some_and(|index| {
            let row = &analysis.instructions[index];
            row.address == target && row.mnemonic != ".byte"
        })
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
                Architecture::Sparc32 | Architecture::Sparc64 => "i0",
                Architecture::S390x => "r2",
                Architecture::Other(_) => return unlifted(),
            };
            match row.mnemonic.as_str() {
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
