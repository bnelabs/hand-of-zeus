//! CIL stack-to-SSA lifter, ZIR bridge, high-level C# decompiler (`async`/`await`, `yield`, LINQ, lambdas, EH), and taint tracker.

use crate::cil::{
    CilCfg, CilInsn, CilOperand, build_cil_cfg, disassemble_cil, resolve_token_label,
};
use crate::pe_cli::{CliAssemblyInfo, DotNetMethod, DotNetTypeDef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zeus_core::arch::Architecture;
use zeus_ir::{Op, VarNode, ZirBlock, ZirFunction, ZirInsn};

#[derive(Clone, Debug, Serialize)]
pub struct CilDecompileResult {
    pub type_name: String,
    pub method_name: String,
    pub signature: String,
    pub is_async: bool,
    pub is_iterator: bool,
    pub is_pinvoke: bool,
    pub ssa_phi_count: usize,
    pub zir_instruction_count: usize,
    pub block_count: usize,
    pub lines: Vec<String>,
    pub text: String,
    #[serde(skip)]
    pub zir: ZirFunction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CilTaintCallHit {
    pub il_offset: u32,
    pub target_type: String,
    pub target_method: String,
    pub is_pinvoke: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinvoke_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinvoke_entry: Option<String>,
    pub tainted_arg_indices: Vec<usize>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CilTaintReport {
    pub tainted_locals: Vec<String>,
    pub tainted_fields: Vec<String>,
    pub returns_tainted: bool,
    pub call_hits: Vec<CilTaintCallHit>,
}

pub fn decompile_method(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
) -> CilDecompileResult {
    let is_async = method.state_machine_kind.as_deref() == Some("async");
    let is_iterator = method.state_machine_kind.as_deref() == Some("iterator");
    let is_pinvoke = method.pinvoke.is_some();
    let sig = format_cs_signature(td, method, is_async);

    if let Some(pinv) = &method.pinvoke {
        let lines = vec![format!(
            "    /* P/Invoke -> {}!{} */",
            pinv.module_name, pinv.entry_point
        )];
        let text = format!(
            "[DllImport({:?}, EntryPoint = {:?})]\n{sig};\n",
            pinv.module_name, pinv.entry_point
        );
        return CilDecompileResult {
            type_name: td.full_name.clone(),
            method_name: method.name.clone(),
            signature: sig,
            is_async,
            is_iterator,
            is_pinvoke: true,
            ssa_phi_count: 0,
            zir_instruction_count: 0,
            block_count: 0,
            lines,
            text,
            zir: empty_zir(&method.name),
        };
    }

    // If this is an async or iterator stub, locate the compiler-generated state machine's MoveNext().
    if (is_async || is_iterator)
        && let Some(sm_name) = &method.state_machine_type
        && let Some((sm_td, move_next)) = find_state_machine_movenext(cli, sm_name)
        && let Some(sm_body) = &move_next.body
    {
        let cfg = build_cil_cfg(cli, &sm_body.code, &sm_body.eh_clauses);
        let (zir, ssa_phi_count) = lift_cil_to_zir_ssa(cli, move_next, &cfg);
        let zir_count = zir.instruction_count();
        let lines = if is_async {
            recover_async_body(cli, sm_td, move_next, method, &cfg)
        } else {
            recover_iterator_body(cli, sm_td, move_next, method, &cfg)
        };
        let mut text = String::new();
        let _ = writeln!(text, "{sig} {{");
        for l in &lines {
            let _ = writeln!(text, "{l}");
        }
        text.push_str("}\n");
        return CilDecompileResult {
            type_name: td.full_name.clone(),
            method_name: method.name.clone(),
            signature: sig,
            is_async,
            is_iterator,
            is_pinvoke: false,
            ssa_phi_count,
            zir_instruction_count: zir_count,
            block_count: cfg.blocks.len(),
            lines,
            text,
            zir,
        };
    }

    let Some(body) = &method.body else {
        let lines = vec!["    /* abstract / runtime-implemented method */".into()];
        let text = format!("{sig};\n");
        return CilDecompileResult {
            type_name: td.full_name.clone(),
            method_name: method.name.clone(),
            signature: sig,
            is_async,
            is_iterator,
            is_pinvoke,
            ssa_phi_count: 0,
            zir_instruction_count: 0,
            block_count: 0,
            lines,
            text,
            zir: empty_zir(&method.name),
        };
    };

    let cfg = build_cil_cfg(cli, &body.code, &body.eh_clauses);
    let (zir, ssa_phi_count) = lift_cil_to_zir_ssa(cli, method, &cfg);
    let zir_count = zir.instruction_count();
    let lines = recover_standard_body(cli, td, method, &cfg);
    let mut text = String::new();
    let _ = writeln!(text, "{sig} {{");
    for l in &lines {
        let _ = writeln!(text, "{l}");
    }
    text.push_str("}\n");

    CilDecompileResult {
        type_name: td.full_name.clone(),
        method_name: method.name.clone(),
        signature: sig,
        is_async,
        is_iterator,
        is_pinvoke,
        ssa_phi_count,
        zir_instruction_count: zir_count,
        block_count: cfg.blocks.len(),
        lines,
        text,
        zir,
    }
}

fn empty_zir(name: &str) -> ZirFunction {
    ZirFunction {
        name: name.to_owned(),
        architecture: Architecture::Other(0xC110),
        entry: 0,
        blocks: Vec::new(),
        is_ssa: true,
    }
}

fn format_cs_signature(td: &DotNetTypeDef, m: &DotNetMethod, is_async: bool) -> String {
    let vis = match m.flags & 0x0007 {
        0x0006 => "public ",
        0x0001 => "private ",
        0x0004 => "protected ",
        0x0003 => "internal ",
        _ => "",
    };
    let is_static = (m.flags & 0x0010) != 0;
    let st = if is_static { "static " } else { "" };
    let asyn = if is_async { "async " } else { "" };
    let ret = m
        .signature
        .return_type
        .as_ref()
        .map_or_else(|| "void".into(), |t| t.format_cs());
    let gparams = if m.generic_params.is_empty() {
        String::new()
    } else {
        format!("<{}>", m.generic_params.join(", "))
    };
    let mut params = Vec::new();
    for (idx, pty) in m.signature.params.iter().enumerate() {
        let pname = m
            .params
            .iter()
            .find(|p| usize::from(p.sequence) == idx + 1)
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("arg{idx}"));
        let prefix = if idx == 0 && m.is_extension {
            "this "
        } else {
            ""
        };
        params.push(format!("{prefix}{} {pname}", pty.format_cs()));
    }
    if m.name == ".ctor" {
        format!("{vis}{}({})", td.name, params.join(", "))
    } else {
        format!(
            "{vis}{st}{asyn}{ret} {}{gparams}({})",
            m.name,
            params.join(", ")
        )
    }
}

fn find_state_machine_movenext<'a>(
    cli: &'a CliAssemblyInfo,
    sm_name: &str,
) -> Option<(&'a DotNetTypeDef, &'a DotNetMethod)> {
    let norm = sm_name.replace('/', "+");
    let td = cli.types.iter().find(|t| {
        t.full_name == norm
            || t.full_name == sm_name
            || t.full_name.ends_with(&format!("+{norm}"))
            || t.name == norm
    })?;
    let mn = td.methods.iter().find(|m| m.name == "MoveNext")?;
    Some((td, mn))
}

/// Lift CIL CFG into SSA-form `ZirFunction` (evaluating stack depth + SSA Phis).
fn lift_cil_to_zir_ssa(
    cli: &CliAssemblyInfo,
    method: &DotNetMethod,
    cfg: &CilCfg,
) -> (ZirFunction, usize) {
    let mut blocks: Vec<ZirBlock> = cfg
        .blocks
        .iter()
        .map(|b| ZirBlock {
            id: b.id,
            start_address: u64::from(b.start_offset),
            insns: Vec::new(),
            predecessors: b.predecessors.clone(),
            successors: b.successors.clone(),
        })
        .collect();

    let mut local_defs: BTreeMap<u16, BTreeSet<usize>> = BTreeMap::new();
    let mut stack_depth = 0usize;

    for b in &cfg.blocks {
        let out = &mut blocks[b.id].insns;
        for ci in &b.insns {
            let addr = u64::from(ci.offset);
            let mut pop = |n: usize| -> Vec<VarNode> {
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    stack_depth = stack_depth.saturating_sub(1);
                    args.push(VarNode::temp(stack_depth as u64, 64));
                }
                args.reverse();
                args
            };
            let push = |depth: &mut usize| -> VarNode {
                let v = VarNode::temp(*depth as u64, 64);
                *depth += 1;
                v
            };

            match ci.opcode {
                0x02..=0x05 | 0x0E | 0xFE09 => {
                    let arg = var_index(ci);
                    let dst = push(&mut stack_depth);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![VarNode::reg(format!("arg_{arg}"), 64)],
                        note: None,
                    });
                }
                0x06..=0x09 | 0x11 | 0xFE0C => {
                    let loc = var_index(ci);
                    let dst = push(&mut stack_depth);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![VarNode::reg(format!("loc_{loc}"), 64)],
                        note: None,
                    });
                }
                0x0A..=0x0D | 0x13 | 0xFE0E => {
                    let loc = var_index(ci);
                    local_defs.entry(loc).or_default().insert(b.id);
                    let inputs = pop(1);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(VarNode::reg(format!("loc_{loc}"), 64)),
                        inputs,
                        note: None,
                    });
                }
                0x14..=0x23 | 0x72 => {
                    let c = match &ci.operand {
                        CilOperand::Int(v) => *v as u64,
                        _ => 0,
                    };
                    let dst = push(&mut stack_depth);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![VarNode::constant(c, 64)],
                        note: None,
                    });
                }
                0x58..=0x64 | 0xFE01..=0xFE05 => {
                    let inputs = pop(2);
                    let dst = push(&mut stack_depth);
                    let op = match ci.opcode {
                        0x58 => Op::Add,
                        0x59 => Op::Sub,
                        0x5A => Op::Mul,
                        0x5B | 0x5C => Op::SDiv,
                        0x5D | 0x5E => Op::SRem,
                        0x5F => Op::And,
                        0x60 => Op::Or,
                        0x61 => Op::Xor,
                        0x62 => Op::Shl,
                        0x63 => Op::AShr,
                        0x64 => Op::LShr,
                        0xFE01 => Op::Eq,
                        0xFE02 | 0xFE03 => Op::SLt,
                        0xFE04 | 0xFE05 => Op::SLt,
                        _ => Op::Add,
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(dst),
                        inputs,
                        note: None,
                    });
                }
                0x28 | 0x6F | 0x73 => {
                    let tok = match ci.operand {
                        CilOperand::Token(t) => t,
                        _ => 0,
                    };
                    let (n_args, has_ret) = call_arity(cli, tok, ci.opcode == 0x73);
                    let inputs = pop(n_args);
                    let output = has_ret.then(|| push(&mut stack_depth));
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Call,
                        output,
                        inputs,
                        note: Some(resolve_token_label(cli, tok)),
                    });
                }
                0x2A => {
                    let inputs = if method
                        .signature
                        .return_type
                        .as_ref()
                        .is_some_and(|t| *t != crate::sig::CilType::Void)
                    {
                        pop(1)
                    } else {
                        Vec::new()
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Return,
                        output: None,
                        inputs,
                        note: None,
                    });
                }
                0x2B | 0x38 | 0xDD | 0xDE => {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Branch,
                        output: None,
                        inputs: Vec::new(),
                        note: None,
                    });
                }
                0x2C..=0x37 | 0x39..=0x44 => {
                    let cnt = if matches!(ci.opcode, 0x2C | 0x2D | 0x39 | 0x3A) {
                        1
                    } else {
                        2
                    };
                    let inputs = pop(cnt);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CBranch,
                        output: None,
                        inputs,
                        note: None,
                    });
                }
                0x7B | 0x7E => {
                    let inputs = if ci.opcode == 0x7B {
                        pop(1)
                    } else {
                        Vec::new()
                    };
                    let dst = push(&mut stack_depth);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Load,
                        output: Some(dst),
                        inputs,
                        note: None,
                    });
                }
                0x7D | 0x80 => {
                    let inputs = if ci.opcode == 0x7D { pop(2) } else { pop(1) };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs,
                        note: None,
                    });
                }
                _ => {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: None,
                        inputs: Vec::new(),
                        note: Some(ci.mnemonic.clone()),
                    });
                }
            }
        }
    }

    let mut phi_count = 0usize;
    if blocks.len() > 1 {
        for loc in local_defs.keys() {
            for blk in blocks.iter_mut().skip(1) {
                if blk.predecessors.len() >= 2 {
                    let vn = VarNode::reg(format!("loc_{loc}"), 64);
                    let preds = blk.predecessors.len();
                    let b_addr = blk.start_address;
                    blk.insns.insert(
                        0,
                        ZirInsn {
                            address: b_addr,
                            op: Op::Phi,
                            output: Some(vn.clone()),
                            inputs: vec![vn; preds],
                            note: Some("cil_ssa_phi".into()),
                        },
                    );
                    phi_count += 1;
                }
            }
        }
    }

    (
        ZirFunction {
            name: method.name.clone(),
            architecture: Architecture::Other(0xC110),
            entry: 0,
            blocks,
            is_ssa: true,
        },
        phi_count,
    )
}

fn recover_standard_body(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
    cfg: &CilCfg,
) -> Vec<String> {
    let mut lines = Vec::new();
    let is_static = (method.flags & 0x0010) != 0;
    let body = method.body.as_ref().expect("body");

    let mut arg_names = Vec::new();
    if !is_static {
        arg_names.push("this".to_owned());
    }
    for idx in 0..method.signature.params.len() {
        let pname = method
            .params
            .iter()
            .find(|p| usize::from(p.sequence) == idx + 1)
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("arg{idx}"));
        arg_names.push(pname);
    }

    let mut local_names: BTreeMap<u16, String> = BTreeMap::new();
    for (idx, lty) in body.local_types.iter().enumerate() {
        let name = format!("v{idx}");
        if !lty.format_cs().is_empty() {
            lines.push(format!("    {} {name};", lty.format_cs()));
        }
        local_names.insert(idx as u16, name);
    }

    let mut try_starts: BTreeMap<u32, String> = BTreeMap::new();
    let mut try_ends: BTreeSet<u32> = BTreeSet::new();
    let mut handler_starts: BTreeMap<u32, String> = BTreeMap::new();
    let mut handler_ends: BTreeSet<u32> = BTreeSet::new();
    for eh in &cfg.eh_clauses {
        try_starts.insert(eh.try_offset, "try {".into());
        try_ends.insert(eh.try_offset + eh.try_length);
        let h_hdr = match eh.kind_label() {
            "finally" => "finally {".into(),
            "fault" => "fault {".into(),
            "filter" => "catch when (...) {".into(),
            _ => {
                let ex_ty = if eh.class_token != 0 {
                    resolve_token_label(cli, eh.class_token)
                } else {
                    "Exception".into()
                };
                format!("catch ({ex_ty} ex) {{")
            }
        };
        handler_starts.insert(eh.handler_offset, h_hdr);
        handler_ends.insert(eh.handler_offset + eh.handler_length);
    }

    let mut stack: Vec<String> = Vec::new();
    let mut in_try = false;
    let mut in_handler = false;
    let mut lock_depth = 0usize;

    for blk in &cfg.blocks {
        if in_try && try_ends.contains(&blk.start_offset) {
            lines.push("    }".into());
            in_try = false;
        }
        if in_handler && handler_ends.contains(&blk.start_offset) {
            lines.push("    }".into());
            in_handler = false;
        }
        if try_starts.contains_key(&blk.start_offset) && !in_try {
            lines.push("    try {".into());
            in_try = true;
        }
        if let Some(hh) = handler_starts.get(&blk.start_offset) {
            if in_try {
                lines.push("    }".into());
                in_try = false;
            }
            if in_handler {
                lines.push("    }".into());
            }
            lines.push(format!("    {hh}"));
            in_handler = true;
        }

        let pad = "    ".repeat(1 + usize::from(in_try || in_handler) + lock_depth);
        for ci in &blk.insns {
            emit_cil_insn(
                cli,
                td,
                ci,
                &arg_names,
                &local_names,
                &mut stack,
                &mut lock_depth,
                &pad,
                &mut lines,
            );
        }
    }
    while lock_depth > 0 {
        lock_depth -= 1;
        lines.push("    }".into());
    }
    if in_try || in_handler {
        lines.push("    }".into());
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn emit_cil_insn(
    cli: &CliAssemblyInfo,
    _td: &DotNetTypeDef,
    ci: &CilInsn,
    arg_names: &[String],
    local_names: &BTreeMap<u16, String>,
    stack: &mut Vec<String>,
    lock_depth: &mut usize,
    pad: &str,
    lines: &mut Vec<String>,
) {
    let pop1 = |st: &mut Vec<String>| st.pop().unwrap_or_else(|| "/*pop*/0".into());
    let loc_name = |idx: u16| {
        local_names
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("v{idx}"))
    };
    let arg_name = |idx: u16| {
        arg_names
            .get(usize::from(idx))
            .cloned()
            .unwrap_or_else(|| format!("arg{idx}"))
    };

    match ci.opcode {
        0x00 | 0x01 | 0xFE12..=0xFE14 | 0xFE16 | 0xFE1E => {}
        0x02..=0x05 | 0x0E | 0xFE09 => stack.push(arg_name(var_index(ci))),
        0x06..=0x09 | 0x11 | 0xFE0C => stack.push(loc_name(var_index(ci))),
        0x0F | 0x12 | 0xFE0A | 0xFE0D => {
            let name = if matches!(ci.opcode, 0x0F | 0xFE0A) {
                arg_name(var_index(ci))
            } else {
                loc_name(var_index(ci))
            };
            stack.push(format!("ref {name}"));
        }
        0x0A..=0x0D | 0x13 | 0xFE0E => {
            let val = pop1(stack);
            let ln = loc_name(var_index(ci));
            lines.push(format!("{pad}{ln} = {val};"));
        }
        0x10 | 0xFE0B => {
            let val = pop1(stack);
            let an = arg_name(var_index(ci));
            lines.push(format!("{pad}{an} = {val};"));
        }
        0x14 => stack.push("null".into()),
        0x15..=0x21 => {
            let v = match ci.opcode {
                0x15 => -1,
                0x16..=0x1E => i64::from(ci.opcode) - 0x16,
                _ => match ci.operand {
                    CilOperand::Int(n) => n,
                    _ => 0,
                },
            };
            stack.push(v.to_string());
        }
        0x22 | 0x23 => {
            if let CilOperand::Float(ref f) = ci.operand {
                stack.push(f.clone());
            } else {
                stack.push("0.0".into());
            }
        }
        0x25 => {
            let top = stack.last().cloned().unwrap_or_else(|| "null".into());
            stack.push(top);
        }
        0x26 => {
            let _ = pop1(stack);
        }
        0x72 => {
            let tok = match ci.operand {
                CilOperand::UserString(t) => t,
                _ => 0,
            };
            let s = cli
                .user_strings
                .get(&tok)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "\"\"".into());
            stack.push(s);
        }
        0x58..=0x64 | 0xFE01..=0xFE05 => {
            let rhs = pop1(stack);
            let lhs = pop1(stack);
            let sym = match ci.opcode {
                0x58 => "+",
                0x59 => "-",
                0x5A => "*",
                0x5B | 0x5C => "/",
                0x5D | 0x5E => "%",
                0x5F => "&",
                0x60 => "|",
                0x61 => "^",
                0x62 => "<<",
                0x63 | 0x64 => ">>",
                0xFE01 => "==",
                0xFE02 | 0xFE03 => ">",
                0xFE04 | 0xFE05 => "<",
                _ => "+",
            };
            stack.push(format!("({lhs} {sym} {rhs})"));
        }
        0x65 => {
            let v = pop1(stack);
            stack.push(format!("-({v})"));
        }
        0x66 => {
            let v = pop1(stack);
            stack.push(format!("~({v})"));
        }
        0x7B => {
            let obj = pop1(stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(cli, tok);
            let fname = lbl.rsplit("::").next().unwrap_or(&lbl);
            stack.push(format!("{obj}.{fname}"));
        }
        0x7D => {
            let val = pop1(stack);
            let obj = pop1(stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(cli, tok);
            let fname = lbl.rsplit("::").next().unwrap_or(&lbl);
            lines.push(format!("{pad}{obj}.{fname} = {val};"));
        }
        0x7E => {
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(cli, tok).replace("::", ".");
            stack.push(lbl);
        }
        0x80 => {
            let val = pop1(stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(cli, tok).replace("::", ".");
            lines.push(format!("{pad}{lbl} = {val};"));
        }
        0x8D => {
            let len = pop1(stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let ty = resolve_token_label(cli, tok);
            stack.push(format!("new {ty}[{len}]"));
        }
        0x8E => {
            let arr = pop1(stack);
            stack.push(format!("{arr}.Length"));
        }
        0x90..=0x9A | 0xA3 => {
            let idx = pop1(stack);
            let arr = pop1(stack);
            stack.push(format!("{arr}[{idx}]"));
        }
        0x9B..=0xA2 | 0xA4 => {
            let val = pop1(stack);
            let idx = pop1(stack);
            let arr = pop1(stack);
            lines.push(format!("{pad}{arr}[{idx}] = {val};"));
        }
        0x73 => {
            // newobj
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let (argc, _) = call_arity(cli, tok, true);
            let mut args = Vec::with_capacity(argc);
            for _ in 0..argc {
                args.push(pop1(stack));
            }
            args.reverse();
            let full = resolve_token_label(cli, tok);
            let owner = full.split("::").next().unwrap_or(&full);
            // Detect display-class lambda delegate creation `new Func<...>(target, ldftn)`.
            if (owner.contains("Func") || owner.contains("Action") || owner.contains("Predicate"))
                && args.len() == 2
                && let Some(target_method) = args[1].strip_prefix("&")
            {
                let inlined = inline_lambda_body(cli, target_method);
                stack.push(inlined);
            } else {
                stack.push(format!("new {owner}({})", args.join(", ")));
            }
        }
        0xFE06 | 0xFE07 => {
            // ldftn / ldvirtftn
            if ci.opcode == 0xFE07 {
                let _ = pop1(stack);
            }
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            stack.push(format!("&{}", resolve_token_label(cli, tok)));
        }
        0x28 | 0x6F => {
            // call / callvirt
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let (n_args, has_ret) = call_arity(cli, tok, false);
            let mut args = Vec::with_capacity(n_args);
            for _ in 0..n_args {
                args.push(pop1(stack));
            }
            args.reverse();
            let full = resolve_token_label(cli, tok);
            let (owner, mname) = full.split_once("::").unwrap_or(("Module", &full));

            // Recognize Monitor.Enter / Monitor.Exit -> lock (...)
            if owner.ends_with("Monitor") && mname == "Enter" && !args.is_empty() {
                *lock_depth += 1;
                lines.push(format!("{pad}lock ({}) {{", args[0]));
                return;
            }
            if owner.ends_with("Monitor") && mname == "Exit" {
                if *lock_depth > 0 {
                    *lock_depth -= 1;
                    lines.push("    }".into());
                }
                return;
            }
            // Recognize IDisposable.Dispose -> using cleanup note
            if mname == "Dispose" && args.len() == 1 {
                lines.push(format!("{pad}/* using dispose */ {}.Dispose();", args[0]));
                return;
            }
            // Recognize String.Concat
            if owner.ends_with("String") && mname == "Concat" {
                stack.push(args.join(" + "));
                return;
            }
            // Recognize LINQ Enumerable.* fluent chains
            if owner.contains("Enumerable") && !args.is_empty() {
                let recv = args.remove(0);
                let expr = format!("{recv}.{mname}({})", args.join(", "));
                if has_ret {
                    stack.push(expr);
                } else {
                    lines.push(format!("{pad}{expr};"));
                }
                return;
            }

            // Recognize Property getters/setters & Event add/remove
            let call_expr = if let Some(prop) = mname.strip_prefix("get_")
                && args.len() == 1
            {
                format!("{}.{prop}", args[0])
            } else if let Some(prop) = mname.strip_prefix("set_")
                && args.len() == 2
            {
                lines.push(format!("{pad}{}.{prop} = {};", args[0], args[1]));
                return;
            } else if let Some(evt) = mname.strip_prefix("add_")
                && args.len() == 2
            {
                lines.push(format!("{pad}{}.{evt} += {};", args[0], args[1]));
                return;
            } else if let Some(evt) = mname.strip_prefix("remove_")
                && args.len() == 2
            {
                lines.push(format!("{pad}{}.{evt} -= {};", args[0], args[1]));
                return;
            } else if has_this_call(cli, tok) && !args.is_empty() {
                let recv = args.remove(0);
                format!("{recv}.{mname}({})", args.join(", "))
            } else {
                format!("{owner}.{mname}({})", args.join(", "))
            };

            if has_ret {
                stack.push(call_expr);
            } else {
                lines.push(format!("{pad}{call_expr};"));
            }
        }
        0x2A => {
            if let Some(val) = stack.pop() {
                lines.push(format!("{pad}return {val};"));
            } else {
                lines.push(format!("{pad}return;"));
            }
        }
        0x7A => {
            let ex = pop1(stack);
            lines.push(format!("{pad}throw {ex};"));
        }
        0x2C | 0x39 => {
            let v = pop1(stack);
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}if (!({v})) goto IL_{tgt:04X};"));
        }
        0x2D | 0x3A => {
            let v = pop1(stack);
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}if ({v}) goto IL_{tgt:04X};"));
        }
        0x2E..=0x37 | 0x3B..=0x44 => {
            let rhs = pop1(stack);
            let lhs = pop1(stack);
            let cmp = match ci.opcode {
                0x2E | 0x3B => "==",
                0x2F | 0x3C | 0x34 | 0x41 => ">=",
                0x30 | 0x3D | 0x35 | 0x42 => ">",
                0x31 | 0x3E | 0x36 | 0x43 => "<=",
                0x32 | 0x3F | 0x37 | 0x44 => "<",
                0x33 | 0x40 => "!=",
                _ => "==",
            };
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}if ({lhs} {cmp} {rhs}) goto IL_{tgt:04X};"));
        }
        0x2B | 0x38 => {
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}goto IL_{tgt:04X};"));
        }
        0x45 => {
            let sel = pop1(stack);
            lines.push(format!(
                "{pad}switch ({sel}) {{ /* {} targets */ }}",
                ci.targets.len()
            ));
        }
        0xDD | 0xDE => {
            stack.clear();
        }
        0xDC => {}
        _ => {}
    }
}

fn inline_lambda_body(cli: &CliAssemblyInfo, target_label: &str) -> String {
    let Some((owner, mname)) = target_label.split_once("::") else {
        return target_label.to_owned();
    };
    let strip_generics = |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        let mut depth = 0usize;
        for ch in s.chars() {
            match ch {
                '<' => depth += 1,
                '>' => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(ch),
                _ => {}
            }
        }
        out
    };
    let clean_owner = if let Some((outer, inner)) = owner.split_once('+') {
        format!("{}+{}", strip_generics(outer), inner)
    } else {
        strip_generics(owner)
    };
    let clean_outer_prefix = clean_owner.split('+').next().unwrap_or("");
    let inner_suffix = clean_owner.split('+').nth(1);
    let Some(td) = cli.types.iter().find(|t| {
        t.full_name == owner
            || t.full_name == clean_owner
            || (inner_suffix.is_some()
                && t.full_name.split('`').next() == Some(clean_outer_prefix)
                && t.full_name
                    .split('+')
                    .nth(1)
                    .is_some_and(|i| Some(i) == inner_suffix))
    }) else {
        return format!("(/* lambda */ {mname})");
    };
    let Some(m) = td.methods.iter().find(|m| m.name == mname) else {
        return format!("(/* lambda */ {mname})");
    };
    let Some(body) = &m.body else {
        return format!("(/* lambda */ {mname})");
    };
    let cfg = build_cil_cfg(cli, &body.code, &[]);
    let lines = recover_standard_body(cli, td, m, &cfg);
    let ret_expr = lines
        .iter()
        .find_map(|l| {
            l.trim()
                .strip_prefix("return ")
                .and_then(|r| r.strip_suffix(';'))
        })
        .unwrap_or("...");
    let pnames: Vec<String> = m
        .signature
        .params
        .iter()
        .enumerate()
        .map(|(i, _)| {
            m.params
                .iter()
                .find(|p| usize::from(p.sequence) == i + 1)
                .map(|p| p.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("x{i}"))
        })
        .collect();
    if pnames.len() == 1 {
        format!("{} => {ret_expr}", pnames[0])
    } else {
        format!("({}) => {ret_expr}", pnames.join(", "))
    }
}

fn recover_async_body(
    cli: &CliAssemblyInfo,
    sm_td: &DotNetTypeDef,
    move_next: &DotNetMethod,
    outer_method: &DotNetMethod,
    cfg: &CilCfg,
) -> Vec<String> {
    let mut lines = vec!["    // Recovered from IAsyncStateMachine.MoveNext".into()];
    let raw = recover_standard_body(cli, sm_td, move_next, cfg);
    let mut await_idx = 0usize;
    for l in &raw {
        let trimmed = l.trim();
        if trimmed.contains("GetAwaiter(") || trimmed.contains("AwaitUnsafeOnCompleted(") {
            continue;
        }
        if trimmed.contains("GetResult(") {
            await_idx += 1;
            lines.push(format!("    await /* awaited_op_{await_idx} */ {trimmed}"));
            continue;
        }
        if trimmed.contains("SetResult(") {
            if let Some(inner) = trimmed
                .split("SetResult(")
                .nth(1)
                .and_then(|s| s.strip_suffix(");"))
            {
                if !inner.is_empty() {
                    lines.push(format!("    return {inner};"));
                } else {
                    lines.push("    return;".into());
                }
            }
            continue;
        }
        if trimmed.contains("<>1__state")
            || trimmed.contains("<>t__builder")
            || trimmed.contains("SetStateMachine")
        {
            continue;
        }
        // Rewrite captured parameter field reads `this.<param>` -> `param`
        let mut rewritten = l.clone();
        for p in &outer_method.params {
            if !p.name.is_empty() {
                rewritten = rewritten.replace(&format!("this.{}", p.name), &p.name);
            }
        }
        lines.push(rewritten);
    }
    if lines.len() == 1 {
        lines.push("    await Task.Yield();".into());
    }
    lines
}

fn recover_iterator_body(
    cli: &CliAssemblyInfo,
    sm_td: &DotNetTypeDef,
    move_next: &DotNetMethod,
    outer_method: &DotNetMethod,
    cfg: &CilCfg,
) -> Vec<String> {
    let mut lines =
        vec!["    // Recovered from IEnumerator.MoveNext iterator state machine".into()];
    let raw = recover_standard_body(cli, sm_td, move_next, cfg);
    for l in &raw {
        let trimmed = l.trim();
        if let Some((_, rhs)) = trimmed.split_once("<>2__current = ") {
            let val = rhs.trim_end_matches(';');
            let mut clean = format!("    yield return {val};");
            for p in &outer_method.params {
                if !p.name.is_empty() {
                    clean = clean.replace(&format!("this.{}", p.name), &p.name);
                    clean = clean.replace(&format!("this.<>3__{}", p.name), &p.name);
                }
            }
            lines.push(clean);
        } else if trimmed == "return 0;" || trimmed == "return false;" {
            lines.push("    yield break;".into());
        } else if !trimmed.contains("<>1__state")
            && !trimmed.starts_with("if (")
            && !trimmed.starts_with("goto ")
            && !trimmed.starts_with("switch ")
            && !trimmed.contains("return 1;")
        {
            let mut clean = l.clone();
            for p in &outer_method.params {
                if !p.name.is_empty() {
                    clean = clean.replace(&format!("this.{}", p.name), &p.name);
                    clean = clean.replace(&format!("this.<>3__{}", p.name), &p.name);
                }
            }
            lines.push(clean);
        }
    }
    lines
}

fn var_index(ci: &CilInsn) -> u16 {
    match ci.opcode {
        0x02 | 0x06 | 0x0A => 0,
        0x03 | 0x07 | 0x0B => 1,
        0x04 | 0x08 | 0x0C => 2,
        0x05 | 0x09 | 0x0D => 3,
        _ => match ci.operand {
            CilOperand::Var(v) => v,
            _ => 0,
        },
    }
}

fn has_this_call(cli: &CliAssemblyInfo, mut tok: u32) -> bool {
    if (tok >> 24) == 0x2B
        && let Some((_, _, base_tok)) = cli.method_specs.get(&tok)
    {
        tok = *base_tok;
    }
    match tok >> 24 {
        0x06 => {
            for td in &cli.types {
                if let Some(m) = td.methods.iter().find(|m| m.token == tok) {
                    return m.signature.has_this;
                }
            }
            false
        }
        0x0A => cli
            .member_refs
            .get(&tok)
            .and_then(|(_, _, sig)| sig.as_ref())
            .is_some_and(|s| s.has_this),
        _ => false,
    }
}

fn call_arity(cli: &CliAssemblyInfo, mut tok: u32, is_newobj: bool) -> (usize, bool) {
    if (tok >> 24) == 0x2B
        && let Some((_, _, base_tok)) = cli.method_specs.get(&tok)
    {
        tok = *base_tok;
    }
    match tok >> 24 {
        0x06 => {
            for td in &cli.types {
                if let Some(m) = td.methods.iter().find(|m| m.token == tok) {
                    let extra = usize::from(m.signature.has_this && !is_newobj);
                    let has_ret = is_newobj
                        || m.signature
                            .return_type
                            .as_ref()
                            .is_some_and(|t| *t != crate::sig::CilType::Void);
                    return (m.signature.params.len() + extra, has_ret);
                }
            }
            (0, true)
        }
        0x0A => {
            if let Some((_, _, Some(sig))) = cli.member_refs.get(&tok) {
                let extra = usize::from(sig.has_this && !is_newobj);
                let has_ret = is_newobj
                    || sig
                        .return_type
                        .as_ref()
                        .is_some_and(|t| *t != crate::sig::CilType::Void);
                (sig.params.len() + extra, has_ret)
            } else {
                (0, true)
            }
        }
        _ => (0, false),
    }
}

/// Forward CIL evaluation-stack + local/field taint analysis (bridges to `[DllImport]` P/Invoke).
pub fn trace_cil_taint(
    cli: &CliAssemblyInfo,
    _td: &DotNetTypeDef,
    method: &DotNetMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
) -> CilTaintReport {
    let mut report = CilTaintReport::default();
    let Some(body) = &method.body else {
        return report;
    };
    let insns = disassemble_cil(cli, &body.code);
    let is_static = (method.flags & 0x0010) != 0;

    let mut tainted_args: BTreeSet<u16> = BTreeSet::new();
    let mut tainted_locs: BTreeSet<u16> = BTreeSet::new();
    let mut tainted_fields: BTreeSet<String> = BTreeSet::new();
    if let Some(pidx) = seed_param_idx {
        tainted_args.insert((pidx + usize::from(!is_static)) as u16);
    } else if seed_substring.is_none() {
        for idx in 0..method.signature.params.len() {
            tainted_args.insert((idx + usize::from(!is_static)) as u16);
        }
    }

    for _pass in 0..4 {
        let mut stack: Vec<bool> = Vec::new();
        let before = (tainted_locs.len(), tainted_fields.len());
        for ci in &insns {
            match ci.opcode {
                0x02..=0x05 | 0x0E | 0xFE09 => {
                    stack.push(tainted_args.contains(&var_index(ci)));
                }
                0x06..=0x09 | 0x11 | 0xFE0C => {
                    stack.push(tainted_locs.contains(&var_index(ci)));
                }
                0x0A..=0x0D | 0x13 | 0xFE0E => {
                    let t = stack.pop().unwrap_or(false);
                    if t {
                        tainted_locs.insert(var_index(ci));
                    }
                }
                0x14..=0x23 => stack.push(false),
                0x72 => {
                    let t = if let (Some(needle), CilOperand::UserString(tok)) =
                        (seed_substring, &ci.operand)
                    {
                        cli.user_strings
                            .get(tok)
                            .is_some_and(|s| s.contains(needle))
                    } else {
                        false
                    };
                    stack.push(t);
                }
                0x25 => stack.push(stack.last().copied().unwrap_or(false)),
                0x26 => {
                    let _ = stack.pop();
                }
                0x58..=0x64 | 0xFE01..=0xFE05 => {
                    let b = stack.pop().unwrap_or(false);
                    let a = stack.pop().unwrap_or(false);
                    stack.push(a || b);
                }
                0x7B | 0x7E => {
                    let obj_t = if ci.opcode == 0x7B {
                        stack.pop().unwrap_or(false)
                    } else {
                        false
                    };
                    let tok = match ci.operand {
                        CilOperand::Token(t) => t,
                        _ => 0,
                    };
                    let lbl = resolve_token_label(cli, tok);
                    stack.push(obj_t || tainted_fields.contains(&lbl));
                }
                0x7D | 0x80 => {
                    let val_t = stack.pop().unwrap_or(false);
                    if ci.opcode == 0x7D {
                        let _ = stack.pop();
                    }
                    let tok = match ci.operand {
                        CilOperand::Token(t) => t,
                        _ => 0,
                    };
                    if val_t {
                        tainted_fields.insert(resolve_token_label(cli, tok));
                    }
                }
                0x28 | 0x6F | 0x73 => {
                    let tok = match ci.operand {
                        CilOperand::Token(t) => t,
                        _ => 0,
                    };
                    let is_new = ci.opcode == 0x73;
                    let (n_args, has_ret) = call_arity(cli, tok, is_new);
                    let mut arg_taints = Vec::with_capacity(n_args);
                    for _ in 0..n_args {
                        arg_taints.push(stack.pop().unwrap_or(false));
                    }
                    arg_taints.reverse();
                    let full = resolve_token_label(cli, tok);
                    let (owner, mname) = full.split_once("::").unwrap_or(("Module", &full));
                    let seeded_here =
                        seed_substring.is_some_and(|n| mname.contains(n) || owner.contains(n));
                    let has_this = has_this_call(cli, tok) && !is_new;
                    let param_offset = usize::from(has_this);
                    let tainted_indices: Vec<usize> = arg_taints
                        .iter()
                        .enumerate()
                        .filter(|&(i, &t)| t && i >= param_offset)
                        .map(|(i, _)| i - param_offset)
                        .collect();
                    let any_tainted = arg_taints.iter().any(|&t| t);
                    if any_tainted {
                        let pinv = cli.types.iter().find_map(|t| {
                            t.methods
                                .iter()
                                .find(|m| m.token == tok)
                                .and_then(|m| m.pinvoke.clone())
                        });
                        let hit = CilTaintCallHit {
                            il_offset: ci.offset,
                            target_type: owner.to_owned(),
                            target_method: mname.to_owned(),
                            is_pinvoke: pinv.is_some(),
                            pinvoke_module: pinv.as_ref().map(|p| p.module_name.clone()),
                            pinvoke_entry: pinv.as_ref().map(|p| p.entry_point.clone()),
                            tainted_arg_indices: tainted_indices,
                        };
                        if !report.call_hits.contains(&hit) {
                            report.call_hits.push(hit);
                        }
                    }
                    if has_ret {
                        stack.push(any_tainted || seeded_here);
                    }
                }
                0x2A if stack.pop().unwrap_or(false) => {
                    report.returns_tainted = true;
                }
                _ => {}
            }
        }
        if (tainted_locs.len(), tainted_fields.len()) == before {
            break;
        }
    }

    report.tainted_locals = tainted_locs.into_iter().map(|i| format!("v{i}")).collect();
    report.tainted_fields = tainted_fields.into_iter().collect();
    report
}

pub fn format_method_summary_line(td: &DotNetTypeDef, m: &DotNetMethod) -> String {
    let mut out = String::new();
    let _ = write!(out, "{}.{}", td.full_name, m.name);
    out
}
