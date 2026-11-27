//! CIL stack-to-SSA lifter, ZIR bridge, dominator/post-dominator C# decompiler
//! (`async`/`await`, `yield`, `using`, `foreach`, `lock`, `switch`, LINQ, lambdas, EH),
//! constant/branch deobfuscation, and inter-procedural P/Invoke taint tracker.

use crate::cil::{
    CilCfg, CilInsn, CilOperand, build_cil_cfg, disassemble_cil, resolve_token_label,
};
use crate::pe_cli::{CliAssemblyInfo, DotNetMethod, DotNetTypeDef, EhClause};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zeus_core::arch::Architecture;
use zeus_ir::structured::{CfgNode, CfgTermKind, Region, structure_cfg};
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
    #[serde(default)]
    pub struct_loops: usize,
    #[serde(default)]
    pub folded_constants: usize,
    #[serde(default)]
    pub structured_ast: bool,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_chain: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CilTaintReport {
    pub tainted_locals: Vec<String>,
    pub tainted_fields: Vec<String>,
    pub returns_tainted: bool,
    pub call_hits: Vec<CilTaintCallHit>,
}

#[derive(Clone, Debug)]
struct StackVal {
    expr: String,
    const_val: Option<i64>,
}

impl StackVal {
    fn expr_only(expr: impl Into<String>) -> Self {
        Self {
            expr: expr.into(),
            const_val: None,
        }
    }

    fn constant(v: i64) -> Self {
        Self {
            expr: format_const_cs(v),
            const_val: Some(v),
        }
    }
}

fn format_const_cs(v: i64) -> String {
    if !(-0xFFFF..=0xFFFF).contains(&v) {
        format!("0x{v:X}")
    } else {
        v.to_string()
    }
}

pub fn decompile_method(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
) -> CilDecompileResult {
    let is_async = method.state_machine_kind.as_deref() == Some("async");
    let is_iterator = method.state_machine_kind.as_deref() == Some("iterator");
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
            struct_loops: 0,
            folded_constants: 0,
            structured_ast: false,
            lines,
            text,
            zir: empty_zir(&method.name),
        };
    }

    if (is_async || is_iterator)
        && let Some(sm_name) = &method.state_machine_type
        && let Some((sm_td, move_next)) = find_state_machine_movenext(cli, sm_name)
        && let Some(sm_body) = &move_next.body
    {
        let cfg = build_cil_cfg(cli, &sm_body.code, &sm_body.eh_clauses);
        let (zir, ssa_phi_count) = lift_cil_to_zir_ssa(cli, move_next, &cfg);
        let zir_count = zir.instruction_count();
        let (lines, struct_loops, folded_constants) = if is_async {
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
            struct_loops,
            folded_constants,
            structured_ast: true,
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
            is_pinvoke: false,
            ssa_phi_count: 0,
            zir_instruction_count: 0,
            block_count: 0,
            struct_loops: 0,
            folded_constants: 0,
            structured_ast: false,
            lines,
            text,
            zir: empty_zir(&method.name),
        };
    };

    let cfg = build_cil_cfg(cli, &body.code, &body.eh_clauses);
    let (zir, ssa_phi_count) = lift_cil_to_zir_ssa(cli, method, &cfg);
    let zir_count = zir.instruction_count();
    let (lines, struct_loops, folded_constants) = recover_structured_body(cli, td, method, &cfg);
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
        is_pinvoke: false,
        ssa_phi_count,
        zir_instruction_count: zir_count,
        block_count: cfg.blocks.len(),
        struct_loops,
        folded_constants,
        structured_ast: true,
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
                        0xFE02..=0xFE05 => Op::SLt,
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

fn eval_cil_binop(op: u16, a: i64, b: i64) -> Option<i64> {
    match op {
        0x58 => Some(a.wrapping_add(b)),
        0x59 => Some(a.wrapping_sub(b)),
        0x5A => Some(a.wrapping_mul(b)),
        0x5B | 0x5C => (b != 0).then(|| a.wrapping_div(b)),
        0x5D | 0x5E => (b != 0).then(|| a.wrapping_rem(b)),
        0x5F => Some(a & b),
        0x60 => Some(a | b),
        0x61 => Some(a ^ b),
        0x62 => Some(a.wrapping_shl((b & 0x3F) as u32)),
        0x63 => Some(a.wrapping_shr((b & 0x3F) as u32)),
        0x64 => Some(((a as u64).wrapping_shr((b & 0x3F) as u32)) as i64),
        0xFE01 => Some(i64::from(a == b)),
        0xFE02 | 0xFE03 => Some(i64::from(a > b)),
        0xFE04 | 0xFE05 => Some(i64::from(a < b)),
        _ => None,
    }
}

fn eval_cil_cond_branch(op: u16, a: i64, b: i64) -> Option<bool> {
    match op {
        0x2C | 0x39 => Some(a == 0),
        0x2D | 0x3A => Some(a != 0),
        0x2E | 0x3B => Some(a == b),
        0x2F | 0x3C | 0x34 | 0x41 => Some(a >= b),
        0x30 | 0x3D | 0x35 | 0x42 => Some(a > b),
        0x31 | 0x3E | 0x36 | 0x43 => Some(a <= b),
        0x32 | 0x3F | 0x37 | 0x44 => Some(a < b),
        0x33 | 0x40 => Some(a != b),
        _ => None,
    }
}

fn cil_const_value(ci: &CilInsn) -> Option<i64> {
    match ci.opcode {
        0x15 => Some(-1),
        0x16..=0x1E => Some(i64::from(ci.opcode) - 0x16),
        0x1F..=0x21 => match ci.operand {
            CilOperand::Int(v) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

fn build_cil_cfg_nodes_and_prune(cfg: &CilCfg) -> (Vec<CfgNode>, usize) {
    let off_to_blk: BTreeMap<u32, usize> =
        cfg.blocks.iter().map(|b| (b.start_offset, b.id)).collect();
    let mut folded = 0usize;

    let mut loc_consts: BTreeMap<u16, i64> = BTreeMap::new();
    let mut nodes: Vec<CfgNode> = cfg
        .blocks
        .iter()
        .map(|blk| {
            loc_consts.clear();
            let mut st: Vec<Option<i64>> = Vec::new();
            for ci in &blk.insns {
                match ci.opcode {
                    0x15..=0x21 => st.push(cil_const_value(ci)),
                    0x06..=0x09 | 0x11 | 0xFE0C => {
                        st.push(loc_consts.get(&var_index(ci)).copied());
                    }
                    0x0A..=0x0D | 0x13 | 0xFE0E => {
                        let top = st.pop().flatten();
                        if let Some(v) = top {
                            loc_consts.insert(var_index(ci), v);
                        } else {
                            loc_consts.remove(&var_index(ci));
                        }
                    }
                    0x58..=0x64 | 0xFE01..=0xFE05 => {
                        let b = st.pop().flatten();
                        let a = st.pop().flatten();
                        if let (Some(av), Some(bv)) = (a, b)
                            && let Some(r) = eval_cil_binop(ci.opcode, av, bv)
                        {
                            folded += 1;
                            st.push(Some(r));
                        } else {
                            st.push(None);
                        }
                    }
                    0x65 | 0x66 => {
                        let a = st.pop().flatten();
                        if let Some(av) = a {
                            folded += 1;
                            st.push(Some(if ci.opcode == 0x65 {
                                av.wrapping_neg()
                            } else {
                                !av
                            }));
                        } else {
                            st.push(None);
                        }
                    }
                    0x25 => st.push(st.last().copied().flatten()),
                    0x26 => {
                        let _ = st.pop();
                    }
                    _ => {}
                }
            }

            let fallthrough = (blk.id + 1 < cfg.blocks.len()).then_some(blk.id + 1);
            let Some(last) = blk.insns.last() else {
                return CfgNode {
                    id: blk.id,
                    succs: blk.successors.clone(),
                    preds: Vec::new(),
                    kind: CfgTermKind::Fallthrough,
                };
            };

            if last.is_return {
                return CfgNode {
                    id: blk.id,
                    succs: Vec::new(),
                    preds: Vec::new(),
                    kind: CfgTermKind::Return,
                };
            }
            if last.is_throw {
                return CfgNode {
                    id: blk.id,
                    succs: Vec::new(),
                    preds: Vec::new(),
                    kind: CfgTermKind::Throw,
                };
            }
            if matches!(last.opcode, 0xDD | 0xDE) {
                if let Some(t) = last
                    .targets
                    .first()
                    .and_then(|o| off_to_blk.get(o).copied())
                {
                    return CfgNode {
                        id: blk.id,
                        succs: vec![t],
                        preds: Vec::new(),
                        kind: CfgTermKind::UncondJump(t),
                    };
                }
                return CfgNode {
                    id: blk.id,
                    succs: Vec::new(),
                    preds: Vec::new(),
                    kind: CfgTermKind::Fallthrough,
                };
            }
            if last.opcode == 0x45 {
                let mut grouped: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
                let mut order = Vec::new();
                for (case_idx, tgt_off) in last.targets.iter().enumerate() {
                    if let Some(&tb) = off_to_blk.get(tgt_off) {
                        if !grouped.contains_key(&tb) {
                            order.push(tb);
                        }
                        grouped.entry(tb).or_default().push(case_idx as i64);
                    }
                }
                let cases: Vec<(Vec<i64>, usize)> = order
                    .iter()
                    .map(|tb| (grouped.remove(tb).unwrap_or_default(), *tb))
                    .collect();
                let mut succs = order;
                if let Some(ft) = fallthrough
                    && !succs.contains(&ft)
                {
                    succs.push(ft);
                }
                return CfgNode {
                    id: blk.id,
                    succs,
                    preds: Vec::new(),
                    kind: CfgTermKind::Switch {
                        cases,
                        default: fallthrough,
                    },
                };
            }
            if last.is_branch {
                let tgt = last
                    .targets
                    .first()
                    .and_then(|o| off_to_blk.get(o).copied());
                if last.is_unconditional {
                    if let Some(t) = tgt {
                        return CfgNode {
                            id: blk.id,
                            succs: vec![t],
                            preds: Vec::new(),
                            kind: CfgTermKind::UncondJump(t),
                        };
                    }
                } else if let Some(t) = tgt {
                    let ft = fallthrough.unwrap_or(t);
                    // Opaque predicate pruning when stack operands right before branch are constant.
                    let known = if matches!(last.opcode, 0x2C | 0x2D | 0x39 | 0x3A) {
                        st.pop()
                            .flatten()
                            .and_then(|a| eval_cil_cond_branch(last.opcode, a, 0))
                    } else {
                        let b = st.pop().flatten();
                        let a = st.pop().flatten();
                        a.zip(b)
                            .and_then(|(av, bv)| eval_cil_cond_branch(last.opcode, av, bv))
                    };
                    if let Some(taken) = known {
                        folded += 1;
                        let live = if taken { t } else { ft };
                        return CfgNode {
                            id: blk.id,
                            succs: vec![live],
                            preds: Vec::new(),
                            kind: CfgTermKind::UncondJump(live),
                        };
                    }
                    let mut succs = vec![t];
                    if ft != t {
                        succs.push(ft);
                    }
                    return CfgNode {
                        id: blk.id,
                        succs,
                        preds: Vec::new(),
                        kind: CfgTermKind::CondBranch {
                            true_target: t,
                            false_target: ft,
                        },
                    };
                }
            }
            CfgNode {
                id: blk.id,
                succs: fallthrough.into_iter().collect(),
                preds: Vec::new(),
                kind: CfgTermKind::Fallthrough,
            }
        })
        .collect();

    for u in 0..nodes.len() {
        let succs = nodes[u].succs.clone();
        for v in succs {
            if v < nodes.len() && !nodes[v].preds.contains(&u) {
                nodes[v].preds.push(u);
            }
        }
    }
    (nodes, folded)
}

struct CilEmitCtx<'a> {
    cli: &'a CliAssemblyInfo,
    td: &'a DotNetTypeDef,
    cfg: &'a CilCfg,
    cfg_nodes: &'a [CfgNode],
    arg_names: Vec<String>,
    local_names: BTreeMap<u16, String>,
    stack: Vec<StackVal>,
    const_locs: BTreeMap<u16, i64>,
    lock_depth: usize,
    folded_constants: usize,
}

struct CilEhState {
    eh_clauses: Vec<EhClause>,
    off_to_blk: BTreeMap<u32, usize>,
    active_try_offsets: Vec<(u32, u32)>,
    handled_tries: BTreeSet<u32>,
    emitted_handlers: BTreeSet<u32>,
}

fn recover_structured_body(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
    cfg: &CilCfg,
) -> (Vec<String>, usize, usize) {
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

    if cfg.blocks.is_empty() {
        return (lines, 0, 0);
    }

    let (cfg_nodes, pruned_folds) = build_cil_cfg_nodes_and_prune(cfg);
    let structured = structure_cfg(&cfg_nodes, 0);
    let off_to_blk: BTreeMap<u32, usize> =
        cfg.blocks.iter().map(|b| (b.start_offset, b.id)).collect();

    let mut ctx = CilEmitCtx {
        cli,
        td,
        cfg,
        cfg_nodes: &cfg_nodes,
        arg_names,
        local_names,
        stack: Vec::new(),
        const_locs: BTreeMap::new(),
        lock_depth: 0,
        folded_constants: pruned_folds,
    };
    let mut eh_state = CilEhState {
        eh_clauses: cfg.eh_clauses.clone(),
        off_to_blk,
        active_try_offsets: Vec::new(),
        handled_tries: BTreeSet::new(),
        emitted_handlers: BTreeSet::new(),
    };

    emit_cil_region(
        &mut ctx,
        &mut eh_state,
        &structured.region,
        1,
        &mut lines,
        false,
    );
    close_tries_outside(&mut ctx, &mut eh_state, u32::MAX, 1, &mut lines);

    while ctx.lock_depth > 0 {
        ctx.lock_depth -= 1;
        lines.push("    }".into());
    }

    lines = postprocess_cs_sugar(lines);
    (lines, structured.loop_count, ctx.folded_constants)
}

fn close_tries_outside(
    ctx: &mut CilEmitCtx<'_>,
    eh_state: &mut CilEhState,
    next_pc: u32,
    indent: usize,
    lines: &mut Vec<String>,
) {
    while let Some(&(t_start, t_end)) = eh_state.active_try_offsets.last() {
        if next_pc >= t_start && next_pc < t_end {
            break;
        }
        eh_state.active_try_offsets.pop();
        if !eh_state.handled_tries.insert(t_start) {
            continue;
        }
        let matching: Vec<EhClause> = eh_state
            .eh_clauses
            .iter()
            .filter(|e| e.try_offset == t_start)
            .cloned()
            .collect();
        let pad = "    ".repeat(indent + eh_state.active_try_offsets.len());

        // Collapse pure IDisposable try { ... } finally { ... Dispose(); } wrappers into `using` sugar when no catch exists.
        let is_pure_dispose_finally = matching.len() == 1
            && matching[0].kind_label() == "finally"
            && eh_state
                .off_to_blk
                .get(&matching[0].handler_offset)
                .and_then(|&hb| ctx.cfg.blocks.get(hb))
                .is_some_and(|blk| {
                    blk.insns.iter().any(|i| {
                        matches!(i.opcode, 0x28 | 0x6F)
                            && match i.operand {
                                CilOperand::Token(tok) => {
                                    resolve_token_label(ctx.cli, tok).ends_with("::Dispose")
                                }
                                _ => false,
                            }
                    })
                });
        if is_pure_dispose_finally {
            eh_state.emitted_handlers.insert(matching[0].handler_offset);
            lines.push(format!("{pad}}} /* using scope disposed */"));
            continue;
        }

        lines.push(format!("{pad}}}"));
        for clause in matching {
            if !eh_state.emitted_handlers.insert(clause.handler_offset) {
                continue;
            }
            let h_hdr = match clause.kind_label() {
                "finally" => "finally {".into(),
                "fault" => "fault {".into(),
                "filter" => "catch when (...) {".into(),
                _ => {
                    let ex_ty = if clause.class_token != 0 {
                        resolve_token_label(ctx.cli, clause.class_token)
                    } else {
                        "Exception".into()
                    };
                    format!("catch ({ex_ty} ex) {{")
                }
            };
            lines.push(format!("{pad}{h_hdr}"));
            if let Some(&hb) = eh_state.off_to_blk.get(&clause.handler_offset) {
                let sub = structure_cfg(ctx.cfg_nodes, hb);
                emit_cil_region(
                    ctx,
                    eh_state,
                    &sub.region,
                    indent + eh_state.active_try_offsets.len() + 1,
                    lines,
                    false,
                );
            }
            lines.push(format!("{pad}}}"));
        }
    }
}

fn emit_cil_region(
    ctx: &mut CilEmitCtx<'_>,
    eh_state: &mut CilEhState,
    region: &Region,
    indent: usize,
    lines: &mut Vec<String>,
    strip_tail_branch: bool,
) {
    match region {
        Region::Seq(items) => {
            let last_idx = items.len().saturating_sub(1);
            for (idx, item) in items.iter().enumerate() {
                emit_cil_region(
                    ctx,
                    eh_state,
                    item,
                    indent,
                    lines,
                    strip_tail_branch && idx == last_idx,
                );
            }
        }
        Region::Block(b_id) => {
            ctx.const_locs.clear();
            if let Some(blk) = ctx.cfg.blocks.get(*b_id).cloned() {
                let start_off = blk.start_offset;
                close_tries_outside(ctx, eh_state, start_off, indent, lines);

                if !eh_state.emitted_handlers.contains(&start_off) {
                    let mut starts_here: Vec<(u32, u32)> = eh_state
                        .eh_clauses
                        .iter()
                        .filter(|e| {
                            e.try_offset == start_off
                                && !eh_state
                                    .active_try_offsets
                                    .iter()
                                    .any(|(s, _)| *s == e.try_offset)
                                && !eh_state.handled_tries.contains(&e.try_offset)
                        })
                        .map(|e| (e.try_offset, e.try_offset + e.try_length))
                        .collect();
                    starts_here.sort_by_key(|(s, e)| (*s, std::cmp::Reverse(*e)));
                    starts_here.dedup();
                    for (ts, te) in starts_here {
                        let pad = "    ".repeat(indent + eh_state.active_try_offsets.len());
                        lines.push(format!("{pad}try {{"));
                        eh_state.active_try_offsets.push((ts, te));
                    }
                }

                let insns = &blk.insns;
                let structured_tail = !matches!(
                    ctx.cfg_nodes.get(*b_id).map(|n| &n.kind),
                    Some(CfgTermKind::Fallthrough | CfgTermKind::Return | CfgTermKind::Throw)
                        | None
                );
                let count = if (strip_tail_branch || structured_tail)
                    && insns.last().is_some_and(|i| {
                        i.is_branch || i.opcode == 0x45 || matches!(i.opcode, 0xDD | 0xDE)
                    }) {
                    insns.len().saturating_sub(1)
                } else {
                    insns.len()
                };
                let eff_pad =
                    "    ".repeat(indent + eh_state.active_try_offsets.len() + ctx.lock_depth);
                for ci in &insns[..count] {
                    emit_cil_insn(ctx, ci, &eff_pad, lines);
                }
            }
        }
        Region::IfElse {
            head,
            negate_cond,
            then_body,
            else_body,
        } => {
            emit_cil_region(ctx, eh_state, &Region::Block(*head), indent, lines, true);
            let cond = format_cil_branch_cond(ctx, *head, *negate_cond);
            let eff_indent = indent + eh_state.active_try_offsets.len() + ctx.lock_depth;
            let eff_pad = "    ".repeat(eff_indent);
            lines.push(format!("{eff_pad}if ({cond}) {{"));
            emit_cil_region(ctx, eh_state, then_body, indent + 1, lines, false);
            if let Some(eb) = else_body {
                lines.push(format!("{eff_pad}}} else {{"));
                emit_cil_region(ctx, eh_state, eb, indent + 1, lines, false);
            }
            lines.push(format!("{eff_pad}}}"));
        }
        Region::While {
            header,
            negate_cond,
            body,
        } => {
            let line_mark = lines.len();
            emit_cil_region(ctx, eh_state, &Region::Block(*header), indent, lines, true);
            let eff_indent = indent + eh_state.active_try_offsets.len() + ctx.lock_depth;
            let eff_pad = "    ".repeat(eff_indent);
            let is_cond = matches!(
                ctx.cfg_nodes.get(*header).map(|n| &n.kind),
                Some(CfgTermKind::CondBranch { .. })
            );
            if !is_cond {
                lines.push(format!("{eff_pad}while (true) {{"));
                emit_cil_region(ctx, eh_state, body, indent + 1, lines, false);
                lines.push(format!("{eff_pad}}}"));
            } else if lines.len() == line_mark {
                let cond = format_cil_branch_cond(ctx, *header, *negate_cond);
                lines.push(format!("{eff_pad}while ({cond}) {{"));
                emit_cil_region(ctx, eh_state, body, indent + 1, lines, false);
                lines.push(format!("{eff_pad}}}"));
            } else {
                // Header emitted statements before testing the condition; drain those into `while (true)`.
                let hdr_stmts: Vec<String> = lines.drain(line_mark..).collect();
                let cond = format_cil_branch_cond(ctx, *header, *negate_cond);
                lines.push(format!("{eff_pad}while (true) {{"));
                for s in hdr_stmts {
                    lines.push(format!("    {s}"));
                }
                lines.push(format!("{eff_pad}    if (!({cond})) break;"));
                emit_cil_region(ctx, eh_state, body, indent + 1, lines, false);
                lines.push(format!("{eff_pad}}}"));
            }
        }
        Region::DoWhile {
            body,
            latch,
            negate_cond,
        } => {
            let eff_indent = indent + eh_state.active_try_offsets.len() + ctx.lock_depth;
            let eff_pad = "    ".repeat(eff_indent);
            lines.push(format!("{eff_pad}do {{"));
            emit_cil_region(ctx, eh_state, body, indent + 1, lines, true);
            let cond = format_cil_branch_cond(ctx, *latch, *negate_cond);
            lines.push(format!("{eff_pad}}} while ({cond});"));
        }
        Region::Switch {
            head,
            cases,
            default,
        } => {
            emit_cil_region(ctx, eh_state, &Region::Block(*head), indent, lines, true);
            let sel = ctx
                .stack
                .pop()
                .map(|s| s.expr)
                .unwrap_or_else(|| "selector".into());
            let eff_indent = indent + eh_state.active_try_offsets.len() + ctx.lock_depth;
            let eff_pad = "    ".repeat(eff_indent);
            let case_pad = "    ".repeat(eff_indent + 1);
            lines.push(format!("{eff_pad}switch ({sel}) {{"));
            for (keys, body) in cases {
                for k in keys {
                    lines.push(format!("{case_pad}case {k}:"));
                }
                emit_cil_region(ctx, eh_state, body, indent + 2, lines, false);
                if !cil_region_terminates(body) {
                    lines.push(format!("{}break;", "    ".repeat(eff_indent + 2)));
                }
            }
            if let Some(def) = default {
                lines.push(format!("{case_pad}default:"));
                emit_cil_region(ctx, eh_state, def, indent + 2, lines, false);
                if !cil_region_terminates(def) {
                    lines.push(format!("{}break;", "    ".repeat(eff_indent + 2)));
                }
            }
            lines.push(format!("{eff_pad}}}"));
        }
        Region::Break => {
            let pad = "    ".repeat(indent + eh_state.active_try_offsets.len() + ctx.lock_depth);
            lines.push(format!("{pad}break;"));
        }
        Region::Continue => {
            let pad = "    ".repeat(indent + eh_state.active_try_offsets.len() + ctx.lock_depth);
            lines.push(format!("{pad}continue;"));
        }
        Region::Goto(b_id) => {
            let off = ctx
                .cfg
                .blocks
                .get(*b_id)
                .map(|b| b.start_offset)
                .unwrap_or(*b_id as u32);
            let pad = "    ".repeat(indent + eh_state.active_try_offsets.len() + ctx.lock_depth);
            lines.push(format!("{pad}goto IL_{off:04X};"));
        }
    }
}

fn cil_region_terminates(r: &Region) -> bool {
    match r {
        Region::Break | Region::Continue | Region::Goto(_) => true,
        Region::Seq(v) => v.last().is_some_and(cil_region_terminates),
        _ => false,
    }
}

fn format_cil_branch_cond(ctx: &mut CilEmitCtx<'_>, head: usize, negate: bool) -> String {
    let Some(last) = ctx.cfg.blocks.get(head).and_then(|b| b.insns.last()) else {
        return if negate {
            "false".into()
        } else {
            "true".into()
        };
    };
    let pop1 = |st: &mut Vec<StackVal>| st.pop().unwrap_or_else(|| StackVal::expr_only("0"));
    match last.opcode {
        0x2C | 0x39 => {
            let v = pop1(&mut ctx.stack).expr;
            if negate { v } else { format!("!({v})") }
        }
        0x2D | 0x3A => {
            let v = pop1(&mut ctx.stack).expr;
            if negate { format!("!({v})") } else { v }
        }
        0x2E..=0x37 | 0x3B..=0x44 => {
            let rhs = pop1(&mut ctx.stack).expr;
            let lhs = pop1(&mut ctx.stack).expr;
            let base = match last.opcode {
                0x2E | 0x3B => "==",
                0x2F | 0x3C | 0x34 | 0x41 => ">=",
                0x30 | 0x3D | 0x35 | 0x42 => ">",
                0x31 | 0x3E | 0x36 | 0x43 => "<=",
                0x32 | 0x3F | 0x37 | 0x44 => "<",
                0x33 | 0x40 => "!=",
                _ => "==",
            };
            let cmp = if !negate {
                base
            } else {
                match base {
                    "==" => "!=",
                    "!=" => "==",
                    ">=" => "<",
                    ">" => "<=",
                    "<=" => ">",
                    "<" => ">=",
                    _ => "!=",
                }
            };
            format!("{lhs} {cmp} {rhs}")
        }
        _ => {
            if negate {
                "false".into()
            } else {
                "true".into()
            }
        }
    }
}

fn postprocess_cs_sugar(lines: Vec<String>) -> Vec<String> {
    // Recognize canonical C# foreach pattern:
    //   vE = seq.GetEnumerator();
    //   try {
    //   while (vE.MoveNext()) {
    //       elem = vE.Current;
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        if i + 3 < lines.len()
            && let Some((lhs, rhs)) = lines[i].trim().split_once(" = ")
            && let Some(seq) = rhs.strip_suffix(".GetEnumerator();")
        {
            let enumerator = lhs.trim();
            let try_line = lines[i + 1].trim();
            let while_line = lines[i + 2].trim();
            if try_line == "try {" && while_line == format!("while ({enumerator}.MoveNext()) {{") {
                let mut indent = lines[i + 1].len() - lines[i + 1].trim_start().len();
                let pad = " ".repeat(indent);
                let mut elem_var = "item".to_owned();
                let mut body_skip = 0usize;
                if let Some((el_l, el_r)) = lines[i + 3].trim().split_once(" = ")
                    && el_r == format!("{enumerator}.Current;")
                {
                    elem_var = el_l.trim().to_owned();
                    body_skip = 1;
                }
                indent = indent.max(4);
                let _ = indent;
                out.push(format!("{pad}foreach (var {elem_var} in {seq}) {{"));
                i += 3 + body_skip;
                continue;
            }
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

fn emit_cil_insn(ctx: &mut CilEmitCtx<'_>, ci: &CilInsn, pad: &str, lines: &mut Vec<String>) {
    let pop1 = |st: &mut Vec<StackVal>| st.pop().unwrap_or_else(|| StackVal::expr_only("0"));
    let loc_name = |idx: u16| {
        ctx.local_names
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("v{idx}"))
    };
    let arg_name = |idx: u16| {
        ctx.arg_names
            .get(usize::from(idx))
            .cloned()
            .unwrap_or_else(|| format!("arg{idx}"))
    };
    let _ = ctx.td;

    match ci.opcode {
        0x00 | 0x01 | 0xFE12..=0xFE14 | 0xFE16 | 0xFE1E | 0x67..=0x6E | 0xFE18 => {}
        0x02..=0x05 | 0x0E | 0xFE09 => {
            ctx.stack.push(StackVal::expr_only(arg_name(var_index(ci))));
        }
        0x06..=0x09 | 0x11 | 0xFE0C => {
            let idx = var_index(ci);
            let name = loc_name(idx);
            let cv = ctx.const_locs.get(&idx).copied();
            ctx.stack.push(StackVal {
                expr: name,
                const_val: cv,
            });
        }
        0x0F | 0x12 | 0xFE0A | 0xFE0D => {
            let name = if matches!(ci.opcode, 0x0F | 0xFE0A) {
                arg_name(var_index(ci))
            } else {
                loc_name(var_index(ci))
            };
            ctx.stack.push(StackVal::expr_only(format!("ref {name}")));
        }
        0x0A..=0x0D | 0x13 | 0xFE0E => {
            let val = pop1(&mut ctx.stack);
            let idx = var_index(ci);
            if let Some(cv) = val.const_val {
                ctx.const_locs.insert(idx, cv);
            } else {
                ctx.const_locs.remove(&idx);
            }
            let ln = loc_name(idx);
            lines.push(format!("{pad}{ln} = {};", val.expr));
        }
        0x10 | 0xFE0B => {
            let val = pop1(&mut ctx.stack);
            let an = arg_name(var_index(ci));
            lines.push(format!("{pad}{an} = {};", val.expr));
        }
        0x14 => ctx.stack.push(StackVal::expr_only("null")),
        0x15..=0x21 => {
            let v = cil_const_value(ci).unwrap_or(0);
            ctx.stack.push(StackVal::constant(v));
        }
        0x22 | 0x23 => {
            if let CilOperand::Float(ref f) = ci.operand {
                ctx.stack.push(StackVal::expr_only(f.clone()));
            } else {
                ctx.stack.push(StackVal::expr_only("0.0"));
            }
        }
        0x25 => {
            let top = ctx
                .stack
                .last()
                .cloned()
                .unwrap_or_else(|| StackVal::expr_only("null"));
            ctx.stack.push(top);
        }
        0x26 => {
            let _ = pop1(&mut ctx.stack);
        }
        0x72 => {
            let tok = match ci.operand {
                CilOperand::UserString(t) => t,
                _ => 0,
            };
            let s = ctx
                .cli
                .user_strings
                .get(&tok)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "\"\"".into());
            ctx.stack.push(StackVal::expr_only(s));
        }
        0x58..=0x64 | 0xFE01..=0xFE05 => {
            let rhs = pop1(&mut ctx.stack);
            let lhs = pop1(&mut ctx.stack);
            if let (Some(av), Some(bv)) = (lhs.const_val, rhs.const_val)
                && let Some(folded) = eval_cil_binop(ci.opcode, av, bv)
            {
                ctx.folded_constants += 1;
                ctx.stack.push(StackVal::constant(folded));
                return;
            }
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
            ctx.stack.push(StackVal::expr_only(format!(
                "({} {sym} {})",
                lhs.expr, rhs.expr
            )));
        }
        0x65 => {
            let v = pop1(&mut ctx.stack);
            if let Some(cv) = v.const_val {
                ctx.folded_constants += 1;
                ctx.stack.push(StackVal::constant(cv.wrapping_neg()));
            } else {
                ctx.stack
                    .push(StackVal::expr_only(format!("-({})", v.expr)));
            }
        }
        0x66 => {
            let v = pop1(&mut ctx.stack);
            if let Some(cv) = v.const_val {
                ctx.folded_constants += 1;
                ctx.stack.push(StackVal::constant(!cv));
            } else {
                ctx.stack
                    .push(StackVal::expr_only(format!("~({})", v.expr)));
            }
        }
        0x74 | 0x75 => {
            let obj = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let ty = resolve_token_label(ctx.cli, tok);
            if ci.opcode == 0x74 {
                ctx.stack
                    .push(StackVal::expr_only(format!("(({ty}){})", obj.expr)));
            } else {
                ctx.stack
                    .push(StackVal::expr_only(format!("({} as {ty})", obj.expr)));
            }
        }
        0x7B => {
            let obj = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(ctx.cli, tok);
            let fname = lbl.rsplit("::").next().unwrap_or(&lbl);
            ctx.stack
                .push(StackVal::expr_only(format!("{}.{fname}", obj.expr)));
        }
        0x7D => {
            let val = pop1(&mut ctx.stack);
            let obj = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(ctx.cli, tok);
            let fname = lbl.rsplit("::").next().unwrap_or(&lbl);
            lines.push(format!("{pad}{}.{fname} = {};", obj.expr, val.expr));
        }
        0x7E => {
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(ctx.cli, tok).replace("::", ".");
            ctx.stack.push(StackVal::expr_only(lbl));
        }
        0x80 => {
            let val = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(ctx.cli, tok).replace("::", ".");
            lines.push(format!("{pad}{lbl} = {};", val.expr));
        }
        0x8D => {
            let len = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let ty = resolve_token_label(ctx.cli, tok);
            ctx.stack
                .push(StackVal::expr_only(format!("new {ty}[{}]", len.expr)));
        }
        0x8E => {
            let arr = pop1(&mut ctx.stack);
            ctx.stack
                .push(StackVal::expr_only(format!("{}.Length", arr.expr)));
        }
        0x90..=0x9A | 0xA3 => {
            let idx = pop1(&mut ctx.stack);
            let arr = pop1(&mut ctx.stack);
            ctx.stack
                .push(StackVal::expr_only(format!("{}[{}]", arr.expr, idx.expr)));
        }
        0x9B..=0xA2 | 0xA4 => {
            let val = pop1(&mut ctx.stack);
            let idx = pop1(&mut ctx.stack);
            let arr = pop1(&mut ctx.stack);
            lines.push(format!("{pad}{}[{}] = {};", arr.expr, idx.expr, val.expr));
        }
        0x73 => {
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let (argc, _) = call_arity(ctx.cli, tok, true);
            let mut args = Vec::with_capacity(argc);
            for _ in 0..argc {
                args.push(pop1(&mut ctx.stack).expr);
            }
            args.reverse();
            let full = resolve_token_label(ctx.cli, tok);
            let owner = full.split("::").next().unwrap_or(&full);
            if (owner.contains("Func") || owner.contains("Action") || owner.contains("Predicate"))
                && args.len() == 2
                && let Some(target_method) = args[1].strip_prefix("&")
            {
                let inlined = inline_lambda_body(ctx.cli, target_method);
                ctx.stack.push(StackVal::expr_only(inlined));
            } else {
                ctx.stack.push(StackVal::expr_only(format!(
                    "new {owner}({})",
                    args.join(", ")
                )));
            }
        }
        0xFE06 | 0xFE07 => {
            if ci.opcode == 0xFE07 {
                let _ = pop1(&mut ctx.stack);
            }
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            ctx.stack.push(StackVal::expr_only(format!(
                "&{}",
                resolve_token_label(ctx.cli, tok)
            )));
        }
        0x28 | 0x6F => {
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let (n_args, has_ret) = call_arity(ctx.cli, tok, false);
            let mut args = Vec::with_capacity(n_args);
            for _ in 0..n_args {
                args.push(pop1(&mut ctx.stack).expr);
            }
            args.reverse();
            let full = resolve_token_label(ctx.cli, tok);
            let (owner, mname) = full.split_once("::").unwrap_or(("Module", &full));

            if owner.ends_with("Monitor") && mname == "Enter" && !args.is_empty() {
                ctx.lock_depth += 1;
                lines.push(format!("{pad}lock ({}) {{", args[0]));
                return;
            }
            if owner.ends_with("Monitor") && mname == "Exit" {
                if ctx.lock_depth > 0 {
                    ctx.lock_depth -= 1;
                    lines.push(format!("{pad}}}"));
                }
                return;
            }
            if mname == "Dispose" && args.len() == 1 {
                lines.push(format!("{pad}/* using dispose */ {}.Dispose();", args[0]));
                return;
            }
            if owner.ends_with("String") && mname == "Concat" {
                ctx.stack.push(StackVal::expr_only(args.join(" + ")));
                return;
            }
            if owner.contains("Enumerable") && !args.is_empty() {
                let recv = args.remove(0);
                let expr = format!("{recv}.{mname}({})", args.join(", "));
                if has_ret {
                    ctx.stack.push(StackVal::expr_only(expr));
                } else {
                    lines.push(format!("{pad}{expr};"));
                }
                return;
            }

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
            } else if has_this_call(ctx.cli, tok) && !args.is_empty() {
                let recv = args.remove(0);
                format!("{recv}.{mname}({})", args.join(", "))
            } else {
                format!("{owner}.{mname}({})", args.join(", "))
            };

            if has_ret {
                ctx.stack.push(StackVal::expr_only(call_expr));
            } else {
                lines.push(format!("{pad}{call_expr};"));
            }
        }
        0x2A => {
            if let Some(val) = ctx.stack.pop() {
                lines.push(format!("{pad}return {};", val.expr));
            } else {
                lines.push(format!("{pad}return;"));
            }
        }
        0x7A => {
            let ex = pop1(&mut ctx.stack);
            lines.push(format!("{pad}throw {};", ex.expr));
        }
        0x2C | 0x39 => {
            let v = pop1(&mut ctx.stack).expr;
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}if (!({v})) goto IL_{tgt:04X};"));
        }
        0x2D | 0x3A => {
            let v = pop1(&mut ctx.stack).expr;
            let tgt = ci.targets.first().copied().unwrap_or(0);
            lines.push(format!("{pad}if ({v}) goto IL_{tgt:04X};"));
        }
        0x2E..=0x37 | 0x3B..=0x44 => {
            let rhs = pop1(&mut ctx.stack).expr;
            let lhs = pop1(&mut ctx.stack).expr;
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
            let sel = pop1(&mut ctx.stack).expr;
            lines.push(format!(
                "{pad}switch ({sel}) {{ /* {} targets */ }}",
                ci.targets.len()
            ));
        }
        0xDD | 0xDE => {
            ctx.stack.clear();
        }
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
    let (lines, _, _) = recover_structured_body(cli, td, m, &cfg);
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
) -> (Vec<String>, usize, usize) {
    let mut lines = vec!["    // Recovered from IAsyncStateMachine.MoveNext".into()];
    let (raw, loops, folds) = recover_structured_body(cli, sm_td, move_next, cfg);
    let mut await_idx = 0usize;
    for l in &raw {
        let trimmed = l.trim();
        if trimmed.contains("GetAwaiter(")
            || trimmed.contains("AwaitUnsafeOnCompleted(")
            || trimmed.contains("AwaitOnCompleted(")
            || trimmed.contains("<>t__builder")
            || trimmed.contains("<>1__state")
            || trimmed.contains("SetStateMachine")
        {
            continue;
        }
        if trimmed.contains("GetResult(") {
            await_idx += 1;
            let lead = &l[..l.len() - l.trim_start().len()];
            lines.push(format!(
                "{lead}await /* awaited_op_{await_idx} */ {trimmed}"
            ));
            continue;
        }
        if trimmed.contains("SetResult(") {
            if let Some(inner) = trimmed
                .split("SetResult(")
                .nth(1)
                .and_then(|s| s.strip_suffix(");"))
            {
                let lead = &l[..l.len() - l.trim_start().len()];
                if !inner.is_empty() {
                    lines.push(format!("{lead}return {inner};"));
                } else {
                    lines.push(format!("{lead}return;"));
                }
            }
            continue;
        }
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
    (lines, loops, folds)
}

fn recover_iterator_body(
    cli: &CliAssemblyInfo,
    sm_td: &DotNetTypeDef,
    move_next: &DotNetMethod,
    outer_method: &DotNetMethod,
    cfg: &CilCfg,
) -> (Vec<String>, usize, usize) {
    let mut lines =
        vec!["    // Recovered from IEnumerator.MoveNext iterator state machine".into()];
    let (raw, loops, folds) = recover_structured_body(cli, sm_td, move_next, cfg);
    for l in &raw {
        let trimmed = l.trim();
        let lead = &l[..l.len() - l.trim_start().len()];
        if let Some((_, rhs)) = trimmed.split_once("<>2__current = ") {
            let val = rhs.trim_end_matches(';');
            let mut clean = format!("{lead}yield return {val};");
            for p in &outer_method.params {
                if !p.name.is_empty() {
                    clean = clean.replace(&format!("this.{}", p.name), &p.name);
                    clean = clean.replace(&format!("this.<>3__{}", p.name), &p.name);
                }
            }
            lines.push(clean);
        } else if trimmed == "return 0;" || trimmed == "return false;" {
            lines.push(format!("{lead}yield break;"));
        } else if !trimmed.contains("<>1__state")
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
    (lines, loops, folds)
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

fn find_cil_callee<'a>(
    cli: &'a CliAssemblyInfo,
    mut tok: u32,
    owner: &str,
    mname: &str,
) -> Option<(&'a DotNetTypeDef, &'a DotNetMethod)> {
    if (tok >> 24) == 0x2B
        && let Some((_, _, base_tok)) = cli.method_specs.get(&tok)
    {
        tok = *base_tok;
    }
    if (tok >> 24) == 0x06 {
        for td in &cli.types {
            if let Some(m) = td.methods.iter().find(|m| m.token == tok) {
                return Some((td, m));
            }
        }
    }
    for td in &cli.types {
        let clean_full = td.full_name.split('`').next().unwrap_or(&td.full_name);
        let clean_owner = owner.split('`').next().unwrap_or(owner);
        if (td.full_name == owner || clean_full == clean_owner)
            && let Some(m) = td.methods.iter().find(|m| m.name == mname)
        {
            return Some((td, m));
        }
    }
    None
}

/// Inter-procedural forward CIL evaluation-stack + local/field taint analysis (max depth 4,
/// propagating through managed helpers to transitive `[DllImport]` P/Invoke sinks).
pub fn trace_cil_taint(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
) -> CilTaintReport {
    trace_cil_taint_recursive(
        cli,
        td,
        method,
        seed_param_idx,
        seed_substring,
        0,
        &[],
        &mut BTreeSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn trace_cil_taint_recursive(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
    depth: usize,
    chain_prefix: &[String],
    visited: &mut BTreeSet<(u32, usize)>,
) -> CilTaintReport {
    let mut report = CilTaintReport::default();
    let Some(body) = &method.body else {
        return report;
    };
    let visit_key = (method.token, seed_param_idx.unwrap_or(usize::MAX));
    if !visited.insert(visit_key) {
        return report;
    }
    let mut cur_chain = chain_prefix.to_vec();
    cur_chain.push(format!("{}.{}", td.full_name, method.name));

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
                    let mut ret_tainted = any_tainted || seeded_here;

                    if any_tainted {
                        let callee = find_cil_callee(cli, tok, owner, mname);
                        let pinv = callee.and_then(|(_, cm)| cm.pinvoke.clone()).or_else(|| {
                            cli.types.iter().find_map(|t| {
                                t.methods
                                    .iter()
                                    .find(|m| m.token == tok)
                                    .and_then(|m| m.pinvoke.clone())
                            })
                        });

                        let mut hit_chain = cur_chain.clone();
                        hit_chain.push(format!("{owner}.{mname}"));
                        let hit = CilTaintCallHit {
                            il_offset: ci.offset,
                            target_type: callee
                                .map(|(ctd, _)| ctd.full_name.clone())
                                .unwrap_or_else(|| owner.to_owned()),
                            target_method: mname.to_owned(),
                            is_pinvoke: pinv.is_some(),
                            pinvoke_module: pinv.as_ref().map(|p| p.module_name.clone()),
                            pinvoke_entry: pinv.as_ref().map(|p| p.entry_point.clone()),
                            tainted_arg_indices: tainted_indices.clone(),
                            call_chain: hit_chain,
                        };
                        if !report.call_hits.contains(&hit) {
                            report.call_hits.push(hit);
                        }

                        if pinv.is_none()
                            && depth < 4
                            && let Some((ctd, cm)) = callee
                            && cm.body.is_some()
                        {
                            let mut sub_ret = false;
                            for &aidx in &tainted_indices {
                                let sub = trace_cil_taint_recursive(
                                    cli,
                                    ctd,
                                    cm,
                                    Some(aidx),
                                    None,
                                    depth + 1,
                                    &cur_chain,
                                    visited,
                                );
                                sub_ret |= sub.returns_tainted;
                                for tf in sub.tainted_fields {
                                    tainted_fields.insert(tf);
                                }
                                for sh in sub.call_hits {
                                    if !report.call_hits.contains(&sh) {
                                        report.call_hits.push(sh);
                                    }
                                }
                            }
                            ret_tainted = sub_ret || ret_tainted;
                        }
                    }
                    if has_ret {
                        stack.push(ret_tainted);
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

    visited.remove(&visit_key);
    report.tainted_locals = tainted_locs.into_iter().map(|i| format!("v{i}")).collect();
    report.tainted_fields = tainted_fields.into_iter().collect();
    report
}

pub fn format_method_summary_line(td: &DotNetTypeDef, m: &DotNetMethod) -> String {
    let mut out = String::new();
    let _ = write!(out, "{}.{}", td.full_name, m.name);
    out
}
