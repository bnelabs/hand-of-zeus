//! CIL CFG recovery, dominator/post-dominator C# decompiler
//! (`async`/`await`, `yield`, `using`, `foreach`, `lock`, `switch`, LINQ, lambdas, EH),
//! constant/branch deobfuscation, and inter-procedural P/Invoke taint tracker.

use crate::cil::{
    CilCfg, CilInsn, CilOperand, build_cil_cfg, disassemble_cil, resolve_token_label,
};
use crate::pe_cli::{CliAssemblyInfo, DotNetMethod, DotNetTypeDef, EhClause};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zeus_ir::structured::{CfgNode, CfgTermKind, Region, structure_cfg};

#[derive(Clone, Debug, Serialize)]
pub struct CilDecompileResult {
    pub type_name: String,
    pub method_name: String,
    pub signature: String,
    pub is_async: bool,
    pub is_iterator: bool,
    pub is_pinvoke: bool,
    pub block_count: usize,
    #[serde(default)]
    pub struct_loops: usize,
    #[serde(default)]
    pub folded_constants: usize,
    #[serde(default)]
    pub structured_ast: bool,
    pub lines: Vec<String>,
    pub text: String,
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
            block_count: 0,
            struct_loops: 0,
            folded_constants: 0,
            structured_ast: false,
            lines,
            text,
        };
    }

    if (is_async || is_iterator)
        && let Some(sm_name) = &method.state_machine_type
        && let Some((sm_td, move_next)) = find_state_machine_movenext(cli, sm_name)
        && let Some(sm_body) = &move_next.body
    {
        let cfg = build_cil_cfg(cli, &sm_body.code, &sm_body.eh_clauses);
        let (lines, struct_loops, folded_constants) = recover_state_machine_body(
            cli,
            sm_td,
            move_next,
            method,
            &cfg,
            if is_async {
                StateMachineKind::Async
            } else {
                StateMachineKind::Iterator
            },
        );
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
            block_count: cfg.blocks.len(),
            struct_loops,
            folded_constants,
            structured_ast: true,
            lines,
            text,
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
            block_count: 0,
            struct_loops: 0,
            folded_constants: 0,
            structured_ast: false,
            lines,
            text,
        };
    };

    let cfg = build_cil_cfg(cli, &body.code, &body.eh_clauses);
    let (lines, struct_loops, folded_constants) = recover_structured_body(cli, td, method, &cfg);
    let mut text = String::new();
    if td.is_record
        && let Some(ref rec_decl) = td.record_declaration
    {
        let _ = writeln!(text, "// C# record: {rec_decl}");
    }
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
        block_count: cfg.blocks.len(),
        struct_loops,
        folded_constants,
        structured_ast: true,
        lines,
        text,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StateMachineKind {
    Async,
    Iterator,
}

#[derive(Clone, Debug)]
struct CilStateMachinePlan {
    kind: StateMachineKind,
    hoisted_fields: BTreeMap<String, String>,
    yield_return_blocks: BTreeSet<usize>,
    yield_break_blocks: BTreeSet<usize>,
    suppressed_blocks: BTreeSet<usize>,
    suppressed_state_locals: BTreeSet<u16>,
    awaiter_tasks: BTreeMap<String, String>,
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
    display_class_captures: BTreeMap<String, BTreeMap<String, String>>,
    lock_depth: usize,
    folded_constants: usize,
    cur_block_id: usize,
    sm_plan: Option<CilStateMachinePlan>,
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
    recover_structured_body_inner(cli, td, method, None, cfg, None)
}

fn recover_state_machine_body(
    cli: &CliAssemblyInfo,
    sm_td: &DotNetTypeDef,
    move_next: &DotNetMethod,
    outer_method: &DotNetMethod,
    cfg: &CilCfg,
    kind: StateMachineKind,
) -> (Vec<String>, usize, usize) {
    recover_structured_body_inner(cli, sm_td, move_next, Some(outer_method), cfg, Some(kind))
}

fn recover_structured_body_inner(
    cli: &CliAssemblyInfo,
    td: &DotNetTypeDef,
    method: &DotNetMethod,
    outer_method: Option<&DotNetMethod>,
    cfg: &CilCfg,
    sm_kind: Option<StateMachineKind>,
) -> (Vec<String>, usize, usize) {
    let mut lines = Vec::new();
    let is_static = (method.flags & 0x0010) != 0;
    let body = method.body.as_ref().expect("body");

    if cfg.blocks.is_empty() {
        return (lines, 0, 0);
    }

    let (mut cfg_nodes, pruned_folds) = build_cil_cfg_nodes_and_prune(cfg);
    let mut eh_clauses = cfg.eh_clauses.clone();
    let mut sm_plan = sm_kind.map(|kind| {
        unwind_cil_state_machine_cfg(
            cli,
            td,
            outer_method,
            cfg,
            &mut cfg_nodes,
            &mut eh_clauses,
            kind,
        )
    });

    if let Some(ref plan) = sm_plan {
        match plan.kind {
            StateMachineKind::Async => {
                lines.push("    // Recovered from IAsyncStateMachine.MoveNext".into());
            }
            StateMachineKind::Iterator => {
                lines.push(
                    "    // Recovered from IEnumerator.MoveNext iterator state machine".into(),
                );
            }
        }
    }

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
        let idx_u16 = idx as u16;
        let name = format!("v{idx}");
        let formatted_ty = lty.format_cs();
        let is_sm_temp = sm_plan.as_ref().is_some_and(|p| {
            p.suppressed_state_locals.contains(&idx_u16)
                || formatted_ty.contains("Awaiter")
                || formatted_ty.contains("StateMachine")
        });
        if !formatted_ty.is_empty() && !is_sm_temp {
            lines.push(format!("    {formatted_ty} {name};"));
        }
        local_names.insert(idx_u16, name);
    }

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
        display_class_captures: BTreeMap::new(),
        lock_depth: 0,
        folded_constants: pruned_folds,
        cur_block_id: 0,
        sm_plan: sm_plan.take(),
    };
    let mut eh_state = CilEhState {
        eh_clauses,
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
            ctx.cur_block_id = *b_id;
            if let Some(blk) = ctx.cfg.blocks.get(*b_id).cloned() {
                let start_off = blk.start_offset;
                close_tries_outside(ctx, eh_state, start_off, indent, lines);

                if ctx
                    .sm_plan
                    .as_ref()
                    .is_some_and(|p| p.suppressed_blocks.contains(b_id))
                {
                    return;
                }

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

fn postprocess_cs_sugar(mut lines: Vec<String>) -> Vec<String> {
    // Pass 1: Collapse Roslyn `lock (_gate)` wrapper (`vTaken = 0; try { lock (...) { ... } } finally { if (vTaken) { } }`)
    // and collapse `vRes = new Disposable(...); try { ... } /* using scope disposed */` into `using (var vRes = ...) { ... }`.
    lines = collapse_lock_and_using_sugar(lines);
    // Pass 2: Collapse `foreach` (both IEnumerator.GetEnumerator + array index loop).
    lines = collapse_foreach_sugar(lines);
    // Pass 3: Collapse pure value-producing `switch` expressions without disturbing imperative switches after loops.
    collapse_switch_expressions(lines)
}

fn collapse_lock_and_using_sugar(mut lines: Vec<String>) -> Vec<String> {
    for _pass in 0..2 {
        let mut out = Vec::with_capacity(lines.len());
        let mut changed = false;
        let mut i = 0usize;
        while i < lines.len() {
            // Check `using (var x = ...)` pattern:
            //   x = ...;
            //   try { ... } /* using scope disposed */
            // OR
            //   x = ...;
            //   try { ... }
            //   finally { if (x) { /* using dispose */ x.Dispose(); } }
            if i + 2 < lines.len()
                && let Some((lhs, rhs)) = lines[i].trim().split_once(" = ")
                && let Some(rhs_no_semi) = rhs.strip_suffix(';')
                && lines[i + 1].trim() == "try {"
                && let Some(try_end) = find_cs_matching_brace(&lines, i + 1)
            {
                let var_name = lhs.trim();
                let scope_end = if lines[try_end].trim() == "} /* using scope disposed */" {
                    Some(try_end)
                } else if try_end + 2 < lines.len()
                    && lines[try_end + 1].trim() == "finally {"
                    && let Some(fin_end) = find_cs_matching_brace(&lines, try_end + 1)
                {
                    let fin_body = &lines[try_end + 2..fin_end];
                    let has_dispose = fin_body.iter().any(|l| {
                        l.contains("/* using dispose */")
                            && l.contains(&format!("{var_name}.Dispose()"))
                    });
                    let only_dispose = fin_body.iter().all(|l| {
                        let t = l.trim();
                        t.is_empty()
                            || t == "}"
                            || t.starts_with("if (")
                            || t.contains("/* using dispose */")
                    });
                    if has_dispose && only_dispose {
                        Some(fin_end)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(end_idx) = scope_end {
                    let pad = &lines[i][..lines[i].len() - lines[i].trim_start().len()];
                    out.push(format!("{pad}using (var {var_name} = {rhs_no_semi}) {{"));
                    for inner in &lines[i + 2..try_end] {
                        out.push(inner.clone());
                    }
                    out.push(format!("{pad}}}"));
                    i = end_idx + 1;
                    changed = true;
                    continue;
                }
            }

            // Check Roslyn `lock (obj)` wrapper:
            //   vTaken = 0;
            //   try {
            //       lock (obj) { ... }
            //   }
            //   finally {
            //       if (vTaken) { }
            //   }
            if i + 3 < lines.len()
                && let Some((taken_var, rhs)) = lines[i].trim().split_once(" = ")
                && (rhs == "0;" || rhs == "false;")
                && lines[i + 1].trim() == "try {"
                && lines[i + 2].trim().starts_with("lock (")
                && let Some(try_end) = find_cs_matching_brace(&lines, i + 1)
                && try_end + 2 < lines.len()
                && lines[try_end + 1].trim() == "finally {"
                && let Some(fin_end) = find_cs_matching_brace(&lines, try_end + 1)
            {
                let fin_body = &lines[try_end + 2..fin_end];
                let only_taken_guard = fin_body.iter().all(|l| {
                    let t = l.trim();
                    t.is_empty()
                        || t == "}"
                        || t.contains(taken_var.trim())
                        || t.starts_with("if (")
                });
                if only_taken_guard {
                    for inner in &lines[i + 2..try_end] {
                        out.push(inner.clone());
                    }
                    i = fin_end + 1;
                    changed = true;
                    continue;
                }
            }

            out.push(lines[i].clone());
            i += 1;
        }
        lines = out;
        if !changed {
            break;
        }
    }
    lines
}

fn collapse_foreach_sugar(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        // Canonical IEnumerable `foreach`:
        //   vE = seq.GetEnumerator();
        //   try {
        //   while (vE.MoveNext()) {
        //       elem = vE.Current;
        if i + 3 < lines.len()
            && let Some((lhs, rhs)) = lines[i].trim().split_once(" = ")
            && let Some(seq) = rhs.strip_suffix(".GetEnumerator();")
        {
            let enumerator = lhs.trim();
            let try_line = lines[i + 1].trim();
            let while_line = lines[i + 2].trim();
            if try_line == "try {" && while_line == format!("while ({enumerator}.MoveNext()) {{") {
                let indent = lines[i + 1].len() - lines[i + 1].trim_start().len();
                let pad = " ".repeat(indent);
                let mut elem_var = "item".to_owned();
                let mut body_skip = 0usize;
                if let Some((el_l, el_r)) = lines[i + 3].trim().split_once(" = ")
                    && el_r == format!("{enumerator}.Current;")
                {
                    elem_var = el_l.trim().to_owned();
                    body_skip = 1;
                }
                out.push(format!("{pad}foreach (var {elem_var} in {seq}) {{"));
                i += 3 + body_skip;
                continue;
            }
        }

        // Release array `foreach`:
        //   arr = seq;
        //   idx = 0;
        //   while (idx < arr.Length) {
        //       elem = arr[idx];
        if i + 4 < lines.len()
            && let Some((arr_v, seq_expr)) = lines[i].trim().split_once(" = ")
            && let Some((idx_v, zero_s)) = lines[i + 1].trim().split_once(" = ")
            && zero_s == "0;"
        {
            let arr_name = arr_v.trim();
            let idx_name = idx_v.trim();
            let seq_clean = seq_expr.trim_end_matches(';').trim();
            let wt = lines[i + 2].trim();
            if wt.starts_with("while (")
                && wt.contains(&format!("{idx_name} < {arr_name}.Length"))
                && let Some(w_end) = find_cs_matching_brace(&lines, i + 2)
                && let Some((el_l, el_r)) = lines[i + 3].trim().split_once(" = ")
                && el_r == format!("{arr_name}[{idx_name}];")
            {
                let pad = &lines[i][..lines[i].len() - lines[i].trim_start().len()];
                out.push(format!(
                    "{pad}foreach (var {} in {seq_clean}) {{",
                    el_l.trim()
                ));
                for inner in &lines[i + 4..w_end] {
                    let it = inner.trim();
                    if it == format!("{idx_name} = ({idx_name} + 1);") {
                        continue;
                    }
                    out.push(inner.clone());
                }
                out.push(format!("{pad}}}"));
                i = w_end + 1;
                continue;
            }
        }

        out.push(lines[i].clone());
        i += 1;
    }
    out
}

fn collapse_switch_expressions(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut has_prior_stmts = false;
    let mut has_prior_loop = false;
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(sel) = trimmed
            .strip_prefix("switch (")
            .and_then(|s| s.strip_suffix(") {"))
            && let Some(sw_end) = find_cs_matching_brace(&lines, i)
        {
            // Collect arms of form `case K: return expr;` / `case K: vX = expr; break;`
            let mut arms: Vec<(String, String)> = Vec::new();
            let mut assign_target: Option<String> = None;
            let mut is_return_arms = false;
            let mut valid = true;
            let mut k = i + 1;
            let mut cur_keys: Vec<String> = Vec::new();
            let mut cur_stmts: Vec<String> = Vec::new();

            let flush_arm = |keys: &mut Vec<String>,
                             stmts: &mut Vec<String>,
                             arms: &mut Vec<(String, String)>,
                             assign_target: &mut Option<String>,
                             is_return_arms: &mut bool|
             -> bool {
                if keys.is_empty() {
                    return true;
                }
                let non_break: Vec<&str> = stmts
                    .iter()
                    .map(String::as_str)
                    .filter(|s| *s != "break;")
                    .collect();
                if non_break.len() != 1 {
                    return false;
                }
                let stmt = non_break[0];
                let expr = if let Some(ret) = stmt
                    .strip_prefix("return ")
                    .and_then(|r| r.strip_suffix(';'))
                {
                    if assign_target.is_some() {
                        return false;
                    }
                    *is_return_arms = true;
                    ret.to_owned()
                } else if let Some((lhs, rhs)) = stmt.split_once(" = ")
                    && let Some(val) = rhs.strip_suffix(';')
                {
                    if *is_return_arms {
                        return false;
                    }
                    let lt = lhs.trim().to_owned();
                    if let Some(prev) = assign_target {
                        if *prev != lt {
                            return false;
                        }
                    } else {
                        *assign_target = Some(lt);
                    }
                    val.to_owned()
                } else {
                    return false;
                };
                for key in keys.drain(..) {
                    arms.push((key, expr.clone()));
                }
                stmts.clear();
                true
            };

            while k < sw_end {
                let lt = lines[k].trim();
                if let Some(key) = lt.strip_prefix("case ").and_then(|s| s.strip_suffix(':')) {
                    if !cur_stmts.is_empty()
                        && !flush_arm(
                            &mut cur_keys,
                            &mut cur_stmts,
                            &mut arms,
                            &mut assign_target,
                            &mut is_return_arms,
                        )
                    {
                        valid = false;
                        break;
                    }
                    cur_keys.push(key.trim().to_owned());
                } else if lt == "default:" {
                    if !cur_stmts.is_empty()
                        && !flush_arm(
                            &mut cur_keys,
                            &mut cur_stmts,
                            &mut arms,
                            &mut assign_target,
                            &mut is_return_arms,
                        )
                    {
                        valid = false;
                        break;
                    }
                    cur_keys.push("_".to_owned());
                } else if !lt.is_empty() {
                    cur_stmts.push(lt.to_owned());
                }
                k += 1;
            }
            if valid
                && !flush_arm(
                    &mut cur_keys,
                    &mut cur_stmts,
                    &mut arms,
                    &mut assign_target,
                    &mut is_return_arms,
                )
            {
                valid = false;
            }

            // Only rewrite into `switch { ... }` when there are no preceding loops
            // (so `BranchAndLoop`'s imperative switch after `while` stays intact!).
            let allow_rewrite = valid
                && arms.len() >= 2
                && !has_prior_loop
                && (assign_target.is_some() || (!has_prior_stmts && is_return_arms));
            if allow_rewrite {
                let pad = &lines[i][..lines[i].len() - lines[i].trim_start().len()];
                let arm_pad = format!("{pad}    ");
                if let Some(tgt) = assign_target {
                    out.push(format!("{pad}{tgt} = {sel} switch {{"));
                } else {
                    out.push(format!("{pad}return {sel} switch {{"));
                }
                for (idx, (k_lbl, expr)) in arms.iter().enumerate() {
                    let comma = if idx + 1 < arms.len() { "," } else { "" };
                    out.push(format!("{arm_pad}{k_lbl} => {expr}{comma}"));
                }
                out.push(format!("{pad}}};"));
                i = sw_end + 1;
                has_prior_stmts = true;
                continue;
            }
        }
        // Local declarations (`int v0;`) don't count as prior imperative statements.
        let is_decl = !trimmed.is_empty()
            && !trimmed.contains('=')
            && !trimmed.contains('(')
            && !trimmed.ends_with('{')
            && trimmed.ends_with(';');
        if !trimmed.is_empty() && !trimmed.starts_with("//") && !is_decl {
            has_prior_stmts = true;
            if trimmed.starts_with("while (")
                || trimmed.starts_with("for (")
                || trimmed.starts_with("foreach (")
            {
                has_prior_loop = true;
            }
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

fn find_cs_matching_brace(lines: &[String], open_idx: usize) -> Option<usize> {
    let mut depth = 0isize;
    for (idx, l) in lines.iter().enumerate().skip(open_idx) {
        let t = l.trim();
        if t.ends_with('{') {
            depth += 1;
        }
        if t == "}" || t.starts_with("} ") {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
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
            if let Some(task_expr) = val
                .expr
                .strip_prefix("__awaiter_of(")
                .and_then(|s| s.strip_suffix(')'))
                && let Some(ref mut plan) = ctx.sm_plan
            {
                plan.awaiter_tasks.insert(ln, task_expr.to_owned());
                return;
            }
            if ctx
                .sm_plan
                .as_ref()
                .is_some_and(|p| p.suppressed_state_locals.contains(&idx))
            {
                return;
            }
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
            let val = pop1(&mut ctx.stack);
            if ctx.sm_plan.is_some() && val.expr.starts_with("await ") {
                lines.push(format!("{pad}{};", val.expr));
            }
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
        0x7B | 0x7C => {
            let obj = pop1(&mut ctx.stack);
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let lbl = resolve_token_label(ctx.cli, tok);
            let fname = lbl.rsplit("::").next().unwrap_or(&lbl);
            if let Some(ref plan) = ctx.sm_plan {
                if let Some(hoisted) = plan.hoisted_fields.get(fname) {
                    ctx.stack.push(StackVal::expr_only(hoisted.clone()));
                    return;
                }
                if let Some(task_expr) = plan.awaiter_tasks.get(fname) {
                    ctx.stack
                        .push(StackVal::expr_only(format!("__awaiter_of({task_expr})")));
                    return;
                }
            }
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
            if ctx.sm_plan.is_some() {
                if fname.ends_with("<>1__state") || fname == "__state" {
                    return;
                }
                if fname.ends_with("<>2__current") {
                    let clean_val = clean_sm_expr(&val.expr, ctx.sm_plan.as_ref());
                    lines.push(format!("{pad}yield return {clean_val};"));
                    return;
                }
                if let Some(task_expr) = val
                    .expr
                    .strip_prefix("__awaiter_of(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    if let Some(ref mut plan) = ctx.sm_plan {
                        plan.awaiter_tasks
                            .insert(fname.to_owned(), task_expr.to_owned());
                    }
                    return;
                }
                if fname.contains("<>u__") || fname.contains("<>t__builder") {
                    return;
                }
                if let Some(hoisted) = ctx
                    .sm_plan
                    .as_ref()
                    .and_then(|p| p.hoisted_fields.get(fname).cloned())
                {
                    lines.push(format!("{pad}{hoisted} = {};", val.expr));
                    return;
                }
            }
            ctx.display_class_captures
                .entry(obj.expr.clone())
                .or_default()
                .insert(fname.to_owned(), val.expr.clone());
            lines.push(format!("{pad}{}.{fname} = {};", obj.expr, val.expr));
        }
        0x7E => {
            let tok = match ci.operand {
                CilOperand::Token(t) => t,
                _ => 0,
            };
            let raw_lbl = resolve_token_label(ctx.cli, tok);
            if let Some((owner, fname)) = raw_lbl.split_once("::")
                && let Some(suffix) = fname.strip_prefix("<>9__")
                && let Some(inlined) = resolve_cached_lambda(ctx.cli, owner, suffix)
            {
                ctx.stack.push(StackVal::expr_only(inlined));
                return;
            }
            let lbl = raw_lbl.replace("::", ".");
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
                let captures = ctx.display_class_captures.get(&args[0]);
                let inlined = inline_lambda_body_with_captures(ctx.cli, target_method, captures);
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

            if ctx.sm_plan.is_some() {
                if mname == "GetAwaiter" && !args.is_empty() {
                    let task_expr = clean_sm_expr(&args[0], ctx.sm_plan.as_ref());
                    ctx.stack
                        .push(StackVal::expr_only(format!("__awaiter_of({task_expr})")));
                    return;
                }
                if mname == "GetResult" && !args.is_empty() {
                    let recv = args[0].trim();
                    let task_expr = recv
                        .strip_prefix("__awaiter_of(")
                        .and_then(|s| s.strip_suffix(')'))
                        .map(str::to_owned)
                        .or_else(|| {
                            let bare = recv
                                .strip_prefix("ref ")
                                .unwrap_or(recv)
                                .rsplit('.')
                                .next()
                                .unwrap_or(recv);
                            ctx.sm_plan
                                .as_ref()
                                .and_then(|p| p.awaiter_tasks.get(bare).cloned())
                        })
                        .unwrap_or_else(|| "Task.Yield()".into());
                    let await_expr = format!("await {task_expr}");
                    if has_ret {
                        ctx.stack.push(StackVal::expr_only(await_expr));
                    } else {
                        lines.push(format!("{pad}{await_expr};"));
                    }
                    return;
                }
                if matches!(
                    mname,
                    "AwaitUnsafeOnCompleted"
                        | "AwaitOnCompleted"
                        | "SetStateMachine"
                        | "SetException"
                ) {
                    return;
                }
                if mname == "SetResult" {
                    let has_builder = args.first().is_some_and(|a| a.contains("<>t__builder"));
                    let ret_arg = if has_builder {
                        args.get(1)
                    } else {
                        args.first()
                    };
                    if let Some(rv) = ret_arg {
                        let clean_rv = clean_sm_expr(rv, ctx.sm_plan.as_ref());
                        lines.push(format!("{pad}return {clean_rv};"));
                    } else {
                        lines.push(format!("{pad}return;"));
                    }
                    return;
                }
                if mname == "get_IsCompleted" {
                    ctx.stack.push(StackVal::constant(1));
                    return;
                }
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
            if let Some(ref plan) = ctx.sm_plan {
                match plan.kind {
                    StateMachineKind::Async => {
                        let _ = ctx.stack.pop();
                        return;
                    }
                    StateMachineKind::Iterator => {
                        let v = ctx.stack.pop();
                        if plan.yield_return_blocks.contains(&ctx.cur_block_id) {
                            return;
                        }
                        if plan.yield_break_blocks.contains(&ctx.cur_block_id)
                            || v.as_ref().is_some_and(|sv| sv.const_val == Some(0))
                        {
                            lines.push(format!("{pad}yield break;"));
                            return;
                        }
                        return;
                    }
                }
            }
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

fn resolve_cached_lambda(cli: &CliAssemblyInfo, owner: &str, suffix: &str) -> Option<String> {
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
    let clean_outer = clean_owner.split('+').next().unwrap_or("");
    let inner_suffix = clean_owner.split('+').nth(1);
    let td = cli.types.iter().find(|t| {
        t.full_name == owner
            || t.full_name == clean_owner
            || (inner_suffix.is_some()
                && t.full_name.split('`').next() == Some(clean_outer)
                && t.full_name.split('+').nth(1) == inner_suffix)
    })?;
    let expected = format!("b__{suffix}");
    let m = td.methods.iter().find(|m| m.name.ends_with(&expected))?;
    let label = format!("{owner}::{}", m.name);
    Some(inline_lambda_body_with_captures(cli, &label, None))
}

fn inline_lambda_body_with_captures(
    cli: &CliAssemblyInfo,
    target_label: &str,
    captures: Option<&BTreeMap<String, String>>,
) -> String {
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
    let mut ret_expr = lines
        .iter()
        .find_map(|l| {
            l.trim()
                .strip_prefix("return ")
                .and_then(|r| r.strip_suffix(';'))
        })
        .unwrap_or("...")
        .to_owned();
    if let Some(cap_map) = captures {
        for (field, val) in cap_map {
            ret_expr = ret_expr.replace(&format!("this.{field}"), val);
        }
    }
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

fn rebuild_cil_cfg_preds(nodes: &mut [CfgNode]) {
    for n in nodes.iter_mut() {
        n.preds.clear();
    }
    for u in 0..nodes.len() {
        let succs = nodes[u].succs.clone();
        for v in succs {
            if v < nodes.len() && !nodes[v].preds.contains(&u) {
                nodes[v].preds.push(u);
            }
        }
    }
}

fn clean_sm_expr(expr: &str, plan: Option<&CilStateMachinePlan>) -> String {
    let Some(plan) = plan else {
        return expr.to_owned();
    };
    let mut out = expr.to_owned();
    for (raw, clean) in &plan.hoisted_fields {
        out = out.replace(&format!("this.{raw}"), clean);
    }
    out
}

fn build_hoisted_sm_field_map(
    sm_td: &DotNetTypeDef,
    outer_method: Option<&DotNetMethod>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("<>4__this".into(), "this".into());
    if let Some(om) = outer_method {
        for p in &om.params {
            if !p.name.is_empty() {
                map.insert(format!("<>3__{}", p.name), p.name.clone());
                map.insert(p.name.clone(), p.name.clone());
            }
        }
    }
    for f in &sm_td.fields {
        if f.name == "<>4__this" {
            map.insert(f.name.clone(), "this".into());
        } else if let Some(param_name) = f.name.strip_prefix("<>3__") {
            map.insert(f.name.clone(), param_name.to_owned());
        } else if let Some(inner) = f.name.strip_prefix('<')
            && let Some((vname, rest)) = inner.split_once('>')
            && rest.starts_with("5__")
            && !vname.is_empty()
        {
            map.insert(f.name.clone(), vname.to_owned());
        } else if !f.name.starts_with("<>") && !f.name.contains("__") {
            map.insert(f.name.clone(), f.name.clone());
        }
    }
    map
}

fn cil_block_calls_name(cli: &CliAssemblyInfo, blk: &crate::cil::CilBlock, needle: &str) -> bool {
    blk.insns.iter().any(|ci| {
        matches!(ci.opcode, 0x28 | 0x6F)
            && matches!(ci.operand, CilOperand::Token(tok) if resolve_token_label(cli, tok).contains(needle))
    })
}

fn cil_block_stores_field_const(
    cli: &CliAssemblyInfo,
    blk: &crate::cil::CilBlock,
    field_substr: &str,
) -> Option<i64> {
    for idx in 1..blk.insns.len() {
        if blk.insns[idx].opcode == 0x7D
            && let CilOperand::Token(tok) = blk.insns[idx].operand
            && resolve_token_label(cli, tok).contains(field_substr)
        {
            return cil_const_value(&blk.insns[idx - 1]);
        }
    }
    None
}

fn unwind_cil_state_machine_cfg(
    cli: &CliAssemblyInfo,
    sm_td: &DotNetTypeDef,
    outer_method: Option<&DotNetMethod>,
    cfg: &CilCfg,
    nodes: &mut [CfgNode],
    eh_clauses: &mut Vec<EhClause>,
    kind: StateMachineKind,
) -> CilStateMachinePlan {
    let hoisted_fields = build_hoisted_sm_field_map(sm_td, outer_method);
    let mut plan = CilStateMachinePlan {
        kind,
        hoisted_fields,
        yield_return_blocks: BTreeSet::new(),
        yield_break_blocks: BTreeSet::new(),
        suppressed_blocks: BTreeSet::new(),
        suppressed_state_locals: BTreeSet::new(),
        awaiter_tasks: BTreeMap::new(),
    };

    let off_to_blk: BTreeMap<u32, usize> =
        cfg.blocks.iter().map(|b| (b.start_offset, b.id)).collect();

    // Remove ONLY the outermost Roslyn-synthesized `catch (Exception) { <>t__builder.SetException(ex); }` wrapper,
    // leaving every user `try` / `catch` / `finally` inside `MoveNext` intact!
    if kind == StateMachineKind::Async {
        let mut to_remove = Vec::new();
        for (idx, eh) in eh_clauses.iter().enumerate() {
            if let Some(&hb) = off_to_blk.get(&eh.handler_offset)
                && let Some(hblk) = cfg.blocks.get(hb)
                && cil_block_calls_name(cli, hblk, "SetException")
            {
                to_remove.push(idx);
                plan.suppressed_blocks.insert(hb);
            }
        }
        for idx in to_remove.into_iter().rev() {
            eh_clauses.remove(idx);
        }
    }

    // Locate the `<>1__state` local if cached (e.g. `num = this.<>1__state;`) and the dispatch block.
    let mut state_locals: BTreeSet<u16> = BTreeSet::new();
    let mut dispatch_block: Option<usize> = None;
    let mut resume_blocks: BTreeMap<i64, usize> = BTreeMap::new();
    let mut initial_block: Option<usize> = None;

    for blk in &cfg.blocks {
        for idx in 0..blk.insns.len() {
            if blk.insns[idx].opcode == 0x7B
                && let CilOperand::Token(tok) = blk.insns[idx].operand
                && resolve_token_label(cli, tok).contains("<>1__state")
            {
                if let Some(next_ci) = blk.insns.get(idx + 1)
                    && matches!(next_ci.opcode, 0x0A..=0x0D | 0x13 | 0xFE0E)
                {
                    let loc = var_index(next_ci);
                    state_locals.insert(loc);
                    plan.suppressed_state_locals.insert(loc);
                }
                if dispatch_block.is_none()
                    && let Some(node) = nodes.get(blk.id)
                    && matches!(
                        node.kind,
                        CfgTermKind::Switch { .. } | CfgTermKind::CondBranch { .. }
                    )
                {
                    dispatch_block = Some(blk.id);
                }
            }
        }
        if dispatch_block.is_none()
            && !state_locals.is_empty()
            && let Some(first) = blk.insns.first()
            && matches!(first.opcode, 0x06..=0x09 | 0x11 | 0xFE0C)
            && state_locals.contains(&var_index(first))
            && let Some(node) = nodes.get(blk.id)
            && matches!(
                node.kind,
                CfgTermKind::Switch { .. } | CfgTermKind::CondBranch { .. }
            )
        {
            dispatch_block = Some(blk.id);
        }
    }

    // Inspect dispatch switch / branch chain to recover `initial_block` and `resume_blocks[state]`.
    if let Some(db) = dispatch_block {
        match nodes[db].kind.clone() {
            CfgTermKind::Switch { cases, default } => {
                for (keys, tgt) in &cases {
                    for &k in keys {
                        resume_blocks.insert(k, *tgt);
                    }
                }
                match kind {
                    StateMachineKind::Iterator => {
                        initial_block = resume_blocks.remove(&0).or(default);
                        if let Some(d) = default
                            && Some(d) != initial_block
                            && cfg
                                .blocks
                                .get(d)
                                .is_some_and(|b| b.insns.last().is_some_and(|i| i.opcode == 0x2A))
                        {
                            plan.suppressed_blocks.insert(d);
                        }
                    }
                    StateMachineKind::Async => {
                        initial_block = default.or_else(|| resume_blocks.get(&-1).copied());
                    }
                }
            }
            CfgTermKind::CondBranch {
                true_target,
                false_target,
            } => {
                // Single-state Roslyn async dispatch (`if (state != 0) initial else resume_0`)
                // or `if (state == 0) initial else if (state == 1) resume_1 ...`
                let last_op = cfg
                    .blocks
                    .get(db)
                    .and_then(|b| b.insns.last())
                    .map(|i| i.opcode)
                    .unwrap_or(0);
                match kind {
                    StateMachineKind::Async => {
                        // `brtrue` / `bne` on `state == 0` check: state == -1 is non-zero -> true_target is initial.
                        // `brfalse` / `beq` on `state` check: state == 0 jumps to true_target (resume_0), false_target is initial.
                        if matches!(last_op, 0x2C | 0x39 | 0x2E | 0x3B) {
                            resume_blocks.insert(0, true_target);
                            initial_block = Some(false_target);
                        } else {
                            resume_blocks.insert(0, false_target);
                            initial_block = Some(true_target);
                        }
                    }
                    StateMachineKind::Iterator => {
                        if matches!(last_op, 0x2C | 0x39 | 0x2E | 0x3B) {
                            initial_block = Some(true_target);
                            resume_blocks.insert(1, false_target);
                        } else {
                            initial_block = Some(false_target);
                            resume_blocks.insert(1, true_target);
                        }
                    }
                }
            }
            _ => {}
        }

        // Strip trailing dispatch comparison/load insns by routing `dispatch_block` straight to `initial_block`.
        if let Some(init_b) = initial_block
            && init_b < nodes.len()
        {
            nodes[db].kind = CfgTermKind::UncondJump(init_b);
            nodes[db].succs = vec![init_b];
        }
    }

    // Walk blocks to thread suspension / yield edges cleanly back into structured CFG!
    for blk in &cfg.blocks {
        let b_id = blk.id;
        if Some(b_id) == dispatch_block || plan.suppressed_blocks.contains(&b_id) {
            continue;
        }
        match kind {
            StateMachineKind::Iterator => {
                let writes_current = blk.insns.iter().any(|i| {
                    i.opcode == 0x7D
                        && matches!(i.operand, CilOperand::Token(tok) if resolve_token_label(cli, tok).contains("<>2__current"))
                });
                let state_set = cil_block_stores_field_const(cli, blk, "<>1__state");
                if writes_current && matches!(nodes[b_id].kind, CfgTermKind::Return) {
                    plan.yield_return_blocks.insert(b_id);
                    if let Some(k) = state_set
                        && let Some(&resume_b) = resume_blocks.get(&k)
                        && resume_b < nodes.len()
                    {
                        nodes[b_id].kind = CfgTermKind::UncondJump(resume_b);
                        nodes[b_id].succs = vec![resume_b];
                    }
                } else if !writes_current
                    && state_set == Some(-1)
                    && matches!(nodes[b_id].kind, CfgTermKind::Return)
                    && blk.insns.iter().any(|i| cil_const_value(i) == Some(0))
                {
                    plan.yield_break_blocks.insert(b_id);
                }
            }
            StateMachineKind::Async => {
                // Case 1: Block checks `get_IsCompleted` and branches between continuation and synthetic suspend stub.
                if let CfgTermKind::CondBranch {
                    true_target,
                    false_target,
                } = nodes[b_id].kind
                    && cil_block_calls_name(cli, blk, "get_IsCompleted")
                {
                    let true_is_suspend = cfg
                        .blocks
                        .get(true_target)
                        .is_some_and(|tb| cil_block_calls_name(cli, tb, "Await"));
                    let false_is_suspend = cfg
                        .blocks
                        .get(false_target)
                        .is_some_and(|fb| cil_block_calls_name(cli, fb, "Await"));
                    if false_is_suspend && !true_is_suspend {
                        plan.suppressed_blocks.insert(false_target);
                        nodes[b_id].kind = CfgTermKind::UncondJump(true_target);
                        nodes[b_id].succs = vec![true_target];
                    } else if true_is_suspend && !false_is_suspend {
                        plan.suppressed_blocks.insert(true_target);
                        nodes[b_id].kind = CfgTermKind::UncondJump(false_target);
                        nodes[b_id].succs = vec![false_target];
                    }
                } else if cil_block_calls_name(cli, blk, "Await")
                    && matches!(nodes[b_id].kind, CfgTermKind::Return)
                {
                    // Case 2: Simplified async state machine without fast-path `IsCompleted` branch.
                    if let Some(k) = cil_block_stores_field_const(cli, blk, "<>1__state")
                        && let Some(&resume_b) = resume_blocks.get(&k)
                        && resume_b < nodes.len()
                    {
                        nodes[b_id].kind = CfgTermKind::UncondJump(resume_b);
                        nodes[b_id].succs = vec![resume_b];
                    }
                }
            }
        }
    }

    rebuild_cil_cfg_preds(nodes);
    plan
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
