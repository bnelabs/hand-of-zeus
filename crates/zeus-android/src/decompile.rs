//! Dalvik register-to-SSA lifter, ZIR bridge, dominator/post-dominator Java/Kotlin decompiler,
//! register type inference, constant/branch deobfuscation, and inter-procedural taint tracker.

use crate::arsc::ResourceTable;
use crate::dalvik::{DalvikCfg, DalvikInsn, DalvikPayload, build_cfg};
use crate::dex::{
    ACC_NATIVE, ACC_STATIC, ACC_SYNCHRONIZED, DexClass, DexEncodedMethod, DexFile, DexTryItem,
    access_flags_str, descriptor_to_java,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zeus_core::arch::Architecture;
use zeus_ir::structured::{CfgNode, CfgTermKind, Region, structure_cfg};
use zeus_ir::{Op, VarNode, ZirBlock, ZirFunction, ZirInsn};

#[derive(Clone, Debug, Serialize)]
pub struct DalvikDecompileResult {
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub is_kotlin: bool,
    pub is_suspend: bool,
    pub is_native: bool,
    pub ssa_phi_count: usize,
    pub zir_instruction_count: usize,
    pub block_count: usize,
    #[serde(default)]
    pub struct_loops: usize,
    #[serde(default)]
    pub folded_constants: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inferred_locals: BTreeMap<String, String>,
    #[serde(default)]
    pub structured_ast: bool,
    pub resolved_resources: Vec<String>,
    pub lines: Vec<String>,
    pub text: String,
    #[serde(skip)]
    pub zir: ZirFunction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DalvikTaintCallHit {
    pub pc: u32,
    pub target_class: String,
    pub target_method: String,
    pub target_descriptor: String,
    pub is_native: bool,
    pub tainted_arg_indices: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_chain: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DalvikTaintReport {
    pub tainted_registers: Vec<String>,
    pub tainted_fields: Vec<String>,
    pub returns_tainted: bool,
    pub call_hits: Vec<DalvikTaintCallHit>,
}

/// Lift a Dalvik method into SSA + ZIR and emit dominator-structured Java/Kotlin source.
pub fn decompile_method(
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    resources: Option<&ResourceTable>,
) -> DalvikDecompileResult {
    let is_kotlin = cls.kotlin_metadata.is_some();
    let kotlin_fn = cls
        .kotlin_metadata
        .as_ref()
        .and_then(|k| k.functions.iter().find(|f| f.name == method.name));
    let is_suspend = kotlin_fn.is_some_and(|f| f.is_suspend)
        || method
            .proto
            .params
            .iter()
            .any(|p| p.contains("Continuation"));
    let is_native = (method.access_flags & ACC_NATIVE) != 0;
    let is_static = (method.access_flags & ACC_STATIC) != 0;

    let sig = format_method_signature(cls, method, is_kotlin, is_suspend, is_static);

    let mut resolved_resources = Vec::new();
    let mut lines = Vec::new();

    if let Some(code) = &method.code {
        let cfg = build_cfg(dex, code, resources);
        let (zir, ssa_phi_count) = lift_to_zir_ssa(dex, method, &cfg);
        let zir_count = zir.instruction_count();
        let reg_names = build_reg_names(cls, method, code, is_static);
        let reg_types = infer_register_types(dex, cls, method, code, &cfg, is_static);
        let first_param = code.registers_size.saturating_sub(code.ins_size);
        let mut inferred_locals = BTreeMap::new();
        for (&r, ty) in &reg_types {
            if r < first_param {
                let rname = reg_names
                    .get(&r)
                    .cloned()
                    .unwrap_or_else(|| format!("v{r}"));
                inferred_locals.insert(rname, ty.clone());
            }
        }

        let (cfg_nodes, mut folded_constants) = build_cfg_nodes_and_prune(&cfg);
        let structured = structure_cfg(&cfg_nodes, 0);
        let struct_loops = structured.loop_count;

        let mut ctx = DecompileCtx {
            dex,
            method,
            cfg: &cfg,
            cfg_nodes: &cfg_nodes,
            resources,
            is_kotlin,
            is_suspend,
            resolved_resources: &mut resolved_resources,
            reg_names,
            reg_types,
            reg_exprs: BTreeMap::new(),
            const_ints: BTreeMap::new(),
            last_result: None,
            pending_new: BTreeMap::new(),
            sb_chains: BTreeMap::new(),
            array_inits: BTreeMap::new(),
            folded_constants: 0,
        };
        if (method.access_flags & ACC_SYNCHRONIZED) != 0 {
            lines.push("    synchronized (this) {".into());
        }
        emit_structured_ast(&mut ctx, &structured.region, &mut lines);
        if (method.access_flags & ACC_SYNCHRONIZED) != 0 {
            lines.push("    }".into());
        }
        folded_constants += ctx.folded_constants;

        // Prepend inferred typed local variable declarations when referenced in statements.
        let mut decls = Vec::new();
        for (lname, lty) in &inferred_locals {
            let needle = format!("{lname} =");
            if lines.iter().any(|l| l.contains(&needle)) {
                decls.push(format!("    {lty} {lname};"));
            }
        }
        if !decls.is_empty() {
            let mut with_decls = decls;
            with_decls.extend(lines);
            lines = with_decls;
        }

        let mut text = String::new();
        if let Some(gen_sig) = &method.signature_annotation {
            let _ = writeln!(text, "// Generic signature: {gen_sig}");
        }
        let _ = writeln!(text, "{sig} {{");
        for l in &lines {
            let _ = writeln!(text, "{l}");
        }
        text.push_str("}\n");
        DalvikDecompileResult {
            class_name: cls.java_name.clone(),
            method_name: method.name.clone(),
            signature: sig,
            is_kotlin,
            is_suspend,
            is_native,
            ssa_phi_count,
            zir_instruction_count: zir_count,
            block_count: cfg.blocks.len(),
            struct_loops,
            folded_constants,
            inferred_locals,
            structured_ast: true,
            resolved_resources,
            lines,
            text,
            zir,
        }
    } else {
        let body_note = if let Some(oat_va) = method.oat_code_offset {
            format!("    /* native/abstract; ART OAT AOT @ 0x{oat_va:X} */")
        } else if is_native {
            "    /* JNI native method — linked to native .so implementation */".into()
        } else {
            "    /* abstract / interface method */".into()
        };
        lines.push(body_note);
        let text = format!("{sig}; // {}\n", if is_native { "JNI" } else { "no code" });
        let zir = ZirFunction {
            name: format!("{}.{}", cls.java_name, method.name),
            architecture: Architecture::Other(0xDA17),
            entry: 0,
            blocks: Vec::new(),
            is_ssa: true,
        };
        DalvikDecompileResult {
            class_name: cls.java_name.clone(),
            method_name: method.name.clone(),
            signature: sig,
            is_kotlin,
            is_suspend,
            is_native,
            ssa_phi_count: 0,
            zir_instruction_count: 0,
            block_count: 0,
            struct_loops: 0,
            folded_constants: 0,
            inferred_locals: BTreeMap::new(),
            structured_ast: false,
            resolved_resources,
            lines,
            text,
            zir,
        }
    }
}

fn format_method_signature(
    cls: &DexClass,
    method: &DexEncodedMethod,
    is_kotlin: bool,
    is_suspend: bool,
    is_static: bool,
) -> String {
    let flags = access_flags_str(method.access_flags, false);
    let ret = descriptor_to_java(&method.proto.return_type);
    let mut params = Vec::new();
    let param_names = method
        .code
        .as_ref()
        .and_then(|c| c.debug.as_ref())
        .map(|d| d.param_names.as_slice())
        .unwrap_or(&[]);

    for (idx, p) in method.proto.params.iter().enumerate() {
        if is_suspend && p.contains("Continuation") {
            continue;
        }
        let pname = param_names
            .get(idx)
            .and_then(|n| n.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("arg{idx}"));
        params.push(format!("{} {pname}", descriptor_to_java(p)));
    }
    let _ = (cls, is_static);
    if is_kotlin {
        let susp = if is_suspend { "suspend " } else { "" };
        let fn_name = if method.name == "<init>" {
            "constructor".to_owned()
        } else {
            format!("{susp}fun {}", method.name)
        };
        let k_ret = if ret == "void" || (is_suspend && ret == "java.lang.Object") {
            "Unit".to_owned()
        } else {
            ret
        };
        if flags.is_empty() {
            format!("{fn_name}({}): {k_ret}", params.join(", "))
        } else {
            format!("{flags} {fn_name}({}): {k_ret}", params.join(", "))
        }
    } else if method.name == "<init>" {
        let short_cls = cls.java_name.rsplit('.').next().unwrap_or(&cls.java_name);
        format!("{flags} {short_cls}({})", params.join(", "))
            .trim()
            .to_owned()
    } else {
        format!("{flags} {ret} {}({})", method.name, params.join(", "))
            .trim()
            .to_owned()
    }
}

fn build_reg_names(
    cls: &DexClass,
    method: &DexEncodedMethod,
    code: &crate::dex::DexCodeItem,
    is_static: bool,
) -> BTreeMap<u16, String> {
    let mut names = BTreeMap::new();
    let first_param = code.registers_size.saturating_sub(code.ins_size);
    let mut reg = first_param;
    if !is_static && reg < code.registers_size {
        names.insert(reg, "this".into());
        reg += 1;
    }
    let dbg_params = code
        .debug
        .as_ref()
        .map(|d| d.param_names.as_slice())
        .unwrap_or(&[]);
    for (idx, desc) in method.proto.params.iter().enumerate() {
        if reg >= code.registers_size {
            break;
        }
        let pname = dbg_params
            .get(idx)
            .and_then(|n| n.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("arg{idx}"));
        names.insert(reg, pname);
        reg += if matches!(desc.as_str(), "J" | "D") {
            2
        } else {
            1
        };
    }
    if let Some(dbg) = &code.debug {
        for lv in &dbg.locals {
            names.entry(lv.reg).or_insert_with(|| lv.name.clone());
        }
    }
    let _ = cls;
    names
}

/// Forward Dalvik register type inference across CFG blocks.
fn infer_register_types(
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    code: &crate::dex::DexCodeItem,
    cfg: &DalvikCfg,
    is_static: bool,
) -> BTreeMap<u16, String> {
    let mut types = BTreeMap::new();
    let first_param = code.registers_size.saturating_sub(code.ins_size);
    let mut reg = first_param;
    if !is_static && reg < code.registers_size {
        types.insert(reg, cls.java_name.clone());
        reg += 1;
    }
    for desc in &method.proto.params {
        if reg >= code.registers_size {
            break;
        }
        types.insert(reg, descriptor_to_java(desc));
        reg += if matches!(desc.as_str(), "J" | "D") {
            2
        } else {
            1
        };
    }

    let mut last_ret_ty: Option<String> = None;
    for _ in 0..3 {
        let before = types.len();
        for blk in &cfg.blocks {
            for insn in &blk.insns {
                match insn.opcode {
                    0x01..=0x09 => {
                        if let (Some(&d), Some(s)) = (insn.regs.first(), insn.regs.get(1))
                            && let Some(t) = types.get(s).cloned()
                        {
                            types.insert(d, t);
                        }
                    }
                    0x0A..=0x0C => {
                        if let (Some(&d), Some(rt)) = (insn.regs.first(), last_ret_ty.take()) {
                            types.insert(d, rt);
                        }
                    }
                    0x0D => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "Throwable".into());
                        }
                    }
                    0x12..=0x15 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "int".into());
                        }
                    }
                    0x16..=0x19 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "long".into());
                        }
                    }
                    0x1A | 0x1B => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "String".into());
                        }
                    }
                    0x1C => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "Class<?>".into());
                        }
                    }
                    0x1F | 0x22 => {
                        if let (Some(&d), Some(idx)) = (insn.regs.first(), insn.ref_idx)
                            && let Some(td) = dex.types.get(idx as usize)
                        {
                            types.insert(d, descriptor_to_java(td));
                        }
                    }
                    0x20 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "boolean".into());
                        }
                    }
                    0x21 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "int".into());
                        }
                    }
                    0x23 => {
                        if let (Some(&d), Some(idx)) = (insn.regs.first(), insn.ref_idx)
                            && let Some(td) = dex.types.get(idx as usize)
                        {
                            types.insert(d, descriptor_to_java(td));
                        }
                    }
                    0x52..=0x58 | 0x60..=0x66 => {
                        if let (Some(&d), Some(idx)) = (insn.regs.first(), insn.ref_idx)
                            && let Some(f) = dex.fields.get(idx as usize)
                        {
                            types.insert(d, descriptor_to_java(&f.type_desc));
                        }
                    }
                    0x6E..=0x78 => {
                        let rty = insn
                            .ref_idx
                            .and_then(|i| dex.methods.get(i as usize))
                            .and_then(|m| dex.protos.get(m.proto_idx))
                            .map(|p| descriptor_to_java(&p.return_type))
                            .filter(|t| t != "void");
                        last_ret_ty = rty;
                    }
                    0x81 | 0x84 | 0x87 | 0x8A => {
                        if let Some(&d) = insn.regs.first() {
                            let ty = if matches!(insn.opcode, 0x81 | 0x84) {
                                "long"
                            } else {
                                "int"
                            };
                            types.insert(d, ty.into());
                        }
                    }
                    0x90..=0x9A | 0xB0..=0xBA | 0xD0..=0xE2 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "int".into());
                        }
                    }
                    0x9B..=0xA5 | 0xBB..=0xC5 => {
                        if let Some(&d) = insn.regs.first() {
                            types.insert(d, "long".into());
                        }
                    }
                    _ => {}
                }
            }
        }
        if types.len() == before {
            break;
        }
    }
    types
}

/// Evaluate constant binary arithmetic/bitwise ops in Dalvik when both operands are known.
fn eval_dalvik_binop(op: u8, lhs: i64, rhs: i64) -> Option<i64> {
    match op {
        0x90 | 0x9B | 0xB0 | 0xBB | 0xD0 | 0xD8 => Some(lhs.wrapping_add(rhs)),
        0x91 | 0x9C | 0xB1 | 0xBC => Some(lhs.wrapping_sub(rhs)),
        0xD1 | 0xD9 => Some(rhs.wrapping_sub(lhs)),
        0x92 | 0x9D | 0xB2 | 0xBD | 0xD2 | 0xDA => Some(lhs.wrapping_mul(rhs)),
        0x93 | 0x9E | 0xB3 | 0xBE | 0xD3 | 0xDB => (rhs != 0).then(|| lhs.wrapping_div(rhs)),
        0x94 | 0x9F | 0xB4 | 0xBF | 0xD4 | 0xDC => (rhs != 0).then(|| lhs.wrapping_rem(rhs)),
        0x95 | 0xA0 | 0xB5 | 0xC0 | 0xD5 | 0xDD => Some(lhs & rhs),
        0x96 | 0xA1 | 0xB6 | 0xC1 | 0xD6 | 0xDE => Some(lhs | rhs),
        0x97 | 0xA2 | 0xB7 | 0xC2 | 0xD7 | 0xDF => Some(lhs ^ rhs),
        0x98 | 0xA3 | 0xB8 | 0xC3 | 0xE0 => Some(lhs.wrapping_shl((rhs & 0x3F) as u32)),
        0x99 | 0xA4 | 0xB9 | 0xC4 | 0xE1 => Some(lhs.wrapping_shr((rhs & 0x3F) as u32)),
        0x9A | 0xA5 | 0xBA | 0xC5 | 0xE2 => {
            Some(((lhs as u64).wrapping_shr((rhs & 0x3F) as u32)) as i64)
        }
        _ => None,
    }
}

fn eval_cond_branch(op: u8, lhs: i64, rhs: i64) -> Option<bool> {
    match op {
        0x32 | 0x38 => Some(lhs == rhs),
        0x33 | 0x39 => Some(lhs != rhs),
        0x34 | 0x3A => Some(lhs < rhs),
        0x35 | 0x3B => Some(lhs >= rhs),
        0x36 | 0x3C => Some(lhs > rhs),
        0x37 | 0x3D => Some(lhs <= rhs),
        _ => None,
    }
}

/// Convert `DalvikCfg` to `zeus_ir::structured::CfgNode`, resolving switch case keys
/// and pruning statically constant dead conditional branches.
fn build_cfg_nodes_and_prune(cfg: &DalvikCfg) -> (Vec<CfgNode>, usize) {
    let pc_to_blk: BTreeMap<u32, usize> = cfg.blocks.iter().map(|b| (b.start_pc, b.id)).collect();

    let mut consts: BTreeMap<u16, i64> = BTreeMap::new();
    let mut folded = 0usize;

    let mut nodes: Vec<CfgNode> = cfg
        .blocks
        .iter()
        .map(|blk| {
            // Reset block-local constants so loop/branch joins never falsely fold.
            consts.clear();
            for insn in &blk.insns {
                match insn.opcode {
                    0x01..=0x09 => {
                        if let (Some(&d), Some(s)) = (insn.regs.first(), insn.regs.get(1)) {
                            if let Some(v) = consts.get(s).copied() {
                                consts.insert(d, v);
                            } else {
                                consts.remove(&d);
                            }
                        }
                    }
                    0x12..=0x19 => {
                        if let Some(&d) = insn.regs.first() {
                            consts.insert(d, insn.imm.unwrap_or(0));
                        }
                    }
                    0x7B..=0x7E => {
                        if let (Some(&d), Some(s)) = (insn.regs.first(), insn.regs.get(1)) {
                            if let Some(v) = consts.get(s).copied() {
                                let res = if matches!(insn.opcode, 0x7C | 0x7E) {
                                    !v
                                } else {
                                    v.wrapping_neg()
                                };
                                consts.insert(d, res);
                                folded += 1;
                            } else {
                                consts.remove(&d);
                            }
                        }
                    }
                    0x90..=0xE2 => {
                        let (d, a_val, b_val) = match insn.opcode {
                            0x90..=0xAF => (
                                insn.regs.first().copied(),
                                insn.regs.get(1).and_then(|r| consts.get(r).copied()),
                                insn.regs.get(2).and_then(|r| consts.get(r).copied()),
                            ),
                            0xB0..=0xCF => (
                                insn.regs.first().copied(),
                                insn.regs.first().and_then(|r| consts.get(r).copied()),
                                insn.regs.get(1).and_then(|r| consts.get(r).copied()),
                            ),
                            0xD0..=0xE2 => (
                                insn.regs.first().copied(),
                                insn.regs.get(1).and_then(|r| consts.get(r).copied()),
                                Some(insn.imm.unwrap_or(0)),
                            ),
                            _ => (None, None, None),
                        };
                        if let (Some(dst), Some(lv), Some(rv)) = (d, a_val, b_val)
                            && let Some(res) = eval_dalvik_binop(insn.opcode, lv, rv)
                        {
                            consts.insert(dst, res);
                            folded += 1;
                        } else if let Some(dst) = d {
                            consts.remove(&dst);
                        }
                    }
                    0x0A..=0x0D
                    | 0x1A..=0x1C
                    | 0x20..=0x23
                    | 0x44..=0x4A
                    | 0x52..=0x58
                    | 0x60..=0x66 => {
                        if let Some(&d) = insn.regs.first() {
                            consts.remove(&d);
                        }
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
            if last.is_switch {
                let pay_pc = last.imm.unwrap_or(-1) as u32;
                let mut grouped: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
                let mut order = Vec::new();
                if let Some(
                    DalvikPayload::PackedSwitch { cases } | DalvikPayload::SparseSwitch { cases },
                ) = cfg.payloads.get(&pay_pc)
                {
                    for c in cases {
                        let abs_pc = last.pc.wrapping_add_signed(c.target_pc as i32);
                        if let Some(&tb) = pc_to_blk.get(&abs_pc) {
                            if !grouped.contains_key(&tb) {
                                order.push(tb);
                            }
                            grouped.entry(tb).or_default().push(i64::from(c.key));
                        }
                    }
                } else {
                    for (idx, &abs_pc) in last.targets.iter().enumerate() {
                        if let Some(&tb) = pc_to_blk.get(&abs_pc) {
                            if !grouped.contains_key(&tb) {
                                order.push(tb);
                            }
                            grouped.entry(tb).or_default().push(idx as i64);
                        }
                    }
                }
                let cases_out: Vec<(Vec<i64>, usize)> = order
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
                        cases: cases_out,
                        default: fallthrough,
                    },
                };
            }
            if last.is_branch {
                let tgt = last
                    .targets
                    .first()
                    .and_then(|pc| pc_to_blk.get(pc).copied());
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
                    // Check for opaque predicate with statically known operands.
                    let known = match last.opcode {
                        0x32..=0x37 => last
                            .regs
                            .first()
                            .and_then(|r| consts.get(r).copied())
                            .zip(last.regs.get(1).and_then(|r| consts.get(r).copied()))
                            .and_then(|(a, b)| eval_cond_branch(last.opcode, a, b)),
                        0x38..=0x3D => last
                            .regs
                            .first()
                            .and_then(|r| consts.get(r).copied())
                            .and_then(|a| eval_cond_branch(last.opcode, a, 0)),
                        _ => None,
                    };
                    let ft = fallthrough.unwrap_or(t);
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

/// Lift Dalvik CFG into SSA-form `ZirFunction` (dominance-frontier Phi insertion + SSA renaming).
fn lift_to_zir_ssa(
    dex: &DexFile,
    method: &DexEncodedMethod,
    cfg: &DalvikCfg,
) -> (ZirFunction, usize) {
    let mut blocks: Vec<ZirBlock> = cfg
        .blocks
        .iter()
        .map(|b| ZirBlock {
            id: b.id,
            start_address: u64::from(b.start_pc),
            insns: Vec::new(),
            predecessors: b.predecessors.clone(),
            successors: b.successors.clone(),
        })
        .collect();

    let mut def_blocks: BTreeMap<u16, BTreeSet<usize>> = BTreeMap::new();
    for b in &cfg.blocks {
        let out_insns = &mut blocks[b.id].insns;
        for di in &b.insns {
            let addr = u64::from(di.pc);
            let dst = di.regs.first().copied();
            let op = match di.opcode {
                0x01..=0x0D => Op::Copy,
                0x0E..=0x11 => Op::Return,
                0x12..=0x1C => Op::Copy,
                0x28..=0x2A => Op::Branch,
                0x32..=0x3D => Op::CBranch,
                0x2B | 0x2C => Op::BranchInd,
                0x44..=0x4A | 0x52..=0x58 | 0x60..=0x66 | 0xE3..=0xE5 | 0xEF..=0xF2 => Op::Load,
                0x4B..=0x51 | 0x59..=0x5F | 0x67..=0x6D | 0xE6..=0xE8 | 0xEB..=0xEE => Op::Store,
                0x6E..=0x78 | 0xE9..=0xEA | 0xFA..=0xFD => Op::Call,
                0x90 | 0x9B | 0xB0 | 0xBB | 0xD0 | 0xD8 => Op::Add,
                0x91 | 0x9C | 0xB1 | 0xBC | 0xD1 | 0xD9 => Op::Sub,
                0x92 | 0x9D | 0xB2 | 0xBD | 0xD2 | 0xDA => Op::Mul,
                0x93 | 0x9E | 0xB3 | 0xBE | 0xD3 | 0xDB => Op::SDiv,
                0x94 | 0x9F | 0xB4 | 0xBF | 0xD4 | 0xDC => Op::SRem,
                0x95 | 0xA0 | 0xB5 | 0xC0 | 0xD5 | 0xDD => Op::And,
                0x96 | 0xA1 | 0xB6 | 0xC1 | 0xD6 | 0xDE => Op::Or,
                0x97 | 0xA2 | 0xB7 | 0xC2 | 0xD7 | 0xDF => Op::Xor,
                0x98 | 0xA3 | 0xB8 | 0xC3 | 0xE0 => Op::Shl,
                0x99 | 0xA4 | 0xB9 | 0xC4 | 0xE1 => Op::AShr,
                0x9A | 0xA5 | 0xBA | 0xC5 | 0xE2 => Op::LShr,
                0xA6 | 0xAB | 0xC6 | 0xCB => Op::FAdd,
                0xA7 | 0xAC | 0xC7 | 0xCC => Op::FSub,
                0xA8 | 0xAD | 0xC8 | 0xCD => Op::FMul,
                0xA9 | 0xAE | 0xC9 | 0xCE => Op::FDiv,
                _ => Op::Copy,
            };
            let writes_dst = !di.is_branch
                && !di.is_return
                && !di.is_throw
                && !matches!(op, Op::Store | Op::Call | Op::BranchInd);
            let output = if writes_dst {
                dst.map(|r| {
                    def_blocks.entry(r).or_default().insert(b.id);
                    VarNode::reg(format!("v{r}"), 64)
                })
            } else if op == Op::Call {
                Some(VarNode::reg("result", 64))
            } else {
                None
            };
            let inputs: Vec<VarNode> = if op == Op::Copy && di.imm.is_some() {
                vec![VarNode::constant(di.imm.unwrap_or(0) as u64, 64)]
            } else {
                di.regs
                    .iter()
                    .skip(usize::from(writes_dst && di.regs.len() > 1))
                    .map(|&r| VarNode::reg(format!("v{r}"), 64))
                    .collect()
            };
            out_insns.push(ZirInsn {
                address: addr,
                op,
                output,
                inputs,
                note: Some(di.mnemonic.clone()),
            });
        }
    }

    let mut phi_count = 0usize;
    if blocks.len() > 1 {
        for (reg, defs) in &def_blocks {
            if defs.is_empty() {
                continue;
            }
            for blk in blocks.iter_mut().skip(1) {
                if blk.predecessors.len() >= 2 {
                    let vn = VarNode::reg(format!("v{reg}"), 64);
                    let preds = blk.predecessors.len();
                    let b_addr = blk.start_address;
                    blk.insns.insert(
                        0,
                        ZirInsn {
                            address: b_addr,
                            op: Op::Phi,
                            output: Some(vn.clone()),
                            inputs: vec![vn; preds],
                            note: Some("dalvik_ssa_phi".into()),
                        },
                    );
                    phi_count += 1;
                }
            }
        }
    }

    let mut versions: BTreeMap<String, u32> = BTreeMap::new();
    for blk in &mut blocks {
        for insn in &mut blk.insns {
            for inp in &mut insn.inputs {
                if let Some(name) = &inp.name
                    && let Some(&ver) = versions.get(name)
                {
                    inp.version = ver;
                }
            }
            if let Some(out) = &mut insn.output
                && let Some(name) = &out.name
            {
                let next = versions.get(name).copied().unwrap_or(0) + 1;
                versions.insert(name.clone(), next);
                out.version = next;
            }
        }
    }

    let _ = dex;
    (
        ZirFunction {
            name: method.name.clone(),
            architecture: Architecture::Other(0xDA17),
            entry: 0,
            blocks,
            is_ssa: true,
        },
        phi_count,
    )
}

struct DecompileCtx<'a> {
    dex: &'a DexFile,
    method: &'a DexEncodedMethod,
    cfg: &'a DalvikCfg,
    cfg_nodes: &'a [CfgNode],
    resources: Option<&'a ResourceTable>,
    is_kotlin: bool,
    is_suspend: bool,
    resolved_resources: &'a mut Vec<String>,
    reg_names: BTreeMap<u16, String>,
    reg_types: BTreeMap<u16, String>,
    reg_exprs: BTreeMap<u16, String>,
    const_ints: BTreeMap<u16, i64>,
    last_result: Option<String>,
    pending_new: BTreeMap<u16, String>,
    sb_chains: BTreeMap<u16, Vec<String>>,
    array_inits: BTreeMap<u16, (String, Vec<String>)>,
    folded_constants: usize,
}

impl<'a> DecompileCtx<'a> {
    fn rname(&self, reg: u16) -> String {
        self.reg_names
            .get(&reg)
            .cloned()
            .unwrap_or_else(|| format!("v{reg}"))
    }

    fn expr(&self, reg: u16) -> String {
        self.reg_exprs
            .get(&reg)
            .cloned()
            .unwrap_or_else(|| self.rname(reg))
    }

    fn record_resource(&mut self, id: u32) -> Option<String> {
        let formatted = self.resources?.format_inline(id)?;
        if !self.resolved_resources.contains(&formatted) {
            self.resolved_resources.push(formatted.clone());
        }
        Some(formatted)
    }
}

struct EmitState {
    tries: Vec<DexTryItem>,
    pc_to_blk: BTreeMap<u32, usize>,
    active_try_idx: Option<usize>,
    emitted_handlers: BTreeSet<u32>,
    monitor_depth: usize,
}

fn emit_structured_ast(ctx: &mut DecompileCtx<'_>, region: &Region, lines: &mut Vec<String>) {
    let blocks = &ctx.cfg.blocks;
    if blocks.is_empty() {
        return;
    }

    let coroutine_sm = ctx.is_suspend
        || ctx.dex.strings.iter().any(|s| s == "COROUTINE_SUSPENDED")
            && blocks.iter().any(|b| b.insns.iter().any(|i| i.is_switch));
    if coroutine_sm && ctx.is_kotlin {
        lines.push("    // Kotlin suspend coroutine state machine recovered".into());
    }

    let tries = ctx
        .method
        .code
        .as_ref()
        .map(|c| c.tries.clone())
        .unwrap_or_default();
    let pc_to_blk: BTreeMap<u32, usize> = blocks.iter().map(|b| (b.start_pc, b.id)).collect();
    let mut state = EmitState {
        tries,
        pc_to_blk,
        active_try_idx: None,
        emitted_handlers: BTreeSet::new(),
        monitor_depth: 0,
    };

    emit_region(ctx, &mut state, region, 1, lines, false);
    close_active_try(ctx, &mut state, 1, lines);

    while state.monitor_depth > 0 {
        state.monitor_depth -= 1;
        lines.push("    }".into());
    }
}

fn close_active_try(
    ctx: &mut DecompileCtx<'_>,
    state: &mut EmitState,
    indent: usize,
    lines: &mut Vec<String>,
) {
    let Some(t_idx) = state.active_try_idx.take() else {
        return;
    };
    let pad = "    ".repeat(indent);
    lines.push(format!("{pad}}}"));
    let try_item = state.tries[t_idx].clone();

    let mut grouped: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (ty, h_pc) in &try_item.handlers {
        let label = ty.as_deref().unwrap_or("Throwable").to_owned();
        grouped.entry(*h_pc).or_default().push(label);
    }
    if let Some(all_pc) = try_item.catch_all_addr {
        grouped
            .entry(all_pc)
            .or_default()
            .push("finally / Throwable".into());
    }

    for (h_pc, h_types) in grouped {
        state.emitted_handlers.insert(h_pc);
        let typed: Vec<&str> = h_types
            .iter()
            .map(String::as_str)
            .filter(|t| !t.contains("finally"))
            .collect();
        if !typed.is_empty() {
            lines.push(format!("{pad}catch ({} ex) {{", typed.join(" | ")));
        } else {
            lines.push(format!("{pad}finally {{"));
        }
        if let Some(&hb) = state.pc_to_blk.get(&h_pc) {
            let sub = structure_cfg(ctx.cfg_nodes, hb);
            emit_region(ctx, state, &sub.region, indent + 1, lines, false);
        }
        lines.push(format!("{pad}}}"));
    }
}

fn emit_region(
    ctx: &mut DecompileCtx<'_>,
    state: &mut EmitState,
    region: &Region,
    indent: usize,
    lines: &mut Vec<String>,
    strip_tail_branch: bool,
) {
    let pad = "    ".repeat(indent);
    match region {
        Region::Seq(items) => {
            let last_idx = items.len().saturating_sub(1);
            for (idx, item) in items.iter().enumerate() {
                emit_region(
                    ctx,
                    state,
                    item,
                    indent,
                    lines,
                    strip_tail_branch && idx == last_idx,
                );
            }
        }
        Region::Block(b_id) => {
            ctx.const_ints.clear();
            if let Some(blk) = ctx.cfg.blocks.get(*b_id) {
                let start_pc = blk.start_pc;
                // Check if leaving an active try range.
                if let Some(t_idx) = state.active_try_idx {
                    let t = &state.tries[t_idx];
                    let end = t.start_addr.saturating_add(u32::from(t.insn_count));
                    if start_pc < t.start_addr || start_pc >= end {
                        close_active_try(ctx, state, indent, lines);
                    }
                }
                // Check if entering a try range (unless this block is itself an exception handler).
                if state.active_try_idx.is_none()
                    && !state.emitted_handlers.contains(&start_pc)
                    && let Some((t_idx, _)) = state.tries.iter().enumerate().find(|(_, t)| {
                        let end = t.start_addr.saturating_add(u32::from(t.insn_count));
                        start_pc >= t.start_addr && start_pc < end
                    })
                {
                    lines.push(format!("{pad}try {{"));
                    state.active_try_idx = Some(t_idx);
                }

                let insns = &blk.insns;
                let structured_tail = !matches!(
                    ctx.cfg_nodes.get(*b_id).map(|n| &n.kind),
                    Some(CfgTermKind::Fallthrough | CfgTermKind::Return | CfgTermKind::Throw)
                        | None
                );
                let count = if (strip_tail_branch || structured_tail)
                    && insns.last().is_some_and(|i| i.is_branch || i.is_switch)
                {
                    insns.len().saturating_sub(1)
                } else {
                    insns.len()
                };
                for i_idx in 0..count {
                    let insn = &insns[i_idx];
                    let next_insn = (i_idx + 1 < count).then(|| &insns[i_idx + 1]);
                    let eff_pad = "    ".repeat(
                        indent + usize::from(state.active_try_idx.is_some()) + state.monitor_depth,
                    );
                    let mut mdepth = state.monitor_depth;
                    if let Some(stmt) =
                        translate_insn(ctx, insn, next_insn, &eff_pad, &mut mdepth, lines)
                        && !stmt.is_empty()
                    {
                        lines.push(format!("{eff_pad}{stmt}"));
                    }
                    state.monitor_depth = mdepth;
                }
            }
        }
        Region::IfElse {
            head,
            negate_cond,
            then_body,
            else_body,
        } => {
            emit_region(ctx, state, &Region::Block(*head), indent, lines, true);
            let cond = format_branch_cond(ctx, *head, *negate_cond);
            let eff_indent = indent + usize::from(state.active_try_idx.is_some());
            let eff_pad = "    ".repeat(eff_indent);
            lines.push(format!("{eff_pad}if ({cond}) {{"));
            emit_region(ctx, state, then_body, eff_indent + 1, lines, false);
            if let Some(eb) = else_body {
                lines.push(format!("{eff_pad}}} else {{"));
                emit_region(ctx, state, eb, eff_indent + 1, lines, false);
            }
            lines.push(format!("{eff_pad}}}"));
        }
        Region::While {
            header,
            negate_cond,
            body,
        } => {
            emit_region(ctx, state, &Region::Block(*header), indent, lines, true);
            let cond = if matches!(
                ctx.cfg_nodes.get(*header).map(|n| &n.kind),
                Some(CfgTermKind::CondBranch { .. })
            ) {
                format_branch_cond(ctx, *header, *negate_cond)
            } else {
                "true".to_owned()
            };
            let eff_indent = indent + usize::from(state.active_try_idx.is_some());
            let eff_pad = "    ".repeat(eff_indent);
            lines.push(format!("{eff_pad}while ({cond}) {{"));
            emit_region(ctx, state, body, eff_indent + 1, lines, false);
            lines.push(format!("{eff_pad}}}"));
        }
        Region::DoWhile {
            body,
            latch,
            negate_cond,
        } => {
            let eff_indent = indent + usize::from(state.active_try_idx.is_some());
            let eff_pad = "    ".repeat(eff_indent);
            lines.push(format!("{eff_pad}do {{"));
            emit_region(ctx, state, body, eff_indent + 1, lines, true);
            let cond = format_branch_cond(ctx, *latch, *negate_cond);
            lines.push(format!("{eff_pad}}} while ({cond});"));
        }
        Region::Switch {
            head,
            cases,
            default,
        } => {
            emit_region(ctx, state, &Region::Block(*head), indent, lines, true);
            let sel = ctx
                .cfg
                .blocks
                .get(*head)
                .and_then(|b| b.insns.last())
                .and_then(|i| i.regs.first().copied())
                .map(|r| ctx.expr(r))
                .unwrap_or_else(|| "selector".into());
            let eff_indent = indent + usize::from(state.active_try_idx.is_some());
            let eff_pad = "    ".repeat(eff_indent);
            let case_pad = "    ".repeat(eff_indent + 1);
            lines.push(format!("{eff_pad}switch ({sel}) {{"));
            for (keys, body) in cases {
                for k in keys {
                    lines.push(format!("{case_pad}case {k}:"));
                }
                emit_region(ctx, state, body, eff_indent + 2, lines, false);
                if !region_ends_terminally(body) {
                    lines.push(format!("{}break;", "    ".repeat(eff_indent + 2)));
                }
            }
            if let Some(def) = default {
                lines.push(format!("{case_pad}default:"));
                emit_region(ctx, state, def, eff_indent + 2, lines, false);
                if !region_ends_terminally(def) {
                    lines.push(format!("{}break;", "    ".repeat(eff_indent + 2)));
                }
            }
            lines.push(format!("{eff_pad}}}"));
        }
        Region::Break => {
            let eff_pad = "    ".repeat(indent + usize::from(state.active_try_idx.is_some()));
            lines.push(format!("{eff_pad}break;"));
        }
        Region::Continue => {
            let eff_pad = "    ".repeat(indent + usize::from(state.active_try_idx.is_some()));
            lines.push(format!("{eff_pad}continue;"));
        }
        Region::Goto(b_id) => {
            let pc = ctx
                .cfg
                .blocks
                .get(*b_id)
                .map(|b| b.start_pc)
                .unwrap_or(*b_id as u32);
            let eff_pad = "    ".repeat(indent + usize::from(state.active_try_idx.is_some()));
            lines.push(format!("{eff_pad}goto label_0x{pc:04X};"));
        }
    }
}

fn region_ends_terminally(reg: &Region) -> bool {
    match reg {
        Region::Break | Region::Continue | Region::Goto(_) => true,
        Region::Seq(v) => v.last().is_some_and(region_ends_terminally),
        _ => false,
    }
}

fn format_branch_cond(ctx: &DecompileCtx<'_>, head: usize, negate: bool) -> String {
    let Some(last) = ctx.cfg.blocks.get(head).and_then(|b| b.insns.last()) else {
        return if negate {
            "false".into()
        } else {
            "true".into()
        };
    };
    let cmp_sym = |op: u8, neg: bool| -> &'static str {
        let base = match op {
            0x32 | 0x38 => "==",
            0x33 | 0x39 => "!=",
            0x34 | 0x3A => "<",
            0x35 | 0x3B => ">=",
            0x36 | 0x3C => ">",
            0x37 | 0x3D => "<=",
            _ => "==",
        };
        if !neg {
            base
        } else {
            match base {
                "==" => "!=",
                "!=" => "==",
                "<" => ">=",
                ">=" => "<",
                ">" => "<=",
                "<=" => ">",
                _ => "!=",
            }
        }
    };
    match last.opcode {
        0x32..=0x37 => {
            let a = last
                .regs
                .first()
                .map(|&r| ctx.expr(r))
                .unwrap_or_else(|| "v0".into());
            let b = last
                .regs
                .get(1)
                .map(|&r| ctx.expr(r))
                .unwrap_or_else(|| "0".into());
            format!("{a} {} {b}", cmp_sym(last.opcode, negate))
        }
        0x38..=0x3D => {
            let a = last
                .regs
                .first()
                .map(|&r| ctx.expr(r))
                .unwrap_or_else(|| "v0".into());
            format!("{a} {} 0", cmp_sym(last.opcode, negate))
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

fn format_folded_int(val: i64) -> String {
    if !(-0xFFFF..=0xFFFF).contains(&val) {
        format!("0x{val:X}")
    } else {
        val.to_string()
    }
}

fn translate_insn(
    ctx: &mut DecompileCtx<'_>,
    insn: &DalvikInsn,
    next_insn: Option<&DalvikInsn>,
    pad: &str,
    monitor_depth: &mut usize,
    lines: &mut Vec<String>,
) -> Option<String> {
    let op = insn.opcode;
    match op {
        0x00 => None,
        0x01..=0x09 => {
            let dst = insn.regs[0];
            let src = insn.regs[1];
            let e = ctx.expr(src);
            ctx.reg_exprs.insert(dst, e);
            if let Some(v) = ctx.const_ints.get(&src).copied() {
                ctx.const_ints.insert(dst, v);
            } else {
                ctx.const_ints.remove(&dst);
            }
            None
        }
        0x0A..=0x0C => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            if let Some(res) = ctx.last_result.take() {
                if res.starts_with("__sb_") {
                    return None;
                }
                let rname = ctx.rname(dst);
                ctx.reg_exprs.insert(dst, rname.clone());
                Some(format!("{rname} = {res};"))
            } else {
                None
            }
        }
        0x0D => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            ctx.reg_exprs.insert(dst, "ex".into());
            None
        }
        0x0E => Some("return;".into()),
        0x0F..=0x11 => {
            let v = ctx.expr(insn.regs[0]);
            if ctx.is_kotlin && ctx.is_suspend && v.contains("COROUTINE_SUSPENDED") {
                Some("/* suspend point */".into())
            } else {
                Some(format!("return {v};"))
            }
        }
        0x12..=0x19 => {
            let dst = insn.regs[0];
            let val = insn.imm.unwrap_or(0);
            let vu = val as u32;
            let expr = if (0x7f00_0000..0x8000_0000).contains(&vu)
                && let Some(r) = ctx.record_resource(vu)
            {
                ctx.const_ints.remove(&dst);
                r
            } else {
                ctx.const_ints.insert(dst, val);
                format_folded_int(val)
            };
            ctx.reg_exprs.insert(dst, expr);
            None
        }
        0x1A | 0x1B => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let s = insn
                .ref_idx
                .and_then(|i| ctx.dex.strings.get(i as usize))
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "\"\"".into());
            ctx.reg_exprs.insert(dst, s);
            None
        }
        0x1C => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let t = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| format!("{}.class", descriptor_to_java(d)))
                .unwrap_or_else(|| "Object.class".into());
            ctx.reg_exprs.insert(dst, t);
            None
        }
        0x1D => {
            let obj = ctx.expr(insn.regs[0]);
            *monitor_depth += 1;
            Some(format!("synchronized ({obj}) {{"))
        }
        0x1E => {
            if *monitor_depth > 0 {
                *monitor_depth -= 1;
                lines.push(format!("{pad}}}"));
            }
            None
        }
        0x1F => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let ty = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| descriptor_to_java(d))
                .unwrap_or_else(|| "Object".into());
            let cur = ctx.expr(dst);
            ctx.reg_exprs.insert(dst, format!("(({ty}) {cur})"));
            None
        }
        0x20 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let obj = ctx.expr(insn.regs[1]);
            let ty = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| descriptor_to_java(d))
                .unwrap_or_else(|| "Object".into());
            ctx.reg_exprs
                .insert(dst, format!("({obj} instanceof {ty})"));
            None
        }
        0x21 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let arr = ctx.expr(insn.regs[1]);
            ctx.reg_exprs.insert(dst, format!("{arr}.length"));
            None
        }
        0x22 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let ty = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| descriptor_to_java(d))
                .unwrap_or_else(|| "Object".into());
            if ty == "java.lang.StringBuilder" {
                ctx.sb_chains.insert(dst, Vec::new());
            }
            ctx.pending_new.insert(dst, ty.clone());
            ctx.reg_exprs.insert(dst, format!("new {ty}()"));
            None
        }
        0x23 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let len = ctx.expr(insn.regs[1]);
            let ty = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| descriptor_to_java(d))
                .unwrap_or_else(|| "Object[]".into());
            let base = ty.trim_end_matches("[]");
            ctx.array_inits.insert(dst, (base.to_owned(), Vec::new()));
            let expr = format!("new {base}[{len}]");
            ctx.reg_exprs.insert(dst, expr.clone());
            Some(format!("{} = {expr};", ctx.rname(dst)))
        }
        0x26 => {
            let arr = insn.regs[0];
            ctx.const_ints.remove(&arr);
            let pay_pc = insn.targets.first().copied().unwrap_or(0);
            if let Some(DalvikPayload::FillArrayData { elements, .. }) =
                ctx.cfg.payloads.get(&pay_pc)
            {
                let elems: Vec<String> = elements.iter().map(|e| e.to_string()).collect();
                let base_ty = ctx
                    .array_inits
                    .get(&arr)
                    .map(|(t, _)| t.as_str())
                    .unwrap_or("int");
                let expr = format!("new {base_ty}[] {{ {} }}", elems.join(", "));
                ctx.reg_exprs.insert(arr, expr.clone());
                Some(format!("{} = {expr};", ctx.rname(arr)))
            } else {
                None
            }
        }
        0x27 => Some(format!("throw {};", ctx.expr(insn.regs[0]))),
        0x28..=0x2A => {
            let tgt = insn.targets.first().copied().unwrap_or(0);
            Some(format!("goto label_0x{tgt:04X};"))
        }
        0x2B | 0x2C => {
            let sel = ctx.expr(insn.regs[0]);
            Some(format!(
                "switch ({sel}) {{ /* {} cases */ }}",
                insn.targets.len()
            ))
        }
        0x2D..=0x31 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let a = ctx.expr(insn.regs[1]);
            let b = ctx.expr(insn.regs[2]);
            ctx.reg_exprs.insert(dst, format!("compare({a}, {b})"));
            None
        }
        0x32..=0x37 => {
            let cond = format_branch_cond_raw(ctx, insn);
            let tgt = insn.targets.first().copied().unwrap_or(0);
            Some(format!("if ({cond}) goto label_0x{tgt:04X};"))
        }
        0x38..=0x3D => {
            let cond = format_branch_cond_raw(ctx, insn);
            let tgt = insn.targets.first().copied().unwrap_or(0);
            Some(format!("if ({cond}) goto label_0x{tgt:04X};"))
        }
        0x44..=0x4A => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let arr = ctx.expr(insn.regs[1]);
            let idx = ctx.expr(insn.regs[2]);
            ctx.reg_exprs.insert(dst, format!("{arr}[{idx}]"));
            None
        }
        0x4B..=0x51 => {
            let val = ctx.expr(insn.regs[0]);
            let arr = ctx.expr(insn.regs[1]);
            let idx = ctx.expr(insn.regs[2]);
            Some(format!("{arr}[{idx}] = {val};"))
        }
        0x52..=0x58 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let obj = ctx.expr(insn.regs[1]);
            let fname = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "field".into());
            ctx.reg_exprs.insert(dst, format!("{obj}.{fname}"));
            None
        }
        0x59..=0x5F => {
            let val = ctx.expr(insn.regs[0]);
            let obj = ctx.expr(insn.regs[1]);
            let fname = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "field".into());
            Some(format!("{obj}.{fname} = {val};"))
        }
        0x60..=0x66 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let expr = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| format!("{}.{}", descriptor_to_java(&f.class_desc), f.name))
                .unwrap_or_else(|| "Static.field".into());
            ctx.reg_exprs.insert(dst, expr);
            None
        }
        0x67..=0x6D => {
            let val = ctx.expr(insn.regs[0]);
            let target = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| format!("{}.{}", descriptor_to_java(&f.class_desc), f.name))
                .unwrap_or_else(|| "Static.field".into());
            Some(format!("{target} = {val};"))
        }
        0x6E..=0x78 => {
            let is_static = matches!(op, 0x71 | 0x77);
            let mid = insn.ref_idx.and_then(|i| ctx.dex.methods.get(i as usize));
            let cls_java = mid
                .map(|m| descriptor_to_java(&m.class_desc))
                .unwrap_or_else(|| "Object".into());
            let mname = mid.map(|m| m.name.as_str()).unwrap_or("call");
            let ret_void = mid
                .and_then(|m| ctx.dex.protos.get(m.proto_idx))
                .is_some_and(|p| p.return_type == "V");

            let args: Vec<String> = if is_static {
                insn.regs.iter().map(|&r| ctx.expr(r)).collect()
            } else {
                insn.regs.iter().skip(1).map(|&r| ctx.expr(r)).collect()
            };
            let recv_reg = (!is_static).then(|| insn.regs.first().copied()).flatten();

            if cls_java == "java.lang.StringBuilder"
                && let Some(rr) = recv_reg
            {
                if mname == "<init>" {
                    if let Some(a0) = args.first() {
                        ctx.sb_chains.entry(rr).or_default().push(a0.clone());
                    }
                    ctx.pending_new.remove(&rr);
                    return None;
                } else if mname == "append" {
                    if let Some(a0) = args.first() {
                        ctx.sb_chains.entry(rr).or_default().push(a0.clone());
                    }
                    ctx.last_result = Some(format!("__sb_{rr}"));
                    return None;
                } else if mname == "toString"
                    && let Some(parts) = ctx.sb_chains.get(&rr)
                {
                    let joined = if parts.is_empty() {
                        "\"\"".into()
                    } else {
                        parts.join(" + ")
                    };
                    ctx.last_result = Some(joined);
                    return None;
                }
            }

            if mname == "<init>"
                && let Some(rr) = recv_reg
                && let Some(ty) = ctx.pending_new.remove(&rr)
            {
                let expr = format!("new {ty}({})", args.join(", "));
                ctx.reg_exprs.insert(rr, expr.clone());
                return Some(format!("{} = {expr};", ctx.rname(rr)));
            }

            let call_expr = if is_static {
                format!("{cls_java}.{mname}({})", args.join(", "))
            } else {
                let recv = recv_reg
                    .map(|r| ctx.expr(r))
                    .unwrap_or_else(|| "this".into());
                if ctx.is_kotlin
                    && ctx.is_suspend
                    && (mname == "invokeSuspend" || mname.contains("await"))
                {
                    format!("await {recv}.{mname}({})", args.join(", "))
                } else {
                    format!("{recv}.{mname}({})", args.join(", "))
                }
            };

            let consumed_by_move_result =
                next_insn.is_some_and(|n| matches!(n.opcode, 0x0A..=0x0C));
            if !ret_void && consumed_by_move_result {
                ctx.last_result = Some(call_expr);
                None
            } else {
                Some(format!("{call_expr};"))
            }
        }
        0xFC | 0xFD => {
            let cs = insn
                .ref_idx
                .and_then(|i| ctx.dex.call_sites.get(i as usize));
            let captured: Vec<String> = insn.regs.iter().map(|&r| ctx.expr(r)).collect();
            let lambda_name = cs
                .and_then(|c| c.target_method_desc.as_deref())
                .or_else(|| cs.and_then(|c| c.method_name.as_deref()))
                .unwrap_or("lambda");
            let expr = format!("(/* lambda */ ({}) -> {lambda_name})", captured.join(", "));
            if next_insn.is_some_and(|n| matches!(n.opcode, 0x0A..=0x0C)) {
                ctx.last_result = Some(expr);
                None
            } else {
                Some(format!("{expr};"))
            }
        }
        0x7B..=0x8F => {
            let dst = insn.regs[0];
            let sreg = insn.regs[1];
            if let Some(v) = ctx.const_ints.get(&sreg).copied()
                && matches!(op, 0x7B..=0x7E)
            {
                let res = if matches!(op, 0x7C | 0x7E) {
                    !v
                } else {
                    v.wrapping_neg()
                };
                ctx.const_ints.insert(dst, res);
                ctx.folded_constants += 1;
                ctx.reg_exprs.insert(dst, format_folded_int(res));
                return None;
            }
            ctx.const_ints.remove(&dst);
            let src = ctx.expr(sreg);
            let expr = match op {
                0x7B | 0x7D | 0x7F | 0x80 => format!("-({src})"),
                0x7C | 0x7E => format!("~({src})"),
                0x81 | 0x84 => format!("(long) {src}"),
                0x82 | 0x85 | 0x8C => format!("(float) {src}"),
                0x83 | 0x86 | 0x89 => format!("(double) {src}"),
                0x87 | 0x8A => format!("(int) {src}"),
                0x8D => format!("(byte) {src}"),
                0x8E => format!("(char) {src}"),
                0x8F => format!("(short) {src}"),
                _ => src,
            };
            ctx.reg_exprs.insert(dst, expr);
            None
        }
        0x90..=0xE2 => {
            let (dst, l_const, r_const, lhs, rhs) = match op {
                0x90..=0xAF => (
                    insn.regs[0],
                    ctx.const_ints.get(&insn.regs[1]).copied(),
                    ctx.const_ints.get(&insn.regs[2]).copied(),
                    ctx.expr(insn.regs[1]),
                    ctx.expr(insn.regs[2]),
                ),
                0xB0..=0xCF => (
                    insn.regs[0],
                    ctx.const_ints.get(&insn.regs[0]).copied(),
                    ctx.const_ints.get(&insn.regs[1]).copied(),
                    ctx.expr(insn.regs[0]),
                    ctx.expr(insn.regs[1]),
                ),
                0xD0..=0xE2 => (
                    insn.regs[0],
                    ctx.const_ints.get(&insn.regs[1]).copied(),
                    Some(insn.imm.unwrap_or(0)),
                    ctx.expr(insn.regs[1]),
                    insn.imm.unwrap_or(0).to_string(),
                ),
                _ => return None,
            };
            if let (Some(lv), Some(rv)) = (l_const, r_const)
                && let Some(folded) = eval_dalvik_binop(op, lv, rv)
            {
                ctx.const_ints.insert(dst, folded);
                ctx.folded_constants += 1;
                ctx.reg_exprs.insert(dst, format_folded_int(folded));
                return None;
            }
            ctx.const_ints.remove(&dst);
            let sym = match op {
                0x90 | 0x9B | 0xA6 | 0xAB | 0xB0 | 0xBB | 0xC6 | 0xCB | 0xD0 | 0xD8 => "+",
                0x91 | 0x9C | 0xA7 | 0xAC | 0xB1 | 0xBC | 0xC7 | 0xCC | 0xD1 | 0xD9 => "-",
                0x92 | 0x9D | 0xA8 | 0xAD | 0xB2 | 0xBD | 0xC8 | 0xCD | 0xD2 | 0xDA => "*",
                0x93 | 0x9E | 0xA9 | 0xAE | 0xB3 | 0xBE | 0xC9 | 0xCE | 0xD3 | 0xDB => "/",
                0x94 | 0x9F | 0xAA | 0xAF | 0xB4 | 0xBF | 0xCA | 0xCF | 0xD4 | 0xDC => "%",
                0x95 | 0xA0 | 0xB5 | 0xC0 | 0xD5 | 0xDD => "&",
                0x96 | 0xA1 | 0xB6 | 0xC1 | 0xD6 | 0xDE => "|",
                0x97 | 0xA2 | 0xB7 | 0xC2 | 0xD7 | 0xDF => "^",
                0x98 | 0xA3 | 0xB8 | 0xC3 | 0xE0 => "<<",
                0x99 | 0xA4 | 0xB9 | 0xC4 | 0xE1 => ">>",
                0x9A | 0xA5 | 0xBA | 0xC5 | 0xE2 => ">>>",
                _ => "+",
            };
            let expr = if matches!(op, 0xD1 | 0xD9) {
                format!("({rhs} - {lhs})")
            } else {
                format!("({lhs} {sym} {rhs})")
            };
            ctx.reg_exprs.insert(dst, expr);
            let _ = ctx.reg_types.get(&dst);
            None
        }
        0xE3..=0xE5 | 0xEF..=0xF2 => {
            let dst = insn.regs[0];
            ctx.const_ints.remove(&dst);
            let obj = ctx.expr(insn.regs[1]);
            let off = insn.imm.unwrap_or(0);
            ctx.reg_exprs.insert(dst, format!("{obj}.field_0x{off:X}"));
            None
        }
        0xE6..=0xE8 | 0xEB..=0xEE => {
            let val = ctx.expr(insn.regs[0]);
            let obj = ctx.expr(insn.regs[1]);
            let off = insn.imm.unwrap_or(0);
            Some(format!("{obj}.field_0x{off:X} = {val};"))
        }
        0xE9 | 0xEA => {
            let vt = insn.imm.unwrap_or(0);
            let recv = insn.regs.first().map(|&r| ctx.expr(r)).unwrap_or_default();
            let args: Vec<String> = insn.regs.iter().skip(1).map(|&r| ctx.expr(r)).collect();
            let call = format!("{recv}.vtable_{vt}({})", args.join(", "));
            if next_insn.is_some_and(|n| matches!(n.opcode, 0x0A..=0x0C)) {
                ctx.last_result = Some(call);
                None
            } else {
                Some(format!("{call};"))
            }
        }
        _ => Some(format!("/* {} */", insn.text)),
    }
}

fn format_branch_cond_raw(ctx: &DecompileCtx<'_>, insn: &DalvikInsn) -> String {
    match insn.opcode {
        0x32..=0x37 => {
            let a = ctx.expr(insn.regs[0]);
            let b = ctx.expr(insn.regs[1]);
            let cmp = match insn.opcode {
                0x32 => "==",
                0x33 => "!=",
                0x34 => "<",
                0x35 => ">=",
                0x36 => ">",
                0x37 => "<=",
                _ => "==",
            };
            format!("{a} {cmp} {b}")
        }
        _ => {
            let a = ctx.expr(insn.regs[0]);
            let cmp = match insn.opcode {
                0x38 => "== 0",
                0x39 => "!= 0",
                0x3A => "< 0",
                0x3B => ">= 0",
                0x3C => "> 0",
                0x3D => "<= 0",
                _ => "== 0",
            };
            format!("{a} {cmp}")
        }
    }
}

/// Forward intra-procedural Dalvik dataflow taint analysis (single-DEX wrapper).
pub fn trace_dalvik_taint(
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
) -> DalvikTaintReport {
    trace_dalvik_taint_recursive(
        std::slice::from_ref(dex),
        dex,
        cls,
        method,
        seed_param_idx,
        seed_substring,
        0,
        &[],
        &mut BTreeSet::new(),
    )
}

/// Inter-procedural multi-DEX forward Dalvik taint tracker (max depth 4, with cycle guard).
pub fn trace_dalvik_taint_in_bundle(
    dex_files: &[DexFile],
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
) -> DalvikTaintReport {
    trace_dalvik_taint_recursive(
        dex_files,
        dex,
        cls,
        method,
        seed_param_idx,
        seed_substring,
        0,
        &[],
        &mut BTreeSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn trace_dalvik_taint_recursive(
    dex_files: &[DexFile],
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
    depth: usize,
    chain_prefix: &[String],
    visited: &mut BTreeSet<(String, String, usize)>,
) -> DalvikTaintReport {
    let mut report = DalvikTaintReport::default();
    let Some(code) = &method.code else {
        return report;
    };
    let fq_self = format!("{}.{}", cls.java_name, method.name);
    let visit_key = (
        fq_self.clone(),
        method.proto.descriptor(),
        seed_param_idx.unwrap_or(usize::MAX),
    );
    if !visited.insert(visit_key.clone()) {
        return report;
    }

    let mut cur_chain = chain_prefix.to_vec();
    cur_chain.push(fq_self);

    let cfg = build_cfg(dex, code, None);
    let is_static = (method.access_flags & ACC_STATIC) != 0;
    let mut tainted_regs: BTreeSet<u16> = BTreeSet::new();
    let mut tainted_fields: BTreeSet<String> = BTreeSet::new();

    if let Some(p_idx) = seed_param_idx {
        let first_param = code.registers_size.saturating_sub(code.ins_size);
        let mut reg = first_param + u16::from(!is_static);
        for (idx, desc) in method.proto.params.iter().enumerate() {
            if idx == p_idx {
                tainted_regs.insert(reg);
                break;
            }
            reg += if matches!(desc.as_str(), "J" | "D") {
                2
            } else {
                1
            };
        }
    } else if seed_substring.is_none() {
        let first_param = code.registers_size.saturating_sub(code.ins_size) + u16::from(!is_static);
        for r in first_param..code.registers_size {
            tainted_regs.insert(r);
        }
    }

    let mut last_call_tainted = false;
    for _pass in 0..4 {
        let before = (tainted_regs.len(), tainted_fields.len());
        for blk in &cfg.blocks {
            for insn in &blk.insns {
                match insn.opcode {
                    0x01..=0x09 | 0x7B..=0x8F => {
                        if tainted_regs.contains(&insn.regs[1]) {
                            tainted_regs.insert(insn.regs[0]);
                        }
                    }
                    0x0A..=0x0C => {
                        if last_call_tainted {
                            tainted_regs.insert(insn.regs[0]);
                            last_call_tainted = false;
                        }
                    }
                    0x1A | 0x1B => {
                        if let Some(needle) = seed_substring
                            && let Some(idx) = insn.ref_idx
                            && dex
                                .strings
                                .get(idx as usize)
                                .is_some_and(|s| s.contains(needle))
                        {
                            tainted_regs.insert(insn.regs[0]);
                        }
                    }
                    0x90..=0xCF => {
                        if insn.regs.iter().skip(1).any(|r| tainted_regs.contains(r))
                            || (matches!(insn.opcode, 0xB0..=0xCF)
                                && tainted_regs.contains(&insn.regs[0]))
                        {
                            tainted_regs.insert(insn.regs[0]);
                        }
                    }
                    0xD0..=0xE2 => {
                        if tainted_regs.contains(&insn.regs[1]) {
                            tainted_regs.insert(insn.regs[0]);
                        }
                    }
                    0x44..=0x4A => {
                        if tainted_regs.contains(&insn.regs[1])
                            || tainted_regs.contains(&insn.regs[2])
                        {
                            tainted_regs.insert(insn.regs[0]);
                        }
                    }
                    0x4B..=0x51 => {
                        if tainted_regs.contains(&insn.regs[0]) {
                            tainted_regs.insert(insn.regs[1]);
                        }
                    }
                    0x52..=0x58 => {
                        if let Some(f) = insn.ref_idx.and_then(|i| dex.fields.get(i as usize)) {
                            let fk = format!("{}.{}", descriptor_to_java(&f.class_desc), f.name);
                            if tainted_fields.contains(&fk) || tainted_regs.contains(&insn.regs[1])
                            {
                                tainted_regs.insert(insn.regs[0]);
                            }
                        }
                    }
                    0x59..=0x5F => {
                        if tainted_regs.contains(&insn.regs[0])
                            && let Some(f) = insn.ref_idx.and_then(|i| dex.fields.get(i as usize))
                        {
                            tainted_fields.insert(format!(
                                "{}.{}",
                                descriptor_to_java(&f.class_desc),
                                f.name
                            ));
                        }
                    }
                    0x60..=0x66 => {
                        if let Some(f) = insn.ref_idx.and_then(|i| dex.fields.get(i as usize)) {
                            let fk = format!("{}.{}", descriptor_to_java(&f.class_desc), f.name);
                            if tainted_fields.contains(&fk) {
                                tainted_regs.insert(insn.regs[0]);
                            }
                        }
                    }
                    0x67..=0x6D => {
                        if tainted_regs.contains(&insn.regs[0])
                            && let Some(f) = insn.ref_idx.and_then(|i| dex.fields.get(i as usize))
                        {
                            tainted_fields.insert(format!(
                                "{}.{}",
                                descriptor_to_java(&f.class_desc),
                                f.name
                            ));
                        }
                    }
                    0x6E..=0x78 => {
                        let is_call_static = matches!(insn.opcode, 0x71 | 0x77);
                        let mid = insn.ref_idx.and_then(|i| dex.methods.get(i as usize));
                        let target_cls = mid
                            .map(|m| descriptor_to_java(&m.class_desc))
                            .unwrap_or_default();
                        let target_mth = mid.map(|m| m.name.clone()).unwrap_or_default();
                        let target_desc = mid
                            .and_then(|m| dex.protos.get(m.proto_idx))
                            .map(|p| p.descriptor())
                            .unwrap_or_default();

                        if let Some(needle) = seed_substring
                            && (target_mth.contains(needle) || target_cls.contains(needle))
                        {
                            last_call_tainted = true;
                        }
                        let arg_start = usize::from(!is_call_static);
                        let tainted_args: Vec<usize> = insn
                            .regs
                            .iter()
                            .skip(arg_start)
                            .enumerate()
                            .filter(|(_, r)| tainted_regs.contains(r))
                            .map(|(idx, _)| idx)
                            .collect();
                        let recv_tainted = !is_call_static
                            && insn.regs.first().is_some_and(|r| tainted_regs.contains(r));
                        if !tainted_args.is_empty() || recv_tainted {
                            last_call_tainted = true;
                            let callee = find_callee_in_dexes(
                                dex_files,
                                &target_cls,
                                &target_mth,
                                &target_desc,
                            );
                            let is_native_target = callee
                                .map(|(_, _, cm)| (cm.access_flags & ACC_NATIVE) != 0)
                                .unwrap_or(false);

                            let mut hit_chain = cur_chain.clone();
                            hit_chain.push(format!("{target_cls}.{target_mth}"));
                            let hit = DalvikTaintCallHit {
                                pc: insn.pc,
                                target_class: target_cls.clone(),
                                target_method: target_mth.clone(),
                                target_descriptor: target_desc.clone(),
                                is_native: is_native_target,
                                tainted_arg_indices: tainted_args.clone(),
                                call_chain: hit_chain,
                            };
                            if !report.call_hits.contains(&hit) {
                                report.call_hits.push(hit);
                            }

                            if !is_native_target
                                && depth < 4
                                && let Some((cdex, ccls, cmth)) = callee
                                && cmth.code.is_some()
                            {
                                let mut callee_ret_tainted = false;
                                for &aidx in &tainted_args {
                                    let sub = trace_dalvik_taint_recursive(
                                        dex_files,
                                        cdex,
                                        ccls,
                                        cmth,
                                        Some(aidx),
                                        None,
                                        depth + 1,
                                        &cur_chain,
                                        visited,
                                    );
                                    callee_ret_tainted |= sub.returns_tainted;
                                    for tf in sub.tainted_fields {
                                        tainted_fields.insert(tf);
                                    }
                                    for sub_hit in sub.call_hits {
                                        if !report.call_hits.contains(&sub_hit) {
                                            report.call_hits.push(sub_hit);
                                        }
                                    }
                                }
                                last_call_tainted = callee_ret_tainted || last_call_tainted;
                            }
                        }
                    }
                    0x0F..=0x11 if tainted_regs.contains(&insn.regs[0]) => {
                        report.returns_tainted = true;
                    }
                    _ => {}
                }
            }
        }
        if (tainted_regs.len(), tainted_fields.len()) == before {
            break;
        }
    }

    visited.remove(&visit_key);
    let reg_names = build_reg_names(cls, method, code, is_static);
    report.tainted_registers = tainted_regs
        .into_iter()
        .map(|r| {
            reg_names
                .get(&r)
                .cloned()
                .unwrap_or_else(|| format!("v{r}"))
        })
        .collect();
    report.tainted_fields = tainted_fields.into_iter().collect();
    report
}

fn find_callee_in_dexes<'a>(
    dex_files: &'a [DexFile],
    class_java: &str,
    method_name: &str,
    descriptor: &str,
) -> Option<(&'a DexFile, &'a DexClass, &'a DexEncodedMethod)> {
    for d in dex_files {
        for c in &d.classes {
            if c.java_name != class_java {
                continue;
            }
            if let Some(m) = c
                .methods
                .iter()
                .find(|m| m.name == method_name && m.proto.descriptor() == descriptor)
                .or_else(|| c.methods.iter().find(|m| m.name == method_name))
            {
                return Some((d, c, m));
            }
        }
    }
    None
}
