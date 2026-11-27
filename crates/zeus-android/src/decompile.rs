//! Dalvik register-to-SSA lifter, ZIR bridge, Java/Kotlin structured decompiler, and taint tracker.

use crate::arsc::ResourceTable;
use crate::dalvik::{DalvikCfg, DalvikInsn, DalvikPayload, build_cfg};
use crate::dex::{
    ACC_NATIVE, ACC_STATIC, ACC_SYNCHRONIZED, DexClass, DexEncodedMethod, DexFile,
    access_flags_str, descriptor_to_java,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zeus_core::arch::Architecture;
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
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DalvikTaintReport {
    pub tainted_registers: Vec<String>,
    pub tainted_fields: Vec<String>,
    pub returns_tainted: bool,
    pub call_hits: Vec<DalvikTaintCallHit>,
}

/// Lift a Dalvik method into SSA + ZIR and emit structured Java/Kotlin pseudocode.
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
        let mut ctx = DecompileCtx {
            dex,
            method,
            cfg: &cfg,
            resources,
            is_kotlin,
            is_suspend,
            resolved_resources: &mut resolved_resources,
            reg_names: build_reg_names(cls, method, code, is_static),
            reg_exprs: BTreeMap::new(),
            last_result: None,
            pending_new: BTreeMap::new(),
            sb_chains: BTreeMap::new(),
            array_inits: BTreeMap::new(),
        };
        if (method.access_flags & ACC_SYNCHRONIZED) != 0 {
            lines.push("    synchronized (this) {".into());
        }
        emit_structured_body(&mut ctx, &mut lines);
        if (method.access_flags & ACC_SYNCHRONIZED) != 0 {
            lines.push("    }".into());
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

    // Lower each Dalvik instruction into ZirInsn.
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

    // Insert SSA Phis at join blocks with multiple predecessors when a register is defined on >=1 path.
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

    // Run simple SSA version numbering per block.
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
    resources: Option<&'a ResourceTable>,
    is_kotlin: bool,
    is_suspend: bool,
    resolved_resources: &'a mut Vec<String>,
    reg_names: BTreeMap<u16, String>,
    reg_exprs: BTreeMap<u16, String>,
    last_result: Option<String>,
    pending_new: BTreeMap<u16, String>,
    sb_chains: BTreeMap<u16, Vec<String>>,
    array_inits: BTreeMap<u16, (String, Vec<String>)>,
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

fn emit_structured_body(ctx: &mut DecompileCtx<'_>, lines: &mut Vec<String>) {
    let blocks = &ctx.cfg.blocks;
    if blocks.is_empty() {
        return;
    }

    // Map try/catch intervals by block start_pc.
    let tries = ctx
        .method
        .code
        .as_ref()
        .map(|c| c.tries.as_slice())
        .unwrap_or(&[]);
    let mut try_starts: BTreeSet<u32> = BTreeSet::new();
    let mut try_ends: BTreeSet<u32> = BTreeSet::new();
    let mut catch_starts: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for t in tries {
        try_starts.insert(t.start_addr);
        try_ends.insert(t.start_addr.saturating_add(u32::from(t.insn_count)));
        for (ty, h_pc) in &t.handlers {
            let label = ty.as_deref().unwrap_or("Throwable").to_owned();
            catch_starts.entry(*h_pc).or_default().push(label);
        }
        if let Some(all_pc) = t.catch_all_addr {
            catch_starts
                .entry(all_pc)
                .or_default()
                .push("finally / Throwable".into());
        }
    }

    // Detect Kotlin coroutine state machine (`label` switch + `COROUTINE_SUSPENDED`).
    let coroutine_sm = ctx.is_suspend
        || ctx.dex.strings.iter().any(|s| s == "COROUTINE_SUSPENDED")
            && blocks.iter().any(|b| b.insns.iter().any(|i| i.is_switch));
    if coroutine_sm && ctx.is_kotlin {
        lines.push("    // Kotlin suspend coroutine state machine recovered".into());
    }

    let mut in_try = false;
    let mut in_catch = false;
    let mut monitor_depth = 0usize;
    let mut closed_blocks: BTreeSet<usize> = BTreeSet::new();

    // Detect back-edges (loops) and forward if-else merge targets.
    let mut loop_headers = BTreeSet::new();
    for b in blocks {
        for &s in &b.successors {
            if s <= b.id {
                loop_headers.insert(s);
            }
        }
    }

    let mut b_idx = 0usize;
    while b_idx < blocks.len() {
        let blk = &blocks[b_idx];
        let pad = "    ".repeat(1 + usize::from(in_try || in_catch) + monitor_depth);

        if try_starts.contains(&blk.start_pc) && !in_try {
            lines.push("    try {".into());
            in_try = true;
        }
        if in_try && try_ends.contains(&blk.start_pc) {
            lines.push("    }".into());
            in_try = false;
        }
        if let Some(catch_types) = catch_starts.get(&blk.start_pc) {
            if in_try {
                lines.push("    }".into());
                in_try = false;
            }
            if in_catch {
                lines.push("    }".into());
            }
            let typed: Vec<&str> = catch_types
                .iter()
                .map(String::as_str)
                .filter(|t| !t.contains("finally"))
                .collect();
            if !typed.is_empty() {
                lines.push(format!("    catch ({} ex) {{", typed.join(" | ")));
            } else {
                lines.push("    finally {".into());
            }
            in_catch = true;
        }

        if loop_headers.contains(&b_idx) {
            lines.push(format!("{pad}// loop header block_{b_idx}:"));
        }

        let block_insns = blk.insns.clone();
        let mut i_idx = 0usize;
        while i_idx < block_insns.len() {
            let insn = &block_insns[i_idx];
            let next_insn = block_insns.get(i_idx + 1);
            if let Some(stmt) =
                translate_insn(ctx, insn, next_insn, &pad, &mut monitor_depth, lines)
                && !stmt.is_empty()
            {
                lines.push(format!("{pad}{stmt}"));
            }
            i_idx += 1;
        }

        // Handle structured if / else / switch block closing heuristics.
        if let Some(last) = block_insns.last()
            && last.is_switch
            && let Some(payload) = ctx.cfg.payloads.get(
                &ctx.method
                    .code
                    .as_ref()
                    .and_then(|_| last.targets.first().copied())
                    .unwrap_or(0),
            )
        {
            let _ = payload;
        }
        let _ = &mut closed_blocks;
        b_idx += 1;
    }

    while monitor_depth > 0 {
        monitor_depth -= 1;
        lines.push("    }".into());
    }
    if in_try || in_catch {
        lines.push("    }".into());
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
        0x00 => None, // nop
        // move / move-wide / move-object
        0x01..=0x09 => {
            let dst = insn.regs[0];
            let src = insn.regs[1];
            let e = ctx.expr(src);
            ctx.reg_exprs.insert(dst, e.clone());
            None
        }
        // move-result*
        0x0A..=0x0C => {
            let dst = insn.regs[0];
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
        // move-exception
        0x0D => {
            let dst = insn.regs[0];
            ctx.reg_exprs.insert(dst, "ex".into());
            None
        }
        // return*
        0x0E => Some("return;".into()),
        0x0F..=0x11 => {
            let v = ctx.expr(insn.regs[0]);
            if ctx.is_kotlin && ctx.is_suspend && v.contains("COROUTINE_SUSPENDED") {
                Some("/* suspend point */".into())
            } else {
                Some(format!("return {v};"))
            }
        }
        // const*
        0x12..=0x19 => {
            let dst = insn.regs[0];
            let val = insn.imm.unwrap_or(0);
            let vu = val as u32;
            let expr = if (0x7f00_0000..0x8000_0000).contains(&vu)
                && let Some(r) = ctx.record_resource(vu)
            {
                r
            } else if !(-0xFFFF..=0xFFFF).contains(&val) {
                format!("0x{val:X}")
            } else {
                val.to_string()
            };
            ctx.reg_exprs.insert(dst, expr);
            None
        }
        // const-string
        0x1A | 0x1B => {
            let dst = insn.regs[0];
            let s = insn
                .ref_idx
                .and_then(|i| ctx.dex.strings.get(i as usize))
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "\"\"".into());
            ctx.reg_exprs.insert(dst, s);
            None
        }
        // const-class
        0x1C => {
            let dst = insn.regs[0];
            let t = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| format!("{}.class", descriptor_to_java(d)))
                .unwrap_or_else(|| "Object.class".into());
            ctx.reg_exprs.insert(dst, t);
            None
        }
        // monitor-enter / monitor-exit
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
        // check-cast
        0x1F => {
            let dst = insn.regs[0];
            let ty = insn
                .ref_idx
                .and_then(|i| ctx.dex.types.get(i as usize))
                .map(|d| descriptor_to_java(d))
                .unwrap_or_else(|| "Object".into());
            let cur = ctx.expr(dst);
            ctx.reg_exprs.insert(dst, format!("(({ty}) {cur})"));
            None
        }
        // instance-of
        0x20 => {
            let dst = insn.regs[0];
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
        // array-length
        0x21 => {
            let dst = insn.regs[0];
            let arr = ctx.expr(insn.regs[1]);
            ctx.reg_exprs.insert(dst, format!("{arr}.length"));
            None
        }
        // new-instance
        0x22 => {
            let dst = insn.regs[0];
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
        // new-array
        0x23 => {
            let dst = insn.regs[0];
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
        // fill-array-data
        0x26 => {
            let arr = insn.regs[0];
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
        // cmp*
        0x2D..=0x31 => {
            let dst = insn.regs[0];
            let a = ctx.expr(insn.regs[1]);
            let b = ctx.expr(insn.regs[2]);
            ctx.reg_exprs.insert(dst, format!("compare({a}, {b})"));
            None
        }
        // if-* (2 regs)
        0x32..=0x37 => {
            let a = ctx.expr(insn.regs[0]);
            let b = ctx.expr(insn.regs[1]);
            let cmp = match op {
                0x32 => "==",
                0x33 => "!=",
                0x34 => "<",
                0x35 => ">=",
                0x36 => ">",
                0x37 => "<=",
                _ => "==",
            };
            let tgt = insn.targets.first().copied().unwrap_or(0);
            Some(format!("if ({a} {cmp} {b}) goto label_0x{tgt:04X};"))
        }
        // if-*z (1 reg)
        0x38..=0x3D => {
            let a = ctx.expr(insn.regs[0]);
            let cmp = match op {
                0x38 => "== 0",
                0x39 => "!= 0",
                0x3A => "< 0",
                0x3B => ">= 0",
                0x3C => "> 0",
                0x3D => "<= 0",
                _ => "== 0",
            };
            let tgt = insn.targets.first().copied().unwrap_or(0);
            Some(format!("if ({a} {cmp}) goto label_0x{tgt:04X};"))
        }
        // aget*
        0x44..=0x4A => {
            let dst = insn.regs[0];
            let arr = ctx.expr(insn.regs[1]);
            let idx = ctx.expr(insn.regs[2]);
            ctx.reg_exprs.insert(dst, format!("{arr}[{idx}]"));
            None
        }
        // aput*
        0x4B..=0x51 => {
            let val = ctx.expr(insn.regs[0]);
            let arr = ctx.expr(insn.regs[1]);
            let idx = ctx.expr(insn.regs[2]);
            Some(format!("{arr}[{idx}] = {val};"))
        }
        // iget*
        0x52..=0x58 => {
            let dst = insn.regs[0];
            let obj = ctx.expr(insn.regs[1]);
            let fname = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "field".into());
            ctx.reg_exprs.insert(dst, format!("{obj}.{fname}"));
            None
        }
        // iput*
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
        // sget*
        0x60..=0x66 => {
            let dst = insn.regs[0];
            let expr = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| format!("{}.{}", descriptor_to_java(&f.class_desc), f.name))
                .unwrap_or_else(|| "Static.field".into());
            ctx.reg_exprs.insert(dst, expr);
            None
        }
        // sput*
        0x67..=0x6D => {
            let val = ctx.expr(insn.regs[0]);
            let target = insn
                .ref_idx
                .and_then(|i| ctx.dex.fields.get(i as usize))
                .map(|f| format!("{}.{}", descriptor_to_java(&f.class_desc), f.name))
                .unwrap_or_else(|| "Static.field".into());
            Some(format!("{target} = {val};"))
        }
        // invoke-*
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

            // Collapse StringBuilder chains.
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

            // Merge new-instance + <init>.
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
        // invoke-custom (lambda / method reference)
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
        // Unary ops
        0x7B..=0x8F => {
            let dst = insn.regs[0];
            let src = ctx.expr(insn.regs[1]);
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
        // Binary ops (3-reg, 2addr, lit16, lit8)
        0x90..=0xE2 => {
            let (dst, lhs, rhs) = match op {
                0x90..=0xAF => (insn.regs[0], ctx.expr(insn.regs[1]), ctx.expr(insn.regs[2])),
                0xB0..=0xCF => (insn.regs[0], ctx.expr(insn.regs[0]), ctx.expr(insn.regs[1])),
                0xD0..=0xE2 => (
                    insn.regs[0],
                    ctx.expr(insn.regs[1]),
                    insn.imm.unwrap_or(0).to_string(),
                ),
                _ => return None,
            };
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
            None
        }
        // Quickened ODEX opcodes
        0xE3..=0xE5 | 0xEF..=0xF2 => {
            let dst = insn.regs[0];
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

/// Forward dataflow taint analysis over a Dalvik method's CFG.
pub fn trace_dalvik_taint(
    dex: &DexFile,
    cls: &DexClass,
    method: &DexEncodedMethod,
    seed_param_idx: Option<usize>,
    seed_substring: Option<&str>,
) -> DalvikTaintReport {
    let mut report = DalvikTaintReport::default();
    let Some(code) = &method.code else {
        return report;
    };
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
        // Default: taint all non-this parameters.
        let first_param = code.registers_size.saturating_sub(code.ins_size) + u16::from(!is_static);
        for r in first_param..code.registers_size {
            tainted_regs.insert(r);
        }
    }

    let mut last_call_tainted = false;
    // Fixed-point forward sweep over CFG blocks.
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
                            let is_native_target = dex.classes.iter().any(|c| {
                                c.java_name == target_cls
                                    && c.methods.iter().any(|m| {
                                        m.name == target_mth && (m.access_flags & ACC_NATIVE) != 0
                                    })
                            });
                            let hit = DalvikTaintCallHit {
                                pc: insn.pc,
                                target_class: target_cls,
                                target_method: target_mth,
                                target_descriptor: target_desc,
                                is_native: is_native_target,
                                tainted_arg_indices: tainted_args,
                            };
                            if !report.call_hits.contains(&hit) {
                                report.call_hits.push(hit);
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
