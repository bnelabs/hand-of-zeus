//! Multi-stage SSA + Structured Control-Flow Decompiler built atop `zeus-ir` and `zeus-types`.

use crate::{Line, LineKind, Pseudocode, identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::analysis::{Analysis, EdgeKind, Graph};
use zeus_arch::decode::Flow;
use zeus_ir::{
    DomTree, Op, Space, VarNode, ZirFunction, ZirInsn, attach_call_arguments_with_varargs,
    eliminate_phis, infer_entry_arity, lift_blocks, optimize, to_ssa,
};
use zeus_types::{TypeKind, TypeLibrary, compute_layout, default_convention, param_registers};

type SsaKey = (Space, u64, u32);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalVarOverride {
    pub name: Option<String>,
    pub c_type: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalVarInfo {
    pub key: String,
    pub display_name: String,
    pub c_type: String,
}

#[derive(Clone, Debug)]
pub struct SsaDecompileResult {
    pub signature: String,
    pub pseudocode: Pseudocode,
    pub zir_instructions_before: usize,
    pub zir_instructions_after: usize,
    pub ssa_folded: usize,
    pub ssa_eliminated: usize,
    pub local_vars: Vec<LocalVarInfo>,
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
    decompile_ssa_with_overrides(analysis, address, types, None)
}

/// Decompile a recognized function with optional per-function local variable renames & C type overrides.
pub fn decompile_ssa_with_overrides(
    analysis: &Analysis,
    address: u64,
    types: Option<&TypeLibrary>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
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
    let mut vararg_targets = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if insn.op == Op::Call
                && let Some(target) = insn
                    .inputs
                    .first()
                    .filter(|v| v.space == Space::Constant)
                    .map(|v| v.offset)
            {
                if let Some(name) = analysis.display_name(target)
                    && let Some(sig) = lookup_sig(name)
                {
                    let darwin_arm64_vararg = sig.variadic
                        && arch == zeus_core::arch::Architecture::Arm64
                        && analysis.layout.format == "Mach-O";
                    if sig.variadic {
                        vararg_targets.insert(target);
                    }
                    let count = if sig.variadic && !darwin_arm64_vararg {
                        sig.params.len().max(2)
                    } else {
                        sig.params.len()
                    };
                    callee_arities.insert(target, count);
                } else if !callee_arities.contains_key(&target)
                    && let Some(callee_fn) = analysis.function(target)
                    && let Some(start_idx) = analysis.instruction_index(callee_fn.start)
                {
                    let tail = &analysis.instructions[start_idx..];
                    let fn_len = tail
                        .partition_point(|ins| ins.address < callee_fn.end)
                        .min(32);
                    let window = &tail[..fn_len];
                    let entry_len = window
                        .iter()
                        .position(|ins| !matches!(ins.flow, Flow::Linear))
                        .map_or(window.len(), |p| p + 1);
                    let entry_insns = &window[..entry_len];
                    let inferred = infer_entry_arity(arch, entry_insns, abi_regs);
                    let is_tiny_thunk = entry_insns.len() <= 4
                        && entry_insns
                            .last()
                            .is_some_and(|i| matches!(i.flow, Flow::Jump));
                    if inferred > 0 || !is_tiny_thunk {
                        callee_arities.insert(target, inferred);
                    }
                }
            }
        }
    }
    attach_call_arguments_with_varargs(&mut zir, abi_regs, &callee_arities, &vararg_targets);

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
                param_structs.insert(pname.clone(), fields.clone());
                if let Some(&reg) = abi_regs.get(i) {
                    param_structs.insert(reg.to_owned(), fields);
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
    let sp_fp_regs_used = collect_non_frame_uses(&zir);
    let stack_addrs = collect_stack_addrs(&zir);
    let (ssa_names, mut local_structs, raw_local_vars) = build_var_coalesce_map(
        &zir,
        &use_counts,
        &sp_fp_regs_used,
        &stack_addrs,
        local_overrides,
        types,
        ptr_bytes,
    );
    let loops = find_natural_loops(&zir, &dom);
    let strings_by_addr: BTreeMap<u64, String> = analysis
        .strings
        .iter()
        .map(|s| (s.address, s.text.clone()))
        .collect();

    // Register user-typed local struct bases alongside parameter structs
    for (k, v) in param_structs {
        local_structs.entry(k).or_insert(v);
    }

    let mut ctx = Emitter {
        analysis,
        zir: &zir,
        dom: &dom,
        param_map,
        struct_fields: local_structs,
        ssa_names,
        use_counts,
        sp_fp_regs_used,
        stack_addrs,
        strings_by_addr,
        loops,
        active_loops: BTreeSet::new(),
        loop_exit_stack: Vec::new(),
        emitted: BTreeSet::new(),
        stack_renames: build_stack_renames(&raw_local_vars),
        lines: Vec::new(),
        review: 0,
    };
    ctx.emit_region(zir.entry, None, None, 1);

    for id in 0..zir.blocks.len() {
        if !ctx.emitted.contains(&id) {
            ctx.emit_region(id, None, None, 1);
        }
    }
    ctx.cleanup_control_flow();

    // Keep only local variables actually referenced in the post-cleanup output
    let mut active_locals = Vec::new();
    let mut decl_lines = Vec::new();
    let mut seen_decl = BTreeSet::new();
    let func_start_addr = function.start;
    for info in raw_local_vars {
        let appeared = ctx
            .lines
            .iter()
            .any(|l| line_uses_ident(&l.text, &info.display_name));
        if appeared {
            if seen_decl.insert(info.display_name.clone()) && !info.key.starts_with("local_") {
                decl_lines.push(Line {
                    address: func_start_addr,
                    indent: 1,
                    text: format_c_decl(&info.c_type, &info.display_name),
                    kind: LineKind::Statement,
                });
            }
            active_locals.push(info);
        }
    }
    if !decl_lines.is_empty() {
        decl_lines.extend(ctx.lines);
        ctx.lines = decl_lines;
    }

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
        local_vars: active_locals,
    })
}

fn line_uses_ident(text: &str, ident: &str) -> bool {
    let mut pos = 0;
    while let Some(idx) = text[pos..].find(ident) {
        let start = pos + idx;
        let end = start + ident.len();
        let prev_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == text.len()
            || !text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn format_c_decl(c_type: &str, name: &str) -> String {
    let trimmed = c_type.trim();
    if trimmed.ends_with('*') {
        format!("{trimmed}{name};")
    } else {
        format!("{trimmed} {name};")
    }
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

fn struct_fields_from_c_type_str(
    c_type: &str,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
) -> Option<BTreeMap<u64, String>> {
    let lib = types?;
    let mut tmp = lib.clone();
    let header = format!("typedef {c_type} __hoz_probe_t;");
    tmp.load_c_header(&header).ok()?;
    let ty = tmp.get("__hoz_probe_t")?.clone();
    struct_fields_for_type(&ty, &tmp, ptr_bytes)
}

fn stack_slot_name(signed_off: i64) -> String {
    if signed_off < 0 {
        format!("local_{:x}", signed_off.unsigned_abs())
    } else {
        format!("arg_stack_{:x}", signed_off as u64)
    }
}

fn is_frame_or_sp_name(name: &str) -> bool {
    matches!(
        name,
        "sp" | "rsp" | "esp" | "$sp" | "x29" | "fp" | "rbp" | "ebp"
    )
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

fn collect_non_frame_uses(zir: &ZirFunction) -> BTreeSet<SsaKey> {
    let mut used_outside = BTreeSet::new();
    let is_frame_def = |insn: &ZirInsn| -> bool {
        insn.output
            .as_ref()
            .and_then(|v| v.name.as_deref())
            .is_some_and(is_frame_or_sp_name)
    };
    for block in &zir.blocks {
        for insn in &block.insns {
            if is_frame_def(insn) {
                continue;
            }
            for input in &insn.inputs {
                if input.is_ssa_trackable() && input.version > 0 {
                    used_outside.insert((input.space, input.offset, input.version));
                }
            }
        }
    }
    used_outside
}

fn collect_stack_addrs(zir: &ZirFunction) -> BTreeMap<SsaKey, (i64, String)> {
    let mut map: BTreeMap<SsaKey, (i64, String)> = BTreeMap::new();
    for _ in 0..4 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if !out.is_ssa_trackable() || out.version == 0 {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                if map.contains_key(&out_key) {
                    continue;
                }
                match insn.op {
                    Op::Copy if insn.inputs.len() == 1 => {
                        let src = &insn.inputs[0];
                        if insn.note.as_deref() == Some("addr_of") && src.space == Space::Stack {
                            let signed = src.offset as i64;
                            map.insert(out_key, (signed, stack_slot_name(signed)));
                            changed = true;
                        } else if src.is_ssa_trackable()
                            && src.version > 0
                            && let Some(entry) =
                                map.get(&(src.space, src.offset, src.version)).cloned()
                        {
                            map.insert(out_key, entry);
                            changed = true;
                        }
                    }
                    Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                        let ptr = &insn.inputs[0];
                        let off = &insn.inputs[1];
                        if ptr.is_ssa_trackable()
                            && ptr.version > 0
                            && off.space == Space::Constant
                            && let Some(&(base_off, _)) =
                                map.get(&(ptr.space, ptr.offset, ptr.version))
                        {
                            let delta = off.offset as i64;
                            let next_off = if insn.op == Op::Add {
                                base_off.saturating_add(delta)
                            } else {
                                base_off.saturating_sub(delta)
                            };
                            map.insert(out_key, (next_off, stack_slot_name(next_off)));
                            changed = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }
    map
}

#[allow(clippy::type_complexity)]
fn build_var_coalesce_map(
    zir: &ZirFunction,
    use_counts: &BTreeMap<SsaKey, usize>,
    sp_fp_regs_used: &BTreeSet<SsaKey>,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
) -> (
    BTreeMap<SsaKey, String>,
    BTreeMap<String, BTreeMap<u64, String>>,
    Vec<LocalVarInfo>,
) {
    let n = zir.blocks.len();
    let mut def_set: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    let mut use_set: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    for (bid, block) in zir.blocks.iter().enumerate() {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    let k = (inp.space, inp.offset, inp.version);
                    if !def_set[bid].contains(&k) {
                        use_set[bid].insert(k);
                    }
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                def_set[bid].insert((out.space, out.offset, out.version));
            }
        }
    }

    let mut live_in: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    let mut live_out: Vec<BTreeSet<SsaKey>> = vec![BTreeSet::new(); n];
    for _ in 0..16 {
        let mut changed = false;
        for bid in (0..n).rev() {
            let mut new_out = BTreeSet::new();
            for &succ in &zir.blocks[bid].successors {
                if let Some(s_in) = live_in.get(succ) {
                    new_out.extend(s_in.iter().copied());
                }
            }
            let mut new_in = use_set[bid].clone();
            for k in &new_out {
                if !def_set[bid].contains(k) {
                    new_in.insert(*k);
                }
            }
            if new_out != live_out[bid] || new_in != live_in[bid] {
                live_out[bid] = new_out;
                live_in[bid] = new_in;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut interferes: BTreeSet<(SsaKey, SsaKey)> = BTreeSet::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        let mut cur = live_out[bid].clone();
        for insn in block.insns.iter().rev() {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                let dk = (out.space, out.offset, out.version);
                for &lk in &cur {
                    if lk != dk && lk.0 == dk.0 && lk.1 == dk.1 {
                        let pair = if dk < lk { (dk, lk) } else { (lk, dk) };
                        interferes.insert(pair);
                    }
                }
                cur.remove(&dk);
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    cur.insert((inp.space, inp.offset, inp.version));
                }
            }
        }
    }

    // Collect candidate register/temp SSA keys in deterministic RPO/appearance order and infer types
    let mut ordered_keys: Vec<SsaKey> = Vec::new();
    let mut seen_keys: BTreeSet<SsaKey> = BTreeSet::new();
    let mut key_bits: BTreeMap<SsaKey, u16> = BTreeMap::new();
    let mut key_fp: BTreeSet<SsaKey> = BTreeSet::new();
    let mut rpo = Vec::with_capacity(n);
    let mut vis = vec![false; n];
    fn dfs_rpo(zir: &ZirFunction, u: usize, vis: &mut [bool], out: &mut Vec<usize>) {
        if u >= zir.blocks.len() || vis[u] {
            return;
        }
        vis[u] = true;
        for &s in &zir.blocks[u].successors {
            dfs_rpo(zir, s, vis, out);
        }
        out.push(u);
    }
    dfs_rpo(zir, zir.entry, &mut vis, &mut rpo);
    rpo.reverse();
    for (bid, &seen) in vis.iter().enumerate() {
        if !seen {
            rpo.push(bid);
        }
    }

    for &bid in &rpo {
        for insn in &zir.blocks[bid].insns {
            let is_fp = matches!(
                insn.op,
                Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat
            );
            if let Some(out) = &insn.output
                && out.space == Space::Register
                && out.version > 0
            {
                let name = out.name.as_deref().unwrap_or("");
                let k = (out.space, out.offset, out.version);
                if is_frame_or_sp_name(name) && !sp_fp_regs_used.contains(&k) {
                    continue;
                }
                if stack_addrs.contains_key(&k) {
                    continue;
                }
                if matches!(insn.op, Op::Call | Op::CallInd)
                    && use_counts.get(&k).copied().unwrap_or(0) == 0
                {
                    continue;
                }
                key_bits
                    .entry(k)
                    .and_modify(|b| *b = (*b).max(out.size * 8))
                    .or_insert(out.size * 8);
                if is_fp {
                    key_fp.insert(k);
                }
                if seen_keys.insert(k) {
                    ordered_keys.push(k);
                }
            }
        }
    }

    // Coalesce non-interfering SSA versions of the same base register into clean `vN` slots
    let mut base_groups: BTreeMap<(Space, u64), Vec<Vec<SsaKey>>> = BTreeMap::new();
    let mut canonical_key: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut canon_type: BTreeMap<String, String> = BTreeMap::new();
    let mut canon_order: Vec<String> = Vec::new();
    let mut next_var_id = 0usize;

    for k in ordered_keys {
        let base = (k.0, k.1);
        let groups = base_groups.entry(base).or_default();
        let mut target_canon: Option<String> = None;
        for group in groups.iter_mut() {
            let conflict = group.iter().any(|&member| {
                let pair = if member < k { (member, k) } else { (k, member) };
                interferes.contains(&pair)
            });
            if !conflict {
                let existing = canonical_key[&group[0]].clone();
                group.push(k);
                target_canon = Some(existing);
                break;
            }
        }
        let canon = match target_canon {
            Some(c) => c,
            None => {
                let c = format!("v{next_var_id}");
                next_var_id += 1;
                groups.push(vec![k]);
                canon_order.push(c.clone());
                c
            }
        };
        let default_ty = if key_fp.contains(&k) {
            if key_bits.get(&k).copied().unwrap_or(64) <= 32 {
                "float"
            } else {
                "double"
            }
        } else {
            match key_bits.get(&k).copied().unwrap_or(64) {
                8 => "uint8_t",
                16 => "uint16_t",
                32 => "int32_t",
                _ => "int64_t",
            }
        };
        canon_type
            .entry(canon.clone())
            .or_insert_with(|| default_ty.to_owned());
        canonical_key.insert(k, canon);
    }

    let mut ssa_names: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut local_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut local_vars: Vec<LocalVarInfo> = Vec::new();
    let mut canon_display: BTreeMap<String, String> = BTreeMap::new();

    for canon in canon_order {
        let ov = local_overrides.and_then(|m| m.get(&canon));
        let display_name = ov
            .and_then(|o| o.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(identifier)
            .unwrap_or_else(|| canon.clone());
        let c_type = ov
            .and_then(|o| o.c_type.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| canon_type[&canon].clone());
        if let Some(fields) = struct_fields_from_c_type_str(&c_type, types, ptr_bytes) {
            local_structs.insert(display_name.clone(), fields);
        }
        canon_display.insert(canon.clone(), display_name.clone());
        local_vars.push(LocalVarInfo {
            key: canon,
            display_name,
            c_type,
        });
    }

    for (ssa_k, canon) in &canonical_key {
        if let Some(disp) = canon_display.get(canon) {
            ssa_names.insert(*ssa_k, disp.clone());
        }
    }

    // Also include overridden stack locals if user customized any `local_XX`
    let mut seen_stack_names = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    let sname = stack_slot_name(node.offset as i64);
                    if seen_stack_names.insert(sname.clone()) {
                        let ov = local_overrides.and_then(|m| m.get(&sname));
                        let display_name = ov
                            .and_then(|o| o.name.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(identifier)
                            .unwrap_or_else(|| sname.clone());
                        let c_type = ov
                            .and_then(|o| o.c_type.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| "int64_t".to_owned());
                        if let Some(fields) =
                            struct_fields_from_c_type_str(&c_type, types, ptr_bytes)
                        {
                            local_structs.insert(display_name.clone(), fields);
                        }
                        local_vars.push(LocalVarInfo {
                            key: sname,
                            display_name,
                            c_type,
                        });
                    }
                }
            }
        }
    }

    (ssa_names, local_structs, local_vars)
}

fn build_stack_renames(vars: &[LocalVarInfo]) -> BTreeMap<String, String> {
    vars.iter()
        .filter(|v| v.key.starts_with("local_") && v.display_name != v.key)
        .map(|v| (v.key.clone(), v.display_name.clone()))
        .collect()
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
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::IntToFloat
            | Op::FloatToInt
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
    StackSlot {
        name: String,
    },
    GlobalAddr {
        name: String,
    },
}

impl FoldExpr {
    fn as_value_str(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::FieldBase { raw, .. } => raw.clone(),
            Self::StackSlot { name } => format!("&{name}"),
            Self::GlobalAddr { name } => format!("&{name}"),
        }
    }

    fn as_ptr_str(&self) -> &str {
        match self {
            Self::Text(s) => s,
            Self::FieldBase { raw, .. } => raw,
            Self::StackSlot { name } => name,
            Self::GlobalAddr { name } => name,
        }
    }
}

struct Emitter<'a> {
    analysis: &'a Analysis,
    zir: &'a ZirFunction,
    dom: &'a DomTree,
    param_map: BTreeMap<String, String>,
    struct_fields: BTreeMap<String, BTreeMap<u64, String>>,
    ssa_names: BTreeMap<SsaKey, String>,
    use_counts: BTreeMap<SsaKey, usize>,
    sp_fp_regs_used: BTreeSet<SsaKey>,
    stack_addrs: BTreeMap<SsaKey, (i64, String)>,
    stack_renames: BTreeMap<String, String>,
    strings_by_addr: BTreeMap<u64, String>,
    loops: BTreeMap<usize, NaturalLoop>,
    active_loops: BTreeSet<usize>,
    loop_exit_stack: Vec<Option<usize>>,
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

    fn current_loop_exit(&self) -> Option<usize> {
        self.loop_exit_stack.last().copied().flatten()
    }

    fn push_block_label(&mut self, bid: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        self.push(addr, 0, format!("block_{}:", bid + 1), LineKind::Block);
    }

    fn push_edge_jump(&mut self, bid: usize, indent: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        if self.active_loops.contains(&bid) {
            self.push(addr, indent, "continue;".into(), LineKind::Control);
        } else if self.current_loop_exit() == Some(bid) {
            self.push(addr, indent, "break;".into(), LineKind::Control);
        } else {
            self.push(
                addr,
                indent,
                format!("goto block_{};", bid + 1),
                LineKind::Control,
            );
        }
    }

    fn edge_jump_stmt(&self, bid: usize) -> String {
        if self.active_loops.contains(&bid) {
            "continue;".into()
        } else if self.current_loop_exit() == Some(bid) {
            "break;".into()
        } else {
            format!("goto block_{};", bid + 1)
        }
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
                self.push_edge_jump(bid, indent);
                break;
            }
            if bid != start && self.current_loop_exit() == Some(bid) {
                self.push_edge_jump(bid, indent);
                break;
            }
            if let Some(g) = guard_dom
                && bid != start
                && !self.dom.dominates(g, bid)
            {
                self.push_edge_jump(bid, indent);
                break;
            }
            if self.emitted.contains(&bid) {
                if bid != start {
                    self.push_edge_jump(bid, indent);
                }
                break;
            }
            current = self.emit_structured_block(bid, stop_at, indent);
        }
    }

    fn emit_structured_block(
        &mut self,
        bid: usize,
        stop_at: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        // Multi-block natural `while (cond) { ... }` loop
        if let Some(lp) = self.loops.get(&bid).cloned()
            && self.active_loops.insert(lp.header)
        {
            if let Some(exit) = lp.exit
                && self.zir.blocks[bid].successors.len() == 2
                && !self.emitted.contains(&bid)
            {
                self.emitted.insert(bid);
                self.push_block_label(bid);
                let fallthrough = self.zir.blocks[bid].successors[0];
                let taken = self.zir.blocks[bid].successors[1];
                let negate = taken == exit;
                let inside = if negate { fallthrough } else { taken };
                let header_addr = self.zir.blocks[bid].start_address;
                let cond = self.extract_branch_condition(bid, negate);

                self.emit_body(bid, indent, true);
                self.push(
                    header_addr,
                    indent,
                    format!("while ({cond}) {{"),
                    LineKind::Control,
                );
                self.loop_exit_stack.push(Some(exit));
                if inside != bid {
                    self.emit_region(inside, Some(bid), Some(inside), indent + 1);
                }
                self.loop_exit_stack.pop();
                self.push(header_addr, indent, "}".into(), LineKind::Control);
                self.active_loops.remove(&lp.header);
                return Some(exit);
            }
            self.active_loops.remove(&lp.header);
        }

        if !self.emitted.insert(bid) {
            return None;
        }
        self.push_block_label(bid);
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
            self.loop_exit_stack.push(exit);
            self.emit_body(bid, indent + 1, true);
            self.loop_exit_stack.pop();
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
                if self.active_loops.contains(&succ) || self.current_loop_exit() == Some(succ) {
                    self.push_edge_jump(succ, indent + 2);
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
                        t == "continue;"
                            || t == "break;"
                            || t.starts_with("goto ")
                            || t.starts_with("return ")
                    });
                if !ends_with_jump {
                    self.push(case_addr, indent + 2, "break;".into(), LineKind::Control);
                }
                self.push(case_addr, indent + 1, "}".into(), LineKind::Control);
            }
            self.push(branch_ind.address, indent, "}".into(), LineKind::Control);
            return merge;
        }

        // Case 3: Two-way conditional branch (`if` / `if-else` / early-exit guard)
        if block.successors.len() == 2 {
            let fallthrough = block.successors[0];
            let taken = block.successors[1];
            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            let merge = self.find_merge(bid, fallthrough, taken, stop_at);

            self.emit_body(bid, indent, true);

            if (Some(taken) == merge || Some(taken) == stop_at)
                && fallthrough != taken
                && !self.emitted.contains(&fallthrough)
            {
                let cond = self.extract_branch_condition(bid, true);
                let out = Some(taken);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(fallthrough, out, Some(fallthrough), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return out;
            }

            if (Some(fallthrough) == merge || Some(fallthrough) == stop_at)
                && taken != fallthrough
                && !self.emitted.contains(&taken)
            {
                let cond = self.extract_branch_condition(bid, false);
                let out = Some(fallthrough);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(taken, out, Some(taken), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return out;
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

            // Loop break/continue guards (`if (cond) { break; }` / `continue;`)
            if taken != fallthrough
                && !self.emitted.contains(&fallthrough)
                && (self.current_loop_exit() == Some(taken) || self.active_loops.contains(&taken))
            {
                let cond = self.extract_branch_condition(bid, false);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.push_edge_jump(taken, indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(fallthrough);
            }
            if taken != fallthrough
                && !self.emitted.contains(&taken)
                && (self.current_loop_exit() == Some(fallthrough)
                    || self.active_loops.contains(&fallthrough))
            {
                let cond = self.extract_branch_condition(bid, true);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.push_edge_jump(fallthrough, indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(taken);
            }

            // Dominated isolated early-exit arm (`return` / `noreturn` sink)
            if self.is_isolated_exit(taken, bid, fallthrough, stop_at) {
                let cond = self.extract_branch_condition(bid, false);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(taken, None, Some(taken), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(fallthrough);
            }
            if self.is_isolated_exit(fallthrough, bid, taken, stop_at) {
                let cond = self.extract_branch_condition(bid, true);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {{"),
                    LineKind::Control,
                );
                self.emit_region(fallthrough, None, Some(fallthrough), indent + 1);
                self.push(term_addr, indent, "}".into(), LineKind::Control);
                return Some(taken);
            }

            // If fallthrough is already emitted (or equals stop_at) while taken isn't, flip to keep taken inline
            if !self.emitted.contains(&taken)
                && (self.emitted.contains(&fallthrough) || Some(fallthrough) == stop_at)
            {
                let cond = self.extract_branch_condition(bid, true);
                let stmt = self.edge_jump_stmt(fallthrough);
                self.push(
                    term_addr,
                    indent,
                    format!("if ({cond}) {stmt}"),
                    LineKind::Control,
                );
                return Some(taken);
            }

            let cond = self.extract_branch_condition(bid, false);
            let stmt = self.edge_jump_stmt(taken);
            self.push(
                term_addr,
                indent,
                format!("if ({cond}) {stmt}"),
                LineKind::Control,
            );
            return Some(fallthrough);
        }

        // Case 4: Single successor or terminal block
        let has_succ = block.successors.len() == 1;
        self.emit_body(bid, indent, has_succ);
        let next = block.successors.first().copied();
        if let Some(nxt) = next {
            if self.active_loops.contains(&nxt) {
                // Implicit back-edge of enclosing `while (...) { ... }`
                return None;
            }
            if self.current_loop_exit() == Some(nxt) {
                self.push_edge_jump(nxt, indent);
                return None;
            }
        }
        next
    }

    fn is_isolated_exit(
        &self,
        arm: usize,
        header: usize,
        other: usize,
        stop_at: Option<usize>,
    ) -> bool {
        if arm == other
            || Some(arm) == stop_at
            || self.emitted.contains(&arm)
            || !self.dom.dominates(header, arm)
        {
            return false;
        }
        let reach = self.reachable_within(arm, None);
        if reach.len() > 24
            || reach.contains(&other)
            || reach.contains(&header)
            || stop_at.is_some_and(|s| reach.contains(&s))
        {
            return false;
        }
        // Check no block reachable from `arm` exits `arm`'s dominance subgraph or jumps to an emitted block
        for &u in &reach {
            if self.emitted.contains(&u) || !self.dom.dominates(arm, u) {
                return false;
            }
            if let Some(blk) = self.zir.blocks.get(u) {
                for &succ in &blk.successors {
                    if !reach.contains(&succ) || self.emitted.contains(&succ) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn cleanup_control_flow(&mut self) {
        for _ in 0..32 {
            let mut changed = false;

            // 0. Forward empty trampoline blocks (`block_A: goto block_B;` not fallen into)
            let len = self.lines.len();
            let mut replacements: Vec<(String, String, usize)> = Vec::new();
            for i in 0..len.saturating_sub(1) {
                if self.lines[i].kind == LineKind::Block
                    && let Some(label_a) = self.lines[i].text.trim().strip_suffix(':')
                {
                    let prev_safe = i == 0 || {
                        let pt = self.lines[i - 1].text.trim();
                        self.lines[i - 1].kind == LineKind::Block
                            || pt == "}"
                            || pt == "} else {"
                            || pt == "break;"
                            || pt == "continue;"
                            || pt.starts_with("goto ")
                            || pt.starts_with("return ")
                    };
                    if prev_safe
                        && let Some(target_b) = self.lines[i + 1]
                            .text
                            .trim()
                            .strip_prefix("goto ")
                            .and_then(|s| s.strip_suffix(';'))
                        && target_b != label_a
                    {
                        replacements.push((label_a.to_owned(), target_b.to_owned(), i));
                    }
                }
            }
            if !replacements.is_empty() {
                let mut map: BTreeMap<String, String> = BTreeMap::new();
                let mut drop_idxs = BTreeSet::new();
                for (a, b, idx) in replacements {
                    map.insert(a, b);
                    drop_idxs.insert(idx);
                    drop_idxs.insert(idx + 1);
                }
                for line in &mut self.lines {
                    if let Some(pos) = line.text.find("goto ") {
                        let tail = &line.text[pos + 5..];
                        if let Some(mut cur) = tail.strip_suffix(';').map(str::to_owned) {
                            let mut hops = 0;
                            while let Some(next) = map.get(&cur)
                                && hops < 8
                            {
                                cur = next.clone();
                                hops += 1;
                            }
                            line.text = format!("{}goto {cur};", &line.text[..pos]);
                        }
                    }
                }
                let mut idx = 0;
                self.lines.retain(|_| {
                    let keep = !drop_idxs.contains(&idx);
                    idx += 1;
                    keep
                });
                changed = true;
            }

            // 1. Remove dead statements/jumps after an unconditional terminator at same/deeper indent
            let mut cleaned = Vec::with_capacity(self.lines.len());
            let mut dead_indent: Option<usize> = None;
            for line in self.lines.drain(..) {
                let trim = line.text.trim();
                if line.kind == LineKind::Block || trim == "}" || trim.starts_with("} ") {
                    dead_indent = None;
                    cleaned.push(line);
                    continue;
                }
                if let Some(d_ind) = dead_indent {
                    if line.indent >= d_ind {
                        changed = true;
                        continue;
                    }
                    dead_indent = None;
                }
                let is_uncond_term = trim == "break;"
                    || trim == "continue;"
                    || trim.starts_with("goto ")
                    || trim.starts_with("return ");
                if is_uncond_term {
                    dead_indent = Some(line.indent);
                }
                cleaned.push(line);
            }
            self.lines = cleaned;

            // 2. Collapse fallthrough `goto block_K;` directly before `block_K:` (skipping adjacent Block labels)
            let len = self.lines.len();
            let mut drop = vec![false; len];
            for (i, d_slot) in drop.iter_mut().enumerate() {
                let trim = self.lines[i].text.trim();
                if let Some(label) = trim.strip_prefix("goto ").and_then(|s| s.strip_suffix(';')) {
                    let want = format!("{label}:");
                    for next in &self.lines[i + 1..] {
                        if next.kind != LineKind::Block {
                            break;
                        }
                        if next.text.trim() == want {
                            *d_slot = true;
                            changed = true;
                            break;
                        }
                    }
                }
            }
            if drop.iter().any(|&d| d) {
                let mut i = 0;
                self.lines.retain(|_| {
                    let keep = !drop[i];
                    i += 1;
                    keep
                });
            }

            // 3. Invert trampoline `if (COND) goto block_K; goto block_M; block_K:` -> `if (!(COND)) goto block_M;`
            let len = self.lines.len();
            let mut remove_idx = BTreeSet::new();
            let mut i = 0;
            while i + 2 < len {
                let t0 = self.lines[i].text.trim().to_owned();
                let t1 = self.lines[i + 1].text.trim().to_owned();
                let t2 = self.lines[i + 2].text.trim().to_owned();
                if self.lines[i].indent == self.lines[i + 1].indent
                    && self.lines[i + 2].kind == LineKind::Block
                    && let Some(rest) = t0.strip_prefix("if (")
                    && let Some((cond, target_k)) = rest.rsplit_once(") goto ")
                    && let Some(target_k) = target_k.strip_suffix(';')
                    && t2 == format!("{target_k}:")
                    && let Some(target_m) =
                        t1.strip_prefix("goto ").and_then(|s| s.strip_suffix(';'))
                {
                    let inv = invert_cond_str(cond);
                    self.lines[i].text = format!("if ({inv}) goto {target_m};");
                    remove_idx.insert(i + 1);
                    changed = true;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if !remove_idx.is_empty() {
                let mut idx = 0;
                self.lines.retain(|_| {
                    let keep = !remove_idx.contains(&idx);
                    idx += 1;
                    keep
                });
            }

            // 3b. Inline single-reference non-fallthrough tiny tail blocks (`if (COND) goto block_K;`)
            let mut ref_counts: BTreeMap<String, usize> = BTreeMap::new();
            for l in &self.lines {
                if let Some(pos) = l.text.find("goto block_") {
                    let tail = &l.text[pos + 5..];
                    if let Some(lbl) = tail.strip_suffix(';') {
                        *ref_counts.entry(lbl.to_owned()).or_default() += 1;
                    }
                }
            }
            let mut inlined_any = false;
            'tail_inline: for blk_idx in 0..self.lines.len() {
                if self.lines[blk_idx].kind != LineKind::Block {
                    continue;
                }
                let Some(lbl) = self.lines[blk_idx]
                    .text
                    .trim()
                    .strip_suffix(':')
                    .map(str::to_owned)
                else {
                    continue;
                };
                if ref_counts.get(&lbl).copied().unwrap_or(0) != 1 {
                    continue;
                }
                let prev_safe = blk_idx == 0 || {
                    let pt = self.lines[blk_idx - 1].text.trim();
                    self.lines[blk_idx - 1].kind == LineKind::Block
                        || pt == "}"
                        || pt == "} else {"
                        || pt == "break;"
                        || pt == "continue;"
                        || pt.starts_with("goto ")
                        || pt.starts_with("return ")
                };
                if !prev_safe {
                    continue;
                }
                let mut body_end = None;
                for (offset, l) in self.lines[blk_idx + 1..].iter().enumerate().take(4) {
                    if l.kind == LineKind::Block || l.text.contains('{') || l.text.contains('}') {
                        break;
                    }
                    let lt = l.text.trim();
                    if lt.starts_with("goto ")
                        || lt.starts_with("return ")
                        || lt == "break;"
                        || lt == "continue;"
                    {
                        body_end = Some(blk_idx + 1 + offset);
                        break;
                    }
                }
                let Some(end_idx) = body_end else {
                    continue;
                };
                let want_goto = format!(") goto {lbl};");
                let Some(caller_idx) = self.lines.iter().position(|l| {
                    l.text.trim().starts_with("if (") && l.text.trim().ends_with(&want_goto)
                }) else {
                    continue;
                };
                if caller_idx >= blk_idx && caller_idx <= end_idx {
                    continue;
                }
                let caller = self.lines[caller_idx].clone();
                let cond = caller
                    .text
                    .trim()
                    .strip_prefix("if (")
                    .and_then(|s| s.strip_suffix(&want_goto))
                    .unwrap_or("cond")
                    .to_owned();
                let body_slice: Vec<Line> = self.lines[blk_idx + 1..=end_idx].to_vec();
                self.lines.drain(blk_idx..=end_idx);
                let adj_caller = if caller_idx > blk_idx {
                    caller_idx - (end_idx - blk_idx + 1)
                } else {
                    caller_idx
                };
                let mut block_lines = Vec::with_capacity(body_slice.len() + 2);
                block_lines.push(Line {
                    address: caller.address,
                    indent: caller.indent,
                    text: format!("if ({cond}) {{"),
                    kind: LineKind::Control,
                });
                for mut bl in body_slice {
                    bl.indent = caller.indent + 1;
                    block_lines.push(bl);
                }
                block_lines.push(Line {
                    address: caller.address,
                    indent: caller.indent,
                    text: "}".into(),
                    kind: LineKind::Control,
                });
                self.lines.splice(adj_caller..=adj_caller, block_lines);
                inlined_any = true;
                break 'tail_inline;
            }
            if inlined_any {
                changed = true;
            }

            if !changed {
                break;
            }
        }

        // 4. Strip all unreferenced `block_K:` labels
        let mut needed: BTreeSet<String> = BTreeSet::new();
        for line in &self.lines {
            let t = line.text.trim();
            if let Some(pos) = t.find("goto block_") {
                let tail = &t[pos + "goto ".len()..];
                if let Some(label) = tail.strip_suffix(';') {
                    needed.insert(format!("{label}:"));
                }
            }
        }
        self.lines
            .retain(|l| l.kind != LineKind::Block || needed.contains(l.text.trim()));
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
        skip_terminator: bool,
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

        let skipped_cond_var = if skip_terminator {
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

    fn resolve_stack_name(&self, raw_slot: String) -> String {
        self.stack_renames
            .get(&raw_slot)
            .cloned()
            .unwrap_or(raw_slot)
    }

    fn var_to_fold_expr(&self, var: &VarNode) -> FoldExpr {
        if var.space == Space::Stack {
            return FoldExpr::StackSlot {
                name: self.resolve_stack_name(stack_slot_name(var.offset as i64)),
            };
        }
        if var.is_ssa_trackable()
            && var.version > 0
            && let Some((_, sname)) = self.stack_addrs.get(&(var.space, var.offset, var.version))
        {
            return FoldExpr::StackSlot {
                name: self.resolve_stack_name(sname.clone()),
            };
        }
        if var.space == Space::Constant
            && var.offset >= 0x1000
            && !self.strings_by_addr.contains_key(&var.offset)
            && lookup_short_rodata_cstring(self.analysis, var.offset).is_none()
            && let Some(sec) = self.analysis.layout.section(var.offset)
            && !sec.executable
        {
            let gname = self
                .analysis
                .display_name(var.offset)
                .map(identifier)
                .unwrap_or_else(|| format!("g_{:X}", var.offset));
            return FoldExpr::GlobalAddr { name: gname };
        }
        let raw = self.fmt_var(var);
        if self.struct_fields.contains_key(&raw) {
            return FoldExpr::FieldBase {
                param: raw.clone(),
                offset: 0,
                raw,
            };
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
            && self.struct_fields.contains_key(param)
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
        let arg = |i: usize| {
            inputs
                .get(i)
                .map(FoldExpr::as_value_str)
                .unwrap_or_else(|| "0".into())
        };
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
            Op::IntToFloat => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                Some(FoldExpr::Text(format!("({ty})({})", arg(0))))
            }
            Op::FloatToInt => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let signed = insn.note.as_deref() != Some("unsigned");
                let prefix = if signed { "int" } else { "uint" };
                Some(FoldExpr::Text(format!("({prefix}{bits}_t)({})", arg(0))))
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
            Op::FCmp if inputs.len() >= 2 => {
                let sym = insn.note.as_deref().unwrap_or("==");
                Some(FoldExpr::Text(format!(
                    "({})",
                    normalize_cmp(
                        &arg(0),
                        sym,
                        &arg(1),
                        true,
                        insn.inputs.first().map(|v| v.size).unwrap_or(8)
                    )
                )))
            }
            Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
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
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn.inputs.first().map_or(8, |v| v.size);
                    Some(FoldExpr::Text(format!(
                        "({})",
                        normalize_cmp(&arg(0), sym, &arg(1), signed, w)
                    )))
                } else {
                    Some(FoldExpr::Text(format!("({} {sym} {})", arg(0), arg(1))))
                }
            }
            _ => None,
        }
    }

    fn format_load_target(&self, ptr: &FoldExpr, bits: u32) -> String {
        match ptr {
            FoldExpr::FieldBase { param, offset, .. } => {
                if let Some(fields) = self.struct_fields.get(param)
                    && let Some(field_name) = fields.get(offset)
                {
                    return format!("{param}->{field_name}");
                }
                format_ptr_deref(ptr.as_ptr_str(), bits)
            }
            FoldExpr::StackSlot { name, .. } => name.clone(),
            FoldExpr::GlobalAddr { name } => name.clone(),
            FoldExpr::Text(raw) => format_ptr_deref(raw, bits),
        }
    }

    fn format_store_stmt(&self, ptr: &FoldExpr, val: &str, bits: u32) -> String {
        match ptr {
            FoldExpr::FieldBase { param, offset, .. } => {
                if let Some(fields) = self.struct_fields.get(param)
                    && let Some(field_name) = fields.get(offset)
                {
                    return format!("{param}->{field_name} = {val};");
                }
                format!("{} = {val};", format_ptr_deref(ptr.as_ptr_str(), bits))
            }
            FoldExpr::StackSlot { name, .. } => format!("{name} = {val};"),
            FoldExpr::GlobalAddr { name } => format!("{name} = {val};"),
            FoldExpr::Text(raw) => format!("{} = {val};", format_ptr_deref(raw, bits)),
        }
    }

    fn extract_branch_condition(&self, bid: usize, negate: bool) -> String {
        let block = &self.zir.blocks[bid];
        let (folded_inputs, _, env) = self.prepare_block_folding(bid, true);
        let fmt_node = |node: &VarNode| -> String {
            if node.is_ssa_trackable()
                && node.version > 0
                && let Some(expr) = env.get(&(node.space, node.offset, node.version))
            {
                return strip_outer_parens(&expr.as_value_str()).to_owned();
            }
            self.var_to_fold_expr(node).as_value_str()
        };
        if let Some((_, cbranch)) = block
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
                    .map(FoldExpr::as_value_str)
                    .unwrap_or_else(|| fmt_node(&def.inputs[0]));
                let r = folded_inputs
                    .get(&(def_idx * 16 + 1))
                    .map(FoldExpr::as_value_str)
                    .unwrap_or_else(|| fmt_node(&def.inputs[1]));
                let op = if def.op == Op::FCmp {
                    let base = def.note.as_deref().unwrap_or("==");
                    if negate { negate_cmp_sym(base) } else { base }
                } else {
                    match (def.op, negate) {
                        (Op::Eq, false) | (Op::Ne, true) => "==",
                        (Op::Ne, false) | (Op::Eq, true) => "!=",
                        (Op::SLt | Op::ULt, false) => "<",
                        (Op::SLt | Op::ULt, true) => ">=",
                        (Op::SLe | Op::ULe, false) => "<=",
                        (Op::SLe | Op::ULe, true) => ">",
                        _ => "!=",
                    }
                };
                let signed = matches!(def.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe | Op::FCmp);
                let w = def.inputs.first().map_or(8, |v| v.size);
                let l_fmt = strip_parens_if_atomic(&l);
                let r_fmt = strip_parens_if_atomic(&r);
                return normalize_cmp(l_fmt, op, r_fmt, signed, w);
            }
            let v = fmt_node(cond_var);
            return if negate { invert_cond_str(&v) } else { v };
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
                && (insn.op == Op::CBranch
                    || (idx == last_idx && matches!(insn.op, Op::Branch | Op::BranchInd)))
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
        if let Some(out) = &insn.output
            && let Some(name) = out.name.as_deref()
            && is_frame_or_sp_name(name)
            && out.version > 0
            && !self
                .sp_fp_regs_used
                .contains(&(out.space, out.offset, out.version))
        {
            return true;
        }
        // Suppress `&local_XX` address-materialization instructions once resolved by `stack_addrs`
        if let Some(out) = &insn.output
            && out.is_ssa_trackable()
            && out.version > 0
            && self
                .stack_addrs
                .contains_key(&(out.space, out.offset, out.version))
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
                .map(FoldExpr::as_value_str)
                .unwrap_or_else(|| {
                    insn.inputs
                        .get(slot)
                        .map(|v| self.var_to_fold_expr(v).as_value_str())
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
                if dst == src {
                    return None;
                }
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
            Op::IntToFloat => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                Some((format!("{dst} = ({ty})({});", arg(0)), LineKind::Statement))
            }
            Op::FloatToInt => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let prefix = if insn.note.as_deref() == Some("unsigned") {
                    "uint"
                } else {
                    "int"
                };
                Some((
                    format!("{dst} = ({prefix}{bits}_t)({});", arg(0)),
                    LineKind::Statement,
                ))
            }
            Op::Load => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let rhs = if let Some(ptr) = folded.get(&(idx * 16)) {
                    self.format_load_target(ptr, bits)
                } else if let Some(node) = insn.inputs.first() {
                    self.format_load_target(&self.var_to_fold_expr(node), bits)
                } else {
                    format_ptr_deref(&arg(0), bits)
                };
                Some((format!("{dst} = {rhs};"), LineKind::Statement))
            }
            Op::Store => {
                let raw = arg(1);
                let val = strip_outer_parens(&raw);
                let bits = insn.inputs.get(1).map_or(64, |v| u32::from(v.size) * 8);
                let stmt = if let Some(ptr) = folded.get(&(idx * 16)) {
                    self.format_store_stmt(ptr, val, bits)
                } else if let Some(node) = insn.inputs.first() {
                    self.format_store_stmt(&self.var_to_fold_expr(node), val, bits)
                } else {
                    format!("{} = {val};", format_ptr_deref(&arg(0), bits))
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
            Op::FCmp => {
                let dst = out?;
                let sym = insn.note.as_deref().unwrap_or("==");
                let cmp = normalize_cmp(
                    strip_outer_parens(&arg(0)),
                    sym,
                    strip_outer_parens(&arg(1)),
                    true,
                    insn.inputs.first().map_or(8, |v| v.size),
                );
                Some((format!("{dst} = {cmp};"), LineKind::Statement))
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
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
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn.inputs.first().map_or(8, |v| v.size);
                    let cmp = normalize_cmp(
                        strip_outer_parens(&arg(0)),
                        sym,
                        strip_outer_parens(&arg(1)),
                        signed,
                        w,
                    );
                    Some((format!("{dst} = {cmp};"), LineKind::Statement))
                } else {
                    Some((
                        format!("{dst} = {} {sym} {};", arg(0), arg(1)),
                        LineKind::Statement,
                    ))
                }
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
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {call_expr};"),
                    _ => format!("{call_expr};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CallInd => {
                let target = insn.note.clone().unwrap_or_else(|| arg(0));
                let args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => {
                        format!("{dst} = call_indirect({target:?}, [{}]);", args.join(", "))
                    }
                    _ => format!("call_indirect({target:?}, [{}]);", args.join(", ")),
                };
                Some((line, LineKind::Review))
            }
            Op::Branch => {
                let target = insn.inputs.first()?.offset;
                let block_hit = self.zir.blocks.iter().find(|b| b.start_address == target);
                if let Some(b) = block_hit {
                    return Some((self.edge_jump_stmt(b.id), LineKind::Control));
                }
                if let Some(name) = self.analysis.display_name(target) {
                    return Some((format!("return {}();", identifier(name)), LineKind::Control));
                }
                Some((format!("goto 0x{target:X};"), LineKind::Control))
            }
            Op::BranchInd => {
                let note = insn.note.clone().unwrap_or_default();
                Some((format!("jump_indirect({note:?});"), LineKind::Review))
            }
            Op::Return => {
                let raw = arg(0);
                let val = strip_outer_parens(&raw);
                let formatted = if matches!(val, "0xFFFFFFFFFFFFFFFF" | "0xFFFFFFFF") {
                    "-1"
                } else {
                    val
                };
                Some((format!("return {formatted};"), LineKind::Control))
            }
            Op::Unimplemented => {
                let note = insn.note.clone().unwrap_or_else(|| "op".into());
                Some((format!("unlifted({note:?});"), LineKind::Review))
            }
            Op::CBranch | Op::Nop => None,
        }
    }

    fn fmt_var(&self, var: &VarNode) -> String {
        if var.space == Space::Stack {
            let sname = self.resolve_stack_name(stack_slot_name(var.offset as i64));
            return format!("&{sname}");
        }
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
                if let Some(func) = self
                    .analysis
                    .function(var.offset)
                    .filter(|f| f.start == var.offset)
                {
                    return format!("&{}", identifier(&func.name));
                }
                if let Some(sec) = self.analysis.layout.section(var.offset)
                    && !sec.executable
                {
                    return format!("&g_{:X}", var.offset);
                }
            }
            return format!("{var}");
        }
        if var.is_ssa_trackable() && var.version > 0 {
            let key = (var.space, var.offset, var.version);
            if let Some((_, sname)) = self.stack_addrs.get(&key) {
                return format!("&{}", self.resolve_stack_name(sname.clone()));
            }
            if let Some(clean) = self.ssa_names.get(&key) {
                return clean.clone();
            }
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

fn strip_parens_if_atomic(s: &str) -> &str {
    let inner = strip_outer_parens(s);
    if inner.contains(['&', '|', '^', '?', ':']) {
        s
    } else {
        inner
    }
}

fn format_ptr_deref(raw: &str, bits: u32) -> String {
    let inner = strip_outer_parens(raw);
    let ty = match bits {
        8 => "uint8_t",
        16 => "uint16_t",
        32 => "uint32_t",
        _ => "uint64_t",
    };
    let simple = inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if simple {
        format!("*({ty} *){inner}")
    } else {
        format!("*({ty} *)({inner})")
    }
}

fn is_numeric_lit(s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix('-').unwrap_or(t);
    !t.is_empty()
        && (t.starts_with("0x") || t.starts_with("0X") || t.chars().all(|c| c.is_ascii_digit()))
}

fn flip_cmp_sym(op: &str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        "==" => "==",
        "!=" => "!=",
        _ => "!=",
    }
}

fn negate_cmp_sym(op: &str) -> &'static str {
    match op {
        "==" => "!=",
        "!=" => "==",
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        ">=" => "<",
        _ => "!=",
    }
}

fn invert_cond_str(cond: &str) -> String {
    let c = strip_outer_parens(cond.trim());
    for sym in [" == ", " != ", " <= ", " >= ", " < ", " > "] {
        if let Some((l, r)) = c.split_once(sym)
            && !l.contains("&&")
            && !l.contains("||")
            && !r.contains("&&")
            && !r.contains("||")
        {
            return format!("{l} {} {r}", negate_cmp_sym(sym.trim()));
        }
    }
    if let Some(inner) = c.strip_prefix('!') {
        return strip_outer_parens(inner).to_owned();
    }
    format!("!({c})")
}

fn format_cmp_const(s: &str, signed: bool, _width: u16) -> &str {
    if signed && matches!(s, "0xFFFFFFFFFFFFFFFF" | "0xFFFFFFFF") {
        "-1"
    } else {
        s
    }
}

fn normalize_cmp(lhs: &str, op: &str, rhs: &str, signed: bool, width: u16) -> String {
    let (l, op_out, r) = if is_numeric_lit(lhs) && !is_numeric_lit(rhs) {
        (rhs, flip_cmp_sym(op), lhs)
    } else {
        (lhs, op, rhs)
    };
    let r_fmt = format_cmp_const(r, signed, width);
    format!("{l} {op_out} {r_fmt}")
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
        Op::Add | Op::FAdd => "+",
        Op::Sub | Op::FSub => "-",
        Op::Mul | Op::FMul => "*",
        Op::UDiv | Op::SDiv | Op::FDiv => "/",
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

    #[test]
    fn ssa_decompiler_supports_local_var_rename_and_struct_type_override() {
        // x86-64 (two uses of rbx -> explicit local variable):
        //   mov rbx, qword ptr [rdi]      ; 48 8B 1F
        //   mov rax, qword ptr [rbx + 8]  ; 48 8B 43 08
        //   add rax, qword ptr [rbx]      ; 48 03 03
        //   ret                           ; C3
        let code: &[u8] = &[
            0x48, 0x8B, 0x1F, 0x48, 0x8B, 0x43, 0x08, 0x48, 0x03, 0x03, 0xC3,
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x7000,
            }),
        )
        .unwrap();
        let mut types = TypeLibrary::default();
        types
            .load_c_header("struct frame { uint64_t hdr; uint64_t payload; };")
            .unwrap();
        let base_res = decompile_ssa(&analysis, 0x7000, Some(&types)).unwrap();
        assert!(
            !base_res.local_vars.is_empty(),
            "expected local_vars, got code:\n{}",
            base_res.pseudocode.text("f")
        );
        let target_key = base_res.local_vars[0].key.clone();
        let overrides = BTreeMap::from([(
            target_key,
            LocalVarOverride {
                name: Some("frm".into()),
                c_type: Some("struct frame *".into()),
            },
        )]);
        let typed = decompile_ssa_with_overrides(&analysis, 0x7000, Some(&types), Some(&overrides))
            .unwrap();
        let rendered = typed.pseudocode.text("f");
        assert!(
            rendered.contains("frm") && rendered.contains("frm->payload"),
            "expected local struct override in:\n{rendered}"
        );
    }

    #[test]
    fn ssa_decompiler_renders_x86_float_arithmetic_cleanly() {
        // addsd xmm0, xmm1       ; F2 0F 58 C1
        // cvttsd2si rax, xmm0    ; F2 48 0F 2C C0
        // ret                    ; C3
        let code: &[u8] = &[0xF2, 0x0F, 0x58, 0xC1, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0xC3];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x8000,
            }),
        )
        .unwrap();
        let res = decompile_ssa(&analysis, 0x8000, None).unwrap();
        let rendered = res.pseudocode.text("fp");
        assert!(
            rendered.contains("+") && rendered.contains("int64_t"),
            "expected double FP lifting:\n{rendered}"
        );
    }

    #[test]
    fn ssa_decompiler_eliminates_duplicate_gotos_and_renders_c_derefs() {
        let analysis = Analysis::analyze(
            Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
            None,
            None,
        )
        .unwrap();
        let main_addr = analysis.by_name("_main").unwrap();
        let res = decompile_ssa(&analysis, main_addr, None).unwrap();
        let rendered = res.pseudocode.text("_main");
        assert!(!rendered.contains("load32("), "{rendered}");
        assert!(!rendered.contains("store32("), "{rendered}");
        let lines: Vec<&str> = rendered.lines().collect();
        for w in lines.windows(2) {
            if w[0].trim().starts_with("goto ") {
                assert_ne!(w[0].trim(), w[1].trim(), "duplicate goto:\n{rendered}");
            }
        }
    }
}
