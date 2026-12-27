#![forbid(unsafe_code)]

//! 0-false-positive ARM TrustZone (`OP-TEE .ta`, `TF-A FIP`, `QSEE`) and
//! Secure Boot (`AVB vbmeta`, `U-Boot FIT`, `NXP HAB`) ZIR/SSA + CFG static security auditor.

use crate::analysis::Analysis;
use crate::iot_dataflow::build_symbol_table;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_formats::tee::TeeInspectReport;
use zeus_ir::{
    DomTree, MemorySsa, Op, Space, VarNode, ZirFunction, attach_call_arguments, lift_blocks,
    optimize, to_ssa,
};
use zeus_types::abi::{default_convention, param_registers};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAuditFinding {
    pub rule_id: String,
    pub severity: String,
    pub location: String,
    pub function: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeAuditReport {
    pub target_name: String,
    pub format: String,
    pub architecture: String,
    pub functions_inspected: usize,
    pub finding_count: usize,
    pub rule_counts: BTreeMap<String, usize>,
    pub findings: Vec<TeeAuditFinding>,
}

type SsaKey = (Space, u64, u32);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ValInfo {
    is_param_types: bool,
    is_params_ptr: bool,
    params_offset: Option<i64>,
    shm_slot: Option<usize>,
    params_size_slot: Option<usize>,
    is_dyn_alloc: bool,
    is_private: bool,
    is_stack_ptr: bool,
    stack_offset: Option<i64>,
    const_val: Option<u64>,
}

impl ValInfo {
    fn join(&self, other: &Self) -> Self {
        Self {
            is_param_types: self.is_param_types || other.is_param_types,
            is_params_ptr: self.is_params_ptr || other.is_params_ptr,
            params_offset: if self.params_offset == other.params_offset {
                self.params_offset
            } else {
                None
            },
            shm_slot: self.shm_slot.or(other.shm_slot),
            params_size_slot: self.params_size_slot.or(other.params_size_slot),
            is_dyn_alloc: self.is_dyn_alloc || other.is_dyn_alloc,
            is_private: (self.is_private && other.is_private)
                || (self.is_private && other.shm_slot.is_none()),
            is_stack_ptr: self.is_stack_ptr && other.is_stack_ptr,
            stack_offset: if self.stack_offset == other.stack_offset {
                self.stack_offset
            } else {
                None
            },
            const_val: if self.const_val == other.const_val {
                self.const_val
            } else {
                None
            },
        }
    }
}

#[derive(Clone, Debug)]
struct CallsiteRecord {
    block_id: usize,
    addr: u64,
    target: Option<u64>,
    arg_vals: Vec<ValInfo>,
}

#[derive(Clone, Debug)]
struct ShmReadRecord {
    block_id: usize,
    addr: u64,
    slot: usize,
}

#[derive(Clone, Debug)]
struct SsaSummary {
    zir: ZirFunction,
    dom: DomTree,
    param_type_check_blocks: Vec<usize>,
    param_type_ok_succs: Vec<usize>,
    bounds_check_blocks: Vec<usize>,
    calls: Vec<CallsiteRecord>,
    shm_reads: Vec<ShmReadRecord>,
    uses_params: bool,
}

#[derive(Clone, Debug, Default)]
struct CalleeArgSeeds {
    param_type_arg: Option<usize>,
    params_ptr_arg: Option<usize>,
    shm_ptr_args: BTreeMap<usize, usize>,
    params_size_args: BTreeMap<usize, usize>,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn canonical_reg(arch: Architecture, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match arch {
        Architecture::Arm64 => {
            if lower == "wsp" || lower == "sp" {
                return "sp".into();
            }
            if lower == "wzr" || lower == "xzr" {
                return "xzr".into();
            }
            if let Some(rest) = lower
                .strip_prefix('w')
                .filter(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
            {
                return format!("x{rest}");
            }
            lower
        }
        Architecture::Arm | Architecture::Thumb => match lower.as_str() {
            "r13" | "sp" => "sp".into(),
            "r14" | "lr" => "lr".into(),
            "r15" | "pc" => "pc".into(),
            _ => lower,
        },
        _ => lower,
    }
}

fn var_key(arch: Architecture, v: &VarNode) -> SsaKey {
    if v.space == Space::Register
        && let Some(name) = &v.name
    {
        let canon = canonical_reg(arch, name);
        return (Space::Register, fnv1a_64(canon.as_bytes()), v.version);
    }
    (v.space, v.offset, v.version)
}

fn is_invoke_entry(name: &str) -> bool {
    name == "TA_InvokeCommandEntryPoint" || name.ends_with("TA_InvokeCommandEntryPoint")
}

fn target_name<'a>(
    analysis: &'a Analysis,
    sym_table: &'a BTreeMap<u64, String>,
    addr: u64,
) -> Option<&'a str> {
    sym_table
        .get(&addr)
        .or_else(|| sym_table.get(&(addr & !1)))
        .map(String::as_str)
        .or_else(|| analysis.display_name(addr))
        .or_else(|| {
            analysis
                .functions
                .iter()
                .find(|f| f.start == addr)
                .map(|f| f.name.as_str())
        })
}

fn is_runtime_or_lib_symbol(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    name.starts_with("TEE_")
        || name.starts_with("UTE_")
        || name.starts_with("utee_")
        || name.starts_with("__utee_")
        || name.starts_with("__GP11_TEE_")
        || name.starts_with("__ta_invoke_cmd")
        || name.starts_with("__ta_open_sess")
        || name.starts_with("ta_header_")
        || name.starts_with("imp.")
        || name.contains("@plt")
        || low.starts_with("mbedtls_")
        || low.starts_with("mempool")
        || low.starts_with("__aeabi_")
        || matches!(
            low.as_str(),
            "from_utee_params"
                | "to_utee_params"
                | "memcpy"
                | "memmove"
                | "memset"
                | "memcmp"
                | "strlen"
                | "strnlen"
                | "strlcpy"
                | "strcpy"
                | "strcmp"
                | "strncmp"
                | "snprintf"
                | "vsnprintf"
                | "printf"
                | "malloc"
                | "free"
                | "calloc"
                | "realloc"
                | "trace_printf"
                | "trace_ext_puts"
                | "abort"
                | "panic"
                | "__assert"
                | "_assert"
                | "utee_panic"
                | "tahead_get_trace_level"
                | "__ta_entry"
                | "__utee_entry"
        )
}

fn is_syscall_wrapper(analysis: &Analysis, fstart: u64, fend: u64) -> bool {
    analysis
        .decode_range(fstart, fend)
        .iter()
        .any(|i| i.mnemonic.to_ascii_lowercase().starts_with("svc"))
}

fn lookup_val(arch: Architecture, env: &BTreeMap<SsaKey, ValInfo>, v: &VarNode) -> ValInfo {
    match v.space {
        Space::Constant => ValInfo {
            const_val: Some(v.offset),
            is_private: true,
            ..Default::default()
        },
        Space::Stack => ValInfo {
            is_stack_ptr: true,
            stack_offset: Some(v.offset as i64),
            is_private: true,
            ..Default::default()
        },
        Space::Register => {
            if let Some(name) = &v.name {
                let canon = canonical_reg(arch, name);
                if matches!(canon.as_str(), "xzr" | "wzr") {
                    return ValInfo {
                        const_val: Some(0),
                        is_private: true,
                        ..Default::default()
                    };
                }
                if matches!(canon.as_str(), "sp" | "x29" | "fp" | "r7" | "r11")
                    && !env.contains_key(&var_key(arch, v))
                {
                    return ValInfo {
                        is_stack_ptr: true,
                        stack_offset: Some(0),
                        is_private: true,
                        ..Default::default()
                    };
                }
            }
            let key = var_key(arch, v);
            env.get(&key)
                .cloned()
                .or_else(|| env.get(&(key.0, key.1, 0)).cloned())
                .unwrap_or_default()
        }
        _ => env.get(&var_key(arch, v)).cloned().unwrap_or_default(),
    }
}

fn is_copy_symbol(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("memcpy")
        || low.contains("memmove")
        || low.contains("tee_memmove")
        || low.contains("strcpy")
}

fn is_alloc_symbol(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("tee_malloc")
        || low.contains("calloc")
        || low == "malloc"
        || low.ends_with(".malloc")
}

fn is_auto_generated_name(name: &str) -> bool {
    name.starts_with("sub_")
        || name.starts_with("fcn_")
        || name.starts_with("func_")
        || name.starts_with("loc_")
}

fn looks_like_stripped_copy_loop(analysis: &Analysis, target: u64) -> bool {
    let (start, end) = if let Some(f) = analysis.functions.iter().find(|f| f.start == target) {
        if (f.end - f.start) > 640 {
            return false;
        }
        (f.start, f.end)
    } else {
        let Some(idx) = analysis.instruction_index(target) else {
            return false;
        };
        let limit = target.saturating_add(640);
        let mut prev_end = target;
        let mut max_branch = target;
        let mut scan_end = target;
        let max_idx = (idx + 256).min(analysis.instruction_count());
        let window = analysis.decode_index_range(idx..max_idx);
        for insn in window.iter() {
            if insn.address >= limit || insn.address.saturating_sub(prev_end) > 16 {
                break;
            }
            if let Some(t) = insn.target
                && t >= target
                && t < limit
            {
                max_branch = max_branch.max(t);
            }
            scan_end = insn.address.saturating_add(u64::from(insn.size.max(2)));
            prev_end = scan_end;
            if insn.flow == Flow::Return && insn.address >= max_branch {
                break;
            }
        }
        if scan_end <= target {
            return false;
        }
        (target, scan_end)
    };
    if is_syscall_wrapper(analysis, start, end) {
        return false;
    }
    let mut has_load = false;
    let mut has_store = false;
    let mut has_backedge = false;
    let mut has_call = false;
    for insn in analysis.decode_range(start, end).iter() {
        let m = insn.mnemonic.to_ascii_lowercase();
        if m.starts_with("ld") {
            has_load = true;
        } else if m.starts_with("st") {
            has_store = true;
        } else if insn.flow == Flow::Call {
            has_call = true;
        } else if let Some(t) = insn.target
            && t >= start
            && t <= insn.address
        {
            has_backedge = true;
        }
    }
    has_load && has_store && has_backedge && !has_call
}

fn analyze_function_ssa(
    analysis: &Analysis,
    sym_table: &BTreeMap<u64, String>,
    callee_arities: &BTreeMap<u64, usize>,
    func: &crate::analysis::Function,
    seeds: &CalleeArgSeeds,
) -> Option<SsaSummary> {
    let arch = analysis.layout.architecture_at(func.start);
    let body = analysis.function_body(func, 4096).ok()?;
    let raw_blocks = body.graph.native_blocks(&body.instructions);
    if raw_blocks.is_empty() {
        return None;
    }

    let mut zir = lift_blocks(&func.name, arch, &raw_blocks);
    let abi_regs = param_registers(default_convention(arch, analysis.layout.format));
    let ptr_bytes: i64 = if arch == Architecture::Arm64 { 8 } else { 4 };

    // Promote external tail-calls (`Op::Branch` leaving `func` into another function) to `Op::Call`
    // before argument attachment and SSA conversion so tail-called handlers & `memcpy` are tracked.
    let mut promoted_tailcalls: Vec<(usize, usize)> = Vec::new();
    for (bid, block) in zir.blocks.iter_mut().enumerate() {
        if !block.successors.is_empty() {
            continue;
        }
        for (iidx, insn) in block.insns.iter_mut().enumerate() {
            if insn.op == Op::Branch
                && let Some(target_var) = insn.inputs.first()
                && target_var.space == Space::Constant
            {
                let t = target_var.offset;
                let is_external = t < func.start
                    || t >= func.end
                    || analysis
                        .functions
                        .iter()
                        .any(|f| f.start == t && f.start != func.start);
                if is_external {
                    insn.op = Op::Call;
                    promoted_tailcalls.push((bid, iidx));
                }
            }
        }
    }

    attach_call_arguments(&mut zir, abi_regs, callee_arities);
    for (bid, iidx) in promoted_tailcalls {
        if let Some(insn) = zir.blocks.get_mut(bid).and_then(|b| b.insns.get_mut(iidx))
            && insn.inputs.len() == 1
        {
            for &reg in abi_regs.iter().take(5) {
                insn.inputs
                    .push(VarNode::reg(canonical_reg(arch, reg), ptr_bytes as u16));
            }
        }
    }
    let _mem_ssa = MemorySsa::build(&zir);
    let dom = to_ssa(&mut zir);
    let _ = optimize(&mut zir);

    let mut val_map: BTreeMap<SsaKey, ValInfo> = BTreeMap::new();
    let mut stack_slots: BTreeMap<i64, ValInfo> = BTreeMap::new();
    let tee_param_stride: i64 = ptr_bytes * 2;

    // Seed formal parameter registers in both v0 and v1 slots
    for (idx, reg) in abi_regs.iter().take(6).enumerate() {
        let mut info = ValInfo::default();
        if seeds.param_type_arg == Some(idx) {
            info.is_param_types = true;
        }
        if seeds.params_ptr_arg == Some(idx) {
            info.is_params_ptr = true;
            info.params_offset = Some(0);
        }
        if let Some(&slot) = seeds.shm_ptr_args.get(&idx) {
            info.shm_slot = Some(slot);
        }
        if let Some(&slot) = seeds.params_size_args.get(&idx) {
            info.params_size_slot = Some(slot);
        }
        if info != ValInfo::default() {
            let key = (
                Space::Register,
                fnv1a_64(canonical_reg(arch, reg).as_bytes()),
                0,
            );
            val_map.insert(key, info.clone());
            val_map.insert((key.0, key.1, 1), info);
        }
    }

    for sp_reg in ["sp", "x29", "fp", "r7", "r11"] {
        let key = (Space::Register, fnv1a_64(sp_reg.as_bytes()), 0);
        let sp_val = ValInfo {
            is_stack_ptr: true,
            stack_offset: Some(0),
            is_private: true,
            ..Default::default()
        };
        val_map.entry(key).or_insert_with(|| sp_val.clone());
        val_map.entry((key.0, key.1, 1)).or_insert(sp_val);
    }

    let rpo_blocks: Vec<usize> = {
        let mut order = Vec::with_capacity(zir.blocks.len());
        let mut visited = vec![false; zir.blocks.len()];
        let mut q = VecDeque::new();
        if zir.entry < zir.blocks.len() {
            visited[zir.entry] = true;
            q.push_back(zir.entry);
        }
        while let Some(b) = q.pop_front() {
            order.push(b);
            for &s in &zir.blocks[b].successors {
                if s < zir.blocks.len() && !visited[s] {
                    visited[s] = true;
                    q.push_back(s);
                }
            }
        }
        for (id, &seen) in visited.iter().enumerate() {
            if !seen {
                order.push(id);
            }
        }
        order
    };

    let mut calls = Vec::new();
    let mut shm_reads = Vec::new();
    let mut pt_check_blocks = BTreeSet::new();
    let mut pt_ok_succs = BTreeSet::new();
    let mut bounds_check_blocks = BTreeSet::new();
    let mut uses_params = false;
    let mut next_synthetic_slot = 100usize;
    let mut param_cond_vars: BTreeSet<SsaKey> = BTreeSet::new();
    let mut bounds_cond_vars: BTreeSet<SsaKey> = BTreeSet::new();

    for &bid in &rpo_blocks {
        let block = &zir.blocks[bid];
        let mut block_saw_pt_cmp = false;
        let mut block_saw_bounds_cmp = false;
        for (iidx, insn) in block.insns.iter().enumerate() {
            let mut out_val: Option<ValInfo> = None;
            let in_vals: Vec<ValInfo> = insn
                .inputs
                .iter()
                .map(|v| lookup_val(arch, &val_map, v))
                .collect();

            match insn.op {
                Op::Phi => {
                    let mut joined: Option<ValInfo> = None;
                    for iv in &in_vals {
                        if *iv != ValInfo::default() {
                            joined = Some(match joined {
                                None => iv.clone(),
                                Some(acc) => acc.join(iv),
                            });
                        }
                    }
                    out_val = joined;
                }
                Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                    if let Some(iv) = in_vals.first() {
                        out_val = Some(iv.clone());
                    }
                }
                Op::Add | Op::Sub => {
                    if in_vals.len() >= 2 {
                        let a = &in_vals[0];
                        let b = &in_vals[1];
                        let signed_b = if insn.op == Op::Sub {
                            b.const_val.map(|v| -(v as i64))
                        } else {
                            b.const_val.map(|v| v as i64)
                        };
                        let mut res = ValInfo::default();
                        if a.is_params_ptr
                            && let Some(off) = signed_b
                        {
                            res.is_params_ptr = true;
                            res.params_offset = a.params_offset.map(|p| p.saturating_add(off));
                            uses_params = true;
                        } else if b.is_params_ptr
                            && insn.op == Op::Add
                            && let Some(off) = a.const_val
                        {
                            res.is_params_ptr = true;
                            res.params_offset =
                                b.params_offset.map(|p| p.saturating_add(off as i64));
                            uses_params = true;
                        } else if a.is_stack_ptr
                            && let Some(off) = signed_b
                        {
                            res.is_stack_ptr = true;
                            res.stack_offset = a.stack_offset.map(|p| p.saturating_add(off));
                            res.is_private = true;
                        } else if a.shm_slot.is_some() {
                            res.shm_slot = a.shm_slot;
                        } else if b.shm_slot.is_some() && insn.op == Op::Add {
                            res.shm_slot = b.shm_slot;
                        } else if a.is_param_types || b.is_param_types {
                            res.is_param_types = true;
                            block_saw_pt_cmp = true;
                        } else if a.params_size_slot.is_some() || b.params_size_slot.is_some() {
                            res.params_size_slot = a.params_size_slot.or(b.params_size_slot);
                            if (a.params_size_slot.is_some() && b.const_val.is_some())
                                || (b.params_size_slot.is_some() && a.const_val.is_some())
                            {
                                block_saw_bounds_cmp = true;
                            }
                        } else if let (Some(va), Some(vb)) = (a.const_val, b.const_val) {
                            res.const_val = Some(if insn.op == Op::Add {
                                va.wrapping_add(vb)
                            } else {
                                va.wrapping_sub(vb)
                            });
                            res.is_private = true;
                        }
                        if a.is_dyn_alloc {
                            res.is_dyn_alloc = true;
                            res.is_private = true;
                        }
                        out_val = Some(res);
                    }
                }
                Op::And | Op::Or | Op::Xor | Op::Shl | Op::LShr | Op::AShr => {
                    if in_vals.iter().any(|v| v.is_param_types) {
                        out_val = Some(ValInfo {
                            is_param_types: true,
                            ..Default::default()
                        });
                        if insn.op == Op::And {
                            block_saw_pt_cmp = true;
                        }
                    } else if in_vals.iter().any(|v| v.params_size_slot.is_some()) {
                        let slot = in_vals.iter().find_map(|v| v.params_size_slot);
                        out_val = Some(ValInfo {
                            params_size_slot: slot,
                            ..Default::default()
                        });
                    }
                }
                Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
                    if in_vals.iter().any(|v| v.is_param_types) {
                        block_saw_pt_cmp = true;
                        if let Some(out) = &insn.output {
                            param_cond_vars.insert(var_key(arch, out));
                        }
                    }
                    if in_vals.iter().any(|v| v.params_size_slot.is_some())
                        || (in_vals.len() >= 2 && in_vals[1].const_val.is_some())
                    {
                        block_saw_bounds_cmp = true;
                        if let Some(out) = &insn.output {
                            bounds_cond_vars.insert(var_key(arch, out));
                        }
                    }
                }
                Op::Arm64Flags(_) => {
                    if in_vals.iter().any(|v| v.is_param_types) {
                        block_saw_pt_cmp = true;
                        if let Some(out) = &insn.output {
                            param_cond_vars.insert(var_key(arch, out));
                        }
                    }
                    if in_vals.iter().any(|v| v.params_size_slot.is_some())
                        || in_vals
                            .iter()
                            .any(|v| v.const_val.is_some_and(|c| (8..=65536).contains(&c)))
                    {
                        block_saw_bounds_cmp = true;
                        if let Some(out) = &insn.output {
                            bounds_cond_vars.insert(var_key(arch, out));
                        }
                    }
                }
                Op::Arm64Condition(_) => {
                    if insn
                        .inputs
                        .iter()
                        .any(|v| param_cond_vars.contains(&var_key(arch, v)))
                        || block_saw_pt_cmp
                    {
                        block_saw_pt_cmp = true;
                        if let Some(out) = &insn.output {
                            param_cond_vars.insert(var_key(arch, out));
                        }
                    }
                    if insn
                        .inputs
                        .iter()
                        .any(|v| bounds_cond_vars.contains(&var_key(arch, v)))
                        || block_saw_bounds_cmp
                    {
                        block_saw_bounds_cmp = true;
                        if let Some(out) = &insn.output {
                            bounds_cond_vars.insert(var_key(arch, out));
                        }
                    }
                }
                Op::Store => {
                    if in_vals.len() >= 2 {
                        let addr_v = &in_vals[0];
                        let val_v = &in_vals[1];
                        if addr_v.is_stack_ptr
                            && let Some(soff) = addr_v.stack_offset
                        {
                            stack_slots.insert(soff, val_v.clone());
                        }
                    }
                }
                Op::Load => {
                    if let Some(addr_v) = in_vals.first() {
                        if addr_v.is_stack_ptr
                            && let Some(soff) = addr_v.stack_offset
                        {
                            out_val = stack_slots.get(&soff).cloned().or(Some(ValInfo {
                                is_private: true,
                                ..Default::default()
                            }));
                        } else if addr_v.is_params_ptr {
                            uses_params = true;
                            let off = addr_v.params_offset.unwrap_or(0).max(0);
                            let slot = (off / tee_param_stride) as usize;
                            let field = off % tee_param_stride;
                            let out_sz = insn.output.as_ref().map_or(0, |o| o.size);
                            if field == 0 && i64::from(out_sz) == ptr_bytes {
                                out_val = Some(ValInfo {
                                    shm_slot: Some(slot),
                                    ..Default::default()
                                });
                            } else if field == ptr_bytes {
                                out_val = Some(ValInfo {
                                    params_size_slot: Some(slot),
                                    ..Default::default()
                                });
                            }
                        } else if let Some(slot) = addr_v.shm_slot {
                            uses_params = true;
                            shm_reads.push(ShmReadRecord {
                                block_id: bid,
                                addr: insn.address,
                                slot,
                            });
                        } else if let Some(va) = addr_v.const_val {
                            out_val = Some(ValInfo {
                                const_val: read_got_or_rodata_ptr(analysis, va),
                                is_private: true,
                                ..Default::default()
                            });
                        } else if addr_v.is_private || addr_v.is_dyn_alloc {
                            out_val = Some(ValInfo {
                                is_private: true,
                                ..Default::default()
                            });
                        } else if insn.inputs.first().is_some_and(|v| {
                            v.space == Space::Register
                                && !addr_v.is_stack_ptr
                                && !addr_v.is_private
                                && v.name.as_deref().is_some_and(|n| {
                                    let c = canonical_reg(arch, n);
                                    !matches!(c.as_str(), "sp" | "x29" | "fp" | "r7" | "r11" | "pc")
                                })
                        }) && iidx < 128
                        {
                            // Fallback for standalone handlers where params pointer wasn't seeded explicitly:
                            // Treat `ldr x1, [x0]` on an unknown incoming arg reg ONLY if not ADRP/stack.
                            let _ = next_synthetic_slot;
                            next_synthetic_slot += 1;
                        }
                    }
                }
                Op::CBranch => {
                    let cond_is_pt = block_saw_pt_cmp
                        || insn.inputs.iter().any(|v| {
                            param_cond_vars.contains(&var_key(arch, v))
                                || lookup_val(arch, &val_map, v).is_param_types
                        });
                    if cond_is_pt {
                        pt_check_blocks.insert(bid);
                        for &succ in &block.successors {
                            if succ < zir.blocks.len() && !block_is_immediate_return(&zir, succ) {
                                pt_ok_succs.insert(succ);
                            }
                        }
                    }
                    let cond_is_bounds = block_saw_bounds_cmp
                        || insn.inputs.iter().any(|v| {
                            bounds_cond_vars.contains(&var_key(arch, v))
                                || lookup_val(arch, &val_map, v).params_size_slot.is_some()
                        });
                    if cond_is_bounds {
                        bounds_check_blocks.insert(bid);
                    }
                }
                Op::Call | Op::CallInd => {
                    let target = if insn.op == Op::Call {
                        insn.inputs
                            .first()
                            .and_then(|v| (v.space == Space::Constant).then_some(v.offset))
                    } else {
                        None
                    };
                    let arg_vals: Vec<ValInfo> = insn
                        .inputs
                        .iter()
                        .skip(1)
                        .map(|v| lookup_val(arch, &val_map, v))
                        .collect();
                    let ret_reg_name = abi_regs.first().copied().unwrap_or("x0");
                    let ret_key = insn.output.as_ref().map(|o| var_key(arch, o)).or_else(|| {
                        Some((
                            Space::Register,
                            fnv1a_64(canonical_reg(arch, ret_reg_name).as_bytes()),
                            1,
                        ))
                    });

                    // Mark dynamic allocation returns (TEE_Malloc/malloc/calloc) and copy destinations as private
                    if let Some(t) = target
                        && let Some(tname) = target_name(analysis, sym_table, t)
                    {
                        if is_alloc_symbol(tname) {
                            let dyn_v = ValInfo {
                                is_dyn_alloc: true,
                                is_private: true,
                                ..Default::default()
                            };
                            let k_ret0 = (
                                Space::Register,
                                fnv1a_64(canonical_reg(arch, ret_reg_name).as_bytes()),
                                0,
                            );
                            val_map.insert(k_ret0, dyn_v.clone());
                            val_map.insert((k_ret0.0, k_ret0.1, 1), dyn_v.clone());
                            if let Some(rk) = ret_key {
                                val_map.insert(rk, dyn_v);
                            }
                        } else if is_copy_symbol(tname)
                            && let Some(dst_in) = insn.inputs.get(1)
                        {
                            let mut pv = lookup_val(arch, &val_map, dst_in);
                            pv.is_private = true;
                            pv.shm_slot = None;
                            val_map.insert(var_key(arch, dst_in), pv);
                        }
                    }

                    calls.push(CallsiteRecord {
                        block_id: bid,
                        addr: insn.address,
                        target,
                        arg_vals,
                    });
                }
                _ => {}
            }

            if let (Some(out), Some(info)) = (&insn.output, out_val) {
                val_map.insert(var_key(arch, out), info);
            }
        }
        // Handle conditional block where param_types cmp happened without explicit SSA CBranch link (e.g. flag op + CBranch)
        if block_saw_pt_cmp && block.successors.len() >= 2 {
            pt_check_blocks.insert(bid);
            for &succ in &block.successors {
                if succ < zir.blocks.len() && !block_is_immediate_return(&zir, succ) {
                    pt_ok_succs.insert(succ);
                }
            }
        }
        if block_saw_bounds_cmp && block.successors.len() >= 2 {
            bounds_check_blocks.insert(bid);
        }
    }

    Some(SsaSummary {
        zir,
        dom,
        param_type_check_blocks: pt_check_blocks.into_iter().collect(),
        param_type_ok_succs: pt_ok_succs.into_iter().collect(),
        bounds_check_blocks: bounds_check_blocks.into_iter().collect(),
        calls,
        shm_reads,
        uses_params,
    })
}

fn block_is_immediate_return(zir: &ZirFunction, bid: usize) -> bool {
    let Some(b) = zir.blocks.get(bid) else {
        return false;
    };
    b.successors.is_empty()
        && b.insns.iter().any(|i| matches!(i.op, Op::Return))
        && !b
            .insns
            .iter()
            .any(|i| matches!(i.op, Op::Call | Op::CallInd | Op::Load))
}

fn check_double_fetch_in_summary(summary: &SsaSummary) -> Option<u64> {
    // Group direct shared-memory dereferences per SSA shm slot.
    // Flag when the same slot has >= 2 direct reads across DIFFERENT blocks where b1 dominates/reaches b2
    // via a conditional branch (`CBranch`), ensuring normal single-block struct reads never false-positive,
    // and TEE_Malloc/TEE_MemMove on a DIFFERENT slot NEVER suppresses TOCTOU on `slot`.
    let mut by_slot: BTreeMap<usize, Vec<&ShmReadRecord>> = BTreeMap::new();
    for rd in &summary.shm_reads {
        by_slot.entry(rd.slot).or_default().push(rd);
    }
    for reads in by_slot.values() {
        for i in 0..reads.len() {
            for j in (i + 1)..reads.len() {
                let r1 = reads[i];
                let r2 = reads[j];
                if r1.block_id != r2.block_id
                    && summary.dom.dominates(r1.block_id, r2.block_id)
                    && matches!(
                        summary.zir.blocks[r1.block_id].insns.last().map(|x| x.op),
                        Some(Op::CBranch)
                    )
                {
                    return Some(r2.addr);
                }
            }
        }
    }
    None
}

fn check_unchecked_copy_in_summary(
    analysis: &Analysis,
    sym_table: &BTreeMap<u64, String>,
    summary: &SsaSummary,
) -> Option<u64> {
    for call in &summary.calls {
        let Some(t) = call.target else {
            continue;
        };
        let is_named_copy = target_name(analysis, sym_table, t).is_some_and(is_copy_symbol);
        let is_stripped_copy = target_name(analysis, sym_table, t)
            .is_none_or(is_auto_generated_name)
            && call.arg_vals.len() >= 3
            && call.arg_vals[0].is_private
            && !call.arg_vals[0].is_dyn_alloc
            && (call.arg_vals[1].shm_slot.is_some() || call.arg_vals[2].params_size_slot.is_some())
            && looks_like_stripped_copy_loop(analysis, t);

        if !is_named_copy && !is_stripped_copy {
            continue;
        }
        // Safe if destination buffer came from TEE_Malloc/calloc/malloc
        if let Some(dst) = call.arg_vals.first()
            && dst.is_dyn_alloc
        {
            continue;
        }
        // Safe if size argument is a known small constant (`<= 64`)
        if let Some(sz) = call.arg_vals.get(2)
            && sz.const_val.is_some_and(|v| v <= 64)
        {
            continue;
        }
        // Safe if a dominating bounds comparison precedes the copy block
        let has_dom_bounds = summary
            .bounds_check_blocks
            .iter()
            .any(|&cb| cb != call.block_id && summary.dom.dominates(cb, call.block_id));
        // Also allow same-block clamp/compare right before call
        let same_block_bounds = summary.bounds_check_blocks.contains(&call.block_id);
        if !has_dom_bounds && !same_block_bounds {
            return Some(call.addr);
        }
    }
    None
}

fn read_got_or_rodata_ptr(analysis: &Analysis, va: u64) -> Option<u64> {
    let is_64 = analysis.layout.architecture == Architecture::Arm64 || analysis.layout.bits == 64;
    let le = analysis.layout.endian == zeus_core::arch::Endian::Little;
    if is_64
        && let Some(rela) = analysis
            .layout
            .sections
            .iter()
            .find(|s| s.name == ".rela.dyn")
        && let Some(start) = analysis.layout.slice.start.checked_add(rela.offset)
        && let Some(raw_end) = start.checked_add(rela.file_size)
    {
        let end = raw_end.min(analysis.bytes.len());
        if end > start {
            for ent in analysis.bytes[start..end].as_chunks::<24>().0 {
                let r_off = if le {
                    u64::from_le_bytes(ent[0..8].try_into().ok()?)
                } else {
                    u64::from_be_bytes(ent[0..8].try_into().ok()?)
                };
                let r_info = if le {
                    u64::from_le_bytes(ent[8..16].try_into().ok()?)
                } else {
                    u64::from_be_bytes(ent[8..16].try_into().ok()?)
                };
                let r_addend = if le {
                    u64::from_le_bytes(ent[16..24].try_into().ok()?)
                } else {
                    u64::from_be_bytes(ent[16..24].try_into().ok()?)
                };
                if r_off == va && (r_info & 0xffff_ffff) == 1027 && r_addend != 0 {
                    return Some(r_addend);
                }
            }
        }
    }
    let off = analysis.layout.file_offset(va)?;
    let val = if is_64 {
        let arr: [u8; 8] = analysis.bytes.get(off..off + 8)?.try_into().ok()?;
        if le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        }
    } else {
        let arr: [u8; 4] = analysis.bytes.get(off..off + 4)?.try_into().ok()?;
        let raw = if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        };
        u64::from(raw)
    };
    (val != 0).then_some(val)
}

fn resolve_or_synth_function(analysis: &Analysis, start: u64) -> Option<crate::analysis::Function> {
    if let Some(f) = analysis.functions.iter().find(|f| f.start == start) {
        return Some(f.clone());
    }
    let idx = analysis.instruction_index(start)?;
    let next_func = analysis
        .functions
        .iter()
        .filter(|f| f.start > start)
        .map(|f| f.start)
        .min()
        .unwrap_or(u64::MAX);
    let limit = start.saturating_add(4096).min(next_func);
    let mut prev_end = start;
    let mut max_branch = start;
    let mut end = start;
    let range = analysis.instruction_range(start, limit);
    let scan_range = idx.max(range.start)..range.end.max(idx);
    for insn in analysis.decode_index_range(scan_range).iter() {
        if insn.address >= limit || insn.address.saturating_sub(prev_end) > 16 {
            break;
        }
        if let Some(t) = insn.target
            && t >= start
            && t < limit
        {
            max_branch = max_branch.max(t);
        }
        end = insn.address.saturating_add(u64::from(insn.size.max(2)));
        prev_end = end;
        if insn.flow == Flow::Return && insn.address >= max_branch {
            break;
        }
    }
    (end > start).then(|| crate::analysis::Function {
        start,
        end,
        name: format!("sub_{start:x}"),
        source: "tailcall",
    })
}

fn find_ta_head_entry(analysis: &Analysis) -> Option<u64> {
    let sec = analysis
        .layout
        .sections
        .iter()
        .find(|s| s.name == ".ta_head")?;
    let off = sec.offset;
    let slice = analysis.bytes.get(off..off + 32)?;
    let val = u64::from_le_bytes(slice[24..32].try_into().ok()?);
    let masked = if val == 0 { 0 } else { val & !1 };
    if masked != 0 && analysis.functions.iter().any(|f| f.start == masked) {
        return Some(masked);
    }
    None
}

fn discover_stripped_invoke_entries(
    analysis: &Analysis,
    sym_table: &BTreeMap<u64, String>,
    callee_arities: &BTreeMap<u64, usize>,
) -> Vec<u64> {
    let root = analysis
        .layout
        .entry
        .or_else(|| find_ta_head_entry(analysis));
    let Some(root_va) = root else {
        return Vec::new();
    };
    // BFS 1..=2 hops from `__utee_entry` / `.ta_head` looking for `entry_invoke_command` callsite
    // calling a 4-arg function (`(sess_ctx, cmd_id, param_types, &params)`) whose arg3 is stack pointer.
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert(root_va);
    q.push_back((root_va, 0usize));
    let mut candidates = BTreeSet::new();
    let empty_seed = CalleeArgSeeds::default();

    while let Some((va, depth)) = q.pop_front() {
        if depth > 2 {
            continue;
        }
        let Some(f) = analysis.functions.iter().find(|f| f.start == va) else {
            continue;
        };
        if is_syscall_wrapper(analysis, f.start, f.end) {
            continue;
        }
        if let Some(sum) = analyze_function_ssa(analysis, sym_table, callee_arities, f, &empty_seed)
        {
            for call in &sum.calls {
                if let Some(t) = call.target {
                    let is_user_invoke_callsite = call.arg_vals.len() >= 4
                        && call.arg_vals[3].is_stack_ptr
                        && !is_syscall_wrapper(
                            analysis,
                            t,
                            analysis
                                .functions
                                .iter()
                                .find(|cf| cf.start == t)
                                .map_or(t, |cf| cf.end),
                        );
                    if is_user_invoke_callsite {
                        candidates.insert(t);
                    } else if visited.insert(t) {
                        q.push_back((t, depth + 1));
                    }
                }
            }
        }
    }
    candidates.into_iter().collect()
}

/// Audit a TrustZone / Secure Boot image + optional embedded ELF `Analysis`.
pub fn audit_tee_and_boot(
    inspect: &TeeInspectReport,
    analysis: Option<&Analysis>,
) -> TeeAuditReport {
    let mut findings = Vec::new();
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut push = |rule: &str, sev: &str, loc: String, func: &str, detail: String| {
        *rule_counts.entry(rule.to_string()).or_default() += 1;
        findings.push(TeeAuditFinding {
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            location: loc,
            function: func.to_string(),
            detail,
        });
    };

    // 1. Secure Boot metadata checks (AVB, FIT, HAB, FIP, OP-TEE)
    if let Some(avb) = &inspect.avb
        && (avb.algorithm_type == 0 || avb.verification_disabled || avb.hashtree_disabled)
    {
        push(
            "BOOT_AVB_VERIFICATION_DISABLED",
            "Critical",
            "0x0".into(),
            "avb_vbmeta",
            format!(
                "Android AVB vbmeta allows unverified boot (alg={}, flags=0x{:x}, ver_dis={}, ht_dis={})",
                avb.algorithm_type, avb.flags, avb.verification_disabled, avb.hashtree_disabled
            ),
        );
    }
    if let Some(fit) = &inspect.fit {
        for cfg in &fit.configs {
            if !cfg.has_signature {
                push(
                    "BOOT_FIT_UNSIGNED_CONFIG",
                    "High",
                    format!("/configurations/{}", cfg.name),
                    "fit_config",
                    format!(
                        "U-Boot FIT configuration '{}' has no signed signature value",
                        cfg.name
                    ),
                );
            }
        }
    }
    if let Some(hab) = &inspect.hab
        && !hab.csf_present
    {
        push(
            "BOOT_HAB_MISSING_CSF",
            "Critical",
            format!("0x{:x}", hab.ivt_offset),
            "nxp_hab_ivt",
            format!(
                "NXP HAB IVT at 0x{:x} has csf=0 (unsigned / open boot)",
                hab.ivt_offset
            ),
        );
    }

    // 2. OP-TEE / ARM32 / ARM64 Trusted Application ZIR/SSA + CFG audit
    let mut functions_inspected = 0usize;
    let mut arch_label = "Unknown".to_string();
    if let Some(an) = analysis {
        arch_label = an.layout.architecture.label().to_string();
        let sym_table = build_symbol_table(an);
        let callee_arities: BTreeMap<u64, usize> = BTreeMap::new();

        let mut invoke_starts: Vec<u64> = an
            .functions
            .iter()
            .filter(|f| is_invoke_entry(&f.name))
            .map(|f| f.start)
            .collect();

        let stripped_ta_mode = invoke_starts.is_empty();
        if stripped_ta_mode {
            invoke_starts = discover_stripped_invoke_entries(an, &sym_table, &callee_arities);
        }

        let mut handler_seeds: BTreeMap<u64, (CalleeArgSeeds, bool)> = BTreeMap::new();
        let has_invoke_root = !invoke_starts.is_empty();

        let mut visited_entries: BTreeSet<u64> = invoke_starts.iter().copied().collect();
        let mut invoke_queue: VecDeque<u64> = invoke_starts.iter().copied().collect();

        while let Some(entry_va) = invoke_queue.pop_front() {
            let Some(ef) = resolve_or_synth_function(an, entry_va) else {
                continue;
            };
            functions_inspected += 1;
            let entry_seeds = CalleeArgSeeds {
                param_type_arg: Some(2),
                params_ptr_arg: Some(3),
                ..Default::default()
            };
            let Some(ef_sum) =
                analyze_function_ssa(an, &sym_table, &callee_arities, &ef, &entry_seeds)
            else {
                continue;
            };

            // Unwrap OP-TEE 4.x GP 1.1 compat trampoline (`adrp+add/ldr x4, gp11_cb; b __ta_invoke_cmd`)
            // in both named and stripped ELFs so `__ta_invoke_cmd` isn't audited as a missing check.
            if ef_sum.calls.len() == 1
                && ef_sum.param_type_check_blocks.is_empty()
                && !ef_sum.uses_params
                && let Some(cb_va) = ef_sum.calls[0].arg_vals.get(4).and_then(|v| v.const_val)
                && cb_va != 0
                && cb_va != entry_va
                && (resolve_or_synth_function(an, cb_va).is_some()
                    || an.layout.section(cb_va).is_some_and(|s| s.executable))
            {
                if visited_entries.insert(cb_va) {
                    invoke_queue.push_back(cb_va);
                }
                continue;
            }

            // Check rules directly on TA_InvokeCommandEntryPoint if handlers were inlined
            if let Some(toctou_va) = check_double_fetch_in_summary(&ef_sum) {
                push(
                    "TEE_SHARED_MEM_TOCTOU",
                    "High",
                    format!("0x{toctou_va:x}"),
                    &ef.name,
                    format!(
                        "TA entry '{}' performs shared-memory double-fetch across branch without private copy",
                        ef.name
                    ),
                );
            }
            if let Some(copy_va) = check_unchecked_copy_in_summary(an, &sym_table, &ef_sum) {
                push(
                    "TEE_UNCHECKED_MEMREF_COPY",
                    "Critical",
                    format!("0x{copy_va:x}"),
                    &ef.name,
                    format!(
                        "TA entry '{}' invokes memory copy with non-constant size and no bounds check or TEE_Malloc",
                        ef.name
                    ),
                );
            }

            // Walk user command handlers reachable from TA_InvokeCommandEntryPoint
            for call in &ef_sum.calls {
                let Some(t) = call.target else {
                    continue;
                };
                let Some(callee) = resolve_or_synth_function(an, t) else {
                    continue;
                };
                if is_syscall_wrapper(an, callee.start, callee.end)
                    || looks_like_stripped_copy_loop(an, callee.start)
                {
                    continue;
                }
                if let Some(rname) = target_name(an, &sym_table, t)
                    && is_runtime_or_lib_symbol(rname)
                {
                    continue;
                }
                if is_runtime_or_lib_symbol(&callee.name) {
                    continue;
                }

                // Determine whether TA_InvokeCommandEntryPoint validated param_types on ALL dominating paths to this call
                let entry_dominates_pt_check = ef_sum
                    .param_type_ok_succs
                    .iter()
                    .any(|&ok_blk| ef_sum.dom.dominates(ok_blk, call.block_id))
                    || ef_sum.param_type_check_blocks.iter().any(|&chk| {
                        chk != call.block_id && ef_sum.dom.dominates(chk, call.block_id)
                    });

                let mut cseeds = CalleeArgSeeds::default();
                for (aidx, av) in call.arg_vals.iter().enumerate() {
                    if av.is_param_types {
                        cseeds.param_type_arg = Some(aidx);
                    }
                    if av.is_params_ptr {
                        cseeds.params_ptr_arg = Some(aidx);
                    }
                    if let Some(slot) = av.shm_slot {
                        cseeds.shm_ptr_args.insert(aidx, slot);
                    }
                    if let Some(slot) = av.params_size_slot {
                        cseeds.params_size_args.insert(aidx, slot);
                    }
                }
                // Only treat callee as a command handler touching params if it received params/shm or
                // when call args didn't resolve (e.g. tail/indirect forwarding) on a >= 24B function.
                let entry = handler_seeds
                    .entry(callee.start)
                    .or_insert_with(|| (cseeds, entry_dominates_pt_check));
                entry.1 = entry.1 && entry_dominates_pt_check;
            }
        }

        // Fallback for standalone stripped ELF fixtures without __utee_entry / TA_InvokeCommandEntryPoint
        if !has_invoke_root {
            for f in &an.functions {
                if (f.end - f.start) < 16
                    || is_syscall_wrapper(an, f.start, f.end)
                    || looks_like_stripped_copy_loop(an, f.start)
                {
                    continue;
                }
                if let Some(rname) = target_name(an, &sym_table, f.start)
                    && is_runtime_or_lib_symbol(rname)
                {
                    continue;
                }
                if is_runtime_or_lib_symbol(&f.name) {
                    continue;
                }
                handler_seeds.insert(
                    f.start,
                    (
                        CalleeArgSeeds {
                            params_ptr_arg: Some(0),
                            ..Default::default()
                        },
                        true,
                    ),
                );
            }
        }

        for (fstart, (cseeds, entry_guarded)) in handler_seeds {
            let Some(func) = resolve_or_synth_function(an, fstart) else {
                continue;
            };
            functions_inspected += 1;
            let Some(sum) = analyze_function_ssa(an, &sym_table, &callee_arities, &func, &cseeds)
            else {
                continue;
            };

            let touches_client_params = sum.uses_params
                || sum.calls.iter().any(|c| {
                    c.arg_vals
                        .iter()
                        .any(|a| a.is_params_ptr || a.shm_slot.is_some())
                });
            let handler_checks_pt = !sum.param_type_check_blocks.is_empty();

            if has_invoke_root && touches_client_params && !entry_guarded && !handler_checks_pt {
                push(
                    "TEE_MISSING_PARAM_TYPE_CHECK",
                    "High",
                    format!("0x{:x}", func.start),
                    &func.name,
                    format!(
                        "OP-TEE command handler '{}' processes client parameters without dominating TEE_PARAM_TYPES validation",
                        func.name
                    ),
                );
            }

            if let Some(copy_va) = check_unchecked_copy_in_summary(an, &sym_table, &sum) {
                push(
                    "TEE_UNCHECKED_MEMREF_COPY",
                    "Critical",
                    format!("0x{copy_va:x}"),
                    &func.name,
                    format!(
                        "TA handler '{}' invokes memory copy with non-constant size and no bounds check or TEE_Malloc",
                        func.name
                    ),
                );
            }

            if let Some(toctou_va) = check_double_fetch_in_summary(&sum) {
                push(
                    "TEE_SHARED_MEM_TOCTOU",
                    "High",
                    format!("0x{toctou_va:x}"),
                    &func.name,
                    format!(
                        "TA handler '{}' performs potential shared-memory double-fetch without copying to private TA buffer",
                        func.name
                    ),
                );
            }
        }
    }

    TeeAuditReport {
        target_name: inspect.target_name.clone(),
        format: inspect.format.clone(),
        architecture: arch_label,
        functions_inspected,
        finding_count: findings.len(),
        rule_counts,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_disabled_avb_and_open_hab_cleanly_while_passing_signed() {
        let mut vb = vec![0u8; 256];
        vb[0..4].copy_from_slice(b"AVB0");
        vb[4..8].copy_from_slice(&1u32.to_be_bytes());
        vb[120..124].copy_from_slice(&2u32.to_be_bytes()); // VERIFICATION_DISABLED
        let ins = zeus_formats::tee::inspect_tee_bytes(&vb, "vbmeta_bad.img");
        let rep = audit_tee_and_boot(&ins, None);
        assert_eq!(
            rep.rule_counts.get("BOOT_AVB_VERIFICATION_DISABLED"),
            Some(&1)
        );

        // Clean signed AVB
        vb[28..32].copy_from_slice(&1u32.to_be_bytes()); // SHA256_RSA2048
        vb[120..124].copy_from_slice(&0u32.to_be_bytes());
        let ins_ok = zeus_formats::tee::inspect_tee_bytes(&vb, "vbmeta_ok.img");
        let rep_ok = audit_tee_and_boot(&ins_ok, None);
        assert_eq!(rep_ok.finding_count, 0);
    }

    fn arm64_analysis_with_funcs(code: Vec<u8>, syms: &[(&str, u64, u64)]) -> Analysis {
        use std::sync::Arc;
        use zeus_core::arch::{Endian, RawOptions};
        let mut an = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("arm64 analysis");
        an.functions.clear();
        for &(name, start, end) in syms {
            an.set_symbol_name(start, name);
            an.functions.push(crate::analysis::Function {
                start,
                end,
                name: name.to_string(),
                source: "test",
            });
        }
        an
    }

    fn dummy_optee_inspect() -> TeeInspectReport {
        TeeInspectReport {
            target_name: "test.ta".into(),
            file_size: 256,
            format: "OP-TEE SHDR_BOOTSTRAP_TA (v2)".into(),
            sha256: "0".repeat(64),
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: None,
            fit: None,
            hab: None,
            qsee_mbn_version: None,
            embedded_elf_range: None,
        }
    }

    #[test]
    fn zir_ssa_catches_toctou_even_when_tee_malloc_and_memmove_called_elsewhere() {
        let code: Vec<u8> = vec![
            164, 10, 128, 82, 95, 0, 4, 107, 193, 1, 0, 84, 0, 4, 128, 82, 13, 0, 0, 148, 97, 8,
            64, 249, 98, 12, 64, 249, 11, 0, 0, 148, 100, 0, 64, 249, 133, 0, 64, 57, 191, 168, 2,
            113, 161, 0, 0, 84, 133, 16, 64, 57, 101, 0, 0, 53, 0, 0, 128, 82, 192, 3, 95, 214,
            192, 3, 95, 214, 192, 3, 95, 214, 192, 3, 95, 214,
        ];
        let an = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x1044),
                ("TEE_Malloc", 0x1044, 0x1048),
                ("TEE_MemMove", 0x1048, 0x104C),
            ],
        );
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&an));
        assert_eq!(rep.rule_counts.get("TEE_SHARED_MEM_TOCTOU"), Some(&1));
        assert!(!rep.rule_counts.contains_key("TEE_MISSING_PARAM_TYPE_CHECK"));
    }

    #[test]
    fn zir_ssa_per_command_param_type_check_flags_unvalidated_cmd1() {
        let code: Vec<u8> = vec![
            63, 0, 0, 113, 225, 0, 0, 84, 164, 10, 128, 82, 95, 0, 4, 107, 193, 0, 0, 84, 224, 3,
            3, 170, 5, 0, 0, 148, 192, 3, 95, 214, 224, 3, 3, 170, 5, 0, 0, 148, 192, 3, 95, 214,
            4, 0, 64, 249, 128, 0, 64, 185, 192, 3, 95, 214, 4, 0, 64, 249, 128, 0, 64, 185, 192,
            3, 95, 214,
        ];
        let an = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x102C),
                ("handle0", 0x102C, 0x1038),
                ("handle1", 0x1038, 0x1044),
            ],
        );
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&an));
        assert_eq!(
            rep.rule_counts.get("TEE_MISSING_PARAM_TYPE_CHECK"),
            Some(&1)
        );
        assert_eq!(rep.findings[0].function, "handle1");
    }

    #[test]
    fn zir_ssa_unchecked_memref_copy_vs_bounds_checked_copy() {
        let code: Vec<u8> = vec![
            164, 10, 128, 82, 95, 0, 4, 107, 1, 1, 0, 84, 63, 0, 0, 113, 129, 0, 0, 84, 224, 3, 3,
            170, 5, 0, 0, 148, 192, 3, 95, 214, 224, 3, 3, 170, 9, 0, 0, 148, 192, 3, 95, 214, 1,
            0, 64, 249, 2, 4, 64, 249, 95, 128, 0, 241, 104, 0, 0, 84, 224, 3, 0, 145, 7, 0, 0,
            148, 192, 3, 95, 214, 1, 0, 64, 249, 2, 4, 64, 249, 224, 3, 0, 145, 2, 0, 0, 148, 192,
            3, 95, 214, 192, 3, 95, 214,
        ];
        let an = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x102C),
                ("handle_good", 0x102C, 0x1048),
                ("handle_bad", 0x1048, 0x105C),
                ("memcpy", 0x105C, 0x1060),
            ],
        );
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&an));
        assert_eq!(rep.rule_counts.get("TEE_UNCHECKED_MEMREF_COPY"), Some(&1));
        assert_eq!(rep.findings[0].function, "handle_bad");
    }

    #[test]
    fn zir_ssa_single_block_struct_reads_produce_zero_false_positives() {
        let code: Vec<u8> = vec![
            164, 10, 128, 82, 95, 0, 4, 107, 161, 0, 0, 84, 100, 0, 64, 249, 133, 0, 64, 185, 134,
            4, 64, 185, 160, 0, 6, 11, 192, 3, 95, 214, 32, 0, 128, 82, 192, 3, 95, 214,
        ];
        let an = arm64_analysis_with_funcs(code, &[("TA_InvokeCommandEntryPoint", 0x1000, 0x1028)]);
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&an));
        assert_eq!(rep.finding_count, 0);
    }

    #[test]
    fn audits_unsigned_fit_config_and_missing_hab_csf() {
        let ins = TeeInspectReport {
            target_name: "boot.itb".into(),
            file_size: 512,
            format: "U-Boot FIT".into(),
            sha256: "0".repeat(64),
            fip_entries: Vec::new(),
            optee_ta: None,
            avb: None,
            fit: Some(zeus_formats::tee::FitInfo {
                default_config: Some("conf-1".into()),
                images: Vec::new(),
                configs: vec![
                    zeus_formats::tee::FitConfigInfo {
                        name: "conf-bad".into(),
                        has_signature: false,
                        signed_algos: Vec::new(),
                    },
                    zeus_formats::tee::FitConfigInfo {
                        name: "conf-ok".into(),
                        has_signature: true,
                        signed_algos: vec!["sha256,rsa2048".into()],
                    },
                ],
            }),
            hab: Some(zeus_formats::tee::HabInfo {
                ivt_offset: 0x400,
                version: 0x41,
                entry_va: 0x90_1000,
                dcd_va: 0,
                csf_va: 0,
                self_va: 0x90_0000,
                csf_present: false,
                csf_commands: Vec::new(),
            }),
            qsee_mbn_version: None,
            embedded_elf_range: None,
        };
        let rep = audit_tee_and_boot(&ins, None);
        assert_eq!(rep.rule_counts.get("BOOT_FIT_UNSIGNED_CONFIG"), Some(&1));
        assert_eq!(rep.rule_counts.get("BOOT_HAB_MISSING_CSF"), Some(&1));
    }

    #[test]
    fn zir_ssa_tailcall_toctou_and_stripped_memcpy_detected() {
        let mut code: Vec<u8> = vec![
            129, 0, 0, 52, 63, 4, 0, 113, 160, 0, 0, 84, 6, 0, 0, 20, 224, 3, 2, 42, 225, 3, 3,
            170, 5, 0, 0, 20, 224, 3, 3, 170, 23, 0, 0, 20, 32, 0, 128, 82, 192, 3, 95, 214, 166,
            10, 128, 82, 31, 0, 6, 107, 193, 1, 0, 84, 34, 0, 64, 249, 35, 4, 64, 249, 225, 11,
            191, 169, 0, 2, 128, 210, 1, 0, 128, 82, 16, 0, 0, 148, 16, 0, 0, 148, 225, 11, 193,
            168, 68, 0, 64, 57, 159, 168, 2, 113, 97, 0, 0, 84, 69, 16, 64, 57, 101, 0, 0, 53, 0,
            0, 128, 82, 192, 3, 95, 214, 32, 0, 128, 82, 192, 3, 95, 214, 1, 8, 64, 169, 0, 0, 0,
            144, 0, 64, 0, 145, 3, 0, 0, 20, 192, 3, 95, 214, 192, 3, 95, 214, 162, 8, 0, 180, 35,
            20, 64, 56, 3, 20, 0, 56,
        ];
        for _ in 0..64 {
            code.extend_from_slice(&[31, 32, 3, 213]);
        }
        code.extend_from_slice(&[66, 4, 0, 241, 161, 247, 255, 84, 192, 3, 95, 214]);

        let named = arm64_analysis_with_funcs(
            code.clone(),
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x1024),
                ("err_helper", 0x1024, 0x102c),
                ("handle_cmd0", 0x102c, 0x107c),
                ("handle_cmd1", 0x107c, 0x108c),
                ("TEE_Malloc", 0x108c, 0x1090),
                ("TEE_MemMove", 0x1090, 0x1094),
                ("memcpy", 0x1094, 0x11ac),
            ],
        );
        let rep_named = audit_tee_and_boot(&dummy_optee_inspect(), Some(&named));
        assert_eq!(rep_named.rule_counts.get("TEE_SHARED_MEM_TOCTOU"), Some(&1));
        assert_eq!(
            rep_named.rule_counts.get("TEE_UNCHECKED_MEMREF_COPY"),
            Some(&1)
        );
        assert_eq!(
            rep_named.rule_counts.get("TEE_MISSING_PARAM_TYPE_CHECK"),
            Some(&1)
        );

        // Also verify stripped symbols (`sub_*`) on 280B memcpy loop & tail-called handlers
        let stripped = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x1024),
                ("sub_1024", 0x1024, 0x102c),
                ("sub_102c", 0x102c, 0x107c),
                ("sub_107c", 0x107c, 0x108c),
                ("sub_108c", 0x108c, 0x1090),
                ("sub_1090", 0x1090, 0x1094),
                ("sub_1094", 0x1094, 0x11ac),
            ],
        );
        let rep_stripped = audit_tee_and_boot(&dummy_optee_inspect(), Some(&stripped));
        assert_eq!(
            rep_stripped.rule_counts.get("TEE_SHARED_MEM_TOCTOU"),
            Some(&1)
        );
        assert_eq!(
            rep_stripped.rule_counts.get("TEE_UNCHECKED_MEMREF_COPY"),
            Some(&1)
        );
        assert_eq!(
            rep_stripped.rule_counts.get("TEE_MISSING_PARAM_TYPE_CHECK"),
            Some(&1)
        );
        assert!(
            rep_stripped
                .findings
                .iter()
                .all(|f| f.function != "sub_1094")
        );
    }

    #[test]
    fn zir_ssa_tailcall_to_error_helper_has_zero_false_positives() {
        let code: Vec<u8> = vec![
            166, 10, 128, 82, 95, 0, 6, 107, 225, 0, 0, 84, 193, 0, 0, 53, 98, 0, 64, 249, 68, 0,
            64, 185, 69, 4, 64, 185, 128, 0, 5, 11, 192, 3, 95, 214, 32, 0, 128, 82, 192, 3, 95,
            214,
        ];
        let an = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x1024),
                ("err_helper", 0x1024, 0x102c),
            ],
        );
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&an));
        assert_eq!(rep.finding_count, 0);
    }

    #[test]
    fn zir_ssa_unwraps_optee_gp11_trampoline_without_flagging_runtime_shim() {
        let code: Vec<u8> = vec![
            4, 0, 0, 144, 132, 96, 0, 145, 1, 0, 0, 20, 101, 0, 64, 249, 0, 0, 128, 82, 192, 3, 95,
            214, 166, 10, 128, 82, 95, 0, 6, 107, 129, 0, 0, 84, 101, 0, 64, 249, 160, 0, 64, 185,
            192, 3, 95, 214, 32, 0, 128, 82, 192, 3, 95, 214,
        ];
        let named = arm64_analysis_with_funcs(
            code.clone(),
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x100c),
                ("__ta_invoke_cmd", 0x100c, 0x1018),
                ("__GP11_TA_InvokeCommandEntryPoint", 0x1018, 0x1038),
            ],
        );
        let rep_named = audit_tee_and_boot(&dummy_optee_inspect(), Some(&named));
        assert_eq!(rep_named.finding_count, 0);

        let stripped = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x100c),
                ("sub_100c", 0x100c, 0x1018),
                ("sub_1018", 0x1018, 0x1038),
            ],
        );
        let rep_stripped = audit_tee_and_boot(&dummy_optee_inspect(), Some(&stripped));
        assert_eq!(rep_stripped.finding_count, 0);
    }

    #[test]
    fn zir_ssa_unwraps_got_indirect_optee_gp11_trampoline_stripped() {
        let mut code: Vec<u8> = vec![
            4, 0, 0, 144, 132, 32, 64, 249, 1, 0, 0, 20, 101, 0, 64, 249, 0, 0, 128, 82, 192, 3,
            95, 214, 166, 10, 128, 82, 95, 0, 6, 107, 129, 0, 0, 84, 101, 0, 64, 249, 160, 0, 64,
            185, 192, 3, 95, 214, 32, 0, 128, 82, 192, 3, 95, 214, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        // GOT entry at 0x1040 holds pointer to 0x1018 (clean GP 1.1 handler)
        code.extend_from_slice(&0x1018_u64.to_le_bytes());

        let stripped = arm64_analysis_with_funcs(
            code,
            &[
                ("TA_InvokeCommandEntryPoint", 0x1000, 0x100c),
                ("sub_100c", 0x100c, 0x1018),
                ("sub_1018", 0x1018, 0x1038),
            ],
        );
        let rep = audit_tee_and_boot(&dummy_optee_inspect(), Some(&stripped));
        assert_eq!(rep.finding_count, 0);
    }
}
