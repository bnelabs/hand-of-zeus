#![forbid(unsafe_code)]
//! Exception-Driven CFG Lifting (`sigaction` / `SEH` / `VEH` -> Explicit ZIR Control Flow).

use crate::devirt::EquivalenceCheck;
use crate::emu::{
    EmuStopReason, ZirEmulator, canonical_reg, emulate_analysis_with_hooks, lift_analysis_function,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::{Analysis, Graph};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_ir::deobf::{
    DeobfConfig, DeobfReport, ExceptionCfgEdge, ExceptionRegMutation, deobfuscate_function,
    lift_exception_edges_into_zir, lower_ssa_for_fusion,
};
use zeus_ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn, lift_blocks, optimize, to_ssa};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExceptionCfgResult {
    pub edges: Vec<ExceptionCfgEdge>,
    pub edges_lifted: usize,
    pub reg_mutations_lifted: usize,
    #[serde(default)]
    pub handlers_inlined: usize,
    #[serde(default)]
    pub anti_debug_virtualized_reads: u64,
    pub lifted_zir: ZirFunction,
    pub deobf_report: DeobfReport,
    pub equivalence_checks: Vec<EquivalenceCheck>,
    pub all_equivalent: bool,
    pub unlifted_steps: u64,
}

fn append_decoded_resume_slice(
    analysis: &Analysis,
    func: &mut ZirFunction,
    resume_pc: u64,
) -> Result<(), String> {
    let already_present = func
        .blocks
        .iter()
        .any(|b| b.start_address == resume_pc || b.insns.iter().any(|i| i.address == resume_pc));
    if already_present {
        return Ok(());
    }
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let mut decoder = Decoder::new(arch, endian)?;
    let mut decoded = BTreeMap::new();
    let mut work = vec![resume_pc];
    while let Some(start) = work.pop() {
        if decoded.len() >= 256 || decoded.contains_key(&start) {
            continue;
        }
        let mut pc = start;
        for _ in 0..256 {
            if decoded.len() >= 256 || decoded.contains_key(&pc) {
                break;
            }
            if !analysis.layout.section(pc).is_some_and(|s| s.executable) {
                break;
            }
            let bytes = analysis.bytes_at(pc, 15);
            if bytes.is_empty() {
                break;
            }
            let Some(insn) = decoder.decode_one(bytes, pc) else {
                break;
            };
            if insn.size == 0 {
                break;
            }
            let next = pc.saturating_add(u64::from(insn.size));
            if let Some(target) = insn.target
                && matches!(insn.flow, Flow::Jump | Flow::Conditional)
            {
                work.push(target);
            }
            let stop = matches!(insn.flow, Flow::Jump | Flow::Return);
            decoded.insert(pc, insn);
            if stop {
                break;
            }
            pc = next;
        }
    }
    if !decoded.contains_key(&resume_pc) {
        return Ok(());
    }
    let instructions: Vec<_> = decoded.into_values().collect();
    let graph = Graph::from_rows(&instructions, &[], 0, 3_000).map_err(str::to_owned)?;
    let blocks = graph.native_blocks(&instructions);
    let mut extra = lift_blocks("resume_slice", arch, &blocks);
    let base_bid = func.blocks.len();
    for b in &mut extra.blocks {
        b.id += base_bid;
        b.predecessors = b.predecessors.iter().map(|&p| p + base_bid).collect();
        b.successors = b.successors.iter().map(|&s| s + base_bid).collect();
    }
    func.blocks.extend(extra.blocks);
    Ok(())
}

fn collect_handler_setup_returns(analysis: &Analysis) -> BTreeMap<u64, u64> {
    let mut map = BTreeMap::new();
    let classify = |name: &str| -> Option<u64> {
        let trimmed = name.trim_start_matches('_');
        if trimmed == "sigaction"
            || trimmed == "signal"
            || trimmed == "bsd_signal"
            || trimmed == "RemoveVectoredExceptionHandler"
        {
            Some(0)
        } else if trimmed == "AddVectoredExceptionHandler" {
            Some(1)
        } else {
            None
        }
    };
    for sym in &analysis.layout.symbols {
        if let Some(addr) = sym.address
            && let Some(rv) = classify(&sym.name)
        {
            map.insert(addr, rv);
        }
    }
    for (&addr, name) in &analysis.layout.macho_got_imports {
        if let Some(rv) = classify(name) {
            map.insert(addr, rv);
        }
    }
    for (&addr, name) in &analysis.layout.elf_got_imports {
        if let Some(rv) = classify(name) {
            map.insert(addr, rv);
        }
    }
    map
}

fn mod_inv_odd_u64(a: u64) -> u64 {
    let mut x = a;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

fn infer_shared_reg_mutation(reg: &str, pairs: &[(u64, u64)]) -> Option<ExceptionRegMutation> {
    if pairs.is_empty() {
        return None;
    }
    let first_post = pairs[0].1;
    if pairs.iter().all(|&(_, post)| post == first_post) {
        return Some(ExceptionRegMutation::SetConst {
            reg: reg.to_string(),
            value: first_post,
        });
    }
    let xor_k = pairs[0].0 ^ pairs[0].1;
    if pairs.iter().all(|&(pre, post)| (pre ^ post) == xor_k) {
        return Some(ExceptionRegMutation::XorConst {
            reg: reg.to_string(),
            mask: xor_k,
        });
    }
    let add_d = pairs[0].1.wrapping_sub(pairs[0].0);
    if pairs
        .iter()
        .all(|&(pre, post)| post.wrapping_sub(pre) == add_d)
    {
        return Some(ExceptionRegMutation::AddConst {
            reg: reg.to_string(),
            delta: add_d,
        });
    }
    // Solve post = pre * mul + add (mod 2^64) across observed pairs
    let (x0, y0) = pairs[0];
    let best = pairs[1..]
        .iter()
        .filter(|&&(x1, _)| x1 != x0)
        .min_by_key(|&&(x1, _)| x1.wrapping_sub(x0).trailing_zeros())
        .copied();
    if let Some((x1, y1)) = best {
        let dx = x1.wrapping_sub(x0);
        let dy = y1.wrapping_sub(y0);
        let tz = dx.trailing_zeros();
        if dy.trailing_zeros() >= tz {
            let odd_dx = dx >> tz;
            let odd_dy = dy >> tz;
            let mul = odd_dy.wrapping_mul(mod_inv_odd_u64(odd_dx));
            let add = y0.wrapping_sub(x0.wrapping_mul(mul));
            if pairs
                .iter()
                .all(|&(pre, post)| pre.wrapping_mul(mul).wrapping_add(add) == post)
            {
                return Some(ExceptionRegMutation::LinearMulAdd {
                    reg: reg.to_string(),
                    mul,
                    add,
                });
            }
        }
    }
    None
}

fn consolidate_observed_edges(edges: Vec<ExceptionCfgEdge>) -> Vec<ExceptionCfgEdge> {
    let mut by_loc: BTreeMap<(u64, u64, u64), Vec<ExceptionCfgEdge>> = BTreeMap::new();
    for e in edges {
        by_loc
            .entry((e.fault_pc, e.resume_pc, e.handler_pc))
            .or_default()
            .push(e);
    }
    let mut out = Vec::new();
    for ((_fpc, _rpc, _hpc), group) in by_loc {
        if group.len() < 2 {
            out.extend(group);
            continue;
        }
        let mut regs = BTreeSet::new();
        for e in &group {
            for (r, _, _) in &e.reg_mutations {
                regs.insert(r.clone());
            }
        }
        let mut shared_ops = Vec::new();
        let mut all_explained = !regs.is_empty();
        for reg in regs {
            let mut pairs = Vec::with_capacity(group.len());
            for e in &group {
                if let Some(&(_, pre, post)) = e.reg_mutations.iter().find(|(r, _, _)| r == &reg) {
                    pairs.push((pre, post));
                } else if let Some(&v) = e.pre_regs_sample.get(&reg) {
                    pairs.push((v, v));
                } else {
                    all_explained = false;
                    break;
                }
            }
            if !all_explained {
                break;
            }
            if let Some(op) = infer_shared_reg_mutation(&reg, &pairs) {
                shared_ops.push(op);
            } else {
                all_explained = false;
                break;
            }
        }
        if all_explained {
            let mut merged = group[0].clone();
            merged.inferred_reg_ops = shared_ops;
            out.push(merged);
        } else {
            out.extend(group);
        }
    }
    out
}

/// Observe exception-driven control flow (`sigaction` / `VEH` / `SEH`) across `input_sets`,
/// lift hardware/OS traps (`ud2`, `int3`, `brk`, `udf`, null-deref, div-by-zero) + context
/// register mutations into explicit ZIR CFG edges, deobfuscate to clean SSA, and verify
/// behavioral equivalence on both seed and unseen `verify_inputs`.
pub fn lift_exception_driven_cfg(
    analysis: &Analysis,
    function_addr: u64,
    input_sets: &[BTreeMap<String, u64>],
    verify_inputs: &[BTreeMap<String, u64>],
    initialize_executable: bool,
    deobf_cfg: &DeobfConfig,
) -> Result<ExceptionCfgResult, String> {
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let canonicalize = |m: &BTreeMap<String, u64>| -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (k, &v) in m {
            out.insert(canonical_reg(arch, k), v);
        }
        out
    };

    let seed_sets: Vec<BTreeMap<String, u64>> = if input_sets.is_empty() {
        vec![BTreeMap::new()]
    } else {
        input_sets.iter().map(canonicalize).collect()
    };

    let mut observed_edges: Vec<ExceptionCfgEdge> = Vec::new();
    let mut seed_baselines: Vec<(String, BTreeMap<String, u64>, u64, u64)> = Vec::new();
    let mut max_unlifted = 0u64;
    let mut anti_debug_virtualized_reads = 0u64;

    for (idx, regs) in seed_sets.iter().enumerate() {
        let (res, (edges, v_reads)) = emulate_analysis_with_hooks(
            analysis,
            function_addr,
            regs,
            &[],
            100_000,
            initialize_executable,
            |emu| {
                emu.record_exception_cfg = true;
            },
            |emu| {
                (
                    std::mem::take(&mut emu.exception_cfg_edges),
                    emu.anti_debug_virtualized_reads,
                )
            },
        )?;
        anti_debug_virtualized_reads = anti_debug_virtualized_reads.saturating_add(v_reads);
        max_unlifted = max_unlifted.max(res.unlifted_steps);
        for e in edges {
            if !observed_edges.contains(&e) {
                observed_edges.push(e);
            }
        }
        seed_baselines.push((
            format!("seed_{}", idx + 1),
            regs.clone(),
            res.return_value,
            res.unlifted_steps,
        ));
    }

    let mut func = lift_analysis_function(analysis, function_addr)?;
    let resume_pcs: BTreeSet<u64> = observed_edges.iter().map(|e| e.resume_pc).collect();
    for rpc in resume_pcs {
        append_decoded_resume_slice(analysis, &mut func, rpc)?;
    }

    let setup_returns = collect_handler_setup_returns(analysis);
    let consolidated = consolidate_observed_edges(observed_edges.clone());

    // Inline actual handler ZIR first whenever `handler_pc != 0` and all consolidated edges for
    // `fault_pc` share a unique `resume_pc`; fall back to linear affine lifting only if inlining fails.
    let mut inlined_fault_pcs = BTreeSet::new();
    let mut handlers_inlined = 0usize;
    let mut inlined_reg_mutations = 0usize;
    let mut affine_edges = Vec::new();
    for e in &consolidated {
        let single_resume_target = consolidated
            .iter()
            .filter(|x| x.fault_pc == e.fault_pc)
            .map(|x| x.resume_pc)
            .collect::<BTreeSet<_>>()
            .len()
            == 1;
        if single_resume_target && e.handler_pc != 0 {
            if !inlined_fault_pcs.contains(&e.fault_pc)
                && inline_exception_handler_for_analysis(analysis, &mut func, e)
            {
                inlined_fault_pcs.insert(e.fault_pc);
                handlers_inlined += 1;
                inlined_reg_mutations += e.reg_mutations.len().max(1);
            }
            if inlined_fault_pcs.contains(&e.fault_pc) {
                continue;
            }
        }
        affine_edges.push(e.clone());
    }

    let (mut edges_lifted, mut reg_mutations_lifted) =
        lift_exception_edges_into_zir(&mut func, &affine_edges, arch, &setup_returns);
    edges_lifted += handlers_inlined;
    reg_mutations_lifted += inlined_reg_mutations;

    let reader = |addr: u64, len: usize| -> Option<Vec<u8>> {
        let sec = analysis.layout.section(addr)?;
        if sec.writable {
            return None;
        }
        let off = analysis.layout.file_offset(addr)?;
        analysis
            .bytes
            .get(off..off.saturating_add(len))
            .map(|s| s.to_vec())
    };
    to_ssa(&mut func);
    optimize(&mut func);
    let deobf_report = deobfuscate_function(&mut func, deobf_cfg, Some(&reader));
    optimize(&mut func);

    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut equivalence_checks = Vec::with_capacity(seed_baselines.len() + verify_inputs.len());
    let mut all_equivalent = true;

    for (tid, regs, orig_ret, orig_unlifted) in seed_baselines {
        let mut emu = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        for (r, &v) in &regs {
            emu.set_reg(r, v);
        }
        let dev_res = emu.run_function(&func);
        let unlifted = orig_unlifted.saturating_add(dev_res.unlifted_steps);
        max_unlifted = max_unlifted.max(unlifted);
        let matched = matches!(dev_res.stop_reason, EmuStopReason::Returned(_))
            && dev_res.return_value == orig_ret
            && unlifted == 0;
        if !matched {
            all_equivalent = false;
        }
        equivalence_checks.push(EquivalenceCheck {
            trace_id: tid,
            input_regs: regs,
            original_return: orig_ret,
            devirt_return: dev_res.return_value,
            matched,
            unlifted_steps: unlifted,
            is_held_out: false,
        });
    }

    for (idx, raw_regs) in verify_inputs.iter().enumerate() {
        let regs = canonicalize(raw_regs);
        let (orig_res, ()) = emulate_analysis_with_hooks(
            analysis,
            function_addr,
            &regs,
            &[],
            100_000,
            initialize_executable,
            |_| {},
            |_| (),
        )?;
        let mut emu = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        for (r, &v) in &regs {
            emu.set_reg(r, v);
        }
        let dev_res = emu.run_function(&func);
        let unlifted = orig_res
            .unlifted_steps
            .saturating_add(dev_res.unlifted_steps);
        max_unlifted = max_unlifted.max(unlifted);
        let matched = matches!(orig_res.stop_reason, EmuStopReason::Returned(_))
            && matches!(dev_res.stop_reason, EmuStopReason::Returned(_))
            && orig_res.return_value == dev_res.return_value
            && unlifted == 0;
        if !matched {
            all_equivalent = false;
        }
        equivalence_checks.push(EquivalenceCheck {
            trace_id: format!("verify_unseen_{}", idx + 1),
            input_regs: regs,
            original_return: orig_res.return_value,
            devirt_return: dev_res.return_value,
            matched,
            unlifted_steps: unlifted,
            is_held_out: true,
        });
    }

    Ok(ExceptionCfgResult {
        edges: observed_edges,
        edges_lifted,
        reg_mutations_lifted,
        handlers_inlined,
        anti_debug_virtualized_reads,
        lifted_zir: func,
        deobf_report,
        equivalence_checks,
        all_equivalent,
        unlifted_steps: max_unlifted,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CtxKind {
    DirectUctx,
    DarwinUctx,
    DarwinMctx,
    ExcPointers,
    WinContext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CtxSlot {
    Reg(String),
    Pc,
    Flags,
}

fn map_ctx_slot(format: &str, arch: Architecture, kind: CtxKind, off: i64) -> Option<CtxSlot> {
    if off < 0 {
        return None;
    }
    let u = off as usize;
    match (format, arch, kind) {
        ("ELF", Architecture::Arm64, CtxKind::DirectUctx) => {
            if (192..=432).contains(&u) && (u - 192).is_multiple_of(8) {
                Some(CtxSlot::Reg(format!("x{}", (u - 192) / 8)))
            } else if u == 440 {
                Some(CtxSlot::Reg("sp".into()))
            } else if u == 448 {
                Some(CtxSlot::Pc)
            } else if u == 456 {
                Some(CtxSlot::Flags)
            } else {
                None
            }
        }
        ("Mach-O", Architecture::Arm64, CtxKind::DarwinMctx) => {
            if (16..=240).contains(&u) && (u - 16).is_multiple_of(8) {
                Some(CtxSlot::Reg(format!("x{}", (u - 16) / 8)))
            } else if u == 248 {
                Some(CtxSlot::Reg("x29".into()))
            } else if u == 256 {
                Some(CtxSlot::Reg("x30".into()))
            } else if u == 264 {
                Some(CtxSlot::Reg("sp".into()))
            } else if u == 272 {
                Some(CtxSlot::Pc)
            } else if u == 280 {
                Some(CtxSlot::Flags)
            } else {
                None
            }
        }
        ("ELF", Architecture::X86_64, CtxKind::DirectUctx) => match u {
            40 => Some(CtxSlot::Reg("r8".into())),
            48 => Some(CtxSlot::Reg("r9".into())),
            56 => Some(CtxSlot::Reg("r10".into())),
            64 => Some(CtxSlot::Reg("r11".into())),
            72 => Some(CtxSlot::Reg("r12".into())),
            80 => Some(CtxSlot::Reg("r13".into())),
            88 => Some(CtxSlot::Reg("r14".into())),
            96 => Some(CtxSlot::Reg("r15".into())),
            104 => Some(CtxSlot::Reg("rdi".into())),
            112 => Some(CtxSlot::Reg("rsi".into())),
            120 => Some(CtxSlot::Reg("rbp".into())),
            128 => Some(CtxSlot::Reg("rbx".into())),
            136 => Some(CtxSlot::Reg("rdx".into())),
            144 => Some(CtxSlot::Reg("rax".into())),
            152 => Some(CtxSlot::Reg("rcx".into())),
            160 => Some(CtxSlot::Reg("rsp".into())),
            168 => Some(CtxSlot::Pc),
            176 => Some(CtxSlot::Flags),
            _ => None,
        },
        ("Mach-O", Architecture::X86_64, CtxKind::DarwinMctx) => {
            const X64_GP: [&str; 16] = [
                "rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11",
                "r12", "r13", "r14", "r15",
            ];
            if (16..144).contains(&u) && (u - 16).is_multiple_of(8) {
                Some(CtxSlot::Reg(X64_GP[(u - 16) / 8].into()))
            } else if u == 144 {
                Some(CtxSlot::Pc)
            } else if u == 152 {
                Some(CtxSlot::Flags)
            } else {
                None
            }
        }
        ("PE", Architecture::X86_64, CtxKind::WinContext) => {
            const WIN_GP: [&str; 16] = [
                "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
                "r12", "r13", "r14", "r15",
            ];
            if (0x78..0xF8).contains(&u) && (u - 0x78).is_multiple_of(8) {
                Some(CtxSlot::Reg(WIN_GP[(u - 0x78) / 8].into()))
            } else if u == 0xF8 {
                Some(CtxSlot::Pc)
            } else if u == 0x44 {
                Some(CtxSlot::Flags)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn inline_exception_handler_for_analysis(
    analysis: &Analysis,
    func: &mut ZirFunction,
    edge: &ExceptionCfgEdge,
) -> bool {
    let Ok(mut handler_func) = lift_analysis_function(analysis, edge.handler_pc) else {
        return false;
    };
    inline_exception_handler_into_zir(
        func,
        &mut handler_func,
        edge,
        analysis.layout.format,
        analysis.layout.architecture,
    )
}

/// Transform and inline a lifted fault handler ZIR directly at `edge.fault_pc` -> `edge.resume_pc`,
/// converting `ucontext_t` / `CONTEXT` accesses into architectural register reads/writes.
pub fn inline_exception_handler_into_zir(
    caller: &mut ZirFunction,
    handler: &mut ZirFunction,
    edge: &ExceptionCfgEdge,
    format: &str,
    arch: Architecture,
) -> bool {
    if caller.blocks.is_empty() || handler.blocks.is_empty() {
        return false;
    }
    if caller.is_ssa {
        lower_ssa_for_fusion(caller);
    }
    if !handler.is_ssa {
        to_ssa(handler);
    }
    optimize(handler);

    // Handle `fault_pc == resume_pc` (e.g. x86_64 `SIGTRAP` after `popfq` TF=1) without self-looping
    let (fault_bid, fault_idx, resume_bid) = if edge.fault_pc == edge.resume_pc {
        let mut split_pair: Option<(usize, usize)> = None;
        for (bid, block) in caller.blocks.iter().enumerate() {
            if let Some(pos) = block.insns.iter().position(|i| i.address == edge.fault_pc) {
                split_pair = Some((bid, pos));
                break;
            }
        }
        let Some((bid, pos)) = split_pair else {
            return false;
        };
        let tail_insns = if pos == 0 {
            std::mem::take(&mut caller.blocks[bid].insns)
        } else {
            caller.blocks[bid].insns.split_off(pos)
        };
        let old_succs = std::mem::take(&mut caller.blocks[bid].successors);
        let new_bid = caller.blocks.len();
        caller.blocks.push(ZirBlock {
            id: new_bid,
            start_address: edge.resume_pc,
            insns: tail_insns,
            predecessors: Vec::new(),
            successors: old_succs,
        });
        let f_idx = caller.blocks[bid].insns.len();
        (bid, f_idx, new_bid)
    } else {
        // Ensure `edge.resume_pc` starts a block inside `caller`
        let mut resume_bid = caller
            .blocks
            .iter()
            .find(|b| b.start_address == edge.resume_pc)
            .map(|b| b.id);
        if resume_bid.is_none() {
            'split_find: for bid in 0..caller.blocks.len() {
                if let Some(pos) = caller.blocks[bid]
                    .insns
                    .iter()
                    .position(|i| i.address == edge.resume_pc)
                {
                    if pos == 0 {
                        resume_bid = Some(bid);
                        break 'split_find;
                    }
                    let tail_insns = caller.blocks[bid].insns.split_off(pos);
                    let old_succs = std::mem::take(&mut caller.blocks[bid].successors);
                    let new_bid = caller.blocks.len();
                    caller.blocks[bid].successors = vec![new_bid];
                    caller.blocks.push(ZirBlock {
                        id: new_bid,
                        start_address: edge.resume_pc,
                        insns: tail_insns,
                        predecessors: vec![bid],
                        successors: old_succs,
                    });
                    resume_bid = Some(new_bid);
                    break 'split_find;
                }
            }
        }
        let Some(resume_bid) = resume_bid else {
            return false;
        };

        // Locate the faulting instruction in `caller`
        let mut found_loc: Option<(usize, usize)> = None;
        for (bid, block) in caller.blocks.iter().enumerate() {
            if let Some(pos) = block.insns.iter().position(|i| {
                i.address == edge.fault_pc
                    && matches!(
                        i.op,
                        Op::X86InvalidOpcode
                            | Op::X86Breakpoint
                            | Op::Load
                            | Op::Store
                            | Op::UDiv
                            | Op::SDiv
                    )
            }) {
                found_loc = Some((bid, pos));
                break;
            }
            if let Some(pos) = block.insns.iter().position(|i| i.address == edge.fault_pc) {
                found_loc = Some((bid, pos));
            }
        }
        let Some((fault_bid, fault_idx)) = found_loc else {
            return false;
        };
        (fault_bid, fault_idx, resume_bid)
    };

    type SsaKey = (Space, u64, u32);
    let key_of = |v: &VarNode| -> SsaKey { (v.space, v.offset, v.version) };

    // Identify handler ABI context parameter & track symbolic `ctx_base + const_offset`
    let ctx_reg = match (format, arch) {
        ("PE", Architecture::X86_64) => "rcx",
        (_, Architecture::Arm64) => "x2",
        (_, Architecture::X86_64) => "rdx",
        _ => return false,
    };
    let sig_reg = match (format, arch) {
        ("PE", Architecture::X86_64) => "",
        (_, Architecture::Arm64) => "x0",
        (_, Architecture::X86_64) => "rdi",
        _ => "",
    };

    let init_kind = match (format, arch) {
        ("PE", Architecture::X86_64) => CtxKind::ExcPointers,
        ("Mach-O", _) => CtxKind::DarwinUctx,
        _ => CtxKind::DirectUctx,
    };

    let mut ctx_map: BTreeMap<SsaKey, (CtxKind, i64)> = BTreeMap::new();
    for block in &handler.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.space == Space::Register
                    && inp.version == 0
                    && let Some(rn) = inp.name.as_deref()
                    && canonical_reg(arch, rn) == ctx_reg
                {
                    ctx_map.insert(key_of(inp), (init_kind, 0));
                }
            }
        }
    }

    for _ in 0..8 {
        let mut changed = false;
        for block in &handler.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                let ok = key_of(out);
                if ctx_map.contains_key(&ok) {
                    continue;
                }
                let next_entry = match (insn.op, insn.inputs.as_slice()) {
                    (Op::Copy | Op::ZExt | Op::SExt, [a]) => ctx_map.get(&key_of(a)).copied(),
                    (Op::Add, [a, b]) if b.space == Space::Constant => ctx_map
                        .get(&key_of(a))
                        .map(|&(k, off)| (k, off.wrapping_add(b.offset as i64))),
                    (Op::Add, [a, b]) if a.space == Space::Constant => ctx_map
                        .get(&key_of(b))
                        .map(|&(k, off)| (k, off.wrapping_add(a.offset as i64))),
                    (Op::Sub, [a, b]) if b.space == Space::Constant => ctx_map
                        .get(&key_of(a))
                        .map(|&(k, off)| (k, off.wrapping_sub(b.offset as i64))),
                    (Op::Load, [a]) => match ctx_map.get(&key_of(a)).copied() {
                        Some((CtxKind::DarwinUctx, 48)) => Some((CtxKind::DarwinMctx, 0)),
                        Some((CtxKind::ExcPointers, 8)) => Some((CtxKind::WinContext, 0)),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(entry) = next_entry {
                    ctx_map.insert(ok, entry);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Collect pre-fault context register reads & handler scratch writes before mutating
    let mut pre_regs_to_save: BTreeSet<String> = BTreeSet::new();
    let mut clobbered_regs: BTreeSet<String> = BTreeSet::new();
    let mut handler_writes_ctx = false;
    for block in &handler.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.space == Space::Register
                && let Some(rn) = out.name.as_deref()
            {
                let canon = canonical_reg(arch, rn);
                if canon != "nzcv" && canon != "x86_flags" {
                    clobbered_regs.insert(canon);
                }
            }
            if insn.op == Op::Load
                && let Some(addr_in) = insn.inputs.first()
                && let Some(&(kind, off)) = ctx_map.get(&key_of(addr_in))
                && let Some(CtxSlot::Reg(rn)) = map_ctx_slot(format, arch, kind, off)
            {
                pre_regs_to_save.insert(rn);
            } else if insn.op == Op::Store
                && insn.inputs.len() >= 2
                && let Some(&(kind, off)) = ctx_map.get(&key_of(&insn.inputs[0]))
                && let Some(CtxSlot::Reg(_)) = map_ctx_slot(format, arch, kind, off)
            {
                handler_writes_ctx = true;
            }
        }
    }
    if !handler_writes_ctx {
        return false;
    }

    let mut next_temp = 0x70_0000_u64;
    for b in caller.blocks.iter().chain(handler.blocks.iter()) {
        for i in &b.insns {
            for n in i.inputs.iter().chain(i.output.iter()) {
                if n.space == Space::Temp {
                    next_temp = next_temp.max(n.offset.saturating_add(1));
                }
            }
        }
    }

    let saved_ctx_temps: BTreeMap<String, VarNode> = pre_regs_to_save
        .union(&clobbered_regs)
        .map(|r| {
            next_temp += 1;
            (r.clone(), VarNode::temp(next_temp, 8))
        })
        .collect();
    let mut ctx_out_temps: BTreeMap<String, VarNode> = BTreeMap::new();

    // Rewrite `handler` in-place while still in SSA (preserve Phi/branch structure), then lower SSA!
    for block in &mut handler.blocks {
        for insn in &mut block.insns {
            // Bind `sig` entry arg (`version == 0`) to fault signal code constant
            for inp in &mut insn.inputs {
                if !sig_reg.is_empty()
                    && inp.space == Space::Register
                    && inp.version == 0
                    && let Some(rn) = inp.name.as_deref()
                    && canonical_reg(arch, rn) == sig_reg
                {
                    *inp = VarNode::constant(u64::from(edge.signal_or_code), inp.size);
                }
            }
            if insn.op == Op::Load
                && let Some(addr_in) = insn.inputs.first()
                && let Some(&(kind, off)) = ctx_map.get(&key_of(addr_in))
            {
                match map_ctx_slot(format, arch, kind, off) {
                    Some(CtxSlot::Reg(rn)) => {
                        if let Some(saved) = saved_ctx_temps.get(&rn) {
                            insn.op = Op::Copy;
                            insn.inputs = vec![saved.clone()];
                        }
                    }
                    Some(CtxSlot::Pc) => {
                        insn.op = Op::Copy;
                        insn.inputs = vec![VarNode::constant(edge.fault_pc, 8)];
                    }
                    Some(CtxSlot::Flags) => {
                        insn.op = Op::Copy;
                        insn.inputs = vec![VarNode::constant(0, 8)];
                    }
                    None => {}
                }
            } else if insn.op == Op::Store
                && insn.inputs.len() >= 2
                && let Some(&(kind, off)) = ctx_map.get(&key_of(&insn.inputs[0]))
            {
                match map_ctx_slot(format, arch, kind, off) {
                    Some(CtxSlot::Reg(rn)) => {
                        let out_t = ctx_out_temps
                            .entry(rn.clone())
                            .or_insert_with(|| {
                                next_temp += 1;
                                VarNode::temp(next_temp, 8)
                            })
                            .clone();
                        insn.op = Op::Copy;
                        insn.output = Some(out_t);
                        insn.inputs = vec![insn.inputs[1].clone()];
                        insn.note = Some(format!("exc_ctx_write_target:{rn}"));
                    }
                    Some(CtxSlot::Pc | CtxSlot::Flags) | None => {
                        insn.op = Op::Nop;
                        insn.output = None;
                        insn.inputs.clear();
                    }
                }
            }
        }
    }

    lower_ssa_for_fusion(handler);

    // Remap handler Temp IDs above caller's `next_temp` (preserving `saved_ctx_temps`)
    // and refresh `ctx_out_temps` from the lowered instructions' actual `VarNode`s.
    let mut temp_remap: BTreeMap<u64, u64> = BTreeMap::new();
    let keep_temps: BTreeSet<u64> = saved_ctx_temps.values().map(|v| v.offset).collect();
    ctx_out_temps.clear();
    for block in &mut handler.blocks {
        for insn in &mut block.insns {
            for node in insn.inputs.iter_mut().chain(insn.output.iter_mut()) {
                if node.space == Space::Temp && !keep_temps.contains(&node.offset) {
                    let mapped = *temp_remap.entry(node.offset).or_insert_with(|| {
                        next_temp += 1;
                        next_temp
                    });
                    node.offset = mapped;
                }
            }
            if let Some(note) = &insn.note
                && let Some(rn) = note.strip_prefix("exc_ctx_write_target:")
                && let Some(out) = &insn.output
            {
                ctx_out_temps.insert(rn.to_owned(), out.clone());
            }
        }
    }

    let base_bid = caller.blocks.len();
    for b in &mut handler.blocks {
        b.id += base_bid;
        b.predecessors = b.predecessors.iter().map(|&p| p + base_bid).collect();
        b.successors = b.successors.iter().map(|&s| s + base_bid).collect();
    }
    let handler_entry_bid = handler.entry + base_bid;

    for b in &mut handler.blocks {
        let mut new_insns = Vec::with_capacity(b.insns.len() + 8);
        let mut did_ret = false;
        for insn in b.insns.drain(..) {
            if insn.op == Op::Return {
                for r in &clobbered_regs {
                    if !ctx_out_temps.contains_key(r)
                        && let Some(saved) = saved_ctx_temps.get(r)
                    {
                        new_insns.push(ZirInsn {
                            address: edge.fault_pc,
                            op: Op::Copy,
                            output: Some(VarNode::reg(r, 8)),
                            inputs: vec![saved.clone()],
                            note: Some("exc_inline_restore".into()),
                        });
                    }
                }
                for (rn, out_t) in &ctx_out_temps {
                    new_insns.push(ZirInsn {
                        address: edge.fault_pc,
                        op: Op::Copy,
                        output: Some(VarNode::reg(rn, 8)),
                        inputs: vec![out_t.clone()],
                        note: Some("exc_inline_ctx_write".into()),
                    });
                }
                new_insns.push(ZirInsn {
                    address: edge.fault_pc,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(edge.resume_pc, 8)],
                    note: Some(format!("exc_inlined_{}", edge.fault_kind)),
                });
                did_ret = true;
            } else {
                new_insns.push(insn);
            }
        }
        b.insns = new_insns;
        if did_ret {
            b.successors = vec![resume_bid];
        }
    }

    caller.blocks[fault_bid].insns.truncate(fault_idx);
    for (r, saved_t) in &saved_ctx_temps {
        caller.blocks[fault_bid].insns.push(ZirInsn {
            address: edge.fault_pc,
            op: Op::Copy,
            output: Some(saved_t.clone()),
            inputs: vec![VarNode::reg(r, 8)],
            note: Some("exc_inline_save".into()),
        });
    }
    let handler_entry_addr = handler
        .blocks
        .iter()
        .find(|b| b.id == handler_entry_bid)
        .map_or(edge.handler_pc, |b| b.start_address);
    caller.blocks[fault_bid].insns.push(ZirInsn {
        address: edge.fault_pc,
        op: Op::Branch,
        output: None,
        inputs: vec![VarNode::constant(handler_entry_addr, 8)],
        note: Some("exc_inline_enter".into()),
    });
    caller.blocks[fault_bid].successors = vec![handler_entry_bid];
    caller.blocks.append(&mut handler.blocks);

    // Rebuild predecessors across all blocks so SSA & dominance see the spliced handler CFG
    let nblocks = caller.blocks.len();
    for b in &mut caller.blocks {
        b.predecessors.clear();
    }
    let edges_pred: Vec<(usize, usize)> = caller
        .blocks
        .iter()
        .flat_map(|b| {
            b.successors
                .iter()
                .filter(|&&s| s < nblocks)
                .map(move |&s| (b.id, s))
        })
        .collect();
    for (p, s) in edges_pred {
        caller.blocks[s].predecessors.push(p);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};
    use zeus_ir::deobf::ExceptionRegMutation;
    use zeus_ir::{Op, VarNode, ZirBlock, ZirInsn};

    #[test]
    fn lifts_exception_cfg_edge_and_executes_trap_free() {
        // Synthetic function: `x1 = x0 + 3; ud2 (0x1004) -> handler sets x1 ^= 0x55, resumes at 0x1008 -> return x1`
        let x0 = VarNode::reg("x0", 8);
        let x1 = VarNode::reg("x1", 8);
        let mut func = ZirFunction {
            name: "exc_fn".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Add,
                            output: Some(x1.clone()),
                            inputs: vec![x0, VarNode::constant(3, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::X86InvalidOpcode,
                            output: None,
                            inputs: vec![],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1008,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x1008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x1],
                        note: None,
                    }],
                },
            ],
        };

        let edge = ExceptionCfgEdge {
            fault_pc: 0x1004,
            resume_pc: 0x1008,
            handler_pc: 0x2000,
            fault_kind: "posix_sigill".into(),
            signal_or_code: 4,
            reg_mutations: vec![("x1".into(), 10, 10 ^ 0x55)],
            inferred_reg_ops: vec![ExceptionRegMutation::XorConst {
                reg: "x1".into(),
                mask: 0x55,
            }],
            pre_regs_sample: BTreeMap::new(),
        };

        let (edges_lifted, muts_lifted) = lift_exception_edges_into_zir(
            &mut func,
            &[edge],
            Architecture::Arm64,
            &BTreeMap::new(),
        );
        assert_eq!(edges_lifted, 1);
        assert_eq!(muts_lifted, 1);
        to_ssa(&mut func);
        optimize(&mut func);

        for x in [0u64, 7, 100] {
            let expected = (x + 3) ^ 0x55;
            let mut emu =
                ZirEmulator::new(Architecture::Arm64, Endian::Little).with_max_steps(1000);
            emu.set_reg("x0", x);
            let res = emu.run_function(&func);
            assert_eq!(res.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(res.return_value, expected);
        }
    }

    #[test]
    fn shadow_clean_read_defeats_text_integrity_read_while_executing_patch() {
        // Code page [0x1000..0x1020) holding pristine bytes [0x11, 0x22, ..., 0xAA]
        let mut backing_bytes = vec![0xAAu8; 0x200];
        backing_bytes[0..8].copy_from_slice(b"PRISTINE");
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.sections.push(Section {
            name: "__text".into(),
            group: "__TEXT".into(),
            address: 0x1000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        let space = AddressSpace::from_source(
            std::sync::Arc::<[u8]>::from(backing_bytes.as_slice()).into(),
            &layout,
        );
        let mut emu =
            ZirEmulator::new(Architecture::Arm64, Endian::Little).with_address_space(space);
        emu.set_exec_code_ranges(vec![(0x1000, 0x1100)]);
        emu.shadow_clean_read_enabled = true;
        emu.apply_code_patch(0x1000, b"PATCHED!");

        // Instruction fetch sees patched bytes
        assert_eq!(&emu.read_code_memory(0x1000, 8), b"PATCHED!");
        // Data load (`Op::Load` path) sees pristine bytes and records shadow hits
        let fn_load = ZirFunction {
            name: "chk".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(VarNode::reg("x0", 8)),
                        inputs: vec![VarNode::constant(0x1000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("x0", 8)],
                        note: None,
                    },
                ],
            }],
        };
        let res = emu.run_function(&fn_load);
        assert_eq!(res.return_value, u64::from_le_bytes(*b"PRISTINE"));
        assert_eq!(emu.shadow_clean_reads_served, 8);
        assert!(!emu.anti_tamper_detections.is_empty());
    }

    #[test]
    fn inlines_nonlinear_sigill_handler_and_restores_scratch_regs() {
        let x0 = VarNode::reg("x0", 8);
        let x8 = VarNode::reg("x8", 8);
        let x2 = VarNode::reg("x2", 8);
        let mut caller = ZirFunction {
            name: "caller".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Add,
                            output: Some(x8.clone()),
                            inputs: vec![x0.clone(), VarNode::constant(9, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::X86InvalidOpcode,
                            output: None,
                            inputs: vec![],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1008,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Add,
                            output: Some(x0.clone()),
                            inputs: vec![x0.clone(), x8.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x100c,
                            op: Op::Return,
                            output: None,
                            inputs: vec![x0.clone()],
                            note: None,
                        },
                    ],
                },
            ],
        };

        // Nonlinear handler: `x8 = uctx->x0; x8 = (x8 * x8) ^ 0xA5; uctx->x0 = x8; uctx->pc += 4;`
        let ptr_x0 = VarNode::temp(1, 8);
        let ptr_pc = VarNode::temp(2, 8);
        let loaded_v = VarNode::temp(3, 8);
        let sq = VarNode::temp(4, 8);
        let loaded_pc = VarNode::temp(5, 8);
        let next_pc = VarNode::temp(6, 8);
        let mut handler = ZirFunction {
            name: "handler".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Add,
                        output: Some(ptr_x0.clone()),
                        inputs: vec![x2.clone(), VarNode::constant(192, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::Load,
                        output: Some(loaded_v.clone()),
                        inputs: vec![ptr_x0.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2008,
                        op: Op::Mul,
                        output: Some(sq.clone()),
                        inputs: vec![loaded_v.clone(), loaded_v],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200c,
                        op: Op::Xor,
                        output: Some(x8.clone()),
                        inputs: vec![sq, VarNode::constant(0xA5, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2010,
                        op: Op::Store,
                        output: None,
                        inputs: vec![ptr_x0, x8],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2014,
                        op: Op::Add,
                        output: Some(ptr_pc.clone()),
                        inputs: vec![x2, VarNode::constant(448, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2018,
                        op: Op::Load,
                        output: Some(loaded_pc.clone()),
                        inputs: vec![ptr_pc.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x201c,
                        op: Op::Add,
                        output: Some(next_pc.clone()),
                        inputs: vec![loaded_pc, VarNode::constant(4, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2020,
                        op: Op::Store,
                        output: None,
                        inputs: vec![ptr_pc, next_pc],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2024,
                        op: Op::Return,
                        output: None,
                        inputs: vec![],
                        note: None,
                    },
                ],
            }],
        };

        let edge = ExceptionCfgEdge {
            fault_pc: 0x1004,
            resume_pc: 0x1008,
            handler_pc: 0x2000,
            fault_kind: "posix_sigill".into(),
            signal_or_code: 4,
            reg_mutations: vec![],
            inferred_reg_ops: vec![],
            pre_regs_sample: BTreeMap::new(),
        };

        assert!(inline_exception_handler_into_zir(
            &mut caller,
            &mut handler,
            &edge,
            "ELF",
            Architecture::Arm64
        ));
        to_ssa(&mut caller);
        optimize(&mut caller);

        for x in [0u64, 5, 17, 123] {
            let expected = ((x.wrapping_mul(x)) ^ 0xA5).wrapping_add(x + 9);
            let mut emu =
                ZirEmulator::new(Architecture::Arm64, Endian::Little).with_max_steps(2000);
            emu.set_reg("x0", x);
            let res = emu.run_function(&caller);
            assert_eq!(res.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(res.return_value, expected);
            assert_eq!(res.unlifted_steps, 0);
        }
    }

    #[test]
    fn virtualizes_rdtsc_cntvct_cpuid_and_pushf_popf() {
        let mut x64_emu =
            ZirEmulator::new(Architecture::X86_64, Endian::Little).with_max_steps(200);
        x64_emu.set_reg("rax", 1);
        let t0 = VarNode::temp(1, 8);
        let t1 = VarNode::temp(2, 8);
        let x64_fn = ZirFunction {
            name: "anti_dbg_x64".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x401000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x401000,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![],
                        note: Some("pcodeop:x86_cpuid".into()),
                    },
                    ZirInsn {
                        address: 0x401002,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![],
                        note: Some("pcodeop:x86_rdtsc".into()),
                    },
                    ZirInsn {
                        address: 0x401004,
                        op: Op::Copy,
                        output: Some(t0.clone()),
                        inputs: vec![VarNode::reg("rax", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x401006,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![],
                        note: Some("pcodeop:x86_rdtsc".into()),
                    },
                    ZirInsn {
                        address: 0x401008,
                        op: Op::Sub,
                        output: Some(t1.clone()),
                        inputs: vec![VarNode::reg("rax", 8), t0],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x40100a,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![VarNode::constant(8, 4)],
                        note: Some("pcodeop:x86_pushf".into()),
                    },
                    ZirInsn {
                        address: 0x40100c,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![VarNode::constant(8, 4)],
                        note: Some("pcodeop:x86_popf".into()),
                    },
                    ZirInsn {
                        address: 0x40100e,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t1],
                        note: None,
                    },
                ],
            }],
        };
        let r = x64_emu.run_function(&x64_fn);
        assert_eq!(r.unlifted_steps, 0);
        assert_eq!(r.return_value, 12);
        assert_eq!(x64_emu.anti_debug_virtualized_reads, 3);
    }
}
