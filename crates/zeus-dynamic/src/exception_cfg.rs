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
use zeus_core::memory::AddressSpace;
use zeus_ir::deobf::{
    DeobfConfig, DeobfReport, ExceptionCfgEdge, ExceptionRegMutation, deobfuscate_function,
    lift_exception_edges_into_zir,
};
use zeus_ir::{ZirFunction, lift_blocks, optimize, to_ssa};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExceptionCfgResult {
    pub edges: Vec<ExceptionCfgEdge>,
    pub edges_lifted: usize,
    pub reg_mutations_lifted: usize,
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

    for (idx, regs) in seed_sets.iter().enumerate() {
        let (res, edges) = emulate_analysis_with_hooks(
            analysis,
            function_addr,
            regs,
            &[],
            100_000,
            initialize_executable,
            |emu| {
                emu.record_exception_cfg = true;
            },
            |emu| std::mem::take(&mut emu.exception_cfg_edges),
        )?;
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
    let lift_edges = consolidate_observed_edges(observed_edges.clone());
    let (edges_lifted, reg_mutations_lifted) =
        lift_exception_edges_into_zir(&mut func, &lift_edges, arch, &setup_returns);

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
        });
    }

    Ok(ExceptionCfgResult {
        edges: observed_edges,
        edges_lifted,
        reg_mutations_lifted,
        lifted_zir: func,
        deobf_report,
        equivalence_checks,
        all_equivalent,
        unlifted_steps: max_unlifted,
    })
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
}
