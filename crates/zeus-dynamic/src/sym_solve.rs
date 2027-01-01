#![forbid(unsafe_code)]
//! Bounded symbolic input solving with mandatory concrete verification against the original binary.

use crate::emu::{ZirEmulator, abi_arg_reg_for_layout, lift_analysis_function};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_ir::arm64::{Condition as Arm64Cond, FlagOperation as Arm64FlagOp};
use zeus_ir::deobf::{DeobfConfig, deobfuscate_function};
use zeus_ir::smt::{
    BvExpr, BvPred, ProofResult, SolverConfig, bv_mask, eval_pred, find_model,
    parse_bv_predicates_shared, prove_predicate,
};
use zeus_ir::x86::{Condition as X86Cond, FlagOperation as X86FlagOp};
use zeus_ir::{Op, Space, VarNode, ZirFunction, optimize, to_ssa};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SolvedValue {
    pub u64: u64,
    pub hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymSolveConfig {
    pub max_paths: usize,
    pub max_depth: usize,
    pub max_steps: u64,
    pub solver: SolverConfig,
}

impl Default for SymSolveConfig {
    fn default() -> Self {
        Self {
            max_paths: 64,
            max_depth: 32,
            max_steps: 50_000,
            solver: SolverConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymSolveResult {
    pub mode: String,
    pub status: String,
    pub engine: String,
    pub verified: bool,
    pub model: BTreeMap<String, SolvedValue>,
    pub paths_explored: usize,
    pub observed_return: Option<u64>,
    pub unlifted_steps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Mode 1: solve a direct bitvector predicate string (with optional assumptions) and
/// concretely verify any returned model via `smt::eval_pred`.
pub fn solve_predicate_expr(
    expr_text: &str,
    assumptions_text: &[String],
    width_bits: u8,
    solver: &SolverConfig,
) -> Result<SymSolveResult, String> {
    let width = width_bits.clamp(1, 64);
    let (pred, assumptions, vars) = parse_bv_predicates_shared(expr_text, assumptions_text, width)?;
    if let Some(raw_model) = find_model(&pred, &assumptions, solver) {
        let ok =
            eval_pred(&pred, &raw_model) && assumptions.iter().all(|a| eval_pred(a, &raw_model));
        if ok {
            let mut model = BTreeMap::new();
            for (idx, name) in vars.iter().enumerate() {
                let v = raw_model.get(&idx).copied().unwrap_or(0) & bv_mask(width);
                model.insert(
                    name.clone(),
                    SolvedValue {
                        u64: v,
                        hex: format!("0x{v:X}"),
                    },
                );
            }
            return Ok(SymSolveResult {
                mode: "predicate".into(),
                status: "sat".into(),
                engine: if solver.smtlib2_binary.is_some() {
                    "pure_rust_or_smtlib2".into()
                } else {
                    "pure_rust_smt".into()
                },
                verified: true,
                model,
                paths_explored: 1,
                observed_return: None,
                unlifted_steps: 0,
                detail: None,
            });
        }
    }
    let neg = BvPred::Not(Box::new(pred));
    let proof = prove_predicate(&neg, &assumptions, solver);
    let (status, detail) = match proof.result {
        ProofResult::ProvenTrue => ("unsat", Some(proof.detail)),
        _ => ("unknown", Some(proof.detail)),
    };
    Ok(SymSolveResult {
        mode: "predicate".into(),
        status: status.into(),
        engine: format!("{:?}", proof.engine),
        verified: status == "unsat",
        model: BTreeMap::new(),
        paths_explored: 1,
        observed_return: None,
        unlifted_steps: 0,
        detail,
    })
}

type SsaKey = (Space, u64, u32);

#[derive(Clone)]
enum SymFlags {
    X86(X86FlagOp, BvExpr, BvExpr),
    Arm64(Arm64FlagOp, BvExpr, BvExpr),
}

#[derive(Clone)]
struct SymState {
    vals: BTreeMap<SsaKey, BvExpr>,
    stack: BTreeMap<u64, BvExpr>,
    flags: BTreeMap<SsaKey, SymFlags>,
    conds: BTreeMap<SsaKey, BvPred>,
    constraints: Vec<BvPred>,
}

fn ssa_key(n: &VarNode) -> SsaKey {
    (n.space, n.offset, n.version)
}

fn align_bv(a: BvExpr, b: BvExpr) -> (BvExpr, BvExpr) {
    let w = a.width().max(b.width());
    let fit = |e: BvExpr| {
        if e.width() == w {
            e
        } else if e.width() < w {
            BvExpr::ZExt {
                expr: Box::new(e),
                to_width: w,
            }
        } else {
            BvExpr::Trunc {
                expr: Box::new(e),
                to_width: w,
            }
        }
    };
    (fit(a), fit(b))
}

fn fit_bv(e: BvExpr, w: u8) -> BvExpr {
    let w = w.clamp(1, 64);
    if e.width() == w {
        e
    } else if e.width() < w {
        BvExpr::ZExt {
            expr: Box::new(e),
            to_width: w,
        }
    } else {
        BvExpr::Trunc {
            expr: Box::new(e),
            to_width: w,
        }
    }
}

fn lookup_bv(
    node: &VarNode,
    st: &SymState,
    input_names: &mut BTreeMap<String, usize>,
    arch: Architecture,
) -> Option<BvExpr> {
    let w = (node.size.clamp(1, 8) as u8) * 8;
    if node.space == Space::Constant {
        return Some(BvExpr::c(node.offset & bv_mask(w), w));
    }
    if let Some(e) = st.vals.get(&ssa_key(node)) {
        return Some(fit_bv(e.clone(), w));
    }
    if node.space == Space::Register && node.version == 0 {
        let name = node.name.as_deref()?;
        let canon = crate::emu::canonical_reg(arch, name);
        let id = *input_names.get(&canon)?;
        return Some(fit_bv(BvExpr::Var { id, width: 64 }, w));
    }
    None
}

fn eval_flags_pred(
    flags: &SymFlags,
    cond_x86: Option<X86Cond>,
    cond_a64: Option<Arm64Cond>,
) -> Option<BvPred> {
    match flags {
        SymFlags::X86(kind, la, lb) => {
            let c = cond_x86?;
            let (la, lb) = align_bv(la.clone(), lb.clone());
            let w = la.width();
            match (kind, c) {
                (X86FlagOp::And, X86Cond::Equal) => Some(BvPred::Eq(
                    BvExpr::And(Box::new(la), Box::new(lb)),
                    BvExpr::c(0, w),
                )),
                (X86FlagOp::And, X86Cond::NotEqual) => Some(BvPred::Ne(
                    BvExpr::And(Box::new(la), Box::new(lb)),
                    BvExpr::c(0, w),
                )),
                (X86FlagOp::Subtract, c) => {
                    let (op, swap) = c.subtraction_comparison()?;
                    let (a, b) = if swap { (lb, la) } else { (la, lb) };
                    match op {
                        Op::Eq => Some(BvPred::Eq(a, b)),
                        Op::Ne => Some(BvPred::Ne(a, b)),
                        Op::ULt => Some(BvPred::ULt(a, b)),
                        Op::ULe => Some(BvPred::ULe(a, b)),
                        Op::SLt => Some(BvPred::SLt(a, b)),
                        Op::SLe => Some(BvPred::SLe(a, b)),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        SymFlags::Arm64(kind, la, lb) => {
            let c = cond_a64?;
            if c == Arm64Cond::Always {
                return Some(BvPred::Bool(true));
            }
            let (la, lb) = align_bv(la.clone(), lb.clone());
            let w = la.width();
            match (kind, c) {
                (Arm64FlagOp::And, Arm64Cond::Eq) => Some(BvPred::Eq(
                    BvExpr::And(Box::new(la), Box::new(lb)),
                    BvExpr::c(0, w),
                )),
                (Arm64FlagOp::And, Arm64Cond::Ne) => Some(BvPred::Ne(
                    BvExpr::And(Box::new(la), Box::new(lb)),
                    BvExpr::c(0, w),
                )),
                (Arm64FlagOp::Subtract, Arm64Cond::Eq) => Some(BvPred::Eq(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Ne) => Some(BvPred::Ne(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Lo) => Some(BvPred::ULt(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Hs) => Some(BvPred::ULe(lb, la)),
                (Arm64FlagOp::Subtract, Arm64Cond::Ls) => Some(BvPred::ULe(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Hi) => Some(BvPred::ULt(lb, la)),
                (Arm64FlagOp::Subtract, Arm64Cond::Lt) => Some(BvPred::SLt(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Ge) => Some(BvPred::SLe(lb, la)),
                (Arm64FlagOp::Subtract, Arm64Cond::Le) => Some(BvPred::SLe(la, lb)),
                (Arm64FlagOp::Subtract, Arm64Cond::Gt) => Some(BvPred::SLt(lb, la)),
                _ => None,
            }
        }
    }
}

fn conjoin(preds: &[BvPred]) -> BvPred {
    let mut iter = preds.iter().cloned();
    let Some(first) = iter.next() else {
        return BvPred::Bool(true);
    };
    iter.fold(first, |acc, p| BvPred::And(Box::new(acc), Box::new(p)))
}

fn fold_concrete_bv(expr: BvExpr) -> BvExpr {
    if let Some((v, w)) = eval_concrete_bv(&expr) {
        BvExpr::c(v, w)
    } else {
        expr
    }
}

fn eval_concrete_bv(expr: &BvExpr) -> Option<(u64, u8)> {
    match expr {
        BvExpr::Const { value, width } => Some((*value & bv_mask(*width), *width)),
        BvExpr::Var { .. } => None,
        BvExpr::Neg(a) => {
            let (v, w) = eval_concrete_bv(a)?;
            Some((v.wrapping_neg() & bv_mask(w), w))
        }
        BvExpr::Not(a) => {
            let (v, w) = eval_concrete_bv(a)?;
            Some(((!v) & bv_mask(w), w))
        }
        BvExpr::ZExt { expr, to_width } => {
            let (v, w) = eval_concrete_bv(expr)?;
            Some((v & bv_mask(w) & bv_mask(*to_width), *to_width))
        }
        BvExpr::SExt { expr, to_width } => {
            let (v, w) = eval_concrete_bv(expr)?;
            let sv = if w >= 64 {
                v as i64
            } else {
                let sh = 64 - u32::from(w);
                ((v << sh) as i64) >> sh
            };
            Some(((sv as u64) & bv_mask(*to_width), *to_width))
        }
        BvExpr::Trunc { expr, to_width } => {
            let (v, _) = eval_concrete_bv(expr)?;
            Some((v & bv_mask(*to_width), *to_width))
        }
        BvExpr::Add(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some((va.wrapping_add(vb) & bv_mask(wa), wa))
        }
        BvExpr::Sub(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some((va.wrapping_sub(vb) & bv_mask(wa), wa))
        }
        BvExpr::Mul(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some((va.wrapping_mul(vb) & bv_mask(wa), wa))
        }
        BvExpr::And(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some(((va & vb) & bv_mask(wa), wa))
        }
        BvExpr::Or(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some(((va | vb) & bv_mask(wa), wa))
        }
        BvExpr::Xor(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some(((va ^ vb) & bv_mask(wa), wa))
        }
        BvExpr::Shl(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            let res = if vb >= u64::from(wa) {
                0
            } else {
                va.wrapping_shl(vb as u32)
            };
            Some((res & bv_mask(wa), wa))
        }
        BvExpr::LShr(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            let res = if vb >= u64::from(wa) {
                0
            } else {
                va.wrapping_shr(vb as u32)
            };
            Some((res & bv_mask(wa), wa))
        }
        BvExpr::AShr(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            let sa = if wa >= 64 {
                va as i64
            } else {
                let sh = 64 - u32::from(wa);
                ((va << sh) as i64) >> sh
            };
            let sh = vb.min(63) as u32;
            Some((((sa >> sh) as u64) & bv_mask(wa), wa))
        }
        BvExpr::UDiv(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some((va.checked_div(vb).unwrap_or(0) & bv_mask(wa), wa))
        }
        BvExpr::URem(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, _) = eval_concrete_bv(b)?;
            Some((va.checked_rem(vb).unwrap_or(0) & bv_mask(wa), wa))
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            let c = eval_concrete_pred(cond)?;
            if c {
                eval_concrete_bv(then_e)
            } else {
                eval_concrete_bv(else_e)
            }
        }
    }
}

fn eval_concrete_pred(pred: &BvPred) -> Option<bool> {
    match pred {
        BvPred::Bool(b) => Some(*b),
        BvPred::Not(p) => Some(!eval_concrete_pred(p)?),
        BvPred::And(a, b) => Some(eval_concrete_pred(a)? && eval_concrete_pred(b)?),
        BvPred::Or(a, b) => Some(eval_concrete_pred(a)? || eval_concrete_pred(b)?),
        BvPred::Eq(a, b) => Some(eval_concrete_bv(a)?.0 == eval_concrete_bv(b)?.0),
        BvPred::Ne(a, b) => Some(eval_concrete_bv(a)?.0 != eval_concrete_bv(b)?.0),
        BvPred::ULt(a, b) => Some(eval_concrete_bv(a)?.0 < eval_concrete_bv(b)?.0),
        BvPred::ULe(a, b) => Some(eval_concrete_bv(a)?.0 <= eval_concrete_bv(b)?.0),
        BvPred::SLt(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, wb) = eval_concrete_bv(b)?;
            let w = wa.max(wb);
            let s = |v: u64, bits: u8| {
                if bits >= 64 {
                    v as i64
                } else {
                    let sh = 64 - u32::from(bits);
                    ((v << sh) as i64) >> sh
                }
            };
            Some(s(va, w) < s(vb, w))
        }
        BvPred::SLe(a, b) => {
            let (va, wa) = eval_concrete_bv(a)?;
            let (vb, wb) = eval_concrete_bv(b)?;
            let w = wa.max(wb);
            let s = |v: u64, bits: u8| {
                if bits >= 64 {
                    v as i64
                } else {
                    let sh = 64 - u32::from(bits);
                    ((v << sh) as i64) >> sh
                }
            };
            Some(s(va, w) <= s(vb, w))
        }
    }
}

fn verify_candidate_on_original(
    analysis: &Analysis,
    orig_zir: &ZirFunction,
    reg_vals: &BTreeMap<String, u64>,
    target_address: Option<u64>,
    expected_return: Option<u64>,
    max_steps: u64,
) -> (bool, u64, u64) {
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
        .with_address_space(space)
        .with_max_steps(max_steps);
    for (r, &v) in reg_vals {
        emu.set_reg(r, v);
    }
    let res = emu.run_function(orig_zir);
    if res.unlifted_steps > 0 {
        return (false, res.return_value, res.unlifted_steps);
    }
    let ret_ok = expected_return.is_none_or(|exp| {
        res.return_value == exp || (res.return_value & 0xFFFF_FFFF) == (exp & 0xFFFF_FFFF)
    });
    let tgt_ok = target_address.is_none_or(|tgt| res.trace.iter().any(|s| s.address == tgt));
    (ret_ok && tgt_ok, res.return_value, res.unlifted_steps)
}

/// Mode 2: Bounded symbolic path exploration over a single function (post-deobfuscation),
/// solving for ABI input registers reaching `target_address` and/or returning `expected_return`.
/// Every candidate model is concretely verified against the ORIGINAL un-deobfuscated ZIR function.
pub fn solve_function_target(
    analysis: &Analysis,
    func_addr: u64,
    target_address: Option<u64>,
    expected_return: Option<u64>,
    cfg: &SymSolveConfig,
) -> Result<SymSolveResult, String> {
    if target_address.is_none() && expected_return.is_none() {
        return Err(
            "Supply `target_address` or `expected_return` (or `expr`) for zeus_deobf action='solve'."
                .into(),
        );
    }
    let orig_zir = lift_analysis_function(analysis, func_addr)?;
    let mut work_zir = orig_zir.clone();
    to_ssa(&mut work_zir);
    optimize(&mut work_zir);
    let read_ro = |va: u64, len: usize| -> Option<Vec<u8>> {
        let sec = analysis.layout.section(va)?;
        if sec.writable {
            return None;
        }
        let b = analysis.bytes_at(va, len);
        (b.len() == len).then(|| b.to_vec())
    };
    let deobf_cfg = DeobfConfig {
        solver: cfg.solver.clone(),
        ..DeobfConfig::default()
    };
    deobfuscate_function(&mut work_zir, &deobf_cfg, Some(&read_ro));
    optimize(&mut work_zir);

    let arch = analysis.layout.architecture;
    let mut input_names = BTreeMap::<String, usize>::new();
    let mut id_to_reg = Vec::<String>::new();
    for idx in 0..4 {
        if let Some(r) = abi_arg_reg_for_layout(arch, analysis.layout.format, idx) {
            input_names.insert(r.to_owned(), id_to_reg.len());
            id_to_reg.push(r.to_owned());
        }
    }

    let max_paths = cfg.max_paths.clamp(1, 256);
    let max_depth = cfg.max_depth.clamp(1, 128);
    let mut paths_explored = 0usize;
    let mut last_unlifted = 0u64;

    struct Frame {
        bid: usize,
        pred_bid: Option<usize>,
        depth: usize,
        visits: BTreeMap<usize, usize>,
        state: SymState,
    }

    let mut stack = vec![Frame {
        bid: work_zir.entry,
        pred_bid: None,
        depth: 0,
        visits: BTreeMap::new(),
        state: SymState {
            vals: BTreeMap::new(),
            stack: BTreeMap::new(),
            flags: BTreeMap::new(),
            conds: BTreeMap::new(),
            constraints: Vec::new(),
        },
    }];

    let addr_to_bid: BTreeMap<u64, usize> = work_zir
        .blocks
        .iter()
        .map(|b| (b.start_address, b.id))
        .collect();
    let max_visits = 16usize;

    while let Some(mut frame) = stack.pop() {
        if paths_explored >= max_paths || frame.depth > max_depth {
            continue;
        }
        let vc = frame.visits.entry(frame.bid).or_default();
        if *vc >= max_visits {
            continue;
        }
        *vc += 1;
        let block = &work_zir.blocks[frame.bid];
        let pred_idx = frame
            .pred_bid
            .and_then(|p| block.predecessors.iter().position(|&x| x == p));

        let mut hit_target = target_address.is_some_and(|tgt| {
            block.start_address == tgt || block.insns.iter().any(|i| i.address == tgt)
        });

        let mut returned_expr: Option<BvExpr> = None;
        let mut saw_return = false;
        let mut branch_cond: Option<(BvPred, usize, usize)> = None;
        let mut uncond_next: Option<usize> = None;
        let phi_entry_vals = frame.state.vals.clone();

        for insn in &block.insns {
            if target_address == Some(insn.address) {
                hit_target = true;
            }
            match insn.op {
                Op::Phi => {
                    if let (Some(out), Some(pi)) = (&insn.output, pred_idx)
                        && let Some(inp) = insn.inputs.get(pi)
                    {
                        let phi_state = SymState {
                            vals: phi_entry_vals.clone(),
                            stack: frame.state.stack.clone(),
                            flags: frame.state.flags.clone(),
                            conds: frame.state.conds.clone(),
                            constraints: Vec::new(),
                        };
                        if let Some(e) = lookup_bv(inp, &phi_state, &mut input_names, arch) {
                            frame.state.vals.insert(ssa_key(out), e);
                        }
                    }
                }
                Op::Copy | Op::ZExt | Op::Trunc => {
                    if let (Some(out), Some(a)) = (&insn.output, insn.inputs.first())
                        && let Some(e) = lookup_bv(a, &frame.state, &mut input_names, arch)
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame
                            .state
                            .vals
                            .insert(ssa_key(out), fold_concrete_bv(fit_bv(e, w)));
                    }
                }
                Op::SExt => {
                    if let (Some(out), Some(a)) = (&insn.output, insn.inputs.first())
                        && let Some(e) = lookup_bv(a, &frame.state, &mut input_names, arch)
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame.state.vals.insert(
                            ssa_key(out),
                            BvExpr::SExt {
                                expr: Box::new(e),
                                to_width: w,
                            },
                        );
                    }
                }
                Op::Neg | Op::Not => {
                    if let (Some(out), Some(a)) = (&insn.output, insn.inputs.first())
                        && let Some(e) = lookup_bv(a, &frame.state, &mut input_names, arch)
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        let e = fit_bv(e, w);
                        let r = if insn.op == Op::Neg {
                            BvExpr::Neg(Box::new(e))
                        } else {
                            BvExpr::Not(Box::new(e))
                        };
                        frame.state.vals.insert(ssa_key(out), r);
                    }
                }
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Shl
                | Op::LShr
                | Op::AShr
                | Op::UDiv
                | Op::URem => {
                    if let (Some(out), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let (Some(ea), Some(eb)) = (
                            lookup_bv(a, &frame.state, &mut input_names, arch),
                            lookup_bv(b, &frame.state, &mut input_names, arch),
                        )
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        let (la, lb) = (fit_bv(ea, w), fit_bv(eb, w));
                        let r = match insn.op {
                            Op::Add => BvExpr::Add(Box::new(la), Box::new(lb)),
                            Op::Sub => BvExpr::Sub(Box::new(la), Box::new(lb)),
                            Op::Mul => BvExpr::Mul(Box::new(la), Box::new(lb)),
                            Op::And => BvExpr::And(Box::new(la), Box::new(lb)),
                            Op::Or => BvExpr::Or(Box::new(la), Box::new(lb)),
                            Op::Xor => BvExpr::Xor(Box::new(la), Box::new(lb)),
                            Op::Shl => BvExpr::Shl(Box::new(la), Box::new(lb)),
                            Op::LShr => BvExpr::LShr(Box::new(la), Box::new(lb)),
                            Op::AShr => BvExpr::AShr(Box::new(la), Box::new(lb)),
                            Op::UDiv => BvExpr::UDiv(Box::new(la), Box::new(lb)),
                            Op::URem => BvExpr::URem(Box::new(la), Box::new(lb)),
                            _ => unreachable!(),
                        };
                        let r = fold_concrete_bv(r);
                        frame.state.vals.insert(ssa_key(out), r);
                    }
                }
                Op::InsertBits => {
                    if let (Some(out), Some(old), Some(val), Some(pos)) = (
                        &insn.output,
                        insn.inputs.first(),
                        insn.inputs.get(1),
                        insn.inputs.get(2),
                    ) && let Some(e_old) = lookup_bv(old, &frame.state, &mut input_names, arch)
                        && let Some(e_val) = lookup_bv(val, &frame.state, &mut input_names, arch)
                        && pos.space == Space::Constant
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        let vw = (val.size.clamp(1, 8) as u8) * 8;
                        let shift = pos.offset & 63;
                        let slice_mask = bv_mask(vw);
                        let clear_mask = !(slice_mask.wrapping_shl(shift as u32)) & bv_mask(w);
                        let old_w = fit_bv(e_old, w);
                        let val_w = BvExpr::And(
                            Box::new(fit_bv(e_val, w)),
                            Box::new(BvExpr::c(slice_mask, w)),
                        );
                        let shifted = if shift == 0 {
                            val_w
                        } else {
                            BvExpr::Shl(Box::new(val_w), Box::new(BvExpr::c(shift, w)))
                        };
                        let cleared =
                            BvExpr::And(Box::new(old_w), Box::new(BvExpr::c(clear_mask, w)));
                        let merged =
                            fold_concrete_bv(BvExpr::Or(Box::new(cleared), Box::new(shifted)));
                        frame.state.vals.insert(ssa_key(out), merged);
                    }
                }
                Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
                    if let (Some(out), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let (Some(ea), Some(eb)) = (
                            lookup_bv(a, &frame.state, &mut input_names, arch),
                            lookup_bv(b, &frame.state, &mut input_names, arch),
                        )
                    {
                        let (la, lb) = align_bv(ea, eb);
                        let p = match insn.op {
                            Op::Eq => BvPred::Eq(la, lb),
                            Op::Ne => BvPred::Ne(la, lb),
                            Op::ULt => BvPred::ULt(la, lb),
                            Op::ULe => BvPred::ULe(la, lb),
                            Op::SLt => BvPred::SLt(la, lb),
                            Op::SLe => BvPred::SLe(la, lb),
                            _ => unreachable!(),
                        };
                        frame.state.conds.insert(ssa_key(out), p.clone());
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame.state.vals.insert(
                            ssa_key(out),
                            BvExpr::Ite {
                                cond: Box::new(p),
                                then_e: Box::new(BvExpr::c(1, w)),
                                else_e: Box::new(BvExpr::c(0, w)),
                            },
                        );
                    }
                }
                Op::Select => {
                    if let (Some(out), Some(c), Some(t), Some(e)) = (
                        &insn.output,
                        insn.inputs.first(),
                        insn.inputs.get(1),
                        insn.inputs.get(2),
                    ) && let (Some(et), Some(ee)) = (
                        lookup_bv(t, &frame.state, &mut input_names, arch),
                        lookup_bv(e, &frame.state, &mut input_names, arch),
                    ) {
                        let cp = frame.state.conds.get(&ssa_key(c)).cloned().or_else(|| {
                            lookup_bv(c, &frame.state, &mut input_names, arch).map(|cv| {
                                let w = cv.width();
                                BvPred::Ne(cv, BvExpr::c(0, w))
                            })
                        });
                        if let Some(cond_p) = cp {
                            let w = (out.size.clamp(1, 8) as u8) * 8;
                            frame.state.vals.insert(
                                ssa_key(out),
                                BvExpr::Ite {
                                    cond: Box::new(cond_p),
                                    then_e: Box::new(fit_bv(et, w)),
                                    else_e: Box::new(fit_bv(ee, w)),
                                },
                            );
                        }
                    }
                }
                Op::Store => {
                    if let (Some(addr), Some(val)) = (insn.inputs.first(), insn.inputs.get(1))
                        && addr.space == Space::Stack
                        && let Some(ev) = lookup_bv(val, &frame.state, &mut input_names, arch)
                    {
                        frame.state.stack.insert(addr.offset, ev);
                    }
                }
                Op::Load => {
                    if let (Some(out), Some(addr)) = (&insn.output, insn.inputs.first())
                        && addr.space == Space::Stack
                        && let Some(ev) = frame.state.stack.get(&addr.offset)
                    {
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame.state.vals.insert(ssa_key(out), fit_bv(ev.clone(), w));
                    }
                }
                Op::X86Flags(kind) => {
                    if let (Some(out), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let (Some(ea), Some(eb)) = (
                            lookup_bv(a, &frame.state, &mut input_names, arch),
                            lookup_bv(b, &frame.state, &mut input_names, arch),
                        )
                    {
                        frame
                            .state
                            .flags
                            .insert(ssa_key(out), SymFlags::X86(kind, ea, eb));
                    }
                }
                Op::Arm64Flags(kind) => {
                    if let (Some(out), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let (Some(ea), Some(eb)) = (
                            lookup_bv(a, &frame.state, &mut input_names, arch),
                            lookup_bv(b, &frame.state, &mut input_names, arch),
                        )
                    {
                        frame
                            .state
                            .flags
                            .insert(ssa_key(out), SymFlags::Arm64(kind, ea, eb));
                    }
                }
                Op::X86Condition(cond) => {
                    if let (Some(out), Some(fl)) = (&insn.output, insn.inputs.first())
                        && let Some(sf) = frame.state.flags.get(&ssa_key(fl))
                        && let Some(p) = eval_flags_pred(sf, Some(cond), None)
                    {
                        frame.state.conds.insert(ssa_key(out), p.clone());
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame.state.vals.insert(
                            ssa_key(out),
                            BvExpr::Ite {
                                cond: Box::new(p),
                                then_e: Box::new(BvExpr::c(1, w)),
                                else_e: Box::new(BvExpr::c(0, w)),
                            },
                        );
                    }
                }
                Op::Arm64Condition(cond) => {
                    if let (Some(out), Some(fl)) = (&insn.output, insn.inputs.first())
                        && let Some(sf) = frame.state.flags.get(&ssa_key(fl))
                        && let Some(p) = eval_flags_pred(sf, None, Some(cond))
                    {
                        frame.state.conds.insert(ssa_key(out), p.clone());
                        let w = (out.size.clamp(1, 8) as u8) * 8;
                        frame.state.vals.insert(
                            ssa_key(out),
                            BvExpr::Ite {
                                cond: Box::new(p),
                                then_e: Box::new(BvExpr::c(1, w)),
                                else_e: Box::new(BvExpr::c(0, w)),
                            },
                        );
                    }
                }
                Op::Return => {
                    saw_return = true;
                    if let Some(rv) = insn.inputs.first() {
                        returned_expr = lookup_bv(rv, &frame.state, &mut input_names, arch);
                    }
                }
                Op::Branch => {
                    uncond_next = block.successors.first().copied();
                }
                Op::CBranch => {
                    if let (Some(c), Some(t)) = (insn.inputs.first(), insn.inputs.get(1)) {
                        let taken_bid = addr_to_bid
                            .get(&t.offset)
                            .copied()
                            .or_else(|| block.successors.get(1).copied());
                        let fall_bid = block
                            .successors
                            .iter()
                            .copied()
                            .find(|&s| Some(s) != taken_bid)
                            .or_else(|| block.successors.first().copied());
                        if let (Some(tb), Some(fb)) = (taken_bid, fall_bid)
                            && let Some(p) =
                                frame.state.conds.get(&ssa_key(c)).cloned().or_else(|| {
                                    lookup_bv(c, &frame.state, &mut input_names, arch).map(|cv| {
                                        let w = cv.width();
                                        BvPred::Ne(cv, BvExpr::c(0, w))
                                    })
                                })
                        {
                            branch_cond = Some((p, tb, fb));
                        }
                    }
                }
                _ => {}
            }
        }

        if !saw_return
            && branch_cond.is_none()
            && uncond_next.is_none()
            && block.successors.len() == 1
        {
            uncond_next = block.successors.first().copied();
        }
        // Check if this path satisfies the goal!
        let goal_ready = match (target_address, expected_return) {
            (Some(_), None) => hit_target,
            (None, Some(_)) => returned_expr.is_some(),
            (Some(_), Some(_)) => hit_target && returned_expr.is_some(),
            (None, None) => false,
        };
        if goal_ready {
            paths_explored += 1;
            let mut query_preds = frame.state.constraints.clone();
            if let (Some(exp), Some(re)) = (expected_return, returned_expr.clone()) {
                let w = re.width();
                query_preds.push(BvPred::Eq(re, BvExpr::c(exp & bv_mask(w), w)));
            }
            let conj = conjoin(&query_preds);
            if let Some(raw_model) = find_model(&conj, &[], &cfg.solver) {
                let mut reg_vals = BTreeMap::new();
                for (id, rname) in id_to_reg.iter().enumerate() {
                    reg_vals.insert(rname.clone(), raw_model.get(&id).copied().unwrap_or(0));
                }
                let (ok, obs_ret, unlifted) = verify_candidate_on_original(
                    analysis,
                    &orig_zir,
                    &reg_vals,
                    target_address,
                    expected_return,
                    cfg.max_steps,
                );
                last_unlifted = last_unlifted.max(unlifted);
                if ok {
                    let model = reg_vals
                        .into_iter()
                        .map(|(k, v)| {
                            (
                                k,
                                SolvedValue {
                                    u64: v,
                                    hex: format!("0x{v:X}"),
                                },
                            )
                        })
                        .collect();
                    return Ok(SymSolveResult {
                        mode: "function".into(),
                        status: "sat".into(),
                        engine: if cfg.solver.smtlib2_binary.is_some() {
                            "pure_rust_or_smtlib2".into()
                        } else {
                            "pure_rust_smt".into()
                        },
                        verified: true,
                        model,
                        paths_explored,
                        observed_return: Some(obs_ret),
                        unlifted_steps: unlifted,
                        detail: None,
                    });
                }
            }
        }

        if let Some((p, tb, fb)) = branch_cond {
            if let Some(concrete) = eval_concrete_pred(&p) {
                let nb = if concrete { tb } else { fb };
                stack.push(Frame {
                    bid: nb,
                    pred_bid: Some(frame.bid),
                    depth: frame.depth + 1,
                    visits: frame.visits,
                    state: frame.state,
                });
            } else {
                let mut st_f = frame.state.clone();
                st_f.constraints.push(BvPred::Not(Box::new(p.clone())));
                stack.push(Frame {
                    bid: fb,
                    pred_bid: Some(frame.bid),
                    depth: frame.depth + 1,
                    visits: frame.visits.clone(),
                    state: st_f,
                });
                let mut st_t = frame.state;
                st_t.constraints.push(p);
                stack.push(Frame {
                    bid: tb,
                    pred_bid: Some(frame.bid),
                    depth: frame.depth + 1,
                    visits: frame.visits,
                    state: st_t,
                });
            }
        } else if let Some(nb) = uncond_next {
            stack.push(Frame {
                bid: nb,
                pred_bid: Some(frame.bid),
                depth: frame.depth + 1,
                visits: frame.visits,
                state: frame.state,
            });
        }
    }

    Ok(SymSolveResult {
        mode: "function".into(),
        status: "unknown".into(),
        engine: "pure_rust_smt".into(),
        verified: false,
        model: BTreeMap::new(),
        paths_explored,
        observed_return: None,
        unlifted_steps: last_unlifted,
        detail: Some(format!(
            "No verified satisfying input found within {paths_explored} explored path(s) (max_paths={max_paths}, max_depth={max_depth})."
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_bv_and_pred_fold_loop_counters() {
        let expr = BvExpr::Add(
            Box::new(BvExpr::c(0x9e37_79b9, 32)),
            Box::new(BvExpr::c(4, 32)),
        );
        assert_eq!(eval_concrete_bv(&expr), Some((0x9e37_79bd, 32)));
        let eq = BvPred::Eq(expr.clone(), BvExpr::c(0x9e37_79bd, 32));
        assert_eq!(eval_concrete_pred(&eq), Some(true));
        let ne = BvPred::Ne(expr, BvExpr::c(0x9e37_79bd, 32));
        assert_eq!(eval_concrete_pred(&ne), Some(false));
        let sym = BvPred::Eq(BvExpr::Var { id: 0, width: 32 }, BvExpr::c(1, 32));
        assert_eq!(eval_concrete_pred(&sym), None);
    }
}
