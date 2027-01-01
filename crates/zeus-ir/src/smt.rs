#![forbid(unsafe_code)]
//! Pure-Rust bounded bitvector SMT solver + optional pluggable SMT-LIB2 adapter.
//!
//! Pipeline:
//! 1. Constant folding & structural simplification
//! 2. Concrete counterexample fuzzing (corners + SplitMix64)
//! 3. Known-bits + unsigned/signed interval + parity abstract domain
//! 4. Modular-ring refutation prover (`Z / 2^k Z`) for nonlinear arithmetic opaque predicates
//! 5. Pure-Rust Tseitin bit-blasting DPLL/CDCL SAT solver
//! 6. Optional external SMT-LIB2 solver adapter (e.g. Z3) when explicitly configured

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProofResult {
    ProvenTrue,
    ProvenFalse,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofEngine {
    ConstantFold,
    KnownBitsInterval,
    ModularRing,
    BitBlastCdcl,
    SmtLib2External,
    CounterexampleFuzz,
    Inconclusive,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProofOutcome {
    pub result: ProofResult,
    pub engine: ProofEngine,
    pub steps: usize,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SolverConfig {
    pub max_steps: usize,
    pub max_bitblast_vars: usize,
    pub max_bitblast_width: u8,
    pub smtlib2_binary: Option<PathBuf>,
    pub smtlib2_timeout_ms: u64,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            max_steps: 50_000,
            max_bitblast_vars: 12,
            max_bitblast_width: 64,
            smtlib2_binary: None,
            smtlib2_timeout_ms: 2_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum BvExpr {
    Const {
        value: u64,
        width: u8,
    },
    Var {
        id: usize,
        width: u8,
    },
    Neg(Box<BvExpr>),
    Not(Box<BvExpr>),
    Add(Box<BvExpr>, Box<BvExpr>),
    Sub(Box<BvExpr>, Box<BvExpr>),
    Mul(Box<BvExpr>, Box<BvExpr>),
    UDiv(Box<BvExpr>, Box<BvExpr>),
    URem(Box<BvExpr>, Box<BvExpr>),
    And(Box<BvExpr>, Box<BvExpr>),
    Or(Box<BvExpr>, Box<BvExpr>),
    Xor(Box<BvExpr>, Box<BvExpr>),
    Shl(Box<BvExpr>, Box<BvExpr>),
    LShr(Box<BvExpr>, Box<BvExpr>),
    AShr(Box<BvExpr>, Box<BvExpr>),
    ZExt {
        expr: Box<BvExpr>,
        to_width: u8,
    },
    SExt {
        expr: Box<BvExpr>,
        to_width: u8,
    },
    Trunc {
        expr: Box<BvExpr>,
        to_width: u8,
    },
    Ite {
        cond: Box<BvPred>,
        then_e: Box<BvExpr>,
        else_e: Box<BvExpr>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum BvPred {
    Bool(bool),
    Eq(BvExpr, BvExpr),
    Ne(BvExpr, BvExpr),
    ULt(BvExpr, BvExpr),
    ULe(BvExpr, BvExpr),
    SLt(BvExpr, BvExpr),
    SLe(BvExpr, BvExpr),
    Not(Box<BvPred>),
    And(Box<BvPred>, Box<BvPred>),
    Or(Box<BvPred>, Box<BvPred>),
}

#[inline]
pub fn bv_mask(width: u8) -> u64 {
    let w = width.clamp(1, 64);
    if w == 64 { u64::MAX } else { (1u64 << w) - 1 }
}

#[inline]
pub fn sign_extend_u64(value: u64, from_width: u8) -> u64 {
    let w = from_width.clamp(1, 64);
    let masked = value & bv_mask(w);
    if w == 64 {
        masked
    } else {
        let sign_bit = 1u64 << (w - 1);
        if (masked & sign_bit) != 0 {
            masked | !bv_mask(w)
        } else {
            masked
        }
    }
}

#[inline]
fn signed_val(value: u64, width: u8) -> i64 {
    sign_extend_u64(value, width) as i64
}

impl BvExpr {
    pub fn width(&self) -> u8 {
        match self {
            Self::Const { width, .. } | Self::Var { width, .. } => (*width).clamp(1, 64),
            Self::Neg(a) | Self::Not(a) => a.width(),
            Self::Add(a, _)
            | Self::Sub(a, _)
            | Self::Mul(a, _)
            | Self::UDiv(a, _)
            | Self::URem(a, _)
            | Self::And(a, _)
            | Self::Or(a, _)
            | Self::Xor(a, _)
            | Self::Shl(a, _)
            | Self::LShr(a, _)
            | Self::AShr(a, _) => a.width(),
            Self::ZExt { to_width, .. }
            | Self::SExt { to_width, .. }
            | Self::Trunc { to_width, .. } => (*to_width).clamp(1, 64),
            Self::Ite { then_e, .. } => then_e.width(),
        }
    }

    pub fn c(value: u64, width: u8) -> Self {
        let w = width.clamp(1, 64);
        Self::Const {
            value: value & bv_mask(w),
            width: w,
        }
    }

    pub fn v(id: usize, width: u8) -> Self {
        Self::Var {
            id,
            width: width.clamp(1, 64),
        }
    }
}

/// Evaluate an expression concretely under variable assignment `env`.
pub fn eval_expr(expr: &BvExpr, env: &BTreeMap<usize, u64>) -> u64 {
    let w = expr.width();
    let m = bv_mask(w);
    let val = match expr {
        BvExpr::Const { value, .. } => *value,
        BvExpr::Var { id, .. } => env.get(id).copied().unwrap_or(0),
        BvExpr::Neg(a) => eval_expr(a, env).wrapping_neg(),
        BvExpr::Not(a) => !eval_expr(a, env),
        BvExpr::Add(a, b) => eval_expr(a, env).wrapping_add(eval_expr(b, env)),
        BvExpr::Sub(a, b) => eval_expr(a, env).wrapping_sub(eval_expr(b, env)),
        BvExpr::Mul(a, b) => eval_expr(a, env).wrapping_mul(eval_expr(b, env)),
        BvExpr::UDiv(a, b) => {
            let av = eval_expr(a, env);
            let bv = eval_expr(b, env);
            av.checked_div(bv).unwrap_or(m)
        }
        BvExpr::URem(a, b) => {
            let av = eval_expr(a, env);
            let bv = eval_expr(b, env);
            if bv == 0 { av } else { av % bv }
        }
        BvExpr::And(a, b) => eval_expr(a, env) & eval_expr(b, env),
        BvExpr::Or(a, b) => eval_expr(a, env) | eval_expr(b, env),
        BvExpr::Xor(a, b) => eval_expr(a, env) ^ eval_expr(b, env),
        BvExpr::Shl(a, b) => {
            let av = eval_expr(a, env);
            let sh = eval_expr(b, env);
            if sh >= u64::from(w) { 0 } else { av << sh }
        }
        BvExpr::LShr(a, b) => {
            let av = eval_expr(a, env);
            let sh = eval_expr(b, env);
            if sh >= u64::from(w) { 0 } else { av >> sh }
        }
        BvExpr::AShr(a, b) => {
            let av = signed_val(eval_expr(a, env), w);
            let sh = eval_expr(b, env);
            if sh >= u64::from(w) {
                if av < 0 { m } else { 0 }
            } else {
                (av >> sh) as u64
            }
        }
        BvExpr::ZExt { expr, .. } => eval_expr(expr, env),
        BvExpr::SExt { expr, .. } => sign_extend_u64(eval_expr(expr, env), expr.width()),
        BvExpr::Trunc { expr, .. } => eval_expr(expr, env),
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            if eval_pred(cond, env) {
                eval_expr(then_e, env)
            } else {
                eval_expr(else_e, env)
            }
        }
    };
    val & m
}

/// Evaluate a predicate concretely under variable assignment `env`.
pub fn eval_pred(pred: &BvPred, env: &BTreeMap<usize, u64>) -> bool {
    match pred {
        BvPred::Bool(b) => *b,
        BvPred::Eq(a, b) => eval_expr(a, env) == eval_expr(b, env),
        BvPred::Ne(a, b) => eval_expr(a, env) != eval_expr(b, env),
        BvPred::ULt(a, b) => eval_expr(a, env) < eval_expr(b, env),
        BvPred::ULe(a, b) => eval_expr(a, env) <= eval_expr(b, env),
        BvPred::SLt(a, b) => {
            signed_val(eval_expr(a, env), a.width()) < signed_val(eval_expr(b, env), b.width())
        }
        BvPred::SLe(a, b) => {
            signed_val(eval_expr(a, env), a.width()) <= signed_val(eval_expr(b, env), b.width())
        }
        BvPred::Not(p) => !eval_pred(p, env),
        BvPred::And(a, b) => eval_pred(a, env) && eval_pred(b, env),
        BvPred::Or(a, b) => eval_pred(a, env) || eval_pred(b, env),
    }
}

fn collect_vars_expr(expr: &BvExpr, out: &mut BTreeMap<usize, u8>) {
    match expr {
        BvExpr::Const { .. } => {}
        BvExpr::Var { id, width } => {
            out.entry(*id)
                .and_modify(|w| *w = (*w).max(*width))
                .or_insert(*width);
        }
        BvExpr::Neg(a)
        | BvExpr::Not(a)
        | BvExpr::ZExt { expr: a, .. }
        | BvExpr::SExt { expr: a, .. }
        | BvExpr::Trunc { expr: a, .. } => collect_vars_expr(a, out),
        BvExpr::Add(a, b)
        | BvExpr::Sub(a, b)
        | BvExpr::Mul(a, b)
        | BvExpr::UDiv(a, b)
        | BvExpr::URem(a, b)
        | BvExpr::And(a, b)
        | BvExpr::Or(a, b)
        | BvExpr::Xor(a, b)
        | BvExpr::Shl(a, b)
        | BvExpr::LShr(a, b)
        | BvExpr::AShr(a, b) => {
            collect_vars_expr(a, out);
            collect_vars_expr(b, out);
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            collect_vars_pred(cond, out);
            collect_vars_expr(then_e, out);
            collect_vars_expr(else_e, out);
        }
    }
}

fn collect_vars_pred(pred: &BvPred, out: &mut BTreeMap<usize, u8>) {
    match pred {
        BvPred::Bool(_) => {}
        BvPred::Eq(a, b)
        | BvPred::Ne(a, b)
        | BvPred::ULt(a, b)
        | BvPred::ULe(a, b)
        | BvPred::SLt(a, b)
        | BvPred::SLe(a, b) => {
            collect_vars_expr(a, out);
            collect_vars_expr(b, out);
        }
        BvPred::Not(p) => collect_vars_pred(p, out),
        BvPred::And(a, b) | BvPred::Or(a, b) => {
            collect_vars_pred(a, out);
            collect_vars_pred(b, out);
        }
    }
}

fn expr_depth(expr: &BvExpr) -> usize {
    match expr {
        BvExpr::Const { .. } | BvExpr::Var { .. } => 1,
        BvExpr::Neg(a)
        | BvExpr::Not(a)
        | BvExpr::ZExt { expr: a, .. }
        | BvExpr::SExt { expr: a, .. }
        | BvExpr::Trunc { expr: a, .. } => 1 + expr_depth(a),
        BvExpr::Add(a, b)
        | BvExpr::Sub(a, b)
        | BvExpr::Mul(a, b)
        | BvExpr::UDiv(a, b)
        | BvExpr::URem(a, b)
        | BvExpr::And(a, b)
        | BvExpr::Or(a, b)
        | BvExpr::Xor(a, b)
        | BvExpr::Shl(a, b)
        | BvExpr::LShr(a, b)
        | BvExpr::AShr(a, b) => 1 + expr_depth(a).max(expr_depth(b)),
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            1 + pred_depth(cond)
                .max(expr_depth(then_e))
                .max(expr_depth(else_e))
        }
    }
}

fn pred_depth(pred: &BvPred) -> usize {
    match pred {
        BvPred::Bool(_) => 1,
        BvPred::Eq(a, b)
        | BvPred::Ne(a, b)
        | BvPred::ULt(a, b)
        | BvPred::ULe(a, b)
        | BvPred::SLt(a, b)
        | BvPred::SLe(a, b) => 1 + expr_depth(a).max(expr_depth(b)),
        BvPred::Not(p) => 1 + pred_depth(p),
        BvPred::And(a, b) | BvPred::Or(a, b) => 1 + pred_depth(a).max(pred_depth(b)),
    }
}

/// Prove whether `pred` is always true (`ProvenTrue`), always false (`ProvenFalse`),
/// or satisfiable both ways / inconclusive (`Unknown`) under `assumptions`.
pub fn prove_predicate(pred: &BvPred, assumptions: &[BvPred], cfg: &SolverConfig) -> ProofOutcome {
    if pred_depth(pred) > 64 {
        return ProofOutcome {
            result: ProofResult::Unknown,
            engine: ProofEngine::Inconclusive,
            steps: 0,
            detail: "Predicate depth exceeds solver limit".into(),
        };
    }

    let simplified = simplify_pred(pred);
    if let BvPred::Bool(b) = simplified {
        return ProofOutcome {
            result: if b {
                ProofResult::ProvenTrue
            } else {
                ProofResult::ProvenFalse
            },
            engine: ProofEngine::ConstantFold,
            steps: 1,
            detail: "Constant-folded predicate".into(),
        };
    }

    let mut vars = BTreeMap::new();
    collect_vars_pred(&simplified, &mut vars);
    for a in assumptions {
        collect_vars_pred(a, &mut vars);
    }

    // 1. Concrete counterexample probing
    if let Some(outcome) = fuzz_counterexamples(&simplified, assumptions, &vars) {
        return outcome;
    }

    // 2. Known-bits + interval + parity abstract domain
    let domain = AbstractDomain::from_assumptions(assumptions, &vars);
    if let Some(b) = eval_abstract_pred(&simplified, &domain) {
        return ProofOutcome {
            result: if b {
                ProofResult::ProvenTrue
            } else {
                ProofResult::ProvenFalse
            },
            engine: ProofEngine::KnownBitsInterval,
            steps: 1,
            detail: "Proven via known-bits, parity, and interval abstract domain".into(),
        };
    }

    // 3. Modular-ring refutation prover (Z / 2^k Z)
    if let Some(outcome) = prove_via_modular_ring(&simplified, assumptions, &vars) {
        return outcome;
    }

    // 4. Pure-Rust Bit-Blasting DPLL/CDCL SAT Solver
    if let Some(outcome) = prove_via_bitblast(&simplified, assumptions, &vars, cfg) {
        return outcome;
    }

    // 5. Optional Pluggable External SMT-LIB2 Adapter
    if let Some(bin) = &cfg.smtlib2_binary
        && let Some(outcome) =
            prove_via_smtlib2(&simplified, assumptions, &vars, bin, cfg.smtlib2_timeout_ms)
    {
        return outcome;
    }

    ProofOutcome {
        result: ProofResult::Unknown,
        engine: ProofEngine::Inconclusive,
        steps: 0,
        detail: "Inconclusive within solver bounds; preserving original IR/CFG".into(),
    }
}

/// Prove bitvector equivalence `lhs == rhs` modulo width.
pub fn prove_equiv(lhs: &BvExpr, rhs: &BvExpr, cfg: &SolverConfig) -> ProofOutcome {
    if lhs.width() != rhs.width() {
        return ProofOutcome {
            result: ProofResult::Unknown,
            engine: ProofEngine::Inconclusive,
            steps: 0,
            detail: "Width mismatch in equivalence query".into(),
        };
    }
    prove_predicate(&BvPred::Eq(lhs.clone(), rhs.clone()), &[], cfg)
}

/// Find a concrete variable assignment satisfying `pred` and all `assumptions` (for concolic path exploration).
pub fn find_model(
    pred: &BvPred,
    assumptions: &[BvPred],
    cfg: &SolverConfig,
) -> Option<BTreeMap<usize, u64>> {
    let simplified = simplify_pred(pred);
    let mut vars = BTreeMap::new();
    collect_vars_pred(&simplified, &mut vars);
    for a in assumptions {
        collect_vars_pred(a, &mut vars);
    }
    if vars.is_empty() {
        let env = BTreeMap::new();
        return (eval_pred(&simplified, &env) && assumptions.iter().all(|a| eval_pred(a, &env)))
            .then_some(env);
    }

    // 0. Fast algebraic inversion for single-variable bijective equations `expr == const` (mod 2^w)
    if assumptions.is_empty()
        && vars.len() == 1
        && let Some((vid, val)) = try_solve_single_var_pred(&simplified)
    {
        let mut model = BTreeMap::new();
        model.insert(vid, val & bv_mask(vars[&vid]));
        if eval_pred(&simplified, &model) {
            return Some(model);
        }
    }

    // 1. Collect interesting constants from predicates (helps hit equality & boundary conditions fast)
    let mut interesting = vec![0u64, 1, 2, 3, 5, 7, 10, u64::MAX];
    collect_pred_consts(&simplified, &mut interesting);
    for a in assumptions {
        collect_pred_consts(a, &mut interesting);
    }
    let var_ids: Vec<(usize, u8)> = vars.iter().map(|(&id, &w)| (id, w)).collect();

    // Try targeted tuples: all equal (helps a == b), pairwise deltas (c - 1, c, c + 1), corners, SplitMix64
    let mut candidate_env = BTreeMap::new();
    for &c in &interesting {
        for &(id, w) in &var_ids {
            candidate_env.insert(id, c & bv_mask(w));
        }
        if eval_pred(&simplified, &candidate_env)
            && assumptions.iter().all(|a| eval_pred(a, &candidate_env))
        {
            return Some(candidate_env);
        }
    }
    if var_ids.len() == 2 {
        for &c in interesting.iter().take(12) {
            for &delta in &[0u64, 1, u64::MAX, 2, u64::MAX - 1] {
                let v0 = c & bv_mask(var_ids[0].1);
                let v1 = c.wrapping_add(delta) & bv_mask(var_ids[1].1);
                candidate_env.insert(var_ids[0].0, v0);
                candidate_env.insert(var_ids[1].0, v1);
                if eval_pred(&simplified, &candidate_env)
                    && assumptions.iter().all(|a| eval_pred(a, &candidate_env))
                {
                    return Some(candidate_env);
                }
            }
        }
    }

    let mut seed = 0x517C_C1B7_2722_0A95_u64;
    for round in 0..384usize {
        for (idx, &(id, w)) in var_ids.iter().enumerate() {
            let m = bv_mask(w);
            let v = if round < interesting.len() {
                interesting[(round + idx) % interesting.len()]
            } else {
                seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15 ^ (idx as u64));
                let mut z = seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            };
            candidate_env.insert(id, v & m);
        }
        if eval_pred(&simplified, &candidate_env)
            && assumptions.iter().all(|a| eval_pred(a, &candidate_env))
        {
            return Some(candidate_env);
        }
    }

    // 2. Tseitin Bit-Blasting CDCL SAT model extraction (handles arbitrary bitmasks/XOR/add up to 64-bit)
    let max_w = vars.values().copied().max().unwrap_or(64);
    let can_blast = vars.len() <= cfg.max_bitblast_vars.max(4)
        && (max_w <= cfg.max_bitblast_width || (vars.len() <= 2 && max_w <= 64));
    if can_blast
        && let Some((SatStatus::Sat, _, Some(mut model))) =
            check_cnf_sat_with_model(&simplified, assumptions, None, cfg.max_steps.max(24_000))
    {
        for (&vid, &w) in &vars {
            let e = model.entry(vid).or_insert(0);
            *e &= bv_mask(w);
        }
        if eval_pred(&simplified, &model) && assumptions.iter().all(|a| eval_pred(a, &model)) {
            return Some(model);
        }
    }

    // 3. External SMT-LIB2 model extraction fallback (e.g. Z3 for 9..16-var CEGIS counterexamples)
    if let Some(bin) = &cfg.smtlib2_binary
        && let Some(mut model) =
            find_model_smtlib2(&simplified, assumptions, &vars, bin, cfg.smtlib2_timeout_ms)
    {
        for (&vid, &w) in &vars {
            let e = model.entry(vid).or_insert(0);
            *e &= bv_mask(w);
        }
        if eval_pred(&simplified, &model) && assumptions.iter().all(|a| eval_pred(a, &model)) {
            return Some(model);
        }
    }

    None
}

fn mod_inv_u64(a: u64, width: u8) -> Option<u64> {
    if a.is_multiple_of(2) {
        return None;
    }
    // Newton-Raphson inverse mod 2^64 (converges in 6 iterations for any odd `a`).
    let mut x = a;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    Some(x & bv_mask(width))
}

fn try_eval_const_expr(expr: &BvExpr) -> Option<u64> {
    let mut vars = BTreeMap::new();
    collect_vars_expr(expr, &mut vars);
    if vars.is_empty() {
        Some(eval_expr(expr, &BTreeMap::new()))
    } else {
        None
    }
}

fn try_invert_eq_const(expr: &BvExpr, target: u64) -> Option<(usize, u64)> {
    let w = expr.width();
    let m = bv_mask(w);
    let t = target & m;
    match expr {
        BvExpr::Var { id, .. } => Some((*id, t)),
        BvExpr::Neg(a) => try_invert_eq_const(a, t.wrapping_neg() & m),
        BvExpr::Not(a) => try_invert_eq_const(a, (!t) & m),
        BvExpr::Add(a, b) => {
            if let Some(c) = try_eval_const_expr(b) {
                try_invert_eq_const(a, t.wrapping_sub(c) & m)
            } else if let Some(c) = try_eval_const_expr(a) {
                try_invert_eq_const(b, t.wrapping_sub(c) & m)
            } else {
                None
            }
        }
        BvExpr::Sub(a, b) => {
            if let Some(c) = try_eval_const_expr(b) {
                try_invert_eq_const(a, t.wrapping_add(c) & m)
            } else if let Some(c) = try_eval_const_expr(a) {
                try_invert_eq_const(b, c.wrapping_sub(t) & m)
            } else {
                None
            }
        }
        BvExpr::Xor(a, b) => {
            if let Some(c) = try_eval_const_expr(b) {
                try_invert_eq_const(a, (t ^ c) & m)
            } else if let Some(c) = try_eval_const_expr(a) {
                try_invert_eq_const(b, (t ^ c) & m)
            } else {
                None
            }
        }
        BvExpr::Mul(a, b) => {
            if let Some(c) = try_eval_const_expr(b)
                && let Some(inv) = mod_inv_u64(c, w)
            {
                try_invert_eq_const(a, t.wrapping_mul(inv) & m)
            } else if let Some(c) = try_eval_const_expr(a)
                && let Some(inv) = mod_inv_u64(c, w)
            {
                try_invert_eq_const(b, t.wrapping_mul(inv) & m)
            } else {
                None
            }
        }
        // Detect rotate-left/right patterns: (x << k) | (x >> (w - k))
        BvExpr::Or(l, r) => {
            let (s1, s2) = (l.as_ref(), r.as_ref());
            let rot_left = match (s1, s2) {
                (BvExpr::Shl(x, k1), BvExpr::LShr(y, k2)) if x == y => {
                    match (try_eval_const_expr(k1), try_eval_const_expr(k2)) {
                        (Some(a), Some(b)) if a + b == u64::from(w) && a < u64::from(w) => {
                            Some((x.as_ref(), a as u32))
                        }
                        _ => None,
                    }
                }
                (BvExpr::LShr(y, k2), BvExpr::Shl(x, k1)) if x == y => {
                    match (try_eval_const_expr(k1), try_eval_const_expr(k2)) {
                        (Some(a), Some(b)) if a + b == u64::from(w) && a < u64::from(w) => {
                            Some((x.as_ref(), a as u32))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let (x, k) = rot_left?;
            let rk = u32::from(w) - k;
            let unrot = ((t << rk) | (t >> k)) & m;
            try_invert_eq_const(x, unrot)
        }
        BvExpr::ZExt { expr: inner, .. } => {
            let im = bv_mask(inner.width());
            if t <= im {
                try_invert_eq_const(inner, t)
            } else {
                None
            }
        }
        BvExpr::Trunc { expr: inner, .. } => try_invert_eq_const(inner, t),
        _ => None,
    }
}

fn try_solve_single_var_pred(pred: &BvPred) -> Option<(usize, u64)> {
    match pred {
        BvPred::Eq(a, b) => {
            if let Some(c) = try_eval_const_expr(b) {
                try_invert_eq_const(a, c)
            } else if let Some(c) = try_eval_const_expr(a) {
                try_invert_eq_const(b, c)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn collect_expr_consts(expr: &BvExpr, out: &mut Vec<u64>) {
    match expr {
        BvExpr::Const { value, .. } => {
            for d in [value.wrapping_sub(1), *value, value.wrapping_add(1)] {
                if !out.contains(&d) && out.len() < 48 {
                    out.push(d);
                }
            }
        }
        BvExpr::Var { .. } => {}
        BvExpr::Neg(a)
        | BvExpr::Not(a)
        | BvExpr::ZExt { expr: a, .. }
        | BvExpr::SExt { expr: a, .. }
        | BvExpr::Trunc { expr: a, .. } => {
            collect_expr_consts(a, out);
        }
        BvExpr::Add(a, b)
        | BvExpr::Sub(a, b)
        | BvExpr::Mul(a, b)
        | BvExpr::UDiv(a, b)
        | BvExpr::URem(a, b)
        | BvExpr::And(a, b)
        | BvExpr::Or(a, b)
        | BvExpr::Xor(a, b)
        | BvExpr::Shl(a, b)
        | BvExpr::LShr(a, b)
        | BvExpr::AShr(a, b) => {
            collect_expr_consts(a, out);
            collect_expr_consts(b, out);
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            collect_pred_consts(cond, out);
            collect_expr_consts(then_e, out);
            collect_expr_consts(else_e, out);
        }
    }
}

fn collect_pred_consts(pred: &BvPred, out: &mut Vec<u64>) {
    match pred {
        BvPred::Bool(_) => {}
        BvPred::Eq(a, b)
        | BvPred::Ne(a, b)
        | BvPred::ULt(a, b)
        | BvPred::ULe(a, b)
        | BvPred::SLt(a, b)
        | BvPred::SLe(a, b) => {
            collect_expr_consts(a, out);
            collect_expr_consts(b, out);
        }
        BvPred::Not(p) => collect_pred_consts(p, out),
        BvPred::And(a, b) | BvPred::Or(a, b) => {
            collect_pred_consts(a, out);
            collect_pred_consts(b, out);
        }
    }
}

fn simplify_expr(expr: &BvExpr) -> BvExpr {
    let w = expr.width();
    let m = bv_mask(w);
    match expr {
        BvExpr::Const { value, width } => BvExpr::c(*value, *width),
        BvExpr::Var { .. } => expr.clone(),
        BvExpr::Neg(a) => {
            let a = simplify_expr(a);
            match a {
                BvExpr::Const { value, .. } => BvExpr::c(value.wrapping_neg(), w),
                BvExpr::Neg(inner) => *inner,
                _ => BvExpr::Neg(Box::new(a)),
            }
        }
        BvExpr::Not(a) => {
            let a = simplify_expr(a);
            match a {
                BvExpr::Const { value, .. } => BvExpr::c(!value, w),
                BvExpr::Not(inner) => *inner,
                _ => BvExpr::Not(Box::new(a)),
            }
        }
        BvExpr::Add(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va.wrapping_add(*vb), w)
                }
                (BvExpr::Const { value: 0, .. }, _) => b,
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::Add(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::Sub(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvExpr::c(0, w);
            }
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va.wrapping_sub(*vb), w)
                }
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::Sub(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::Mul(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va.wrapping_mul(*vb), w)
                }
                (BvExpr::Const { value: 0, .. }, _) | (_, BvExpr::Const { value: 0, .. }) => {
                    BvExpr::c(0, w)
                }
                (BvExpr::Const { value: 1, .. }, _) => b,
                (_, BvExpr::Const { value: 1, .. }) => a,
                _ => BvExpr::Mul(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::UDiv(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) if *vb != 0 => {
                    BvExpr::c(va / vb, w)
                }
                (_, BvExpr::Const { value: 1, .. }) => a,
                _ => BvExpr::UDiv(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::URem(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) if *vb != 0 => {
                    BvExpr::c(va % vb, w)
                }
                (_, BvExpr::Const { value: 1, .. }) => BvExpr::c(0, w),
                (_, BvExpr::Const { value: vb, .. }) if vb.is_power_of_two() => {
                    BvExpr::And(Box::new(a), Box::new(BvExpr::c(vb - 1, w)))
                }
                _ => BvExpr::URem(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::And(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return a;
            }
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va & vb, w)
                }
                (BvExpr::Const { value: 0, .. }, _) | (_, BvExpr::Const { value: 0, .. }) => {
                    BvExpr::c(0, w)
                }
                (BvExpr::Const { value, .. }, _) if *value == m => b,
                (_, BvExpr::Const { value, .. }) if *value == m => a,
                _ => BvExpr::And(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::Or(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return a;
            }
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va | vb, w)
                }
                (BvExpr::Const { value: 0, .. }, _) => b,
                (_, BvExpr::Const { value: 0, .. }) => a,
                (BvExpr::Const { value, .. }, _) if *value == m => BvExpr::c(m, w),
                (_, BvExpr::Const { value, .. }) if *value == m => BvExpr::c(m, w),
                _ => BvExpr::Or(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::Xor(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvExpr::c(0, w);
            }
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    BvExpr::c(va ^ vb, w)
                }
                (BvExpr::Const { value: 0, .. }, _) => b,
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::Xor(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::Shl(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    let v = if *vb >= u64::from(w) { 0 } else { va << vb };
                    BvExpr::c(v, w)
                }
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::Shl(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::LShr(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    let v = if *vb >= u64::from(w) { 0 } else { va >> vb };
                    BvExpr::c(v, w)
                }
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::LShr(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::AShr(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            match (&a, &b) {
                (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) => {
                    let sv = signed_val(*va, w);
                    let v = if *vb >= u64::from(w) {
                        if sv < 0 { m } else { 0 }
                    } else {
                        (sv >> vb) as u64
                    };
                    BvExpr::c(v, w)
                }
                (_, BvExpr::Const { value: 0, .. }) => a,
                _ => BvExpr::AShr(Box::new(a), Box::new(b)),
            }
        }
        BvExpr::ZExt { expr, to_width } => {
            let inner = simplify_expr(expr);
            if let BvExpr::Const { value, .. } = inner {
                BvExpr::c(value, *to_width)
            } else if inner.width() == *to_width {
                inner
            } else {
                BvExpr::ZExt {
                    expr: Box::new(inner),
                    to_width: *to_width,
                }
            }
        }
        BvExpr::SExt { expr, to_width } => {
            let inner = simplify_expr(expr);
            if let BvExpr::Const { value, width } = inner {
                BvExpr::c(sign_extend_u64(value, width), *to_width)
            } else if inner.width() == *to_width {
                inner
            } else {
                BvExpr::SExt {
                    expr: Box::new(inner),
                    to_width: *to_width,
                }
            }
        }
        BvExpr::Trunc { expr, to_width } => {
            let inner = simplify_expr(expr);
            if let BvExpr::Const { value, .. } = inner {
                BvExpr::c(value, *to_width)
            } else if inner.width() == *to_width {
                inner
            } else {
                BvExpr::Trunc {
                    expr: Box::new(inner),
                    to_width: *to_width,
                }
            }
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            let cond = simplify_pred(cond);
            let then_e = simplify_expr(then_e);
            let else_e = simplify_expr(else_e);
            if let BvPred::Bool(b) = cond {
                if b { then_e } else { else_e }
            } else if then_e == else_e {
                then_e
            } else {
                BvExpr::Ite {
                    cond: Box::new(cond),
                    then_e: Box::new(then_e),
                    else_e: Box::new(else_e),
                }
            }
        }
    }
}

fn simplify_pred(pred: &BvPred) -> BvPred {
    match pred {
        BvPred::Bool(_) => pred.clone(),
        BvPred::Eq(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(true);
            }
            if let (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) = (&a, &b) {
                return BvPred::Bool(va == vb);
            }
            BvPred::Eq(a, b)
        }
        BvPred::Ne(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(false);
            }
            if let (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) = (&a, &b) {
                return BvPred::Bool(va != vb);
            }
            BvPred::Ne(a, b)
        }
        BvPred::ULt(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(false);
            }
            if let (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) = (&a, &b) {
                return BvPred::Bool(va < vb);
            }
            BvPred::ULt(a, b)
        }
        BvPred::ULe(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(true);
            }
            if let (BvExpr::Const { value: va, .. }, BvExpr::Const { value: vb, .. }) = (&a, &b) {
                return BvPred::Bool(va <= vb);
            }
            BvPred::ULe(a, b)
        }
        BvPred::SLt(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(false);
            }
            if let (
                BvExpr::Const {
                    value: va,
                    width: wa,
                },
                BvExpr::Const {
                    value: vb,
                    width: wb,
                },
            ) = (&a, &b)
            {
                return BvPred::Bool(signed_val(*va, *wa) < signed_val(*vb, *wb));
            }
            BvPred::SLt(a, b)
        }
        BvPred::SLe(a, b) => {
            let (a, b) = (simplify_expr(a), simplify_expr(b));
            if a == b {
                return BvPred::Bool(true);
            }
            if let (
                BvExpr::Const {
                    value: va,
                    width: wa,
                },
                BvExpr::Const {
                    value: vb,
                    width: wb,
                },
            ) = (&a, &b)
            {
                return BvPred::Bool(signed_val(*va, *wa) <= signed_val(*vb, *wb));
            }
            BvPred::SLe(a, b)
        }
        BvPred::Not(p) => match simplify_pred(p) {
            BvPred::Bool(b) => BvPred::Bool(!b),
            BvPred::Not(inner) => *inner,
            BvPred::Eq(a, b) => BvPred::Ne(a, b),
            BvPred::Ne(a, b) => BvPred::Eq(a, b),
            BvPred::ULt(a, b) => BvPred::ULe(b, a),
            BvPred::ULe(a, b) => BvPred::ULt(b, a),
            BvPred::SLt(a, b) => BvPred::SLe(b, a),
            BvPred::SLe(a, b) => BvPred::SLt(b, a),
            other => BvPred::Not(Box::new(other)),
        },
        BvPred::And(a, b) => match (simplify_pred(a), simplify_pred(b)) {
            (BvPred::Bool(false), _) | (_, BvPred::Bool(false)) => BvPred::Bool(false),
            (BvPred::Bool(true), other) | (other, BvPred::Bool(true)) => other,
            (a, b) if a == b => a,
            (a, b) => BvPred::And(Box::new(a), Box::new(b)),
        },
        BvPred::Or(a, b) => match (simplify_pred(a), simplify_pred(b)) {
            (BvPred::Bool(true), _) | (_, BvPred::Bool(true)) => BvPred::Bool(true),
            (BvPred::Bool(false), other) | (other, BvPred::Bool(false)) => other,
            (a, b) if a == b => a,
            (a, b) => BvPred::Or(Box::new(a), Box::new(b)),
        },
    }
}

fn fuzz_counterexamples(
    pred: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
) -> Option<ProofOutcome> {
    if vars.is_empty() {
        let env = BTreeMap::new();
        if assumptions.iter().all(|a| eval_pred(a, &env)) {
            let res = eval_pred(pred, &env);
            return Some(ProofOutcome {
                result: if res {
                    ProofResult::ProvenTrue
                } else {
                    ProofResult::ProvenFalse
                },
                engine: ProofEngine::ConstantFold,
                steps: 1,
                detail: "0-variable concrete evaluation".into(),
            });
        }
        return None;
    }

    let corners: [u64; 9] = [
        0,
        1,
        2,
        3,
        u64::MAX,
        0x5555_5555_5555_5555,
        0xAAAA_AAAA_AAAA_AAAA,
        0x8000_0000_0000_0000,
        0x7FFF_FFFF_FFFF_FFFF,
    ];
    let var_ids: Vec<(usize, u8)> = vars.iter().map(|(&id, &w)| (id, w)).collect();
    let mut env = BTreeMap::new();
    let mut seen_true = false;
    let mut seen_false = false;
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;

    for round in 0..72usize {
        for (idx, &(id, width)) in var_ids.iter().enumerate() {
            let m = bv_mask(width);
            let v = if round < corners.len() {
                if width < 64 && round == 7 {
                    1u64 << (width - 1)
                } else if width < 64 && round == 8 {
                    (1u64 << (width - 1)) - 1
                } else {
                    corners[round]
                }
            } else {
                seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15 ^ (idx as u64));
                let mut z = seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            };
            env.insert(id, v & m);
        }
        if !assumptions.iter().all(|a| eval_pred(a, &env)) {
            continue;
        }
        if eval_pred(pred, &env) {
            seen_true = true;
        } else {
            seen_false = true;
        }
        if seen_true && seen_false {
            return Some(ProofOutcome {
                result: ProofResult::Unknown,
                engine: ProofEngine::CounterexampleFuzz,
                steps: round + 1,
                detail: "Found both true and false evaluations (predicate is not opaque)".into(),
            });
        }
    }
    None
}

// ============================================================================
// Known-Bits + Interval + Parity Abstract Domain
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct AbstractBv {
    width: u8,
    zeros: u64,
    ones: u64,
    u_min: u64,
    u_max: u64,
}

impl AbstractBv {
    fn full(width: u8) -> Self {
        let w = width.clamp(1, 64);
        Self {
            width: w,
            zeros: 0,
            ones: 0,
            u_min: 0,
            u_max: bv_mask(w),
        }
    }

    fn constant(val: u64, width: u8) -> Self {
        let w = width.clamp(1, 64);
        let m = bv_mask(w);
        let v = val & m;
        Self {
            width: w,
            zeros: (!v) & m,
            ones: v,
            u_min: v,
            u_max: v,
        }
    }

    fn normalize(mut self) -> Self {
        let m = bv_mask(self.width);
        self.zeros &= m;
        self.ones &= m;
        self.u_min = self.u_min.max(self.ones) & m;
        self.u_max = self.u_max.min((!self.zeros) & m) & m;
        if self.u_min > self.u_max {
            self.u_min = self.ones;
            self.u_max = (!self.zeros) & m;
        }
        if self.u_min == self.u_max {
            self.ones = self.u_min;
            self.zeros = (!self.u_min) & m;
        }
        self
    }

    fn is_zero(self) -> bool {
        self.u_max == 0 || (self.zeros & bv_mask(self.width)) == bv_mask(self.width)
    }

    fn is_nonzero(self) -> bool {
        self.u_min > 0 || self.ones != 0
    }
}

struct AbstractDomain {
    vars: BTreeMap<usize, AbstractBv>,
}

impl AbstractDomain {
    fn from_assumptions(assumptions: &[BvPred], vars: &BTreeMap<usize, u8>) -> Self {
        let mut map = BTreeMap::new();
        for (&id, &w) in vars {
            map.insert(id, AbstractBv::full(w));
        }
        let mut domain = Self { vars: map };
        for pred in assumptions {
            domain.apply_assumption(pred);
        }
        domain
    }

    fn apply_assumption(&mut self, pred: &BvPred) {
        match pred {
            BvPred::And(a, b) => {
                self.apply_assumption(a);
                self.apply_assumption(b);
            }
            BvPred::Eq(BvExpr::Var { id, width }, BvExpr::Const { value, .. })
            | BvPred::Eq(BvExpr::Const { value, .. }, BvExpr::Var { id, width }) => {
                self.vars.insert(*id, AbstractBv::constant(*value, *width));
            }
            BvPred::Eq(BvExpr::And(a, b), BvExpr::Const { value, .. })
            | BvPred::Eq(BvExpr::Const { value, .. }, BvExpr::And(a, b)) => {
                if let (BvExpr::Var { id, .. }, BvExpr::Const { value: mask, .. })
                | (BvExpr::Const { value: mask, .. }, BvExpr::Var { id, .. }) =
                    (a.as_ref(), b.as_ref())
                    && let Some(entry) = self.vars.get_mut(id)
                {
                    let v = *value & *mask;
                    entry.ones |= v;
                    entry.zeros |= (!v) & *mask;
                    *entry = entry.normalize();
                }
            }
            BvPred::ULt(BvExpr::Var { id, .. }, BvExpr::Const { value, .. }) if *value > 0 => {
                if let Some(entry) = self.vars.get_mut(id) {
                    entry.u_max = entry.u_max.min(value - 1);
                    *entry = entry.normalize();
                }
            }
            BvPred::ULe(BvExpr::Var { id, .. }, BvExpr::Const { value, .. }) => {
                if let Some(entry) = self.vars.get_mut(id) {
                    entry.u_max = entry.u_max.min(*value);
                    *entry = entry.normalize();
                }
            }
            BvPred::ULt(BvExpr::Const { value, .. }, BvExpr::Var { id, .. }) => {
                if let Some(entry) = self.vars.get_mut(id) {
                    entry.u_min = entry.u_min.max(value.saturating_add(1));
                    *entry = entry.normalize();
                }
            }
            BvPred::ULe(BvExpr::Const { value, .. }, BvExpr::Var { id, .. }) => {
                if let Some(entry) = self.vars.get_mut(id) {
                    entry.u_min = entry.u_min.max(*value);
                    *entry = entry.normalize();
                }
            }
            _ => {}
        }
    }

    fn eval(&self, expr: &BvExpr) -> AbstractBv {
        let w = expr.width();
        let m = bv_mask(w);
        match expr {
            BvExpr::Const { value, .. } => AbstractBv::constant(*value, w),
            BvExpr::Var { id, .. } => self
                .vars
                .get(id)
                .copied()
                .unwrap_or_else(|| AbstractBv::full(w)),
            BvExpr::Not(a) => {
                let av = self.eval(a);
                AbstractBv {
                    width: w,
                    zeros: av.ones,
                    ones: av.zeros,
                    u_min: (!av.u_max) & m,
                    u_max: (!av.u_min) & m,
                }
                .normalize()
            }
            BvExpr::Neg(a) => {
                let av = self.eval(a);
                if av.u_min == av.u_max {
                    AbstractBv::constant(av.u_min.wrapping_neg(), w)
                } else {
                    let tz = av.zeros.trailing_ones().min(u32::from(w));
                    let zeros = if tz > 0 && tz < 64 {
                        (1u64 << tz) - 1
                    } else {
                        0
                    };
                    AbstractBv {
                        width: w,
                        zeros,
                        ones: 0,
                        u_min: 0,
                        u_max: m,
                    }
                    .normalize()
                }
            }
            BvExpr::And(a, b) => {
                if a == b {
                    return self.eval(a);
                }
                if is_complement_pair(a, b) {
                    return AbstractBv::constant(0, w);
                }
                let (av, bv) = (self.eval(a), self.eval(b));
                AbstractBv {
                    width: w,
                    zeros: av.zeros | bv.zeros,
                    ones: av.ones & bv.ones,
                    u_min: av.ones & bv.ones,
                    u_max: av.u_max.min(bv.u_max),
                }
                .normalize()
            }
            BvExpr::Or(a, b) => {
                if a == b {
                    return self.eval(a);
                }
                if is_complement_pair(a, b) {
                    return AbstractBv::constant(m, w);
                }
                let (av, bv) = (self.eval(a), self.eval(b));
                AbstractBv {
                    width: w,
                    zeros: av.zeros & bv.zeros,
                    ones: av.ones | bv.ones,
                    u_min: av.u_min.max(bv.u_min),
                    u_max: ((av.u_max | bv.u_max) & (!av.zeros | !bv.zeros)) & m,
                }
                .normalize()
            }
            BvExpr::Xor(a, b) => {
                if a == b {
                    return AbstractBv::constant(0, w);
                }
                if is_complement_pair(a, b) {
                    return AbstractBv::constant(m, w);
                }
                let (av, bv) = (self.eval(a), self.eval(b));
                AbstractBv {
                    width: w,
                    zeros: (av.zeros & bv.zeros) | (av.ones & bv.ones),
                    ones: (av.zeros & bv.ones) | (av.ones & bv.zeros),
                    u_min: 0,
                    u_max: m,
                }
                .normalize()
            }
            BvExpr::Add(a, b) => {
                let (av, bv) = (self.eval(a), self.eval(b));
                let sum_max = u128::from(av.u_max) + u128::from(bv.u_max);
                let sum_min = u128::from(av.u_min) + u128::from(bv.u_min);
                let tz = av
                    .zeros
                    .trailing_ones()
                    .min(bv.zeros.trailing_ones())
                    .min(u32::from(w));
                let zeros = if tz > 0 && tz < 64 {
                    (1u64 << tz) - 1
                } else {
                    0
                };
                let (u_min, u_max) = if sum_max <= u128::from(m) {
                    (sum_min as u64, sum_max as u64)
                } else {
                    (0, m)
                };
                AbstractBv {
                    width: w,
                    zeros,
                    ones: 0,
                    u_min,
                    u_max,
                }
                .normalize()
            }
            BvExpr::Sub(a, b) => {
                if a == b {
                    return AbstractBv::constant(0, w);
                }
                let (av, bv) = (self.eval(a), self.eval(b));
                let tz = av
                    .zeros
                    .trailing_ones()
                    .min(bv.zeros.trailing_ones())
                    .min(u32::from(w));
                let zeros = if tz > 0 && tz < 64 {
                    (1u64 << tz) - 1
                } else {
                    0
                };
                let (u_min, u_max) = if av.u_min >= bv.u_max {
                    (av.u_min - bv.u_max, av.u_max - bv.u_min)
                } else {
                    (0, m)
                };
                AbstractBv {
                    width: w,
                    zeros,
                    ones: 0,
                    u_min,
                    u_max,
                }
                .normalize()
            }
            BvExpr::Mul(a, b) => {
                let (av, bv) = (self.eval(a), self.eval(b));
                let mut zeros = 0u64;
                let tz_sum = av
                    .zeros
                    .trailing_ones()
                    .saturating_add(bv.zeros.trailing_ones())
                    .min(u32::from(w));
                if tz_sum > 0 && tz_sum < 64 {
                    zeros |= (1u64 << tz_sum) - 1;
                }
                // Consecutive product invariant: x * (x - 1) or x * (x + 1) is always even
                if is_consecutive_pair(a, b) {
                    zeros |= 1;
                }
                let prod_max = u128::from(av.u_max) * u128::from(bv.u_max);
                let prod_min = u128::from(av.u_min) * u128::from(bv.u_min);
                let (u_min, u_max) = if prod_max <= u128::from(m) {
                    (prod_min as u64, prod_max as u64)
                } else {
                    (0, m)
                };
                AbstractBv {
                    width: w,
                    zeros,
                    ones: 0,
                    u_min,
                    u_max,
                }
                .normalize()
            }
            BvExpr::URem(a, b) => {
                let (av, bv) = (self.eval(a), self.eval(b));
                if bv.u_min > 0 && bv.u_max == bv.u_min {
                    if bv.u_min.is_power_of_two() {
                        let km = bv.u_min - 1;
                        return AbstractBv {
                            width: w,
                            zeros: av.zeros | ((!km) & m),
                            ones: av.ones & km,
                            u_min: av.ones & km,
                            u_max: km.min(av.u_max),
                        }
                        .normalize();
                    }
                    return AbstractBv {
                        width: w,
                        zeros: 0,
                        ones: 0,
                        u_min: 0,
                        u_max: (bv.u_min - 1).min(av.u_max),
                    }
                    .normalize();
                }
                AbstractBv::full(w)
            }
            BvExpr::Shl(a, b) => {
                let (av, bv) = (self.eval(a), self.eval(b));
                if bv.u_min == bv.u_max {
                    let sh = bv.u_min;
                    if sh >= u64::from(w) {
                        return AbstractBv::constant(0, w);
                    }
                    let lo_zeros = if sh > 0 { (1u64 << sh) - 1 } else { 0 };
                    return AbstractBv {
                        width: w,
                        zeros: ((av.zeros << sh) | lo_zeros) & m,
                        ones: (av.ones << sh) & m,
                        u_min: 0,
                        u_max: m,
                    }
                    .normalize();
                }
                AbstractBv::full(w)
            }
            BvExpr::LShr(a, b) => {
                let (av, bv) = (self.eval(a), self.eval(b));
                if bv.u_min == bv.u_max {
                    let sh = bv.u_min;
                    if sh >= u64::from(w) {
                        return AbstractBv::constant(0, w);
                    }
                    let hi_zeros = if sh > 0 {
                        m & !(bv_mask(w - sh as u8))
                    } else {
                        0
                    };
                    return AbstractBv {
                        width: w,
                        zeros: ((av.zeros >> sh) | hi_zeros) & m,
                        ones: (av.ones >> sh) & m,
                        u_min: av.u_min >> sh,
                        u_max: av.u_max >> sh,
                    }
                    .normalize();
                }
                AbstractBv::full(w)
            }
            BvExpr::ZExt { expr, to_width } => {
                let av = self.eval(expr);
                let hi_zeros = bv_mask(*to_width) & !bv_mask(av.width);
                AbstractBv {
                    width: *to_width,
                    zeros: av.zeros | hi_zeros,
                    ones: av.ones,
                    u_min: av.u_min,
                    u_max: av.u_max,
                }
                .normalize()
            }
            BvExpr::Trunc { expr, to_width } => {
                let av = self.eval(expr);
                let tm = bv_mask(*to_width);
                AbstractBv {
                    width: *to_width,
                    zeros: av.zeros & tm,
                    ones: av.ones & tm,
                    u_min: 0,
                    u_max: tm,
                }
                .normalize()
            }
            _ => AbstractBv::full(w),
        }
    }
}

fn is_complement_pair(a: &BvExpr, b: &BvExpr) -> bool {
    matches!(a, BvExpr::Not(inner) if inner.as_ref() == b)
        || matches!(b, BvExpr::Not(inner) if inner.as_ref() == a)
}

fn is_consecutive_pair(a: &BvExpr, b: &BvExpr) -> bool {
    fn check(x: &BvExpr, y: &BvExpr) -> bool {
        match y {
            BvExpr::Sub(base, c) => {
                base.as_ref() == x && matches!(c.as_ref(), BvExpr::Const { value: 1, .. })
            }
            BvExpr::Add(base, c) => {
                (base.as_ref() == x && matches!(c.as_ref(), BvExpr::Const { value: 1, .. }))
                    || (c.as_ref() == x && matches!(base.as_ref(), BvExpr::Const { value: 1, .. }))
            }
            _ => false,
        }
    }
    check(a, b) || check(b, a)
}

fn eval_abstract_pred(pred: &BvPred, dom: &AbstractDomain) -> Option<bool> {
    match pred {
        BvPred::Bool(b) => Some(*b),
        BvPred::Not(p) => eval_abstract_pred(p, dom).map(|b| !b),
        BvPred::And(a, b) => match (eval_abstract_pred(a, dom), eval_abstract_pred(b, dom)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        BvPred::Or(a, b) => match (eval_abstract_pred(a, dom), eval_abstract_pred(b, dom)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        BvPred::Eq(a, b) | BvPred::Ne(a, b) => {
            let is_eq = matches!(pred, BvPred::Eq(..));
            let (av, bv) = (dom.eval(a), dom.eval(b));
            if av.u_max < bv.u_min
                || bv.u_max < av.u_min
                || (av.ones & bv.zeros) != 0
                || (bv.ones & av.zeros) != 0
            {
                return Some(!is_eq);
            }
            if av.u_min == av.u_max && bv.u_min == bv.u_max && av.u_min == bv.u_min {
                return Some(is_eq);
            }
            if (is_eq && av.is_zero() && bv.is_zero()) || (is_eq && a == b) {
                return Some(true);
            }
            if (av.is_zero() && bv.is_nonzero()) || (bv.is_zero() && av.is_nonzero()) {
                return Some(!is_eq);
            }
            None
        }
        BvPred::ULt(a, b) => {
            // Structural relational identities: (x & y) <= x
            if matches!(a, BvExpr::And(x, y) if x.as_ref() == b || y.as_ref() == b) {
                return None; // could be equal
            }
            let (av, bv) = (dom.eval(a), dom.eval(b));
            if av.u_max < bv.u_min {
                Some(true)
            } else if av.u_min >= bv.u_max {
                Some(false)
            } else {
                None
            }
        }
        BvPred::ULe(a, b) => {
            if matches!(a, BvExpr::And(x, y) if x.as_ref() == b || y.as_ref() == b) {
                return Some(true);
            }
            if matches!(b, BvExpr::Or(x, y) if x.as_ref() == a || y.as_ref() == a) {
                return Some(true);
            }
            let (av, bv) = (dom.eval(a), dom.eval(b));
            if av.u_max <= bv.u_min {
                Some(true)
            } else if av.u_min > bv.u_max {
                Some(false)
            } else {
                None
            }
        }
        BvPred::SLt(_, _) | BvPred::SLe(_, _) => None,
    }
}

// ============================================================================
// Modular-Ring Refutation Prover (Z / 2^k Z)
// ============================================================================

/// Returns true iff `expr` commutes cleanly with projection `Z / 2^w Z -> Z / 2^k Z`
/// (i.e. bits `< k` of output depend only on bits `< k` of inputs).
fn is_ring_homomorphic_expr(expr: &BvExpr, k: u8) -> bool {
    if expr.width() < k {
        return false;
    }
    match expr {
        BvExpr::Const { .. } | BvExpr::Var { .. } => true,
        BvExpr::Neg(a) | BvExpr::Not(a) => is_ring_homomorphic_expr(a, k),
        BvExpr::Add(a, b)
        | BvExpr::Sub(a, b)
        | BvExpr::Mul(a, b)
        | BvExpr::And(a, b)
        | BvExpr::Or(a, b)
        | BvExpr::Xor(a, b) => is_ring_homomorphic_expr(a, k) && is_ring_homomorphic_expr(b, k),
        BvExpr::Shl(a, b) => {
            matches!(b.as_ref(), BvExpr::Const { value, .. } if *value < u64::from(expr.width()))
                && is_ring_homomorphic_expr(a, k)
        }
        BvExpr::URem(a, b) => {
            // x % 2^m == x & (2^m - 1), which preserves bits < k when m <= k or m >= k
            matches!(b.as_ref(), BvExpr::Const { value, .. } if value.is_power_of_two())
                && is_ring_homomorphic_expr(a, k)
        }
        _ => false,
    }
}

/// Evaluate an over-approximate SAT check mod `2^k`:
/// If this returns `false`, then `pred` is **provably UNSAT** over `Z / 2^w Z`.
/// Returns `None` if `pred` contains constructs not faithfully over-approximated mod `2^k`.
fn mod_ring_may_hold(pred: &BvPred, env: &BTreeMap<usize, u64>, k: u8) -> Option<bool> {
    let m = (1u64 << k) - 1;
    match pred {
        BvPred::Bool(b) => Some(*b),
        BvPred::Eq(a, b) => {
            if !is_ring_homomorphic_expr(a, k) || !is_ring_homomorphic_expr(b, k) {
                return None;
            }
            Some((eval_ring_expr(a, env, m) & m) == (eval_ring_expr(b, env, m) & m))
        }
        BvPred::Not(inner) => match inner.as_ref() {
            BvPred::Ne(a, b) => mod_ring_may_hold(&BvPred::Eq(a.clone(), b.clone()), env, k),
            BvPred::Bool(b) => Some(!*b),
            _ => None,
        },
        BvPred::And(a, b) => {
            let lhs = mod_ring_may_hold(a, env, k);
            let rhs = mod_ring_may_hold(b, env, k);
            match (lhs, rhs) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                // Over-approximate unknown conjunct as possibly true
                _ => Some(true),
            }
        }
        BvPred::Or(a, b) => {
            let lhs = mod_ring_may_hold(a, env, k)?;
            let rhs = mod_ring_may_hold(b, env, k)?;
            Some(lhs || rhs)
        }
        _ => None,
    }
}

fn eval_ring_expr(expr: &BvExpr, env: &BTreeMap<usize, u64>, m: u64) -> u64 {
    let val = match expr {
        BvExpr::Const { value, .. } => *value,
        BvExpr::Var { id, .. } => env.get(id).copied().unwrap_or(0),
        BvExpr::Neg(a) => eval_ring_expr(a, env, m).wrapping_neg(),
        BvExpr::Not(a) => !eval_ring_expr(a, env, m),
        BvExpr::Add(a, b) => eval_ring_expr(a, env, m).wrapping_add(eval_ring_expr(b, env, m)),
        BvExpr::Sub(a, b) => eval_ring_expr(a, env, m).wrapping_sub(eval_ring_expr(b, env, m)),
        BvExpr::Mul(a, b) => eval_ring_expr(a, env, m).wrapping_mul(eval_ring_expr(b, env, m)),
        BvExpr::And(a, b) => eval_ring_expr(a, env, m) & eval_ring_expr(b, env, m),
        BvExpr::Or(a, b) => eval_ring_expr(a, env, m) | eval_ring_expr(b, env, m),
        BvExpr::Xor(a, b) => eval_ring_expr(a, env, m) ^ eval_ring_expr(b, env, m),
        BvExpr::Shl(a, b) => {
            let sh = eval_ring_expr(b, env, m);
            if sh >= 64 {
                0
            } else {
                eval_ring_expr(a, env, m) << sh
            }
        }
        BvExpr::URem(a, b) => {
            let BvExpr::Const { value, .. } = b.as_ref() else {
                return 0;
            };
            eval_ring_expr(a, env, m) & (value - 1)
        }
        _ => 0,
    };
    val & m
}

fn check_ring_unsat(
    target: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
) -> Option<usize> {
    if vars.is_empty() || vars.len() > 4 {
        return None;
    }
    let min_width = vars.values().copied().min().unwrap_or(64);
    let max_k = match vars.len() {
        1 => 6u8,
        2 => 4u8,
        3 => 3u8,
        4 => 2u8,
        _ => return None,
    }
    .min(min_width);
    if max_k == 0 {
        return None;
    }

    let var_ids: Vec<usize> = vars.keys().copied().collect();
    let mut combined = target.clone();
    for a in assumptions {
        combined = BvPred::And(Box::new(combined), Box::new(a.clone()));
    }

    for k in [max_k, max_k.min(3), max_k.min(2)] {
        if k == 0 {
            continue;
        }
        let modulus = 1usize << k;
        let total = modulus.pow(var_ids.len() as u32);
        if total > 1024 {
            continue;
        }
        let mut env = BTreeMap::new();
        let mut any_sat = false;
        let mut supported = true;
        for idx in 0..total {
            let mut rem = idx;
            for &id in &var_ids {
                env.insert(id, (rem % modulus) as u64);
                rem /= modulus;
            }
            match mod_ring_may_hold(&combined, &env, k) {
                Some(true) => {
                    any_sat = true;
                    break;
                }
                Some(false) => {}
                None => {
                    supported = false;
                    break;
                }
            }
        }
        if supported && !any_sat {
            return Some(total);
        }
    }
    None
}

fn prove_via_modular_ring(
    pred: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
) -> Option<ProofOutcome> {
    let neg_pred = simplify_pred(&BvPred::Not(Box::new(pred.clone())));
    if let Some(steps) = check_ring_unsat(&neg_pred, assumptions, vars) {
        return Some(ProofOutcome {
            result: ProofResult::ProvenTrue,
            engine: ProofEngine::ModularRing,
            steps,
            detail: "Negated predicate is UNSAT in quotient ring Z/2^k Z".into(),
        });
    }
    if let Some(steps) = check_ring_unsat(pred, assumptions, vars) {
        return Some(ProofOutcome {
            result: ProofResult::ProvenFalse,
            engine: ProofEngine::ModularRing,
            steps,
            detail: "Predicate is UNSAT in quotient ring Z/2^k Z".into(),
        });
    }
    None
}

// ============================================================================
// Pure-Rust Tseitin Bit-Blasting CDCL SAT Solver
// ============================================================================

const MAX_CNF_CLAUSES: usize = 250_000;

#[derive(Default)]
struct CnfBuilder {
    next_var: i32,
    clauses: Vec<Vec<i32>>,
    bv_vars: BTreeMap<usize, Vec<i32>>,
}

impl CnfBuilder {
    fn new_lit(&mut self) -> i32 {
        self.next_var += 1;
        self.next_var
    }

    fn const_lit(&mut self, val: bool) -> i32 {
        let l = self.new_lit();
        self.clauses.push(vec![if val { l } else { -l }]);
        l
    }

    fn emit_not(&mut self, a: i32) -> i32 {
        -a
    }

    fn emit_and(&mut self, a: i32, b: i32) -> i32 {
        let out = self.new_lit();
        // out == a & b
        self.clauses.push(vec![-out, a]);
        self.clauses.push(vec![-out, b]);
        self.clauses.push(vec![out, -a, -b]);
        out
    }

    fn emit_or(&mut self, a: i32, b: i32) -> i32 {
        let out = self.new_lit();
        // out == a | b
        self.clauses.push(vec![out, -a]);
        self.clauses.push(vec![out, -b]);
        self.clauses.push(vec![-out, a, b]);
        out
    }

    fn emit_xor(&mut self, a: i32, b: i32) -> i32 {
        let out = self.new_lit();
        // out == a ^ b
        self.clauses.push(vec![-out, -a, -b]);
        self.clauses.push(vec![-out, a, b]);
        self.clauses.push(vec![out, -a, b]);
        self.clauses.push(vec![out, a, -b]);
        out
    }

    fn emit_ite(&mut self, c: i32, t: i32, e: i32) -> i32 {
        let out = self.new_lit();
        // c -> (out == t), !c -> (out == e)
        self.clauses.push(vec![-c, -t, out]);
        self.clauses.push(vec![-c, t, -out]);
        self.clauses.push(vec![c, -e, out]);
        self.clauses.push(vec![c, e, -out]);
        out
    }

    fn emit_eq_bit(&mut self, a: i32, b: i32) -> i32 {
        let x = self.emit_xor(a, b);
        self.emit_not(x)
    }

    fn blast_expr(&mut self, expr: &BvExpr, width_override: Option<u8>) -> Option<Vec<i32>> {
        if self.clauses.len() > MAX_CNF_CLAUSES {
            return None;
        }
        let target_w = width_override.unwrap_or_else(|| expr.width()) as usize;
        match expr {
            BvExpr::Const { value, .. } => {
                let mut bits = Vec::with_capacity(target_w);
                for i in 0..target_w {
                    bits.push(self.const_lit(((value >> i) & 1) != 0));
                }
                Some(bits)
            }
            BvExpr::Var { id, .. } => {
                if let Some(existing) = self.bv_vars.get(id) {
                    if existing.len() >= target_w {
                        return Some(existing[..target_w].to_vec());
                    }
                    let mut extended = existing.clone();
                    while extended.len() < target_w {
                        extended.push(self.new_lit());
                    }
                    self.bv_vars.insert(*id, extended.clone());
                    return Some(extended);
                }
                let bits: Vec<i32> = (0..target_w).map(|_| self.new_lit()).collect();
                self.bv_vars.insert(*id, bits.clone());
                Some(bits)
            }
            BvExpr::Not(a) => {
                let av = self.blast_expr(a, width_override)?;
                Some(av.into_iter().map(|b| self.emit_not(b)).collect())
            }
            BvExpr::Neg(a) => {
                let av = self.blast_expr(a, width_override)?;
                let inverted: Vec<i32> = av.into_iter().map(|b| self.emit_not(b)).collect();
                let mut one = vec![self.const_lit(true)];
                one.resize(target_w, self.const_lit(false));
                Some(self.emit_add(&inverted, &one))
            }
            BvExpr::And(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                Some(
                    av.into_iter()
                        .zip(bv)
                        .map(|(x, y)| self.emit_and(x, y))
                        .collect(),
                )
            }
            BvExpr::Or(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                Some(
                    av.into_iter()
                        .zip(bv)
                        .map(|(x, y)| self.emit_or(x, y))
                        .collect(),
                )
            }
            BvExpr::Xor(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                Some(
                    av.into_iter()
                        .zip(bv)
                        .map(|(x, y)| self.emit_xor(x, y))
                        .collect(),
                )
            }
            BvExpr::Add(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                Some(self.emit_add(&av, &bv))
            }
            BvExpr::Sub(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let inv: Vec<i32> = bv.into_iter().map(|bit| self.emit_not(bit)).collect();
                Some(self.emit_add_with_carry(&av, &inv, true))
            }
            BvExpr::Mul(a, b) => {
                if let BvExpr::Const { value: c, .. } = a.as_ref() {
                    return self.blast_const_mul(*c, b, width_override, target_w);
                }
                if let BvExpr::Const { value: c, .. } = b.as_ref() {
                    return self.blast_const_mul(*c, a, width_override, target_w);
                }
                if target_w > 32 {
                    return None;
                }
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let mut acc = vec![self.const_lit(false); target_w];
                let zero = self.const_lit(false);
                for (i, &b_bit) in bv.iter().enumerate() {
                    let mut partial = vec![zero; target_w];
                    for (j, slot) in partial.iter_mut().enumerate().skip(i) {
                        *slot = self.emit_and(av[j - i], b_bit);
                    }
                    acc = self.emit_add(&acc, &partial);
                }
                Some(acc)
            }
            BvExpr::Shl(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                if let BvExpr::Const { value: sh, .. } = b.as_ref() {
                    let sh = (*sh as usize).min(target_w);
                    let mut out = vec![self.const_lit(false); target_w];
                    out[sh..target_w].copy_from_slice(&av[..(target_w - sh)]);
                    return Some(out);
                }
                let bv = self.blast_expr(b, width_override)?;
                let zero = self.const_lit(false);
                Some(self.emit_barrel_shift(&av, &bv, false, zero))
            }
            BvExpr::LShr(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                if let BvExpr::Const { value: sh, .. } = b.as_ref() {
                    let sh = (*sh as usize).min(target_w);
                    let mut out = vec![self.const_lit(false); target_w];
                    out[..(target_w - sh)].copy_from_slice(&av[sh..target_w]);
                    return Some(out);
                }
                let bv = self.blast_expr(b, width_override)?;
                let zero = self.const_lit(false);
                Some(self.emit_barrel_shift(&av, &bv, true, zero))
            }
            BvExpr::AShr(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let sign = *av.last()?;
                if let BvExpr::Const { value: sh, .. } = b.as_ref() {
                    let sh = (*sh as usize).min(target_w);
                    let mut out = vec![sign; target_w];
                    out[..(target_w - sh)].copy_from_slice(&av[sh..target_w]);
                    return Some(out);
                }
                let bv = self.blast_expr(b, width_override)?;
                Some(self.emit_barrel_shift(&av, &bv, true, sign))
            }
            BvExpr::UDiv(a, b) => {
                if target_w > 16 {
                    return None;
                }
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let (quot, _) = self.emit_udiv_urem(&av, &bv);
                Some(quot)
            }
            BvExpr::URem(a, b) => {
                if target_w > 16 {
                    return None;
                }
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let (_, rem) = self.emit_udiv_urem(&av, &bv);
                Some(rem)
            }
            BvExpr::ZExt { expr, .. } => {
                let mut av = self.blast_expr(expr, None)?;
                let zero = self.const_lit(false);
                while av.len() < target_w {
                    av.push(zero);
                }
                av.truncate(target_w);
                Some(av)
            }
            BvExpr::SExt { expr, .. } => {
                let mut av = self.blast_expr(expr, None)?;
                let sign = *av.last()?;
                while av.len() < target_w {
                    av.push(sign);
                }
                av.truncate(target_w);
                Some(av)
            }
            BvExpr::Trunc { expr, .. } => {
                let mut av = self.blast_expr(expr, None)?;
                av.truncate(target_w);
                Some(av)
            }
            BvExpr::Ite {
                cond,
                then_e,
                else_e,
            } => {
                let c = self.blast_pred(cond, width_override)?;
                let tv = self.blast_expr(then_e, width_override)?;
                let ev = self.blast_expr(else_e, width_override)?;
                Some(
                    tv.into_iter()
                        .zip(ev)
                        .map(|(t, e)| self.emit_ite(c, t, e))
                        .collect(),
                )
            }
        }
    }

    fn blast_const_mul(
        &mut self,
        c: u64,
        expr: &BvExpr,
        width_override: Option<u8>,
        target_w: usize,
    ) -> Option<Vec<i32>> {
        let av = self.blast_expr(expr, width_override)?;
        let zero = self.const_lit(false);
        let mut acc: Option<Vec<i32>> = None;
        for sh in 0..target_w.min(64) {
            if ((c >> sh) & 1) == 0 {
                continue;
            }
            let mut shifted = vec![zero; target_w];
            shifted[sh..target_w].copy_from_slice(&av[..(target_w - sh)]);
            acc = Some(match acc {
                None => shifted,
                Some(prev) => self.emit_add(&prev, &shifted),
            });
        }
        Some(acc.unwrap_or_else(|| vec![zero; target_w]))
    }

    fn emit_add(&mut self, a: &[i32], b: &[i32]) -> Vec<i32> {
        self.emit_add_with_carry(a, b, false)
    }

    fn emit_add_with_carry(&mut self, a: &[i32], b: &[i32], carry_in: bool) -> Vec<i32> {
        let mut carry = self.const_lit(carry_in);
        let mut out = Vec::with_capacity(a.len());
        for (&ai, &bi) in a.iter().zip(b.iter()) {
            let axb = self.emit_xor(ai, bi);
            let sum = self.emit_xor(axb, carry);
            let c1 = self.emit_and(ai, bi);
            let c2 = self.emit_and(axb, carry);
            carry = self.emit_or(c1, c2);
            out.push(sum);
        }
        out
    }

    fn emit_barrel_shift(
        &mut self,
        val: &[i32],
        shift: &[i32],
        right: bool,
        fill_bit: i32,
    ) -> Vec<i32> {
        let w = val.len();
        let mut cur = val.to_vec();
        let mut stage = 0usize;
        while (1usize << stage) < w && stage < shift.len() {
            let dist = 1usize << stage;
            let cond = shift[stage];
            let mut next = vec![fill_bit; w];
            for i in 0..w {
                let shifted_bit = if right {
                    cur.get(i + dist).copied().unwrap_or(fill_bit)
                } else if i >= dist {
                    cur[i - dist]
                } else {
                    fill_bit
                };
                next[i] = self.emit_ite(cond, shifted_bit, cur[i]);
            }
            cur = next;
            stage += 1;
        }
        // Any high shift bit >= w forces all output bits to `fill_bit`.
        let mut overflow = self.const_lit(false);
        for &hi in shift.iter().skip(stage) {
            overflow = self.emit_or(overflow, hi);
        }
        if stage < shift.len() {
            for bit in &mut cur {
                *bit = self.emit_ite(overflow, fill_bit, *bit);
            }
        }
        cur
    }

    fn emit_udiv_urem(&mut self, num: &[i32], den: &[i32]) -> (Vec<i32>, Vec<i32>) {
        let w = num.len();
        let zero = self.const_lit(false);
        let mut rem = vec![zero; w];
        let mut quot = vec![zero; w];
        let mut den_ext = den.to_vec();
        den_ext.push(zero);
        let inv_den: Vec<i32> = den_ext.iter().map(|&b| self.emit_not(b)).collect();

        for i in (0..w).rev() {
            let mut rem_sh = Vec::with_capacity(w + 1);
            rem_sh.push(num[i]);
            rem_sh.extend_from_slice(&rem);
            // Subtract (w+1)-bit `rem_sh - den_ext`: carry out (`!borrow`) when `rem_sh >= den_ext`.
            let mut carry = self.const_lit(true);
            let mut diff = Vec::with_capacity(w + 1);
            for (&ai, &bi) in rem_sh.iter().zip(inv_den.iter()) {
                let axb = self.emit_xor(ai, bi);
                let sum = self.emit_xor(axb, carry);
                let c1 = self.emit_and(ai, bi);
                let c2 = self.emit_and(axb, carry);
                carry = self.emit_or(c1, c2);
                diff.push(sum);
            }
            let ge = carry;
            quot[i] = ge;
            for j in 0..w {
                rem[j] = self.emit_ite(ge, diff[j], rem_sh[j]);
            }
        }
        (quot, rem)
    }

    fn emit_ult(&mut self, a: &[i32], b: &[i32]) -> i32 {
        // Unsigned a < b: borrow out of (a - b) = !(a + ~b + 1 carry)
        let mut borrow = self.const_lit(false);
        for (&ai, &bi) in a.iter().zip(b.iter()) {
            let not_a = self.emit_not(ai);
            let c1 = self.emit_and(not_a, bi);
            let axb = self.emit_xor(ai, bi);
            let not_axb = self.emit_not(axb);
            let c2 = self.emit_and(not_axb, borrow);
            borrow = self.emit_or(c1, c2);
        }
        borrow
    }

    fn blast_pred(&mut self, pred: &BvPred, width_override: Option<u8>) -> Option<i32> {
        match pred {
            BvPred::Bool(b) => Some(self.const_lit(*b)),
            BvPred::Not(p) => {
                let inner = self.blast_pred(p, width_override)?;
                Some(self.emit_not(inner))
            }
            BvPred::And(a, b) => {
                let av = self.blast_pred(a, width_override)?;
                let bv = self.blast_pred(b, width_override)?;
                Some(self.emit_and(av, bv))
            }
            BvPred::Or(a, b) => {
                let av = self.blast_pred(a, width_override)?;
                let bv = self.blast_pred(b, width_override)?;
                Some(self.emit_or(av, bv))
            }
            BvPred::Eq(a, b) | BvPred::Ne(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let mut all_eq = self.const_lit(true);
                for (x, y) in av.into_iter().zip(bv) {
                    let bit_eq = self.emit_eq_bit(x, y);
                    all_eq = self.emit_and(all_eq, bit_eq);
                }
                if matches!(pred, BvPred::Ne(..)) {
                    Some(self.emit_not(all_eq))
                } else {
                    Some(all_eq)
                }
            }
            BvPred::ULt(a, b) => {
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                Some(self.emit_ult(&av, &bv))
            }
            BvPred::ULe(a, b) => {
                // a <= b <==> !(b < a)
                let av = self.blast_expr(a, width_override)?;
                let bv = self.blast_expr(b, width_override)?;
                let gt = self.emit_ult(&bv, &av);
                Some(self.emit_not(gt))
            }
            BvPred::SLt(a, b) | BvPred::SLe(a, b) => {
                let mut av = self.blast_expr(a, width_override)?;
                let mut bv = self.blast_expr(b, width_override)?;
                if let (Some(sa), Some(sb)) = (av.last_mut(), bv.last_mut()) {
                    *sa = self.emit_not(*sa);
                    *sb = self.emit_not(*sb);
                }
                if matches!(pred, BvPred::SLt(..)) {
                    Some(self.emit_ult(&av, &bv))
                } else {
                    let gt = self.emit_ult(&bv, &av);
                    Some(self.emit_not(gt))
                }
            }
        }
    }
}

fn is_pure_uniform_bitwise_expr(expr: &BvExpr) -> bool {
    let w = expr.width();
    let m = bv_mask(w);
    match expr {
        BvExpr::Const { value, .. } => *value == 0 || *value == m,
        BvExpr::Var { .. } => true,
        BvExpr::Not(a) => is_pure_uniform_bitwise_expr(a),
        BvExpr::And(a, b) | BvExpr::Or(a, b) | BvExpr::Xor(a, b) => {
            is_pure_uniform_bitwise_expr(a) && is_pure_uniform_bitwise_expr(b)
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            is_pure_uniform_bitwise_pred(cond)
                && is_pure_uniform_bitwise_expr(then_e)
                && is_pure_uniform_bitwise_expr(else_e)
        }
        _ => false,
    }
}

fn is_pure_uniform_bitwise_pred(pred: &BvPred) -> bool {
    match pred {
        BvPred::Bool(_) => true,
        BvPred::Eq(a, b) | BvPred::Ne(a, b) => {
            is_pure_uniform_bitwise_expr(a) && is_pure_uniform_bitwise_expr(b)
        }
        BvPred::Not(p) => is_pure_uniform_bitwise_pred(p),
        BvPred::And(a, b) | BvPred::Or(a, b) => {
            is_pure_uniform_bitwise_pred(a) && is_pure_uniform_bitwise_pred(b)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SatStatus {
    Sat,
    Unsat,
    Unknown,
}

#[derive(Clone, Debug)]
struct Clause {
    lits: Vec<i32>,
    learnt: bool,
    lbd: u32,
    deleted: bool,
}

#[inline]
fn lit_idx(lit: i32) -> usize {
    let v = lit.unsigned_abs() as usize;
    if lit > 0 { v * 2 } else { v * 2 + 1 }
}

fn luby(i: usize) -> usize {
    let i = i.max(1);
    let mut k = 1usize;
    loop {
        let pow2 = 1usize << k;
        if i == pow2 - 1 {
            return 1usize << (k - 1);
        }
        let prev = 1usize << (k - 1);
        if i >= prev && i < pow2 - 1 {
            return luby(i - prev + 1);
        }
        k += 1;
    }
}

/// Binary max-heap ordered by VSIDS variable activity.
struct VarHeap {
    heap: Vec<usize>,
    pos: Vec<usize>,
}

impl VarHeap {
    fn new(num_vars: usize) -> Self {
        Self {
            heap: Vec::with_capacity(num_vars),
            pos: vec![usize::MAX; num_vars + 1],
        }
    }

    #[inline]
    fn contains(&self, v: usize) -> bool {
        v < self.pos.len() && self.pos[v] != usize::MAX
    }

    fn insert(&mut self, v: usize, activity: &[f64]) {
        if v == 0 || v >= self.pos.len() || self.contains(v) {
            return;
        }
        let idx = self.heap.len();
        self.heap.push(v);
        self.pos[v] = idx;
        self.sift_up(idx, activity);
    }

    fn increase_key(&mut self, v: usize, activity: &[f64]) {
        if self.contains(v) {
            let idx = self.pos[v];
            self.sift_up(idx, activity);
        }
    }

    fn pop_max(&mut self, activity: &[f64]) -> Option<usize> {
        let top = *self.heap.first()?;
        let last = self.heap.pop()?;
        self.pos[top] = usize::MAX;
        if !self.heap.is_empty() {
            self.heap[0] = last;
            self.pos[last] = 0;
            self.sift_down(0, activity);
        }
        Some(top)
    }

    fn sift_up(&mut self, mut i: usize, activity: &[f64]) {
        let v = self.heap[i];
        let act = activity[v];
        while i > 0 {
            let p = (i - 1) >> 1;
            let pv = self.heap[p];
            if act <= activity[pv] {
                break;
            }
            self.heap[i] = pv;
            self.pos[pv] = i;
            i = p;
        }
        self.heap[i] = v;
        self.pos[v] = i;
    }

    fn sift_down(&mut self, mut i: usize, activity: &[f64]) {
        let v = self.heap[i];
        let act = activity[v];
        let n = self.heap.len();
        loop {
            let left = (i << 1) + 1;
            if left >= n {
                break;
            }
            let right = left + 1;
            let best_child = if right < n && activity[self.heap[right]] > activity[self.heap[left]]
            {
                right
            } else {
                left
            };
            let cv = self.heap[best_child];
            if activity[cv] <= act {
                break;
            }
            self.heap[i] = cv;
            self.pos[cv] = i;
            i = best_child;
        }
        self.heap[i] = v;
        self.pos[v] = i;
    }
}

/// Real CDCL SAT solver with 2-Watched Literals (2WL), VSIDS, phase saving,
/// Luby restarts, and LBD-scored learned-clause garbage collection.
struct DpllSolver {
    num_vars: usize,
    clauses: Vec<Clause>,
    watches: Vec<Vec<usize>>,
    assign: Vec<Option<bool>>,
    saved_phase: Vec<bool>,
    level: Vec<usize>,
    reason: Vec<Option<usize>>,
    trail: Vec<usize>,
    trail_lim: Vec<usize>,
    qhead: usize,
    activity: Vec<f64>,
    var_inc: f64,
    var_decay: f64,
    heap: VarHeap,
    seen_buf: Vec<bool>,
    conflicts_since_restart: usize,
    restart_idx: usize,
    active_learnts: usize,
    learnt_limit: usize,
    unsat_init: bool,
    steps: usize,
    max_steps: usize,
}

impl DpllSolver {
    fn new(
        num_vars: usize,
        clauses: Vec<Vec<i32>>,
        primary_vars: Vec<usize>,
        max_steps: usize,
    ) -> Self {
        let mut activity = vec![1.0_f64; num_vars + 1];
        for (idx, &v) in primary_vars.iter().enumerate() {
            if v >= 1 && v <= num_vars {
                // Slightly bias VSIDS toward primary bitvector variables cleanly
                activity[v] = 4.0 + 1.0 / ((idx + 1) as f64);
            }
        }
        let mut heap = VarHeap::new(num_vars);
        for v in 1..=num_vars {
            heap.insert(v, &activity);
        }
        let mut solver = Self {
            num_vars,
            clauses: Vec::with_capacity(clauses.len()),
            watches: vec![Vec::new(); (num_vars + 1) * 2],
            assign: vec![None; num_vars + 1],
            saved_phase: vec![false; num_vars + 1],
            level: vec![0; num_vars + 1],
            reason: vec![None; num_vars + 1],
            trail: Vec::with_capacity(num_vars),
            trail_lim: Vec::new(),
            qhead: 0,
            activity,
            var_inc: 1.0,
            var_decay: 0.95,
            heap,
            seen_buf: vec![false; num_vars + 1],
            conflicts_since_restart: 0,
            restart_idx: 1,
            active_learnts: 0,
            learnt_limit: 2_000,
            unsat_init: false,
            steps: 0,
            max_steps,
        };
        for raw in clauses {
            solver.add_input_clause(raw);
            if solver.unsat_init {
                break;
            }
        }
        solver
    }

    fn add_input_clause(&mut self, raw: Vec<i32>) {
        let mut lits = Vec::with_capacity(raw.len());
        for lit in raw {
            let v = lit.unsigned_abs() as usize;
            if v == 0 || v > self.num_vars {
                continue;
            }
            if lits.contains(&-lit) {
                return;
            }
            if !lits.contains(&lit) {
                lits.push(lit);
            }
        }
        if lits.is_empty() {
            self.unsat_init = true;
            return;
        }
        if lits.len() == 1 {
            let unit = lits[0];
            match self.lit_val(unit) {
                Some(false) => self.unsat_init = true,
                Some(true) => {}
                None => self.enqueue(unit, None),
            }
            return;
        }
        let c_idx = self.clauses.len();
        let w0 = lit_idx(lits[0]);
        let w1 = lit_idx(lits[1]);
        self.clauses.push(Clause {
            lits,
            learnt: false,
            lbd: 0,
            deleted: false,
        });
        self.watches[w0].push(c_idx);
        self.watches[w1].push(c_idx);
    }

    #[inline]
    fn lit_val(&self, lit: i32) -> Option<bool> {
        let v = lit.unsigned_abs() as usize;
        self.assign
            .get(v)
            .copied()
            .flatten()
            .map(|b| if lit > 0 { b } else { !b })
    }

    #[inline]
    fn cur_level(&self) -> usize {
        self.trail_lim.len()
    }

    fn enqueue(&mut self, lit: i32, reason: Option<usize>) {
        let v = lit.unsigned_abs() as usize;
        let val = lit > 0;
        self.assign[v] = Some(val);
        self.level[v] = self.cur_level();
        self.reason[v] = reason;
        self.trail.push(v);
    }

    fn backtrack_to(&mut self, level: usize) {
        if self.trail_lim.len() <= level {
            return;
        }
        let target_len = self.trail_lim[level];
        while self.trail.len() > target_len {
            let v = self.trail.pop().expect("trail pop");
            if let Some(val) = self.assign[v] {
                self.saved_phase[v] = val;
            }
            self.assign[v] = None;
            self.reason[v] = None;
            self.level[v] = 0;
            self.heap.insert(v, &self.activity);
        }
        self.trail_lim.truncate(level);
        self.qhead = self.trail.len();
    }

    fn bump_var(&mut self, v: usize) {
        self.activity[v] += self.var_inc;
        if self.activity[v] > 1e100 {
            for a in &mut self.activity {
                *a *= 1e-100;
            }
            self.var_inc *= 1e-100;
        }
        self.heap.increase_key(v, &self.activity);
    }

    fn decay_vars(&mut self) {
        self.var_inc /= self.var_decay;
    }

    fn unit_propagate(&mut self) -> Result<Option<usize>, ()> {
        let mut ticks = 0usize;
        while self.qhead < self.trail.len() {
            let v = self.trail[self.qhead];
            self.qhead += 1;
            let p = if self.assign[v] == Some(true) {
                v as i32
            } else {
                -(v as i32)
            };
            let false_lit = -p;
            let widx = lit_idx(false_lit);
            let mut i = 0usize;
            while i < self.watches[widx].len() {
                let c_idx = self.watches[widx][i];
                if self.clauses[c_idx].deleted {
                    self.watches[widx].swap_remove(i);
                    continue;
                }
                if self.clauses[c_idx].lits[0] == false_lit {
                    self.clauses[c_idx].lits.swap(0, 1);
                }
                let first = self.clauses[c_idx].lits[0];
                if self.lit_val(first) == Some(true) {
                    i += 1;
                    continue;
                }
                let mut found_replacement = false;
                let len = self.clauses[c_idx].lits.len();
                for k in 2..len {
                    let cand = self.clauses[c_idx].lits[k];
                    if self.lit_val(cand) != Some(false) {
                        self.clauses[c_idx].lits.swap(1, k);
                        let new_watch = lit_idx(self.clauses[c_idx].lits[1]);
                        self.watches[new_watch].push(c_idx);
                        self.watches[widx].swap_remove(i);
                        found_replacement = true;
                        break;
                    }
                }
                if found_replacement {
                    continue;
                }
                i += 1;
                if self.lit_val(first) == Some(false) {
                    return Ok(Some(c_idx));
                }
                if self.lit_val(first).is_none() {
                    self.enqueue(first, Some(c_idx));
                }
            }
            ticks += 1;
            if ticks.is_multiple_of(64) {
                self.steps += 1;
                if self.steps >= self.max_steps {
                    return Err(());
                }
            }
        }
        Ok(None)
    }

    fn analyze_conflict(&mut self, mut conflict_idx: usize) -> Option<(Vec<i32>, usize, u32)> {
        let cur_lvl = self.cur_level();
        self.seen_buf.fill(false);
        let mut learnt = vec![0i32];
        let mut counter = 0usize;
        let mut p: Option<usize> = None;
        let mut trail_idx = self.trail.len();
        let mut to_bump = Vec::new();

        loop {
            for idx in 0..self.clauses[conflict_idx].lits.len() {
                let lit = self.clauses[conflict_idx].lits[idx];
                let v = lit.unsigned_abs() as usize;
                if Some(v) == p || self.seen_buf[v] || self.level[v] == 0 {
                    continue;
                }
                self.seen_buf[v] = true;
                to_bump.push(v);
                if self.level[v] == cur_lvl {
                    counter += 1;
                } else {
                    learnt.push(lit);
                }
            }
            let next_v = loop {
                if trail_idx == 0 {
                    for &l in &learnt[1..] {
                        self.seen_buf[l.unsigned_abs() as usize] = false;
                    }
                    return None;
                }
                trail_idx -= 1;
                let v = self.trail[trail_idx];
                if self.seen_buf[v] {
                    break v;
                }
            };
            self.seen_buf[next_v] = false;
            p = Some(next_v);
            counter -= 1;
            if counter == 0 {
                learnt[0] = if self.assign[next_v] == Some(true) {
                    -(next_v as i32)
                } else {
                    next_v as i32
                };
                break;
            }
            conflict_idx = self.reason[next_v]?;
        }
        for &l in &learnt[1..] {
            self.seen_buf[l.unsigned_abs() as usize] = false;
        }
        for v in to_bump {
            self.bump_var(v);
        }

        let mut bt_level = 0usize;
        if learnt.len() > 1 {
            let mut best_i = 1usize;
            bt_level = self.level[learnt[1].unsigned_abs() as usize];
            for (i, &l) in learnt.iter().enumerate().skip(2) {
                let lv = self.level[l.unsigned_abs() as usize];
                if lv > bt_level {
                    bt_level = lv;
                    best_i = i;
                }
            }
            learnt.swap(1, best_i);
        }

        let mut lvl_tags: Vec<usize> = learnt
            .iter()
            .map(|&l| self.level[l.unsigned_abs() as usize])
            .collect();
        lvl_tags.sort_unstable();
        lvl_tags.dedup();
        let lbd = (lvl_tags.len() as u32).max(1);

        Some((learnt, bt_level, lbd))
    }

    fn reduce_db(&mut self) {
        let mut candidates: Vec<(u32, usize, usize)> = Vec::new();
        for (idx, c) in self.clauses.iter().enumerate() {
            if !c.learnt || c.deleted || c.lits.len() <= 2 || c.lbd <= 2 {
                continue;
            }
            let head_var = c.lits[0].unsigned_abs() as usize;
            if self.reason[head_var] == Some(idx) {
                continue;
            }
            candidates.push((c.lbd, c.lits.len(), idx));
        }
        if candidates.len() < 4 {
            return;
        }
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let remove_n = candidates.len() / 2;
        for &(_, _, c_idx) in candidates.iter().take(remove_n) {
            self.clauses[c_idx].deleted = true;
            self.active_learnts = self.active_learnts.saturating_sub(1);
        }
        for wl in &mut self.watches {
            let clauses = &self.clauses;
            wl.retain(|&c_idx| !clauses[c_idx].deleted);
        }
        self.learnt_limit = (self.learnt_limit.saturating_mul(115) / 100)
            .max(self.learnt_limit.saturating_add(250));
    }

    fn pick_decision_var(&mut self) -> Option<usize> {
        while let Some(v) = self.heap.pop_max(&self.activity) {
            if self.assign[v].is_none() {
                return Some(v);
            }
        }
        None
    }

    fn solve(&mut self) -> SatStatus {
        if self.unsat_init {
            return SatStatus::Unsat;
        }
        loop {
            self.steps += 1;
            if self.steps >= self.max_steps {
                return SatStatus::Unknown;
            }
            let Ok(conflict) = self.unit_propagate() else {
                return SatStatus::Unknown;
            };
            if let Some(c_idx) = conflict {
                if self.cur_level() == 0 {
                    return SatStatus::Unsat;
                }
                let Some((learnt, bt_level, lbd)) = self.analyze_conflict(c_idx) else {
                    return SatStatus::Unknown;
                };
                self.decay_vars();
                self.conflicts_since_restart += 1;
                let asserting = learnt[0];
                self.backtrack_to(bt_level);
                if learnt.len() == 1 {
                    match self.lit_val(asserting) {
                        Some(false) => return SatStatus::Unsat,
                        Some(true) => {}
                        None => self.enqueue(asserting, None),
                    }
                } else {
                    let new_idx = self.clauses.len();
                    let w0 = lit_idx(learnt[0]);
                    let w1 = lit_idx(learnt[1]);
                    self.clauses.push(Clause {
                        lits: learnt,
                        learnt: true,
                        lbd,
                        deleted: false,
                    });
                    self.watches[w0].push(new_idx);
                    self.watches[w1].push(new_idx);
                    self.active_learnts += 1;
                    self.enqueue(asserting, Some(new_idx));
                }
                continue;
            }

            let restart_threshold = luby(self.restart_idx).saturating_mul(100);
            if self.conflicts_since_restart >= restart_threshold {
                self.backtrack_to(0);
                self.restart_idx += 1;
                self.conflicts_since_restart = 0;
                if self.active_learnts >= self.learnt_limit {
                    self.reduce_db();
                }
            }

            let Some(var) = self.pick_decision_var() else {
                return SatStatus::Sat;
            };
            self.trail_lim.push(self.trail.len());
            let lit = if self.saved_phase[var] {
                var as i32
            } else {
                -(var as i32)
            };
            self.enqueue(lit, None);
        }
    }
}

fn check_cnf_sat(
    target: &BvPred,
    assumptions: &[BvPred],
    width_override: Option<u8>,
    max_steps: usize,
) -> Option<(SatStatus, usize)> {
    let (status, steps, _) =
        check_cnf_sat_with_model(target, assumptions, width_override, max_steps)?;
    Some((status, steps))
}

type CnfSatResult = (SatStatus, usize, Option<BTreeMap<usize, u64>>);

fn check_cnf_sat_with_model(
    target: &BvPred,
    assumptions: &[BvPred],
    width_override: Option<u8>,
    max_steps: usize,
) -> Option<CnfSatResult> {
    let mut builder = CnfBuilder::default();
    let root = builder.blast_pred(target, width_override)?;
    builder.clauses.push(vec![root]);
    for a in assumptions {
        let al = builder.blast_pred(a, width_override)?;
        builder.clauses.push(vec![al]);
    }
    if builder.clauses.len() > MAX_CNF_CLAUSES {
        return None;
    }
    let max_bits = builder.bv_vars.values().map(Vec::len).max().unwrap_or(0);
    let mut primary_vars = Vec::new();
    for bit_idx in 0..max_bits {
        for bits in builder.bv_vars.values() {
            if let Some(&lit) = bits.get(bit_idx) {
                primary_vars.push(lit.unsigned_abs() as usize);
            }
        }
    }
    let mut solver = DpllSolver::new(
        builder.next_var as usize,
        builder.clauses,
        primary_vars,
        max_steps,
    );
    let status = solver.solve();
    let model = if status == SatStatus::Sat {
        let mut out = BTreeMap::new();
        for (&vid, bits) in &builder.bv_vars {
            let mut val = 0u64;
            for (bit_idx, &lit) in bits.iter().enumerate() {
                if bit_idx < 64 && solver.lit_val(lit) == Some(true) {
                    val |= 1u64 << bit_idx;
                }
            }
            out.insert(vid, val);
        }
        Some(out)
    } else {
        None
    };
    Some((status, solver.steps, model))
}

fn prove_via_bitblast(
    pred: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
    cfg: &SolverConfig,
) -> Option<ProofOutcome> {
    if vars.len() > cfg.max_bitblast_vars {
        return None;
    }
    let bitwise_only =
        is_pure_uniform_bitwise_pred(pred) && assumptions.iter().all(is_pure_uniform_bitwise_pred);
    let width_override = if bitwise_only { Some(1u8) } else { None };
    let max_w = vars.values().copied().max().unwrap_or(1);
    if width_override.is_none() && max_w > cfg.max_bitblast_width {
        return None;
    }

    let neg = BvPred::Not(Box::new(pred.clone()));
    let mut total_steps = 0usize;
    if let Some((status, steps)) = check_cnf_sat(&neg, assumptions, width_override, cfg.max_steps) {
        total_steps += steps;
        if status == SatStatus::Unsat {
            return Some(ProofOutcome {
                result: ProofResult::ProvenTrue,
                engine: ProofEngine::BitBlastCdcl,
                steps: total_steps,
                detail: if bitwise_only {
                    "Proven via 1-bit sliced Tseitin SAT (UNSAT on negation)".into()
                } else {
                    format!("Proven via {max_w}-bit Tseitin SAT (UNSAT on negation)")
                },
            });
        }
    }
    let rem = cfg.max_steps.saturating_sub(total_steps);
    if rem > 0
        && let Some((status, steps)) = check_cnf_sat(pred, assumptions, width_override, rem)
    {
        total_steps += steps;
        if status == SatStatus::Unsat {
            return Some(ProofOutcome {
                result: ProofResult::ProvenFalse,
                engine: ProofEngine::BitBlastCdcl,
                steps: total_steps,
                detail: "Proven false via Tseitin SAT (UNSAT on predicate)".into(),
            });
        }
    }
    None
}

// ============================================================================
// Optional Pluggable External SMT-LIB2 Adapter
// ============================================================================

fn expr_to_smt2(expr: &BvExpr) -> String {
    match expr {
        BvExpr::Const { value, width } => format!("(_ bv{} {})", value & bv_mask(*width), width),
        BvExpr::Var { id, .. } => format!("v_{id}"),
        BvExpr::Neg(a) => format!("(bvneg {})", expr_to_smt2(a)),
        BvExpr::Not(a) => format!("(bvnot {})", expr_to_smt2(a)),
        BvExpr::Add(a, b) => format!("(bvadd {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::Sub(a, b) => format!("(bvsub {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::Mul(a, b) => format!("(bvmul {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::UDiv(a, b) => format!("(bvudiv {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::URem(a, b) => format!("(bvurem {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::And(a, b) => format!("(bvand {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::Or(a, b) => format!("(bvor {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::Xor(a, b) => format!("(bvxor {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::Shl(a, b) => format!("(bvshl {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::LShr(a, b) => format!("(bvlshr {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::AShr(a, b) => format!("(bvashr {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvExpr::ZExt { expr, to_width } => {
            let delta = to_width.saturating_sub(expr.width());
            format!("((_ zero_extend {delta}) {})", expr_to_smt2(expr))
        }
        BvExpr::SExt { expr, to_width } => {
            let delta = to_width.saturating_sub(expr.width());
            format!("((_ sign_extend {delta}) {})", expr_to_smt2(expr))
        }
        BvExpr::Trunc { expr, to_width } => {
            let hi = to_width.saturating_sub(1);
            format!("((_ extract {hi} 0) {})", expr_to_smt2(expr))
        }
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => format!(
            "(ite {} {} {})",
            pred_to_smt2(cond),
            expr_to_smt2(then_e),
            expr_to_smt2(else_e)
        ),
    }
}

fn pred_to_smt2(pred: &BvPred) -> String {
    match pred {
        BvPred::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        BvPred::Eq(a, b) => format!("(= {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::Ne(a, b) => format!("(not (= {} {}))", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::ULt(a, b) => format!("(bvult {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::ULe(a, b) => format!("(bvule {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::SLt(a, b) => format!("(bvslt {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::SLe(a, b) => format!("(bvsle {} {})", expr_to_smt2(a), expr_to_smt2(b)),
        BvPred::Not(p) => format!("(not {})", pred_to_smt2(p)),
        BvPred::And(a, b) => format!("(and {} {})", pred_to_smt2(a), pred_to_smt2(b)),
        BvPred::Or(a, b) => format!("(or {} {})", pred_to_smt2(a), pred_to_smt2(b)),
    }
}

fn run_smtlib2_query(binary: &PathBuf, script: &str, timeout_ms: u64) -> Option<String> {
    let mut child = Command::new(binary)
        .args(["-smt2", "-in"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child.wait_with_output().ok()?;
                return Some(String::from_utf8_lossy(&output.stdout).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

fn prove_via_smtlib2(
    pred: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
    binary: &PathBuf,
    timeout_ms: u64,
) -> Option<ProofOutcome> {
    let mut preamble = String::from("(set-logic QF_BV)\n");
    for (&id, &w) in vars {
        preamble.push_str(&format!("(declare-const v_{id} (_ BitVec {w}))\n"));
    }
    for a in assumptions {
        preamble.push_str(&format!("(assert {})\n", pred_to_smt2(a)));
    }
    let p_str = pred_to_smt2(pred);

    // Check validity (negation UNSAT) and unsatisfiability (predicate UNSAT) in one SMT session
    let query = format!(
        "{preamble}(push)\n(assert (not {p_str}))\n(check-sat)\n(pop)\n(push)\n(assert {p_str})\n(check-sat)\n(pop)\n"
    );
    let out = run_smtlib2_query(binary, &query, timeout_ms)?;
    let mut lines = out
        .lines()
        .map(str::trim)
        .filter(|l| matches!(*l, "sat" | "unsat" | "unknown"));
    let neg_sat = lines.next()?;
    let pos_sat = lines.next().unwrap_or("unknown");

    if neg_sat == "unsat" {
        Some(ProofOutcome {
            result: ProofResult::ProvenTrue,
            engine: ProofEngine::SmtLib2External,
            steps: 1,
            detail: format!(
                "Proven true via external SMT-LIB2 solver ({})",
                binary.display()
            ),
        })
    } else if pos_sat == "unsat" {
        Some(ProofOutcome {
            result: ProofResult::ProvenFalse,
            engine: ProofEngine::SmtLib2External,
            steps: 1,
            detail: format!(
                "Proven false via external SMT-LIB2 solver ({})",
                binary.display()
            ),
        })
    } else {
        None
    }
}

fn find_model_smtlib2(
    pred: &BvPred,
    assumptions: &[BvPred],
    vars: &BTreeMap<usize, u8>,
    binary: &PathBuf,
    timeout_ms: u64,
) -> Option<BTreeMap<usize, u64>> {
    if vars.is_empty() {
        return None;
    }
    let mut query = String::from("(set-logic QF_BV)\n");
    let mut var_list = String::new();
    for (&id, &w) in vars {
        query.push_str(&format!("(declare-const v_{id} (_ BitVec {w}))\n"));
        if !var_list.is_empty() {
            var_list.push(' ');
        }
        var_list.push_str(&format!("v_{id}"));
    }
    for a in assumptions {
        query.push_str(&format!("(assert {})\n", pred_to_smt2(a)));
    }
    query.push_str(&format!("(assert {})\n", pred_to_smt2(pred)));
    query.push_str(&format!("(check-sat)\n(get-value ({var_list}))\n"));

    let out = run_smtlib2_query(binary, &query, timeout_ms)?;
    let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some("sat") {
        return None;
    }
    let rest: String = lines.collect::<Vec<_>>().join(" ");
    let mut model = BTreeMap::new();
    for (&id, &w) in vars {
        let needle = format!("(v_{id} ");
        let Some(pos) = rest.find(&needle) else {
            continue;
        };
        let after = rest[pos + needle.len()..].trim_start();
        let val = if let Some(hex) = after.strip_prefix("#x") {
            let tok: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            u64::from_str_radix(&tok, 16).ok()?
        } else if let Some(bin_s) = after.strip_prefix("#b") {
            let tok: String = bin_s
                .chars()
                .take_while(|c| *c == '0' || *c == '1')
                .collect();
            u64::from_str_radix(&tok, 2).ok()?
        } else {
            let bv_s = after.strip_prefix("(_ bv")?;
            let tok: String = bv_s.chars().take_while(|c| c.is_ascii_digit()).collect();
            tok.parse::<u64>().ok()?
        };
        model.insert(id, val & bv_mask(w));
    }
    (!model.is_empty()).then_some(model)
}

// ============================================================================
// Recursive-Descent Bitvector Predicate Parser
// ============================================================================

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    width: u8,
    vars: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str, width: u8) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            width: width.clamp(1, 64),
            vars: Vec::new(),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn eat_str(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(s.as_bytes()) {
            // Avoid eating "<" when token is "<<" or "<="
            if (s == "<" || s == ">")
                && let Some(&next) = self.bytes.get(self.pos + 1)
                && (next == b'=' || next == s.as_bytes()[0])
            {
                return false;
            }
            if (s == "&" || s == "|")
                && let Some(&next) = self.bytes.get(self.pos + 1)
                && next == s.as_bytes()[0]
            {
                return false;
            }
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn var_id(&mut self, name: &str) -> usize {
        if let Some(pos) = self.vars.iter().position(|v| v == name) {
            pos
        } else {
            let id = self.vars.len();
            self.vars.push(name.to_owned());
            id
        }
    }

    fn parse_pred(&mut self) -> Result<BvPred, String> {
        self.parse_or_pred()
    }

    fn parse_or_pred(&mut self) -> Result<BvPred, String> {
        let mut lhs = self.parse_and_pred()?;
        while self.eat_str("||") {
            let rhs = self.parse_and_pred()?;
            lhs = BvPred::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and_pred(&mut self) -> Result<BvPred, String> {
        let mut lhs = self.parse_cmp_pred()?;
        while self.eat_str("&&") {
            let rhs = self.parse_cmp_pred()?;
            lhs = BvPred::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp_pred(&mut self) -> Result<BvPred, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"!(") {
            self.pos += 2;
            let inner = self.parse_pred()?;
            if !self.eat_str(")") {
                return Err("Expected ')' after negated predicate".into());
            }
            return Ok(BvPred::Not(Box::new(inner)));
        }
        if self.eat_str("(") {
            let saved = self.pos;
            if let Ok(p) = self.parse_pred()
                && self.eat_str(")")
            {
                // Ensure not followed by an arithmetic/comparison operator on this group
                let next_is_expr_op = matches!(
                    self.peek(),
                    Some(
                        b'+' | b'-'
                            | b'*'
                            | b'/'
                            | b'%'
                            | b'&'
                            | b'|'
                            | b'^'
                            | b'<'
                            | b'>'
                            | b'='
                            | b'!'
                    )
                ) && !self.bytes[self.pos..].starts_with(b"&&")
                    && !self.bytes[self.pos..].starts_with(b"||");
                if !next_is_expr_op {
                    return Ok(p);
                }
            }
            self.pos = saved - 1;
        }
        let lhs = self.parse_bitor()?;
        if self.eat_str("==") {
            Ok(BvPred::Eq(lhs, self.parse_bitor()?))
        } else if self.eat_str("!=") {
            Ok(BvPred::Ne(lhs, self.parse_bitor()?))
        } else if self.eat_str("<=") {
            Ok(BvPred::ULe(lhs, self.parse_bitor()?))
        } else if self.eat_str(">=") {
            Ok(BvPred::ULe(self.parse_bitor()?, lhs))
        } else if self.eat_str("<") {
            Ok(BvPred::ULt(lhs, self.parse_bitor()?))
        } else if self.eat_str(">") {
            Ok(BvPred::ULt(self.parse_bitor()?, lhs))
        } else {
            Err("Expected comparison operator (==, !=, <, <=, >, >=)".into())
        }
    }

    fn parse_bitor(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_bitxor()?;
        while self.eat_str("|") {
            lhs = BvExpr::Or(Box::new(lhs), Box::new(self.parse_bitxor()?));
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_bitand()?;
        while self.eat_str("^") {
            lhs = BvExpr::Xor(Box::new(lhs), Box::new(self.parse_bitand()?));
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_shift()?;
        while self.eat_str("&") {
            lhs = BvExpr::And(Box::new(lhs), Box::new(self.parse_shift()?));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat_str("<<") {
                lhs = BvExpr::Shl(Box::new(lhs), Box::new(self.parse_add()?));
            } else if self.eat_str(">>") {
                lhs = BvExpr::LShr(Box::new(lhs), Box::new(self.parse_add()?));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat_str("+") {
                lhs = BvExpr::Add(Box::new(lhs), Box::new(self.parse_mul()?));
            } else if self.eat_str("-") {
                lhs = BvExpr::Sub(Box::new(lhs), Box::new(self.parse_mul()?));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<BvExpr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat_str("*") {
                lhs = BvExpr::Mul(Box::new(lhs), Box::new(self.parse_unary()?));
            } else if self.eat_str("%") {
                lhs = BvExpr::URem(Box::new(lhs), Box::new(self.parse_unary()?));
            } else if self.eat_str("/") {
                lhs = BvExpr::UDiv(Box::new(lhs), Box::new(self.parse_unary()?));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<BvExpr, String> {
        if self.eat_str("~") {
            Ok(BvExpr::Not(Box::new(self.parse_unary()?)))
        } else if self.eat_str("-") {
            Ok(BvExpr::Neg(Box::new(self.parse_unary()?)))
        } else if self.eat_str("(") {
            let inner = self.parse_bitor()?;
            if !self.eat_str(")") {
                return Err("Expected ')'".into());
            }
            Ok(inner)
        } else {
            self.parse_atom()
        }
    }

    fn parse_atom(&mut self) -> Result<BvExpr, String> {
        self.skip_ws();
        let start = self.pos;
        let Some(&ch) = self.bytes.get(self.pos) else {
            return Err("Unexpected end of expression".into());
        };
        if ch.is_ascii_digit() {
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "Invalid UTF-8 number")?;
            let clean = raw.replace('_', "");
            let val = if let Some(hex) = clean
                .strip_prefix("0x")
                .or_else(|| clean.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                clean.parse::<u64>()
            }
            .map_err(|e| format!("Invalid integer '{raw}': {e}"))?;
            Ok(BvExpr::c(val, self.width))
        } else if ch.is_ascii_alphabetic() || ch == b'_' {
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let name = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "Invalid UTF-8 identifier")?;
            if name == "true" || name == "false" {
                return Err(format!(
                    "Boolean literal '{name}' used where bitvector expected"
                ));
            }
            let id = self.var_id(name);
            Ok(BvExpr::v(id, self.width))
        } else {
            Err(format!(
                "Unexpected token at byte {}: '{}'",
                self.pos, ch as char
            ))
        }
    }
}

/// Parse a bitvector predicate expression (e.g. `"7 * y * y - 1 != x * x"`) at bit width `width`.
pub fn parse_bv_predicate(input: &str, width: u8) -> Result<(BvPred, Vec<String>), String> {
    let mut parser = Parser::new(input, width);
    let pred = parser.parse_pred()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "Trailing input at offset {}: '{}'",
            parser.pos,
            &input[parser.pos..]
        ));
    }
    Ok((pred, parser.vars))
}

/// Parse a target predicate together with assumption predicates sharing the same variable table.
pub fn parse_bv_predicates_shared(
    input: &str,
    assumptions: &[String],
    width: u8,
) -> Result<(BvPred, Vec<BvPred>, Vec<String>), String> {
    let mut parser = Parser::new(input, width);
    let pred = parser.parse_pred()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "Trailing input at offset {}: '{}'",
            parser.pos,
            &input[parser.pos..]
        ));
    }
    let mut parsed_assumptions = Vec::with_capacity(assumptions.len());
    for (idx, a) in assumptions.iter().enumerate() {
        parser.bytes = a.as_bytes();
        parser.pos = 0;
        let ap = parser
            .parse_pred()
            .map_err(|e| format!("Assumption #{idx}: {e}"))?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!(
                "Trailing input in assumption #{idx} at offset {}: '{}'",
                parser.pos,
                &a[parser.pos..]
            ));
        }
        parsed_assumptions.push(ap);
    }
    Ok((pred, parsed_assumptions, parser.vars))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_ollvm_opaque_predicates_in_pure_rust() {
        let cfg = SolverConfig::default();

        // 7*y^2 - 1 != x^2 (mod 2^w) -> ProvenTrue via ModularRing at 32-bit and 64-bit
        for w in [32, 64] {
            let (pred, _) = parse_bv_predicate("7 * y * y - 1 != x * x", w).unwrap();
            let res = prove_predicate(&pred, &[], &cfg);
            assert_eq!(res.result, ProofResult::ProvenTrue, "{res:?}");
            assert_eq!(res.engine, ProofEngine::ModularRing);

            let (neg_pred, _) = parse_bv_predicate("7 * y * y - 1 == x * x", w).unwrap();
            let neg_res = prove_predicate(&neg_pred, &[], &cfg);
            assert_eq!(neg_res.result, ProofResult::ProvenFalse, "{neg_res:?}");
        }

        // (x * (x - 1)) % 2 == 0 -> ProvenTrue via KnownBitsInterval
        let (even_pred, _) = parse_bv_predicate("(x * (x - 1)) % 2 == 0", 64).unwrap();
        let even_res = prove_predicate(&even_pred, &[], &cfg);
        assert_eq!(even_res.result, ProofResult::ProvenTrue, "{even_res:?}");

        // (x | 1) != 0 -> ProvenTrue
        let (or1, _) = parse_bv_predicate("(x | 1) != 0", 32).unwrap();
        assert_eq!(
            prove_predicate(&or1, &[], &cfg).result,
            ProofResult::ProvenTrue
        );

        // Non-opaque genuine branch -> Unknown via CounterexampleFuzz
        let (non_opaque, _) = parse_bv_predicate("(x & 1) == 0", 32).unwrap();
        let non_res = prove_predicate(&non_opaque, &[], &cfg);
        assert_eq!(non_res.result, ProofResult::Unknown);
        assert_eq!(non_res.engine, ProofEngine::CounterexampleFuzz);
    }

    #[test]
    fn bitblast_cdcl_proves_bitwise_and_narrow_identities() {
        let cfg = SolverConfig::default();
        // 64-bit bitwise identity sliced to 1 bit by pure-Rust CDCL SAT
        let (pred, _) = parse_bv_predicate("((x & y) | (x ^ y)) == (x | y)", 64).unwrap();
        let res = prove_predicate(&pred, &[], &cfg);
        assert_eq!(res.result, ProofResult::ProvenTrue, "{res:?}");
        assert_eq!(res.engine, ProofEngine::BitBlastCdcl);

        // 8-bit arithmetic identity proved by Tseitin bitblasting
        let (mba_eq, _) = parse_bv_predicate("((x ^ y) + 2 * (x & y)) == (x + y)", 8).unwrap();
        let mba_res = prove_predicate(&mba_eq, &[], &cfg);
        assert_eq!(mba_res.result, ProofResult::ProvenTrue, "{mba_res:?}");
        assert_eq!(mba_res.engine, ProofEngine::BitBlastCdcl);
    }

    #[test]
    fn preserves_unknown_when_budget_exhausted_or_unprovable() {
        let tiny_cfg = SolverConfig {
            max_steps: 1,
            max_bitblast_vars: 0,
            max_bitblast_width: 1,
            smtlib2_binary: None,
            smtlib2_timeout_ms: 100,
        };
        // Non-trivial 16-bit equality that needs bitblast or Z3 -> must safely return Unknown
        let (pred, _) = parse_bv_predicate("((x + 3) ^ 0x1234) == ((x ^ 0x1234) + 3)", 16).unwrap();
        let res = prove_predicate(&pred, &[], &tiny_cfg);
        assert_eq!(res.result, ProofResult::Unknown);
    }

    #[test]
    fn find_model_synthesizes_inputs_for_equality_and_xor_constraints() {
        let cfg = SolverConfig::default();
        let (p_eq, _) = parse_bv_predicate("x == y && x > 10", 64).unwrap();
        let m_eq = find_model(&p_eq, &[], &cfg).expect("equality model");
        assert!(eval_pred(&p_eq, &m_eq));

        let (p_xor, _) = parse_bv_predicate("(x ^ 0xCAFEBABE) == 0x12345678", 32).unwrap();
        let m_xor = find_model(&p_xor, &[], &cfg).expect("xor model");
        assert_eq!(m_xor[&0], 0xCAFE_BABE ^ 0x1234_5678);

        let (p_unsat, _) = parse_bv_predicate("x < y && y < x", 64).unwrap();
        assert!(find_model(&p_unsat, &[], &cfg).is_none());
    }

    #[test]
    fn cdcl_2wl_vsids_luby_lbd_proves_32bit_opaque_predicates() {
        let cfg = SolverConfig::default();
        assert_eq!(cfg.max_bitblast_width, 64);
        assert_eq!(cfg.max_bitblast_vars, 12);

        // 32-bit mixed bitwise-arithmetic identity -> proves via BitBlastCdcl (UNSAT)
        let (p1, _) = parse_bv_predicate("((x + 0x1357) ^ 0) == (x + 0x1357)", 32).unwrap();
        assert_eq!(
            prove_predicate(&p1, &[], &cfg).result,
            ProofResult::ProvenTrue
        );

        // 32-bit MBA identity with additive+bitwise coupling -> BitBlastCdcl
        let (p2, _) =
            parse_bv_predicate("(((x ^ y) + 2 * (x & y)) - ((x | y) + (x & y))) == 0", 32).unwrap();
        let o2 = prove_predicate(&p2, &[], &cfg);
        assert_eq!(o2.result, ProofResult::ProvenTrue, "{o2:?}");
        assert_eq!(o2.engine, ProofEngine::BitBlastCdcl);

        // 32-bit multi-variable Tseitin SAT identity with carry chain & carry-save property
        let (p3, _) = parse_bv_predicate(
            "((a ^ b ^ c) + 2 * ((a & b) | (a & c) | (b & c))) == (a + b + c)",
            32,
        )
        .unwrap();
        let o3 = prove_predicate(&p3, &[], &cfg);
        assert_eq!(o3.result, ProofResult::ProvenTrue, "{o3:?}");
        assert_eq!(o3.engine, ProofEngine::BitBlastCdcl);

        // Direct CDCL unit test exercising 2WL, phase saving, Luby, and LBD clause GC
        let clauses = vec![
            vec![1, 2, 3],
            vec![-1, 2],
            vec![-2, 3],
            vec![-3, -4],
            vec![4, 1],
            vec![-1, 4],
        ];
        let mut solver = DpllSolver::new(4, clauses, vec![1, 2, 3, 4], 5_000);
        assert_eq!(solver.solve(), SatStatus::Unsat);
        assert_eq!(luby(1), 1);
        assert_eq!(luby(3), 2);
        assert_eq!(luby(7), 4);
    }

    #[test]
    fn bitblaster_supports_64bit_ashr_var_shifts_and_bounded_udiv_urem() {
        let cfg = SolverConfig::default();
        // 64-bit arithmetic right shift + addition MBA identity
        let x64 = BvExpr::Var { id: 0, width: 64 };
        let y64 = BvExpr::Var { id: 1, width: 64 };
        let sh64 = BvExpr::AShr(
            Box::new(x64),
            Box::new(BvExpr::Const {
                value: 3,
                width: 64,
            }),
        );
        let pred64 = BvPred::Eq(
            BvExpr::Add(Box::new(sh64.clone()), Box::new(y64.clone())),
            BvExpr::Add(
                Box::new(BvExpr::Xor(Box::new(sh64.clone()), Box::new(y64.clone()))),
                Box::new(BvExpr::Shl(
                    Box::new(BvExpr::And(Box::new(sh64), Box::new(y64))),
                    Box::new(BvExpr::Const {
                        value: 1,
                        width: 64,
                    }),
                )),
            ),
        );
        assert_eq!(
            prove_predicate(&pred64, &[], &cfg).result,
            ProofResult::ProvenTrue
        );

        // Variable barrel shift identity: (x << k) == (x << (k & 7)) when k < 8
        let x8 = BvExpr::Var { id: 0, width: 8 };
        let k8 = BvExpr::Var { id: 1, width: 8 };
        let k_lt_8 = BvPred::ULt(k8.clone(), BvExpr::Const { value: 8, width: 8 });
        let shift_eq = BvPred::Eq(
            BvExpr::Shl(Box::new(x8.clone()), Box::new(k8.clone())),
            BvExpr::Shl(
                Box::new(x8),
                Box::new(BvExpr::And(
                    Box::new(k8),
                    Box::new(BvExpr::Const { value: 7, width: 8 }),
                )),
            ),
        );
        assert_eq!(
            prove_predicate(&shift_eq, &[k_lt_8], &cfg).result,
            ProofResult::ProvenTrue
        );

        // Bounded UDiv/URem invariants:
        // 1) 4-bit symbolic b != 0 => (a / b) * b + (a % b) == a
        let a4 = BvExpr::Var { id: 0, width: 4 };
        let b4 = BvExpr::Var { id: 1, width: 4 };
        let b4_nz = BvPred::Ne(b4.clone(), BvExpr::Const { value: 0, width: 4 });
        let div_rem_4 = BvPred::Eq(
            BvExpr::Add(
                Box::new(BvExpr::Mul(
                    Box::new(BvExpr::UDiv(Box::new(a4.clone()), Box::new(b4.clone()))),
                    Box::new(b4.clone()),
                )),
                Box::new(BvExpr::URem(Box::new(a4.clone()), Box::new(b4))),
            ),
            a4,
        );
        assert_eq!(
            prove_predicate(&div_rem_4, &[b4_nz], &cfg).result,
            ProofResult::ProvenTrue
        );

        // 2) 8-bit symbolic b != 0 => (a % b) < b and (a / 7) * 7 + (a % 7) == a
        let a8 = BvExpr::Var { id: 0, width: 8 };
        let b8 = BvExpr::Var { id: 1, width: 8 };
        let b8_nz = BvPred::Ne(b8.clone(), BvExpr::Const { value: 0, width: 8 });
        let rem_lt = BvPred::ULt(BvExpr::URem(Box::new(a8.clone()), Box::new(b8.clone())), b8);
        assert_eq!(
            prove_predicate(&rem_lt, &[b8_nz], &cfg).result,
            ProofResult::ProvenTrue
        );
        let c7 = BvExpr::Const { value: 7, width: 8 };
        let div_rem_8 = BvPred::Eq(
            BvExpr::Add(
                Box::new(BvExpr::Mul(
                    Box::new(BvExpr::UDiv(Box::new(a8.clone()), Box::new(c7.clone()))),
                    Box::new(c7.clone()),
                )),
                Box::new(BvExpr::URem(Box::new(a8.clone()), Box::new(c7))),
            ),
            a8,
        );
        assert_eq!(
            prove_predicate(&div_rem_8, &[], &cfg).result,
            ProofResult::ProvenTrue
        );
    }
}
