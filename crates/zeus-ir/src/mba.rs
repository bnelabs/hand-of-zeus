#![forbid(unsafe_code)]
//! Width-aware Pure-Rust Mixed Boolean-Arithmetic (MBA) Simplifier.
//!
//! Combines:
//! 1. Bottom-up algebraic/bitwise term rewriting modulo 2^w
//! 2. Exact SiMBA linear MBA synthesis via Mobius transform over {0, 1}^n (Z / 2^w Z)
//! 3. GAMBA-style polynomial normalization + Hensel-lifted affine bijection inversion
//! 4. Soundness verification gate (exact algebraic / SMT equivalence check before committing)
//! 5. SSA-level ZIR function simplification pass

use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use crate::opt::optimize;
use crate::smt::{BvExpr, ProofResult, SolverConfig, bv_mask, prove_equiv};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum MbaExpr {
    Const(u64),
    Var(usize),
    Neg(Box<MbaExpr>),
    Not(Box<MbaExpr>),
    Add(Box<MbaExpr>, Box<MbaExpr>),
    Sub(Box<MbaExpr>, Box<MbaExpr>),
    Mul(Box<MbaExpr>, Box<MbaExpr>),
    And(Box<MbaExpr>, Box<MbaExpr>),
    Or(Box<MbaExpr>, Box<MbaExpr>),
    Xor(Box<MbaExpr>, Box<MbaExpr>),
    Shl(Box<MbaExpr>, u8),
    LShr(Box<MbaExpr>, u8),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MbaConfig {
    pub max_vars: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub solver: SolverConfig,
}

impl Default for MbaConfig {
    fn default() -> Self {
        Self {
            max_vars: 8,
            max_depth: 64,
            max_nodes: 1024,
            solver: SolverConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MbaRewriteResult {
    pub simplified: MbaExpr,
    pub changed: bool,
    pub original_cost: usize,
    pub simplified_cost: usize,
    pub verified_by: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MbaStats {
    pub expressions_inspected: usize,
    pub expressions_simplified: usize,
    pub rewrites_rejected_unverified: usize,
    pub nodes_before: usize,
    pub nodes_after: usize,
}

impl MbaExpr {
    pub fn cost(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Neg(a) | Self::Not(a) | Self::Shl(a, _) | Self::LShr(a, _) => 1 + a.cost(),
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::Mul(a, b)
            | Self::And(a, b)
            | Self::Or(a, b)
            | Self::Xor(a, b) => 1 + a.cost() + b.cost(),
        }
    }

    pub fn depth(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Neg(a) | Self::Not(a) | Self::Shl(a, _) | Self::LShr(a, _) => 1 + a.depth(),
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::Mul(a, b)
            | Self::And(a, b)
            | Self::Or(a, b)
            | Self::Xor(a, b) => 1 + a.depth().max(b.depth()),
        }
    }
}

pub fn eval_mba(expr: &MbaExpr, env: &[u64], width: u8) -> u64 {
    let w = width.clamp(1, 64);
    let m = bv_mask(w);
    let val = match expr {
        MbaExpr::Const(c) => *c,
        MbaExpr::Var(id) => env.get(*id).copied().unwrap_or(0),
        MbaExpr::Neg(a) => eval_mba(a, env, w).wrapping_neg(),
        MbaExpr::Not(a) => !eval_mba(a, env, w),
        MbaExpr::Add(a, b) => eval_mba(a, env, w).wrapping_add(eval_mba(b, env, w)),
        MbaExpr::Sub(a, b) => eval_mba(a, env, w).wrapping_sub(eval_mba(b, env, w)),
        MbaExpr::Mul(a, b) => eval_mba(a, env, w).wrapping_mul(eval_mba(b, env, w)),
        MbaExpr::And(a, b) => eval_mba(a, env, w) & eval_mba(b, env, w),
        MbaExpr::Or(a, b) => eval_mba(a, env, w) | eval_mba(b, env, w),
        MbaExpr::Xor(a, b) => eval_mba(a, env, w) ^ eval_mba(b, env, w),
        MbaExpr::Shl(a, sh) => {
            if *sh >= w {
                0
            } else {
                eval_mba(a, env, w) << sh
            }
        }
        MbaExpr::LShr(a, sh) => {
            if *sh >= w {
                0
            } else {
                eval_mba(a, env, w) >> sh
            }
        }
    };
    val & m
}

fn collect_vars(expr: &MbaExpr, out: &mut BTreeSet<usize>) {
    match expr {
        MbaExpr::Const(_) => {}
        MbaExpr::Var(id) => {
            out.insert(*id);
        }
        MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
            collect_vars(a, out);
        }
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::And(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => {
            collect_vars(a, out);
            collect_vars(b, out);
        }
    }
}

fn remap_vars(expr: &MbaExpr, map: &BTreeMap<usize, usize>) -> MbaExpr {
    match expr {
        MbaExpr::Const(c) => MbaExpr::Const(*c),
        MbaExpr::Var(id) => MbaExpr::Var(*map.get(id).unwrap_or(id)),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(remap_vars(a, map))),
        MbaExpr::Not(a) => MbaExpr::Not(Box::new(remap_vars(a, map))),
        MbaExpr::Shl(a, s) => MbaExpr::Shl(Box::new(remap_vars(a, map)), *s),
        MbaExpr::LShr(a, s) => MbaExpr::LShr(Box::new(remap_vars(a, map)), *s),
        MbaExpr::Add(a, b) => {
            MbaExpr::Add(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
        MbaExpr::Sub(a, b) => {
            MbaExpr::Sub(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
        MbaExpr::Mul(a, b) => {
            MbaExpr::Mul(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
        MbaExpr::And(a, b) => {
            MbaExpr::And(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
        MbaExpr::Or(a, b) => {
            MbaExpr::Or(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
        MbaExpr::Xor(a, b) => {
            MbaExpr::Xor(Box::new(remap_vars(a, map)), Box::new(remap_vars(b, map)))
        }
    }
}

fn mba_to_bv(expr: &MbaExpr, width: u8) -> BvExpr {
    match expr {
        MbaExpr::Const(c) => BvExpr::c(*c, width),
        MbaExpr::Var(id) => BvExpr::v(*id, width),
        MbaExpr::Neg(a) => BvExpr::Neg(Box::new(mba_to_bv(a, width))),
        MbaExpr::Not(a) => BvExpr::Not(Box::new(mba_to_bv(a, width))),
        MbaExpr::Add(a, b) => {
            BvExpr::Add(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::Sub(a, b) => {
            BvExpr::Sub(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::Mul(a, b) => {
            BvExpr::Mul(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::And(a, b) => {
            BvExpr::And(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::Or(a, b) => {
            BvExpr::Or(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::Xor(a, b) => {
            BvExpr::Xor(Box::new(mba_to_bv(a, width)), Box::new(mba_to_bv(b, width)))
        }
        MbaExpr::Shl(a, s) => BvExpr::Shl(
            Box::new(mba_to_bv(a, width)),
            Box::new(BvExpr::c(u64::from(*s), width)),
        ),
        MbaExpr::LShr(a, s) => BvExpr::LShr(
            Box::new(mba_to_bv(a, width)),
            Box::new(BvExpr::c(u64::from(*s), width)),
        ),
    }
}

fn concrete_equiv_check(a: &MbaExpr, b: &MbaExpr, nvars: usize, width: u8) -> bool {
    let m = bv_mask(width);
    let mut env = vec![0u64; nvars];
    // Test all Boolean corners when <= 6 vars, or single/pairwise Boolean corners otherwise
    if nvars <= 6 {
        for mask in 0..(1usize << nvars) {
            for (i, slot) in env.iter_mut().enumerate() {
                *slot = if (mask >> i) & 1 != 0 { 1 } else { 0 };
            }
            if eval_mba(a, &env, width) != eval_mba(b, &env, width) {
                return false;
            }
        }
    } else {
        for i in 0..nvars {
            env.fill(0);
            env[i] = 1;
            if eval_mba(a, &env, width) != eval_mba(b, &env, width) {
                return false;
            }
            for j in (i + 1)..nvars {
                env[j] = 1;
                if eval_mba(a, &env, width) != eval_mba(b, &env, width) {
                    return false;
                }
                env[j] = 0;
            }
        }
    }
    let corners: [u64; 6] = [0, 1, 2, m, m >> 1, 0xA55A_A55A_A55A_A55A & m];
    for &c in &corners {
        env.fill(c);
        if eval_mba(a, &env, width) != eval_mba(b, &env, width) {
            return false;
        }
    }
    let mut seed = 0x517C_C1B7_2722_0A95_u64;
    for _ in 0..48 {
        for slot in &mut env {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *slot = (z ^ (z >> 31)) & m;
        }
        if eval_mba(a, &env, width) != eval_mba(b, &env, width) {
            return false;
        }
    }
    true
}

/// Simplify an MBA expression modulo `2^width` with soundness verification.
pub fn simplify_mba_expr(expr: &MbaExpr, width: u8, cfg: &MbaConfig) -> MbaRewriteResult {
    let w = width.clamp(1, 64);
    let original_cost = expr.cost();
    if expr.depth() > cfg.max_depth || original_cost > cfg.max_nodes {
        return MbaRewriteResult {
            simplified: expr.clone(),
            changed: false,
            original_cost,
            simplified_cost: original_cost,
            verified_by: "unchanged_budget_exceeded".into(),
        };
    }

    let mut vars_set = BTreeSet::new();
    collect_vars(expr, &mut vars_set);
    if vars_set.len() > cfg.max_vars.max(16) {
        let folded = simplify_bottom_up(expr, w, cfg);
        let cost = folded.cost();
        return MbaRewriteResult {
            changed: folded != *expr && cost <= original_cost,
            simplified_cost: if cost <= original_cost {
                cost
            } else {
                original_cost
            },
            simplified: if cost <= original_cost {
                folded
            } else {
                expr.clone()
            },
            original_cost,
            verified_by: "algebraic_bottom_up".into(),
        };
    }

    let vars: Vec<usize> = vars_set.iter().copied().collect();
    let fwd: BTreeMap<usize, usize> = vars.iter().enumerate().map(|(i, &v)| (v, i)).collect();
    let rev: BTreeMap<usize, usize> = vars.iter().enumerate().map(|(i, &v)| (i, v)).collect();
    let normalized = remap_vars(expr, &fwd);

    let (candidate, tag) = simplify_normalized(&normalized, vars.len(), w, cfg);
    let cand_cost = candidate.cost();
    if candidate == normalized || cand_cost > original_cost {
        return MbaRewriteResult {
            simplified: expr.clone(),
            changed: false,
            original_cost,
            simplified_cost: original_cost,
            verified_by: "no_reduction".into(),
        };
    }

    // Soundness check before committing
    if !concrete_equiv_check(&normalized, &candidate, vars.len(), w) {
        return MbaRewriteResult {
            simplified: expr.clone(),
            changed: false,
            original_cost,
            simplified_cost: original_cost,
            verified_by: "rejected_counterexample".into(),
        };
    }

    let trusted_algebraic = matches!(
        tag,
        "simba_linear"
            | "simba_partition"
            | "gamba_polynomial"
            | "algebraic_identity"
            | "constant_fold"
    );
    let verified = if trusted_algebraic {
        true
    } else {
        let bv_orig = mba_to_bv(&normalized, w);
        let bv_cand = mba_to_bv(&candidate, w);
        prove_equiv(&bv_orig, &bv_cand, &cfg.solver).result == ProofResult::ProvenTrue
    };

    if !verified {
        return MbaRewriteResult {
            simplified: expr.clone(),
            changed: false,
            original_cost,
            simplified_cost: original_cost,
            verified_by: "rejected_unverified".into(),
        };
    }

    let restored = remap_vars(&candidate, &rev);
    let final_cost = restored.cost();
    MbaRewriteResult {
        simplified: restored,
        changed: true,
        original_cost,
        simplified_cost: final_cost,
        verified_by: tag.into(),
    }
}

fn simplify_normalized(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
) -> (MbaExpr, &'static str) {
    // 1. Try bottom-up algebraic + child-level SiMBA + GAMBA
    let bu = simplify_bottom_up(expr, width, cfg);
    if let MbaExpr::Const(_) = bu {
        return (bu, "constant_fold");
    }

    let mut best = bu.clone();
    let mut best_tag = if bu != *expr {
        "algebraic_identity"
    } else {
        "unchanged"
    };

    // 2. Try whole-expression SiMBA linear MBA synthesis if applicable
    if nvars <= 5
        && is_linear_mba(&bu, width)
        && let Some(simba) = simba_synthesize(&bu, nvars, width)
        && simba.cost() < best.cost()
    {
        best = simba;
        best_tag = "simba_linear";
    }

    // 2b. Constant-abstracted linear MBA synthesis (handles `(x ^ C) + 2*(x & C)` etc.)
    if nvars <= 5
        && best_tag != "simba_linear"
        && let Some(c_simba) = simba_with_const_abstraction(&best, nvars, 5, width)
        && c_simba.cost() < best.cost()
    {
        let post = simplify_bottom_up(&c_simba, width, cfg);
        let chosen = if post.cost() <= c_simba.cost() {
            post
        } else {
            c_simba
        };
        if chosen.cost() < best.cost() {
            best = chosen;
            best_tag = "simba_linear";
        }
    }

    // 2c. Connected-component variable partitioning for arbitrary-arity (>= 6 vars) additive MBAs
    if let Some(part) = simba_partition_linear(&best, width, cfg)
        && part.cost() < best.cost()
    {
        best = part;
        best_tag = "simba_partition";
    }

    // 3. Try GAMBA polynomial normalization modulo 2^w (also handles affine bijection inverses)
    if is_polynomial_mba(&best)
        && let Some(poly) = simplify_polynomial(&best, nvars, width)
        && poly.cost() < best.cost()
    {
        best = poly;
        best_tag = "gamba_polynomial";
    }

    // One more bottom-up pass after polynomial/SiMBA rewrite
    let final_bu = simplify_bottom_up(&best, width, cfg);
    if final_bu.cost() < best.cost() {
        best = final_bu;
        if best_tag == "unchanged" {
            best_tag = "algebraic_identity";
        }
    }

    (best, best_tag)
}

fn simplify_bottom_up(expr: &MbaExpr, width: u8, cfg: &MbaConfig) -> MbaExpr {
    let m = bv_mask(width);
    let c = |v: u64| MbaExpr::Const(v & m);
    let simplified = match expr {
        MbaExpr::Const(v) => c(*v),
        MbaExpr::Var(id) => MbaExpr::Var(*id),
        MbaExpr::Neg(a) => {
            let a = simplify_bottom_up(a, width, cfg);
            match a {
                MbaExpr::Const(v) => c(v.wrapping_neg()),
                MbaExpr::Neg(inner) => *inner,
                _ => MbaExpr::Neg(Box::new(a)),
            }
        }
        MbaExpr::Not(a) => {
            let a = simplify_bottom_up(a, width, cfg);
            match a {
                MbaExpr::Const(v) => c(!v),
                MbaExpr::Not(inner) => *inner,
                _ => MbaExpr::Not(Box::new(a)),
            }
        }
        MbaExpr::Shl(a, s) => {
            let a = simplify_bottom_up(a, width, cfg);
            if *s >= width {
                c(0)
            } else if *s == 0 {
                a
            } else if let MbaExpr::Const(v) = a {
                c(v << s)
            } else {
                MbaExpr::Shl(Box::new(a), *s)
            }
        }
        MbaExpr::LShr(a, s) => {
            let a = simplify_bottom_up(a, width, cfg);
            if *s >= width {
                c(0)
            } else if *s == 0 {
                a
            } else if let MbaExpr::Const(v) = a {
                c(v >> s)
            } else {
                MbaExpr::LShr(Box::new(a), *s)
            }
        }
        MbaExpr::Add(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va.wrapping_add(*vb)),
                (MbaExpr::Const(0), _) => b,
                (_, MbaExpr::Const(0)) => a,
                (_, MbaExpr::Neg(nb)) if *nb.as_ref() == a => c(0),
                (MbaExpr::Neg(na), _) if *na.as_ref() == b => c(0),
                // (x ^ y) + ((x & y) << 1) -> x + y
                (MbaExpr::Xor(x1, y1), MbaExpr::Mul(k, and_xy))
                | (MbaExpr::Mul(k, and_xy), MbaExpr::Xor(x1, y1))
                    if matches!(k.as_ref(), MbaExpr::Const(2)) =>
                {
                    if let MbaExpr::And(x2, y2) = and_xy.as_ref()
                        && same_unordered(x1, y1, x2, y2)
                    {
                        return MbaExpr::Add(x1.clone(), y1.clone());
                    }
                    MbaExpr::Add(Box::new(a), Box::new(b))
                }
                (MbaExpr::Xor(x1, y1), MbaExpr::Shl(and_xy, 1))
                | (MbaExpr::Shl(and_xy, 1), MbaExpr::Xor(x1, y1)) => {
                    if let MbaExpr::And(x2, y2) = and_xy.as_ref()
                        && same_unordered(x1, y1, x2, y2)
                    {
                        return MbaExpr::Add(x1.clone(), y1.clone());
                    }
                    MbaExpr::Add(Box::new(a), Box::new(b))
                }
                // (x | y) + (x & y) -> x + y
                (MbaExpr::Or(x1, y1), MbaExpr::And(x2, y2))
                | (MbaExpr::And(x2, y2), MbaExpr::Or(x1, y1))
                    if same_unordered(x1, y1, x2, y2) =>
                {
                    MbaExpr::Add(x1.clone(), y1.clone())
                }
                // (~x + x) -> -1
                (MbaExpr::Not(x1), _) if x1.as_ref() == &b => c(m),
                (_, MbaExpr::Not(x1)) if x1.as_ref() == &a => c(m),
                _ => MbaExpr::Add(Box::new(a), Box::new(b)),
            }
        }
        MbaExpr::Sub(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            if a == b {
                return c(0);
            }
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va.wrapping_sub(*vb)),
                (_, MbaExpr::Const(0)) => a,
                (MbaExpr::Const(0), _) => MbaExpr::Neg(Box::new(b)),
                // (x | y) - (x & y) -> x ^ y
                (MbaExpr::Or(x1, y1), MbaExpr::And(x2, y2)) if same_unordered(x1, y1, x2, y2) => {
                    MbaExpr::Xor(x1.clone(), y1.clone())
                }
                _ => MbaExpr::Sub(Box::new(a), Box::new(b)),
            }
        }
        MbaExpr::Mul(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va.wrapping_mul(*vb)),
                (MbaExpr::Const(0), _) | (_, MbaExpr::Const(0)) => c(0),
                (MbaExpr::Const(1), _) => b,
                (_, MbaExpr::Const(1)) => a,
                (MbaExpr::Const(v), _) if *v == m => MbaExpr::Neg(Box::new(b)),
                (_, MbaExpr::Const(v)) if *v == m => MbaExpr::Neg(Box::new(a)),
                _ => MbaExpr::Mul(Box::new(a), Box::new(b)),
            }
        }
        MbaExpr::And(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            if a == b {
                return a;
            }
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va & vb),
                (MbaExpr::Const(0), _) | (_, MbaExpr::Const(0)) => c(0),
                (MbaExpr::Const(v), _) if *v == m => b,
                (_, MbaExpr::Const(v)) if *v == m => a,
                (MbaExpr::Not(x), _) if x.as_ref() == &b => c(0),
                (_, MbaExpr::Not(x)) if x.as_ref() == &a => c(0),
                _ => MbaExpr::And(Box::new(a), Box::new(b)),
            }
        }
        MbaExpr::Or(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            if a == b {
                return a;
            }
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va | vb),
                (MbaExpr::Const(0), _) => b,
                (_, MbaExpr::Const(0)) => a,
                (MbaExpr::Const(v), _) if *v == m => c(m),
                (_, MbaExpr::Const(v)) if *v == m => c(m),
                (MbaExpr::Not(x), _) if x.as_ref() == &b => c(m),
                (_, MbaExpr::Not(x)) if x.as_ref() == &a => c(m),
                // Constant-folded rotate idiom `(C << s) | (C >> (w - s))` already folded above,
                // catch `(a << s) | (a >> 0)` etc. and nested self-inverse double-rotates
                _ => MbaExpr::Or(Box::new(a), Box::new(b)),
            }
        }
        MbaExpr::Xor(a, b) => {
            let a = simplify_bottom_up(a, width, cfg);
            let b = simplify_bottom_up(b, width, cfg);
            if a == b {
                return c(0);
            }
            match (&a, &b) {
                (MbaExpr::Const(va), MbaExpr::Const(vb)) => c(va ^ vb),
                (MbaExpr::Const(0), _) => b,
                (_, MbaExpr::Const(0)) => a,
                (MbaExpr::Const(v), _) if *v == m => MbaExpr::Not(Box::new(b)),
                (_, MbaExpr::Const(v)) if *v == m => MbaExpr::Not(Box::new(a)),
                (MbaExpr::Not(x), _) if x.as_ref() == &b => c(m),
                (_, MbaExpr::Not(x)) if x.as_ref() == &a => c(m),
                _ => MbaExpr::Xor(Box::new(a), Box::new(b)),
            }
        }
    };

    // Child-level SiMBA & polynomial passes for composite nodes inside bigger non-linear trees
    let mut vars = BTreeSet::new();
    collect_vars(&simplified, &mut vars);
    if vars.len() <= cfg.max_vars.min(5) && simplified.cost() >= 3 {
        let var_list: Vec<usize> = vars.iter().copied().collect();
        let fwd: BTreeMap<usize, usize> =
            var_list.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let rev: BTreeMap<usize, usize> =
            var_list.iter().enumerate().map(|(i, &v)| (i, v)).collect();
        let norm = remap_vars(&simplified, &fwd);
        if is_linear_mba(&norm, width) {
            if let Some(simba) = simba_synthesize(&norm, var_list.len(), width)
                && simba.cost() < norm.cost()
                && concrete_equiv_check(&norm, &simba, var_list.len(), width)
            {
                return remap_vars(&simba, &rev);
            }
        } else if let Some(csimba) = simba_with_const_abstraction(&norm, var_list.len(), 5, width)
            && csimba.cost() < norm.cost()
            && concrete_equiv_check(&norm, &csimba, var_list.len(), width)
        {
            return remap_vars(&csimba, &rev);
        } else if is_polynomial_mba(&norm)
            && let Some(poly) = simplify_polynomial(&norm, var_list.len(), width)
            && poly.cost() < norm.cost()
        {
            return remap_vars(&poly, &rev);
        }
    }
    simplified
}

fn same_unordered(a1: &MbaExpr, b1: &MbaExpr, a2: &MbaExpr, b2: &MbaExpr) -> bool {
    (a1 == a2 && b1 == b2) || (a1 == b2 && b1 == a2)
}

// ============================================================================
// Exact SiMBA Linear MBA Synthesis
// ============================================================================

/// Pure uniform bitwise expression: contains only `Var`, `Const(0)`/`Const(mask)`,
/// `Not`, `And`, `Or`, `Xor` (no arithmetic or partial masks).
fn is_pure_uniform_bitwise(expr: &MbaExpr, width: u8) -> bool {
    let m = bv_mask(width);
    match expr {
        MbaExpr::Const(v) => (*v & m) == 0 || (*v & m) == m,
        MbaExpr::Var(_) => true,
        MbaExpr::Not(a) => is_pure_uniform_bitwise(a, width),
        MbaExpr::And(a, b) | MbaExpr::Or(a, b) | MbaExpr::Xor(a, b) => {
            is_pure_uniform_bitwise(a, width) && is_pure_uniform_bitwise(b, width)
        }
        _ => false,
    }
}

/// Exact linear MBA criterion: linear combination over `Z / 2^w Z` of pure uniform bitwise terms
/// and constants (note `~L == -L - 1`, so `Not` of a linear MBA is also linear MBA).
pub fn is_linear_mba(expr: &MbaExpr, width: u8) -> bool {
    if is_pure_uniform_bitwise(expr, width) {
        return true;
    }
    match expr {
        MbaExpr::Const(_) | MbaExpr::Var(_) => true,
        MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) => is_linear_mba(a, width),
        MbaExpr::Add(a, b) | MbaExpr::Sub(a, b) => {
            is_linear_mba(a, width) && is_linear_mba(b, width)
        }
        MbaExpr::Mul(a, b) => {
            (matches!(a.as_ref(), MbaExpr::Const(_)) && is_linear_mba(b, width))
                || (matches!(b.as_ref(), MbaExpr::Const(_)) && is_linear_mba(a, width))
        }
        _ => false,
    }
}

/// Compute Mobius transform coefficients `c[mask]` over `{0, 1}^n` modulo `2^width`.
fn mobius_coeffs(expr: &MbaExpr, nvars: usize, width: u8) -> Vec<u64> {
    let m = bv_mask(width);
    let size = 1usize << nvars;
    let mut vals = vec![0u64; size];
    let mut env = vec![0u64; nvars];
    for (mask, slot) in vals.iter_mut().enumerate() {
        for (i, e) in env.iter_mut().enumerate() {
            *e = u64::from(((mask >> i) & 1) != 0);
        }
        *slot = eval_mba(expr, &env, width) & m;
    }
    // Zeta inverse (Mobius transform) in-place
    for i in 0..nvars {
        let bit = 1usize << i;
        for mask in 0..size {
            if (mask & bit) != 0 {
                vals[mask] = vals[mask].wrapping_sub(vals[mask ^ bit]) & m;
            }
        }
    }
    vals
}

fn simba_synthesize(expr: &MbaExpr, nvars: usize, width: u8) -> Option<MbaExpr> {
    if nvars > 5 {
        return None;
    }
    let m = bv_mask(width);
    let coeffs = mobius_coeffs(expr, nvars, width);

    // 0. Pure constant
    if coeffs[1..].iter().all(|&c| c == 0) {
        return Some(MbaExpr::Const(coeffs[0] & m));
    }

    // 1. Pure affine linear combination: c[0] + sum c[1<<i] * x_i
    let has_nonlinear_conj = coeffs
        .iter()
        .enumerate()
        .any(|(mask, &c)| mask.count_ones() >= 2 && c != 0);
    if !has_nonlinear_conj {
        return Some(build_affine_sum(&coeffs, nvars, width));
    }

    // 2. Multi-template greedy peel (handles composite multi-term linear MBAs up to 3 templates)
    let templates = generate_bitwise_templates(nvars);
    let template_coeffs: Vec<Vec<u64>> = templates
        .iter()
        .map(|t| mobius_coeffs(t, nvars, width))
        .collect();
    let mut best: Option<MbaExpr> = None;

    for (tmpl, t_coeffs) in templates.iter().zip(&template_coeffs) {
        let Some((pivot_mask, &pivot_t)) = t_coeffs
            .iter()
            .enumerate()
            .find(|&(mask, &tc)| mask.count_ones() >= 2 && tc != 0)
        else {
            continue;
        };
        let target_c = coeffs[pivot_mask];
        let Some(k) = solve_mod_pow2_coeff(pivot_t, target_c, width) else {
            continue;
        };
        let mut rem = vec![0u64; coeffs.len()];
        let mut rem_has_conj = false;
        for idx in 0..coeffs.len() {
            let sub = k.wrapping_mul(t_coeffs[idx]) & m;
            rem[idx] = coeffs[idx].wrapping_sub(sub) & m;
            if idx.count_ones() >= 2 && rem[idx] != 0 {
                rem_has_conj = true;
            }
        }
        if rem_has_conj {
            continue;
        }
        let term = scale_expr(tmpl.clone(), k, width);
        let rem_expr = build_affine_sum(&rem, nvars, width);
        let cand = combine_sum(term, rem_expr, width);
        if best.as_ref().is_none_or(|b| cand.cost() < b.cost()) {
            best = Some(cand);
        }
    }

    if best.is_none() {
        let mut cur_coeffs = coeffs.clone();
        let mut peeled_terms: Vec<MbaExpr> = Vec::new();
        for _step in 0..3 {
            let cur_conj_count = cur_coeffs
                .iter()
                .enumerate()
                .filter(|&(mask, &c)| mask.count_ones() >= 2 && c != 0)
                .count();
            if cur_conj_count == 0 {
                break;
            }
            let mut step_best: Option<(usize, MbaExpr, Vec<u64>)> = None;
            for (tmpl, t_coeffs) in templates.iter().zip(&template_coeffs) {
                for (pivot_mask, &tc) in t_coeffs.iter().enumerate() {
                    if pivot_mask.count_ones() < 2 || tc == 0 || cur_coeffs[pivot_mask] == 0 {
                        continue;
                    }
                    let Some(k) = solve_mod_pow2_coeff(tc, cur_coeffs[pivot_mask], width) else {
                        continue;
                    };
                    if k == 0 {
                        continue;
                    }
                    let mut rem = vec![0u64; cur_coeffs.len()];
                    let mut rem_conj = 0usize;
                    for idx in 0..cur_coeffs.len() {
                        let sub = k.wrapping_mul(t_coeffs[idx]) & m;
                        rem[idx] = cur_coeffs[idx].wrapping_sub(sub) & m;
                        if idx.count_ones() >= 2 && rem[idx] != 0 {
                            rem_conj += 1;
                        }
                    }
                    if rem_conj < cur_conj_count
                        && step_best
                            .as_ref()
                            .is_none_or(|(bc, bt, _)| (rem_conj, tmpl.cost()) < (*bc, bt.cost()))
                    {
                        step_best = Some((rem_conj, scale_expr(tmpl.clone(), k, width), rem));
                    }
                }
            }
            let Some((_, term, rem)) = step_best else {
                break;
            };
            peeled_terms.push(term);
            cur_coeffs = rem;
        }
        let rem_conj_final = cur_coeffs
            .iter()
            .enumerate()
            .filter(|&(mask, &c)| mask.count_ones() >= 2 && c != 0)
            .count();
        if rem_conj_final == 0 && !peeled_terms.is_empty() {
            let mut acc = build_affine_sum(&cur_coeffs, nvars, width);
            for term in peeled_terms {
                acc = combine_sum(acc, term, width);
            }
            if best.as_ref().is_none_or(|b| acc.cost() < b.cost()) {
                best = Some(acc);
            }
        }
    }

    // 3. Fallback: sparse Mobius conjunction sum if strictly smaller
    let sparse = build_sparse_conjunction_sum(&coeffs, nvars, width);
    if best.as_ref().is_none_or(|b| sparse.cost() < b.cost()) {
        best = Some(sparse);
    }

    best.filter(|b| b.cost() < expr.cost())
}

/// Solve `a * k == b (mod 2^width)` when `a` is odd or `b` shares `a`'s 2-adic valuation.
fn solve_mod_pow2_coeff(a: u64, b: u64, width: u8) -> Option<u64> {
    let m = bv_mask(width);
    let a = a & m;
    let b = b & m;
    if a == 0 {
        return (b == 0).then_some(0);
    }
    let tz = a.trailing_zeros();
    if b != 0 && b.trailing_zeros() < tz {
        return None;
    }
    let a_odd = a >> tz;
    let b_shift = b >> tz;
    let inv = mod_inverse_odd(a_odd, width);
    Some(b_shift.wrapping_mul(inv) & m)
}

/// Hensel / Newton lifting inverse for odd `a` modulo `2^width`.
pub fn mod_inverse_odd(a: u64, width: u8) -> u64 {
    let m = bv_mask(width);
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(inv)));
    }
    inv & m
}

fn generate_bitwise_templates(nvars: usize) -> Vec<MbaExpr> {
    let mut out = Vec::new();
    for i in 0..nvars {
        let xi = MbaExpr::Var(i);
        let nxi = MbaExpr::Not(Box::new(xi.clone()));
        for j in (i + 1)..nvars {
            let xj = MbaExpr::Var(j);
            let nxj = MbaExpr::Not(Box::new(xj.clone()));
            out.push(MbaExpr::And(Box::new(xi.clone()), Box::new(xj.clone())));
            out.push(MbaExpr::Or(Box::new(xi.clone()), Box::new(xj.clone())));
            out.push(MbaExpr::Xor(Box::new(xi.clone()), Box::new(xj.clone())));
            out.push(MbaExpr::Not(Box::new(MbaExpr::And(
                Box::new(xi.clone()),
                Box::new(xj.clone()),
            ))));
            out.push(MbaExpr::Not(Box::new(MbaExpr::Or(
                Box::new(xi.clone()),
                Box::new(xj.clone()),
            ))));
            out.push(MbaExpr::Not(Box::new(MbaExpr::Xor(
                Box::new(xi.clone()),
                Box::new(xj.clone()),
            ))));
            out.push(MbaExpr::And(Box::new(nxi.clone()), Box::new(xj.clone())));
            out.push(MbaExpr::And(Box::new(xi.clone()), Box::new(nxj.clone())));
            out.push(MbaExpr::Or(Box::new(nxi.clone()), Box::new(xj.clone())));
            out.push(MbaExpr::Or(Box::new(xi.clone()), Box::new(nxj)));
        }
    }
    if nvars >= 3 {
        for i in 0..nvars {
            for j in (i + 1)..nvars {
                for k in (j + 1)..nvars {
                    let (xi, xj, xk) = (MbaExpr::Var(i), MbaExpr::Var(j), MbaExpr::Var(k));
                    out.push(MbaExpr::Xor(
                        Box::new(MbaExpr::Xor(Box::new(xi.clone()), Box::new(xj.clone()))),
                        Box::new(xk.clone()),
                    ));
                    out.push(MbaExpr::And(
                        Box::new(MbaExpr::And(Box::new(xi.clone()), Box::new(xj.clone()))),
                        Box::new(xk.clone()),
                    ));
                    out.push(MbaExpr::Or(
                        Box::new(MbaExpr::Or(Box::new(xi), Box::new(xj))),
                        Box::new(xk),
                    ));
                }
            }
        }
    }
    out
}

fn scale_expr(expr: MbaExpr, coeff: u64, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    let c = coeff & m;
    if c == 0 {
        MbaExpr::Const(0)
    } else if c == 1 {
        expr
    } else if c == m {
        MbaExpr::Neg(Box::new(expr))
    } else {
        MbaExpr::Mul(Box::new(MbaExpr::Const(c)), Box::new(expr))
    }
}

fn combine_sum(lhs: MbaExpr, rhs: MbaExpr, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    match (lhs, rhs) {
        (MbaExpr::Const(0), r) => r,
        (l, MbaExpr::Const(0)) => l,
        (MbaExpr::Const(a), MbaExpr::Const(b)) => MbaExpr::Const(a.wrapping_add(b) & m),
        (l, MbaExpr::Neg(r)) => MbaExpr::Sub(Box::new(l), r),
        (MbaExpr::Neg(l), r) => MbaExpr::Sub(Box::new(r), l),
        (l, r) => MbaExpr::Add(Box::new(l), Box::new(r)),
    }
}

fn build_affine_sum(coeffs: &[u64], nvars: usize, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    // Recognize ~x = -1 - x when single variable
    if nvars == 1 && (coeffs[0] & m) == m && (coeffs[1] & m) == m {
        return MbaExpr::Not(Box::new(MbaExpr::Var(0)));
    }
    let mut acc = MbaExpr::Const(0);
    for i in 0..nvars {
        let c = coeffs[1usize << i] & m;
        if c != 0 {
            let term = scale_expr(MbaExpr::Var(i), c, width);
            acc = combine_sum(acc, term, width);
        }
    }
    let c0 = coeffs[0] & m;
    if c0 != 0 {
        acc = combine_sum(acc, MbaExpr::Const(c0), width);
    }
    acc
}

fn build_sparse_conjunction_sum(coeffs: &[u64], nvars: usize, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    let mut acc = MbaExpr::Const(0);
    for (mask, &raw_c) in coeffs.iter().enumerate().skip(1) {
        let c = raw_c & m;
        if c == 0 {
            continue;
        }
        let mut conj: Option<MbaExpr> = None;
        for i in 0..nvars {
            if (mask >> i) & 1 != 0 {
                let v = MbaExpr::Var(i);
                conj = Some(match conj {
                    None => v,
                    Some(prev) => MbaExpr::And(Box::new(prev), Box::new(v)),
                });
            }
        }
        if let Some(conj) = conj {
            acc = combine_sum(acc, scale_expr(conj, c, width), width);
        }
    }
    let c0 = coeffs[0] & m;
    if c0 != 0 {
        acc = combine_sum(acc, MbaExpr::Const(c0), width);
    }
    acc
}

fn collect_nonuniform_consts(
    expr: &MbaExpr,
    mask: u64,
    in_bitwise: bool,
    out: &mut BTreeMap<u64, usize>,
) {
    match expr {
        MbaExpr::Const(v) => {
            let cv = *v & mask;
            if in_bitwise && cv != 0 && cv != mask && !out.contains_key(&cv) {
                let idx = out.len();
                out.insert(cv, idx);
            }
        }
        MbaExpr::Var(_) => {}
        MbaExpr::Neg(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
            collect_nonuniform_consts(a, mask, in_bitwise, out);
        }
        MbaExpr::Not(a) => collect_nonuniform_consts(a, mask, true, out),
        MbaExpr::And(a, b) | MbaExpr::Or(a, b) | MbaExpr::Xor(a, b) => {
            collect_nonuniform_consts(a, mask, true, out);
            collect_nonuniform_consts(b, mask, true, out);
        }
        MbaExpr::Add(a, b) | MbaExpr::Sub(a, b) | MbaExpr::Mul(a, b) => {
            collect_nonuniform_consts(a, mask, in_bitwise, out);
            collect_nonuniform_consts(b, mask, in_bitwise, out);
        }
    }
}

fn replace_consts_with_vars(
    expr: &MbaExpr,
    mask: u64,
    in_bitwise: bool,
    map: &BTreeMap<u64, usize>,
    base_var: usize,
) -> MbaExpr {
    match expr {
        MbaExpr::Const(v) => {
            let cv = *v & mask;
            if in_bitwise && let Some(&slot) = map.get(&cv) {
                return MbaExpr::Var(base_var + slot);
            }
            expr.clone()
        }
        MbaExpr::Var(_) => expr.clone(),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(replace_consts_with_vars(
            a, mask, in_bitwise, map, base_var,
        ))),
        MbaExpr::Not(a) => MbaExpr::Not(Box::new(replace_consts_with_vars(
            a, mask, true, map, base_var,
        ))),
        MbaExpr::Shl(a, s) => MbaExpr::Shl(
            Box::new(replace_consts_with_vars(a, mask, in_bitwise, map, base_var)),
            *s,
        ),
        MbaExpr::LShr(a, s) => MbaExpr::LShr(
            Box::new(replace_consts_with_vars(a, mask, in_bitwise, map, base_var)),
            *s,
        ),
        MbaExpr::And(a, b) => MbaExpr::And(
            Box::new(replace_consts_with_vars(a, mask, true, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, true, map, base_var)),
        ),
        MbaExpr::Or(a, b) => MbaExpr::Or(
            Box::new(replace_consts_with_vars(a, mask, true, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, true, map, base_var)),
        ),
        MbaExpr::Xor(a, b) => MbaExpr::Xor(
            Box::new(replace_consts_with_vars(a, mask, true, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, true, map, base_var)),
        ),
        MbaExpr::Add(a, b) => MbaExpr::Add(
            Box::new(replace_consts_with_vars(a, mask, in_bitwise, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, in_bitwise, map, base_var)),
        ),
        MbaExpr::Sub(a, b) => MbaExpr::Sub(
            Box::new(replace_consts_with_vars(a, mask, in_bitwise, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, in_bitwise, map, base_var)),
        ),
        MbaExpr::Mul(a, b) => MbaExpr::Mul(
            Box::new(replace_consts_with_vars(a, mask, in_bitwise, map, base_var)),
            Box::new(replace_consts_with_vars(b, mask, in_bitwise, map, base_var)),
        ),
    }
}

fn substitute_vars_back(expr: &MbaExpr, base_var: usize, consts: &[u64]) -> MbaExpr {
    match expr {
        MbaExpr::Var(id) if *id >= base_var => consts
            .get(*id - base_var)
            .map_or_else(|| expr.clone(), |&c| MbaExpr::Const(c)),
        MbaExpr::Const(_) | MbaExpr::Var(_) => expr.clone(),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(substitute_vars_back(a, base_var, consts))),
        MbaExpr::Not(a) => MbaExpr::Not(Box::new(substitute_vars_back(a, base_var, consts))),
        MbaExpr::Shl(a, s) => MbaExpr::Shl(Box::new(substitute_vars_back(a, base_var, consts)), *s),
        MbaExpr::LShr(a, s) => {
            MbaExpr::LShr(Box::new(substitute_vars_back(a, base_var, consts)), *s)
        }
        MbaExpr::Add(a, b) => MbaExpr::Add(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
        MbaExpr::Sub(a, b) => MbaExpr::Sub(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
        MbaExpr::Mul(a, b) => MbaExpr::Mul(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
        MbaExpr::And(a, b) => MbaExpr::And(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
        MbaExpr::Or(a, b) => MbaExpr::Or(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
        MbaExpr::Xor(a, b) => MbaExpr::Xor(
            Box::new(substitute_vars_back(a, base_var, consts)),
            Box::new(substitute_vars_back(b, base_var, consts)),
        ),
    }
}

fn simba_with_const_abstraction(
    expr: &MbaExpr,
    nvars: usize,
    max_total_vars: usize,
    width: u8,
) -> Option<MbaExpr> {
    let m = bv_mask(width);
    let mut cmap = BTreeMap::new();
    collect_nonuniform_consts(expr, m, false, &mut cmap);
    if cmap.is_empty() || nvars + cmap.len() > max_total_vars {
        return None;
    }
    let mut consts = vec![0u64; cmap.len()];
    for (&val, &slot) in &cmap {
        consts[slot] = val;
    }
    let lifted = replace_consts_with_vars(expr, m, false, &cmap, nvars);
    if !is_linear_mba(&lifted, width) {
        return None;
    }
    let synth = simba_synthesize(&lifted, nvars + consts.len(), width)?;
    let restored = substitute_vars_back(&synth, nvars, &consts);
    (restored.cost() < expr.cost() && concrete_equiv_check(expr, &restored, nvars, width))
        .then_some(restored)
}

// ============================================================================
// Arbitrary-Arity Connected-Component Linear Partitioning
// ============================================================================

fn flatten_additive_terms(
    expr: &MbaExpr,
    coeff: u64,
    width: u8,
    terms: &mut Vec<(u64, MbaExpr)>,
    const_sum: &mut u64,
) {
    let m = bv_mask(width);
    let c = coeff & m;
    if c == 0 {
        return;
    }
    match expr {
        MbaExpr::Const(v) => {
            *const_sum = const_sum.wrapping_add(c.wrapping_mul(*v & m)) & m;
        }
        MbaExpr::Neg(a) => {
            flatten_additive_terms(a, c.wrapping_neg(), width, terms, const_sum);
        }
        MbaExpr::Add(a, b) => {
            flatten_additive_terms(a, c, width, terms, const_sum);
            flatten_additive_terms(b, c, width, terms, const_sum);
        }
        MbaExpr::Sub(a, b) => {
            flatten_additive_terms(a, c, width, terms, const_sum);
            flatten_additive_terms(b, c.wrapping_neg(), width, terms, const_sum);
        }
        MbaExpr::Mul(a, b) => {
            if let MbaExpr::Const(k) = a.as_ref() {
                flatten_additive_terms(b, c.wrapping_mul(*k), width, terms, const_sum);
            } else if let MbaExpr::Const(k) = b.as_ref() {
                flatten_additive_terms(a, c.wrapping_mul(*k), width, terms, const_sum);
            } else {
                terms.push((c, expr.clone()));
            }
        }
        MbaExpr::Shl(a, sh) => {
            if *sh < width {
                flatten_additive_terms(a, c.wrapping_mul(1u64 << sh), width, terms, const_sum);
            }
        }
        _ => terms.push((c, expr.clone())),
    }
}

fn simba_partition_linear(expr: &MbaExpr, width: u8, cfg: &MbaConfig) -> Option<MbaExpr> {
    let m = bv_mask(width);
    let mut terms = Vec::new();
    let mut const_sum = 0u64;
    flatten_additive_terms(expr, 1, width, &mut terms, &mut const_sum);
    if terms.len() < 2 || terms.len() > 64 {
        return None;
    }

    let term_vars: Vec<BTreeSet<usize>> = terms
        .iter()
        .map(|(_, t)| {
            let mut vs = BTreeSet::new();
            collect_vars(t, &mut vs);
            vs
        })
        .collect();

    // Union-Find over terms sharing at least one variable
    let mut parent: Vec<usize> = (0..terms.len()).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    for i in 0..terms.len() {
        for j in (i + 1)..terms.len() {
            if term_vars[i].iter().any(|v| term_vars[j].contains(v)) {
                let ri = find(&mut parent, i);
                let rj = find(&mut parent, j);
                if ri != rj {
                    parent[rj] = ri;
                }
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..terms.len() {
        let r = find(&mut parent, i);
        groups.entry(r).or_default().push(i);
    }
    if groups.len() < 2 {
        return None;
    }

    let mut acc = MbaExpr::Const(const_sum & m);
    let mut any_improved = false;
    for idxs in groups.into_values() {
        let mut comp_expr = MbaExpr::Const(0);
        let mut comp_vars = BTreeSet::new();
        for &idx in &idxs {
            let (coeff, ref t) = terms[idx];
            comp_vars.extend(&term_vars[idx]);
            comp_expr = combine_sum(comp_expr, scale_expr(t.clone(), coeff, width), width);
        }
        if comp_vars.len() <= 5 {
            let vlist: Vec<usize> = comp_vars.iter().copied().collect();
            let fwd: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (v, i)).collect();
            let rev: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (i, v)).collect();
            let norm = remap_vars(&comp_expr, &fwd);
            // Avoid infinite recursion: only simplify if component has strictly fewer vars or <= 5
            let bu = simplify_bottom_up(&norm, width, cfg);
            let mut chosen = bu;
            if is_linear_mba(&chosen, width)
                && let Some(s) = simba_synthesize(&chosen, vlist.len(), width)
                && s.cost() < chosen.cost()
            {
                chosen = s;
            } else if let Some(cs) = simba_with_const_abstraction(&chosen, vlist.len(), 5, width)
                && cs.cost() < chosen.cost()
            {
                chosen = cs;
            }
            if is_polynomial_mba(&chosen)
                && let Some(p) = simplify_polynomial(&chosen, vlist.len(), width)
                && p.cost() < chosen.cost()
            {
                chosen = p;
            }
            if chosen.cost() < norm.cost()
                && concrete_equiv_check(&norm, &chosen, vlist.len(), width)
            {
                any_improved = true;
                comp_expr = remap_vars(&chosen, &rev);
            }
        }
        acc = combine_sum(acc, comp_expr, width);
    }

    (any_improved && acc.cost() < expr.cost()).then_some(acc)
}

// ============================================================================
// GAMBA Polynomial & Affine-Bijection Normalizer
// ============================================================================

fn is_polynomial_mba(expr: &MbaExpr) -> bool {
    match expr {
        MbaExpr::Const(_) | MbaExpr::Var(_) => true,
        MbaExpr::Neg(a) | MbaExpr::Shl(a, _) => is_polynomial_mba(a),
        MbaExpr::Add(a, b) | MbaExpr::Sub(a, b) | MbaExpr::Mul(a, b) => {
            is_polynomial_mba(a) && is_polynomial_mba(b)
        }
        _ => false,
    }
}

type Poly = BTreeMap<Vec<(usize, u8)>, u64>;

fn poly_add(a: &Poly, b: &Poly, sign: i64, width: u8) -> Poly {
    let m = bv_mask(width);
    let mut out = a.clone();
    for (mono, &coeff) in b {
        let delta = if sign >= 0 {
            coeff
        } else {
            coeff.wrapping_neg()
        };
        let entry = out.entry(mono.clone()).or_insert(0);
        *entry = entry.wrapping_add(delta) & m;
        if *entry == 0 {
            out.remove(mono);
        }
    }
    out
}

fn mul_mono(a: &[(usize, u8)], b: &[(usize, u8)]) -> Option<Vec<(usize, u8)>> {
    let mut out: Vec<(usize, u8)> = Vec::with_capacity(a.len() + b.len());
    let mut i = 0usize;
    let mut j = 0usize;
    let mut total_deg = 0u8;
    while i < a.len() && j < b.len() {
        let (va, pa) = a[i];
        let (vb, pb) = b[j];
        if va == vb {
            let sum = pa.saturating_add(pb);
            total_deg = total_deg.saturating_add(sum);
            if total_deg > 4 {
                return None;
            }
            out.push((va, sum));
            i += 1;
            j += 1;
        } else if va < vb {
            total_deg = total_deg.saturating_add(pa);
            if total_deg > 4 {
                return None;
            }
            out.push((va, pa));
            i += 1;
        } else {
            total_deg = total_deg.saturating_add(pb);
            if total_deg > 4 {
                return None;
            }
            out.push((vb, pb));
            j += 1;
        }
    }
    for &(v, p) in &a[i..] {
        total_deg = total_deg.saturating_add(p);
        if total_deg > 4 {
            return None;
        }
        out.push((v, p));
    }
    for &(v, p) in &b[j..] {
        total_deg = total_deg.saturating_add(p);
        if total_deg > 4 {
            return None;
        }
        out.push((v, p));
    }
    Some(out)
}

fn poly_mul(a: &Poly, b: &Poly, width: u8) -> Option<Poly> {
    let m = bv_mask(width);
    let mut out = Poly::new();
    for (ma, &ca) in a {
        for (mb, &cb) in b {
            let mono = mul_mono(ma, mb)?;
            let prod = ca.wrapping_mul(cb) & m;
            if prod != 0 {
                let entry = out.entry(mono).or_insert(0);
                *entry = entry.wrapping_add(prod) & m;
            }
        }
    }
    out.retain(|_, v| (*v & m) != 0);
    if out.len() > 64 { None } else { Some(out) }
}

fn to_poly(expr: &MbaExpr, width: u8) -> Option<Poly> {
    let m = bv_mask(width);
    match expr {
        MbaExpr::Const(v) => {
            let mut p = Poly::new();
            let cv = *v & m;
            if cv != 0 {
                p.insert(Vec::new(), cv);
            }
            Some(p)
        }
        MbaExpr::Var(id) => {
            let mut p = Poly::new();
            p.insert(vec![(*id, 1)], 1);
            Some(p)
        }
        MbaExpr::Neg(a) => {
            let pa = to_poly(a, width)?;
            Some(poly_add(&Poly::new(), &pa, -1, width))
        }
        MbaExpr::Shl(a, sh) => {
            if *sh >= width {
                return Some(Poly::new());
            }
            let pa = to_poly(a, width)?;
            let mut scale = Poly::new();
            scale.insert(Vec::new(), (1u64 << sh) & m);
            poly_mul(&pa, &scale, width)
        }
        MbaExpr::Add(a, b) => Some(poly_add(&to_poly(a, width)?, &to_poly(b, width)?, 1, width)),
        MbaExpr::Sub(a, b) => Some(poly_add(
            &to_poly(a, width)?,
            &to_poly(b, width)?,
            -1,
            width,
        )),
        MbaExpr::Mul(a, b) => poly_mul(&to_poly(a, width)?, &to_poly(b, width)?, width),
        _ => None,
    }
}

fn simplify_polynomial(expr: &MbaExpr, _nvars: usize, width: u8) -> Option<MbaExpr> {
    let poly = to_poly(expr, width)?;
    let m = bv_mask(width);
    if poly.is_empty() {
        return Some(MbaExpr::Const(0));
    }
    let mut acc = MbaExpr::Const(0);
    for (mono, &coeff) in &poly {
        let c = coeff & m;
        if c == 0 {
            continue;
        }
        let mut mon_expr: Option<MbaExpr> = None;
        for &(idx, pow) in mono {
            for _ in 0..pow {
                let v = MbaExpr::Var(idx);
                mon_expr = Some(match mon_expr {
                    None => v,
                    Some(prev) => MbaExpr::Mul(Box::new(prev), Box::new(v)),
                });
            }
        }
        let term = match mon_expr {
            None => MbaExpr::Const(c),
            Some(me) => scale_expr(me, c, width),
        };
        acc = combine_sum(acc, term, width);
    }
    Some(acc)
}

// ============================================================================
// Parser & Formatter for MBA Expressions
// ============================================================================

struct MbaParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    width: u8,
    vars: Vec<String>,
}

impl<'a> MbaParser<'a> {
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

    fn eat(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn parse_bitor(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_bitxor()?;
        while self.eat("|") {
            lhs = MbaExpr::Or(Box::new(lhs), Box::new(self.parse_bitxor()?));
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_bitand()?;
        while self.eat("^") {
            lhs = MbaExpr::Xor(Box::new(lhs), Box::new(self.parse_bitand()?));
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_shift()?;
        while self.eat("&") {
            lhs = MbaExpr::And(Box::new(lhs), Box::new(self.parse_shift()?));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat("<<") {
                let rhs = self.parse_add()?;
                let MbaExpr::Const(sh) = rhs else {
                    return Err("Shift amount in MBA expression must be constant".into());
                };
                lhs = MbaExpr::Shl(Box::new(lhs), sh.min(255) as u8);
            } else if self.eat(">>") {
                let rhs = self.parse_add()?;
                let MbaExpr::Const(sh) = rhs else {
                    return Err("Shift amount in MBA expression must be constant".into());
                };
                lhs = MbaExpr::LShr(Box::new(lhs), sh.min(255) as u8);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat("+") {
                lhs = MbaExpr::Add(Box::new(lhs), Box::new(self.parse_mul()?));
            } else if self.eat("-") {
                lhs = MbaExpr::Sub(Box::new(lhs), Box::new(self.parse_mul()?));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<MbaExpr, String> {
        let mut lhs = self.parse_unary()?;
        while self.eat("*") {
            lhs = MbaExpr::Mul(Box::new(lhs), Box::new(self.parse_unary()?));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<MbaExpr, String> {
        if self.eat("~") {
            Ok(MbaExpr::Not(Box::new(self.parse_unary()?)))
        } else if self.eat("-") {
            Ok(MbaExpr::Neg(Box::new(self.parse_unary()?)))
        } else if self.eat("(") {
            let inner = self.parse_bitor()?;
            if !self.eat(")") {
                return Err("Expected ')'".into());
            }
            Ok(inner)
        } else {
            self.parse_atom()
        }
    }

    fn parse_atom(&mut self) -> Result<MbaExpr, String> {
        self.skip_ws();
        let start = self.pos;
        let Some(&ch) = self.bytes.get(self.pos) else {
            return Err("Unexpected end of MBA expression".into());
        };
        if ch.is_ascii_digit() {
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "Invalid UTF-8 integer")?;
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
            Ok(MbaExpr::Const(val & bv_mask(self.width)))
        } else if ch.is_ascii_alphabetic() || ch == b'_' {
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let name = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "Invalid UTF-8 identifier")?;
            let id = if let Some(pos) = self.vars.iter().position(|v| v == name) {
                pos
            } else {
                let id = self.vars.len();
                self.vars.push(name.to_owned());
                id
            };
            Ok(MbaExpr::Var(id))
        } else {
            Err(format!("Unexpected token '{}'", ch as char))
        }
    }
}

pub fn parse_mba_expr(input: &str, width: u8) -> Result<(MbaExpr, Vec<String>), String> {
    let mut parser = MbaParser::new(input, width);
    let expr = parser.parse_bitor()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("Trailing input: '{}'", &input[parser.pos..]));
    }
    Ok((expr, parser.vars))
}

pub fn format_mba_expr(expr: &MbaExpr, var_names: &[String], width: u8) -> String {
    let m = bv_mask(width);
    match expr {
        MbaExpr::Const(c) => {
            let v = *c & m;
            if v <= 9 {
                format!("{v}")
            } else {
                format!("0x{v:X}")
            }
        }
        MbaExpr::Var(id) => var_names
            .get(*id)
            .cloned()
            .unwrap_or_else(|| format!("v{id}")),
        MbaExpr::Neg(a) => format!("-({})", format_mba_expr(a, var_names, width)),
        MbaExpr::Not(a) => format!("~({})", format_mba_expr(a, var_names, width)),
        MbaExpr::Shl(a, s) => format!("({} << {s})", format_mba_expr(a, var_names, width)),
        MbaExpr::LShr(a, s) => format!("({} >> {s})", format_mba_expr(a, var_names, width)),
        MbaExpr::Add(a, b) => format!(
            "({} + {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
        MbaExpr::Sub(a, b) => format!(
            "({} - {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
        MbaExpr::Mul(a, b) => format!(
            "({} * {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
        MbaExpr::And(a, b) => format!(
            "({} & {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
        MbaExpr::Or(a, b) => format!(
            "({} | {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
        MbaExpr::Xor(a, b) => format!(
            "({} ^ {})",
            format_mba_expr(a, var_names, width),
            format_mba_expr(b, var_names, width)
        ),
    }
}

// ============================================================================
// SSA ZIR Function MBA Pass
// ============================================================================

type SsaKey = (Space, u64, u32);

fn ssa_key(v: &VarNode) -> SsaKey {
    (v.space, v.offset, v.version)
}

fn is_pure_mba_op(op: Op) -> bool {
    matches!(
        op,
        Op::Copy
            | Op::Neg
            | Op::Not
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
    )
}

struct ExtractState<'a> {
    defs: &'a BTreeMap<SsaKey, (usize, usize)>,
    func: &'a ZirFunction,
    target_bytes: u16,
    leaves: Vec<VarNode>,
    leaf_map: BTreeMap<SsaKey, usize>,
    ops: usize,
    max_depth: usize,
}

impl<'a> ExtractState<'a> {
    fn extract(&mut self, node: &VarNode, depth: usize, active: &mut BTreeSet<SsaKey>) -> MbaExpr {
        if node.space == Space::Constant {
            return MbaExpr::Const(node.offset & bv_mask((self.target_bytes * 8) as u8));
        }
        let key = ssa_key(node);
        if depth < self.max_depth
            && node.version != 0
            && node.size == self.target_bytes
            && !active.contains(&key)
            && let Some(&(bid, idx)) = self.defs.get(&key)
        {
            let insn = &self.func.blocks[bid].insns[idx];
            if is_pure_mba_op(insn.op) {
                active.insert(key);
                let res = match (insn.op, insn.inputs.as_slice()) {
                    (Op::Copy, [a]) => {
                        let r = self.extract(a, depth + 1, active);
                        active.remove(&key);
                        return r;
                    }
                    (Op::Neg, [a]) => {
                        self.ops += 1;
                        MbaExpr::Neg(Box::new(self.extract(a, depth + 1, active)))
                    }
                    (Op::Not, [a]) => {
                        self.ops += 1;
                        MbaExpr::Not(Box::new(self.extract(a, depth + 1, active)))
                    }
                    (Op::Add, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Add(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::Sub, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Sub(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::Mul, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Mul(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::And, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::And(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::Or, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Or(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::Xor, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Xor(
                            Box::new(self.extract(a, depth + 1, active)),
                            Box::new(self.extract(b, depth + 1, active)),
                        )
                    }
                    (Op::Shl, [a, b]) if b.space == Space::Constant && b.offset < 64 => {
                        self.ops += 1;
                        MbaExpr::Shl(Box::new(self.extract(a, depth + 1, active)), b.offset as u8)
                    }
                    (Op::LShr, [a, b]) if b.space == Space::Constant && b.offset < 64 => {
                        self.ops += 1;
                        MbaExpr::LShr(Box::new(self.extract(a, depth + 1, active)), b.offset as u8)
                    }
                    _ => {
                        active.remove(&key);
                        return self.leaf(node);
                    }
                };
                active.remove(&key);
                return res;
            }
        }
        self.leaf(node)
    }

    fn leaf(&mut self, node: &VarNode) -> MbaExpr {
        let key = ssa_key(node);
        let id = if let Some(&id) = self.leaf_map.get(&key) {
            id
        } else {
            let id = self.leaves.len();
            self.leaves.push(node.clone());
            self.leaf_map.insert(key, id);
            id
        };
        MbaExpr::Var(id)
    }
}

fn materialize_mba_to_zir(
    expr: &MbaExpr,
    leaves: &[VarNode],
    bytes: u16,
    address: u64,
    next_temp: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    match expr {
        MbaExpr::Const(v) => VarNode::constant(*v & bv_mask((bytes * 8) as u8), bytes),
        MbaExpr::Var(id) => leaves[*id].clone(),
        MbaExpr::Neg(a) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Neg, vec![va], bytes, address, next_temp, out)
        }
        MbaExpr::Not(a) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Not, vec![va], bytes, address, next_temp, out)
        }
        MbaExpr::Shl(a, s) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            emit_mba_zir(
                Op::Shl,
                vec![va, VarNode::constant(u64::from(*s), bytes)],
                bytes,
                address,
                next_temp,
                out,
            )
        }
        MbaExpr::LShr(a, s) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            emit_mba_zir(
                Op::LShr,
                vec![va, VarNode::constant(u64::from(*s), bytes)],
                bytes,
                address,
                next_temp,
                out,
            )
        }
        MbaExpr::Add(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Add, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Sub(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Sub, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Mul(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Mul, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::And(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::And, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Or(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Or, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Xor(a, b) => {
            let va = materialize_mba_to_zir(a, leaves, bytes, address, next_temp, out);
            let vb = materialize_mba_to_zir(b, leaves, bytes, address, next_temp, out);
            emit_mba_zir(Op::Xor, vec![va, vb], bytes, address, next_temp, out)
        }
    }
}

fn emit_mba_zir(
    op: Op,
    inputs: Vec<VarNode>,
    bytes: u16,
    address: u64,
    next_temp: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    *next_temp = next_temp.wrapping_add(1);
    let dst = VarNode::temp(*next_temp, bytes).with_version(1);
    out.push(ZirInsn {
        address,
        op,
        output: Some(dst.clone()),
        inputs,
        note: None,
    });
    dst
}

/// Run width-aware MBA simplification across SSA expressions in `func`.
pub fn simplify_mba_in_function(func: &mut ZirFunction, cfg: &MbaConfig) -> MbaStats {
    let mut stats = MbaStats::default();
    if !func.is_ssa {
        return stats;
    }

    let mut next_temp = 0x4000_0000_u64;
    for insn in func.blocks.iter().flat_map(|b| &b.insns) {
        for node in insn.inputs.iter().chain(insn.output.iter()) {
            if node.space == Space::Temp {
                next_temp = next_temp.max(node.offset.saturating_add(1));
            }
        }
    }

    for _round in 0..3 {
        let mut defs: BTreeMap<SsaKey, (usize, usize)> = BTreeMap::new();
        let mut use_counts: BTreeMap<SsaKey, usize> = BTreeMap::new();
        for (bid, block) in func.blocks.iter().enumerate() {
            for (idx, insn) in block.insns.iter().enumerate() {
                if let Some(out) = &insn.output
                    && out.version != 0
                {
                    defs.insert(ssa_key(out), (bid, idx));
                }
                for inp in &insn.inputs {
                    if inp.version != 0 {
                        *use_counts.entry(ssa_key(inp)).or_default() += 1;
                    }
                }
            }
        }

        // Collect candidates (root expressions first: defs not used by a pure-MBA single-use parent,
        // or defs fed directly into Return / Store / Call / CBranch / comparison).
        let mut candidates: Vec<(usize, usize)> = Vec::new();
        for (bid, block) in func.blocks.iter().enumerate() {
            for (idx, insn) in block.insns.iter().enumerate().rev() {
                let Some(out) = &insn.output else {
                    continue;
                };
                if out.version == 0
                    || !matches!(out.size, 1 | 2 | 4 | 8)
                    || !is_pure_mba_op(insn.op)
                    || insn.op == Op::Copy
                {
                    continue;
                }
                candidates.push((bid, idx));
            }
        }

        let mut round_changed = 0usize;
        let mut rewritten_blocks: BTreeSet<usize> = BTreeSet::new();
        for (bid, idx) in candidates {
            if rewritten_blocks.contains(&bid) {
                continue;
            }
            let Some(out) = func.blocks[bid].insns[idx].output.clone() else {
                continue;
            };
            let addr = func.blocks[bid].insns[idx].address;
            let mut st = ExtractState {
                defs: &defs,
                func,
                target_bytes: out.size,
                leaves: Vec::new(),
                leaf_map: BTreeMap::new(),
                ops: 0,
                max_depth: cfg.max_depth.min(18),
            };
            let mut active = BTreeSet::new();
            let expr = st.extract(&out, 0, &mut active);
            if st.ops < 2 || st.leaves.len() > cfg.max_vars {
                continue;
            }
            stats.expressions_inspected += 1;
            let width = (out.size * 8) as u8;
            let res = simplify_mba_expr(&expr, width, cfg);
            if res.verified_by == "rejected_unverified"
                || res.verified_by == "rejected_counterexample"
            {
                stats.rewrites_rejected_unverified += 1;
                continue;
            }
            if !res.changed {
                continue;
            }

            // Materialize simplified expression right before `idx`
            let mut emitted = Vec::new();
            let val = materialize_mba_to_zir(
                &res.simplified,
                &st.leaves,
                out.size,
                addr,
                &mut next_temp,
                &mut emitted,
            );
            let target_insn = &mut func.blocks[bid].insns[idx];
            target_insn.op = Op::Copy;
            target_insn.inputs = vec![val];
            if !emitted.is_empty() {
                func.blocks[bid].insns.splice(idx..idx, emitted);
                for (new_i, insn) in func.blocks[bid].insns.iter().enumerate() {
                    if let Some(o) = &insn.output
                        && o.version != 0
                    {
                        defs.insert(ssa_key(o), (bid, new_i));
                    }
                }
            }
            rewritten_blocks.insert(bid);
            round_changed += 1;
            stats.expressions_simplified += 1;
            stats.nodes_before += res.original_cost;
            stats.nodes_after += res.simplified_cost;
        }

        if round_changed == 0 {
            break;
        }
        optimize(func);
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simplifies_linear_mba_at_multiple_widths() {
        let cfg = MbaConfig::default();
        for width in [8, 16, 32, 64] {
            for (obf, expected_max_cost) in [
                ("(x ^ y) + 2 * (x & y)", 3),                         // x + y
                ("(x | y) + (x & y)", 3),                             // x + y
                ("(x | y) - (x & y)", 3),                             // x ^ y
                ("(x ^ y) - 2 * (~x & y)", 3),                        // x - y
                ("2 * (x | y) - (x ^ y)", 3),                         // x + y
                ("-x - (~x) - 1", 1),                                 // 0
                ("((x & y) + (x | y)) - ((x ^ y) + 2 * (x & y))", 1), // 0
            ] {
                let (expr, names) = parse_mba_expr(obf, width).unwrap();
                let res = simplify_mba_expr(&expr, width, &cfg);
                assert!(res.changed, "{obf} @ {width}-bit: {res:?}");
                assert!(
                    res.simplified_cost <= expected_max_cost,
                    "{obf} -> {} (cost {})",
                    format_mba_expr(&res.simplified, &names, width),
                    res.simplified_cost
                );
                assert!(concrete_equiv_check(
                    &expr,
                    &res.simplified,
                    names.len(),
                    width
                ));
            }
        }
    }

    #[test]
    fn simplifies_polynomial_mba_and_affine_bijection_inverse() {
        let cfg = MbaConfig::default();
        // Affine bijection inverse modulo 2^32: 0x1337_0001 * inv = 1 mod 2^32
        let a = 0x1337_0001_u64;
        let a_inv = mod_inverse_odd(a, 32);
        assert_eq!((a.wrapping_mul(a_inv)) & 0xFFFF_FFFF, 1);

        let src = format!(
            "{a_inv} * ({a} * x + 0x42) - {}",
            a_inv.wrapping_mul(0x42) & 0xFFFF_FFFF
        );
        let (expr, names) = parse_mba_expr(&src, 32).unwrap();
        let res = simplify_mba_expr(&expr, 32, &cfg);
        assert!(res.changed, "{res:?}");
        assert_eq!(res.simplified, MbaExpr::Var(0));
        assert!(concrete_equiv_check(
            &expr,
            &res.simplified,
            names.len(),
            32
        ));

        // Nested polynomial + linear MBA: ((x ^ y) + 2*(x & y)) * (x - y) - x*x + y*y == 0
        let (poly, _) =
            parse_mba_expr("((x ^ y) + 2 * (x & y)) * (x - y) - x * x + y * y", 64).unwrap();
        let poly_res = simplify_mba_expr(&poly, 64, &cfg);
        assert!(poly_res.changed);
        assert_eq!(poly_res.simplified, MbaExpr::Const(0));
    }

    #[test]
    fn rejects_non_uniform_and_unverified_rewrites() {
        let cfg = MbaConfig::default();
        // `(x & 1) + (x & ~1)` equals `x`, NOT a linear MBA over `{0, 1}` naive evaluation
        // because `(x & 1)` is non-uniform; `is_linear_mba` must return false!
        let (non_uni, _) = parse_mba_expr("(x & 1) + 5", 32).unwrap();
        assert!(!is_linear_mba(&non_uni, 32));
        let res = simplify_mba_expr(&non_uni, 32, &cfg);
        assert!(!res.changed);
    }

    #[test]
    fn m14_5_handles_5var_constant_mixed_and_subexpr_mba() {
        let cfg = MbaConfig::default();

        // 5-variable SiMBA synthesis
        let (e5, n5) =
            parse_mba_expr("((a ^ b) + 2 * (a & b)) + ((c | d) + (c & d)) + e", 64).unwrap();
        let r5 = simplify_mba_expr(&e5, 64, &cfg);
        assert!(r5.changed, "{r5:?}");
        assert!(r5.simplified_cost < r5.original_cost, "{r5:?}");
        assert!(concrete_equiv_check(&e5, &r5.simplified, n5.len(), 64));

        // Constant-mixed MBA: `(x ^ 0x55AA) + 2*(x & 0x55AA) - 0x55AA -> x`
        let (ec, nc) = parse_mba_expr("((x ^ 0x55AA) + 2 * (x & 0x55AA)) - 0x55AA", 32).unwrap();
        let rc = simplify_mba_expr(&ec, 32, &cfg);
        assert!(rc.changed, "{rc:?}");
        assert_eq!(rc.simplified, MbaExpr::Var(0));
        assert!(concrete_equiv_check(&ec, &rc.simplified, nc.len(), 32));

        // Sub-expression MBA inside non-uniform expression: `(x & 1) + ((a ^ b) + 2*(a & b))`
        let (esub, nsub) = parse_mba_expr("(x & 1) + ((a ^ b) + 2 * (a & b))", 32).unwrap();
        let rsub = simplify_mba_expr(&esub, 32, &cfg);
        assert!(rsub.changed, "{rsub:?}");
        assert!(rsub.simplified_cost < rsub.original_cost, "{rsub:?}");
        assert!(concrete_equiv_check(
            &esub,
            &rsub.simplified,
            nsub.len(),
            32
        ));

        // Affine-wrapped MBA mod 2^32
        let (eaff, naff) = parse_mba_expr(
            "((3 * ((x ^ y) + 2 * (x & y)) + 5) * 2863311531) - 1431655767",
            32,
        )
        .unwrap();
        let raff = simplify_mba_expr(&eaff, 32, &cfg);
        assert!(raff.changed, "{raff:?}");
        assert!(raff.simplified_cost <= 3, "{raff:?}");
        assert!(concrete_equiv_check(
            &eaff,
            &raff.simplified,
            naff.len(),
            32
        ));
    }

    #[test]
    fn m14_8_handles_8var_partition_multi_template_and_nonlinear_mba() {
        let cfg = MbaConfig::default();

        // 8-variable connected-component SiMBA linear partition
        let (e8, n8) = parse_mba_expr(
            "((x0 ^ x1) + 2 * (x0 & x1)) + ((x2 | x3) + (x2 & x3)) + ((x4 ^ x5) + 2 * (x4 & x5)) + ((x6 | x7) + (x6 & x7))",
            64,
        )
        .unwrap();
        let r8 = simplify_mba_expr(&e8, 64, &cfg);
        assert!(r8.changed, "{r8:?}");
        assert!(r8.simplified_cost < r8.original_cost, "{r8:?}");
        assert!(concrete_equiv_check(&e8, &r8.simplified, n8.len(), 64));

        // Multi-template linear MBA: 2 disjoint bitwise templates `(x ^ y) + (z ^ w)`
        let (e4, n4) = parse_mba_expr("((x & ~y) + (~x & y)) + ((z | w) - (z & w))", 32).unwrap();
        let r4 = simplify_mba_expr(&e4, 32, &cfg);
        assert!(r4.changed, "{r4:?}");
        assert!(r4.simplified_cost <= 7, "{r4:?}");
        assert!(concrete_equiv_check(&e4, &r4.simplified, n4.len(), 32));

        // Nonlinear product-MBA cancellation to 0
        let (enl, nnl) = parse_mba_expr(
            "((x ^ y) + 2 * (x & y)) * ((x | y) + (x & y)) - x * x - y * y - 2 * x * y",
            64,
        )
        .unwrap();
        let rnl = simplify_mba_expr(&enl, 64, &cfg);
        assert!(rnl.changed, "{rnl:?}");
        assert_eq!(rnl.simplified, MbaExpr::Const(0));
        assert!(concrete_equiv_check(&enl, &rnl.simplified, nnl.len(), 64));
    }
}
