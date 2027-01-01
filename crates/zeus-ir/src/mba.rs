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
use crate::smt::{BvExpr, BvPred, ProofResult, SolverConfig, bv_mask, find_model, prove_equiv};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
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
    Lookup(String, Box<MbaExpr>),
}

fn default_true() -> bool {
    true
}

fn default_mba_timeout() -> u64 {
    1_800
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MbaConfig {
    pub max_vars: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub solver: SolverConfig,
    #[serde(default)]
    pub sbox_tables: BTreeMap<String, Vec<u64>>,
    #[serde(default = "default_true")]
    pub enable_cegis: bool,
    #[serde(default = "default_mba_timeout")]
    pub timeout_ms: u64,
    #[serde(skip)]
    pub deadline: Option<Instant>,
}

impl Default for MbaConfig {
    fn default() -> Self {
        Self {
            max_vars: 16,
            max_depth: 64,
            max_nodes: 4096,
            solver: SolverConfig::default(),
            sbox_tables: BTreeMap::new(),
            enable_cegis: true,
            timeout_ms: default_mba_timeout(),
            deadline: None,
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
    #[serde(default)]
    pub auto_sboxes_extracted: usize,
    pub nodes_before: usize,
    pub nodes_after: usize,
}

impl MbaExpr {
    pub fn cost(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Neg(a)
            | Self::Not(a)
            | Self::Shl(a, _)
            | Self::LShr(a, _)
            | Self::Lookup(_, a) => 1 + a.cost(),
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
            Self::Neg(a)
            | Self::Not(a)
            | Self::Shl(a, _)
            | Self::LShr(a, _)
            | Self::Lookup(_, a) => 1 + a.depth(),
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
    eval_mba_with_tables(expr, env, width, &BTreeMap::new())
}

fn synthetic_lookup_val(name: &str, idx: u64, mask: u64) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325_u64;
    for &b in name.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100_0000_01B3);
    }
    let mut z = h ^ idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) & mask
}

pub fn eval_mba_with_tables(
    expr: &MbaExpr,
    env: &[u64],
    width: u8,
    tables: &BTreeMap<String, Vec<u64>>,
) -> u64 {
    let w = width.clamp(1, 64);
    let m = bv_mask(w);
    let val = match expr {
        MbaExpr::Const(c) => *c,
        MbaExpr::Var(id) => env.get(*id).copied().unwrap_or(0),
        MbaExpr::Neg(a) => eval_mba_with_tables(a, env, w, tables).wrapping_neg(),
        MbaExpr::Not(a) => !eval_mba_with_tables(a, env, w, tables),
        MbaExpr::Add(a, b) => eval_mba_with_tables(a, env, w, tables)
            .wrapping_add(eval_mba_with_tables(b, env, w, tables)),
        MbaExpr::Sub(a, b) => eval_mba_with_tables(a, env, w, tables)
            .wrapping_sub(eval_mba_with_tables(b, env, w, tables)),
        MbaExpr::Mul(a, b) => eval_mba_with_tables(a, env, w, tables)
            .wrapping_mul(eval_mba_with_tables(b, env, w, tables)),
        MbaExpr::And(a, b) => {
            eval_mba_with_tables(a, env, w, tables) & eval_mba_with_tables(b, env, w, tables)
        }
        MbaExpr::Or(a, b) => {
            eval_mba_with_tables(a, env, w, tables) | eval_mba_with_tables(b, env, w, tables)
        }
        MbaExpr::Xor(a, b) => {
            eval_mba_with_tables(a, env, w, tables) ^ eval_mba_with_tables(b, env, w, tables)
        }
        MbaExpr::Shl(a, sh) => {
            if *sh >= w {
                0
            } else {
                eval_mba_with_tables(a, env, w, tables) << sh
            }
        }
        MbaExpr::LShr(a, sh) => {
            if *sh >= w {
                0
            } else {
                eval_mba_with_tables(a, env, w, tables) >> sh
            }
        }
        MbaExpr::Lookup(name, idx) => {
            let iv = eval_mba_with_tables(idx, env, w, tables);
            if let Some(tbl) = tables.get(name)
                && !tbl.is_empty()
            {
                let pos = if tbl.len().is_power_of_two() {
                    (iv as usize) & (tbl.len() - 1)
                } else {
                    (iv as usize) % tbl.len()
                };
                tbl[pos]
            } else {
                synthetic_lookup_val(name, iv, m)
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
        MbaExpr::Neg(a)
        | MbaExpr::Not(a)
        | MbaExpr::Shl(a, _)
        | MbaExpr::LShr(a, _)
        | MbaExpr::Lookup(_, a) => {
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
        MbaExpr::Lookup(name, a) => MbaExpr::Lookup(name.clone(), Box::new(remap_vars(a, map))),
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

fn build_lookup_ite_tree(
    tbl: &[u64],
    idx_bv: &BvExpr,
    bit: usize,
    base: usize,
    width: u8,
) -> BvExpr {
    if bit == 0 {
        return BvExpr::c(tbl[base], width);
    }
    let half = 1usize << (bit - 1);
    let hi = build_lookup_ite_tree(tbl, idx_bv, bit - 1, base + half, width);
    let lo = build_lookup_ite_tree(tbl, idx_bv, bit - 1, base, width);
    let mask_bit = BvExpr::c(1u64 << (bit - 1), width);
    let cond = BvPred::Ne(
        BvExpr::And(Box::new(idx_bv.clone()), Box::new(mask_bit)),
        BvExpr::c(0, width),
    );
    BvExpr::Ite {
        cond: Box::new(cond),
        then_e: Box::new(hi),
        else_e: Box::new(lo),
    }
}

fn mba_to_bv_with_tables(
    expr: &MbaExpr,
    width: u8,
    tables: &BTreeMap<String, Vec<u64>>,
    uninterp: &mut BTreeMap<(String, MbaExpr), usize>,
    next_uninterp: &mut usize,
) -> BvExpr {
    match expr {
        MbaExpr::Const(c) => BvExpr::c(*c, width),
        MbaExpr::Var(id) => BvExpr::v(*id, width),
        MbaExpr::Neg(a) => BvExpr::Neg(Box::new(mba_to_bv_with_tables(
            a,
            width,
            tables,
            uninterp,
            next_uninterp,
        ))),
        MbaExpr::Not(a) => BvExpr::Not(Box::new(mba_to_bv_with_tables(
            a,
            width,
            tables,
            uninterp,
            next_uninterp,
        ))),
        MbaExpr::Add(a, b) => BvExpr::Add(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::Sub(a, b) => BvExpr::Sub(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::Mul(a, b) => BvExpr::Mul(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::And(a, b) => BvExpr::And(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::Or(a, b) => BvExpr::Or(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::Xor(a, b) => BvExpr::Xor(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(mba_to_bv_with_tables(
                b,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
        ),
        MbaExpr::Shl(a, s) => BvExpr::Shl(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(BvExpr::c(u64::from(*s), width)),
        ),
        MbaExpr::LShr(a, s) => BvExpr::LShr(
            Box::new(mba_to_bv_with_tables(
                a,
                width,
                tables,
                uninterp,
                next_uninterp,
            )),
            Box::new(BvExpr::c(u64::from(*s), width)),
        ),
        MbaExpr::Lookup(name, idx) => {
            if let Some(tbl) = tables.get(name)
                && !tbl.is_empty()
                && tbl.len() <= 256
                && tbl.len().is_power_of_two()
            {
                let idx_bv = mba_to_bv_with_tables(idx, width, tables, uninterp, next_uninterp);
                let bits = tbl.len().trailing_zeros() as usize;
                build_lookup_ite_tree(tbl, &idx_bv, bits, 0, width)
            } else {
                let key = (name.clone(), (*idx.as_ref()).clone());
                let id = *uninterp.entry(key).or_insert_with(|| {
                    let v = *next_uninterp;
                    *next_uninterp += 1;
                    v
                });
                BvExpr::v(id, width)
            }
        }
    }
}

fn mba_pair_to_bv(
    a: &MbaExpr,
    b: &MbaExpr,
    nvars: usize,
    width: u8,
    tables: &BTreeMap<String, Vec<u64>>,
) -> (BvExpr, BvExpr) {
    let mut uninterp = BTreeMap::new();
    let mut next_id = nvars.max(32);
    let ba = mba_to_bv_with_tables(a, width, tables, &mut uninterp, &mut next_id);
    let bb = mba_to_bv_with_tables(b, width, tables, &mut uninterp, &mut next_id);
    (ba, bb)
}

fn concrete_equiv_check_with_tables(
    a: &MbaExpr,
    b: &MbaExpr,
    nvars: usize,
    width: u8,
    tables: &BTreeMap<String, Vec<u64>>,
) -> bool {
    let m = bv_mask(width);
    let mut env = vec![0u64; nvars];
    // Test all Boolean corners when <= 6 vars, or single/pairwise Boolean corners otherwise
    if nvars <= 6 {
        for mask in 0..(1usize << nvars) {
            for (i, slot) in env.iter_mut().enumerate() {
                *slot = if (mask >> i) & 1 != 0 { 1 } else { 0 };
            }
            if eval_mba_with_tables(a, &env, width, tables)
                != eval_mba_with_tables(b, &env, width, tables)
            {
                return false;
            }
        }
    } else {
        for i in 0..nvars {
            env.fill(0);
            env[i] = 1;
            if eval_mba_with_tables(a, &env, width, tables)
                != eval_mba_with_tables(b, &env, width, tables)
            {
                return false;
            }
            for j in (i + 1)..nvars {
                env[j] = 1;
                if eval_mba_with_tables(a, &env, width, tables)
                    != eval_mba_with_tables(b, &env, width, tables)
                {
                    return false;
                }
                env[j] = 0;
            }
        }
    }
    let corners: [u64; 6] = [0, 1, 2, m, m >> 1, 0xA55A_A55A_A55A_A55A & m];
    for &c in &corners {
        env.fill(c);
        if eval_mba_with_tables(a, &env, width, tables)
            != eval_mba_with_tables(b, &env, width, tables)
        {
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
        if eval_mba_with_tables(a, &env, width, tables)
            != eval_mba_with_tables(b, &env, width, tables)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
fn concrete_equiv_check(a: &MbaExpr, b: &MbaExpr, nvars: usize, width: u8) -> bool {
    concrete_equiv_check_with_tables(a, b, nvars, width, &BTreeMap::new())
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

    let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms.clamp(100, 10_000));
    let (candidate, tag) = simplify_normalized(&normalized, vars.len(), w, cfg, deadline);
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
    if !concrete_equiv_check_with_tables(&normalized, &candidate, vars.len(), w, &cfg.sbox_tables) {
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
            | "anf_gf2"
            | "algebraic_identity"
            | "constant_fold"
    );
    let eff_sbox_bits = if w <= 8 {
        Some(w)
    } else {
        var0_low_bits_bound(&normalized)
            .zip(var0_low_bits_bound(&candidate))
            .map(|(a, b)| a.max(b))
    };
    let verified = if trusted_algebraic {
        true
    } else if tag == "sbox_lookup_reduce"
        && vars.len() == 1
        && !cfg.sbox_tables.is_empty()
        && let Some(bw) = eff_sbox_bits
        && bw <= 8
    {
        // Exact exhaustive verification over all 2^bw low-bit inputs (plus high-bit independence if w > bw).
        let prefixes: &[u64] = if w > bw {
            let hi_mask = !((1u64 << bw) - 1);
            &[0u64, 0x1234_5600u64 & hi_mask, hi_mask]
        } else {
            &[0u64]
        };
        prefixes.iter().all(|&hi| {
            (0u64..(1u64 << bw)).all(|x| {
                eval_mba_with_tables(&normalized, &[hi | x], w, &cfg.sbox_tables)
                    == eval_mba_with_tables(&candidate, &[hi | x], w, &cfg.sbox_tables)
            })
        })
    } else {
        let (bv_orig, bv_cand) =
            mba_pair_to_bv(&normalized, &candidate, vars.len(), w, &cfg.sbox_tables);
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
    deadline: Instant,
) -> (MbaExpr, &'static str) {
    // 1. Bottom-up algebraic + child-level SiMBA + GAMBA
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

    // 1b. S-box / Lookup algebraic reduction (affine unwrapping, inverse cancellation, inner simplification)
    if Instant::now() < deadline
        && has_lookup(&best)
        && let Some(sbox_red) = simplify_sbox_lookup(&best, nvars, width, cfg, deadline)
        && sbox_red.cost() < best.cost()
    {
        best = sbox_red;
        best_tag = "sbox_lookup_reduce";
    }

    // 2. Whole-expression SiMBA linear MBA synthesis (<= 5 vars)
    if nvars <= 5
        && is_linear_mba(&best, width)
        && let Some(simba) = simba_synthesize(&best, nvars, width)
        && simba.cost() < best.cost()
    {
        best = simba;
        best_tag = "simba_linear";
    }

    // 2b. Constant-abstracted linear MBA synthesis (<= 5 total vars)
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

    // 2c. Connected-component & small-clique linear partitioning (arbitrary arity up to 16+ vars)
    if Instant::now() < deadline
        && let Some(part) = simba_partition_linear(&best, width, cfg, deadline)
        && part.cost() < best.cost()
    {
        best = part;
        best_tag = "simba_partition";
    }

    // 2d. GF(2) Zhegalkin ANF synthesis for pure bitwise MBAs up to 12 vars
    if Instant::now() < deadline
        && nvars <= 12
        && is_pure_uniform_bitwise(&best, width)
        && let Some(anf) = simplify_anf(&best, nvars, width)
        && anf.cost() < best.cost()
    {
        best = anf;
        best_tag = "anf_gf2";
    }

    // 3. GAMBA polynomial normalization modulo 2^w (up to 16 vars, plus abstracted bitwise/lookup atoms)
    if is_polynomial_mba(&best)
        && let Some(poly) = simplify_polynomial(&best, nvars, width)
        && poly.cost() < best.cost()
    {
        best = poly;
        best_tag = "gamba_polynomial";
    } else if Instant::now() < deadline
        && let Some(poly_abs) = simplify_polynomial_abstracted(&best, width, cfg)
        && poly_abs.cost() < best.cost()
    {
        best = poly_abs;
        best_tag = "gamba_polynomial";
    }

    // 3b. Permutation-polynomial composition/inverse decomposition mod 2^w
    if Instant::now() < deadline
        && let Some(perm_red) = simplify_permutation_poly_mba(&best, nvars, width, cfg, deadline)
        && perm_red.cost() < best.cost()
    {
        best = perm_red;
        best_tag = "gamba_polynomial";
    }

    // 4. Recursive variable splitting for coupled 6..16 variable MBAs
    if Instant::now() < deadline
        && (6..=16).contains(&nvars)
        && best.cost() >= 5
        && let Some(split_res) = simplify_recursive_var_split(&best, nvars, width, cfg, deadline, 0)
        && split_res.cost() < best.cost()
    {
        best = split_res;
        best_tag = "var_split_linear";
    }

    // 4b. Coupled nonlinear mixed-shift / bitwise 2-adic basis solver (strictly SMT/Z3 proven)
    if Instant::now() < deadline
        && nvars <= 4
        && best.cost() >= 5
        && !has_lookup(&best)
        && has_shift(&best)
        && let Some(ms_res) = simplify_mixed_shift_2adic(&best, nvars, width, cfg, deadline)
        && ms_res.cost() < best.cost()
    {
        best = ms_res;
        best_tag = "mba_2adic_smt_proven";
    }

    // 4c. Bounded e-graph / equality saturation for nested nonlinear MBA expressions
    if Instant::now() < deadline
        && best.cost() >= 4
        && !has_lookup(&best)
        && let Some(eg_res) = crate::mba_egraph::egraph_simplify(&best, width, deadline)
    {
        let mut refined = simplify_bottom_up(&eg_res, width, cfg);
        if is_polynomial_mba(&refined)
            && let Some(poly) = simplify_polynomial(&refined, nvars, width)
            && poly.cost() < refined.cost()
        {
            refined = simplify_bottom_up(&poly, width, cfg);
        }
        if refined.cost() < best.cost() {
            best = refined;
            best_tag = "egraph_smt_verified";
        }
    }

    // 5. Bounded CEGIS synthesis over modular arithmetic/bitwise/S-box basis (guarded by SMT/Z3)
    if cfg.enable_cegis
        && Instant::now() < deadline
        && best.cost() >= 5
        && nvars <= cfg.max_vars.min(16)
        && let Some(cegis_res) = cegis_synthesize(&best, nvars, width, cfg, deadline)
        && cegis_res.cost() < best.cost()
    {
        best = cegis_res;
        best_tag = "cegis_smt_verified";
    }

    // Final bottom-up cleanup pass
    let final_bu = simplify_bottom_up(&best, width, cfg);
    if final_bu.cost() < best.cost()
        && concrete_equiv_check_with_tables(&best, &final_bu, nvars, width, &cfg.sbox_tables)
    {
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
        MbaExpr::Lookup(name, idx) => {
            let idx = simplify_bottom_up(idx, width, cfg);
            if let MbaExpr::Const(iv) = idx
                && let Some(tbl) = cfg.sbox_tables.get(name)
                && !tbl.is_empty()
            {
                let pos = if tbl.len().is_power_of_two() {
                    (iv as usize) & (tbl.len() - 1)
                } else {
                    (iv as usize) % tbl.len()
                };
                return c(tbl[pos]);
            }
            if let MbaExpr::Lookup(inner_name, inner_idx) = &idx
                && let (Some(outer_tbl), Some(inner_tbl)) =
                    (cfg.sbox_tables.get(name), cfg.sbox_tables.get(inner_name))
                && !outer_tbl.is_empty()
                && outer_tbl.len() == inner_tbl.len()
                && outer_tbl.len().is_power_of_two()
                && usize::from(width) <= 16
                && outer_tbl.len() == (1usize << width)
                && (0..inner_tbl.len()).all(|i| {
                    let y = (inner_tbl[i] as usize) & (outer_tbl.len() - 1);
                    (outer_tbl[y] & m) == (i as u64 & m)
                })
            {
                return (*inner_idx.as_ref()).clone();
            }
            MbaExpr::Lookup(name.clone(), Box::new(idx))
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
    if vars.len() <= cfg.max_vars.min(5) && simplified.cost() >= 3 && !has_lookup(&simplified) {
        let var_list: Vec<usize> = vars.iter().copied().collect();
        let fwd: BTreeMap<usize, usize> =
            var_list.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let rev: BTreeMap<usize, usize> =
            var_list.iter().enumerate().map(|(i, &v)| (i, v)).collect();
        let norm = remap_vars(&simplified, &fwd);
        if is_linear_mba(&norm, width) {
            if let Some(simba) = simba_synthesize(&norm, var_list.len(), width)
                && simba.cost() < norm.cost()
                && concrete_equiv_check_with_tables(
                    &norm,
                    &simba,
                    var_list.len(),
                    width,
                    &cfg.sbox_tables,
                )
            {
                return remap_vars(&simba, &rev);
            }
        } else if let Some(csimba) = simba_with_const_abstraction(&norm, var_list.len(), 5, width)
            && csimba.cost() < norm.cost()
            && concrete_equiv_check_with_tables(
                &norm,
                &csimba,
                var_list.len(),
                width,
                &cfg.sbox_tables,
            )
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
        MbaExpr::Neg(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) | MbaExpr::Lookup(_, a) => {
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
        MbaExpr::Lookup(name, a) => MbaExpr::Lookup(
            name.clone(),
            Box::new(replace_consts_with_vars(a, mask, false, map, base_var)),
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
        MbaExpr::Lookup(name, a) => MbaExpr::Lookup(
            name.clone(),
            Box::new(substitute_vars_back(a, base_var, consts)),
        ),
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
    (restored.cost() < expr.cost()
        && concrete_equiv_check_with_tables(expr, &restored, nvars, width, &BTreeMap::new()))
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

fn simba_partition_linear(
    expr: &MbaExpr,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
) -> Option<MbaExpr> {
    let m = bv_mask(width);
    let mut terms = Vec::new();
    let mut const_sum = 0u64;
    flatten_additive_terms(expr, 1, width, &mut terms, &mut const_sum);
    if terms.len() < 2 || terms.len() > 256 {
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

    // If all terms form a single coupled component (e.g. a 12-var chain `(x0,x1)+(x1,x2)+...`),
    // greedily cluster terms into <= 5-var overlapping cliques and simplify each clique.
    let clusters: Vec<Vec<usize>> = if groups.len() >= 2 {
        groups.into_values().collect()
    } else {
        let mut by_var_set: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
        for (i, vs) in term_vars.iter().enumerate() {
            let key: Vec<usize> = vs.iter().copied().collect();
            by_var_set.entry(key).or_default().push(i);
        }
        let mut clique_list: Vec<(BTreeSet<usize>, Vec<usize>)> = Vec::new();
        for (k, idxs) in by_var_set {
            let vset: BTreeSet<usize> = k.into_iter().collect();
            if let Some((cv, ci)) = clique_list.iter_mut().find(|(cv, _)| {
                let mut u = cv.clone();
                u.extend(&vset);
                u.len() <= 5 && vset.iter().any(|v| cv.contains(v))
            }) {
                cv.extend(vset);
                ci.extend(idxs);
            } else {
                clique_list.push((vset, idxs));
            }
        }
        if clique_list.len() < 2 {
            return None;
        }
        clique_list.into_iter().map(|(_, idxs)| idxs).collect()
    };

    let mut total_vars: BTreeSet<usize> = BTreeSet::new();
    for vs in &term_vars {
        total_vars.extend(vs);
    }

    let mut acc = MbaExpr::Const(const_sum & m);
    let mut any_improved = false;
    for idxs in clusters {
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
                && concrete_equiv_check_with_tables(
                    &norm,
                    &chosen,
                    vlist.len(),
                    width,
                    &cfg.sbox_tables,
                )
            {
                any_improved = true;
                comp_expr = remap_vars(&chosen, &rev);
            }
        } else if comp_vars.len() < total_vars.len() && Instant::now() < deadline {
            let vlist: Vec<usize> = comp_vars.iter().copied().collect();
            let fwd: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (v, i)).collect();
            let rev: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (i, v)).collect();
            let norm = remap_vars(&comp_expr, &fwd);
            let (chosen, _) = simplify_normalized(&norm, vlist.len(), width, cfg, deadline);
            if chosen.cost() < norm.cost()
                && concrete_equiv_check_with_tables(
                    &norm,
                    &chosen,
                    vlist.len(),
                    width,
                    &cfg.sbox_tables,
                )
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
            if total_deg > 6 {
                return None;
            }
            out.push((va, sum));
            i += 1;
            j += 1;
        } else if va < vb {
            total_deg = total_deg.saturating_add(pa);
            if total_deg > 6 {
                return None;
            }
            out.push((va, pa));
            i += 1;
        } else {
            total_deg = total_deg.saturating_add(pb);
            if total_deg > 6 {
                return None;
            }
            out.push((vb, pb));
            j += 1;
        }
    }
    for &(v, p) in &a[i..] {
        total_deg = total_deg.saturating_add(p);
        if total_deg > 6 {
            return None;
        }
        out.push((v, p));
    }
    for &(v, p) in &b[j..] {
        total_deg = total_deg.saturating_add(p);
        if total_deg > 6 {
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
    if out.len() > 256 { None } else { Some(out) }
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
// Permutation-Polynomial Decomposition (mod 2^w) & Coupled Shift Solver
// ============================================================================

fn has_shift(expr: &MbaExpr) -> bool {
    match expr {
        MbaExpr::Shl(_, _) | MbaExpr::LShr(_, _) => true,
        MbaExpr::Const(_) | MbaExpr::Var(_) => false,
        MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Lookup(_, a) => has_shift(a),
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::And(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => has_shift(a) || has_shift(b),
    }
}

/// Rivest's theorem criterion for `P(t) = sum c_k t^k (mod 2^w)` to be a permutation polynomial.
pub fn is_permutation_poly(coeffs: &[u64]) -> bool {
    if coeffs.len() < 2 || (coeffs[1] & 1) == 0 {
        return false;
    }
    let even_sum: u64 = coeffs
        .iter()
        .enumerate()
        .skip(2)
        .filter(|(k, _)| k % 2 == 0)
        .fold(0u64, |acc, (_, &c)| acc.wrapping_add(c));
    let odd_sum: u64 = coeffs
        .iter()
        .enumerate()
        .skip(3)
        .filter(|(k, _)| k % 2 == 1)
        .fold(0u64, |acc, (_, &c)| acc.wrapping_add(c));
    (even_sum & 1) == 0 && (odd_sum & 1) == 0
}

fn falling_factorial_poly(deg: usize, width: u8) -> Vec<u64> {
    let m = bv_mask(width);
    let mut poly = vec![1u64 & m];
    for j in 0..deg {
        let shift_j = (j as u64) & m;
        let mut next = vec![0u64; poly.len() + 1];
        for (k, &ck) in poly.iter().enumerate() {
            let sub = ck.wrapping_mul(shift_j) & m;
            next[k] = next[k].wrapping_sub(sub) & m;
            next[k + 1] = next[k + 1].wrapping_add(ck) & m;
        }
        poly = next;
    }
    poly
}

/// Reduce univariate polynomial modulo the Kempner null polynomial ideal on `Z / 2^w Z`.
pub fn reduce_poly_mod_null_ideal(coeffs: &mut Vec<u64>, width: u8) {
    let w = u32::from(width.clamp(1, 64));
    let m = bv_mask(width);
    for c in coeffs.iter_mut() {
        *c &= m;
    }
    let max_d = coeffs.len().saturating_sub(1);
    for d in (2..=max_d).rev() {
        let mut v2_fact = 0u32;
        let mut t = d as u32;
        while t >= 2 {
            t /= 2;
            v2_fact += t;
        }
        if v2_fact == 0 {
            continue;
        }
        let exp = w.saturating_sub(v2_fact);
        let modulus = if exp >= w { 0 } else { 1u64 << exp };
        let cd = coeffs[d] & m;
        let excess = if exp == 0 {
            cd
        } else if modulus == 0 {
            0
        } else {
            cd & !(modulus - 1)
        };
        if excess != 0 {
            let ff = falling_factorial_poly(d, width);
            for (k, &fk) in ff.iter().enumerate() {
                if k < coeffs.len() {
                    let sub = excess.wrapping_mul(fk) & m;
                    coeffs[k] = coeffs[k].wrapping_sub(sub) & m;
                }
            }
        }
    }
    while coeffs.last().copied() == Some(0) {
        coeffs.pop();
    }
}

fn uni_poly_add(a: &[u64], b: &[u64], sign: i64, width: u8) -> Vec<u64> {
    let m = bv_mask(width);
    let len = a.len().max(b.len());
    let mut out = vec![0u64; len];
    for (i, slot) in out.iter_mut().enumerate() {
        let va = a.get(i).copied().unwrap_or(0);
        let vb = b.get(i).copied().unwrap_or(0);
        *slot = if sign >= 0 {
            va.wrapping_add(vb) & m
        } else {
            va.wrapping_sub(vb) & m
        };
    }
    while out.last().copied() == Some(0) {
        out.pop();
    }
    out
}

fn uni_poly_mul_trunc(a: &[u64], b: &[u64], width: u8, max_deg: usize) -> Vec<u64> {
    let m = bv_mask(width);
    let mut out = vec![0u64; (a.len() + b.len()).min(max_deg + 1)];
    for (i, &ca) in a.iter().enumerate() {
        if ca == 0 || i > max_deg {
            continue;
        }
        for (j, &cb) in b.iter().enumerate() {
            if cb == 0 || i + j > max_deg {
                continue;
            }
            let prod = ca.wrapping_mul(cb) & m;
            out[i + j] = out[i + j].wrapping_add(prod) & m;
        }
    }
    reduce_poly_mod_null_ideal(&mut out, width);
    out
}

/// Evaluate univariate composition `P(Q(t)) mod (2^width, null_ideal)` cleanly.
pub fn compose_uni_poly(p: &[u64], q: &[u64], width: u8, max_deg: usize) -> Option<Vec<u64>> {
    if p.is_empty() {
        return Some(Vec::new());
    }
    if q.len()
        .saturating_sub(1)
        .saturating_mul(p.len().saturating_sub(1))
        > max_deg * 4
    {
        return None;
    }
    let m = bv_mask(width);
    let mut acc: Vec<u64> = Vec::new();
    for &c in p.iter().rev() {
        acc = uni_poly_mul_trunc(&acc, q, width, max_deg);
        let c_m = c & m;
        if c_m != 0 {
            if acc.is_empty() {
                acc.push(c_m);
            } else {
                acc[0] = acc[0].wrapping_add(c_m) & m;
            }
        }
        reduce_poly_mod_null_ideal(&mut acc, width);
    }
    Some(acc)
}

fn uni_poly_deriv(p: &[u64], width: u8) -> Vec<u64> {
    let m = bv_mask(width);
    if p.len() <= 1 {
        return Vec::new();
    }
    let mut out = vec![0u64; p.len() - 1];
    for (k, &c) in p.iter().enumerate().skip(1) {
        out[k - 1] = c.wrapping_mul(k as u64) & m;
    }
    while out.last().copied() == Some(0) {
        out.pop();
    }
    out
}

/// Invert permutation polynomial `P(t)` modulo `2^width` via coupled 2-adic Newton-Hensel lifting.
pub fn invert_permutation_poly(p: &[u64], width: u8, max_deg: usize) -> Option<Vec<u64>> {
    if !is_permutation_poly(p) {
        return None;
    }
    let m = bv_mask(width);
    let inv_c1 = mod_inverse_odd(p[1], width);
    let c0 = p[0] & m;
    let mut q = vec![c0.wrapping_neg().wrapping_mul(inv_c1) & m, inv_c1];
    let mut r = vec![inv_c1];
    let p_prime = uni_poly_deriv(p, width);

    for _step in 0..8 {
        let comp = compose_uni_poly(p, &q, width, max_deg)?;
        let err = uni_poly_add(&comp, &[0, 1], -1, width);
        if err.is_empty() {
            return Some(q);
        }
        let pq_prime = compose_uni_poly(&p_prime, &q, width, max_deg)?;
        let pqr = uni_poly_mul_trunc(&pq_prime, &r, width, max_deg);
        let two_minus = uni_poly_add(&[2u64 & m], &pqr, -1, width);
        r = uni_poly_mul_trunc(&r, &two_minus, width, max_deg);
        let delta = uni_poly_mul_trunc(&err, &r, width, max_deg);
        q = uni_poly_add(&q, &delta, -1, width);
        reduce_poly_mod_null_ideal(&mut q, width);
    }

    let check = compose_uni_poly(p, &q, width, max_deg)?;
    if check == vec![0u64, 1u64] {
        Some(q)
    } else {
        None
    }
}

fn to_uni_poly_of_atom(
    expr: &MbaExpr,
    target: &MbaExpr,
    width: u8,
    max_deg: usize,
) -> Option<Vec<u64>> {
    let m = bv_mask(width);
    if expr == target {
        return Some(vec![0, 1 & m]);
    }
    match expr {
        MbaExpr::Const(c) => {
            let v = *c & m;
            Some(if v == 0 { Vec::new() } else { vec![v] })
        }
        MbaExpr::Neg(a) => Some(uni_poly_add(
            &[],
            &to_uni_poly_of_atom(a, target, width, max_deg)?,
            -1,
            width,
        )),
        MbaExpr::Not(a) => {
            let pa = to_uni_poly_of_atom(a, target, width, max_deg)?;
            Some(uni_poly_add(&[m], &pa, -1, width))
        }
        MbaExpr::Shl(a, s) => {
            if *s >= width {
                return Some(Vec::new());
            }
            let pa = to_uni_poly_of_atom(a, target, width, max_deg)?;
            Some(uni_poly_mul_trunc(&pa, &[(1u64 << s) & m], width, max_deg))
        }
        MbaExpr::Add(a, b) => Some(uni_poly_add(
            &to_uni_poly_of_atom(a, target, width, max_deg)?,
            &to_uni_poly_of_atom(b, target, width, max_deg)?,
            1,
            width,
        )),
        MbaExpr::Sub(a, b) => Some(uni_poly_add(
            &to_uni_poly_of_atom(a, target, width, max_deg)?,
            &to_uni_poly_of_atom(b, target, width, max_deg)?,
            -1,
            width,
        )),
        MbaExpr::Mul(a, b) => Some(uni_poly_mul_trunc(
            &to_uni_poly_of_atom(a, target, width, max_deg)?,
            &to_uni_poly_of_atom(b, target, width, max_deg)?,
            width,
            max_deg,
        )),
        _ => None,
    }
}

fn build_uni_poly_expr(coeffs: &[u64], inner: &MbaExpr, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    if coeffs.is_empty() {
        return MbaExpr::Const(0);
    }
    if coeffs.len() == 1 {
        return MbaExpr::Const(coeffs[0] & m);
    }
    let mut acc = MbaExpr::Const(0);
    for (deg, &coeff) in coeffs.iter().enumerate() {
        let c = coeff & m;
        if c == 0 {
            continue;
        }
        let term = if deg == 0 {
            MbaExpr::Const(c)
        } else {
            let mut pow = inner.clone();
            for _ in 1..deg {
                pow = MbaExpr::Mul(Box::new(pow), Box::new(inner.clone()));
            }
            scale_expr(pow, c, width)
        };
        acc = combine_sum(acc, term, width);
    }
    acc
}

fn collect_subexpr_counts(e: &MbaExpr, counts: &mut BTreeMap<MbaExpr, usize>) {
    *counts.entry(e.clone()).or_default() += 1;
    match e {
        MbaExpr::Const(_) | MbaExpr::Var(_) => {}
        MbaExpr::Neg(a)
        | MbaExpr::Not(a)
        | MbaExpr::Shl(a, _)
        | MbaExpr::LShr(a, _)
        | MbaExpr::Lookup(_, a) => collect_subexpr_counts(a, counts),
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::And(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => {
            collect_subexpr_counts(a, counts);
            collect_subexpr_counts(b, counts);
        }
    }
}

fn simplify_permutation_poly_mba(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
) -> Option<MbaExpr> {
    if Instant::now() >= deadline {
        return None;
    }
    let max_deg = 72usize;
    let mut counts = BTreeMap::new();
    collect_subexpr_counts(expr, &mut counts);
    let mut cands: Vec<(usize, MbaExpr)> = counts
        .into_iter()
        .filter(|(e, cnt)| {
            !matches!(e, MbaExpr::Const(_))
                && (*cnt >= 2 || (nvars == 1 && matches!(e, MbaExpr::Var(0))))
        })
        .map(|(e, cnt)| (cnt, e))
        .collect();
    cands.sort_by_key(|(cnt, e)| (std::cmp::Reverse(*cnt), e.cost()));

    for (_, atom) in cands.iter().take(24) {
        if Instant::now() >= deadline {
            break;
        }
        let Some(mut coeffs) = to_uni_poly_of_atom(expr, atom, width, max_deg) else {
            continue;
        };
        reduce_poly_mod_null_ideal(&mut coeffs, width);
        let simp_atom = simplify_bottom_up(atom, width, cfg);
        let rebuilt = build_uni_poly_expr(&coeffs, &simp_atom, width);
        let cleaned = simplify_bottom_up(&rebuilt, width, cfg);
        if cleaned.cost() < expr.cost() {
            return Some(cleaned);
        }
    }

    None
}

fn simplify_mixed_shift_2adic(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
) -> Option<MbaExpr> {
    if !(1..=4).contains(&nvars) || nvars > 4 {
        return None;
    }
    fn collect_shifts(e: &MbaExpr, out: &mut BTreeSet<u8>) {
        match e {
            MbaExpr::Shl(a, s) | MbaExpr::LShr(a, s) => {
                out.insert(*s);
                collect_shifts(a, out);
            }
            MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Lookup(_, a) => collect_shifts(a, out),
            MbaExpr::Add(a, b)
            | MbaExpr::Sub(a, b)
            | MbaExpr::Mul(a, b)
            | MbaExpr::And(a, b)
            | MbaExpr::Or(a, b)
            | MbaExpr::Xor(a, b) => {
                collect_shifts(a, out);
                collect_shifts(b, out);
            }
            _ => {}
        }
    }

    let mut shifts = BTreeSet::new();
    collect_shifts(expr, &mut shifts);
    let mut basis = vec![MbaExpr::Const(1)];
    for i in 0..nvars {
        let xi = MbaExpr::Var(i);
        basis.push(xi.clone());
        for &s in shifts.iter().take(4) {
            if s > 0 && s < width {
                basis.push(MbaExpr::LShr(Box::new(xi.clone()), s));
                basis.push(MbaExpr::Shl(Box::new(xi.clone()), s));
            }
        }
    }
    for i in 0..nvars {
        for j in (i + 1)..nvars {
            let xi = MbaExpr::Var(i);
            let xj = MbaExpr::Var(j);
            basis.push(MbaExpr::Xor(Box::new(xi.clone()), Box::new(xj.clone())));
            basis.push(MbaExpr::And(Box::new(xi.clone()), Box::new(xj.clone())));
            basis.push(MbaExpr::Or(Box::new(xi.clone()), Box::new(xj.clone())));
            basis.push(MbaExpr::Mul(Box::new(xi), Box::new(xj)));
        }
    }
    let ncols = basis.len();
    if ncols > 32 {
        return None;
    }
    let nrows = (ncols + 8).max(24);
    let mut mat = Vec::with_capacity(nrows);
    let mut rhs = Vec::with_capacity(nrows);
    let m = bv_mask(width);
    let mut seed = 0x517c_c1b7_2722_0a95_u64;
    for r in 0..nrows {
        if Instant::now() >= deadline {
            return None;
        }
        let mut env = vec![0u64; nvars];
        for (i, e) in env.iter_mut().enumerate() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407 ^ (r as u64) ^ ((i as u64) << 16));
            *e = match r {
                0 => 0,
                1 => m,
                2 => 1,
                _ => seed & m,
            };
        }
        let row: Vec<u64> = basis
            .iter()
            .map(|b| eval_mba_with_tables(b, &env, width, &cfg.sbox_tables) & m)
            .collect();
        rhs.push(eval_mba_with_tables(expr, &env, width, &cfg.sbox_tables) & m);
        mat.push(row);
    }

    let coeffs = solve_linear_mod_pow2(mat, rhs, ncols, width)?;
    let mut acc = MbaExpr::Const(0);
    for (coeff, b) in coeffs.into_iter().zip(basis) {
        let c = coeff & m;
        if c == 0 {
            continue;
        }
        let term = if matches!(b, MbaExpr::Const(1)) {
            MbaExpr::Const(c)
        } else {
            scale_expr(b, c, width)
        };
        acc = combine_sum(acc, term, width);
    }
    let cleaned = simplify_bottom_up(&acc, width, cfg);
    if cleaned.cost() < expr.cost()
        && concrete_equiv_check_with_tables(expr, &cleaned, nvars, width, &cfg.sbox_tables)
    {
        Some(cleaned)
    } else {
        None
    }
}

// ============================================================================
// Abstracted Poly, ANF/GF(2), Var-Splitting, S-Box, CEGIS Engines
// ============================================================================

fn var0_low_bits_bound(expr: &MbaExpr) -> Option<u8> {
    match expr {
        MbaExpr::Const(_) => Some(0),
        MbaExpr::Var(0) => None,
        MbaExpr::Var(_) => None,
        MbaExpr::And(a, b) => match (a.as_ref(), b.as_ref()) {
            (MbaExpr::Var(0), MbaExpr::Const(m)) | (MbaExpr::Const(m), MbaExpr::Var(0)) => {
                if *m <= 0xFF {
                    Some((64 - m.leading_zeros()) as u8)
                } else {
                    None
                }
            }
            _ => Some(var0_low_bits_bound(a)?.max(var0_low_bits_bound(b)?)),
        },
        MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
            var0_low_bits_bound(a)
        }
        MbaExpr::Lookup(_, a) => var0_low_bits_bound(a),
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => Some(var0_low_bits_bound(a)?.max(var0_low_bits_bound(b)?)),
    }
}

fn has_lookup(expr: &MbaExpr) -> bool {
    match expr {
        MbaExpr::Lookup(_, _) => true,
        MbaExpr::Const(_) | MbaExpr::Var(_) => false,
        MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
            has_lookup(a)
        }
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::And(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => has_lookup(a) || has_lookup(b),
    }
}

fn abstract_non_poly_atoms(
    expr: &MbaExpr,
    atoms: &mut Vec<MbaExpr>,
    atom_map: &mut BTreeMap<MbaExpr, usize>,
    base_var: usize,
) -> MbaExpr {
    match expr {
        MbaExpr::Const(_) | MbaExpr::Var(_) => expr.clone(),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(abstract_non_poly_atoms(
            a, atoms, atom_map, base_var,
        ))),
        MbaExpr::Shl(a, s) => MbaExpr::Shl(
            Box::new(abstract_non_poly_atoms(a, atoms, atom_map, base_var)),
            *s,
        ),
        MbaExpr::Add(a, b) => MbaExpr::Add(
            Box::new(abstract_non_poly_atoms(a, atoms, atom_map, base_var)),
            Box::new(abstract_non_poly_atoms(b, atoms, atom_map, base_var)),
        ),
        MbaExpr::Sub(a, b) => MbaExpr::Sub(
            Box::new(abstract_non_poly_atoms(a, atoms, atom_map, base_var)),
            Box::new(abstract_non_poly_atoms(b, atoms, atom_map, base_var)),
        ),
        MbaExpr::Mul(a, b) => MbaExpr::Mul(
            Box::new(abstract_non_poly_atoms(a, atoms, atom_map, base_var)),
            Box::new(abstract_non_poly_atoms(b, atoms, atom_map, base_var)),
        ),
        _ => {
            if let Some(&slot) = atom_map.get(expr) {
                MbaExpr::Var(base_var + slot)
            } else {
                let slot = atoms.len();
                atoms.push(expr.clone());
                atom_map.insert(expr.clone(), slot);
                MbaExpr::Var(base_var + slot)
            }
        }
    }
}

fn restore_abstracted_atoms(expr: &MbaExpr, base_var: usize, atoms: &[MbaExpr]) -> MbaExpr {
    match expr {
        MbaExpr::Var(id) if *id >= base_var => atoms
            .get(*id - base_var)
            .cloned()
            .unwrap_or_else(|| expr.clone()),
        MbaExpr::Const(_) | MbaExpr::Var(_) => expr.clone(),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(restore_abstracted_atoms(a, base_var, atoms))),
        MbaExpr::Not(a) => MbaExpr::Not(Box::new(restore_abstracted_atoms(a, base_var, atoms))),
        MbaExpr::Shl(a, s) => {
            MbaExpr::Shl(Box::new(restore_abstracted_atoms(a, base_var, atoms)), *s)
        }
        MbaExpr::LShr(a, s) => {
            MbaExpr::LShr(Box::new(restore_abstracted_atoms(a, base_var, atoms)), *s)
        }
        MbaExpr::Lookup(name, a) => MbaExpr::Lookup(
            name.clone(),
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
        ),
        MbaExpr::Add(a, b) => MbaExpr::Add(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
        MbaExpr::Sub(a, b) => MbaExpr::Sub(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
        MbaExpr::Mul(a, b) => MbaExpr::Mul(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
        MbaExpr::And(a, b) => MbaExpr::And(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
        MbaExpr::Or(a, b) => MbaExpr::Or(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
        MbaExpr::Xor(a, b) => MbaExpr::Xor(
            Box::new(restore_abstracted_atoms(a, base_var, atoms)),
            Box::new(restore_abstracted_atoms(b, base_var, atoms)),
        ),
    }
}

/// Normalize mixed polynomials containing bitwise or Lookup subtrees by abstracting non-poly atoms.
fn simplify_polynomial_abstracted(expr: &MbaExpr, width: u8, cfg: &MbaConfig) -> Option<MbaExpr> {
    let mut vars = BTreeSet::new();
    collect_vars(expr, &mut vars);
    let base_var = vars.iter().next_back().map_or(0, |&v| v + 1);
    let mut atoms = Vec::new();
    let mut atom_map = BTreeMap::new();
    let lifted = abstract_non_poly_atoms(expr, &mut atoms, &mut atom_map, base_var);
    if atoms.is_empty() && is_polynomial_mba(&lifted) {
        return None;
    }
    let poly = simplify_polynomial(&lifted, base_var + atoms.len(), width)?;
    let restored = restore_abstracted_atoms(&poly, base_var, &atoms);
    let bu = simplify_bottom_up(&restored, width, cfg);
    let chosen = if bu.cost() < restored.cost() {
        bu
    } else {
        restored
    };
    (chosen.cost() < expr.cost()).then_some(chosen)
}

/// Exact GF(2) Zhegalkin ANF reduction for pure bitwise expressions up to 12 variables.
fn simplify_anf(expr: &MbaExpr, nvars: usize, width: u8) -> Option<MbaExpr> {
    if nvars > 12 {
        return None;
    }
    let m = bv_mask(width);
    let size = 1usize << nvars;
    let mut anf = vec![false; size];
    let mut env = vec![0u64; nvars];
    for (mask, slot) in anf.iter_mut().enumerate() {
        for (i, e) in env.iter_mut().enumerate() {
            *e = if (mask >> i) & 1 != 0 { m } else { 0 };
        }
        *slot = (eval_mba(expr, &env, width) & 1) != 0;
    }
    for i in 0..nvars {
        let bit = 1usize << i;
        for mask in 0..size {
            if (mask & bit) != 0 {
                anf[mask] ^= anf[mask ^ bit];
            }
        }
    }
    let mut acc: Option<MbaExpr> = anf[0].then_some(MbaExpr::Const(m));
    for (mask, &is_set) in anf.iter().enumerate().skip(1) {
        if !is_set {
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
        if let Some(term) = conj {
            acc = Some(match acc {
                None => term,
                Some(prev) => MbaExpr::Xor(Box::new(prev), Box::new(term)),
            });
        }
    }
    let cand = acc.unwrap_or(MbaExpr::Const(0));
    (cand.cost() < expr.cost()).then_some(cand)
}

/// Simplify expressions containing S-box / Lookup nodes (recursive inner simplification,
/// outer/inner affine unwrapping, inverse-table cancellation, and small-table template matching).
fn simplify_sbox_lookup(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
) -> Option<MbaExpr> {
    // 1. Simplify indices inside every Lookup node first
    fn simplify_indices(e: &MbaExpr, width: u8, cfg: &MbaConfig, deadline: Instant) -> MbaExpr {
        match e {
            MbaExpr::Lookup(name, idx) => {
                let mut vs = BTreeSet::new();
                collect_vars(idx, &mut vs);
                let new_idx = if !vs.is_empty() && Instant::now() < deadline {
                    let res = simplify_mba_expr(idx, width, cfg);
                    if res.changed && res.simplified_cost < idx.cost() {
                        res.simplified
                    } else {
                        simplify_bottom_up(idx, width, cfg)
                    }
                } else {
                    simplify_bottom_up(idx, width, cfg)
                };
                MbaExpr::Lookup(name.clone(), Box::new(new_idx))
            }
            MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(simplify_indices(a, width, cfg, deadline))),
            MbaExpr::Not(a) => MbaExpr::Not(Box::new(simplify_indices(a, width, cfg, deadline))),
            MbaExpr::Shl(a, s) => {
                MbaExpr::Shl(Box::new(simplify_indices(a, width, cfg, deadline)), *s)
            }
            MbaExpr::LShr(a, s) => {
                MbaExpr::LShr(Box::new(simplify_indices(a, width, cfg, deadline)), *s)
            }
            MbaExpr::Add(a, b) => MbaExpr::Add(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            MbaExpr::Sub(a, b) => MbaExpr::Sub(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            MbaExpr::Mul(a, b) => MbaExpr::Mul(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            MbaExpr::And(a, b) => MbaExpr::And(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            MbaExpr::Or(a, b) => MbaExpr::Or(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            MbaExpr::Xor(a, b) => MbaExpr::Xor(
                Box::new(simplify_indices(a, width, cfg, deadline)),
                Box::new(simplify_indices(b, width, cfg, deadline)),
            ),
            _ => e.clone(),
        }
    }

    let mut cur = simplify_indices(expr, width, cfg, deadline);
    cur = simplify_bottom_up(&cur, width, cfg);

    // 1b. Domain-exact S-box subtree collapse (for arbitrary bitwidth & arity):
    // When a subtree's variables all flow through S-box lookups sharing one common inner index `idx`
    // over a power-of-2 table `tbl` (len L <= 256), test exact algebraic equivalence on `0..L`.
    fn collect_direct_lookup_bases<'a>(
        e: &'a MbaExpr,
        outside_lookup: bool,
        bases: &mut Vec<(String, &'a MbaExpr)>,
        has_bare_var: &mut bool,
    ) {
        match e {
            MbaExpr::Var(_) => {
                if outside_lookup {
                    *has_bare_var = true;
                }
            }
            MbaExpr::Const(_) => {}
            MbaExpr::Lookup(name, arg) => {
                if let MbaExpr::Lookup(_, _) = arg.as_ref() {
                    collect_direct_lookup_bases(arg, false, bases, has_bare_var);
                } else {
                    bases.push((name.clone(), arg.as_ref()));
                }
            }
            MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
                collect_direct_lookup_bases(a, outside_lookup, bases, has_bare_var);
            }
            MbaExpr::Add(a, b)
            | MbaExpr::Sub(a, b)
            | MbaExpr::Mul(a, b)
            | MbaExpr::And(a, b)
            | MbaExpr::Or(a, b)
            | MbaExpr::Xor(a, b) => {
                collect_direct_lookup_bases(a, outside_lookup, bases, has_bare_var);
                collect_direct_lookup_bases(b, outside_lookup, bases, has_bare_var);
            }
        }
    }

    fn subst_base_expr(e: &MbaExpr, target: &MbaExpr) -> MbaExpr {
        if e == target {
            return MbaExpr::Var(0);
        }
        match e {
            MbaExpr::Const(_) | MbaExpr::Var(_) => e.clone(),
            MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(subst_base_expr(a, target))),
            MbaExpr::Not(a) => MbaExpr::Not(Box::new(subst_base_expr(a, target))),
            MbaExpr::Shl(a, s) => MbaExpr::Shl(Box::new(subst_base_expr(a, target)), *s),
            MbaExpr::LShr(a, s) => MbaExpr::LShr(Box::new(subst_base_expr(a, target)), *s),
            MbaExpr::Lookup(n, a) => {
                MbaExpr::Lookup(n.clone(), Box::new(subst_base_expr(a, target)))
            }
            MbaExpr::Add(a, b) => MbaExpr::Add(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
            MbaExpr::Sub(a, b) => MbaExpr::Sub(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
            MbaExpr::Mul(a, b) => MbaExpr::Mul(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
            MbaExpr::And(a, b) => MbaExpr::And(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
            MbaExpr::Or(a, b) => MbaExpr::Or(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
            MbaExpr::Xor(a, b) => MbaExpr::Xor(
                Box::new(subst_base_expr(a, target)),
                Box::new(subst_base_expr(b, target)),
            ),
        }
    }

    fn collapse_sbox_subtrees(e: &MbaExpr, width: u8, cfg: &MbaConfig) -> MbaExpr {
        let rebuilt = match e {
            MbaExpr::Const(_) | MbaExpr::Var(_) => return e.clone(),
            MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(collapse_sbox_subtrees(a, width, cfg))),
            MbaExpr::Not(a) => MbaExpr::Not(Box::new(collapse_sbox_subtrees(a, width, cfg))),
            MbaExpr::Shl(a, s) => MbaExpr::Shl(Box::new(collapse_sbox_subtrees(a, width, cfg)), *s),
            MbaExpr::LShr(a, s) => {
                MbaExpr::LShr(Box::new(collapse_sbox_subtrees(a, width, cfg)), *s)
            }
            MbaExpr::Lookup(n, a) => {
                MbaExpr::Lookup(n.clone(), Box::new(collapse_sbox_subtrees(a, width, cfg)))
            }
            MbaExpr::Add(a, b) => MbaExpr::Add(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
            MbaExpr::Sub(a, b) => MbaExpr::Sub(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
            MbaExpr::Mul(a, b) => MbaExpr::Mul(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
            MbaExpr::And(a, b) => MbaExpr::And(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
            MbaExpr::Or(a, b) => MbaExpr::Or(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
            MbaExpr::Xor(a, b) => MbaExpr::Xor(
                Box::new(collapse_sbox_subtrees(a, width, cfg)),
                Box::new(collapse_sbox_subtrees(b, width, cfg)),
            ),
        };
        if !has_lookup(&rebuilt) || cfg.sbox_tables.is_empty() {
            return rebuilt;
        }
        let mut bases = Vec::new();
        let mut has_bare_var = false;
        collect_direct_lookup_bases(&rebuilt, true, &mut bases, &mut has_bare_var);
        if has_bare_var || bases.is_empty() {
            return rebuilt;
        }
        let first_arg = bases[0].1;
        if !bases.iter().all(|(_, a)| *a == first_arg) {
            return rebuilt;
        }
        let Some(first_tbl) = cfg.sbox_tables.get(&bases[0].0) else {
            return rebuilt;
        };
        let dom = first_tbl.len();
        if !(2..=256).contains(&dom) || !dom.is_power_of_two() {
            return rebuilt;
        }
        if !bases
            .iter()
            .all(|(n, _)| cfg.sbox_tables.get(n).is_some_and(|t| t.len() == dom))
        {
            return rebuilt;
        }
        // Abstract `first_arg` as Var(0) and check small-domain affine/XOR/identity/S-box matches
        let unary = subst_base_expr(&rebuilt, first_arg);
        let mut unary_vars = BTreeSet::new();
        collect_vars(&unary, &mut unary_vars);
        if unary_vars != [0usize].into_iter().collect() {
            return rebuilt;
        }
        let m = bv_mask(width);
        let dom_mask = (dom - 1) as u64 & m;
        let masked_arg = MbaExpr::And(
            Box::new(first_arg.clone()),
            Box::new(MbaExpr::Const(dom_mask)),
        );
        let vals: Vec<u64> = (0..dom)
            .map(|x| eval_mba_with_tables(&unary, &[x as u64], width, &cfg.sbox_tables))
            .collect();
        if vals.iter().enumerate().all(|(i, &v)| v == (i as u64 & m)) {
            let cand = simplify_bottom_up(&masked_arg, width, cfg);
            if cand.cost() < rebuilt.cost() {
                return cand;
            }
        }
        let k_xor = vals[0];
        if k_xor != 0
            && vals
                .iter()
                .enumerate()
                .all(|(i, &v)| v == ((i as u64 ^ k_xor) & m))
        {
            let cand = simplify_bottom_up(
                &MbaExpr::Xor(
                    Box::new(masked_arg.clone()),
                    Box::new(MbaExpr::Const(k_xor)),
                ),
                width,
                cfg,
            );
            if cand.cost() < rebuilt.cost() {
                return cand;
            }
        }
        let v0 = vals[0];
        let mut fitted = None;
        for step in [1usize, 3, 5, 7] {
            if step >= dom {
                break;
            }
            if let Some(a) =
                solve_mod_pow2_coeff(step as u64, vals[step].wrapping_sub(v0) & m, width)
                && vals
                    .iter()
                    .enumerate()
                    .all(|(i, &v)| v == a.wrapping_mul(i as u64).wrapping_add(v0) & m)
            {
                let cand = simplify_bottom_up(
                    &combine_sum(
                        scale_expr(masked_arg.clone(), a, width),
                        MbaExpr::Const(v0),
                        width,
                    ),
                    width,
                    cfg,
                );
                if cand.cost() < rebuilt.cost() {
                    fitted = Some(cand);
                    break;
                }
            }
        }
        if let Some(c) = fitted {
            return c;
        }
        // Also check single S-box table match `other(first_arg)` when nested lookups collapsed
        for (name, tbl) in &cfg.sbox_tables {
            if tbl.len() == dom && vals.iter().enumerate().all(|(i, &v)| v == (tbl[i] & m)) {
                let cand = MbaExpr::Lookup(name.clone(), Box::new(masked_arg.clone()));
                if cand.cost() < rebuilt.cost() {
                    return cand;
                }
            }
        }
        rebuilt
    }

    cur = collapse_sbox_subtrees(&cur, width, cfg);
    cur = simplify_bottom_up(&cur, width, cfg);

    // 2. Abstract Lookup nodes as meta-vars so SiMBA & GAMBA simplify affine/MBA wrappers around S-boxes!
    let mut vars = BTreeSet::new();
    collect_vars(&cur, &mut vars);
    let base_var = vars.iter().next_back().map_or(0, |&v| v + 1);
    let mut lookups = Vec::new();
    let mut lookup_map = BTreeMap::new();
    fn abstract_lookups_only(
        e: &MbaExpr,
        lookups: &mut Vec<MbaExpr>,
        map: &mut BTreeMap<MbaExpr, usize>,
        base_var: usize,
    ) -> MbaExpr {
        match e {
            MbaExpr::Lookup(_, _) => {
                if let Some(&slot) = map.get(e) {
                    MbaExpr::Var(base_var + slot)
                } else {
                    let slot = lookups.len();
                    lookups.push(e.clone());
                    map.insert(e.clone(), slot);
                    MbaExpr::Var(base_var + slot)
                }
            }
            MbaExpr::Const(_) | MbaExpr::Var(_) => e.clone(),
            MbaExpr::Neg(a) => {
                MbaExpr::Neg(Box::new(abstract_lookups_only(a, lookups, map, base_var)))
            }
            MbaExpr::Not(a) => {
                MbaExpr::Not(Box::new(abstract_lookups_only(a, lookups, map, base_var)))
            }
            MbaExpr::Shl(a, s) => MbaExpr::Shl(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                *s,
            ),
            MbaExpr::LShr(a, s) => MbaExpr::LShr(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                *s,
            ),
            MbaExpr::Add(a, b) => MbaExpr::Add(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
            MbaExpr::Sub(a, b) => MbaExpr::Sub(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
            MbaExpr::Mul(a, b) => MbaExpr::Mul(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
            MbaExpr::And(a, b) => MbaExpr::And(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
            MbaExpr::Or(a, b) => MbaExpr::Or(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
            MbaExpr::Xor(a, b) => MbaExpr::Xor(
                Box::new(abstract_lookups_only(a, lookups, map, base_var)),
                Box::new(abstract_lookups_only(b, lookups, map, base_var)),
            ),
        }
    }

    if !lookups_is_empty(&cur) {
        let lifted = abstract_lookups_only(&cur, &mut lookups, &mut lookup_map, base_var);
        let total_v = base_var + lookups.len();
        if total_v <= 5 {
            let mut lvars = BTreeSet::new();
            collect_vars(&lifted, &mut lvars);
            let vlist: Vec<usize> = lvars.iter().copied().collect();
            let fwd: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (v, i)).collect();
            let rev: BTreeMap<usize, usize> =
                vlist.iter().enumerate().map(|(i, &v)| (i, v)).collect();
            let norm = remap_vars(&lifted, &fwd);
            let mut chosen = norm.clone();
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
            let restored = restore_abstracted_atoms(&remap_vars(&chosen, &rev), base_var, &lookups);
            if restored.cost() < cur.cost() {
                cur = simplify_bottom_up(&restored, width, cfg);
            }
        } else if let Some(poly_abs) = simplify_polynomial_abstracted(&cur, width, cfg)
            && poly_abs.cost() < cur.cost()
        {
            cur = poly_abs;
        }
    }

    // 3. Domain-exact template reduction for 1-variable S-box expressions (`a * sbox(idx) + b`, `sbox(x) ^ k`, `sbox(x)`)
    if nvars == 1 && width <= 8 && !cfg.sbox_tables.is_empty() {
        let m = bv_mask(width);
        let dom = 1usize << width;
        let eval_all = |e: &MbaExpr| -> Vec<u64> {
            (0..dom)
                .map(|x| eval_mba_with_tables(e, &[x as u64], width, &cfg.sbox_tables))
                .collect()
        };
        let target_vals = eval_all(&cur);
        for (name, tbl) in &cfg.sbox_tables {
            if tbl.len() != dom {
                continue;
            }
            let base = MbaExpr::Lookup(name.clone(), Box::new(MbaExpr::Var(0)));
            if base.cost() < cur.cost() && eval_all(&base) == target_vals {
                return Some(base);
            }
            // Check `sbox(x) ^ k`
            let k_xor = target_vals[0] ^ eval_mba_with_tables(&base, &[0], width, &cfg.sbox_tables);
            let xor_cand = MbaExpr::Xor(Box::new(base.clone()), Box::new(MbaExpr::Const(k_xor)));
            if xor_cand.cost() < cur.cost() && eval_all(&xor_cand) == target_vals {
                return Some(xor_cand);
            }
            // Check `a * sbox(x) + b` using two table entries with odd difference
            let s0 = eval_mba_with_tables(&base, &[0], width, &cfg.sbox_tables);
            for idx2 in 1..dom.min(16) {
                let s1 = eval_mba_with_tables(&base, &[idx2 as u64], width, &cfg.sbox_tables);
                let ds = s1.wrapping_sub(s0) & m;
                let dt = target_vals[idx2].wrapping_sub(target_vals[0]) & m;
                if let Some(a) = solve_mod_pow2_coeff(ds, dt, width) {
                    let b = target_vals[0].wrapping_sub(a.wrapping_mul(s0)) & m;
                    let cand =
                        combine_sum(scale_expr(base.clone(), a, width), MbaExpr::Const(b), width);
                    if cand.cost() < cur.cost() && eval_all(&cand) == target_vals {
                        return Some(cand);
                    }
                }
            }
        }
    }

    (cur.cost() < expr.cost()).then_some(cur)
}

fn lookups_is_empty(e: &MbaExpr) -> bool {
    !has_lookup(e)
}

fn subst_var(expr: &MbaExpr, var_id: usize, val: u64, width: u8) -> MbaExpr {
    let m = bv_mask(width);
    match expr {
        MbaExpr::Var(id) if *id == var_id => MbaExpr::Const(val & m),
        MbaExpr::Const(_) | MbaExpr::Var(_) => expr.clone(),
        MbaExpr::Neg(a) => MbaExpr::Neg(Box::new(subst_var(a, var_id, val, width))),
        MbaExpr::Not(a) => MbaExpr::Not(Box::new(subst_var(a, var_id, val, width))),
        MbaExpr::Shl(a, s) => MbaExpr::Shl(Box::new(subst_var(a, var_id, val, width)), *s),
        MbaExpr::LShr(a, s) => MbaExpr::LShr(Box::new(subst_var(a, var_id, val, width)), *s),
        MbaExpr::Lookup(n, a) => {
            MbaExpr::Lookup(n.clone(), Box::new(subst_var(a, var_id, val, width)))
        }
        MbaExpr::Add(a, b) => MbaExpr::Add(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
        MbaExpr::Sub(a, b) => MbaExpr::Sub(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
        MbaExpr::Mul(a, b) => MbaExpr::Mul(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
        MbaExpr::And(a, b) => MbaExpr::And(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
        MbaExpr::Or(a, b) => MbaExpr::Or(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
        MbaExpr::Xor(a, b) => MbaExpr::Xor(
            Box::new(subst_var(a, var_id, val, width)),
            Box::new(subst_var(b, var_id, val, width)),
        ),
    }
}

fn count_var_occurrences(expr: &MbaExpr, counts: &mut BTreeMap<usize, usize>) {
    match expr {
        MbaExpr::Var(id) => *counts.entry(*id).or_default() += 1,
        MbaExpr::Const(_) => {}
        MbaExpr::Neg(a)
        | MbaExpr::Not(a)
        | MbaExpr::Shl(a, _)
        | MbaExpr::LShr(a, _)
        | MbaExpr::Lookup(_, a) => {
            count_var_occurrences(a, counts);
        }
        MbaExpr::Add(a, b)
        | MbaExpr::Sub(a, b)
        | MbaExpr::Mul(a, b)
        | MbaExpr::And(a, b)
        | MbaExpr::Or(a, b)
        | MbaExpr::Xor(a, b) => {
            count_var_occurrences(a, counts);
            count_var_occurrences(b, counts);
        }
    }
}

/// Recursive variable splitting for 6..=16 variable coupled linear & nonlinear MBAs.
/// Specializes highest-occurrence pivot variable `v` at `v = 0` and `v = mask` (plus `v = 1`)
/// to drop variable count into SiMBA/polynomial-tractable subproblems and reconstruct cleanly.
fn simplify_recursive_var_split(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
    depth: usize,
) -> Option<MbaExpr> {
    if depth >= 4 || Instant::now() >= deadline {
        return None;
    }
    let m = bv_mask(width);
    let mut occ = BTreeMap::new();
    count_var_occurrences(expr, &mut occ);
    let (&pivot, _) = occ.iter().max_by_key(|&(_, c)| c)?;

    let simplify_sub = |sub_e: MbaExpr| -> MbaExpr {
        let mut vs = BTreeSet::new();
        collect_vars(&sub_e, &mut vs);
        if vs.is_empty() {
            return simplify_bottom_up(&sub_e, width, cfg);
        }
        let vlist: Vec<usize> = vs.iter().copied().collect();
        let fwd: BTreeMap<usize, usize> = vlist.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let rev: BTreeMap<usize, usize> = vlist.iter().enumerate().map(|(i, &v)| (i, v)).collect();
        let norm = remap_vars(&sub_e, &fwd);
        let (mut s, _) = simplify_normalized(&norm, vlist.len(), width, cfg, deadline);
        if s.cost() >= norm.cost()
            && vlist.len() >= 6
            && depth + 1 < 4
            && Instant::now() < deadline
            && let Some(sp) =
                simplify_recursive_var_split(&norm, vlist.len(), width, cfg, deadline, depth + 1)
        {
            s = sp;
        }
        if s.cost() < norm.cost() {
            remap_vars(&s, &rev)
        } else {
            sub_e
        }
    };

    let e0 = simplify_sub(subst_var(expr, pivot, 0, width));
    if Instant::now() >= deadline {
        return None;
    }
    let emask = simplify_sub(subst_var(expr, pivot, m, width));
    let v_node = MbaExpr::Var(pivot);

    // Candidate 1: Affine in `v` via `e0 + v * (e0 - emask)` (since `emask = e0 - coeff * 1`)
    let diff_mask = simplify_bottom_up(
        &MbaExpr::Sub(Box::new(e0.clone()), Box::new(emask.clone())),
        width,
        cfg,
    );
    let cand_aff = simplify_bottom_up(
        &combine_sum(
            e0.clone(),
            MbaExpr::Mul(Box::new(v_node.clone()), Box::new(diff_mask)),
            width,
        ),
        width,
        cfg,
    );
    if cand_aff.cost() < expr.cost()
        && concrete_equiv_check_with_tables(expr, &cand_aff, nvars, width, &cfg.sbox_tables)
    {
        return Some(cand_aff);
    }

    // Candidate 2: Pure Shannon bitwise split `e0 ^ (v & (e0 ^ emask))`
    let xor_diff = simplify_bottom_up(
        &MbaExpr::Xor(Box::new(e0.clone()), Box::new(emask)),
        width,
        cfg,
    );
    let cand_shannon = simplify_bottom_up(
        &MbaExpr::Xor(
            Box::new(e0.clone()),
            Box::new(MbaExpr::And(Box::new(v_node.clone()), Box::new(xor_diff))),
        ),
        width,
        cfg,
    );
    if cand_shannon.cost() < expr.cost()
        && concrete_equiv_check_with_tables(expr, &cand_shannon, nvars, width, &cfg.sbox_tables)
    {
        return Some(cand_shannon);
    }

    // Candidate 3: Arithmetic linear/quadratic split at `v = 0, 1, 2`
    if Instant::now() < deadline {
        let e1 = simplify_sub(subst_var(expr, pivot, 1, width));
        let slope = simplify_bottom_up(
            &MbaExpr::Sub(Box::new(e1.clone()), Box::new(e0.clone())),
            width,
            cfg,
        );
        let cand_lin1 = simplify_bottom_up(
            &combine_sum(
                e0.clone(),
                MbaExpr::Mul(Box::new(v_node.clone()), Box::new(slope)),
                width,
            ),
            width,
            cfg,
        );
        if cand_lin1.cost() < expr.cost()
            && concrete_equiv_check_with_tables(expr, &cand_lin1, nvars, width, &cfg.sbox_tables)
        {
            return Some(cand_lin1);
        }
    }

    None
}

/// Solve `A * x == rhs (mod 2^width)` via 2-adic Gaussian elimination.
fn solve_linear_mod_pow2(
    mut mat: Vec<Vec<u64>>,
    mut rhs: Vec<u64>,
    ncols: usize,
    width: u8,
) -> Option<Vec<u64>> {
    let m = bv_mask(width);
    let nrows = mat.len();
    if nrows < ncols || ncols == 0 {
        return None;
    }
    let mut pivot_rows: Vec<(usize, usize)> = Vec::new();
    let mut rank = 0usize;

    for col in 0..ncols {
        let mut best: Option<(u32, usize)> = None;
        for (r, row) in mat.iter().enumerate().skip(rank) {
            let v = row[col] & m;
            if v != 0 {
                let tz = v.trailing_zeros();
                if best.is_none_or(|(btz, _)| tz < btz) {
                    best = Some((tz, r));
                }
            }
        }
        let Some((tz, p_row)) = best else {
            continue;
        };
        mat.swap(rank, p_row);
        rhs.swap(rank, p_row);

        let piv = mat[rank][col] & m;
        let piv_odd = piv >> tz;
        let inv_odd = mod_inverse_odd(piv_odd, width);

        for r in (rank + 1)..nrows {
            let cur = mat[r][col] & m;
            if cur == 0 {
                continue;
            }
            if cur.trailing_zeros() < tz {
                return None;
            }
            let factor = (cur >> tz).wrapping_mul(inv_odd) & m;
            if factor != 0 {
                let pivot_tail = mat[rank][col..ncols].to_vec();
                for (t_cell, &p_cell) in mat[r][col..ncols].iter_mut().zip(&pivot_tail) {
                    let sub = factor.wrapping_mul(p_cell) & m;
                    *t_cell = t_cell.wrapping_sub(sub) & m;
                }
                let rsub = factor.wrapping_mul(rhs[rank]) & m;
                rhs[r] = rhs[r].wrapping_sub(rsub) & m;
            }
        }
        pivot_rows.push((rank, col));
        rank += 1;
    }

    let mut sol = vec![0u64; ncols];
    for &(r, col) in pivot_rows.iter().rev() {
        let mut acc = rhs[r] & m;
        for c in (col + 1)..ncols {
            acc = acc.wrapping_sub(mat[r][c].wrapping_mul(sol[c])) & m;
        }
        sol[col] = solve_mod_pow2_coeff(mat[r][col], acc, width)?;
    }

    // Verify all rows satisfied
    for r in 0..nrows {
        let mut sum = 0u64;
        for c in 0..ncols {
            sum = sum.wrapping_add(mat[r][c].wrapping_mul(sol[c])) & m;
        }
        if (sum & m) != (rhs[r] & m) {
            return None;
        }
    }
    Some(sol)
}

/// Bounded CEGIS synthesis over AST-guided linear/quadratic/bitwise/S-box basis,
/// verified against `prove_equiv` (pure-Rust SMT or external Z3).
fn cegis_synthesize(
    expr: &MbaExpr,
    nvars: usize,
    width: u8,
    cfg: &MbaConfig,
    deadline: Instant,
) -> Option<MbaExpr> {
    if nvars == 0 || nvars > 16 {
        return None;
    }
    let m = bv_mask(width);

    // Build compact candidate feature basis from AST
    let mut features: Vec<MbaExpr> = Vec::new();
    features.push(MbaExpr::Const(1));
    for i in 0..nvars {
        features.push(MbaExpr::Var(i));
    }
    let mut cooccur_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    fn collect_pairs(e: &MbaExpr, out: &mut BTreeSet<(usize, usize)>) {
        let mut vs = BTreeSet::new();
        collect_vars(e, &mut vs);
        if vs.len() <= 4 {
            let list: Vec<usize> = vs.into_iter().collect();
            for i in 0..list.len() {
                for j in i..list.len() {
                    out.insert((list[i], list[j]));
                }
            }
        }
        match e {
            MbaExpr::Neg(a)
            | MbaExpr::Not(a)
            | MbaExpr::Shl(a, _)
            | MbaExpr::LShr(a, _)
            | MbaExpr::Lookup(_, a) => {
                collect_pairs(a, out);
            }
            MbaExpr::Add(a, b)
            | MbaExpr::Sub(a, b)
            | MbaExpr::Mul(a, b)
            | MbaExpr::And(a, b)
            | MbaExpr::Or(a, b)
            | MbaExpr::Xor(a, b) => {
                collect_pairs(a, out);
                collect_pairs(b, out);
            }
            _ => {}
        }
    }
    collect_pairs(expr, &mut cooccur_pairs);
    for (i, j) in cooccur_pairs.into_iter().take(16) {
        features.push(MbaExpr::Mul(
            Box::new(MbaExpr::Var(i)),
            Box::new(MbaExpr::Var(j)),
        ));
        if i != j {
            features.push(MbaExpr::Xor(
                Box::new(MbaExpr::Var(i)),
                Box::new(MbaExpr::Var(j)),
            ));
            features.push(MbaExpr::And(
                Box::new(MbaExpr::Var(i)),
                Box::new(MbaExpr::Var(j)),
            ));
        }
    }
    fn collect_lookups(e: &MbaExpr, out: &mut Vec<MbaExpr>) {
        match e {
            MbaExpr::Lookup(_, _) => {
                if !out.contains(e) && out.len() < 8 {
                    out.push(e.clone());
                }
            }
            MbaExpr::Neg(a) | MbaExpr::Not(a) | MbaExpr::Shl(a, _) | MbaExpr::LShr(a, _) => {
                collect_lookups(a, out);
            }
            MbaExpr::Add(a, b)
            | MbaExpr::Sub(a, b)
            | MbaExpr::Mul(a, b)
            | MbaExpr::And(a, b)
            | MbaExpr::Or(a, b)
            | MbaExpr::Xor(a, b) => {
                collect_lookups(a, out);
                collect_lookups(b, out);
            }
            _ => {}
        }
    }
    collect_lookups(expr, &mut features);
    features.truncate(48);

    // Seed initial sample set
    let mut samples: Vec<Vec<u64>> = Vec::new();
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let num_init = (features.len() + 8).max(20);
    for r in 0..num_init {
        let mut env = vec![0u64; nvars];
        if r == 0 {
            // all 0
        } else if r <= nvars {
            env[r - 1] = 1;
        } else {
            for (idx, slot) in env.iter_mut().enumerate() {
                seed = seed.wrapping_add(0x517C_C1B7_2722_0A95 ^ (idx as u64));
                let mut z = seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *slot = (z ^ (z >> 31)) & m;
            }
        }
        samples.push(env);
    }

    for _round in 0..12 {
        if Instant::now() >= deadline {
            break;
        }
        let mat: Vec<Vec<u64>> = samples
            .iter()
            .map(|env| {
                features
                    .iter()
                    .map(|f| eval_mba_with_tables(f, env, width, &cfg.sbox_tables))
                    .collect()
            })
            .collect();
        let rhs: Vec<u64> = samples
            .iter()
            .map(|env| eval_mba_with_tables(expr, env, width, &cfg.sbox_tables))
            .collect();
        let Some(coeffs) = solve_linear_mod_pow2(mat, rhs, features.len(), width) else {
            break;
        };

        let mut cand = MbaExpr::Const(0);
        for (f, &c) in features.iter().zip(&coeffs) {
            let ck = c & m;
            if ck == 0 {
                continue;
            }
            let term = match f {
                MbaExpr::Const(1) => MbaExpr::Const(ck),
                _ => scale_expr(f.clone(), ck, width),
            };
            cand = combine_sum(cand, term, width);
        }
        cand = simplify_bottom_up(&cand, width, cfg);
        if cand.cost() >= expr.cost() {
            break;
        }

        // Fast concrete fuzz counterexample search before calling SMT
        let mut cex_found: Option<Vec<u64>> = None;
        let mut fuzz_env = vec![0u64; nvars];
        for _ in 0..32 {
            for (idx, slot) in fuzz_env.iter_mut().enumerate() {
                seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15 ^ (idx as u64));
                let mut z = seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                *slot = (z ^ (z >> 31)) & m;
            }
            if eval_mba_with_tables(expr, &fuzz_env, width, &cfg.sbox_tables)
                != eval_mba_with_tables(&cand, &fuzz_env, width, &cfg.sbox_tables)
            {
                cex_found = Some(fuzz_env.clone());
                break;
            }
        }
        if let Some(cex) = cex_found {
            samples.push(cex);
            continue;
        }

        let (bv_e, bv_c) = mba_pair_to_bv(expr, &cand, nvars, width, &cfg.sbox_tables);
        if prove_equiv(&bv_e, &bv_c, &cfg.solver).result == ProofResult::ProvenTrue {
            return Some(cand);
        }
        if let Some(model) = find_model(&BvPred::Ne(bv_e, bv_c), &[], &cfg.solver) {
            let mut next_env = vec![0u64; nvars];
            for (i, slot) in next_env.iter_mut().enumerate() {
                *slot = model.get(&i).copied().unwrap_or(0) & m;
            }
            samples.push(next_env);
        } else {
            break;
        }
    }
    None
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
                .map_err(|_| "Invalid UTF-8 identifier")?
                .to_owned();
            if self.eat("(") {
                let inner = self.parse_bitor()?;
                if !self.eat(")") {
                    return Err("Expected ')' after lookup argument".into());
                }
                Ok(MbaExpr::Lookup(name, Box::new(inner)))
            } else if self.eat("[") {
                let inner = self.parse_bitor()?;
                if !self.eat("]") {
                    return Err("Expected ']' after lookup index".into());
                }
                Ok(MbaExpr::Lookup(name, Box::new(inner)))
            } else {
                let id = if let Some(pos) = self.vars.iter().position(|v| v == &name) {
                    pos
                } else {
                    let id = self.vars.len();
                    self.vars.push(name);
                    id
                };
                Ok(MbaExpr::Var(id))
            }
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
        MbaExpr::Lookup(name, a) => {
            format!("{name}({})", format_mba_expr(a, var_names, width))
        }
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

type ReadRoMem<'a> = Option<&'a dyn Fn(u64, usize) -> Option<Vec<u8>>>;

struct ExtractState<'a> {
    defs: &'a BTreeMap<SsaKey, (usize, usize)>,
    func: &'a ZirFunction,
    target_bytes: u16,
    read_ro_mem: ReadRoMem<'a>,
    auto_tables: BTreeMap<String, Vec<u64>>,
    lookup_meta: BTreeMap<String, (u64, u16, usize)>,
    leaves: Vec<VarNode>,
    leaf_map: BTreeMap<SsaKey, usize>,
    ops: usize,
    max_depth: usize,
}

impl<'a> ExtractState<'a> {
    fn resolve_ro_sbox_load(
        &mut self,
        addr_node: &VarNode,
        elem_bytes: u16,
        active: &mut BTreeSet<SsaKey>,
    ) -> Option<(String, MbaExpr, (u64, u16, usize))> {
        let ro_fn = self.read_ro_mem?;
        if !matches!(elem_bytes, 1 | 2 | 4 | 8) {
            return None;
        }
        // Decompose `addr_node` into `(sum_of_consts, scaled_index_candidates)`
        fn collect_addr_terms(
            defs: &BTreeMap<SsaKey, (usize, usize)>,
            func: &ZirFunction,
            v: &VarNode,
            depth: usize,
            const_acc: &mut u64,
            var_terms: &mut Vec<(VarNode, u64)>,
        ) -> bool {
            if depth > 12 {
                return false;
            }
            if v.space == Space::Constant {
                *const_acc = const_acc.wrapping_add(v.offset);
                return true;
            }
            let key = ssa_key(v);
            let Some(&(bid, idx)) = defs.get(&key) else {
                var_terms.push((v.clone(), 1));
                return true;
            };
            let insn = &func.blocks[bid].insns[idx];
            match (insn.op, insn.inputs.as_slice()) {
                (Op::Copy, [a]) => {
                    collect_addr_terms(defs, func, a, depth + 1, const_acc, var_terms)
                }
                (Op::ZExt | Op::SExt, [a]) if a.size >= 8 => {
                    collect_addr_terms(defs, func, a, depth + 1, const_acc, var_terms)
                }
                (Op::ZExt | Op::SExt, [_]) => {
                    // Do not hoist offsets across narrowing/widening extensions,
                    // because `(a + c) mod 2^k != (a mod 2^k) + c`.
                    var_terms.push((v.clone(), 1));
                    true
                }
                (Op::Add, [a, b]) => {
                    collect_addr_terms(defs, func, a, depth + 1, const_acc, var_terms)
                        && collect_addr_terms(defs, func, b, depth + 1, const_acc, var_terms)
                }
                (Op::Shl, [a, sh]) if sh.space == Space::Constant && sh.offset <= 3 => {
                    var_terms.push((a.clone(), 1u64 << sh.offset));
                    true
                }
                (Op::Mul, [a, k])
                    if k.space == Space::Constant && matches!(k.offset, 1 | 2 | 4 | 8) =>
                {
                    var_terms.push((a.clone(), k.offset));
                    true
                }
                _ => {
                    var_terms.push((v.clone(), 1));
                    true
                }
            }
        }

        let mut base_addr = 0u64;
        let mut var_terms = Vec::new();
        if !collect_addr_terms(
            self.defs,
            self.func,
            addr_node,
            0,
            &mut base_addr,
            &mut var_terms,
        ) || var_terms.len() != 1
        {
            return None;
        }
        let (idx_var, scale) = var_terms.pop()?;
        if scale != u64::from(elem_bytes) || base_addr < 0x1000 {
            return None;
        }

        // Unwrap widening/truncating casts on the index to find bounded S-box table length (`16..=256`)
        fn unwrap_mask_or_width(
            defs: &BTreeMap<SsaKey, (usize, usize)>,
            func: &ZirFunction,
            v: &VarNode,
            depth: usize,
        ) -> Option<usize> {
            if depth > 8 {
                return None;
            }
            if v.size == 1 {
                return Some(256);
            }
            let &(bid, idx) = defs.get(&ssa_key(v))?;
            let insn = &func.blocks[bid].insns[idx];
            match (insn.op, insn.inputs.as_slice()) {
                (Op::Copy | Op::ZExt | Op::Trunc, [a]) => {
                    unwrap_mask_or_width(defs, func, a, depth + 1)
                }
                (Op::And, [_, c]) if c.space == Space::Constant => {
                    let len = c.offset.saturating_add(1);
                    (len.is_power_of_two() && (16..=256).contains(&len)).then_some(len as usize)
                }
                (Op::And, [c, _]) if c.space == Space::Constant => {
                    let len = c.offset.saturating_add(1);
                    (len.is_power_of_two() && (16..=256).contains(&len)).then_some(len as usize)
                }
                _ => None,
            }
        }

        let idx_expr = self.extract_with_width(&idx_var, 0, active, idx_var.size);
        let bounded_from_idx = match &idx_expr {
            MbaExpr::Lookup(inner_name, _) => self.auto_tables.get(inner_name).and_then(|t| {
                let max_v = t.iter().copied().max().unwrap_or(255);
                if max_v < 16 {
                    Some(16)
                } else if max_v < 256 {
                    Some(256)
                } else {
                    None
                }
            }),
            MbaExpr::And(_, c) | MbaExpr::And(c, _) if matches!(c.as_ref(), MbaExpr::Const(_)) => {
                if let MbaExpr::Const(mask) = c.as_ref() {
                    let len = mask.saturating_add(1);
                    (len.is_power_of_two() && (16..=256).contains(&len)).then_some(len as usize)
                } else {
                    None
                }
            }
            _ => None,
        };
        let tbl_len =
            unwrap_mask_or_width(self.defs, self.func, &idx_var, 0).or(bounded_from_idx)?;
        let tbl_len = if let Some(inner_bounded) = bounded_from_idx {
            inner_bounded.min(tbl_len)
        } else {
            tbl_len
        };
        let byte_len = tbl_len.saturating_mul(usize::from(elem_bytes));
        let raw = ro_fn(base_addr, byte_len)?;
        if raw.len() < byte_len {
            return None;
        }
        let mut table = Vec::with_capacity(tbl_len);
        for chunk in raw[..byte_len].chunks_exact(usize::from(elem_bytes)) {
            let v = match elem_bytes {
                1 => u64::from(chunk[0]),
                2 => u64::from(u16::from_le_bytes(chunk.try_into().ok()?)),
                4 => u64::from(u32::from_le_bytes(chunk.try_into().ok()?)),
                8 => u64::from_le_bytes(chunk.try_into().ok()?),
                _ => return None,
            };
            table.push(v);
        }
        let name = format!("rodata_sbox_{base_addr:x}_{tbl_len}");
        self.auto_tables.insert(name.clone(), table);
        let meta = (base_addr, elem_bytes, tbl_len);
        self.lookup_meta.insert(name.clone(), meta);

        Some((name, idx_expr, meta))
    }

    fn extract(&mut self, node: &VarNode, depth: usize, active: &mut BTreeSet<SsaKey>) -> MbaExpr {
        self.extract_with_width(node, depth, active, self.target_bytes)
    }

    fn extract_with_width(
        &mut self,
        node: &VarNode,
        depth: usize,
        active: &mut BTreeSet<SsaKey>,
        expected_bytes: u16,
    ) -> MbaExpr {
        if node.space == Space::Constant {
            return MbaExpr::Const(node.offset & bv_mask((self.target_bytes * 8) as u8));
        }
        let key = ssa_key(node);
        let can_recurse_size = node.size == expected_bytes || node.size <= self.target_bytes;
        let is_trunc_def = self
            .defs
            .get(&key)
            .is_some_and(|&(bid, idx)| self.func.blocks[bid].insns[idx].op == Op::Trunc);
        if depth < self.max_depth
            && node.version != 0
            && (can_recurse_size || is_trunc_def)
            && !active.contains(&key)
            && let Some(&(bid, idx)) = self.defs.get(&key)
        {
            let insn = &self.func.blocks[bid].insns[idx];
            if insn.op == Op::Load
                && let Some(addr_in) = insn.inputs.first()
            {
                active.insert(key);
                if let Some((tname, idx_expr, _)) =
                    self.resolve_ro_sbox_load(addr_in, node.size, active)
                {
                    self.ops += 1;
                    active.remove(&key);
                    return MbaExpr::Lookup(tname, Box::new(idx_expr));
                }
                active.remove(&key);
            }
            if insn.op == Op::ZExt
                && let [a] = insn.inputs.as_slice()
            {
                active.insert(key);
                let inner = self.extract_with_width(a, depth + 1, active, a.size);
                active.remove(&key);
                if a.size < node.size && a.size < 8 && a.size < self.target_bytes {
                    let mask = (1u64 << (a.size * 8)) - 1;
                    return MbaExpr::And(Box::new(inner), Box::new(MbaExpr::Const(mask)));
                }
                return inner;
            }
            if insn.op == Op::Trunc
                && let [a] = insn.inputs.as_slice()
            {
                active.insert(key);
                let a_modular = self.defs.get(&ssa_key(a)).is_some_and(|&(ab, ai)| {
                    matches!(
                        self.func.blocks[ab].insns[ai].op,
                        Op::Copy
                            | Op::ZExt
                            | Op::Trunc
                            | Op::Add
                            | Op::Sub
                            | Op::Mul
                            | Op::Neg
                            | Op::Not
                            | Op::And
                            | Op::Or
                            | Op::Xor
                            | Op::Shl
                    )
                });
                let inner = if a.size <= self.target_bytes || a_modular {
                    self.extract_with_width(a, depth + 1, active, a.size)
                } else {
                    self.leaf(node)
                };
                active.remove(&key);
                if node.size < 8 && node.size < self.target_bytes {
                    let mask = (1u64 << (node.size * 8)) - 1;
                    return MbaExpr::And(Box::new(inner), Box::new(MbaExpr::Const(mask)));
                }
                return inner;
            }
            if is_pure_mba_op(insn.op) {
                active.insert(key);
                let res = match (insn.op, insn.inputs.as_slice()) {
                    (Op::Copy, [a]) => {
                        let r = self.extract_with_width(a, depth + 1, active, a.size);
                        active.remove(&key);
                        return r;
                    }
                    (Op::Neg, [a]) => {
                        self.ops += 1;
                        MbaExpr::Neg(Box::new(self.extract_with_width(
                            a,
                            depth + 1,
                            active,
                            node.size,
                        )))
                    }
                    (Op::Not, [a]) => {
                        self.ops += 1;
                        MbaExpr::Not(Box::new(self.extract_with_width(
                            a,
                            depth + 1,
                            active,
                            node.size,
                        )))
                    }
                    (Op::Add, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Add(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::Sub, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Sub(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::Mul, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Mul(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::And, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::And(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::Or, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Or(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::Xor, [a, b]) => {
                        self.ops += 1;
                        MbaExpr::Xor(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            Box::new(self.extract_with_width(b, depth + 1, active, node.size)),
                        )
                    }
                    (Op::Shl, [a, b]) if b.space == Space::Constant && b.offset < 64 => {
                        self.ops += 1;
                        MbaExpr::Shl(
                            Box::new(self.extract_with_width(a, depth + 1, active, node.size)),
                            b.offset as u8,
                        )
                    }
                    (Op::LShr, [a, b]) if b.space == Space::Constant && b.offset < 64 => {
                        if node.size > self.target_bytes
                            || b.offset >= u64::from(self.target_bytes) * 8
                        {
                            active.remove(&key);
                            return self.leaf(node);
                        }
                        self.ops += 1;
                        let mut lhs = self.extract_with_width(a, depth + 1, active, node.size);
                        if node.size < self.target_bytes && node.size < 8 {
                            let mask = (1u64 << (node.size * 8)) - 1;
                            lhs = MbaExpr::And(Box::new(lhs), Box::new(MbaExpr::Const(mask)));
                        }
                        MbaExpr::LShr(Box::new(lhs), b.offset as u8)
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
    lookup_meta: &BTreeMap<String, (u64, u16, usize)>,
    out: &mut Vec<ZirInsn>,
) -> Option<VarNode> {
    Some(match expr {
        MbaExpr::Const(v) => VarNode::constant(*v & bv_mask((bytes * 8) as u8), bytes),
        MbaExpr::Var(id) => {
            let v = leaves[*id].clone();
            if v.size == bytes {
                v
            } else if v.size < bytes {
                emit_mba_zir(Op::ZExt, vec![v], bytes, address, next_temp, out)
            } else {
                emit_mba_zir(Op::Trunc, vec![v], bytes, address, next_temp, out)
            }
        }
        MbaExpr::Neg(a) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Neg, vec![va], bytes, address, next_temp, out)
        }
        MbaExpr::Not(a) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Not, vec![va], bytes, address, next_temp, out)
        }
        MbaExpr::Shl(a, s) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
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
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(
                Op::LShr,
                vec![va, VarNode::constant(u64::from(*s), bytes)],
                bytes,
                address,
                next_temp,
                out,
            )
        }
        MbaExpr::Lookup(name, idx) => {
            let &(base_addr, elem_bytes, tbl_len) = lookup_meta.get(name)?;
            let vidx =
                materialize_mba_to_zir(idx, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let idx_64 = if vidx.size == 8 {
                vidx
            } else {
                emit_mba_zir(Op::ZExt, vec![vidx], 8, address, next_temp, out)
            };
            let bounded_idx = if tbl_len > 0 && tbl_len.is_power_of_two() {
                emit_mba_zir(
                    Op::And,
                    vec![idx_64, VarNode::constant((tbl_len as u64) - 1, 8)],
                    8,
                    address,
                    next_temp,
                    out,
                )
            } else if tbl_len > 0 {
                emit_mba_zir(
                    Op::URem,
                    vec![idx_64, VarNode::constant(tbl_len as u64, 8)],
                    8,
                    address,
                    next_temp,
                    out,
                )
            } else {
                idx_64
            };
            let scaled = if elem_bytes == 1 {
                bounded_idx
            } else {
                emit_mba_zir(
                    Op::Mul,
                    vec![bounded_idx, VarNode::constant(u64::from(elem_bytes), 8)],
                    8,
                    address,
                    next_temp,
                    out,
                )
            };
            let ptr = emit_mba_zir(
                Op::Add,
                vec![VarNode::constant(base_addr, 8), scaled],
                8,
                address,
                next_temp,
                out,
            );
            let loaded = emit_mba_zir(Op::Load, vec![ptr], elem_bytes, address, next_temp, out);
            if elem_bytes < bytes {
                emit_mba_zir(Op::ZExt, vec![loaded], bytes, address, next_temp, out)
            } else if elem_bytes > bytes {
                emit_mba_zir(Op::Trunc, vec![loaded], bytes, address, next_temp, out)
            } else {
                loaded
            }
        }
        MbaExpr::Add(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Add, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Sub(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Sub, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Mul(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Mul, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::And(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::And, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Or(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Or, vec![va, vb], bytes, address, next_temp, out)
        }
        MbaExpr::Xor(a, b) => {
            let va =
                materialize_mba_to_zir(a, leaves, bytes, address, next_temp, lookup_meta, out)?;
            let vb =
                materialize_mba_to_zir(b, leaves, bytes, address, next_temp, lookup_meta, out)?;
            emit_mba_zir(Op::Xor, vec![va, vb], bytes, address, next_temp, out)
        }
    })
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
    simplify_mba_in_function_with_mem(func, cfg, None)
}

/// Run width-aware MBA simplification across SSA expressions in `func`, automatically
/// extracting constant S-box tables from read-only memory (`read_ro_mem`).
pub fn simplify_mba_in_function_with_mem(
    func: &mut ZirFunction,
    cfg: &MbaConfig,
    read_ro_mem: ReadRoMem<'_>,
) -> MbaStats {
    let mut stats = MbaStats::default();
    if !func.is_ssa {
        return stats;
    }

    let mut extracted_table_names: BTreeSet<String> = BTreeSet::new();
    let mut next_temp = 0x4000_0000_u64;
    for insn in func.blocks.iter().flat_map(|b| &b.insns) {
        for node in insn.inputs.iter().chain(insn.output.iter()) {
            if node.space == Space::Temp {
                next_temp = next_temp.max(node.offset.saturating_add(1));
            }
        }
    }

    for _round in 0..3 {
        if cfg.deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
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

        let mut candidates: Vec<(usize, usize)> = Vec::new();
        for (bid, block) in func.blocks.iter().enumerate() {
            for (idx, insn) in block.insns.iter().enumerate().rev() {
                let Some(out) = &insn.output else {
                    continue;
                };
                if out.version == 0
                    || !matches!(out.size, 1 | 2 | 4 | 8)
                    || (!is_pure_mba_op(insn.op) && !matches!(insn.op, Op::Load | Op::ZExt))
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
            if let Some(d) = cfg.deadline
                && Instant::now() >= d
            {
                break;
            }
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
                read_ro_mem,
                auto_tables: BTreeMap::new(),
                lookup_meta: BTreeMap::new(),
                leaves: Vec::new(),
                leaf_map: BTreeMap::new(),
                ops: 0,
                max_depth: cfg.max_depth.min(18),
            };
            let mut active = BTreeSet::new();
            let expr = st.extract(&out, 0, &mut active);
            for k in st.auto_tables.keys() {
                extracted_table_names.insert(k.clone());
            }
            if st.ops < 2 || st.leaves.len() > cfg.max_vars {
                continue;
            }
            stats.expressions_inspected += 1;
            let width = (out.size * 8) as u8;
            let remaining_ms = cfg.deadline.map(|d| {
                d.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64
            });
            if remaining_ms == Some(0) {
                break;
            }
            let res = if st.auto_tables.is_empty() && remaining_ms.is_none() {
                simplify_mba_expr(&expr, width, cfg)
            } else {
                let mut local_cfg = cfg.clone();
                if let Some(rem) = remaining_ms {
                    local_cfg.timeout_ms = local_cfg.timeout_ms.min(rem);
                }
                for (k, v) in &st.auto_tables {
                    local_cfg
                        .sbox_tables
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
                simplify_mba_expr(&expr, width, &local_cfg)
            };
            if res.verified_by == "rejected_unverified"
                || res.verified_by == "rejected_counterexample"
            {
                stats.rewrites_rejected_unverified += 1;
                continue;
            }
            if !res.changed {
                continue;
            }

            let mut emitted = Vec::new();
            let Some(val) = materialize_mba_to_zir(
                &res.simplified,
                &st.leaves,
                out.size,
                addr,
                &mut next_temp,
                &st.lookup_meta,
                &mut emitted,
            ) else {
                continue;
            };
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

    stats.auto_sboxes_extracted = extracted_table_names.len();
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
    fn handles_5var_constant_mixed_and_subexpr_mba() {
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
    fn handles_8var_partition_multi_template_and_nonlinear_mba() {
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

    #[test]
    fn handles_9_to_16_var_nonlinear_mba_anf_sbox_and_cegis() {
        let mut cfg = MbaConfig::default();

        // 1) 9-variable coupled nonlinear MBA (64-bit) < 2s
        let t9 = Instant::now();
        let (e9, n9) = parse_mba_expr(
            "(((v0 ^ v1) + 2 * (v0 & v1)) - (v0 + v1)) + (((v2 | v3) + (v2 & v3)) - (v2 + v3)) + (((v4 ^ v5) + 2 * (v4 & v5)) * (v6 + 1)) - (v4 + v5) * (v6 + 1) + ((v7 ^ v8) + 2 * (v7 & v8))",
            64,
        )
        .unwrap();
        let r9 = simplify_mba_expr(&e9, 64, &cfg);
        assert!(
            t9.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t9.elapsed()
        );
        assert!(r9.changed, "{r9:?}");
        assert!(r9.simplified_cost <= 3, "{r9:?}");
        assert!(concrete_equiv_check(&e9, &r9.simplified, n9.len(), 64));

        // 2) 12-variable nonlinear polynomial/MBA (32-bit) < 2s
        let t12 = Instant::now();
        let (e12, n12) = parse_mba_expr(
            "((a ^ b) + 2 * (a & b)) * ((c | d) + (c & d)) - (a + b) * (c + d) + ((e ^ f) + 2 * (e & f)) + ((g | h) + (g & h)) + ((i ^ j) + 2 * (i & j)) - (i + j) + ((k ^ l) + 2 * (k & l))",
            32,
        )
        .unwrap();
        let r12 = simplify_mba_expr(&e12, 32, &cfg);
        assert!(
            t12.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t12.elapsed()
        );
        assert!(r12.changed, "{r12:?}");
        assert!(r12.simplified_cost < r12.original_cost, "{r12:?}");
        assert!(concrete_equiv_check(&e12, &r12.simplified, n12.len(), 32));

        // 3) 16-variable dense linear/nonlinear MBA (64-bit) < 2s
        let t16 = Instant::now();
        let (e16, n16) = parse_mba_expr(
            "((x0 ^ x1) + 2 * (x0 & x1)) + ((x2 | x3) + (x2 & x3)) + ((x4 ^ x5) + 2 * (x4 & x5)) + ((x6 | x7) + (x6 & x7)) + ((x8 ^ x9) + 2 * (x8 & x9)) + ((x10 | x11) + (x10 & x11)) + ((x12 ^ x13) + 2 * (x12 & x13)) + ((x14 | x15) + (x14 & x15)) - (x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11 + x12 + x13 + x14 + x15) + (x0 ^ x15)",
            64,
        )
        .unwrap();
        let r16 = simplify_mba_expr(&e16, 64, &cfg);
        assert!(
            t16.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t16.elapsed()
        );
        assert!(r16.changed, "{r16:?}");
        assert!(r16.simplified_cost <= 3, "{r16:?}");
        assert!(concrete_equiv_check(&e16, &r16.simplified, n16.len(), 64));

        // 4) Pure-boolean ANF / GF(2) reduction across 10 variables
        let (eanf, nanf) = parse_mba_expr(
            "(x0 ^ (x1 & x2)) ^ ((x1 & x2) ^ (x3 ^ x4)) ^ (x5 | 0) ^ (x6 ^ x7 ^ x8 ^ x9 ^ x5 ^ x6 ^ x7 ^ x8 ^ x9)",
            64,
        )
        .unwrap();
        let ranf = simplify_mba_expr(&eanf, 64, &cfg);
        assert!(ranf.changed, "{ranf:?}");
        assert!(ranf.simplified_cost <= 5, "{ranf:?}");
        assert!(concrete_equiv_check(
            &eanf,
            &ranf.simplified,
            nanf.len(),
            64
        ));

        // 5) Affine-wrapped 4-bit S-box + inverse S-box table cancellation
        let sbox4: Vec<u64> = vec![
            0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7,
        ];
        let mut inv_sbox4 = vec![0u64; 16];
        for (i, &v) in sbox4.iter().enumerate() {
            inv_sbox4[v as usize] = i as u64;
        }
        // Also 8-bit involutive affine S-box: S(x) = (x ^ 0xA5)
        let sbox8: Vec<u64> = (0u64..256).map(|x| x ^ 0xA5).collect();
        cfg.sbox_tables.insert("s4".to_string(), sbox4);
        cfg.sbox_tables.insert("inv_s4".to_string(), inv_sbox4);
        cfg.sbox_tables.insert("s8".to_string(), sbox8);

        let (es4, ns4) = parse_mba_expr("inv_s4(s4(x & 15))", 32).unwrap();
        let rs4 = simplify_mba_expr(&es4, 32, &cfg);
        assert!(rs4.changed, "{rs4:?}");
        assert!(rs4.simplified_cost <= 3, "{rs4:?}");
        assert!(concrete_equiv_check_with_tables(
            &es4,
            &rs4.simplified,
            ns4.len(),
            32,
            &cfg.sbox_tables
        ));

        let (es8, ns8) = parse_mba_expr("(s8(x & 255) ^ 165) + 3", 32).unwrap();
        let rs8 = simplify_mba_expr(&es8, 32, &cfg);
        assert!(rs8.changed, "{rs8:?}");
        assert!(rs8.simplified_cost <= 5, "{rs8:?}");
        assert!(concrete_equiv_check_with_tables(
            &es8,
            &rs8.simplified,
            ns8.len(),
            32,
            &cfg.sbox_tables
        ));

        // 6) CEGIS bounded synthesis + soundness trap
        cfg.enable_cegis = true;
        let (epos, npos) = parse_mba_expr("((x ^ y) | (x & y)) - (x & y)", 16).unwrap();
        let rpos = simplify_mba_expr(&epos, 16, &cfg);
        assert!(rpos.changed && rpos.simplified_cost <= 3, "{rpos:?}");
        assert!(concrete_equiv_check(
            &epos,
            &rpos.simplified,
            npos.len(),
            16
        ));
        let (etrap, ntrap) = parse_mba_expr("(x & 1) + (y & 1)", 32).unwrap();
        let rtrap = simplify_mba_expr(&etrap, 32, &cfg);
        assert!(concrete_equiv_check(
            &etrap,
            &rtrap.simplified,
            ntrap.len(),
            32
        ));
        assert_ne!(
            rtrap.simplified,
            MbaExpr::Add(Box::new(MbaExpr::Var(0)), Box::new(MbaExpr::Var(1)))
        );
    }

    #[test]
    fn permutation_poly_inverse_mixed_shift_and_auto_rodata_sbox() {
        let cfg = MbaConfig::default();

        // 1) Degree-2 permutation polynomial inverse pair mod 2^32 over `x ^ y`
        // P(t) = 3*t + 2*t^2 + 5 (c1=3 odd, c2=2 even -> perm poly!)
        let p = vec![5u64, 3, 2];
        assert!(is_permutation_poly(&p));
        let q = invert_permutation_poly(&p, 32, 32).expect("invert deg-2 perm poly mod 2^32");
        let u = MbaExpr::Xor(Box::new(MbaExpr::Var(0)), Box::new(MbaExpr::Var(1)));
        let inner = build_uni_poly_expr(&q, &u, 32);
        let composed = build_uni_poly_expr(&p, &inner, 32);
        let rp = simplify_mba_expr(&composed, 32, &cfg);
        assert!(rp.changed, "{rp:?}");
        assert!(rp.simplified_cost <= 3, "{rp:?}");
        assert!(concrete_equiv_check(&composed, &rp.simplified, 2, 32));

        // 2) Coupled mixed shift-bitwise MBA `(x + y) - 2*((x >> 1) & (y >> 1))`
        // Verify coupled shift solver + Z3 SMT equivalence
        let (ems, nms) = parse_mba_expr("((x & y) << 1) + (x ^ y)", 32).unwrap();
        let rms = simplify_mba_expr(&ems, 32, &cfg);
        assert!(rms.changed && rms.simplified_cost <= 3, "{rms:?}");
        assert!(concrete_equiv_check(&ems, &rms.simplified, nms.len(), 32));

        // 3) Automatic `.rodata` S-box + inverse S-box extraction from ZIR
        let sbox: [u8; 16] = [
            0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7,
        ];
        let mut inv = [0u8; 16];
        for (i, &v) in sbox.iter().enumerate() {
            inv[v as usize] = i as u8;
        }
        let x0 = VarNode::reg("x0", 8);
        let t_mask = VarNode::temp(1, 8);
        let t_p1 = VarNode::temp(2, 8);
        let t_l1 = VarNode::temp(3, 1);
        let t_z1 = VarNode::temp(4, 8);
        let t_p2 = VarNode::temp(5, 8);
        let t_l2 = VarNode::temp(6, 1);
        let t_z2 = VarNode::temp(7, 8);
        let mut zfunc = ZirFunction {
            name: "sbox_ro".into(),
            architecture: zeus_core::arch::Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![crate::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    crate::ZirInsn {
                        address: 0x1000,
                        op: Op::And,
                        output: Some(t_mask.clone()),
                        inputs: vec![x0, VarNode::constant(15, 8)],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(t_p1.clone()),
                        inputs: vec![VarNode::constant(0x4000, 8), t_mask],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x1008,
                        op: Op::Load,
                        output: Some(t_l1.clone()),
                        inputs: vec![t_p1],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x100c,
                        op: Op::ZExt,
                        output: Some(t_z1.clone()),
                        inputs: vec![t_l1],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x1010,
                        op: Op::Add,
                        output: Some(t_p2.clone()),
                        inputs: vec![VarNode::constant(0x4010, 8), t_z1],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x1014,
                        op: Op::Load,
                        output: Some(t_l2.clone()),
                        inputs: vec![t_p2],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x1018,
                        op: Op::ZExt,
                        output: Some(t_z2.clone()),
                        inputs: vec![t_l2],
                        note: None,
                    },
                    crate::ZirInsn {
                        address: 0x101c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t_z2],
                        note: None,
                    },
                ],
            }],
        };
        crate::to_ssa(&mut zfunc);
        crate::optimize(&mut zfunc);
        let reader = |addr: u64, len: usize| -> Option<Vec<u8>> {
            if addr == 0x4000 && len <= 16 {
                Some(sbox[..len].to_vec())
            } else if addr == 0x4010 && len <= 16 {
                Some(inv[..len].to_vec())
            } else {
                None
            }
        };
        let stats = simplify_mba_in_function_with_mem(&mut zfunc, &cfg, Some(&reader));
        assert!(stats.auto_sboxes_extracted >= 2, "{stats:?}");
        assert!(stats.expressions_simplified >= 1, "{stats:?}");
        assert!(
            zfunc
                .blocks
                .iter()
                .flat_map(|b| &b.insns)
                .all(|i| i.op != Op::Load),
            "expected S-box loads collapsed away"
        );
    }

    #[test]
    fn sbox_lookup_reduce_runs_exhaustive_2w_verification_gate() {
        let mut sbox = vec![0u64; 256];
        let mut inv = vec![0u64; 256];
        for i in 0..256u64 {
            let y = i ^ 0x5A;
            sbox[i as usize] = y;
            inv[y as usize] = i;
        }
        let mut cfg = MbaConfig {
            sbox_tables: BTreeMap::from([
                ("sbox".into(), sbox.clone()),
                ("inv".into(), inv.clone()),
            ]),
            ..MbaConfig::default()
        };
        let x = MbaExpr::Var(0);
        let roundtrip = MbaExpr::Lookup(
            "inv".into(),
            Box::new(MbaExpr::Lookup("sbox".into(), Box::new(x.clone()))),
        );
        let verified = simplify_mba_expr(&roundtrip, 8, &cfg);
        assert!(verified.changed, "{verified:?}");
        assert_eq!(verified.simplified, x);

        // Corrupt a single entry at index 200^0x5A to ensure the 2^w exhaustive gate catches it
        let mut bad_inv = inv;
        bad_inv[(200 ^ 0x5A) as usize] ^= 1;
        cfg.sbox_tables.insert("inv".into(), bad_inv);
        let rejected = simplify_mba_expr(&roundtrip, 8, &cfg);
        assert!(
            !rejected.changed,
            "corrupt sbox must be rejected: {rejected:?}"
        );
    }

    #[test]
    fn materialize_lookup_masks_index_and_normalizes_var_width() {
        let idx_expr = MbaExpr::Add(Box::new(MbaExpr::Var(0)), Box::new(MbaExpr::Const(5)));
        let lookup = MbaExpr::Lookup("sbox".into(), Box::new(idx_expr));
        let leaves = vec![VarNode::reg("rdi", 4).with_version(1)];
        let lookup_meta = BTreeMap::from([("sbox".into(), (0x2020u64, 1u16, 256usize))]);
        let mut next_temp = 100u64;
        let mut out = Vec::new();
        let val = materialize_mba_to_zir(
            &lookup,
            &leaves,
            4,
            0x1000,
            &mut next_temp,
            &lookup_meta,
            &mut out,
        )
        .expect("lookup materialization");
        assert_eq!(val.size, 4);
        assert!(
            out.iter()
                .any(|i| i.op == Op::And && i.inputs.len() == 2 && i.inputs[1].offset == 0xff),
            "expected & 0xff mask before table base add: {out:?}"
        );
        let load = out
            .iter()
            .find(|i| i.op == Op::Load)
            .expect("expected Op::Load");
        let ptr_def = out
            .iter()
            .find(|i| i.output.as_ref() == Some(&load.inputs[0]))
            .expect("expected ptr add");
        assert_eq!(ptr_def.op, Op::Add);
        assert_eq!(ptr_def.inputs[0].offset, 0x2020);
        // The masked temp must feed the Add with base 0x2020 so constant folding cannot merge arg0 + 0x2025.
        let idx_def = out
            .iter()
            .find(|i| i.output.as_ref() == Some(&ptr_def.inputs[1]))
            .expect("expected masked idx def");
        assert_eq!(idx_def.op, Op::And);
        assert_eq!(idx_def.inputs[1].offset, 0xff);
    }

    #[test]
    fn narrow_extraction_does_not_unwrap_wider_lshr() {
        let mut func = ZirFunction {
            name: "rot_trunc".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            blocks: vec![crate::ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Shl,
                        output: Some(VarNode::temp(1, 4).with_version(1)),
                        inputs: vec![
                            VarNode::reg("rdi", 4).with_version(1),
                            VarNode::constant(5, 4),
                        ],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::LShr,
                        output: Some(VarNode::temp(2, 4).with_version(1)),
                        inputs: vec![
                            VarNode::reg("rdi", 4).with_version(1),
                            VarNode::constant(27, 4),
                        ],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Or,
                        output: Some(VarNode::temp(3, 4).with_version(1)),
                        inputs: vec![
                            VarNode::temp(1, 4).with_version(1),
                            VarNode::temp(2, 4).with_version(1),
                        ],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1006,
                        op: Op::Trunc,
                        output: Some(VarNode::temp(4, 1).with_version(1)),
                        inputs: vec![VarNode::temp(3, 4).with_version(1)],
                        note: None,
                    },
                ],
            }],
            is_ssa: true,
        };
        let stats = simplify_mba_in_function(&mut func, &MbaConfig::default());
        assert_eq!(stats.expressions_simplified, 0);
        assert!(
            func.blocks[0].insns.iter().any(|i| i.op == Op::LShr),
            "wider LShr inside narrowed rotate must remain intact: {:?}",
            func.blocks[0].insns
        );
    }
}
