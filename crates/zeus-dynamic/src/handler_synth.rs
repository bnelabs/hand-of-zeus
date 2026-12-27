//! Black-box I/O handler & function semantics synthesizer for devirtualization.
//!
//! Given observed register-input -> return-value samples (from dynamic trace slices
//! or direct `ZirEmulator` probing), recovers a compact, lifted `ZirFunction` over
//! `(Add, Sub, Mul, Xor, And, Or, Shl, LShr, Neg, Not, RotL, RotR)` using:
//! 1. Derived constant extraction from sample differences/XORs;
//! 2. Bottom-up observational-equivalence enumeration (deduplicating expressions with
//!    identical evaluation vectors across all training samples);
//! 3. Algebraic delta / XOR-key / Hensel-lifted affine `(m * e + c mod 2^w)` matching;
//! 4. Bounded UCT / MCTS tree search when deeper expressions exceed enum size bounds;
//! 5. Unseen held-out `ZirEmulator` verification (`verify_samples`) before acceptance.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use zeus_core::arch::{Architecture, Endian};
use zeus_core::memory::AddressSpace;
use zeus_ir::{Op, VarNode, ZirBlock, ZirFunction, ZirInsn};

use zeus_analysis::Analysis;

use crate::emu::{EmuStopReason, ZirEmulator, canonical_reg};

/// Single black-box I/O observation for a candidate handler/function.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HandlerIoSample {
    /// Values assigned to `input_regs` in positional order.
    pub inputs: Vec<u64>,
    /// Observed return value from `ZirEmulator` / native execution.
    pub output: u64,
}

/// Configuration bounds for black-box I/O handler synthesis.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SynthConfig {
    /// Maximum AST node count for exhaustive bottom-up observational enumeration.
    pub max_enum_size: usize,
    /// Maximum unique semantic equivalence classes retained in the enumeration bank.
    pub max_enum_exprs: usize,
    /// Maximum MCTS rollouts if observational enumeration + affine solve do not close.
    pub max_mcts_rollouts: usize,
    /// Number of held-out unseen test inputs required to confirm equivalence.
    pub verify_samples: usize,
    /// Step limit per `ZirEmulator` invocation.
    pub emu_max_steps: usize,
}

impl Default for SynthConfig {
    fn default() -> Self {
        Self {
            max_enum_size: 5,
            max_enum_exprs: 4_096,
            max_mcts_rollouts: 512,
            verify_samples: 16,
            emu_max_steps: 100_000,
        }
    }
}

/// Compact bitvector AST recovered from black-box I/O samples.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SynthExpr {
    /// Positional input register index into `input_regs`.
    Var(usize),
    /// Bitvector immediate masked to `width_bytes * 8` bits.
    Const(u64),
    Neg(Box<SynthExpr>),
    Not(Box<SynthExpr>),
    Add(Box<SynthExpr>, Box<SynthExpr>),
    Sub(Box<SynthExpr>, Box<SynthExpr>),
    Mul(Box<SynthExpr>, Box<SynthExpr>),
    Xor(Box<SynthExpr>, Box<SynthExpr>),
    And(Box<SynthExpr>, Box<SynthExpr>),
    Or(Box<SynthExpr>, Box<SynthExpr>),
    Shl(Box<SynthExpr>, Box<SynthExpr>),
    LShr(Box<SynthExpr>, Box<SynthExpr>),
    RotL(Box<SynthExpr>, u32),
    RotR(Box<SynthExpr>, u32),
}

impl SynthExpr {
    /// AST search weight (prioritizes pure multi-variable ALU compositions before constants/rotations).
    pub fn search_cost(&self) -> usize {
        match self {
            Self::Var(_) => 1,
            Self::Const(_) => 2,
            Self::Neg(a) | Self::Not(a) | Self::RotL(a, _) | Self::RotR(a, _) => {
                2 + a.search_cost()
            }
            Self::Shl(a, b) | Self::LShr(a, b) => 2 + a.search_cost() + b.search_cost(),
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::Mul(a, b)
            | Self::Xor(a, b)
            | Self::And(a, b)
            | Self::Or(a, b) => 1 + a.search_cost() + b.search_cost(),
        }
    }

    /// Total AST node count.
    pub fn node_count(&self) -> usize {
        match self {
            Self::Var(_) | Self::Const(_) => 1,
            Self::Neg(a) | Self::Not(a) | Self::RotL(a, _) | Self::RotR(a, _) => 1 + a.node_count(),
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::Mul(a, b)
            | Self::Xor(a, b)
            | Self::And(a, b)
            | Self::Or(a, b)
            | Self::Shl(a, b)
            | Self::LShr(a, b) => 1 + a.node_count() + b.node_count(),
        }
    }
}

/// Successful synthesis artifact ready for ZIR replacement or reporting.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SynthesizedHandler {
    /// Recovered semantic expression over `input_regs`.
    pub expr: SynthExpr,
    /// Ordered canonical input register names corresponding to `Var(0..n)`.
    pub input_regs: Vec<String>,
    /// Operand bitvector width in bytes (`1`, `2`, `4`, or `8`).
    pub width_bytes: u16,
    /// Lowered single-block `ZirFunction` computing `expr` and returning via ABI return reg.
    pub function: ZirFunction,
    /// Strategy tag describing which phase discovered the handler.
    pub strategy: String,
    /// Number of training + held-out samples confirmed exact.
    pub samples_matched: usize,
    /// Whether all held-out unseen `ZirEmulator` verification runs agreed 100%.
    pub verification_passed: bool,
}

#[inline]
fn width_bits_and_mask(width_bytes: u16) -> (u32, u64) {
    let bytes = width_bytes.clamp(1, 8);
    let bits = u32::from(bytes) * 8;
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    (bits, mask)
}

/// Evaluate `expr` modulo `2^(width_bytes * 8)` on `inputs`.
pub fn eval_synth_expr(expr: &SynthExpr, inputs: &[u64], width_bytes: u16) -> u64 {
    let (bits, mask) = width_bits_and_mask(width_bytes);
    eval_inner(expr, inputs, bits, mask)
}

fn eval_inner(expr: &SynthExpr, inputs: &[u64], bits: u32, mask: u64) -> u64 {
    match expr {
        SynthExpr::Var(idx) => inputs.get(*idx).copied().unwrap_or(0) & mask,
        SynthExpr::Const(c) => *c & mask,
        SynthExpr::Neg(a) => (0u64.wrapping_sub(eval_inner(a, inputs, bits, mask))) & mask,
        SynthExpr::Not(a) => (!eval_inner(a, inputs, bits, mask)) & mask,
        SynthExpr::Add(a, b) => {
            eval_inner(a, inputs, bits, mask).wrapping_add(eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::Sub(a, b) => {
            eval_inner(a, inputs, bits, mask).wrapping_sub(eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::Mul(a, b) => {
            eval_inner(a, inputs, bits, mask).wrapping_mul(eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::Xor(a, b) => {
            (eval_inner(a, inputs, bits, mask) ^ eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::And(a, b) => {
            (eval_inner(a, inputs, bits, mask) & eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::Or(a, b) => {
            (eval_inner(a, inputs, bits, mask) | eval_inner(b, inputs, bits, mask)) & mask
        }
        SynthExpr::Shl(a, b) => {
            let lhs = eval_inner(a, inputs, bits, mask);
            let rhs = eval_inner(b, inputs, bits, mask);
            if rhs >= u64::from(bits) {
                0
            } else {
                lhs.wrapping_shl(rhs as u32) & mask
            }
        }
        SynthExpr::LShr(a, b) => {
            let lhs = eval_inner(a, inputs, bits, mask);
            let rhs = eval_inner(b, inputs, bits, mask);
            if rhs >= u64::from(bits) {
                0
            } else {
                (lhs & mask).wrapping_shr(rhs as u32) & mask
            }
        }
        SynthExpr::RotL(a, r) => {
            let v = eval_inner(a, inputs, bits, mask);
            let s = *r % bits;
            if s == 0 {
                v
            } else {
                ((v.wrapping_shl(s)) | (v.wrapping_shr(bits - s))) & mask
            }
        }
        SynthExpr::RotR(a, r) => {
            let v = eval_inner(a, inputs, bits, mask);
            let s = *r % bits;
            if s == 0 {
                v
            } else {
                ((v.wrapping_shr(s)) | (v.wrapping_shl(bits - s))) & mask
            }
        }
    }
}

fn eval_vector(expr: &SynthExpr, samples: &[HandlerIoSample], bits: u32, mask: u64) -> Vec<u64> {
    samples
        .iter()
        .map(|s| eval_inner(expr, &s.inputs, bits, mask))
        .collect()
}

fn extract_candidate_constants(samples: &[HandlerIoSample], bits: u32, mask: u64) -> Vec<u64> {
    let mut freq: BTreeMap<u64, usize> = BTreeMap::new();
    let mut tally = |val: u64, weight: usize| {
        let v = val & mask;
        if v != 0 {
            *freq.entry(v).or_insert(0) += weight;
        }
    };

    for s in samples {
        tally(s.output, 2);
        for &inp in &s.inputs {
            let xk = (s.output ^ inp) & mask;
            let ak = s.output.wrapping_sub(inp) & mask;
            let sk = inp.wrapping_sub(s.output) & mask;
            tally(xk, 4);
            tally(ak, 4);
            tally(sk, 3);
        }
        // Sample pairwise sample differences `(out_i ^ out_j)` / `(out_i - out_j)` can reveal masks/strides.
        if let Some(first) = samples.first() {
            let xor_diff = (s.output ^ first.output) & mask;
            tally(xor_diff, 1);
            if let (Some(&in0), Some(&inf)) = (s.inputs.first(), first.inputs.first())
                && in0 == inf
            {
                tally(s.output.wrapping_sub(first.output), 2);
            }
        }
    }

    let mut ranked: Vec<(usize, u64)> = freq.into_iter().map(|(c, cnt)| (cnt, c)).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |c: u64| {
        let v = c & mask;
        if v != 0 && seen.insert(v) {
            out.push(v);
        }
    };

    // High-frequency sample-derived constants first, followed by standard widths/bitmasks.
    for (_, c) in ranked.into_iter().take(12) {
        push(c);
    }
    for &c in &[1u64, 2, 3, 4, 8, 0xff] {
        push(c);
    }
    for &shift in &[16u32, 24, 31, 32] {
        if shift < bits.min(64) {
            push((1u64 << shift).wrapping_sub(1));
        }
    }
    out
}

/// Check exact equality, constant-delta `e + d`, XOR key `e ^ k`, or affine `m * e + c (mod 2^w)`.
fn match_with_algebraic_closure(
    expr: &SynthExpr,
    vec: &[u64],
    targets: &[u64],
    bits: u32,
    mask: u64,
) -> Option<(SynthExpr, &'static str)> {
    if vec.len() != targets.len() || vec.is_empty() {
        return None;
    }
    if vec == targets {
        return Some((expr.clone(), "obs_enum"));
    }

    // 1. Constant additive delta: target[i] == vec[i] + d (mod 2^w)
    let d = targets[0].wrapping_sub(vec[0]) & mask;
    if d != 0
        && vec
            .iter()
            .zip(targets)
            .all(|(&v, &t)| (v.wrapping_add(d) & mask) == t)
    {
        return Some((
            SynthExpr::Add(Box::new(expr.clone()), Box::new(SynthExpr::Const(d))),
            "obs_const_delta",
        ));
    }

    // 2. Constant XOR key: target[i] == vec[i] ^ k
    let k = targets[0] ^ vec[0];
    if k != 0 && vec.iter().zip(targets).all(|(&v, &t)| (v ^ k) == t) {
        return Some((
            SynthExpr::Xor(Box::new(expr.clone()), Box::new(SynthExpr::Const(k))),
            "obs_xor_key",
        ));
    }

    // 3. Linear affine map: target[i] == m * vec[i] + c (mod 2^w) solved via Hensel inverse.
    if vec.len() >= 2 {
        for i in 1..vec.len() {
            let dv = vec[i].wrapping_sub(vec[0]) & mask;
            if dv == 0 {
                continue;
            }
            let dt = targets[i].wrapping_sub(targets[0]) & mask;
            let tz = dv.trailing_zeros();
            if tz >= bits || (dt != 0 && dt.trailing_zeros() < tz) {
                continue;
            }
            let dv_odd = u128::from(dv >> tz);
            let red_bits = bits - tz;
            let red_mask = if red_bits >= 64 {
                u128::from(u64::MAX)
            } else {
                (1u128 << red_bits) - 1
            };
            let mut inv = 1u128;
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u128.wrapping_sub(dv_odd.wrapping_mul(inv)));
            }
            let m_base = (u128::from(dt >> tz).wrapping_mul(inv)) & red_mask;
            let step = if red_bits >= 64 {
                0u128
            } else {
                1u128 << red_bits
            };
            let trials = if tz <= 4 && step > 0 { 1usize << tz } else { 1 };
            for lift_idx in 0..trials {
                let m = ((m_base + (lift_idx as u128) * step) & u128::from(mask)) as u64;
                let c = targets[0].wrapping_sub(m.wrapping_mul(vec[0])) & mask;
                let all_ok = vec
                    .iter()
                    .zip(targets)
                    .all(|(&v, &t)| ((v.wrapping_mul(m).wrapping_add(c)) & mask) == t);
                if all_ok {
                    let mul_expr = if m == 1 {
                        expr.clone()
                    } else {
                        SynthExpr::Mul(Box::new(expr.clone()), Box::new(SynthExpr::Const(m)))
                    };
                    let full = if c == 0 {
                        mul_expr
                    } else {
                        SynthExpr::Add(Box::new(mul_expr), Box::new(SynthExpr::Const(c)))
                    };
                    return Some((full, "obs_affine"));
                }
            }
        }
    }

    None
}

fn shift_amounts(bits: u32) -> Vec<u32> {
    [1u32, 3, 4, 5, 7, 8, 13, 16]
        .into_iter()
        .filter(|&s| s > 0 && s < bits)
        .collect()
}

/// Bitwise agreement score in `[0.0, 1.0]` used to guide bounded MCTS rollouts.
fn bitwise_score(vec: &[u64], targets: &[u64], bits: u32, mask: u64) -> f64 {
    if vec.is_empty() {
        return 0.0;
    }
    let total_bits = (vec.len() as f64) * f64::from(bits);
    let differing: u32 = vec
        .iter()
        .zip(targets)
        .map(|(&v, &t)| ((v ^ t) & mask).count_ones())
        .sum();
    (total_bits - f64::from(differing)) / total_bits.max(1.0)
}

#[inline]
fn next_rng(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

struct MctsArm {
    expr: SynthExpr,
    visits: usize,
    total_reward: f64,
    best_reward: f64,
}

fn mcts_uct_search(
    bank: &[(SynthExpr, Vec<u64>)],
    consts: &[u64],
    samples: &[HandlerIoSample],
    targets: &[u64],
    bits: u32,
    mask: u64,
    cfg: &SynthConfig,
) -> Option<(SynthExpr, &'static str)> {
    if bank.is_empty() || cfg.max_mcts_rollouts == 0 {
        return None;
    }
    let mut arms: Vec<MctsArm> = Vec::new();
    let mut seeded = HashSet::new();
    for (idx, (e, v)) in bank.iter().enumerate() {
        if matches!(e, SynthExpr::Var(_)) {
            seeded.insert(idx);
            let r = bitwise_score(v, targets, bits, mask);
            arms.push(MctsArm {
                expr: e.clone(),
                visits: 1,
                total_reward: r,
                best_reward: r,
            });
        }
    }
    // Also seed non-constant rotated/shifted expressions (e.g. size 3..=4 building blocks)
    // and top bitwise-agreeing candidates across the entire bank.
    let mut ranked: Vec<(f64, usize)> = bank
        .iter()
        .enumerate()
        .filter(|(idx, (e, _))| !seeded.contains(idx) && !matches!(e, SynthExpr::Const(_)))
        .map(|(idx, (e, v))| {
            let cost_bonus = if e.search_cost() <= 5 { 0.35 } else { 0.0 };
            let rot_bonus = match e {
                SynthExpr::RotL(inner, _) | SynthExpr::RotR(inner, _) => {
                    if matches!(**inner, SynthExpr::Var(_)) {
                        0.05
                    } else {
                        0.45
                    }
                }
                _ => 0.0,
            };
            (
                bitwise_score(v, targets, bits, mask) + cost_bonus + rot_bonus,
                idx,
            )
        })
        .collect();
    ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    for (r, idx) in ranked.into_iter().take(160) {
        let (e, _) = &bank[idx];
        arms.push(MctsArm {
            expr: e.clone(),
            visits: 1,
            total_reward: r,
            best_reward: r,
        });
    }
    let var_count = arms
        .iter()
        .take_while(|a| matches!(a.expr, SynthExpr::Var(_)))
        .count()
        .max(1);
    if arms.is_empty() {
        return None;
    }
    let mut seen: HashSet<Vec<u64>> = bank.iter().map(|(_, v)| v.clone()).collect();
    let shifts = shift_amounts(bits);
    let mut rng = 0x517c_c1b7_2722_0a95u64 ^ (samples.len() as u64);

    for step in 0..cfg.max_mcts_rollouts {
        let total_visits: usize = arms.iter().map(|a| a.visits).sum();
        let ln_total = (total_visits.max(1) as f64).ln();

        // UCT selection across top candidate root arms.
        let mut best_idx = 0usize;
        let mut best_uct = f64::NEG_INFINITY;
        for (i, arm) in arms.iter().enumerate() {
            let mean = arm.total_reward / (arm.visits as f64);
            let explore = 1.414 * (ln_total / (arm.visits as f64)).sqrt();
            let uct = mean.max(arm.best_reward) + explore;
            if uct > best_uct {
                best_uct = uct;
                best_idx = i;
            }
        }

        // Progressive widening: early visits on each compact arm deterministically test
        // Xor/Add/Sub with input registers before sampling deeper random rollout branches.
        let visits_so_far = arms[best_idx].visits;
        let lhs = arms[best_idx].expr.clone();
        let cand = if visits_so_far <= var_count * 3 {
            let slot = visits_so_far - 1;
            let var_idx = slot % var_count;
            let v_expr = arms[var_idx].expr.clone();
            match slot / var_count {
                0 => SynthExpr::Xor(Box::new(lhs), Box::new(v_expr)),
                1 => SynthExpr::Add(Box::new(lhs), Box::new(v_expr)),
                _ => SynthExpr::Sub(Box::new(lhs), Box::new(v_expr)),
            }
        } else {
            let rhs_idx = if next_rng(&mut rng).is_multiple_of(2) {
                (next_rng(&mut rng) as usize) % var_count
            } else {
                (next_rng(&mut rng) as usize) % arms.len()
            };
            let rhs = arms[rhs_idx].expr.clone();
            let op_pick = next_rng(&mut rng) % 10;
            match op_pick {
                0 => SynthExpr::Add(Box::new(lhs), Box::new(rhs)),
                1 => SynthExpr::Sub(Box::new(lhs), Box::new(rhs)),
                2 => SynthExpr::Xor(Box::new(lhs), Box::new(rhs)),
                3 => SynthExpr::Mul(Box::new(lhs), Box::new(rhs)),
                4 => SynthExpr::And(Box::new(lhs), Box::new(rhs)),
                5 => SynthExpr::Or(Box::new(lhs), Box::new(rhs)),
                6 => {
                    let s = shifts[(next_rng(&mut rng) as usize) % shifts.len().max(1)];
                    SynthExpr::RotL(Box::new(lhs), s)
                }
                7 => {
                    let s = shifts[(next_rng(&mut rng) as usize) % shifts.len().max(1)];
                    SynthExpr::RotR(Box::new(lhs), s)
                }
                8 => {
                    let c = consts[(next_rng(&mut rng) as usize) % consts.len().max(1)];
                    SynthExpr::Xor(Box::new(lhs), Box::new(SynthExpr::Const(c)))
                }
                _ => {
                    let s = shifts[(next_rng(&mut rng) as usize) % shifts.len().max(1)];
                    SynthExpr::Shl(Box::new(lhs), Box::new(SynthExpr::Const(u64::from(s))))
                }
            }
        };

        let vec = eval_vector(&cand, samples, bits, mask);
        if let Some((solved, strat)) =
            match_with_algebraic_closure(&cand, &vec, targets, bits, mask)
        {
            let tag = match strat {
                "obs_enum" => "mcts_uct",
                "obs_affine" => "mcts_affine",
                _ => "mcts_closure",
            };
            return Some((solved, tag));
        }

        let score = bitwise_score(&vec, targets, bits, mask);
        arms[best_idx].visits += 1;
        arms[best_idx].total_reward += score;
        if score > arms[best_idx].best_reward {
            arms[best_idx].best_reward = score;
        }
        if arms.len() < 192 && seen.insert(vec.clone()) {
            arms.push(MctsArm {
                expr: cand,
                visits: 1,
                total_reward: score,
                best_reward: score,
            });
        } else if step % 32 == 31
            && let Some(worst) = arms.iter_mut().min_by(|a, b| {
                a.best_reward
                    .partial_cmp(&b.best_reward)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            && score > worst.best_reward
        {
            *worst = MctsArm {
                expr: cand,
                visits: 1,
                total_reward: score,
                best_reward: score,
            };
        }
    }
    None
}

fn abi_return_register(arch: Architecture) -> (&'static str, u16) {
    match arch {
        Architecture::X86_64 => ("rax", 8),
        Architecture::X86 => ("eax", 4),
        Architecture::Arm64 => ("x0", 8),
        Architecture::Arm | Architecture::Thumb => ("r0", 4),
        Architecture::RiscV64 => ("a0", 8),
        Architecture::RiscV32 => ("a0", 4),
        _ => ("rax", 8),
    }
}

fn canonical_reg_width(arch: Architecture, reg: &str) -> u16 {
    let lower = reg.to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => {
            if matches!(
                lower.as_str(),
                "eax"
                    | "ebx"
                    | "ecx"
                    | "edx"
                    | "esi"
                    | "edi"
                    | "ebp"
                    | "esp"
                    | "r8d"
                    | "r9d"
                    | "r10d"
                    | "r11d"
                    | "r12d"
                    | "r13d"
                    | "r14d"
                    | "r15d"
            ) {
                4
            } else {
                8
            }
        }
        Architecture::Arm64 => {
            if lower.starts_with('w') {
                4
            } else {
                8
            }
        }
        Architecture::RiscV64 => 8,
        _ => 4,
    }
}

/// Lower a synthesized `SynthExpr` into an executable single-block `ZirFunction`.
pub fn lower_synth_expr_to_zir(
    fn_name: &str,
    arch: Architecture,
    input_regs: &[String],
    width_bytes: u16,
    expr: &SynthExpr,
    sign_extend_ret: bool,
) -> ZirFunction {
    let (bits, mask) = width_bits_and_mask(width_bytes);
    let op_bytes = width_bytes.clamp(1, 8);
    let mut insns = Vec::new();
    let mut next_addr = 0x1000u64;
    let mut next_temp = 0u64;

    let mut emit = |op: Op, output: Option<VarNode>, inputs: Vec<VarNode>| {
        insns.push(ZirInsn {
            address: next_addr,
            op,
            output,
            inputs,
            note: Some("handler_synth".to_string()),
        });
        next_addr += 4;
    };

    struct EmitCtx<'a> {
        arch: Architecture,
        input_regs: &'a [String],
        op_bytes: u16,
        bits: u32,
        mask: u64,
    }

    fn emit_expr<F>(
        expr: &SynthExpr,
        ctx: &EmitCtx<'_>,
        next_temp: &mut u64,
        emit: &mut F,
    ) -> VarNode
    where
        F: FnMut(Op, Option<VarNode>, Vec<VarNode>),
    {
        let alloc_tmp = |nt: &mut u64| -> VarNode {
            let v = VarNode::temp(*nt, ctx.op_bytes);
            *nt += 1;
            v
        };
        match expr {
            SynthExpr::Var(idx) => {
                let reg_name = ctx
                    .input_regs
                    .get(*idx)
                    .map(String::as_str)
                    .unwrap_or("rdi");
                let reg_w = canonical_reg_width(ctx.arch, reg_name);
                let src = VarNode::reg(reg_name, reg_w);
                let out = alloc_tmp(next_temp);
                let op = if ctx.op_bytes < reg_w {
                    Op::Trunc
                } else {
                    Op::Copy
                };
                emit(op, Some(out.clone()), vec![src]);
                out
            }
            SynthExpr::Const(c) => VarNode::constant(*c & ctx.mask, ctx.op_bytes),
            SynthExpr::Neg(a) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Neg, Some(out.clone()), vec![av]);
                out
            }
            SynthExpr::Not(a) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Not, Some(out.clone()), vec![av]);
                out
            }
            SynthExpr::Add(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Add, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::Sub(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Sub, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::Mul(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Mul, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::Xor(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Xor, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::And(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::And, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::Or(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Or, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::Shl(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::Shl, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::LShr(a, b) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let bv = emit_expr(b, ctx, next_temp, emit);
                let out = alloc_tmp(next_temp);
                emit(Op::LShr, Some(out.clone()), vec![av, bv]);
                out
            }
            SynthExpr::RotL(a, r) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let s = *r % ctx.bits;
                if s == 0 {
                    return av;
                }
                let lo = alloc_tmp(next_temp);
                emit(
                    Op::Shl,
                    Some(lo.clone()),
                    vec![av.clone(), VarNode::constant(u64::from(s), ctx.op_bytes)],
                );
                let hi = alloc_tmp(next_temp);
                emit(
                    Op::LShr,
                    Some(hi.clone()),
                    vec![av, VarNode::constant(u64::from(ctx.bits - s), ctx.op_bytes)],
                );
                let out = alloc_tmp(next_temp);
                emit(Op::Or, Some(out.clone()), vec![lo, hi]);
                out
            }
            SynthExpr::RotR(a, r) => {
                let av = emit_expr(a, ctx, next_temp, emit);
                let s = *r % ctx.bits;
                if s == 0 {
                    return av;
                }
                let hi = alloc_tmp(next_temp);
                emit(
                    Op::LShr,
                    Some(hi.clone()),
                    vec![av.clone(), VarNode::constant(u64::from(s), ctx.op_bytes)],
                );
                let lo = alloc_tmp(next_temp);
                emit(
                    Op::Shl,
                    Some(lo.clone()),
                    vec![av, VarNode::constant(u64::from(ctx.bits - s), ctx.op_bytes)],
                );
                let out = alloc_tmp(next_temp);
                emit(Op::Or, Some(out.clone()), vec![hi, lo]);
                out
            }
        }
    }

    let ctx = EmitCtx {
        arch,
        input_regs,
        op_bytes,
        bits,
        mask,
    };
    let val_node = emit_expr(expr, &ctx, &mut next_temp, &mut emit);
    let (ret_name, ret_bytes) = abi_return_register(arch);
    let ret_var = VarNode::reg(ret_name, ret_bytes);
    let final_op = if op_bytes < ret_bytes {
        if sign_extend_ret { Op::SExt } else { Op::ZExt }
    } else if op_bytes > ret_bytes {
        Op::Trunc
    } else {
        Op::Copy
    };
    emit(final_op, Some(ret_var.clone()), vec![val_node]);
    emit(Op::Return, None, vec![ret_var]);

    ZirFunction {
        name: format!("{fn_name}_synth"),
        architecture: arch,
        entry: 0,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            insns,
            predecessors: Vec::new(),
            successors: Vec::new(),
        }],
        is_ssa: false,
    }
}

/// Synthesize a compact `ZirFunction` directly from black-box I/O samples.
pub fn synthesize_handler_from_io(
    fn_name: &str,
    arch: Architecture,
    input_regs: &[String],
    samples: &[HandlerIoSample],
    width_bytes: u16,
    cfg: &SynthConfig,
) -> Option<SynthesizedHandler> {
    if samples.is_empty() || input_regs.is_empty() {
        return None;
    }
    let (bits, mask) = width_bits_and_mask(width_bytes);
    let sign_extend_ret = width_bytes < 8
        && samples.iter().any(|s| {
            let low = s.output & mask;
            let sign_bit = (low >> (bits - 1)) & 1 == 1;
            sign_bit && (s.output & !mask) == (!mask)
        });
    let targets: Vec<u64> = samples.iter().map(|s| s.output & mask).collect();
    let consts = extract_candidate_constants(samples, bits, mask);

    let mut bank: Vec<(SynthExpr, Vec<u64>)> = Vec::new();
    let mut seen: HashSet<Vec<u64>> = HashSet::new();

    let mut solution: Option<(SynthExpr, String)> = None;

    let try_add = |expr: SynthExpr,
                   bank: &mut Vec<(SynthExpr, Vec<u64>)>,
                   seen: &mut HashSet<Vec<u64>>,
                   solution: &mut Option<(SynthExpr, String)>| {
        if solution.is_some() || bank.len() >= cfg.max_enum_exprs {
            return;
        }
        let vec = eval_vector(&expr, samples, bits, mask);
        if let Some((solved, strat)) =
            match_with_algebraic_closure(&expr, &vec, &targets, bits, mask)
        {
            *solution = Some((solved, strat.to_string()));
            return;
        }
        if seen.insert(vec.clone()) {
            bank.push((expr, vec));
        }
    };

    // Size 1: Vars + minimal interior Consts (outer constants are handled analytically).
    for idx in 0..input_regs.len() {
        try_add(SynthExpr::Var(idx), &mut bank, &mut seen, &mut solution);
    }
    for &c in &consts {
        try_add(SynthExpr::Const(c), &mut bank, &mut seen, &mut solution);
    }

    let shifts = shift_amounts(bits);

    let max_cost = cfg.max_enum_size.max(3) + 1;

    // Weighted-cost bottom-up observational equivalence: prioritizes multi-var ALU trees
    // and rotated pure ALU trees (`cost <= 5`) before unary/constant combinations expand.
    for target_cost in 3..=max_cost {
        if solution.is_some() || bank.len() >= cfg.max_enum_exprs {
            break;
        }
        let snap_len = bank.len();
        let mut tier: Vec<SynthExpr> = Vec::new();

        for (i, (a, _)) in bank.iter().enumerate().take(snap_len) {
            let si = a.search_cost();
            for (j, (b, _)) in bank.iter().enumerate().take(snap_len).skip(i) {
                let sj = b.search_cost();
                if si + sj + 1 == target_cost
                    && !(matches!(a, SynthExpr::Const(_)) && matches!(b, SynthExpr::Const(_)))
                {
                    tier.push(SynthExpr::Add(Box::new(a.clone()), Box::new(b.clone())));
                    tier.push(SynthExpr::Xor(Box::new(a.clone()), Box::new(b.clone())));
                    tier.push(SynthExpr::Mul(Box::new(a.clone()), Box::new(b.clone())));
                    tier.push(SynthExpr::And(Box::new(a.clone()), Box::new(b.clone())));
                    tier.push(SynthExpr::Or(Box::new(a.clone()), Box::new(b.clone())));
                    tier.push(SynthExpr::Sub(Box::new(a.clone()), Box::new(b.clone())));
                    if i != j {
                        tier.push(SynthExpr::Sub(Box::new(b.clone()), Box::new(a.clone())));
                    }
                }
                if si + sj + 2 == target_cost {
                    if let SynthExpr::Const(sv) = b
                        && *sv > 0
                        && *sv < u64::from(bits)
                        && !matches!(a, SynthExpr::Const(_))
                    {
                        tier.push(SynthExpr::Shl(Box::new(a.clone()), Box::new(b.clone())));
                        tier.push(SynthExpr::LShr(Box::new(a.clone()), Box::new(b.clone())));
                    }
                    if i != j
                        && let SynthExpr::Const(sv) = a
                        && *sv > 0
                        && *sv < u64::from(bits)
                        && !matches!(b, SynthExpr::Const(_))
                    {
                        tier.push(SynthExpr::Shl(Box::new(b.clone()), Box::new(a.clone())));
                        tier.push(SynthExpr::LShr(Box::new(b.clone()), Box::new(a.clone())));
                    }
                }
            }
        }

        for (a, _) in bank.iter().take(snap_len) {
            let si = a.search_cost();
            if si + 2 == target_cost
                && !matches!(
                    a,
                    SynthExpr::Const(_)
                        | SynthExpr::Neg(_)
                        | SynthExpr::Not(_)
                        | SynthExpr::RotL(_, _)
                        | SynthExpr::RotR(_, _)
                )
            {
                tier.push(SynthExpr::Neg(Box::new(a.clone())));
                tier.push(SynthExpr::Not(Box::new(a.clone())));
                for &s in &shifts {
                    tier.push(SynthExpr::RotL(Box::new(a.clone()), s));
                    tier.push(SynthExpr::RotR(Box::new(a.clone()), s));
                }
            }
        }

        for cand in tier {
            try_add(cand, &mut bank, &mut seen, &mut solution);
            if solution.is_some() || bank.len() >= cfg.max_enum_exprs {
                break;
            }
        }
    }

    if solution.is_none()
        && let Some((expr, strat)) =
            mcts_uct_search(&bank, &consts, samples, &targets, bits, mask, cfg)
    {
        solution = Some((expr, strat.to_string()));
    }

    let (expr, strategy) = solution?;
    let canon_regs: Vec<String> = input_regs.iter().map(|r| canonical_reg(arch, r)).collect();
    let function = lower_synth_expr_to_zir(
        fn_name,
        arch,
        &canon_regs,
        width_bytes,
        &expr,
        sign_extend_ret,
    );

    // Self-check lowered ZirFunction against every training sample via ZirEmulator.
    let endian = match arch {
        Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::Mips64 => Endian::Big,
        _ => Endian::Little,
    };
    let mut matched = 0usize;
    for s in samples {
        let mut emu = ZirEmulator::new(arch, endian).with_max_steps(10_000);
        for (reg, &val) in canon_regs.iter().zip(&s.inputs) {
            emu.set_reg(reg, val);
        }
        let res = emu.run_function(&function);
        if matches!(res.stop_reason, EmuStopReason::Returned(_))
            && res.unlifted_steps == 0
            && res.return_value == s.output
        {
            matched += 1;
        }
    }
    let verification_passed = matched == samples.len();
    Some(SynthesizedHandler {
        expr,
        input_regs: canon_regs,
        width_bytes,
        function,
        strategy,
        samples_matched: matched,
        verification_passed,
    })
}

/// Probe `func_addr` using `ZirEmulator::run_with_analysis`, synthesize a compact
/// `ZirFunction`, and verify 100% agreement on held-out unseen test inputs.
pub fn synthesize_function_from_emulator(
    analysis: &Analysis,
    func_addr: u64,
    input_regs: &[String],
    seed_inputs: &[Vec<u64>],
    width_bytes: u16,
    cfg: &SynthConfig,
) -> Option<SynthesizedHandler> {
    if input_regs.is_empty() {
        return None;
    }
    let func_name = analysis
        .function(func_addr)
        .map(|f| f.name.as_str())
        .unwrap_or("handler");
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let canon_regs: Vec<String> = input_regs.iter().map(|r| canonical_reg(arch, r)).collect();
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let (_, mask) = width_bits_and_mask(width_bytes);

    let run_probe = |vals: &[u64]| -> Option<u64> {
        let mut emu = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(cfg.emu_max_steps as u64);
        for (r, &v) in canon_regs.iter().zip(vals) {
            emu.set_reg(r, v);
        }
        let res = emu.run_with_analysis(analysis, func_addr, 16).ok()?;
        if matches!(res.stop_reason, EmuStopReason::Returned(_)) && res.unlifted_steps == 0 {
            Some(res.return_value)
        } else {
            None
        }
    };

    // Gather training I/O samples from seeds + deterministic corner/PRNG inputs.
    let mut train_inputs: Vec<Vec<u64>> = seed_inputs.to_vec();
    let mut rng = 0x243f_6a88_85a3_08d3u64 ^ func_addr;
    let corners = [0u64, 1, 2, 7, 0xff, 0x1234_5678, 0x9e37_79b9, mask];
    while train_inputs.len() < 20 {
        let idx = train_inputs.len();
        let row: Vec<u64> = (0..canon_regs.len())
            .map(|c| {
                if idx < corners.len() && c == (idx % canon_regs.len()) {
                    corners[idx] & mask
                } else {
                    next_rng(&mut rng) & mask
                }
            })
            .collect();
        train_inputs.push(row);
    }

    let mut samples = Vec::new();
    for inp in &train_inputs {
        let out = run_probe(inp)?;
        samples.push(HandlerIoSample {
            inputs: inp.clone(),
            output: out,
        });
    }

    let mut synth =
        synthesize_handler_from_io(func_name, arch, &canon_regs, &samples, width_bytes, cfg)?;
    if !synth.verification_passed {
        return None;
    }

    // Verify against `cfg.verify_samples` held-out unseen random inputs.
    let mut verified_extra = 0usize;
    for _ in 0..cfg.verify_samples {
        let unseen: Vec<u64> = (0..canon_regs.len())
            .map(|_| next_rng(&mut rng) & mask)
            .collect();
        let orig_ret = run_probe(&unseen)?;
        let mut emu_synth = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(10_000);
        for (r, &v) in canon_regs.iter().zip(&unseen) {
            emu_synth.set_reg(r, v);
        }
        let synth_res = emu_synth.run_function(&synth.function);
        if !matches!(synth_res.stop_reason, EmuStopReason::Returned(_))
            || synth_res.unlifted_steps != 0
            || synth_res.return_value != orig_ret
        {
            return None;
        }
        verified_extra += 1;
    }

    synth.samples_matched += verified_extra;
    synth.verification_passed = verified_extra == cfg.verify_samples;
    Some(synth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_multi_input_obfuscated_expression_and_lowers_to_zir() {
        let arch = Architecture::X86_64;
        let regs = vec!["rdi".to_string(), "rsi".to_string(), "rdx".to_string()];
        let secret = |a: u64, b: u64, c: u64| -> u64 {
            let a32 = a as u32;
            let b32 = b as u32;
            let c32 = c as u32;
            let core = (a32 ^ b32).wrapping_add(c32);
            u64::from(
                core.wrapping_mul(0x045d_9f3bu32)
                    .wrapping_add(0x1337_cafeu32),
            )
        };

        let mut samples = Vec::new();
        let mut rng = 0x1234_5678_9abc_def0u64;
        for _ in 0..16 {
            let a = next_rng(&mut rng) & 0xffff_ffff;
            let b = next_rng(&mut rng) & 0xffff_ffff;
            let c = next_rng(&mut rng) & 0xffff_ffff;
            samples.push(HandlerIoSample {
                inputs: vec![a, b, c],
                output: secret(a, b, c),
            });
        }

        let synth = synthesize_handler_from_io(
            "vm_handler_obf",
            arch,
            &regs,
            &samples,
            4,
            &SynthConfig::default(),
        )
        .expect("should synthesize affine (a ^ b) + c handler");
        assert!(synth.verification_passed);
        assert_eq!(synth.samples_matched, samples.len());

        // Held-out verification on completely unseen inputs via ZirEmulator
        for _ in 0..16 {
            let a = next_rng(&mut rng) & 0xffff_ffff;
            let b = next_rng(&mut rng) & 0xffff_ffff;
            let c = next_rng(&mut rng) & 0xffff_ffff;
            let mut emu = ZirEmulator::new(arch, Endian::Little).with_max_steps(10_000);
            emu.set_reg("rdi", a);
            emu.set_reg("rsi", b);
            emu.set_reg("rdx", c);
            let res = emu.run_function(&synth.function);
            assert!(matches!(res.stop_reason, EmuStopReason::Returned(_)));
            assert_eq!(res.unlifted_steps, 0);
            assert_eq!(res.return_value, secret(a, b, c));
        }
    }

    #[test]
    fn mcts_synthesizes_rotated_obfuscated_handler_beyond_enum_depth() {
        let arch = Architecture::X86_64;
        let regs = vec!["rdi".to_string(), "rsi".to_string()];
        // Size 7 AST: (rotl32(a + b, 5) ^ a) * 3 + 0x99
        let target = |a: u64, b: u64| -> u64 {
            let a32 = a as u32;
            let b32 = b as u32;
            let r = a32.wrapping_add(b32).rotate_left(5) ^ a32;
            u64::from(r.wrapping_mul(3).wrapping_add(0x99))
        };
        let mut samples = Vec::new();
        let mut rng = 0xfeed_face_cafe_beefu64;
        for _ in 0..16 {
            let a = next_rng(&mut rng) & 0xffff_ffff;
            let b = next_rng(&mut rng) & 0xffff_ffff;
            samples.push(HandlerIoSample {
                inputs: vec![a, b],
                output: target(a, b),
            });
        }
        let cfg = SynthConfig {
            max_enum_size: 4,
            max_mcts_rollouts: 1024,
            ..SynthConfig::default()
        };
        let synth = synthesize_handler_from_io("rot_handler", arch, &regs, &samples, 4, &cfg)
            .expect("MCTS + affine closure should synthesize deeper rotated handler");
        assert!(synth.verification_passed);
    }

    #[test]
    fn extract_candidate_constants_ranks_sample_derived_keys_and_masks() {
        let secret_key = 0x1337_BEEFu64;
        let samples: Vec<HandlerIoSample> = (0..12u64)
            .map(|i| {
                let x = (i * 0x1021) & 0xFFFF_FFFF;
                HandlerIoSample {
                    inputs: vec![x],
                    output: (x ^ secret_key) & 0xFFFF_FFFF,
                }
            })
            .collect();
        let consts = extract_candidate_constants(&samples, 32, 0xFFFF_FFFF);
        assert_eq!(consts.first().copied(), Some(secret_key));
        assert!(consts.contains(&0xFF));
    }
}
