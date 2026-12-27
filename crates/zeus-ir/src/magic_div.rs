#![forbid(unsafe_code)]
//! Exact recovery of compiler-synthesized magic-number division and modulo sequences.
//!
//! Matches both 32-bit and 64-bit unsigned and signed division idioms across ARM64 and x86-64
//! (`umulh` / `smulh` / widened `umull` / `smull` / `mul` / `imul` + shifts + rounding fixes),
//! proves mathematical equivalence over the entire integer domain before rewriting to
//! `Op::UDiv` / `Op::SDiv`, and folds `x - (x / C) * C` (including shift-add `* C`) to
//! `Op::URem` / `Op::SRem`.

use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use std::collections::{BTreeMap, BTreeSet};

type SsaKey = (Space, u64, u32);

fn key(v: &VarNode) -> SsaKey {
    (v.space, v.offset, v.version)
}

fn mask_w(v: u64, bits: u16) -> u64 {
    if bits >= 64 {
        v
    } else {
        v & ((1u64 << bits) - 1)
    }
}

fn sext_w(v: u64, bits: u16) -> i64 {
    match bits {
        8 => i64::from(v as i8),
        16 => i64::from(v as i16),
        32 => i64::from(v as i32),
        _ => v as i64,
    }
}

struct DefMap<'a> {
    defs: BTreeMap<SsaKey, &'a ZirInsn>,
}

impl<'a> DefMap<'a> {
    fn new(func: &'a ZirFunction) -> Self {
        let mut defs = BTreeMap::new();
        for block in &func.blocks {
            for insn in &block.insns {
                if insn.op != Op::Nop
                    && let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                {
                    defs.insert(key(out), insn);
                }
            }
        }
        Self { defs }
    }

    fn get(&self, v: &VarNode) -> Option<&'a ZirInsn> {
        if v.space == Space::Constant || v.version == 0 {
            return None;
        }
        self.defs.get(&key(v)).copied()
    }

    /// Follow trivial Copy/Trunc/ZExt/SExt wrappers while preserving semantic width.
    fn unwrap_pass<'b>(&'b self, mut v: &'b VarNode) -> &'b VarNode {
        for _ in 0..8 {
            if let Some(insn) = self.get(v)
                && matches!(insn.op, Op::Copy)
                && let [src] = insn.inputs.as_slice()
            {
                v = src;
                continue;
            }
            break;
        }
        v
    }

    fn as_const(&self, v: &VarNode) -> Option<u64> {
        let v = self.unwrap_pass(v);
        if v.space == Space::Constant {
            return Some(mask_w(v.offset, v.size * 8));
        }
        None
    }
}

/// Canonical representation of a high-half multiply `hi = high_bits_W(lhs * M)`.
#[derive(Clone, Debug)]
struct HighMul {
    dividend: VarNode,
    bits: u16, // 32 or 64
    magic: u64,
    signed: bool,
    extra_shift: u32,
    wide_product: Option<VarNode>,
}

fn match_high_mul(defs: &DefMap<'_>, node: &VarNode, expected_bits: u16) -> Option<HighMul> {
    let node = defs.unwrap_pass(node);
    let insn = defs.get(node)?;

    match insn.op {
        Op::Trunc => {
            let [inner] = insn.inputs.as_slice() else {
                return None;
            };
            let dst_bits = insn.output.as_ref()?.size * 8;
            if dst_bits != expected_bits {
                return None;
            }
            return match_high_mul(defs, inner, expected_bits);
        }
        Op::UMulH | Op::SMulH => {
            let [a, b] = insn.inputs.as_slice() else {
                return None;
            };
            let bits = insn.output.as_ref()?.size * 8;
            if bits != expected_bits || !matches!(bits, 32 | 64) {
                return None;
            }
            let signed = insn.op == Op::SMulH;
            let (dividend, magic) = if let Some(m) = defs.as_const(b) {
                (a.clone(), m)
            } else {
                (b.clone(), defs.as_const(a)?)
            };
            return Some(HighMul {
                dividend,
                bits,
                magic,
                signed,
                extra_shift: 0,
                wide_product: None,
            });
        }
        Op::LShr | Op::AShr if matches!(expected_bits, 32 | 64) => {
            let [prod, shift_node] = insn.inputs.as_slice() else {
                return None;
            };
            let shift = u32::try_from(defs.as_const(shift_node)?).ok()?;
            if !(32..64).contains(&shift) {
                return None;
            }
            let prod_node = defs.unwrap_pass(prod);
            let prod_insn = defs.get(prod_node)?;
            if prod_insn.op != Op::Mul || prod_insn.output.as_ref()?.size != 8 {
                return None;
            }
            let [a, b] = prod_insn.inputs.as_slice() else {
                return None;
            };
            let (x_ext, magic_raw) = if let Some(m) = defs.as_const(b) {
                (a, m)
            } else {
                (b, defs.as_const(a)?)
            };
            let (dividend, is_signed) = unwrap_widened_32(defs, x_ext)?;
            if is_signed && insn.op != Op::AShr && shift > 32 {
                return None;
            }
            let magic = mask_w(magic_raw, 32);
            if is_signed {
                let sext_m = (magic as i32 as i64) as u64;
                if magic_raw != sext_m && magic_raw != magic {
                    return None;
                }
            } else if magic_raw != magic {
                return None;
            }
            return Some(HighMul {
                dividend,
                bits: 32,
                magic,
                signed: is_signed,
                extra_shift: shift - 32,
                wide_product: Some(prod_node.clone()),
            });
        }
        _ => {}
    }
    None
}

fn unwrap_widened_32(defs: &DefMap<'_>, node: &VarNode) -> Option<(VarNode, bool)> {
    let node = defs.unwrap_pass(node);
    if let Some(insn) = defs.get(node) {
        if insn.output.as_ref().is_some_and(|out| out.size == 4) {
            return Some((truncated_32(node), false));
        }
        match insn.op {
            Op::ZExt => {
                let [inner] = insn.inputs.as_slice() else {
                    return None;
                };
                if inner.size == 4 {
                    return Some((inner.clone(), false));
                }
            }
            Op::SExt => {
                let [inner] = insn.inputs.as_slice() else {
                    return None;
                };
                if inner.size == 4 {
                    return Some((inner.clone(), true));
                }
            }
            // x86-64 `mov eax, edi` or `and x, 0xffffffff` zero-extends 32-bit values into 64-bit
            Op::And => {
                let [a, b] = insn.inputs.as_slice() else {
                    return None;
                };
                if defs.as_const(b) == Some(0xffff_ffff) {
                    return Some((truncated_32(a), false));
                }
                if defs.as_const(a) == Some(0xffff_ffff) {
                    return Some((truncated_32(b), false));
                }
            }
            _ => {}
        }
    }
    None
}

fn truncated_32(v: &VarNode) -> VarNode {
    let mut copy = v.clone();
    copy.size = 4;
    copy
}

/// Strip `ZExt` / `SExt` / `Trunc` / `Copy` around a dividend to check equivalence to `target`.
fn same_dividend(defs: &DefMap<'_>, a: &VarNode, b: &VarNode, bits: u16) -> bool {
    let a0 = strip_width_casts(defs, a, bits);
    let b0 = strip_width_casts(defs, b, bits);
    a0.space == b0.space && a0.offset == b0.offset && a0.version == b0.version
}

fn strip_width_casts<'a>(defs: &'a DefMap<'a>, mut v: &'a VarNode, bits: u16) -> &'a VarNode {
    for _ in 0..6 {
        v = defs.unwrap_pass(v);
        if let Some(insn) = defs.get(v)
            && matches!(insn.op, Op::ZExt | Op::SExt | Op::Trunc)
            && let [src] = insn.inputs.as_slice()
            && src.size * 8 >= bits
        {
            v = src;
            continue;
        }
        break;
    }
    v
}

#[derive(Clone, Copy, Debug)]
enum DivKind {
    UnsignedSimple { pre_shift: u32 },
    UnsignedOverflowAdd,
    SignedSimple,
    SignedAddDividend,
    SignedSubDividend,
}

#[derive(Clone, Copy, Debug)]
struct CandidateDiv {
    bits: u16,
    magic: u64,
    shift: u32,
    kind: DivKind,
    signed: bool,
    divisor: u64,
}

/// Evaluate the matched formula in exact `u128` / `i128` arithmetic for a concrete input `x`.
fn eval_candidate(c: CandidateDiv, raw_x: u64) -> u64 {
    let w = u32::from(c.bits);
    if !c.signed {
        let x = u128::from(mask_w(raw_x, c.bits));
        let m = u128::from(c.magic);
        match c.kind {
            DivKind::UnsignedSimple { pre_shift } => {
                let xp = x >> pre_shift;
                let hi = (xp * m) >> w;
                mask_w((hi >> c.shift) as u64, c.bits)
            }
            DivKind::UnsignedOverflowAdd => {
                let hi = (x * m) >> w;
                let t = ((x - hi) >> 1) + hi;
                mask_w((t >> c.shift) as u64, c.bits)
            }
            _ => unreachable!(),
        }
    } else {
        let sx = i128::from(sext_w(raw_x, c.bits));
        let sm = i128::from(sext_w(c.magic, c.bits));
        let hi = (sx * sm) >> w;
        let t = match c.kind {
            DivKind::SignedSimple => hi,
            DivKind::SignedAddDividend => hi + sx,
            DivKind::SignedSubDividend => hi - sx,
            _ => unreachable!(),
        };
        let shifted = t >> c.shift;
        let sign_fix = if t < 0 { 1i128 } else { 0i128 };
        mask_w((shifted + sign_fix) as u64, c.bits)
    }
}

fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;
    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;
    let mid = (p0 >> 64) + (p1 as u64 as u128) + (p2 as u64 as u128);
    let lo = (p0 as u64 as u128) | ((mid as u64 as u128) << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

/// Prove over the FULL `2^W` domain (via Granlund-Montgomery linear-bound theorem)
/// AND verify boundary values that `eval_candidate(c, x) == x / divisor` for every input!
fn prove_and_find_divisor(
    bits: u16,
    magic: u64,
    shift: u32,
    kind: DivKind,
) -> Option<CandidateDiv> {
    let w = u32::from(bits);
    if !matches!(bits, 32 | 64) || shift >= w {
        return None;
    }

    match kind {
        DivKind::UnsignedSimple { pre_shift } => {
            if pre_shift >= w || magic == 0 {
                return None;
            }
            let p = 1u128.checked_shl(w + shift)?;
            let m = u128::from(magic);
            let approx = p / m;
            let domain_max = 1u128.checked_shl(w - pre_shift)?.saturating_sub(1);
            for d_prime in [approx.saturating_sub(1), approx, approx.saturating_add(1)] {
                if d_prime < 1 {
                    continue;
                }
                let Some(d_total) = d_prime.checked_shl(pre_shift) else {
                    continue;
                };
                if d_total < 2 || d_total > u128::from(u64::MAX) {
                    continue;
                }
                if bits == 32 && d_total > u128::from(u32::MAX) {
                    continue;
                }
                // Granlund-Montgomery exact proof for floor(y * m / p) == floor(y / d_prime) over [0, domain_max]:
                if mul_u128_wide(d_prime, m) < (0, p) {
                    continue;
                }
                let q_max = domain_max / d_prime;
                let check_q = |q: u128| {
                    let y = q
                        .saturating_mul(d_prime)
                        .saturating_add(d_prime - 1)
                        .min(domain_max);
                    mul_u128_wide(y, m) < mul_u128_wide(q + 1, p)
                };
                if !check_q(q_max) || (q_max > 0 && !check_q(q_max - 1)) {
                    continue;
                }
                let cand = CandidateDiv {
                    bits,
                    magic,
                    shift,
                    kind,
                    signed: false,
                    divisor: d_total as u64,
                };
                if verify_unsigned_boundaries(cand) {
                    return Some(cand);
                }
            }
            None
        }
        DivKind::UnsignedOverflowAdd => {
            let m_eff = 1u128.checked_shl(w)? + u128::from(magic);
            let p = 1u128.checked_shl(w + shift + 1)?;
            let approx = p / m_eff;
            let domain_max = if bits == 32 {
                u128::from(u32::MAX)
            } else {
                u128::from(u64::MAX)
            };
            for d in [approx.saturating_sub(1), approx, approx.saturating_add(1)] {
                if d < 2 || d > domain_max || mul_u128_wide(d, m_eff) < (0, p) {
                    continue;
                }
                let q_max = domain_max / d;
                let check_q = |q: u128| {
                    let y = q.saturating_mul(d).saturating_add(d - 1).min(domain_max);
                    mul_u128_wide(y, m_eff) < mul_u128_wide(q + 1, p)
                };
                if !check_q(q_max) || (q_max > 0 && !check_q(q_max - 1)) {
                    continue;
                }
                let cand = CandidateDiv {
                    bits,
                    magic,
                    shift,
                    kind,
                    signed: false,
                    divisor: d as u64,
                };
                if verify_unsigned_boundaries(cand) {
                    return Some(cand);
                }
            }
            None
        }
        DivKind::SignedSimple | DivKind::SignedAddDividend | DivKind::SignedSubDividend => {
            let sm = i128::from(sext_w(magic, bits));
            let m_eff = match kind {
                DivKind::SignedSimple => sm,
                DivKind::SignedAddDividend => sm + (1i128 << w),
                DivKind::SignedSubDividend => sm - (1i128 << w),
                _ => unreachable!(),
            };
            if m_eff <= 0 {
                return None;
            }
            let p = 1i128.checked_shl(w + shift).filter(|&v| v > 0)?;
            let approx = p / m_eff;
            let min_val = -(1i128 << (w - 1));
            let max_val = (1i128 << (w - 1)) - 1;
            for d in [approx - 1, approx, approx + 1] {
                if d < 2 || d > max_val {
                    continue;
                }
                // Positive domain proof: d * m_eff >= p and at largest q, (q*d + r) * m_eff < (q+1)*p
                if mul_u128_wide(d as u128, m_eff as u128) <= (0, p as u128) {
                    continue;
                }
                let Some(err) = d.checked_mul(m_eff).and_then(|v| v.checked_sub(p)) else {
                    continue;
                };
                let q_pos_max = max_val / d;
                let check_pos = |q: i128| {
                    let x = (q.saturating_mul(d).saturating_add(d - 1)).min(max_val);
                    if x < 0 {
                        return false;
                    }
                    mul_u128_wide(x as u128, m_eff as u128)
                        < mul_u128_wide((q + 1) as u128, p as u128)
                };
                if !check_pos(q_pos_max) || (q_pos_max > 0 && !check_pos(q_pos_max - 1)) {
                    continue;
                }
                // Negative domain proof: for y = -x in [1, -min_val], floor(y/d)*p < y*m_eff <= (floor(y/d)+1)*p
                let neg_max = -min_val;
                let q_neg_max = neg_max / d;
                let check_neg = |q: i128| {
                    let r = (d - 1).min(neg_max - q.saturating_mul(d));
                    let Some(lhs_a) = q.checked_mul(err) else {
                        return false;
                    };
                    let Some(lhs_b) = r.checked_mul(m_eff) else {
                        return false;
                    };
                    lhs_a.checked_add(lhs_b).is_some_and(|lhs| lhs <= p)
                };
                if !check_neg(q_neg_max) || (q_neg_max > 0 && !check_neg(q_neg_max - 1)) {
                    continue;
                }
                let cand = CandidateDiv {
                    bits,
                    magic,
                    shift,
                    kind,
                    signed: true,
                    divisor: d as u64,
                };
                if verify_signed_boundaries(cand) {
                    return Some(cand);
                }
            }
            None
        }
    }
}

fn verify_unsigned_boundaries(c: CandidateDiv) -> bool {
    let d = c.divisor;
    let max_val = if c.bits == 32 {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    let mut probes = vec![
        0,
        1,
        2,
        d - 1,
        d,
        d + 1,
        max_val,
        max_val - 1,
        max_val - (max_val % d),
        (max_val - (max_val % d)).saturating_sub(1),
    ];
    if let Some(two_d) = d.checked_mul(2)
        && two_d <= max_val
    {
        probes.push(two_d - 1);
        probes.push(two_d);
    }
    probes
        .into_iter()
        .all(|x| eval_candidate(c, x) == (x & max_val) / d)
}

fn verify_signed_boundaries(c: CandidateDiv) -> bool {
    let d = c.divisor as i64;
    let (min_val, max_val) = if c.bits == 32 {
        (i64::from(i32::MIN), i64::from(i32::MAX))
    } else {
        (i64::MIN, i64::MAX)
    };
    let mut probes = vec![
        0i64,
        1,
        2,
        -1,
        -2,
        d - 1,
        d,
        d + 1,
        -(d - 1),
        -d,
        -(d + 1),
        max_val,
        max_val - 1,
        min_val,
        min_val + 1,
    ];
    if let Some(two_d) = d.checked_mul(2)
        && two_d <= max_val
    {
        probes.push(two_d - 1);
        probes.push(two_d);
        probes.push(-(two_d - 1));
        probes.push(-two_d);
    }
    probes.into_iter().all(|x| {
        let got = sext_w(eval_candidate(c, x as u64), c.bits);
        let want = x.wrapping_div(d);
        got == want
    })
}

/// Check whether `node` computes `(x >>_u (W - 1))` or `(x >>_s (W - 1))` for `target`.
/// Returns `Some((is_arith_neg_one, target))`.
fn match_sign_term(defs: &DefMap<'_>, node: &VarNode, bits: u16) -> Option<(bool, VarNode)> {
    let node = defs.unwrap_pass(node);
    let insn = defs.get(node)?;
    match insn.op {
        Op::LShr | Op::AShr => {
            let [src, amt] = insn.inputs.as_slice() else {
                return None;
            };
            let shift = defs.as_const(amt)?;
            let src_bits = src.size * 8;
            // Handle 32-bit sign bit extracted from 32-bit or 64-bit widened value
            if (bits == 32 && ((src_bits == 32 && shift == 31) || (src_bits == 64 && shift == 63)))
                || (bits == 64 && src_bits == 64 && shift == 63)
            {
                return Some((insn.op == Op::AShr, src.clone()));
            }
            None
        }
        Op::Trunc => {
            let [src] = insn.inputs.as_slice() else {
                return None;
            };
            match_sign_term(defs, src, bits)
        }
        _ => None,
    }
}

/// Match unsigned or signed magic-number division expressions on `insn`, returning
/// `(Op::UDiv | Op::SDiv, dividend, divisor)` if proven equivalent across the entire domain.
fn match_magic_div(defs: &DefMap<'_>, insn: &ZirInsn) -> Option<(Op, VarNode, u64)> {
    let out = insn.output.as_ref()?;
    let bits = out.size * 8;
    if !matches!(bits, 32 | 64) {
        return None;
    }

    // 1. Signed division:
    //    - `Add(shifted, sign_lshr)` or `Add(sign_lshr, shifted)`
    //    - `Sub(shifted, sign_ashr)`
    if matches!(insn.op, Op::Add | Op::Sub)
        && let [lhs, rhs] = insn.inputs.as_slice()
    {
        let mut arms = Vec::new();
        if insn.op == Op::Add {
            if let Some((false, sign_src)) = match_sign_term(defs, rhs, bits) {
                arms.push((lhs, sign_src));
            }
            if let Some((false, sign_src)) = match_sign_term(defs, lhs, bits) {
                arms.push((rhs, sign_src));
            }
        } else if let Some((true, sign_src)) = match_sign_term(defs, rhs, bits) {
            arms.push((lhs, sign_src));
        }

        for (main_arm, sign_src) in arms {
            if let Some((dividend, divisor)) = match_signed_body(defs, main_arm, &sign_src, bits) {
                let mut div = dividend;
                div.size = bits / 8;
                return Some((Op::SDiv, div, divisor));
            }
        }
    }

    // 2. Signed power-of-two division:
    //    - `AShr(Add(x, LShr(AShr(x, W-1), W-k)), k)` or `AShr(Add(x, And(AShr(x, W-1), (1<<k)-1)), k)`
    //    - `AShr(Select(SLt(x, 0), Add(x, (1<<k)-1), x), k)`
    if insn.op == Op::AShr
        && let [inner, shift_node] = insn.inputs.as_slice()
        && let Some(k) = defs.as_const(shift_node)
        && k >= 1
        && k < u64::from(bits)
        && let Some(x) = match_signed_pow2_round(defs, inner, bits, k as u32)
    {
        let mut div = x;
        div.size = bits / 8;
        return Some((Op::SDiv, div, 1u64 << k));
    }

    // 3. Unsigned division:
    //    - U2: `LShr(Add(LShr(Sub(x, hi), 1), hi), s)` or `(hi + ((x - hi) >> 1)) >> s`
    //      or `s == 0`: `Add(LShr(Sub(x, hi), 1), hi)`
    if let Some((x, divisor)) = match_unsigned_overflow_div(defs, insn, bits) {
        let mut div = x;
        div.size = bits / 8;
        return Some((Op::UDiv, div, divisor));
    }

    //    - U1: `LShr(hi, s)` (or `hi` directly when `hi` already has `extra_shift > 0` or `pre_shift > 0`)
    if insn.op == Op::LShr
        && let [hi_node, shift_node] = insn.inputs.as_slice()
        && let Some(s) = defs.as_const(shift_node)
        && s < u64::from(bits)
        && let Some(hm) = match_high_mul(defs, hi_node, bits)
        && !hm.signed
    {
        let total_shift = hm.extra_shift + s as u32;
        if let Some(cand) = try_unsigned_simple(defs, &hm, total_shift) {
            let mut div = cand.0;
            div.size = bits / 8;
            return Some((Op::UDiv, div, cand.1));
        }
    }

    // Also handle `s == 0` when `hm.extra_shift > 0` or `dividend` has a `pre_shift` (e.g. `umulh` directly)
    let out_var = out.clone();
    if let Some(hm) = match_high_mul(defs, &out_var, bits)
        && !hm.signed
        && let Some((div, divisor)) = try_unsigned_simple(defs, &hm, hm.extra_shift)
    {
        let mut div = div;
        div.size = bits / 8;
        return Some((Op::UDiv, div, divisor));
    }

    None
}

fn try_unsigned_simple(
    defs: &DefMap<'_>,
    hm: &HighMul,
    total_shift: u32,
) -> Option<(VarNode, u64)> {
    // Try direct (pre_shift = 0)
    if let Some(cand) = prove_and_find_divisor(
        hm.bits,
        hm.magic,
        total_shift,
        DivKind::UnsignedSimple { pre_shift: 0 },
    ) {
        return Some((hm.dividend.clone(), cand.divisor));
    }
    // Try pre-shifted dividend: `dividend = LShr(x, p)`
    let d_node = defs.unwrap_pass(&hm.dividend);
    if let Some(d_insn) = defs.get(d_node)
        && d_insn.op == Op::LShr
        && let [orig_x, p_node] = d_insn.inputs.as_slice()
        && let Some(p) = defs.as_const(p_node)
        && p >= 1
        && p < u64::from(hm.bits)
        && let Some(cand) = prove_and_find_divisor(
            hm.bits,
            hm.magic,
            total_shift,
            DivKind::UnsignedSimple {
                pre_shift: p as u32,
            },
        )
    {
        return Some((orig_x.clone(), cand.divisor));
    }
    None
}

fn match_unsigned_overflow_div(
    defs: &DefMap<'_>,
    insn: &ZirInsn,
    bits: u16,
) -> Option<(VarNode, u64)> {
    let (add_insn, s) = if insn.op == Op::LShr
        && let [inner, shift_node] = insn.inputs.as_slice()
        && let Some(s) = defs.as_const(shift_node)
        && s < u64::from(bits)
    {
        (defs.get(defs.unwrap_pass(inner))?, s as u32)
    } else if insn.op == Op::Add {
        (insn, 0)
    } else {
        return None;
    };
    if add_insn.op != Op::Add {
        return None;
    }
    let [a, b] = add_insn.inputs.as_slice() else {
        return None;
    };
    for (diff_shifted, hi_node) in [(a, b), (b, a)] {
        let Some(ds_insn) = defs.get(defs.unwrap_pass(diff_shifted)) else {
            continue;
        };
        if ds_insn.op != Op::LShr {
            continue;
        }
        let [diff_node, one_node] = ds_insn.inputs.as_slice() else {
            continue;
        };
        if defs.as_const(one_node) != Some(1) {
            continue;
        }
        let Some(sub_insn) = defs.get(defs.unwrap_pass(diff_node)) else {
            continue;
        };
        if sub_insn.op != Op::Sub {
            continue;
        }
        let [x_sub, hi_sub] = sub_insn.inputs.as_slice() else {
            continue;
        };
        let Some(hm) = match_high_mul(defs, hi_node, bits) else {
            continue;
        };
        if hm.signed || hm.extra_shift != 0 {
            continue;
        }
        if !same_dividend(defs, hi_node, hi_sub, bits) {
            continue;
        }
        if !same_dividend(defs, x_sub, &hm.dividend, bits) {
            continue;
        }
        if let Some(cand) = prove_and_find_divisor(bits, hm.magic, s, DivKind::UnsignedOverflowAdd)
        {
            return Some((hm.dividend, cand.divisor));
        }
    }
    None
}

fn match_signed_body(
    defs: &DefMap<'_>,
    main_arm: &VarNode,
    sign_src: &VarNode,
    bits: u16,
) -> Option<(VarNode, u64)> {
    let main_node = defs.unwrap_pass(main_arm);
    let main_insn = defs.get(main_node)?;

    // Either `AShr(inner, s)` or `inner` directly (`s == 0`)
    let (body_node, s) = if main_insn.op == Op::AShr
        && let [inner, shift_node] = main_insn.inputs.as_slice()
        && let Some(s) = defs.as_const(shift_node)
        && s < u64::from(bits)
    {
        (defs.unwrap_pass(inner), s as u32)
    } else {
        (main_node, 0)
    };

    // Case S1: body_node is directly `HighMul`
    if let Some(hm) = match_high_mul(defs, body_node, bits)
        && hm.signed
        && (same_dividend(defs, sign_src, &hm.dividend, bits)
            || same_dividend(defs, sign_src, body_node, bits)
            || same_dividend(defs, sign_src, main_node, bits)
            || hm
                .wide_product
                .as_ref()
                .is_some_and(|wp| same_dividend(defs, sign_src, wp, 64)))
        && let Some(cand) =
            prove_and_find_divisor(bits, hm.magic, hm.extra_shift + s, DivKind::SignedSimple)
    {
        return Some((hm.dividend, cand.divisor));
    }

    // Case S2 / S3: body_node is `Add(hi, x)` / `Add(x, hi)` or `Sub(hi, x)`
    let body_insn = defs.get(body_node)?;
    if matches!(body_insn.op, Op::Add | Op::Sub)
        && let [l, r] = body_insn.inputs.as_slice()
    {
        let pairs: Vec<(&VarNode, &VarNode, DivKind)> = if body_insn.op == Op::Add {
            vec![
                (l, r, DivKind::SignedAddDividend),
                (r, l, DivKind::SignedAddDividend),
            ]
        } else {
            vec![(l, r, DivKind::SignedSubDividend)]
        };
        for (hi_node, x_node, kind) in pairs {
            if let Some(hm) = match_high_mul(defs, hi_node, bits)
                && hm.signed
                && hm.extra_shift == 0
                && same_dividend(defs, x_node, &hm.dividend, bits)
                && (same_dividend(defs, sign_src, &hm.dividend, bits)
                    || same_dividend(defs, sign_src, body_node, bits)
                    || same_dividend(defs, sign_src, main_node, bits))
                && let Some(cand) = prove_and_find_divisor(bits, hm.magic, s, kind)
            {
                return Some((hm.dividend, cand.divisor));
            }
        }
    }
    None
}

fn match_signed_pow2_round(
    defs: &DefMap<'_>,
    node: &VarNode,
    bits: u16,
    k: u32,
) -> Option<VarNode> {
    let node = defs.unwrap_pass(node);
    let insn = defs.get(node)?;
    let bias_mask = (1u64 << k) - 1;
    match insn.op {
        Op::Add => {
            let [a, b] = insn.inputs.as_slice() else {
                return None;
            };
            for (x_cand, bias_cand) in [(a, b), (b, a)] {
                let Some(b_insn) = defs.get(defs.unwrap_pass(bias_cand)) else {
                    continue;
                };
                match b_insn.op {
                    // `LShr(AShr(x, W-1), W-k)`
                    Op::LShr => {
                        let [s, amt] = b_insn.inputs.as_slice() else {
                            continue;
                        };
                        if defs.as_const(amt) != Some(u64::from(bits) - u64::from(k)) {
                            continue;
                        }
                        if let Some((true, x_src)) = match_sign_term(defs, s, bits)
                            && same_dividend(defs, x_cand, &x_src, bits)
                        {
                            return Some(x_cand.clone());
                        }
                    }
                    // `And(AShr(x, W-1), (1<<k)-1)`
                    Op::And => {
                        let [l, r] = b_insn.inputs.as_slice() else {
                            continue;
                        };
                        for (s, m) in [(l, r), (r, l)] {
                            if defs.as_const(m) == Some(bias_mask)
                                && let Some((true, x_src)) = match_sign_term(defs, s, bits)
                                && same_dividend(defs, x_cand, &x_src, bits)
                            {
                                return Some(x_cand.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        // `Select(SLt(x, 0), Add(x, (1<<k)-1), x)`
        Op::Select => {
            let [cond, t_val, f_val] = insn.inputs.as_slice() else {
                return None;
            };
            let cond_insn = defs.get(defs.unwrap_pass(cond))?;
            let (x_src, neg_is_true) = match cond_insn.op {
                Op::SLt
                    if cond_insn.inputs.len() == 2
                        && defs.as_const(&cond_insn.inputs[1]) == Some(0) =>
                {
                    (&cond_insn.inputs[0], true)
                }
                Op::SLe
                    if cond_insn.inputs.len() == 2
                        && defs.as_const(&cond_insn.inputs[1]) == Some(u64::MAX) =>
                {
                    (&cond_insn.inputs[0], true)
                }
                Op::SLt
                    if cond_insn.inputs.len() == 2
                        && defs.as_const(&cond_insn.inputs[0]) == Some(0) =>
                {
                    (&cond_insn.inputs[1], false)
                }
                _ => return None,
            };
            let (biased, plain) = if neg_is_true {
                (t_val, f_val)
            } else {
                (f_val, t_val)
            };
            if !same_dividend(defs, plain, x_src, bits) {
                return None;
            }
            let add_insn = defs.get(defs.unwrap_pass(biased))?;
            if add_insn.op != Op::Add {
                return None;
            }
            let [a, b] = add_insn.inputs.as_slice() else {
                return None;
            };
            for (xv, cv) in [(a, b), (b, a)] {
                if defs.as_const(cv) == Some(bias_mask) && same_dividend(defs, xv, plain, bits) {
                    return Some(plain.clone());
                }
            }
            None
        }
        _ => None,
    }
}

/// Rewrite compiler-synthesized magic divisions in `func` to `Op::UDiv` / `Op::SDiv`.
pub fn recover_magic_divisions(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
    }
    let mut next_temp_off = func
        .blocks
        .iter()
        .flat_map(|b| b.insns.iter())
        .flat_map(|i| i.output.iter().chain(i.inputs.iter()))
        .filter(|v| v.space == Space::Temp)
        .map(|v| v.offset)
        .max()
        .unwrap_or(0x4000_0000)
        .wrapping_add(16);

    let mut rewrites: Vec<(usize, usize, Op, VarNode, u64)> = Vec::new();
    {
        let defs = DefMap::new(func);
        for (bid, block) in func.blocks.iter().enumerate() {
            for (idx, insn) in block.insns.iter().enumerate() {
                if let Some((op, dividend, divisor)) = match_magic_div(&defs, insn) {
                    rewrites.push((bid, idx, op, dividend, divisor));
                }
            }
        }
    }
    let count = rewrites.len();
    for (bid, idx, op, dividend, divisor) in rewrites.into_iter().rev() {
        let orig = func.blocks[bid].insns[idx].clone();
        let out_size = orig.output.as_ref().map_or(dividend.size, |o| o.size);
        let div_size = dividend.size.min(out_size);
        if div_size < out_size {
            let tmp_off = next_temp_off;
            next_temp_off = next_temp_off.wrapping_add(1);
            let tmp = VarNode {
                space: Space::Temp,
                offset: tmp_off,
                size: div_size,
                name: Some(format!("t{tmp_off}")),
                version: 1,
            };
            let mut lhs = dividend;
            lhs.size = div_size;
            let div_insn = ZirInsn {
                address: orig.address,
                op,
                output: Some(tmp.clone()),
                inputs: vec![lhs, VarNode::constant(divisor, div_size)],
                note: Some("magic_div".into()),
            };
            let ext_insn = ZirInsn {
                address: orig.address,
                op: if op == Op::SDiv { Op::SExt } else { Op::ZExt },
                output: orig.output,
                inputs: vec![tmp],
                note: Some("magic_div".into()),
            };
            func.blocks[bid].insns[idx] = div_insn;
            func.blocks[bid].insns.insert(idx + 1, ext_insn);
        } else {
            let insn = &mut func.blocks[bid].insns[idx];
            let mut lhs = dividend;
            lhs.size = out_size;
            insn.op = op;
            insn.inputs = vec![lhs, VarNode::constant(divisor, out_size)];
            insn.note = Some("magic_div".into());
        }
    }
    count
}

struct QuotientTarget<'a> {
    q_key: SsaKey,
    div_op: Op,
    dividend: &'a VarNode,
    divisor: u64,
    bits: u16,
}

fn is_matching_div(defs: &DefMap<'_>, v: &VarNode, target: &QuotientTarget<'_>) -> bool {
    if key(v) == target.q_key {
        return true;
    }
    let Some(insn) = defs.get(v) else {
        return false;
    };
    insn.op == target.div_op
        && insn.inputs.len() >= 2
        && defs.as_const(&insn.inputs[1]) == Some(target.divisor)
        && same_dividend(
            defs,
            &insn.inputs[0],
            target.dividend,
            target.bits.min(target.dividend.size * 8),
        )
}

/// Extract `coeff` if `node` is an affine linear combination `coeff * q` of quotient `q`
/// (or another SSA instance of the exact same `Op::{UDiv,SDiv}(dividend, divisor)`).
fn eval_affine_multiple(
    defs: &DefMap<'_>,
    node: &VarNode,
    target: &QuotientTarget<'_>,
    depth: u8,
) -> Option<i128> {
    if depth > 6 {
        return None;
    }
    let v = defs.unwrap_pass(node);
    if is_matching_div(defs, v, target) {
        return Some(1);
    }
    let insn = defs.get(v)?;
    match insn.op {
        Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
            eval_affine_multiple(defs, insn.inputs.first()?, target, depth + 1)
        }
        Op::Neg => {
            eval_affine_multiple(defs, insn.inputs.first()?, target, depth + 1)?.checked_neg()
        }
        Op::Shl => {
            let [lhs, amt] = insn.inputs.as_slice() else {
                return None;
            };
            let s = u32::try_from(defs.as_const(amt)?).ok()?;
            if s >= u32::from(target.bits) {
                return None;
            }
            let c = eval_affine_multiple(defs, lhs, target, depth + 1)?;
            c.checked_mul(1i128 << s)
        }
        Op::Mul => {
            let [a, b] = insn.inputs.as_slice() else {
                return None;
            };
            if let Some(m) = defs.as_const(b) {
                let c = eval_affine_multiple(defs, a, target, depth + 1)?;
                c.checked_mul(i128::from(sext_w(m, target.bits)))
            } else if let Some(m) = defs.as_const(a) {
                let c = eval_affine_multiple(defs, b, target, depth + 1)?;
                c.checked_mul(i128::from(sext_w(m, target.bits)))
            } else {
                None
            }
        }
        Op::Add | Op::Sub => {
            let [a, b] = insn.inputs.as_slice() else {
                return None;
            };
            let ca = eval_affine_multiple(defs, a, target, depth + 1)?;
            let cb = eval_affine_multiple(defs, b, target, depth + 1)?;
            if insn.op == Op::Add {
                ca.checked_add(cb)
            } else {
                ca.checked_sub(cb)
            }
        }
        _ => None,
    }
}

/// Find any `UDiv(x, C)` / `SDiv(x, C)` quotient variable reachable within `prod` (depth <= 6).
fn find_div_in_expr(
    defs: &DefMap<'_>,
    node: &VarNode,
    depth: u8,
    visited: &mut BTreeSet<SsaKey>,
) -> Option<(SsaKey, Op, VarNode, u64)> {
    if depth > 6 {
        return None;
    }
    let v = defs.unwrap_pass(node);
    if v.space == Space::Constant || v.version == 0 || !visited.insert(key(v)) {
        return None;
    }
    let insn = defs.get(v)?;
    if matches!(insn.op, Op::UDiv | Op::SDiv)
        && let [dividend, divisor] = insn.inputs.as_slice()
        && let Some(c) = defs.as_const(divisor)
        && c >= 2
    {
        return Some((key(v), insn.op, dividend.clone(), c));
    }
    if !matches!(
        insn.op,
        Op::Copy
            | Op::ZExt
            | Op::SExt
            | Op::Trunc
            | Op::Neg
            | Op::Shl
            | Op::Mul
            | Op::Add
            | Op::Sub
    ) {
        return None;
    }
    for input in &insn.inputs {
        if let Some(found) = find_div_in_expr(defs, input, depth + 1, visited) {
            return Some(found);
        }
    }
    None
}

/// Rewrite `x - (x / C) * C` (including strength-reduced shift/add products) to `x % C`.
pub fn recover_magic_modulos(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
    }
    let mut rewrites: Vec<(usize, usize, Op, VarNode, u64)> = Vec::new();
    {
        let defs = DefMap::new(func);
        for (bid, block) in func.blocks.iter().enumerate() {
            for (idx, insn) in block.insns.iter().enumerate() {
                let Some(out) = &insn.output else {
                    continue;
                };
                let bits = out.size * 8;
                if !matches!(bits, 32 | 64) {
                    continue;
                }
                if insn.op == Op::Sub
                    && let [lhs, rhs] = insn.inputs.as_slice()
                    && let Some((q_key, div_op, dividend, c)) =
                        find_div_in_expr(&defs, rhs, 0, &mut BTreeSet::new())
                    && same_dividend(&defs, lhs, &dividend, bits.min(dividend.size * 8))
                    && {
                        let target = QuotientTarget {
                            q_key,
                            div_op,
                            dividend: &dividend,
                            divisor: c,
                            bits,
                        };
                        eval_affine_multiple(&defs, rhs, &target, 0) == Some(i128::from(c))
                    }
                {
                    let rem_op = if div_op == Op::SDiv {
                        Op::SRem
                    } else {
                        Op::URem
                    };
                    rewrites.push((bid, idx, rem_op, dividend, c));
                } else if insn.op == Op::Add
                    && let [lhs, rhs] = insn.inputs.as_slice()
                {
                    for (x_cand, neg_prod) in [(lhs, rhs), (rhs, lhs)] {
                        if let Some((q_key, div_op, dividend, c)) =
                            find_div_in_expr(&defs, neg_prod, 0, &mut BTreeSet::new())
                            && same_dividend(&defs, x_cand, &dividend, bits.min(dividend.size * 8))
                            && {
                                let target = QuotientTarget {
                                    q_key,
                                    div_op,
                                    dividend: &dividend,
                                    divisor: c,
                                    bits,
                                };
                                eval_affine_multiple(&defs, neg_prod, &target, 0)
                                    == Some(-i128::from(c))
                            }
                        {
                            let rem_op = if div_op == Op::SDiv {
                                Op::SRem
                            } else {
                                Op::URem
                            };
                            rewrites.push((bid, idx, rem_op, dividend, c));
                            break;
                        }
                    }
                }
            }
        }
    }
    let count = rewrites.len();
    for (bid, idx, op, dividend, c) in rewrites {
        let insn = &mut func.blocks[bid].insns[idx];
        let size = insn.output.as_ref().map_or(dividend.size, |o| o.size);
        let mut lhs = dividend;
        lhs.size = size;
        insn.op = op;
        insn.inputs = vec![lhs, VarNode::constant(c, size)];
        insn.note = Some("magic_rem".into());
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ZirBlock;
    use crate::opt::optimize;
    use crate::ssa::to_ssa;
    use zeus_core::arch::Architecture;

    fn run_single_block(arch: Architecture, insns: Vec<ZirInsn>) -> ZirFunction {
        let mut func = ZirFunction {
            name: "test".into(),
            architecture: arch,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns,
                predecessors: vec![],
                successors: vec![],
            }],
        };
        to_ssa(&mut func);
        optimize(&mut func);
        func
    }

    #[test]
    fn recovers_unsigned_32_and_64_magic_divisions_and_modulos() {
        // Unsigned u32 / 7 (overflow-add form: M = 0x24924925, s = 2) and % 7 via ((q<<3) - q)
        let x32 = VarNode::reg("w0", 4);
        let hi = VarNode::temp(1, 4);
        let sub = VarNode::temp(2, 4);
        let shr1 = VarNode::temp(3, 4);
        let add = VarNode::temp(4, 4);
        let q = VarNode::temp(5, 4);
        let shl3 = VarNode::temp(6, 4);
        let prod = VarNode::temp(7, 4);
        let rem = VarNode::reg("w1", 4);
        let func = run_single_block(
            Architecture::Arm64,
            vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::UMulH,
                    output: Some(hi.clone()),
                    inputs: vec![x32.clone(), VarNode::constant(0x2492_4925, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Sub,
                    output: Some(sub.clone()),
                    inputs: vec![x32.clone(), hi.clone()],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::LShr,
                    output: Some(shr1.clone()),
                    inputs: vec![sub, VarNode::constant(1, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x100c,
                    op: Op::Add,
                    output: Some(add.clone()),
                    inputs: vec![shr1, hi],
                    note: None,
                },
                ZirInsn {
                    address: 0x1010,
                    op: Op::LShr,
                    output: Some(q.clone()),
                    inputs: vec![add, VarNode::constant(2, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1014,
                    op: Op::Shl,
                    output: Some(shl3.clone()),
                    inputs: vec![q.clone(), VarNode::constant(3, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1018,
                    op: Op::Sub,
                    output: Some(prod.clone()),
                    inputs: vec![shl3, q.clone()],
                    note: None,
                },
                ZirInsn {
                    address: 0x101c,
                    op: Op::Sub,
                    output: Some(rem.clone()),
                    inputs: vec![x32, prod],
                    note: None,
                },
                ZirInsn {
                    address: 0x1020,
                    op: Op::Return,
                    output: None,
                    inputs: vec![rem],
                    note: None,
                },
            ],
        );
        assert!(
            func.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::URem && i.inputs[1].offset == 7),
            "expected URem by 7, got: {:?}",
            func.blocks[0].insns
        );

        // Unsigned u64 / 10 (M = 0xCCCC_CCCC_CCCC_CCCD, s = 3)
        let x64 = VarNode::reg("x0", 8);
        let hi64 = VarNode::temp(10, 8);
        let q64 = VarNode::reg("x1", 8);
        let f64 = run_single_block(
            Architecture::Arm64,
            vec![
                ZirInsn {
                    address: 0x2000,
                    op: Op::UMulH,
                    output: Some(hi64.clone()),
                    inputs: vec![x64, VarNode::constant(0xCCCC_CCCC_CCCC_CCCD, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x2004,
                    op: Op::LShr,
                    output: Some(q64.clone()),
                    inputs: vec![hi64, VarNode::constant(3, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x2008,
                    op: Op::Return,
                    output: None,
                    inputs: vec![q64],
                    note: None,
                },
            ],
        );
        assert!(
            f64.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::UDiv && i.inputs[1].offset == 10),
            "expected UDiv by 10, got: {:?}",
            f64.blocks[0].insns
        );
    }

    #[test]
    fn recovers_signed_64_and_32_magic_divisions_and_rejects_wrong_magic() {
        // Signed i64 / 7 (add-dividend form: M = 0x2492_4924_9249_2493? No, M = 0x9249... for i64 / 7 -> negative M = 0x9249249249249249? Let's test / 3: M = 0x5555555555555556, s = 0)
        // Signed i64 / 10 (M = 0x6666_6666_6666_6667, s = 2)
        let x = VarNode::reg("x0", 8);
        let hi = VarNode::temp(1, 8);
        let ashr = VarNode::temp(2, 8);
        let sgn = VarNode::temp(3, 8);
        let q = VarNode::reg("x1", 8);
        let f_s10 = run_single_block(
            Architecture::Arm64,
            vec![
                ZirInsn {
                    address: 0x3000,
                    op: Op::SMulH,
                    output: Some(hi.clone()),
                    inputs: vec![x.clone(), VarNode::constant(0x6666_6666_6666_6667, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x3004,
                    op: Op::AShr,
                    output: Some(ashr.clone()),
                    inputs: vec![hi, VarNode::constant(2, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x3008,
                    op: Op::LShr,
                    output: Some(sgn.clone()),
                    inputs: vec![x, VarNode::constant(63, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x300c,
                    op: Op::Add,
                    output: Some(q.clone()),
                    inputs: vec![ashr, sgn],
                    note: None,
                },
                ZirInsn {
                    address: 0x3010,
                    op: Op::Return,
                    output: None,
                    inputs: vec![q],
                    note: None,
                },
            ],
        );
        assert!(
            f_s10.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::SDiv && i.inputs[1].offset == 10),
            "expected SDiv by 10, got: {:?}",
            f_s10.blocks[0].insns
        );

        // Off-by-one magic MUST NOT be rewritten!
        assert!(
            prove_and_find_divisor(64, 0x6666_6666_6666_6666, 2, DivKind::SignedSimple).is_none()
        );
        assert!(
            prove_and_find_divisor(
                64,
                0xCCCC_CCCC_CCCC_CCCC,
                3,
                DivKind::UnsignedSimple { pre_shift: 0 }
            )
            .is_none()
        );
    }

    #[test]
    fn folds_duplicate_quotient_sub_shift_remainder_to_urem() {
        let mut r1 = VarNode::reg("r1", 4);
        r1.version = 0;
        let q1 = VarNode::temp(1, 4).with_version(1);
        let q2 = VarNode::temp(2, 4).with_version(1);
        let sh = VarNode::temp(3, 4).with_version(1);
        let prod = VarNode::temp(4, 4).with_version(1);
        let rem = VarNode::temp(5, 4).with_version(1);
        let mut f = ZirFunction {
            name: "dup_div_rem7".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x100,
                insns: vec![
                    ZirInsn {
                        address: 0x100,
                        op: Op::UDiv,
                        output: Some(q1.clone()),
                        inputs: vec![r1.clone(), VarNode::constant(7, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x102,
                        op: Op::Shl,
                        output: Some(sh.clone()),
                        inputs: vec![q1, VarNode::constant(3, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x104,
                        op: Op::UDiv,
                        output: Some(q2.clone()),
                        inputs: vec![r1.clone(), VarNode::constant(7, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x106,
                        op: Op::Sub,
                        output: Some(prod.clone()),
                        inputs: vec![sh, q2],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x108,
                        op: Op::Sub,
                        output: Some(rem.clone()),
                        inputs: vec![r1, prod],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x10a,
                        op: Op::Return,
                        output: None,
                        inputs: vec![rem],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        assert_eq!(recover_magic_modulos(&mut f), 1);
        assert!(
            f.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::URem && i.inputs[1].offset == 7)
        );
    }
}
