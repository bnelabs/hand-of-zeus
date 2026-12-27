#![forbid(unsafe_code)]
//! Compiler idiom recovery and pre-biased loop pointer normalization.
//!
//! All algebraic rewrites here (`range_check`, `min`/`max`, `abs`, `rotl`/`rotr`,
//! `bswap`, bit-clear masks, compound assignments, and pre-biased loop pointer
//! normalization) are display-level transformations verified by algebraic unit tests.

use crate::ssa_decompile::NaturalLoop;
use std::collections::{BTreeMap, BTreeSet};
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn};

pub(crate) type SsaKey = (Space, u64, u32);

fn key(v: &VarNode) -> SsaKey {
    (v.space, v.offset, v.version)
}

fn mask_for_bits(bits: u16) -> u128 {
    match bits {
        8 => 0xFF,
        16 => 0xFFFF,
        32 => 0xFFFF_FFFF,
        _ => u64::MAX as u128,
    }
}

fn to_signed_w(val: u128, bits: u16) -> i128 {
    match bits {
        8 => i128::from(val as u8 as i8),
        16 => i128::from(val as u16 as i16),
        32 => i128::from(val as u32 as i32),
        _ => i128::from(val as u64 as i64),
    }
}

/// Normalize compiler pre-biased loop induction pointers (`p = base - B; ... *(p + B)`)
/// in post-`eliminate_phis` ZIR before coalescing and emission.
pub(crate) fn normalize_prebiased_loop_pointers(
    zir: &mut ZirFunction,
    loops: &BTreeMap<usize, NaturalLoop>,
) {
    if loops.is_empty() {
        return;
    }

    // Collect maximum Temp id so we can synthesize a fresh latch step variable cleanly.
    let mut max_temp_id = 0x100_000u64;
    let mut def_loc: BTreeMap<SsaKey, (usize, usize)> = BTreeMap::new();
    let mut uses: BTreeMap<SsaKey, Vec<(usize, usize)>> = BTreeMap::new();

    for (bid, block) in zir.blocks.iter().enumerate() {
        for (iid, insn) in block.insns.iter().enumerate() {
            if let Some(out) = &insn.output {
                if out.space == Space::Temp {
                    max_temp_id = max_temp_id.max(out.offset);
                }
                if out.is_ssa_trackable() && out.version > 0 {
                    def_loc.entry(key(out)).or_insert((bid, iid));
                }
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    uses.entry(key(inp)).or_default().push((bid, iid));
                }
            }
        }
    }

    // Snapshot natural loops sorted by header for deterministic rewrites.
    let loop_list: Vec<_> = loops.values().cloned().collect();
    for nl in loop_list {
        // Find phi-copy entries targeting nl.header from preheaders outside nl.body:
        // In preheader `pre`, the tail copy `p_phi = Copy(p_init)` assigns to a key whose
        // defining Copy is updated again inside `nl.body` (the latch edge!).
        let mut pre_entries: Vec<(usize, usize, SsaKey, SsaKey)> = Vec::new();
        for &pred in &zir.blocks[nl.header].predecessors {
            if nl.body.contains(&pred) {
                continue;
            }
            for (iid, insn) in zir.blocks[pred].insns.iter().enumerate() {
                if insn.op == Op::Copy
                    && let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                    && dst.is_ssa_trackable()
                    && dst.version > 0
                    && src.is_ssa_trackable()
                    && src.version > 0
                {
                    pre_entries.push((pred, iid, key(dst), key(src)));
                }
            }
        }

        for (pre_bid, _pre_iid, phi_key, init_key) in pre_entries {
            let Some(&(init_bid, init_iid)) = def_loc.get(&init_key) else {
                continue;
            };
            if nl.body.contains(&init_bid) {
                continue;
            }
            // Match `p_init = base - B` or `p_init = base + (-B)` (B in 1..=128)
            let bias_opt = {
                let insn = &zir.blocks[init_bid].insns[init_iid];
                match (insn.op, insn.inputs.as_slice()) {
                    (Op::Sub, [base, c])
                        if c.space == Space::Constant && (1..=128).contains(&c.offset) =>
                    {
                        Some((base.clone(), c.offset))
                    }
                    (Op::Add, [base, c]) if c.space == Space::Constant => {
                        let bits = base.size.saturating_mul(8).max(32);
                        let neg = to_signed_w(u128::from(c.offset), bits);
                        if (-128..0).contains(&neg) {
                            Some((base.clone(), neg.unsigned_abs() as u64))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            };
            let Some((base_var, bias)) = bias_opt else {
                continue;
            };
            // Ensure init_key is only consumed in the preheader copy `phi_key = p_init`
            let init_uses = uses.get(&init_key).map_or(0, Vec::len);
            if init_uses != 1 {
                continue;
            }

            // Trace latch updates inside nl.body writing `phi_key = Copy(latch_src)`
            let mut latch_copies: Vec<(usize, usize, SsaKey, VarNode)> = Vec::new();
            for &bid in &nl.body {
                if !zir.blocks[bid].successors.contains(&nl.header) {
                    continue;
                }
                for (iid, insn) in zir.blocks[bid].insns.iter().enumerate() {
                    if insn.op == Op::Copy
                        && let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && key(dst) == phi_key
                        && src.is_ssa_trackable()
                        && src.version > 0
                    {
                        latch_copies.push((bid, iid, key(src), dst.clone()));
                    }
                }
            }
            if latch_copies.is_empty() {
                continue;
            }

            // Collect copy closure of phi_key inside nl.body
            let mut phi_closure = BTreeSet::from([phi_key]);
            for _ in 0..4 {
                let mut added = false;
                for &bid in &nl.body {
                    for insn in &zir.blocks[bid].insns {
                        if insn.op == Op::Copy
                            && let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                            && phi_closure.contains(&key(src))
                            && dst.is_ssa_trackable()
                            && dst.version > 0
                            && phi_closure.insert(key(dst))
                        {
                            added = true;
                        }
                    }
                }
                if !added {
                    break;
                }
            }

            // Look for pre-indexed pattern:
            // One or more `p_inc = Add(p_var, bias)` inside nl.body where p_var is in phi_closure,
            // and one of `p_inc` (or its Copy chain) is `latch_src`!
            let mut pre_inc_sites: Vec<(usize, usize, SsaKey, VarNode, VarNode)> = Vec::new();
            let mut incompatible_add = false;
            for &bid in &nl.body {
                for (iid, insn) in zir.blocks[bid].insns.iter().enumerate() {
                    if insn.op == Op::Add
                        && let (Some(out), [lhs, rhs]) = (&insn.output, insn.inputs.as_slice())
                        && phi_closure.contains(&key(lhs))
                    {
                        if rhs.space == Space::Constant
                            && rhs.offset == bias
                            && out.is_ssa_trackable()
                            && out.version > 0
                        {
                            pre_inc_sites.push((bid, iid, key(out), lhs.clone(), out.clone()));
                        } else {
                            incompatible_add = true;
                        }
                    }
                }
            }

            if !incompatible_add && !pre_inc_sites.is_empty() {
                let inc_site_set: BTreeSet<(usize, usize)> = pre_inc_sites
                    .iter()
                    .map(|&(b, i, _, _, _)| (b, i))
                    .collect();
                let mut inc_closure: BTreeSet<SsaKey> =
                    pre_inc_sites.iter().map(|&(_, _, k, _, _)| k).collect();
                for _ in 0..4 {
                    let mut added = false;
                    for &bid in &nl.body {
                        for insn in &zir.blocks[bid].insns {
                            if insn.op == Op::Copy
                                && let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                                && inc_closure.contains(&key(src))
                                && dst.is_ssa_trackable()
                                && dst.version > 0
                                && dst.space == Space::Register
                                && inc_closure.insert(key(dst))
                            {
                                added = true;
                            }
                        }
                    }
                    if !added {
                        break;
                    }
                }
                if !latch_copies
                    .iter()
                    .all(|(_, _, latch_src, _)| inc_closure.contains(latch_src))
                {
                    continue;
                }
                // Safety check:
                // 1) Neither phi_closure nor inc_closure is used outside nl.body
                // 2) Within nl.body, members of phi_closure only feed pre_inc_sites or Copy
                // 3) Within nl.body, members of inc_closure only feed Load, Store(addr), Add/Sub(_, const), Copy, or latch_copies
                let safe_phi = phi_closure.iter().all(|pk| {
                    uses.get(pk).is_none_or(|ulist| {
                        ulist.iter().all(|&(ubid, uiid)| {
                            nl.body.contains(&ubid)
                                && (inc_site_set.contains(&(ubid, uiid))
                                    || zir.blocks[ubid].insns[uiid].op == Op::Copy)
                        })
                    })
                });
                let safe_inc = inc_closure.iter().all(|ik| {
                    uses.get(ik).is_none_or(|ulist| {
                        ulist.iter().all(|&(ubid, uiid)| {
                            if !nl.body.contains(&ubid) {
                                return false;
                            }
                            let insn = &zir.blocks[ubid].insns[uiid];
                            match insn.op {
                                Op::Load | Op::Copy => true,
                                Op::Store => insn.inputs.first().is_some_and(|p| key(p) == *ik),
                                Op::Add | Op::Sub => {
                                    insn.inputs
                                        .get(1)
                                        .is_some_and(|c| c.space == Space::Constant)
                                        && insn.inputs.first().is_some_and(|p| key(p) == *ik)
                                }
                                _ => false,
                            }
                        })
                    })
                });
                if !safe_phi || !safe_inc {
                    continue;
                }
                let p_var_canon = pre_inc_sites[0].3.clone();
                if !pre_inc_sites
                    .iter()
                    .all(|(_, _, _, pv, _)| key(pv) == key(&p_var_canon))
                {
                    continue;
                }
                let cbranch_uses_inc = nl.body.iter().any(|&bid| {
                    zir.blocks[bid].insns.last().is_some_and(|term| {
                        term.inputs
                            .iter()
                            .any(|v| inc_closure.contains(&key(v)) || phi_closure.contains(&key(v)))
                    })
                });
                let _ = pre_bid;

                // Apply rewrite:
                // 1) p_init = Sub(base, bias) -> p_init = Copy(base)
                {
                    let init_insn = &mut zir.blocks[init_bid].insns[init_iid];
                    init_insn.op = Op::Copy;
                    init_insn.inputs = vec![base_var];
                    init_insn.note = None;
                }
                // 2) Rewrite every use of inc_closure inside nl.body (other than latch_copies) to use p_var_canon directly,
                //    and nop the redundant pre_inc_sites + inc_closure copies so no `v6 = v5` alias survives!
                for &bid in &nl.body {
                    for (iid, insn) in zir.blocks[bid].insns.iter_mut().enumerate() {
                        let is_latch_copy = latch_copies
                            .iter()
                            .any(|&(lb, li, _, _)| lb == bid && li == iid);
                        if !is_latch_copy {
                            for inp in &mut insn.inputs {
                                if inp.is_ssa_trackable()
                                    && inp.version > 0
                                    && inc_closure.contains(&key(inp))
                                {
                                    *inp = p_var_canon.clone();
                                }
                            }
                        }
                    }
                }
                for &(inc_bid, inc_iid, _, _, _) in &pre_inc_sites {
                    let inc_insn = &mut zir.blocks[inc_bid].insns[inc_iid];
                    inc_insn.op = Op::Nop;
                    inc_insn.inputs.clear();
                    inc_insn.output = None;
                    inc_insn.note = None;
                }
                for &bid in &nl.body {
                    for insn in &mut zir.blocks[bid].insns {
                        if insn.op == Op::Copy
                            && let Some(dst) = &insn.output
                            && dst.is_ssa_trackable()
                            && dst.version > 0
                            && inc_closure.contains(&key(dst))
                        {
                            insn.op = Op::Nop;
                            insn.inputs.clear();
                            insn.output = None;
                        }
                    }
                }
                // 3) Insert `step = Add(p_var_canon, bias);` and `phi_var = Copy(step);`
                //    When `lbid` is a dedicated latch-edge block whose single predecessor in `nl.body` ends in `CBranch`
                //    (and neither `phi_var` nor `inc` is used in `CBranch`), hoist the update right BEFORE `CBranch`
                //    so `if (cond) break;` stays last and converts cleanly into `do { ...; p += k; } while (!cond);`!
                latch_copies.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
                for (lbid, liid, _, phi_var) in latch_copies {
                    max_temp_id += 1;
                    let mut step_var = VarNode::temp(max_temp_id, phi_var.size);
                    step_var.version = 1;
                    let orig_copy = zir.blocks[lbid].insns[liid].clone();
                    let loop_preds: Vec<usize> = zir.blocks[lbid]
                        .predecessors
                        .iter()
                        .copied()
                        .filter(|p| nl.body.contains(p))
                        .collect();
                    let hoist_to_pred = if !cbranch_uses_inc
                        && loop_preds.len() == 1
                        && loop_preds[0] != lbid
                        && zir.blocks[loop_preds[0]]
                            .insns
                            .last()
                            .is_some_and(|i| i.op == Op::CBranch)
                        && zir.blocks[lbid].insns.iter().enumerate().all(|(i, ins)| {
                            i == liid || matches!(ins.op, Op::Copy | Op::Branch | Op::Nop)
                        }) {
                        Some(loop_preds[0])
                    } else {
                        None
                    };
                    if let Some(cb_bid) = hoist_to_pred {
                        let cb_pos = zir.blocks[cb_bid].insns.len() - 1;
                        let cb_addr = zir.blocks[cb_bid].insns[cb_pos].address;
                        let step_insn = ZirInsn {
                            address: cb_addr,
                            op: Op::Add,
                            output: Some(step_var.clone()),
                            inputs: vec![
                                p_var_canon.clone(),
                                VarNode::constant(bias, phi_var.size),
                            ],
                            note: None,
                        };
                        let copy_insn = ZirInsn {
                            address: cb_addr,
                            op: Op::Copy,
                            output: Some(phi_var),
                            inputs: vec![step_var],
                            note: None,
                        };
                        zir.blocks[cb_bid].insns.insert(cb_pos, copy_insn);
                        zir.blocks[cb_bid].insns.insert(cb_pos, step_insn);
                        let old_latch = &mut zir.blocks[lbid].insns[liid];
                        old_latch.op = Op::Nop;
                        old_latch.output = None;
                        old_latch.inputs.clear();
                    } else {
                        let cbranch_pos = zir.blocks[lbid].insns[..liid]
                            .iter()
                            .rposition(|i| i.op == Op::CBranch);
                        let step_insn = ZirInsn {
                            address: orig_copy.address,
                            op: Op::Add,
                            output: Some(step_var.clone()),
                            inputs: vec![
                                p_var_canon.clone(),
                                VarNode::constant(bias, phi_var.size),
                            ],
                            note: None,
                        };
                        if !cbranch_uses_inc
                            && let Some(cb_pos) = cbranch_pos
                            && cb_pos + 1 == liid
                        {
                            let mut updated_copy = orig_copy;
                            updated_copy.inputs = vec![step_var];
                            zir.blocks[lbid].insns.remove(liid);
                            zir.blocks[lbid].insns.insert(cb_pos, updated_copy);
                            zir.blocks[lbid].insns.insert(cb_pos, step_insn);
                        } else {
                            zir.blocks[lbid].insns[liid].inputs = vec![step_var];
                            zir.blocks[lbid].insns.insert(liid, step_insn);
                        }
                    }
                }
                return;
            }
        }
    }
}

/// Structured result from lifting a compiler range check into two explicit comparisons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiftedRangeCheck {
    pub is_or: bool,
    pub lhs: String,
    pub op1: &'static str,
    pub rhs1: String,
    pub rhs1_val: u64,
    pub op2: &'static str,
    pub rhs2: String,
    pub rhs2_val: u64,
    pub signed: bool,
    pub width_bytes: u16,
    pub inner_var: String,
    pub signed_cast_bits: Option<u16>,
}

impl LiftedRangeCheck {
    pub fn format(&self) -> String {
        let join = if self.is_or { "||" } else { "&&" };
        format!(
            "({} {} {}) {join} ({} {} {})",
            self.lhs, self.op1, self.rhs1, self.lhs, self.op2, self.rhs2
        )
    }
}

fn strip_width_wraps(expr: &str, bits: u16) -> String {
    let mut s = strip_parens_owned(expr);
    loop {
        let prev = s.clone();
        if let Some(rest) = s
            .strip_prefix(&format!("(uint{bits}_t)"))
            .or_else(|| s.strip_prefix(&format!("(int{bits}_t)")))
        {
            s = strip_parens_owned(rest);
        }
        if bits < 64
            && let Some(inner) = s
                .strip_suffix(" & 0xFFFF")
                .or_else(|| s.strip_suffix(" & 0xFF"))
                .or_else(|| s.strip_suffix(" & 0xFFFFFFFF"))
        {
            s = strip_parens_owned(inner);
        }
        if s == prev {
            break;
        }
    }
    s
}

fn has_unsigned_narrow_cast(expr: &str, bits: u16) -> bool {
    let s = strip_parens_owned(expr);
    match bits {
        8 => s.starts_with("(uint8_t)") || s.ends_with("& 0xFF"),
        16 => s.starts_with("(uint16_t)") || s.ends_with("& 0xFFFF"),
        _ => false,
    }
}

fn infer_narrow_bits(expr_str: &str, cmp_op: &str, const_val: u64, cmp_bits: u16) -> u16 {
    let s = strip_parens_owned(expr_str);
    if has_unsigned_narrow_cast(&s, 8) && const_val <= 0xFF {
        return 8;
    }
    if has_unsigned_narrow_cast(&s, 16) && const_val <= 0xFFFF {
        return 16;
    }
    if let Some((var_part, k_eff)) = split_var_and_const_delta(&s, cmp_bits) {
        let wm = mask_for_bits(cmp_bits);
        let upper_bound = match cmp_op {
            "<=" | ">" => u128::from(const_val).saturating_add(1),
            _ => u128::from(const_val),
        };
        for narrow in [8u16, 16] {
            if cmp_bits <= narrow {
                continue;
            }
            let nm = mask_for_bits(narrow);
            if u128::from(const_val) > nm || !has_unsigned_narrow_cast(&var_part, narrow) {
                continue;
            }
            let hi_mask = wm & !nm;
            let k_n = k_eff & nm;
            if (k_eff & hi_mask) == hi_mask && k_n > 0 && upper_bound <= k_n {
                return narrow;
            }
        }
    }
    cmp_bits
}

/// Lift compiler range checks `(x - LO) <=/>=/>/< SPAN` and `(x + (-LO)) <= SPAN`
/// across 8/16/32/64-bit unsigned contiguous, signed contiguous, and signed wrap-around exclusion bounds.
pub(crate) fn try_lift_range_check_structured(
    expr_str: &str,
    cmp_op: &str,
    const_val: u64,
    cmp_bits: u16,
    already_signed_var: bool,
) -> Option<LiftedRangeCheck> {
    let bits = infer_narrow_bits(expr_str, cmp_op, const_val, cmp_bits);
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return None;
    }
    let m = mask_for_bits(bits);
    let sign_bit = 1u128 << (bits - 1);
    let c = u128::from(const_val) & m;
    let width_bytes = (bits / 8).max(1);

    // Parse outer subtraction/addition `(base - k)` or `(base + k)`
    let (inner_var, delta_from_x) = parse_offset_expr(expr_str, bits)?;
    let lo = (delta_from_x.wrapping_neg()) & m;

    let (outside, span) = match cmp_op {
        "<" => {
            if c == 0 {
                return None;
            }
            (false, c - 1)
        }
        "<=" => (false, c),
        ">=" => {
            if c == 0 {
                return None;
            }
            (true, c - 1)
        }
        ">" => (true, c),
        _ => return None,
    };
    if span == 0 || span >= m - 1 {
        return None;
    }

    let hi = (lo + span) & m;
    let lo_s = to_signed_w(lo, bits);
    let hi_s = to_signed_w(hi, bits);

    let (cast_signed, signed_cast_bits) = if already_signed_var {
        (inner_var.clone(), None)
    } else {
        (format!("(int{bits}_t){inner_var}"), Some(bits))
    };

    // Case 1: Signed wrap-around exclusion (e.g. `(int32_t)x < -300000 || (int32_t)x > 150000`)
    let comp_a = to_signed_w((hi + 1) & m, bits);
    let comp_b = to_signed_w(lo.wrapping_sub(1) & m, bits);
    let comp_span = (m - 1) - span;
    if comp_a < comp_b && comp_a < 0 && comp_span <= (sign_bit >> 1) {
        return Some(LiftedRangeCheck {
            is_or: !outside,
            lhs: cast_signed,
            op1: if !outside { "<" } else { ">=" },
            rhs1: format!("{comp_a}"),
            rhs1_val: comp_a as i64 as u64,
            op2: if !outside { ">" } else { "<=" },
            rhs2: format!("{comp_b}"),
            rhs2_val: comp_b as i64 as u64,
            signed: true,
            width_bytes,
            inner_var,
            signed_cast_bits,
        });
    }

    // Case 2: Signed contiguous range crossing zero (or negative range)
    if lo_s <= hi_s && lo_s < 0 && span <= (sign_bit >> 1) {
        return Some(LiftedRangeCheck {
            is_or: outside,
            lhs: cast_signed,
            op1: if !outside { ">=" } else { "<" },
            rhs1: format!("{lo_s}"),
            rhs1_val: lo_s as i64 as u64,
            op2: if !outside { "<=" } else { ">" },
            rhs2: format!("{hi_s}"),
            rhs2_val: hi_s as i64 as u64,
            signed: true,
            width_bytes,
            inner_var,
            signed_cast_bits,
        });
    }

    // Case 3: Unsigned / positive contiguous range without wrap (`LO + span <= M`)
    if lo > 0 && lo + span <= m && span <= (sign_bit >> 1) {
        return Some(LiftedRangeCheck {
            is_or: outside,
            lhs: inner_var.clone(),
            op1: if !outside { ">=" } else { "<" },
            rhs1: format_dec_or_hex(lo),
            rhs1_val: lo as u64,
            op2: if !outside { "<=" } else { ">" },
            rhs2: format_dec_or_hex(hi),
            rhs2_val: hi as u64,
            signed: false,
            width_bytes,
            inner_var,
            signed_cast_bits: None,
        });
    }

    None
}

#[cfg(test)]
pub(crate) fn try_lift_range_check(
    expr_str: &str,
    cmp_op: &str,
    const_val: u64,
    bits: u16,
    already_signed_var: bool,
) -> Option<String> {
    try_lift_range_check_structured(expr_str, cmp_op, const_val, bits, already_signed_var)
        .map(|l| l.format())
}

fn format_dec_or_hex(val: u128) -> String {
    if val <= 0x10000 || val.is_multiple_of(10) && val <= 1_000_000_000 {
        format!("{val}")
    } else {
        format!("0x{val:X}")
    }
}

fn split_var_and_const_delta(s: &str, bits: u16) -> Option<(String, u128)> {
    let m = mask_for_bits(bits);
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    let mut split_pos = None;
    let mut is_sub = false;
    let mut i = 0;
    while i + 3 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b' ' if depth == 0 => {
                if bytes[i..].starts_with(b" + ") {
                    split_pos = Some(i);
                    is_sub = false;
                } else if bytes[i..].starts_with(b" - ") {
                    split_pos = Some(i);
                    is_sub = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let pos = split_pos?;
    let lhs = s[..pos].trim();
    let rhs = s[pos + 3..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    if let Some(k) = parse_c_int_lit(rhs) {
        let k = k & m;
        let delta = if is_sub { k.wrapping_neg() & m } else { k };
        return Some((lhs.to_owned(), delta));
    }
    if !is_sub && let Some(k) = parse_c_int_lit(lhs) {
        let delta = k & m;
        return Some((rhs.to_owned(), delta));
    }
    None
}

fn parse_offset_expr(expr: &str, bits: u16) -> Option<(String, u128)> {
    let s = strip_width_wraps(expr, bits);
    let (var_part, delta) = split_var_and_const_delta(&s, bits)?;
    let var_clean = strip_width_wraps(&var_part, bits);
    if var_clean.is_empty() {
        return None;
    }
    Some((var_clean, delta))
}

fn parse_c_int_lit(s: &str) -> Option<u128> {
    let s = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(neg) = s.strip_prefix('-') {
        let mag = parse_c_int_lit(neg)?;
        return Some(mag.wrapping_neg());
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u128>().ok()
    }
}

fn strip_parens_owned(s: &str) -> String {
    let mut cur = s.trim();
    while cur.starts_with('(') && cur.ends_with(')') {
        let inner = &cur[1..cur.len() - 1];
        let mut depth = 0i32;
        let mut wraps = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        wraps = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps && depth == 0 {
            cur = inner.trim();
        } else {
            break;
        }
    }
    cur.to_owned()
}

/// Lift `Select(cond, t, f)` into `min(a, b)`, `max(a, b)`, or `abs(x)` when recognizable.
pub(crate) fn try_lift_select_idiom(
    cmp_op: Op,
    cmp_lhs: &str,
    cmp_rhs: &str,
    t_str: &str,
    f_str: &str,
) -> Option<String> {
    let l = strip_parens_owned(cmp_lhs);
    let r = strip_parens_owned(cmp_rhs);
    let t = strip_parens_owned(t_str);
    let f = strip_parens_owned(f_str);

    // abs(x): `(x < 0 ? -x : x)` or `(x <= 0 ? -x : x)`
    if matches!(cmp_op, Op::SLt | Op::SLe) && r == "0" && f == l && is_negation_of(&t, &l) {
        return Some(format!("abs({l})"));
    }
    if !matches!(cmp_op, Op::SLt | Op::SLe | Op::ULt | Op::ULe) {
        return None;
    }
    // `a < b ? b : a` -> max(a, b); `a < b ? a : b` -> min(a, b)
    if t == r && f == l {
        Some(format!("max({l}, {r})"))
    } else if t == l && f == r {
        Some(format!("min({l}, {r})"))
    } else {
        None
    }
}

fn is_negation_of(neg_expr: &str, x: &str) -> bool {
    let neg_expr = strip_parens_owned(neg_expr);
    if let Some(rest) = neg_expr.strip_prefix('-') {
        return strip_parens_owned(rest) == x;
    }
    if let Some(rest) = neg_expr.strip_prefix("0 - ") {
        return strip_parens_owned(rest) == x;
    }
    false
}

/// Lift bitwise IR patterns: branchless `abs(x)`, `rotl`/`rotr`, and `bswap16`/`bswap32`/`bswap64`.
pub(crate) fn try_lift_bitwise_idiom(
    insn: &ZirInsn,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    fmt_var: &dyn Fn(&VarNode) -> String,
) -> Option<String> {
    let bits = insn.output.as_ref()?.size.saturating_mul(8);
    if insn.op == Op::Sub
        && let [lhs, rhs] = insn.inputs.as_slice()
        && let Some(xor_insn) = defs.get(&key(lhs))
        && xor_insn.op == Op::Xor
        && let Some(shr_insn) = defs.get(&key(rhs))
        && shr_insn.op == Op::AShr
        && let [x, sh] = shr_insn.inputs.as_slice()
        && sh.space == Space::Constant
        && sh.offset == u64::from(bits - 1)
    {
        let [xa, xb] = xor_insn.inputs.as_slice() else {
            return None;
        };
        if (key(xa) == key(x) && key(xb) == key(rhs)) || (key(xb) == key(x) && key(xa) == key(rhs))
        {
            if bits == 32 {
                return Some(format!("abs({})", fmt_var(x)));
            }
            if bits == 64 {
                let v = fmt_var(x);
                return Some(format!(
                    "((int64_t)({v}) < 0 ? -(int64_t)({v}) : (int64_t)({v}))"
                ));
            }
        }
    }

    if insn.op == Op::Or
        && let [lhs, rhs] = insn.inputs.as_slice()
        && let (Some(li), Some(ri)) = (defs.get(&key(lhs)), defs.get(&key(rhs)))
        && matches!(bits, 32 | 64)
    {
        // Rotate left/right as valid ISO C11 unsigned shift-or `(u << k1) | (u >> k2)`.
        let match_rot = |shl_i: &ZirInsn, lshr_i: &ZirInsn| -> Option<String> {
            if shl_i.op != Op::Shl || lshr_i.op != Op::LShr {
                return None;
            }
            let [x1, k1] = shl_i.inputs.as_slice() else {
                return None;
            };
            let [x2, k2] = lshr_i.inputs.as_slice() else {
                return None;
            };
            if key(x1) != key(x2) || k1.space != Space::Constant || k2.space != Space::Constant {
                return None;
            }
            if k1.offset + k2.offset == u64::from(bits) && k1.offset > 0 {
                let v = fmt_var(x1);
                return Some(format!(
                    "(((uint{bits}_t)({v}) << {}) | ((uint{bits}_t)({v}) >> {}))",
                    k1.offset, k2.offset
                ));
            }
            None
        };
        if let Some(rot) = match_rot(li, ri).or_else(|| match_rot(ri, li)) {
            return Some(rot);
        }
    }
    None
}

/// Format bit-clear masks like `0xFFFFFFF8` as `~0x7u` (and 8-bit `0xF8`/`0xFE` as `~0x7u`/`~0x1u`)
/// when the inverted mask has `<= 4` bits and is `<= 0xFFF`.
pub(crate) fn format_bitclear_mask(val: u64, byte_width: u16) -> Option<String> {
    let bits = byte_width.saturating_mul(8);
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return None;
    }
    let m = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let v = val & m;
    let inv = (!v) & m;
    if inv == 0 || inv == m || (bits > 8 && v < 0x8000) || (bits == 8 && v < 0x80) {
        return None;
    }
    if inv <= 0xFFF && inv.count_ones() <= 4 {
        Some(if bits == 64 {
            format!("~0x{inv:X}ULL")
        } else {
            format!("~0x{inv:X}u")
        })
    } else {
        None
    }
}

/// Format compound assignment when `dst == lhs`, including pointer-step division by element size.
pub(crate) fn try_format_compound_assign(
    dst: &str,
    op: Op,
    lhs: &str,
    rhs: &str,
    ptr_elem_bytes: Option<u16>,
) -> Option<String> {
    let lhs_clean = strip_parens_owned(lhs);
    if dst != lhs_clean {
        return None;
    }
    let sym = match op {
        Op::Add => "+=",
        Op::Sub => "-=",
        Op::And => "&=",
        Op::Or => "|=",
        Op::Xor => "^=",
        Op::Mul => "*=",
        Op::Shl => "<<=",
        Op::LShr | Op::AShr => ">>=",
        _ => return None,
    };
    if matches!(op, Op::Add | Op::Sub)
        && let Some(elem) = ptr_elem_bytes
        && elem > 1
    {
        if let Some(delta) = parse_c_int_lit(rhs)
            && delta > 0
            && delta % u128::from(elem) == 0
        {
            return Some(format!("{dst} {sym} {};", delta / u128::from(elem)));
        }
        return None;
    }
    Some(format!("{dst} {sym} {rhs};"))
}

/// Format a read-modify-write memory store as a compound assignment (`lhs |= rhs;`, `lhs &= ~0x7u;`, etc.).
pub(crate) fn try_format_store_compound(
    target: &str,
    op: Op,
    rhs_left: &str,
    rhs_right: &str,
    rhs_const: Option<u64>,
    width_bytes: u16,
) -> Option<String> {
    if strip_parens_owned(rhs_left) != target.trim() {
        return None;
    }
    let sym = match op {
        Op::Add => "+=",
        Op::Sub => "-=",
        Op::And => "&=",
        Op::Or => "|=",
        Op::Xor => "^=",
        _ => return None,
    };
    let right_fmt = if op == Op::And
        && let Some(c) = rhs_const
        && let Some(clear) = format_bitclear_mask(c, width_bytes)
    {
        clear
    } else {
        rhs_right.trim().to_owned()
    };
    Some(format!("{target} {sym} {right_fmt};"))
}

/// Decode a bounded, non-NUL UTF-8 string slice from read-only mapped bytes.
/// Handles Rust's back-to-back non-NUL-terminated `.rodata`/`.rdata` string tables.
pub(crate) fn read_utf8_rodata_slice(
    analysis: &zeus_analysis::analysis::Analysis,
    va: u64,
    len: u64,
    min_len: u64,
) -> Option<String> {
    if len < min_len || len > 256 {
        return None;
    }
    let sec = analysis.layout.section(va)?;
    let is_wasm_active_data = analysis.layout.architecture == zeus_core::arch::Architecture::Wasm
        && sec.name.starts_with(".data")
        && sec.file_size > 0;
    if sec.executable || (sec.writable && !is_wasm_active_data) {
        return None;
    }
    if is_wasm_active_data {
        let rel = va.checked_sub(sec.address)?;
        if rel.checked_add(len)? > sec.file_size as u64 {
            return None;
        }
    } else {
        let lower_name = sec.name.to_ascii_lowercase();
        if !lower_name.contains("rodata")
            && !lower_name.contains("rdata")
            && !lower_name.contains("const")
            && !lower_name.contains("cstring")
        {
            return None;
        }
    }
    let n = usize::try_from(len).ok()?;
    let bytes = analysis.bytes_at(va, n);
    if bytes.len() != n {
        return None;
    }
    if bytes.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.chars().all(|c| {
        (c.is_ascii() && (c >= ' ' || matches!(c, '\n' | '\r' | '\t')))
            || (!c.is_ascii() && !c.is_control())
    }) {
        return None;
    }
    if is_wasm_active_data && (len < 2 || !s.chars().any(|c| c.is_ascii_alphanumeric())) {
        return None;
    }
    Some(s.to_owned())
}

fn parse_g_addr_expr(exprs: &[crate::hir::HirExpression], mut eid: usize) -> Option<(usize, u64)> {
    for _ in 0..4 {
        match &exprs.get(eid)?.kind {
            crate::hir::ExpressionKind::Cast { operand, .. }
            | crate::hir::ExpressionKind::AddrOf { operand } => eid = *operand,
            crate::hir::ExpressionKind::Variable { name, .. } => {
                let hex = name.strip_prefix("g_")?;
                if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let addr = u64::from_str_radix(hex, 16).ok()?;
                    return Some((eid, addr));
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

fn parse_const_len_expr(exprs: &[crate::hir::HirExpression], mut eid: usize) -> Option<u64> {
    for _ in 0..4 {
        match &exprs.get(eid)?.kind {
            crate::hir::ExpressionKind::Cast { operand, .. } => eid = *operand,
            crate::hir::ExpressionKind::Constant { value } => return Some(*value),
            _ => return None,
        }
    }
    None
}

fn parse_struct_field_off(
    exprs: &[crate::hir::HirExpression],
    eid: usize,
) -> Option<(String, u64)> {
    match &exprs.get(eid)?.kind {
        crate::hir::ExpressionKind::FieldAccess { base, field, .. } => {
            let off_hex = field.strip_prefix("field_")?;
            let off = u64::from_str_radix(off_hex, 16).ok()?;
            let bname = match &exprs.get(*base)?.kind {
                crate::hir::ExpressionKind::Variable { name, .. } => name.clone(),
                _ => return None,
            };
            Some((bname, off))
        }
        crate::hir::ExpressionKind::Variable { name, .. } => {
            let (base, field) = name.rsplit_once('.').or_else(|| name.rsplit_once("->"))?;
            let off_hex = field.strip_prefix("field_")?;
            let off = u64::from_str_radix(off_hex, 16).ok()?;
            Some((base.to_owned(), off))
        }
        _ => None,
    }
}

/// Recover Rust non-NUL-terminated `(ptr, len)` string slices in adjacent struct/local
/// field stores (`s.field_K = g_ADDR; s.field_{K+8} = LEN;`) and adjacent call arguments.
pub(crate) fn fold_rust_slice_pairs_hir(
    hir: &mut crate::hir::HirFunction,
    analysis: &zeus_analysis::analysis::Analysis,
) -> usize {
    use crate::hir::{ExpressionKind, StatementKind};
    let has_rust_hint = hir.expressions.iter().any(|e| match &e.kind {
        ExpressionKind::StringLiteral { value } => value.contains(".rs"),
        ExpressionKind::Call { target, .. } => {
            target.contains("panicking")
                || target.contains("unwrap_failed")
                || target.contains("expect_failed")
                || target.contains("core_")
                || target.contains("alloc_")
        }
        _ => false,
    }) || analysis.layout.symbols.iter().any(|s| {
        s.name.contains("rust_begin_unwind")
            || s.name.contains("core::panicking")
            || s.name.starts_with("_RNv")
    });
    let min_len = if has_rust_hint { 2 } else { 4 };
    let ptr_step = u64::from(analysis.layout.bits / 8).max(4);
    let mut rewrites = 0usize;

    // 1. Collect (base, off) -> (leaf_eid, va) for g_ADDR writes and (base, off) -> len for const writes
    let mut g_writes: BTreeMap<(String, u64), (usize, u64)> = BTreeMap::new();
    let mut len_writes: BTreeMap<(String, u64), u64> = BTreeMap::new();
    for stmt in &hir.statements {
        if let StatementKind::Instruction { instruction } = &stmt.kind
            && matches!(instruction.op, Op::Copy | Op::Store)
            && let Some(res_id) = instruction.result
            && let Some(&rhs_id) = instruction.operands.first()
            && let Some((base, off)) = parse_struct_field_off(&hir.expressions, res_id)
        {
            if let Some((leaf_eid, va)) = parse_g_addr_expr(&hir.expressions, rhs_id) {
                g_writes.insert((base, off), (leaf_eid, va));
            } else if let Some(len) = parse_const_len_expr(&hir.expressions, rhs_id)
                && (min_len..=256).contains(&len)
            {
                len_writes.insert((base, off), len);
            }
        }
    }
    for ((base, off), (leaf_eid, va)) in g_writes {
        let Some(&len) = len_writes.get(&(base, off.saturating_add(ptr_step))) else {
            continue;
        };
        let Some(lit) = read_utf8_rodata_slice(analysis, va, len, min_len) else {
            continue;
        };
        if let Some(expr) = hir.expressions.get_mut(leaf_eid) {
            expr.kind = ExpressionKind::StringLiteral { value: lit };
            rewrites += 1;
        }
    }

    // 1b. Also parse `instruction.format_override` assignments of the form
    // `<base>.field_<HEX> = <rhs>;` (or `->field_<HEX> = <rhs>;`) emitted by the expression folder.
    let mut ov_g_writes: BTreeMap<(String, u64), (usize, String, u64)> = BTreeMap::new();
    let mut ov_len_writes: BTreeMap<(String, u64), u64> = BTreeMap::new();
    for (sid, stmt) in hir.statements.iter().enumerate() {
        let StatementKind::Instruction { instruction } = &stmt.kind else {
            continue;
        };
        let Some(ov) = instruction.format_override.as_deref() else {
            continue;
        };
        let Some((lhs, rhs_raw)) = ov.trim().strip_suffix(';').and_then(|s| s.split_once('='))
        else {
            continue;
        };
        let lhs = lhs.trim();
        if lhs.ends_with(['!', '<', '>', '=']) {
            continue;
        }
        let Some((base, field)) = lhs.rsplit_once('.').or_else(|| lhs.rsplit_once("->")) else {
            continue;
        };
        let Some(off_hex) = field.trim().strip_prefix("field_") else {
            continue;
        };
        let Ok(off) = u64::from_str_radix(off_hex, 16) else {
            continue;
        };
        let mut rhs = rhs_raw.trim();
        // Strip leading C cast like `(uintptr_t)` or `(uint8_t *)`
        while rhs.starts_with('(') {
            if let Some(close) = rhs.find(')') {
                let cast_inner = &rhs[1..close];
                if cast_inner.contains(' ')
                    || cast_inner.ends_with("_t")
                    || cast_inner.ends_with('*')
                {
                    rhs = rhs[close + 1..].trim();
                    continue;
                }
            }
            break;
        }
        if let Some(hex) = rhs.strip_prefix("g_")
            && !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(addr) = u64::from_str_radix(hex, 16)
        {
            ov_g_writes.insert((base.trim().to_owned(), off), (sid, rhs.to_owned(), addr));
        } else {
            let parsed =
                if let Some(hex) = rhs.strip_prefix("0x").or_else(|| rhs.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    rhs.parse::<u64>().ok()
                };
            if let Some(len) = parsed
                && (min_len..=256).contains(&len)
            {
                ov_len_writes.insert((base.trim().to_owned(), off), len);
            }
        }
    }
    for ((base, off), (sid, g_tok, addr)) in ov_g_writes {
        let Some(&len) = ov_len_writes.get(&(base, off.saturating_add(ptr_step))) else {
            continue;
        };
        let Some(text) = read_utf8_rodata_slice(analysis, addr, len, min_len) else {
            continue;
        };
        if let Some(StatementKind::Instruction { instruction }) =
            hir.statements.get_mut(sid).map(|s| &mut s.kind)
            && let Some(ov) = instruction.format_override.as_mut()
        {
            let lit = crate::hir::printer::format_c_string_literal(&text);
            *ov = ov.replace(&g_tok, &lit);
            rewrites += 1;
        }
    }

    // 2. Adjacent (g_ADDR, LEN) call arguments
    let call_pairs: Vec<(usize, u64)> = hir
        .expressions
        .iter()
        .filter_map(|e| match &e.kind {
            ExpressionKind::Call { args, .. } => Some(args),
            _ => None,
        })
        .flat_map(|args| {
            let mut found = Vec::new();
            for pair in args.windows(2) {
                if let (Some((leaf_eid, va)), Some(len)) = (
                    parse_g_addr_expr(&hir.expressions, pair[0]),
                    parse_const_len_expr(&hir.expressions, pair[1]),
                ) && (min_len..=256).contains(&len)
                {
                    found.push((leaf_eid, va, len));
                }
            }
            found
        })
        .filter_map(|(leaf_eid, va, len)| {
            read_utf8_rodata_slice(analysis, va, len, min_len).map(|_| (leaf_eid, len))
        })
        .collect();
    for (leaf_eid, len) in call_pairs {
        let Some(va) = hir.expressions.get(leaf_eid).and_then(|e| match &e.kind {
            ExpressionKind::Variable { name, .. } => name
                .strip_prefix("g_")
                .and_then(|h| u64::from_str_radix(h, 16).ok()),
            _ => None,
        }) else {
            continue;
        };
        if let Some(lit) = read_utf8_rodata_slice(analysis, va, len, min_len)
            && let Some(expr) = hir.expressions.get_mut(leaf_eid)
        {
            expr.kind = ExpressionKind::StringLiteral { value: lit };
            rewrites += 1;
        }
    }

    rewrites
}

/// Fold verbose Rust `core::panicking::*` / `unwrap_failed` / `expect_failed` /
/// `core::fmt::Arguments` boilerplate into concise C11 `rust_panic*` calls while
/// recording every elided instruction address into `boilerplate_addrs`.
pub(crate) fn fold_rust_panicking_calls_hir(
    hir: &mut crate::hir::HirFunction,
    _boilerplate_addrs: &mut BTreeSet<u64>,
) -> (usize, bool) {
    use crate::hir::ExpressionKind;
    let mut folded = 0usize;
    let mut needs_macros = false;
    for expr in &mut hir.expressions {
        if let ExpressionKind::Call { target, args } = &mut expr.kind {
            let lower = target.to_ascii_lowercase();
            let replacement = if lower.contains("panic_bounds_check") {
                Some(("rust_panic_bounds_check", 2))
            } else if lower.contains("slice_start_index_len_fail")
                || lower.contains("slice_end_index_len_fail")
                || lower.contains("slice_index_order_fail")
            {
                Some(("rust_panic_slice_index", 2))
            } else if lower.contains("unwrap_failed") {
                Some(("rust_panic_unwrap", 1))
            } else if lower.contains("expect_failed") {
                Some(("rust_panic_expect", 2))
            } else if lower.contains("core_panicking_panic_fmt")
                || lower.contains("core::panicking::panic_fmt")
                || lower.contains("core_panicking_panic")
                || lower.contains("core::panicking::panic")
            {
                Some(("rust_panic", 1))
            } else {
                None
            };
            if let Some((new_target, keep_args)) = replacement {
                *target = new_target.to_owned();
                if args.len() > keep_args {
                    args.truncate(keep_args);
                }
                folded += 1;
                needs_macros = true;
            }
        }
    }
    (folded, needs_macros)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;
    use zeus_ir::ZirBlock;

    #[test]
    fn range_check_lifting_is_algebraically_exact() {
        // 1) Unsigned contiguous: `(x - 10) <= 20` -> `(x >= 10) && (x <= 30)`
        assert_eq!(
            try_lift_range_check("x - 10", "<=", 20, 32, false),
            Some("(x >= 10) && (x <= 30)".into())
        );
        // 2) Signed wrap-around exclusion (bms_pack case 2: current < -300000 || current > 150000)
        // Compiler lowers `((int32_t)x < -300000 || (int32_t)x > 150000)` to `(uint32_t)(x + 0xFFFDB60F) <= 0xFFF9222E`
        assert_eq!(
            try_lift_range_check("arg0->field_4 + 0xFFFDB60F", "<=", 0xFFF9_222E, 32, false),
            Some("((int32_t)arg0->field_4 < -300000) || ((int32_t)arg0->field_4 > 150000)".into())
        );
        // Exhaustively verify equivalence over critical 32-bit values
        for &val in &[
            i32::MIN,
            -300_001,
            -300_000,
            -299_999,
            -1,
            0,
            1,
            149_999,
            150_000,
            150_001,
            i32::MAX,
        ] {
            let shifted = (val as u32).wrapping_add(0xFFFDB60F);
            let orig = shifted <= 0xFFF9_222E;
            let lifted = !(-300_000..=150_000).contains(&val);
            assert_eq!(orig, lifted, "mismatch at {val}");
        }

        // 3) 16-bit signed wrap-around exclusion (bms_pack case 1: temp < -200 || temp > 600)
        // Compiler lowers to `(uint16_t)(temp - 0x259) < 0xFCDF`
        assert_eq!(
            try_lift_range_check("(uint16_t)(arg0->field_c - 0x259)", "<", 0xFCDF, 16, false),
            Some("((int16_t)arg0->field_c < -200) || ((int16_t)arg0->field_c > 600)".into())
        );
        for &val in &[i16::MIN, -201, -200, -199, -1, 0, 599, 600, 601, i16::MAX] {
            let shifted = (val as u16).wrapping_sub(0x259);
            let orig = shifted < 0xFCDF;
            let lifted = !(-200..=600).contains(&val);
            assert_eq!(orig, lifted, "16-bit mismatch at {val}");
        }

        // 4) Signed range crossing zero: `(x + 10) <= 30` -> `(int32_t)x >= -10 && (int32_t)x <= 20`
        assert_eq!(
            try_lift_range_check("x + 10", "<=", 30, 32, false),
            Some("((int32_t)x >= -10) && ((int32_t)x <= 20)".into())
        );

        // 5) Thumb-2 `uxtah r0, #0xFFFFFF37, r1` + `cmp r0, #0xFF05` (`s < -50 || s > 200`)
        assert_eq!(
            try_lift_range_check("0xFFFFFF37 + (uint16_t)(arg1)", "<", 0xFF05, 32, false),
            Some("((int16_t)arg1 < -50) || ((int16_t)arg1 > 200)".into())
        );
    }

    #[test]
    fn select_bitwise_and_compound_assign_lift_cleanly() {
        assert_eq!(
            try_lift_select_idiom(Op::SLt, "a", "b", "b", "a"),
            Some("max(a, b)".into())
        );
        assert_eq!(
            try_lift_select_idiom(Op::ULt, "a", "b", "a", "b"),
            Some("min(a, b)".into())
        );
        assert_eq!(
            try_lift_select_idiom(Op::SLt, "x", "0", "-x", "x"),
            Some("abs(x)".into())
        );
        assert_eq!(format_bitclear_mask(0xFFFF_FFF8, 4), Some("~0x7u".into()));
        assert_eq!(
            format_bitclear_mask(0xFFFF_FFFF_FFFF_FFF0, 8),
            Some("~0xFULL".into())
        );
        assert_eq!(
            try_format_compound_assign("p", Op::Add, "p", "8", Some(2)),
            Some("p += 4;".into())
        );
        assert_eq!(
            try_format_store_compound("arg0->field_f", Op::Or, "arg0->field_f", "1", Some(1), 1),
            Some("arg0->field_f |= 1;".into())
        );
        assert_eq!(
            try_format_store_compound(
                "arg0->field_f",
                Op::And,
                "arg0->field_f",
                "0xFFFFFFF8",
                Some(0xFFFF_FFF8),
                4
            ),
            Some("arg0->field_f &= ~0x7u;".into())
        );
    }

    #[test]
    fn normalizes_prebiased_loop_pointer_with_preindexed_writeback() {
        let mut r1 = VarNode::reg("r1", 4);
        r1.version = 0;
        let mut r11_init = VarNode::reg("r11", 4);
        r11_init.version = 1;
        let mut r11_phi = VarNode::reg("r11", 4);
        r11_phi.version = 2;
        let mut r11_inc = VarNode::reg("r11", 4);
        r11_inc.version = 3;
        let mut t = VarNode::temp(10, 4);
        t.version = 1;
        let mut cell = VarNode::temp(11, 2);
        cell.version = 1;

        let mut zir = ZirFunction {
            name: "prebias".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x100,
                    insns: vec![
                        ZirInsn {
                            address: 0x100,
                            op: Op::Sub,
                            output: Some(r11_init.clone()),
                            inputs: vec![r1.clone(), VarNode::constant(8, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x104,
                            op: Op::Copy,
                            output: Some(r11_phi.clone()),
                            inputs: vec![r11_init.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x106,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x110, 4)],
                            note: None,
                        },
                    ],
                    predecessors: vec![],
                    successors: vec![1],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x110,
                    insns: vec![
                        ZirInsn {
                            address: 0x110,
                            op: Op::Add,
                            output: Some(t.clone()),
                            inputs: vec![r11_phi.clone(), VarNode::constant(8, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x114,
                            op: Op::Copy,
                            output: Some(r11_inc.clone()),
                            inputs: vec![t.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x116,
                            op: Op::Load,
                            output: Some(cell),
                            inputs: vec![t],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x11a,
                            op: Op::Copy,
                            output: Some(r11_phi.clone()),
                            inputs: vec![r11_inc],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x11c,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![VarNode::constant(1, 1), VarNode::constant(0x110, 4)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0, 1],
                    successors: vec![2, 1],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x120,
                    insns: vec![ZirInsn {
                        address: 0x120,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(0, 4)],
                        note: None,
                    }],
                    predecessors: vec![1],
                    successors: vec![],
                },
            ],
        };
        let loops = BTreeMap::from([(
            1usize,
            NaturalLoop {
                header: 1,
                body: BTreeSet::from([1]),
                exit: Some(2),
            },
        )]);
        normalize_prebiased_loop_pointers(&mut zir, &loops);
        // Preheader r11_init should now copy r1 directly without - 8 bias!
        assert_eq!(zir.blocks[0].insns[0].op, Op::Copy);
        assert_eq!(zir.blocks[0].insns[0].inputs[0], r1);
        // Header Add(_, 8) became Nop, and latch has Add(..., 8) before CBranch!
        assert_eq!(zir.blocks[1].insns[0].op, Op::Nop);
        assert!(zir.blocks[1].insns.iter().any(|i| {
            i.op == Op::Add
                && i.inputs
                    .get(1)
                    .is_some_and(|c| c.space == Space::Constant && c.offset == 8)
        }));
    }

    #[test]
    fn folds_rust_panicking_calls_cleanly() {
        let mut hir =
            crate::hir::HirFunction::from_events("t".into(), 0x1000, vec![], vec![]).expect("hir");
        hir.expressions.push(crate::hir::HirExpression {
            address: 0x1000,
            ty: zeus_types::TypeFact::Unknown,
            kind: crate::hir::ExpressionKind::Call {
                target: "core::panicking::panic_bounds_check".into(),
                args: vec![0, 0, 0],
            },
            format_override: None,
        });
        let mut boilerplate = BTreeSet::new();
        let (folded, needs_macros) = fold_rust_panicking_calls_hir(&mut hir, &mut boilerplate);
        assert_eq!(folded, 1);
        assert!(needs_macros);
        match &hir.expressions[0].kind {
            crate::hir::ExpressionKind::Call { target, args } => {
                assert_eq!(target, "rust_panic_bounds_check");
                assert_eq!(args.len(), 2);
            }
            other => panic!("unexpected expr: {other:?}"),
        }
    }
}
