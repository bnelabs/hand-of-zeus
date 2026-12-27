#![forbid(unsafe_code)]

use crate::ast::{CmpOp, ConstructorDef, FieldDef, PatternExpr, SleighSpec};
use zeus_core::arch::Endian;

#[derive(Clone, Copy, Debug)]
struct CtorConstraint {
    ctx_mask: u128,
    ctx_val: u128,
    tok_bytes: u8,
    tok_endian: Option<Endian>,
    tok_mask: u64,
    tok_val: u64,
    raw_mask: u64,
    raw_val: u64,
}

impl CtorConstraint {
    fn unconstrained() -> Self {
        Self {
            ctx_mask: 0,
            ctx_val: 0,
            tok_bytes: 0,
            tok_endian: None,
            tok_mask: 0,
            tok_val: 0,
            raw_mask: 0,
            raw_val: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SplitKey {
    Context {
        start_bit: u8,
        width: u8,
    },
    Token0 {
        tok_bytes: u8,
        tok_endian: Option<Endian>,
        start_bit: u8,
        width: u8,
    },
    RawByte {
        min_bytes: u8,
        start_bit: u8,
        width: u8,
    },
}

enum DecisionNode {
    Leaf {
        ctors: Vec<usize>,
    },
    Branch {
        key: SplitKey,
        children: Vec<usize>,
        wildcard: Option<usize>,
    },
}

pub struct TableDecisionTree {
    nodes: Vec<DecisionNode>,
    root: Option<usize>,
    pub max_depth: usize,
}

impl TableDecisionTree {
    pub fn build(ctors: &[ConstructorDef], spec: &SleighSpec) -> Self {
        if ctors.is_empty() {
            return Self {
                nodes: Vec::new(),
                root: None,
                max_depth: 0,
            };
        }
        let constraints: Vec<CtorConstraint> = ctors
            .iter()
            .map(|c| extract_ctor_constraint(&c.pattern, spec))
            .collect();
        let all_indices: Vec<usize> = (0..ctors.len()).collect();
        let mut nodes = Vec::new();
        let mut max_depth = 0usize;
        let root = build_node(&constraints, all_indices, 0, &mut nodes, &mut max_depth);
        Self {
            nodes,
            root: Some(root),
            max_depth,
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Walks the compiled bitmask decision tree and invokes `try_match(ctor_idx)` in strictly
    /// optimal `(specificity DESC, ordinal ASC)` order, guaranteeing identical results to linear scan
    /// without heap allocation per instruction.
    pub fn find_first_match<T, F>(
        &self,
        bytes: &[u8],
        offset: usize,
        spec_endian: Endian,
        endian_override: Option<Endian>,
        context: u128,
        mut try_match: F,
    ) -> Option<T>
    where
        F: FnMut(usize) -> Option<T>,
    {
        let root = self.root?;
        let mut best: Option<(usize, T)> = None;
        self.visit(
            root,
            bytes,
            offset,
            spec_endian,
            endian_override,
            context,
            &mut best,
            &mut try_match,
        );
        best.map(|(_, v)| v)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit<T, F>(
        &self,
        node_idx: usize,
        bytes: &[u8],
        offset: usize,
        spec_endian: Endian,
        endian_override: Option<Endian>,
        context: u128,
        best: &mut Option<(usize, T)>,
        try_match: &mut F,
    ) where
        F: FnMut(usize) -> Option<T>,
    {
        match &self.nodes[node_idx] {
            DecisionNode::Leaf { ctors } => {
                let bound = best.as_ref().map_or(usize::MAX, |(idx, _)| *idx);
                for &ctor_idx in ctors {
                    if ctor_idx >= bound {
                        break;
                    }
                    if let Some(matched) = try_match(ctor_idx) {
                        *best = Some((ctor_idx, matched));
                        break;
                    }
                }
            }
            DecisionNode::Branch {
                key,
                children,
                wildcard,
            } => {
                let bucket = match *key {
                    SplitKey::Context { start_bit, width } => {
                        let mask = (1u128 << width) - 1;
                        Some(((context >> start_bit) & mask) as usize)
                    }
                    SplitKey::Token0 {
                        tok_bytes,
                        tok_endian,
                        start_bit,
                        width,
                    } => bytes
                        .get(offset..offset + usize::from(tok_bytes))
                        .and_then(|s| {
                            read_token_word(
                                s,
                                endian_override.or(tok_endian).unwrap_or(spec_endian),
                            )
                        })
                        .map(|word| {
                            let mask = (1u64 << width) - 1;
                            ((word >> start_bit) & mask) as usize
                        }),
                    SplitKey::RawByte {
                        min_bytes,
                        start_bit,
                        width,
                    } => bytes.get(offset..).and_then(|tail| {
                        if tail.len() < usize::from(min_bytes) {
                            return None;
                        }
                        let mut buf = [0u8; 8];
                        let n = tail.len().min(8);
                        buf[..n].copy_from_slice(&tail[..n]);
                        let word = u64::from_le_bytes(buf);
                        let mask = (1u64 << width) - 1;
                        Some(((word >> start_bit) & mask) as usize)
                    }),
                };
                if let Some(b) = bucket
                    && let Some(&child) = children.get(b)
                {
                    self.visit(
                        child,
                        bytes,
                        offset,
                        spec_endian,
                        endian_override,
                        context,
                        best,
                        try_match,
                    );
                }
                if let Some(wc) = *wildcard {
                    self.visit(
                        wc,
                        bytes,
                        offset,
                        spec_endian,
                        endian_override,
                        context,
                        best,
                        try_match,
                    );
                }
            }
        }
    }
}

pub(crate) fn read_token_word(bytes: &[u8], endian: Endian) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    match endian {
        Endian::Little => {
            buf[..bytes.len()].copy_from_slice(bytes);
            Some(u64::from_le_bytes(buf))
        }
        Endian::Big => {
            buf[8 - bytes.len()..].copy_from_slice(bytes);
            Some(u64::from_be_bytes(buf))
        }
    }
}

pub(crate) fn extract_field(word: u64, field: &FieldDef) -> i64 {
    let len = field.bit_len();
    let raw = if len >= 64 {
        word
    } else {
        (word >> field.bit_start) & ((1u64 << len) - 1)
    };
    if field.signed && len > 0 && len < 64 {
        let shift = 64 - len;
        ((raw << shift) as i64) >> shift
    } else {
        raw as i64
    }
}

pub(crate) fn extract_field_u128(word: u128, field: &FieldDef) -> i64 {
    let len = field.bit_len();
    let raw = if len >= 128 {
        word
    } else if len >= 64 {
        (word >> field.bit_start) & ((1u128 << len) - 1)
    } else {
        (word >> field.bit_start) & u128::from((1u64 << len) - 1)
    } as u64;
    if field.signed && len > 0 && len < 64 {
        let shift = 64 - len;
        ((raw << shift) as i64) >> shift
    } else {
        raw as i64
    }
}

fn extract_ctor_constraint(pat: &PatternExpr, spec: &SleighSpec) -> CtorConstraint {
    match pat {
        PatternExpr::Any | PatternExpr::SubtableRef { .. } | PatternExpr::EllipsisLeft(_) => {
            CtorConstraint::unconstrained()
        }
        PatternExpr::EllipsisRight(inner) => extract_ctor_constraint(inner, spec),
        PatternExpr::BitConstraint {
            token,
            field,
            op,
            value,
        } => {
            let mut c = CtorConstraint::unconstrained();
            if *op != CmpOp::Eq {
                return c;
            }
            let Some(tok) = spec.tokens.get(token) else {
                return c;
            };
            let Some(f) = tok.fields.iter().find(|f| &f.name == field) else {
                return c;
            };
            let bytes = (tok.bit_size / 8) as u8;
            if bytes == 0 || bytes > 8 || f.bit_end >= 64 {
                return c;
            }
            let len = f.bit_len();
            let field_mask = if len >= 64 {
                u64::MAX
            } else {
                (1u64 << len) - 1
            };
            c.tok_bytes = bytes;
            c.tok_endian = tok.endian;
            c.tok_mask = field_mask << f.bit_start;
            c.tok_val = ((*value as u64) & field_mask) << f.bit_start;
            c
        }
        PatternExpr::ContextConstraint { field, op, value } => {
            let mut c = CtorConstraint::unconstrained();
            if *op != CmpOp::Eq {
                return c;
            }
            let Some(f) = spec.context_fields.get(field) else {
                return c;
            };
            let len = f.bit_len();
            if f.bit_end >= 128 || len == 0 {
                return c;
            }
            let field_mask = if len >= 128 {
                u128::MAX
            } else {
                (1u128 << len) - 1
            };
            c.ctx_mask = field_mask << f.bit_start;
            c.ctx_val = ((*value as u128) & field_mask) << f.bit_start;
            c
        }
        PatternExpr::ByteMask {
            offset,
            mask,
            value,
        } => {
            let mut c = CtorConstraint::unconstrained();
            for (i, (&m, &v)) in mask.iter().zip(value.iter()).enumerate() {
                let b = usize::from(*offset) + i;
                if b < 8 {
                    let shift = b * 8;
                    c.raw_mask |= u64::from(m) << shift;
                    c.raw_val |= u64::from(v & m) << shift;
                }
            }
            c
        }
        PatternExpr::ContextMask { mask, value } => {
            let mut c = CtorConstraint::unconstrained();
            c.ctx_mask = *mask;
            c.ctx_val = *value & *mask;
            c
        }
        PatternExpr::SlaMatch { pat, .. } => extract_ctor_constraint(pat, spec),
        PatternExpr::And(lhs, rhs) => {
            let a = extract_ctor_constraint(lhs, spec);
            let b = extract_ctor_constraint(rhs, spec);
            merge_and(a, b)
        }
        PatternExpr::Concat(lhs, _rhs) => {
            // Token 0 is solely governed by the leading pattern factor before `;`
            extract_ctor_constraint(lhs, spec)
        }
        PatternExpr::Or(lhs, rhs) => {
            let a = extract_ctor_constraint(lhs, spec);
            let b = extract_ctor_constraint(rhs, spec);
            let common_ctx_mask = a.ctx_mask & b.ctx_mask & !(a.ctx_val ^ b.ctx_val);
            let (tok_bytes, tok_endian, tok_mask, tok_val) =
                if a.tok_bytes > 0 && a.tok_bytes == b.tok_bytes && a.tok_endian == b.tok_endian {
                    let cm = a.tok_mask & b.tok_mask & !(a.tok_val ^ b.tok_val);
                    (a.tok_bytes, a.tok_endian, cm, a.tok_val & cm)
                } else {
                    (0, None, 0, 0)
                };
            let common_raw_mask = a.raw_mask & b.raw_mask & !(a.raw_val ^ b.raw_val);
            CtorConstraint {
                ctx_mask: common_ctx_mask,
                ctx_val: a.ctx_val & common_ctx_mask,
                tok_bytes,
                tok_endian,
                tok_mask,
                tok_val,
                raw_mask: common_raw_mask,
                raw_val: a.raw_val & common_raw_mask,
            }
        }
    }
}

fn merge_and(a: CtorConstraint, b: CtorConstraint) -> CtorConstraint {
    let ctx_mask = a.ctx_mask | b.ctx_mask;
    let ctx_val = (a.ctx_val & a.ctx_mask) | (b.ctx_val & b.ctx_mask);
    let (tok_bytes, tok_endian, tok_mask, tok_val) = match (a.tok_bytes, b.tok_bytes) {
        (0, 0) => (0, None, 0, 0),
        (_, 0) => (a.tok_bytes, a.tok_endian, a.tok_mask, a.tok_val),
        (0, _) => (b.tok_bytes, b.tok_endian, b.tok_mask, b.tok_val),
        (ba, bb) if ba == bb && a.tok_endian == b.tok_endian => (
            ba,
            a.tok_endian,
            a.tok_mask | b.tok_mask,
            a.tok_val | b.tok_val,
        ),
        _ => (a.tok_bytes, a.tok_endian, a.tok_mask, a.tok_val),
    };
    let raw_mask = a.raw_mask | b.raw_mask;
    let raw_val = (a.raw_val & a.raw_mask) | (b.raw_val & b.raw_mask);
    CtorConstraint {
        ctx_mask,
        ctx_val,
        tok_bytes,
        tok_endian,
        tok_mask,
        tok_val,
        raw_mask,
        raw_val,
    }
}

const LEAF_THRESHOLD: usize = 8;
const MAX_TREE_DEPTH: usize = 12;

fn build_node(
    all: &[CtorConstraint],
    candidates: Vec<usize>,
    depth: usize,
    nodes: &mut Vec<DecisionNode>,
    max_depth: &mut usize,
) -> usize {
    *max_depth = (*max_depth).max(depth);
    if candidates.len() <= LEAF_THRESHOLD || depth >= MAX_TREE_DEPTH {
        let idx = nodes.len();
        nodes.push(DecisionNode::Leaf { ctors: candidates });
        return idx;
    }

    let Some(split) = choose_split(all, &candidates) else {
        let idx = nodes.len();
        nodes.push(DecisionNode::Leaf { ctors: candidates });
        return idx;
    };

    let width = match split {
        SplitKey::Context { width, .. }
        | SplitKey::Token0 { width, .. }
        | SplitKey::RawByte { width, .. } => width,
    };
    let n_buckets = 1usize << width;
    let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); n_buckets];
    let mut wildcards = Vec::new();

    match split {
        SplitKey::Context { start_bit, width } => {
            let slice_mask = ((1u128 << width) - 1) << start_bit;
            for &ci in &candidates {
                let c = &all[ci];
                if (c.ctx_mask & slice_mask) == slice_mask {
                    let b = ((c.ctx_val & slice_mask) >> start_bit) as usize;
                    buckets[b].push(ci);
                } else {
                    wildcards.push(ci);
                }
            }
        }
        SplitKey::Token0 {
            tok_bytes,
            tok_endian,
            start_bit,
            width,
        } => {
            let slice_mask = ((1u64 << width) - 1) << start_bit;
            for &ci in &candidates {
                let c = &all[ci];
                if c.tok_bytes == tok_bytes
                    && c.tok_endian == tok_endian
                    && (c.tok_mask & slice_mask) == slice_mask
                {
                    let b = ((c.tok_val & slice_mask) >> start_bit) as usize;
                    buckets[b].push(ci);
                } else {
                    wildcards.push(ci);
                }
            }
        }
        SplitKey::RawByte {
            start_bit, width, ..
        } => {
            let slice_mask = ((1u64 << width) - 1) << start_bit;
            for &ci in &candidates {
                let c = &all[ci];
                if (c.raw_mask & slice_mask) == slice_mask {
                    let b = ((c.raw_val & slice_mask) >> start_bit) as usize;
                    buckets[b].push(ci);
                } else {
                    wildcards.push(ci);
                }
            }
        }
    }

    // Inline tiny wildcards into every bucket so lookups stay single-path leaf walks.
    let wildcard_node = if wildcards.is_empty() {
        None
    } else if wildcards.len() <= LEAF_THRESHOLD {
        for bucket in &mut buckets {
            bucket.extend_from_slice(&wildcards);
            bucket.sort_unstable();
            bucket.dedup();
        }
        None
    } else {
        Some(build_node(all, wildcards, depth + 1, nodes, max_depth))
    };

    let mut children = Vec::with_capacity(n_buckets);
    for bucket in buckets {
        let child_idx = build_node(all, bucket, depth + 1, nodes, max_depth);
        children.push(child_idx);
    }

    let idx = nodes.len();
    nodes.push(DecisionNode::Branch {
        key: split,
        children,
        wildcard: wildcard_node,
    });
    idx
}

fn choose_split(all: &[CtorConstraint], candidates: &[usize]) -> Option<SplitKey> {
    let mut best_score = 0u64;
    let mut best_key = None;

    // 1. Evaluate context bit slices (widths 1..=4, 128-bit context)
    let mut common_ctx = 0u128;
    for &ci in candidates {
        common_ctx |= all[ci].ctx_mask;
    }
    if common_ctx != 0 {
        for width in [1u8, 2, 3, 4] {
            let slice_raw = (1u128 << width) - 1;
            for start_bit in 0..=(128 - width) {
                let mask = slice_raw << start_bit;
                if (common_ctx & mask) != mask {
                    continue;
                }
                let mut constrained = 0usize;
                let mut max_bucket = 0usize;
                let mut seen_buckets = [0usize; 16];
                for &ci in candidates {
                    let c = &all[ci];
                    if (c.ctx_mask & mask) == mask {
                        constrained += 1;
                        let b = ((c.ctx_val & mask) >> start_bit) as usize;
                        seen_buckets[b] += 1;
                        max_bucket = max_bucket.max(seen_buckets[b]);
                    }
                }
                let distinct = seen_buckets[..(1usize << width)]
                    .iter()
                    .filter(|&&n| n > 0)
                    .count();
                if distinct >= 2 && constrained > 0 {
                    let score = (constrained as u64) * (distinct as u64) * 1024
                        / (max_bucket.max(1) as u64);
                    if score > best_score {
                        best_score = score;
                        best_key = Some(SplitKey::Context { start_bit, width });
                    }
                }
            }
        }
    }

    // 2. Determine dominant token-0 shape
    let dominant_tok = candidates
        .iter()
        .filter_map(|&ci| {
            let c = &all[ci];
            (c.tok_bytes > 0).then_some((c.tok_bytes, c.tok_endian))
        })
        .next();

    if let Some((tok_bytes, tok_endian)) = dominant_tok {
        let mut union_tok = 0u64;
        for &ci in candidates {
            let c = &all[ci];
            if c.tok_bytes == tok_bytes && c.tok_endian == tok_endian {
                union_tok |= c.tok_mask;
            }
        }
        let max_bits = usize::from(tok_bytes) * 8;
        for width in [4u8, 3, 2, 1, 5, 6] {
            if usize::from(width) > max_bits {
                continue;
            }
            let slice_raw = (1u64 << width) - 1;
            for start_bit in 0..=(max_bits - usize::from(width)) as u8 {
                let mask = slice_raw << start_bit;
                if (union_tok & mask) != mask {
                    continue;
                }
                let mut constrained = 0usize;
                let mut seen_buckets = [0usize; 64];
                let mut max_bucket = 0usize;
                for &ci in candidates {
                    let c = &all[ci];
                    if c.tok_bytes == tok_bytes
                        && c.tok_endian == tok_endian
                        && (c.tok_mask & mask) == mask
                    {
                        constrained += 1;
                        let b = ((c.tok_val & mask) >> start_bit) as usize;
                        seen_buckets[b] += 1;
                        max_bucket = max_bucket.max(seen_buckets[b]);
                    }
                }
                let distinct = seen_buckets[..(1usize << width)]
                    .iter()
                    .filter(|&&n| n > 0)
                    .count();
                if distinct >= 2 && constrained * 2 >= max_bucket.max(1) {
                    let wildcards = candidates.len() - constrained;
                    let penalty = (wildcards as u64) * 8 + (1u64 << width);
                    let reward = (constrained as u64) * (distinct as u64) * 1024
                        / ((max_bucket.max(1) as u64) + penalty / 32);
                    if reward > best_score {
                        best_score = reward;
                        best_key = Some(SplitKey::Token0 {
                            tok_bytes,
                            tok_endian,
                            start_bit,
                            width,
                        });
                    }
                }
            }
        }
    }

    // 3. Evaluate raw-byte prefix slices for SLEIGH ByteMask tables
    let mut union_raw = 0u64;
    for &ci in candidates {
        union_raw |= all[ci].raw_mask;
    }
    if union_raw != 0 {
        for width in [4u8, 3, 2, 1, 5, 6] {
            let slice_raw = (1u64 << width) - 1;
            for start_bit in 0..=(64 - width) {
                let mask = slice_raw << start_bit;
                if (union_raw & mask) != mask {
                    continue;
                }
                let mut constrained = 0usize;
                let mut seen_buckets = [0usize; 64];
                let mut max_bucket = 0usize;
                for &ci in candidates {
                    let c = &all[ci];
                    if (c.raw_mask & mask) == mask {
                        constrained += 1;
                        let b = ((c.raw_val & mask) >> start_bit) as usize;
                        seen_buckets[b] += 1;
                        max_bucket = max_bucket.max(seen_buckets[b]);
                    }
                }
                let distinct = seen_buckets[..(1usize << width)]
                    .iter()
                    .filter(|&&n| n > 0)
                    .count();
                if distinct >= 2 && constrained * 2 >= max_bucket.max(1) {
                    let wildcards = candidates.len() - constrained;
                    let penalty = (wildcards as u64) * 8 + (1u64 << width);
                    let reward = (constrained as u64) * (distinct as u64) * 1024
                        / ((max_bucket.max(1) as u64) + penalty / 32);
                    if reward > best_score {
                        best_score = reward;
                        best_key = Some(SplitKey::RawByte {
                            min_bytes: ((start_bit + width).div_ceil(8)).max(1),
                            start_bit,
                            width,
                        });
                    }
                }
            }
        }
    }

    best_key
}
