#![forbid(unsafe_code)]

use super::{
    Comparison, ExprId, ExpressionKind, ForAssignOp, ForClause, HirExpression, Instruction, Jump,
    Predicate, PredicateTree, Region, StatementKind, WindowsCppContinuation,
};
use std::fmt::Write;
use zeus_ir::{Op, Space};
use zeus_types::{TypeFact, TypeKind};

pub(crate) fn c_int_type(signed: bool, bits: u16) -> &'static str {
    match (signed, bits) {
        (true, 8) => "int8_t",
        (false, 8) => "uint8_t",
        (true, 16) => "int16_t",
        (false, 16) => "uint16_t",
        (true, 32) => "int32_t",
        (false, 32) => "uint32_t",
        (true, 128) => "__int128",
        (false, 128) => "unsigned __int128",
        (true, _) => "int64_t",
        (false, _) => "uint64_t",
    }
}

fn type_bits(ty: &TypeFact) -> u16 {
    match ty {
        TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => *b,
        TypeFact::Concrete(TypeKind::Bool) => 8,
        TypeFact::Concrete(TypeKind::Int { bits, .. } | TypeKind::Float { bits }) => *bits,
        TypeFact::Concrete(TypeKind::Pointer(_)) => 64,
        _ => 64,
    }
}

fn format_float_const(value: u64, bits: u16) -> String {
    match bits {
        32 => {
            let b = value as u32;
            let n = f32::from_bits(b);
            if n.is_finite() {
                format!("{n:?}f")
            } else {
                format!("float_from_bits(0x{b:08X})")
            }
        }
        64 => {
            let n = f64::from_bits(value);
            if n.is_finite() {
                format!("{n:?}")
            } else {
                format!("double_from_bits(0x{value:016X})")
            }
        }
        _ => format!("0x{value:X}"),
    }
}

pub fn format_const_u64(value: u64, ty: &TypeFact) -> String {
    match ty {
        TypeFact::Concrete(TypeKind::Float { bits }) => return format_float_const(value, *bits),
        TypeFact::Concrete(TypeKind::Int { bits, signed: true }) => {
            let signed_val = match bits {
                8 => i64::from(value as i8),
                16 => i64::from(value as i16),
                32 => i64::from(value as i32),
                64 => value as i64,
                _ => {
                    let b = u32::from(*bits).clamp(1, 64);
                    let shift = 64 - b;
                    ((value << shift) as i64) >> shift
                }
            };
            if signed_val < 0 {
                return signed_val.to_string();
            }
        }
        _ => {}
    }
    if value <= 9 {
        value.to_string()
    } else {
        format!("0x{value:X}")
    }
}

pub(crate) fn format_c_string_literal(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

pub(crate) fn format_c_wide_string_literal(text: &str) -> String {
    let mut out = String::from("L");
    out.push_str(&format_c_string_literal(text));
    out
}

pub(crate) fn binop_sym(op: Op) -> &'static str {
    match op {
        Op::Add | Op::FAdd => "+",
        Op::Sub | Op::FSub => "-",
        Op::Mul | Op::FMul => "*",
        Op::UDiv | Op::SDiv | Op::FDiv => "/",
        Op::URem | Op::SRem => "%",
        Op::And => "&",
        Op::Or => "|",
        Op::Xor => "^",
        Op::Shl => "<<",
        Op::LShr | Op::AShr => ">>",
        Op::Eq => "==",
        Op::Ne => "!=",
        Op::ULt | Op::SLt => "<",
        Op::ULe | Op::SLe => "<=",
        _ => "?",
    }
}

pub(crate) fn flip_cmp_sym(op: &str) -> &'static str {
    match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        "==" => "==",
        "!=" => "!=",
        _ => "!=",
    }
}

pub(crate) fn invert_cmp_sym(sym: &str) -> &'static str {
    match sym {
        "==" => "!=",
        "!=" => "==",
        "<" => ">=",
        "<=" => ">",
        ">=" => "<",
        ">" => "<=",
        _ => "!=",
    }
}

pub(crate) fn strip_outer_parens(s: &str) -> &str {
    if s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        let mut depth = 0usize;
        for (i, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < s.len() {
                        return s;
                    }
                }
                _ => {}
            }
        }
        return &s[1..s.len() - 1];
    }
    s
}

fn is_numeric_lit(s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix('-').unwrap_or(t);
    !t.is_empty()
        && (t.starts_with("0x") || t.starts_with("0X") || t.chars().all(|c| c.is_ascii_digit()))
}

fn format_cmp_const(s: &str, signed: bool, width: u16) -> std::borrow::Cow<'_, str> {
    if !signed {
        return std::borrow::Cow::Borrowed(s);
    }
    let t = s.trim();
    let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) else {
        return std::borrow::Cow::Borrowed(s);
    };
    let Ok(val) = u64::from_str_radix(hex, 16) else {
        return std::borrow::Cow::Borrowed(s);
    };
    match width {
        1 if val <= 0xFF || (val >> 8) == 0x00FF_FFFF_FFFF_FFFF => {
            let v = val as i8;
            if v < 0 {
                return std::borrow::Cow::Owned(v.to_string());
            }
        }
        2 if val <= 0xFFFF || (val >> 16) == 0xFFFF_FFFF_FFFF => {
            let v = val as i16;
            if v < 0 {
                return std::borrow::Cow::Owned(v.to_string());
            }
        }
        4 if val <= 0xFFFF_FFFF || (val >> 32) == 0xFFFF_FFFF => {
            let v = val as i32;
            if v == i32::MIN {
                return std::borrow::Cow::Borrowed("(-2147483647 - 1)");
            }
            if v < 0 {
                return std::borrow::Cow::Owned(v.to_string());
            }
        }
        8 => {
            let v = val as i64;
            if v == i64::MIN {
                return std::borrow::Cow::Borrowed("(-9223372036854775807LL - 1)");
            }
            if v == -1 {
                return std::borrow::Cow::Borrowed("-1");
            }
            if v < 0 {
                return std::borrow::Cow::Owned(if v < i64::from(i32::MIN) {
                    format!("{v}LL")
                } else {
                    v.to_string()
                });
            }
        }
        _ => {
            if matches!(t, "0xFFFFFFFFFFFFFFFF" | "0xFFFFFFFF") {
                return std::borrow::Cow::Borrowed("-1");
            }
        }
    }
    std::borrow::Cow::Borrowed(s)
}

fn wrap_cmp_prec(s: &str) -> std::borrow::Cow<'_, str> {
    let t = s.trim();
    if !is_numeric_lit(t)
        && !(t.starts_with('(') && t.ends_with(')'))
        && (has_unwrapped_low_prec_op(t) || has_unwrapped_eq_ne(t))
    {
        std::borrow::Cow::Owned(format!("({t})"))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

pub(crate) fn normalize_cmp_typed(
    lhs: &str,
    op: &str,
    rhs: &str,
    signed: bool,
    width: u16,
    lhs_unsigned: bool,
    rhs_unsigned: bool,
) -> String {
    let lhs_w = wrap_cmp_prec(lhs);
    let rhs_w = wrap_cmp_prec(rhs);
    let (l, op_out, r, l_un, r_un) = if is_numeric_lit(&lhs_w) && !is_numeric_lit(&rhs_w) {
        (
            rhs_w.as_ref(),
            flip_cmp_sym(op),
            lhs_w.as_ref(),
            rhs_unsigned,
            lhs_unsigned,
        )
    } else {
        (
            lhs_w.as_ref(),
            op,
            rhs_w.as_ref(),
            lhs_unsigned,
            rhs_unsigned,
        )
    };
    let r_fmt = format_cmp_const(r, signed, width);
    if signed
        && width == 4
        && matches!(op_out, "==" | "!=")
        && r_fmt.trim().starts_with('-')
        && !is_numeric_lit(l)
        && !l.starts_with("(int")
        && !l.starts_with("(uint")
        && l.ends_with(')')
        && let Some(lp) = l.find('(')
        && lp > 0
        && is_simple_atom(&l[..lp])
        && l[..lp].starts_with("sub_")
    {
        return format!("(int32_t)({}) {op_out} {r_fmt}", strip_outer_parens(l));
    }
    if signed && matches!(op_out, "<" | "<=" | ">" | ">=") && (l_un || r_un) {
        let bits = match width {
            1 => 8,
            2 => 16,
            4 => 32,
            16 => 128,
            _ => 64,
        };
        let s_ty = c_int_type(true, bits);
        let l_out =
            if l_un && !is_numeric_lit(l) && !l.starts_with("(int") && !l.starts_with("(__int128)")
            {
                format!("({s_ty}){}", wrap_cast_atom(l))
            } else {
                l.to_owned()
            };
        let r_trimmed = r_fmt.trim();
        let r_out = if r_un
            && !is_numeric_lit(r_trimmed)
            && !r_fmt.starts_with("(int")
            && !r_fmt.starts_with("(__int128)")
        {
            format!("({s_ty}){}", wrap_cast_atom(r_trimmed))
        } else {
            r_fmt.into_owned()
        };
        return format!("{l_out} {op_out} {r_out}");
    }
    if !signed
        && matches!(op_out, "<" | "<=" | ">" | ">=")
        && !is_numeric_lit(l)
        && !l.starts_with("(uint")
    {
        let bits = match width {
            1 => 8,
            2 => 16,
            4 => 32,
            16 => 128,
            _ => 64,
        };
        let u_ty = c_int_type(false, bits);
        let l_out = if l_un {
            l.to_owned()
        } else {
            format!("({u_ty})({l})")
        };
        let r_cast = if r_un
            || is_numeric_lit(r_fmt.trim())
            || r_fmt.starts_with("(uint")
            || r_fmt.starts_with("(unsigned __int128)")
        {
            r_fmt.into_owned()
        } else {
            format!("({u_ty})({r_fmt})")
        };
        return format!("{l_out} {op_out} {r_cast}");
    }
    format!("{l} {op_out} {r_fmt}")
}

fn has_unwrapped_eq_ne(text: &str) -> bool {
    let mut depth = 0usize;
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'=' | b'!' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_simple_atom(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn wrap_cast_atom(s: &str) -> String {
    let inner = strip_outer_parens(s).trim();
    if is_simple_atom(inner)
        || (inner.starts_with('"') && inner.ends_with('"'))
        || (inner.starts_with('*') && is_simple_atom(&inner[1..]))
    {
        inner.to_owned()
    } else {
        format!("({inner})")
    }
}

fn expr_matches_c_arith_type(
    expr: Option<&HirExpression>,
    text: &str,
    signed: bool,
    bits: u16,
) -> bool {
    let trimmed = strip_outer_parens(text).trim();
    if !signed
        && trimmed
            .strip_prefix("(uint")
            .and_then(|s| {
                s.strip_suffix("_t)")
                    .or_else(|| s.split_once("_t)").map(|(w, _)| w))
            })
            .and_then(|w| w.parse::<u16>().ok())
            == Some(bits)
    {
        return true;
    }
    if signed
        && trimmed
            .strip_prefix("(int")
            .and_then(|s| s.split_once("_t)").map(|(w, _)| w))
            .and_then(|w| w.parse::<u16>().ok())
            == Some(bits)
    {
        return true;
    }
    let Some(e) = expr else {
        return false;
    };
    match &e.kind {
        ExpressionKind::Constant { value } => {
            if signed {
                (*value as i64) >= i64::from(i32::MIN) && (*value as i64) <= i64::from(i32::MAX)
            } else {
                bits >= 32 && (*value <= u64::from(u32::MAX) || trimmed.ends_with("ULL"))
            }
        }
        _ => matches!(
            e.ty,
            TypeFact::Concrete(TypeKind::Int {
                bits: b,
                signed: s,
            }) if s == signed && b == bits && b >= 32
        ),
    }
}

fn is_whole_uptr_cast_operand(after: &str) -> bool {
    let t = after.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with('(') {
        let mut depth = 0usize;
        for (i, ch) in t.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i + 1 == t.len();
                    }
                }
                _ => {}
            }
        }
        return false;
    }
    t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn format_load_expr(ptr: &str, bits: u16) -> String {
    let mut inner = strip_outer_parens(ptr).trim();
    if let Some(after) = inner.strip_prefix("(uintptr_t)")
        && is_whole_uptr_cast_operand(after)
    {
        let after_inner = strip_outer_parens(after.trim()).trim();
        if after_inner.starts_with('&')
            || after_inner.starts_with('(')
                && after_inner
                    .split_once(')')
                    .is_some_and(|(cast, _)| cast.contains('*'))
        {
            inner = after_inner;
        }
    }
    let ty = match bits {
        8 => "uint8_t",
        16 => "uint16_t",
        32 => "uint32_t",
        128 => "unsigned __int128",
        _ => "uint64_t",
    };
    if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        format!("*({ty} *){inner}")
    } else {
        format!("*({ty} *)({inner})")
    }
}

pub fn render_expr(expressions: &[HirExpression], id: ExprId) -> String {
    let mut budget = 4096usize;
    strip_outer_parens(&render_expr_inner(expressions, id, 0, &mut budget)).to_owned()
}

fn render_atom(
    expressions: &[HirExpression],
    id: ExprId,
    depth: usize,
    budget: &mut usize,
) -> String {
    let s = render_expr_inner(expressions, id, depth + 1, budget);
    let inner = strip_outer_parens(&s);
    if is_simple_atom(inner) {
        inner.to_owned()
    } else {
        format!("({inner})")
    }
}

fn render_expr_inner(
    expressions: &[HirExpression],
    id: ExprId,
    depth: usize,
    budget: &mut usize,
) -> String {
    if depth >= 64 || *budget == 0 {
        return "/* expr_depth */".into();
    }
    *budget -= 1;
    let Some(expr) = expressions.get(id) else {
        return format!("expr_{id}");
    };
    if let Some(override_str) = &expr.format_override {
        return override_str.clone();
    }
    match &expr.kind {
        ExpressionKind::Constant { value } => format_const_u64(*value, &expr.ty),
        ExpressionKind::Variable { name, space, .. } => {
            if *space == Space::Stack && !name.starts_with('&') {
                format!("&{name}")
            } else {
                name.clone()
            }
        }
        ExpressionKind::Symbol { name, .. } => crate::identifier(name),
        ExpressionKind::StringLiteral { value } => format_c_string_literal(value),
        ExpressionKind::Cast {
            target_type,
            operand,
        } => {
            let inner =
                strip_outer_parens(&render_expr_inner(expressions, *operand, depth + 1, budget))
                    .to_owned();
            let op_expr = expressions.get(*operand);
            if matches!(op_expr.map(|e| &e.kind), Some(ExpressionKind::Constant { value }) if *value == 0)
                && target_type.trim() == "uintptr_t"
            {
                "0".into()
            } else {
                format!("({target_type}){}", wrap_cast_atom(&inner))
            }
        }
        ExpressionKind::FieldAccess { base, field, deref } => {
            let base_s = render_atom(expressions, *base, depth, budget);
            let sep = if *deref { "->" } else { "." };
            format!("{base_s}{sep}{field}")
        }
        ExpressionKind::ArrayIndex { base, index } => {
            let base_s = render_atom(expressions, *base, depth, budget);
            let idx_s =
                strip_outer_parens(&render_expr_inner(expressions, *index, depth + 1, budget))
                    .to_owned();
            format!("{base_s}[{idx_s}]")
        }
        ExpressionKind::AddrOf { operand } => {
            format!("&{}", render_atom(expressions, *operand, depth, budget))
        }
        ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            let c = strip_outer_parens(&render_expr_inner(expressions, *cond, depth + 1, budget))
                .to_owned();
            let t = strip_outer_parens(&render_expr_inner(
                expressions,
                *then_val,
                depth + 1,
                budget,
            ))
            .to_owned();
            let e = strip_outer_parens(&render_expr_inner(
                expressions,
                *else_val,
                depth + 1,
                budget,
            ))
            .to_owned();
            format!("({c}) ? ({t}) : ({e})")
        }
        ExpressionKind::Call { target, args } => {
            let rendered: Vec<String> = args
                .iter()
                .map(|&a| {
                    strip_outer_parens(&render_expr_inner(expressions, a, depth + 1, budget))
                        .to_owned()
                })
                .collect();
            let clean_target = if target.contains("@plt") || target.starts_with('"') {
                std::borrow::Cow::Owned(crate::identifier(target.trim_matches('"')))
            } else if target.contains("->") || target.contains('.') {
                std::borrow::Cow::Borrowed(target.as_str())
            } else {
                std::borrow::Cow::Owned(crate::identifier(target))
            };
            format!("{clean_target}({})", rendered.join(", "))
        }
        ExpressionKind::LogicalNot { operand } => {
            let inner =
                strip_outer_parens(&render_expr_inner(expressions, *operand, depth + 1, budget))
                    .to_owned();
            format!("!({inner})")
        }
        ExpressionKind::LogicalAnd { left, right } => {
            let l = strip_outer_parens(&render_expr_inner(expressions, *left, depth + 1, budget))
                .to_owned();
            let r = strip_outer_parens(&render_expr_inner(expressions, *right, depth + 1, budget))
                .to_owned();
            format!("({l}) && ({r})")
        }
        ExpressionKind::LogicalOr { left, right } => {
            let l = strip_outer_parens(&render_expr_inner(expressions, *left, depth + 1, budget))
                .to_owned();
            let r = strip_outer_parens(&render_expr_inner(expressions, *right, depth + 1, budget))
                .to_owned();
            format!("({l}) || ({r})")
        }
        ExpressionKind::WindowsAbnormalTermination => "abnormal_termination()".into(),
        ExpressionKind::Unknown => "/* unknown */".into(),
        ExpressionKind::Operation { op, operands, note } => {
            let mut arg = |i: usize| -> String {
                operands.get(i).map_or_else(
                    || "_".into(),
                    |&id| render_expr_inner(expressions, id, depth + 1, budget),
                )
            };
            match op {
                Op::Copy => arg(0),
                Op::ZExt => {
                    let out_bits = type_bits(&expr.ty);
                    let op_expr = operands.first().and_then(|&id| expressions.get(id));
                    let in_bits = op_expr.map_or(32, |e| type_bits(&e.ty));
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    let in_ty = c_int_type(false, in_bits);
                    let out_ty = c_int_type(false, out_bits);
                    if let Some(op_e) = op_expr
                        && let ExpressionKind::Constant { value } = op_e.kind
                    {
                        let mask = if in_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << in_bits) - 1
                        };
                        return format_const_u64(value & mask, &expr.ty);
                    }
                    let is_var = matches!(
                        op_expr.map(|e| &e.kind),
                        Some(ExpressionKind::Variable { .. })
                    );
                    let starts_u_le = (in_bits >= 8
                        && (inner.starts_with("(uint8_t)") || inner.starts_with("*(uint8_t *)")))
                        || (in_bits >= 16
                            && (inner.starts_with("(uint16_t)")
                                || inner.starts_with("*(uint16_t *)")))
                        || (in_bits >= 32
                            && (inner.starts_with("(uint32_t)")
                                || inner.starts_with("*(uint32_t *)")));
                    let already_u_in = starts_u_le
                        || inner.starts_with(&format!("({in_ty})"))
                        || inner.starts_with(&format!("*({in_ty} *)"))
                        || (!is_var
                            && matches!(
                                op_expr.map(|e| &e.ty),
                                Some(TypeFact::Concrete(TypeKind::Int { bits, signed: false }))
                                    if *bits == in_bits
                            ));
                    let already_u_out = inner.starts_with(&format!("({out_ty})"))
                        || (!is_var
                            && matches!(
                                op_expr.map(|e| &e.ty),
                                Some(TypeFact::Concrete(TypeKind::Int { bits, signed: false }))
                                    if *bits == out_bits
                            ));
                    if already_u_out || (in_bits < out_bits && starts_u_le) {
                        inner
                    } else if in_bits < out_bits {
                        if already_u_in
                            && !is_var
                            && (matches!(
                                op_expr.map(|e| &e.kind),
                                Some(ExpressionKind::Cast { .. })
                            ) || inner.starts_with('*'))
                        {
                            inner
                        } else {
                            format!("({in_ty}){}", wrap_cast_atom(&inner))
                        }
                    } else {
                        format!("({out_ty}){}", wrap_cast_atom(&inner))
                    }
                }
                Op::SExt => {
                    let out_bits = type_bits(&expr.ty);
                    let out_ty = c_int_type(true, out_bits);
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    format!("({out_ty}){}", wrap_cast_atom(&inner))
                }
                Op::Trunc => {
                    let out_bits = type_bits(&expr.ty);
                    let op_expr = operands.first().and_then(|&id| expressions.get(id));
                    if let Some(op_e) = op_expr
                        && let ExpressionKind::Constant { value } = op_e.kind
                    {
                        let mask = if out_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << out_bits) - 1
                        };
                        return format_const_u64(value & mask, &expr.ty);
                    }
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    let out_ty = c_int_type(false, out_bits);
                    if inner.starts_with(&format!("({out_ty})"))
                        || matches!(
                            op_expr.map(|e| &e.ty),
                            Some(TypeFact::Concrete(TypeKind::Int { bits, .. })) if *bits == out_bits
                        )
                    {
                        inner
                    } else if matches!(
                        op_expr.map(|e| &e.kind),
                        Some(ExpressionKind::Operation { op: Op::Load, .. })
                    ) && let Some(rest) = [
                        "*(uint64_t *)",
                        "*(int64_t *)",
                        "*(uint32_t *)",
                        "*(int32_t *)",
                        "*(uint16_t *)",
                        "*(int16_t *)",
                    ]
                    .into_iter()
                    .find_map(|pfx| inner.strip_prefix(pfx))
                    {
                        format!("*({out_ty} *){rest}")
                    } else {
                        format!("({out_ty}){}", wrap_cast_atom(&inner))
                    }
                }
                Op::IntToFloat => {
                    let out_bits = type_bits(&expr.ty);
                    let ty = if out_bits <= 32 { "float" } else { "double" };
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    let is_ptr = operands
                        .first()
                        .and_then(|&id| expressions.get(id))
                        .is_some_and(|e| matches!(e.ty, TypeFact::Concrete(TypeKind::Pointer(_))));
                    if is_ptr {
                        format!("({ty})(uintptr_t){}", wrap_cast_atom(&inner))
                    } else {
                        format!("({ty}){}", wrap_cast_atom(&inner))
                    }
                }
                Op::FloatToInt => {
                    let out_bits = type_bits(&expr.ty);
                    let ty = c_int_type(note.as_deref() != Some("unsigned"), out_bits);
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    format!("({ty}){}", wrap_cast_atom(&inner))
                }
                Op::Neg => {
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    format!("-{}", wrap_cast_atom(&inner))
                }
                Op::Not => {
                    let inner = strip_outer_parens(&arg(0)).to_owned();
                    format!("~{}", wrap_cast_atom(&inner))
                }
                Op::Load => format_load_expr(&arg(0), type_bits(&expr.ty)),
                Op::Select if operands.len() >= 3 => {
                    format!(
                        "({} ? {} : {})",
                        strip_outer_parens(&arg(0)),
                        arg(1),
                        arg(2)
                    )
                }
                Op::Select if operands.len() == 1 => arg(0),
                Op::UDiv | Op::URem => {
                    let sym = binop_sym(*op);
                    let bits = match type_bits(&expr.ty) {
                        b @ (8 | 16 | 32 | 64 | 128) => b,
                        _ => 64,
                    };
                    let ty_s = c_int_type(false, bits);
                    let l_raw = arg(0);
                    let r_raw = arg(1);
                    let l_e = operands.first().and_then(|&id| expressions.get(id));
                    let r_e = operands.get(1).and_then(|&id| expressions.get(id));
                    let l_ok = expr_matches_c_arith_type(l_e, &l_raw, false, bits);
                    let r_ok = expr_matches_c_arith_type(r_e, &r_raw, false, bits);
                    let l = if l_ok {
                        strip_outer_parens(&l_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&l_raw))
                    };
                    let r = if r_ok {
                        strip_outer_parens(&r_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&r_raw))
                    };
                    format!("({l} {sym} {r})")
                }
                Op::SDiv | Op::SRem => {
                    let sym = binop_sym(*op);
                    let bits = match type_bits(&expr.ty) {
                        b @ (8 | 16 | 32 | 64 | 128) => b,
                        _ => 64,
                    };
                    let ty_s = c_int_type(true, bits);
                    let l_raw = arg(0);
                    let r_raw = arg(1);
                    let l_e = operands.first().and_then(|&id| expressions.get(id));
                    let r_e = operands.get(1).and_then(|&id| expressions.get(id));
                    let l_ok = expr_matches_c_arith_type(l_e, &l_raw, true, bits);
                    let r_ok = expr_matches_c_arith_type(r_e, &r_raw, true, bits);
                    let l = if l_ok {
                        strip_outer_parens(&l_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&l_raw))
                    };
                    let r = if r_ok {
                        strip_outer_parens(&r_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&r_raw))
                    };
                    format!("({l} {sym} {r})")
                }
                Op::LShr => {
                    let bits = match type_bits(&expr.ty) {
                        b @ (8 | 16 | 32 | 64 | 128) => b,
                        _ => 64,
                    };
                    let ty_s = c_int_type(false, bits);
                    let l_raw = arg(0);
                    let l_e = operands.first().and_then(|&id| expressions.get(id));
                    let l = if expr_matches_c_arith_type(l_e, &l_raw, false, bits) {
                        strip_outer_parens(&l_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&l_raw))
                    };
                    let r = arg(1);
                    format!("({l} >> {r})")
                }
                Op::AShr => {
                    let bits = match type_bits(&expr.ty) {
                        b @ (8 | 16 | 32 | 64 | 128) => b,
                        _ => 64,
                    };
                    let ty_s = c_int_type(true, bits);
                    let l_raw = arg(0);
                    let l_e = operands.first().and_then(|&id| expressions.get(id));
                    let l = if expr_matches_c_arith_type(l_e, &l_raw, true, bits) {
                        strip_outer_parens(&l_raw).to_owned()
                    } else {
                        format!("({ty_s}){}", wrap_cast_atom(&l_raw))
                    };
                    let r = arg(1);
                    format!("({l} >> {r})")
                }
                Op::SLt | Op::SLe => {
                    let sym = binop_sym(*op);
                    let bits = operands
                        .iter()
                        .take(2)
                        .filter_map(|&id| expressions.get(id))
                        .map(|e| type_bits(&e.ty))
                        .filter(|&b| b > 0 && b <= 64)
                        .min()
                        .unwrap_or(32);
                    let w = (bits / 8).clamp(1, 8);
                    let is_un = |idx: usize| {
                        operands
                            .get(idx)
                            .and_then(|&id| expressions.get(id))
                            .is_some_and(|e| {
                                matches!(
                                    e.ty,
                                    TypeFact::Concrete(TypeKind::Int { signed: false, .. })
                                )
                            })
                    };
                    let l = arg(0);
                    let r = arg(1);
                    format!(
                        "({})",
                        normalize_cmp_typed(&l, sym, &r, true, w, is_un(0), is_un(1))
                    )
                }
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::FAdd
                | Op::FSub
                | Op::FMul
                | Op::FDiv
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Eq
                | Op::Ne
                | Op::ULt
                | Op::ULe => {
                    let sym = binop_sym(*op);
                    format!("({} {sym} {})", arg(0), arg(1))
                }
                Op::Shl => {
                    let lhs = arg(0);
                    let rhs = arg(1);
                    let lhs_t = lhs.trim();
                    let is_unsuffixed_int_lit = !lhs_t.is_empty()
                        && (lhs_t
                            .strip_prefix("0x")
                            .or_else(|| lhs_t.strip_prefix("0X"))
                            .is_some_and(|h| {
                                !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                            || lhs_t.bytes().all(|b| b.is_ascii_digit()));
                    let rhs_const = {
                        let rt = rhs.trim();
                        if let Some(h) = rt.strip_prefix("0x").or_else(|| rt.strip_prefix("0X")) {
                            u64::from_str_radix(h, 16).ok()
                        } else {
                            rt.parse::<u64>().ok()
                        }
                    };
                    if is_unsuffixed_int_lit
                        && (type_bits(&expr.ty) >= 64 || rhs_const.is_some_and(|c| c >= 31))
                    {
                        format!("({lhs_t}ULL << {rhs})")
                    } else {
                        format!("({lhs} << {rhs})")
                    }
                }
                Op::InsertBits if operands.len() >= 3 => {
                    let val_bytes = operands
                        .get(1)
                        .and_then(|&id| expressions.get(id))
                        .map_or(4, |e| usize::from(type_bits(&e.ty) / 8).clamp(1, 8));
                    let mask = if val_bytes >= 8 {
                        u64::MAX
                    } else {
                        (1u64 << (val_bytes * 8)) - 1
                    };
                    let base = strip_outer_parens(&arg(0)).to_owned();
                    let val = strip_outer_parens(&arg(1)).to_owned();
                    let off = strip_outer_parens(&arg(2)).to_owned();
                    if base == "0" || base == "0x0" || base == "0U" || base == "0ULL" {
                        if off == "0" || off == "0x0" || off == "0U" || off == "0ULL" {
                            format!("((uint64_t){} & 0x{mask:X}ULL)", wrap_cast_atom(&val))
                        } else {
                            format!(
                                "(((uint64_t){} & 0x{mask:X}ULL) << ({off}))",
                                wrap_cast_atom(&val)
                            )
                        }
                    } else if off == "0" || off == "0x0" || off == "0U" || off == "0ULL" {
                        format!(
                            "((((uint64_t){}) & ~0x{mask:X}ULL) | ((uint64_t){} & 0x{mask:X}ULL))",
                            wrap_cast_atom(&base),
                            wrap_cast_atom(&val)
                        )
                    } else {
                        format!(
                            "((((uint64_t){}) & ~(0x{mask:X}ULL << ({off}))) | (((uint64_t){} & 0x{mask:X}ULL) << ({off})))",
                            wrap_cast_atom(&base),
                            wrap_cast_atom(&val)
                        )
                    }
                }
                Op::UAddCarry if operands.len() >= 2 => {
                    let bits = operands
                        .first()
                        .and_then(|&id| expressions.get(id))
                        .map_or(64, |e| type_bits(&e.ty));
                    let ty = c_int_type(false, bits);
                    let a = wrap_cast_atom(&arg(0));
                    let b = wrap_cast_atom(&arg(1));
                    format!("((({ty})({a} + {b})) < ({ty}){a})")
                }
                Op::FCmp if operands.len() >= 2 => {
                    let a = arg(0);
                    let b = arg(1);
                    match note.as_deref().unwrap_or("==") {
                        "unordered" => format!("isunordered({a}, {b})"),
                        "ordered" => format!("!isunordered({a}, {b})"),
                        comparison => format!("({a} {comparison} {b})"),
                    }
                }
                Op::UMulH if operands.len() >= 2 => {
                    let bits = operands
                        .first()
                        .and_then(|&id| expressions.get(id))
                        .map_or(64, |e| type_bits(&e.ty));
                    let a = wrap_cast_atom(&arg(0));
                    let b = wrap_cast_atom(&arg(1));
                    if bits <= 32 {
                        format!(
                            "((uint32_t)(((uint64_t)(uint32_t){a} * (uint64_t)(uint32_t){b}) >> 32))"
                        )
                    } else {
                        format!(
                            "((uint64_t)(((unsigned __int128)(uint64_t){a} * (unsigned __int128)(uint64_t){b}) >> 64))"
                        )
                    }
                }
                Op::SMulH if operands.len() >= 2 => {
                    let bits = operands
                        .first()
                        .and_then(|&id| expressions.get(id))
                        .map_or(64, |e| type_bits(&e.ty));
                    let a = wrap_cast_atom(&arg(0));
                    let b = wrap_cast_atom(&arg(1));
                    if bits <= 32 {
                        format!(
                            "((int32_t)(((int64_t)(int32_t){a} * (int64_t)(int32_t){b}) >> 32))"
                        )
                    } else {
                        format!(
                            "((int64_t)(((__int128)(int64_t){a} * (__int128)(int64_t){b}) >> 64))"
                        )
                    }
                }
                _ => {
                    let args: Vec<String> = (0..operands.len()).map(arg).collect();
                    let name = match op {
                        Op::Arm64Flags(kind) => kind.name().to_owned(),
                        Op::Arm64Condition(kind) => format!("arm64_{}", kind.suffix()),
                        Op::X86Flags(kind) => kind.name().to_owned(),
                        Op::X86Condition(kind) => format!("x86_{}", kind.suffix()),
                        Op::Vector(operation) => operation.name(),
                        _ => format!("intrinsic_{}", args.len()),
                    };
                    format!("{name}({})", args.join(", "))
                }
            }
        }
    }
}

fn has_unwrapped_low_prec_op(text: &str) -> bool {
    let mut depth = 0usize;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'&' | b'|' | b'^' | b'?' if depth == 0 && i > 0 => return true,
            _ => {}
        }
    }
    false
}

fn needs_cmp_parens(expr: Option<&HirExpression>, text: &str) -> bool {
    if has_unwrapped_low_prec_op(text) {
        return true;
    }
    let Some(expr) = expr else {
        return false;
    };
    !text.starts_with('(')
        && matches!(
            &expr.kind,
            ExpressionKind::Ternary { .. }
                | ExpressionKind::LogicalAnd { .. }
                | ExpressionKind::LogicalOr { .. }
                | ExpressionKind::Operation {
                    op: Op::And
                        | Op::Or
                        | Op::Xor
                        | Op::Eq
                        | Op::Ne
                        | Op::ULt
                        | Op::ULe
                        | Op::SLt
                        | Op::SLe
                        | Op::Shl
                        | Op::LShr
                        | Op::AShr,
                    ..
                }
        )
}

pub(crate) fn render_comparison(expressions: &[HirExpression], cmp: &Comparison) -> String {
    let mut l = render_expr(expressions, cmp.left);
    let mut r = render_expr(expressions, cmp.right);
    if needs_cmp_parens(expressions.get(cmp.left), &l) {
        l = format!("({l})");
    }
    if needs_cmp_parens(expressions.get(cmp.right), &r) {
        r = format!("({r})");
    }
    normalize_cmp_typed(
        &l,
        cmp.symbol,
        &r,
        cmp.signed,
        cmp.width,
        cmp.left_unsigned,
        cmp.right_unsigned,
    )
}

pub fn render_predicate(expressions: &[HirExpression], pred: &Predicate) -> String {
    if let Some(tree) = &pred.tree {
        let (sep, items) = match tree {
            PredicateTree::And(items) => (" && ", items),
            PredicateTree::Or(items) => (" || ", items),
        };
        if !items.is_empty() {
            return items
                .iter()
                .map(|p| format!("({})", render_predicate(expressions, p)))
                .collect::<Vec<_>>()
                .join(sep);
        }
    }
    if let Some(cmp) = &pred.comparison {
        return render_comparison(expressions, cmp);
    }
    render_expr(expressions, pred.expression)
}

pub fn render_for_clause(expressions: &[HirExpression], clause: &ForClause) -> String {
    if clause.op == ForAssignOp::Nop {
        return String::new();
    }
    let lhs = render_expr(expressions, clause.target);
    let rhs = render_expr(expressions, clause.value);
    let op = match clause.op {
        ForAssignOp::Assign => "=",
        ForAssignOp::AddAssign => "+=",
        ForAssignOp::SubAssign => "-=",
        ForAssignOp::Nop => unreachable!(),
    };
    format!("{lhs} {op} {rhs}")
}

pub(crate) fn format_c_decl(c_type: &str, name: &str) -> String {
    let trimmed = c_type.trim();
    if trimmed.contains("(*)") {
        return format!("{};", trimmed.replacen("(*)", &format!("(*{name})"), 1));
    }
    if trimmed.ends_with(']')
        && let Some(bracket) = trimmed.find('[')
    {
        let base = trimmed[..bracket].trim();
        let dims = trimmed[bracket..].trim();
        if base.ends_with('*') {
            return format!("{base}{name}{dims};");
        }
        return format!("{base} {name}{dims};");
    }
    if trimmed.ends_with('*') {
        format!("{trimmed}{name};")
    } else {
        format!("{trimmed} {name};")
    }
}

pub fn render_declaration(name: &str, c_type: &str) -> String {
    format_c_decl(c_type, name)
}

pub fn render_instruction(expressions: &[HirExpression], insn: &Instruction) -> String {
    if let Some(override_text) = &insn.format_override {
        return override_text.clone();
    }
    let dst = insn.result.map(|id| render_expr(expressions, id));
    let op_str = |idx: usize| -> String {
        insn.operands
            .get(idx)
            .map_or_else(|| "0".into(), |&id| render_expr(expressions, id))
    };
    match insn.op {
        Op::Return => {
            if insn.operands.is_empty() {
                "return;".into()
            } else {
                format!("return {};", op_str(0))
            }
        }
        Op::Copy => {
            let rhs = op_str(0);
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Phi => {
            let args: Vec<String> = insn
                .operands
                .iter()
                .map(|&id| render_expr(expressions, id))
                .collect();
            match dst {
                Some(d) => format!("{d} = phi({});", args.join(", ")),
                None => format!("phi({});", args.join(", ")),
            }
        }
        Op::Load => {
            let bits = insn
                .result
                .and_then(|id| expressions.get(id))
                .map_or(64, |e| type_bits(&e.ty));
            let rhs = format_load_expr(&op_str(0), bits);
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Store => {
            let bits = insn
                .operands
                .get(1)
                .and_then(|&id| expressions.get(id))
                .map_or(64, |e| type_bits(&e.ty));
            let lhs = format_load_expr(&op_str(0), bits);
            let rhs = op_str(1);
            format!("{lhs} = {rhs};")
        }
        Op::Select => {
            let rhs = if insn.operands.len() >= 3 {
                format!("{} ? {} : {}", op_str(0), op_str(1), op_str(2))
            } else {
                op_str(0)
            };
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Neg => {
            let rhs = format!("-({})", op_str(0));
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Not => {
            let rhs = format!("~({})", op_str(0));
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Add
        | Op::Sub
        | Op::Mul
        | Op::UDiv
        | Op::SDiv
        | Op::URem
        | Op::SRem
        | Op::FAdd
        | Op::FSub
        | Op::FMul
        | Op::FDiv
        | Op::And
        | Op::Or
        | Op::Xor
        | Op::Shl
        | Op::LShr
        | Op::AShr
        | Op::Eq
        | Op::Ne
        | Op::ULt
        | Op::ULe
        | Op::SLt
        | Op::SLe => {
            let rhs = if insn.operands.len() >= 2 {
                format!("{} {} {}", op_str(0), binop_sym(insn.op), op_str(1))
            } else {
                op_str(0)
            };
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
        Op::Call => {
            let args: Vec<String> = insn
                .operands
                .iter()
                .skip(1)
                .map(|&id| render_expr(expressions, id))
                .collect();
            let call = format!("{}({})", op_str(0), args.join(", "));
            match dst {
                Some(d) => format!("{d} = {call};"),
                None => format!("{call};"),
            }
        }
        _ => {
            let args: Vec<String> = insn
                .operands
                .iter()
                .map(|&id| render_expr(expressions, id))
                .collect();
            let rhs = match insn.op {
                Op::FCmp if args.len() >= 2 => match insn.note.as_deref().unwrap_or("==") {
                    "unordered" => format!("isunordered({}, {})", args[0], args[1]),
                    "ordered" => format!("!isunordered({}, {})", args[0], args[1]),
                    cmp => format!("{} {cmp} {}", args[0], args[1]),
                },
                Op::Arm64Flags(kind) => format!("{}({})", kind.name(), args.join(", ")),
                Op::Arm64Condition(kind) => {
                    format!("arm64_{}({})", kind.suffix(), args.join(", "))
                }
                Op::X86Flags(kind) => format!("{}({})", kind.name(), args.join(", ")),
                Op::X86Condition(kind) => format!("x86_{}({})", kind.suffix(), args.join(", ")),
                Op::Vector(operation) => format!("{}({})", operation.name(), args.join(", ")),
                _ => {
                    if args.is_empty() {
                        format!("intrinsic_{}()", 0)
                    } else {
                        format!("intrinsic_{}({})", args.len(), args.join(", "))
                    }
                }
            };
            match dst {
                Some(d) => format!("{d} = {rhs};"),
                None => format!("{rhs};"),
            }
        }
    }
}

pub fn render_jump(jump: Jump) -> String {
    match jump {
        Jump::Block(id) => format!("goto block_{};", id + 1),
        Jump::Address(address) => format!("((void (*)(void))(uintptr_t)0x{address:X}ULL)();"),
        Jump::Break => "break;".into(),
        Jump::Continue => "continue;".into(),
    }
}

pub fn render_region_header(expressions: &[HirExpression], region: &Region) -> String {
    match region {
        Region::If { test } => format!("if ({}) {{", render_predicate(expressions, test)),
        Region::While { test } => format!("while ({}) {{", render_predicate(expressions, test)),
        Region::For { init, test, step } => {
            let init_s = render_for_clause(expressions, init);
            let step_s = render_for_clause(expressions, step);
            let test_raw = render_predicate(expressions, test);
            let test_s = if init.op == ForAssignOp::Nop && test_raw.trim() == "1" {
                ""
            } else {
                test_raw.as_str()
            };
            format!("for ({init_s}; {test_s}; {step_s}) {{")
        }
        Region::DoWhile => "do {".into(),
        Region::Switch { selector, .. } => {
            format!("switch ({}) {{", render_expr(expressions, *selector))
        }
        Region::Case {
            values, is_default, ..
        } => {
            let mut labels: Vec<_> = values
                .iter()
                .map(|value| format!("case {value}:"))
                .collect();
            if *is_default {
                labels.push("default:".into());
            }
            let single = labels.join(" ");
            if single.len() <= 120 {
                single
            } else {
                let mut wrapped = String::with_capacity(single.len() + 16);
                let mut cur_len = 0usize;
                for label in labels {
                    if cur_len > 0 && cur_len + 1 + label.len() > 120 {
                        wrapped.push('\n');
                        cur_len = 0;
                    } else if cur_len > 0 {
                        wrapped.push(' ');
                        cur_len += 1;
                    }
                    wrapped.push_str(&label);
                    cur_len += label.len();
                }
                wrapped
            }
        }
        Region::Try { .. } => "try {".into(),
        Region::Catch { type_name, .. } => {
            format!("catch ({}) {{", type_name.as_deref().unwrap_or("..."))
        }
        Region::ItaniumCleanup { .. } => "cleanup {".into(),
        Region::WindowsTry { .. } => "__try {".into(),
        Region::WindowsExcept { filter, .. } => match filter {
            Some(address) => format!("__except (filter_at(0x{address:X})) {{"),
            None => "__except (1) {".into(),
        },
        Region::WindowsFinally { .. } => "__finally {".into(),
        Region::WindowsCppTry { .. } => "try {".into(),
        Region::WindowsCppCatch {
            type_name,
            type_descriptor,
            adjectives,
            ..
        } => {
            let mut binding = match (type_name, type_descriptor) {
                (Some(name), _) => name.clone(),
                (None, Some(address)) => format!("type_at(0x{address:X})"),
                (None, None) => return "catch (...) {".into(),
            };
            if adjectives & 8 != 0 {
                binding.push_str(" &");
            }
            format!("catch ({binding}) {{")
        }
    }
}

pub fn render_statement_line(expressions: &[HirExpression], kind: &StatementKind) -> String {
    match kind {
        StatementKind::Declaration { name, c_type } => render_declaration(name, c_type),
        StatementKind::Instruction { instruction } => render_instruction(expressions, instruction),
        StatementKind::Label { block } => format!("block_{}:", block + 1),
        StatementKind::Jump { jump } => render_jump(*jump),
        StatementKind::ConditionalJump { test, jump } => format!(
            "if ({}) {}",
            render_predicate(expressions, test),
            render_jump(*jump)
        ),
        StatementKind::WindowsSehTransfer { filter, target, .. } => filter.map_or_else(
            || format!("/* Win64 SEH dispatch can enter 0x{target:X} */"),
            |filter| format!("/* Win64 SEH filter at 0x{filter:X} can enter 0x{target:X} */"),
        ),
        StatementKind::WindowsCppFunclet {
            target,
            continuation,
        } => {
            format!(
                "resume_via_catch_funclet(0x{target:X});{}",
                render_windows_cpp_continuation(continuation)
            )
        }
        StatementKind::WindowsCppCleanup {
            target,
            state,
            next_state,
            ..
        } => format!("/* unwind state {state} to {next_state} through 0x{target:X} */"),
        StatementKind::Region { header, .. } => render_region_header(expressions, header),
    }
}

fn render_windows_cpp_continuation(cont: &WindowsCppContinuation) -> String {
    let addresses: Vec<_> = match cont {
        WindowsCppContinuation::FromMetadata(addresses) => {
            addresses.iter().copied().flatten().collect()
        }
        WindowsCppContinuation::FromFunclet(addresses) => addresses.clone(),
        WindowsCppContinuation::Unresolved => return String::new(),
    };
    let targets = addresses
        .iter()
        .map(|address| format!("0x{address:X}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(" /* resumes at {targets} */")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_cmp_const_signed_hex_literals() {
        assert_eq!(format_cmp_const("0xFE", true, 1), "-2");
        assert_eq!(format_cmp_const("0x80", true, 1), "-128");
        assert_eq!(format_cmp_const("0x7F", true, 1), "0x7F");
        assert_eq!(format_cmp_const("0x8000", true, 2), "-32768");
        assert_eq!(format_cmp_const("0xFFFF", true, 2), "-1");
        assert_eq!(format_cmp_const("0xFFFE7960", true, 4), "-100000");
        assert_eq!(format_cmp_const("0xFFFFFFFF", true, 4), "-1");
        assert_eq!(format_cmp_const("0x80000000", true, 4), "(-2147483647 - 1)");
        assert_eq!(format_cmp_const("0xFFFFFFFFFFFFFFFF", true, 8), "-1");
        assert_eq!(
            format_cmp_const("0x8000000000000000", true, 8),
            "(-9223372036854775807LL - 1)"
        );
        assert_eq!(
            format_cmp_const("0xFFFFFFFE00000000", true, 8),
            "-8589934592LL"
        );
        assert_eq!(format_cmp_const("0xFFFE7960", false, 4), "0xFFFE7960");
    }

    #[test]
    fn normalize_cmp_typed_signed_casts_unsigned_operands() {
        assert_eq!(
            normalize_cmp_typed("arg0", ">=", "0xFFFE7960", true, 4, true, false),
            "(int32_t)arg0 >= -100000"
        );
        assert_eq!(
            normalize_cmp_typed("arg0", "<", "0x80000000", true, 4, false, false),
            "arg0 < (-2147483647 - 1)"
        );
        assert_eq!(
            normalize_cmp_typed("x", "<=", "y", true, 8, false, true),
            "x <= (int64_t)y"
        );
        assert_eq!(
            normalize_cmp_typed("x", ">", "0x8000", true, 2, true, false),
            "(int16_t)x > -32768"
        );
        assert_eq!(
            normalize_cmp_typed("sub_D77C0(arg0)", "!=", "0xFFFFFFFF", true, 4, false, false),
            "(int32_t)(sub_D77C0(arg0)) != -1"
        );
        assert_eq!(
            normalize_cmp_typed("sub_D77C0(arg0)", "==", "0xFFFFFFFF", true, 4, false, false),
            "(int32_t)(sub_D77C0(arg0)) == -1"
        );
        assert_eq!(
            normalize_cmp_typed("sub_D77C0(arg0)", "!=", "0", true, 4, false, false),
            "sub_D77C0(arg0) != 0"
        );
    }

    #[test]
    fn render_expr_normalizes_signed_cmp_hex_literal() {
        let exprs = vec![
            HirExpression {
                address: 0x1000,
                ty: TypeFact::Concrete(TypeKind::Int {
                    bits: 32,
                    signed: true,
                }),
                kind: ExpressionKind::Variable {
                    name: "arg0".into(),
                    space: zeus_ir::Space::Register,
                    offset: 0,
                    version: 0,
                    bits: 32,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x1000,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Constant { value: 0xFFFF_FFF6 },
                format_override: None,
            },
            HirExpression {
                address: 0x1000,
                ty: TypeFact::Concrete(TypeKind::Bool),
                kind: ExpressionKind::Operation {
                    op: Op::SLt,
                    operands: vec![0, 1],
                    note: None,
                },
                format_override: None,
            },
        ];
        assert_eq!(render_expr(&exprs, 2), "arg0 < -10");
    }
}
