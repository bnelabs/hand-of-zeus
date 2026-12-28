#![forbid(unsafe_code)]

use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn simplify_redundant_casts(
    hir: &mut HirFunction,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
    void_ptr_externs: &BTreeSet<String>,
    int_returning_externs: &BTreeSet<String>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
    is_little_endian: bool,
) {
    let mut cast_free_cache: BTreeMap<String, String> = BTreeMap::new();
    let rewrite = |s: &str,
                   cache: &mut BTreeMap<String, String>,
                   allow_const_strip: bool,
                   stmt_ret_ty: Option<&str>|
     -> String {
        if allow_const_strip && stmt_ret_ty.is_none() {
            if let Some(cached) = cache.get(s) {
                return cached.clone();
            }
            let r = simplify_casts_in_c_text(
                s,
                var_c_types,
                field_types,
                None,
                void_ptr_externs,
                int_returning_externs,
                unprototyped_externs,
                pointer_bytes,
                true,
                is_little_endian,
            );
            let r = fold_bf2_idioms_in_c_text(&r, var_c_types);
            if cache.len() < 4096 {
                cache.insert(s.to_owned(), r.clone());
            }
            r
        } else {
            let r = simplify_casts_in_c_text(
                s,
                var_c_types,
                field_types,
                stmt_ret_ty,
                void_ptr_externs,
                int_returning_externs,
                unprototyped_externs,
                pointer_bytes,
                allow_const_strip,
                is_little_endian,
            );
            fold_bf2_idioms_in_c_text(&r, var_c_types)
        }
    };

    // 1. Simplify expressions with explicit format_override (preserves AST links).
    let needs_expr_rewrite =
        |s: &str| s.contains(['(', '=', '<', '>']) || s.contains("0 - ") || s.contains("0xFF");
    for expr in &mut hir.expressions {
        if let Some(ov) = expr.format_override.clone()
            && needs_expr_rewrite(&ov)
        {
            let simplified = rewrite(&ov, &mut cast_free_cache, false, None);
            if simplified != ov {
                expr.format_override = Some(simplified);
            }
        }
    }

    // 2. Simplify predicates on ConditionalJump / Region (without freezing non-changed exprs).
    let mut pred_roots: Vec<ExprId> = Vec::new();
    let mut pred_cmps: Vec<(ExprId, ExprId, &'static str)> = Vec::new();
    fn collect_pred_roots(
        p: &Predicate,
        out: &mut Vec<ExprId>,
        cmps: &mut Vec<(ExprId, ExprId, &'static str)>,
    ) {
        let mut work = vec![p];
        while let Some(cur) = work.pop() {
            if let Some(cmp) = &cur.comparison {
                out.push(cmp.left);
                out.push(cmp.right);
                cmps.push((cmp.left, cmp.right, cmp.symbol));
            }
            out.push(cur.expression);
            if let Some(tree) = &cur.tree {
                match tree {
                    PredicateTree::And(items) | PredicateTree::Or(items) => {
                        work.extend(items.iter());
                    }
                }
            }
        }
    }
    for st in &hir.statements {
        match &st.kind {
            StatementKind::ConditionalJump { test, .. } => {
                collect_pred_roots(test, &mut pred_roots, &mut pred_cmps);
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        collect_pred_roots(test, &mut pred_roots, &mut pred_cmps);
                    }
                    Region::Switch { selector, .. } => pred_roots.push(*selector),
                    _ => {}
                }
                if let Some(pt) = post_test {
                    collect_pred_roots(pt, &mut pred_roots, &mut pred_cmps);
                }
            }
            _ => {}
        }
    }
    for eid in pred_roots {
        let rendered = crate::hir::printer::render_expr(&hir.expressions, eid);
        if !needs_expr_rewrite(&rendered) {
            continue;
        }
        let simplified = rewrite(&rendered, &mut cast_free_cache, false, None);
        if simplified != rendered
            && let Some(e) = hir.expressions.get_mut(eid)
        {
            e.format_override = Some(simplified);
        }
    }
    // 2b. Apply C11 pointer-vs-integer & distinct-pointer comparison hygiene across cmp sides.
    let is_null_zero_cmp = |s: &str| {
        let t = crate::hir::printer::strip_outer_parens(s).trim();
        matches!(t, "0" | "0x0" | "0U" | "0u" | "0UL" | "0ULL" | "NULL")
    };
    let is_void_ptr_ty = |ty: &str| matches!(ty.trim(), "void *" | "const void *");
    let norm_ptr_base_ty = |ty: &str| -> String {
        let t = ty.trim();
        let t = t.strip_prefix("const ").unwrap_or(t).trim();
        t.strip_suffix('*').unwrap_or(t).trim().to_owned()
    };
    for (left_id, right_id, sym) in pred_cmps {
        let l_str = crate::hir::printer::render_expr(&hir.expressions, left_id);
        let r_str = crate::hir::printer::render_expr(&hir.expressions, right_id);
        let l_trim = l_str.trim();
        let r_trim = r_str.trim();
        if l_trim.is_empty() || r_trim.is_empty() {
            continue;
        }
        let lty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            l_trim,
            var_c_types,
            field_types,
        );
        let rty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            r_trim,
            var_c_types,
            field_types,
        );
        let l_ptr = lty
            .as_deref()
            .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type);
        let r_ptr = rty
            .as_deref()
            .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type);
        let is_eq = matches!(sym, "==" | "!=");
        let is_int_side = |s: &str, ty_opt: Option<&str>| {
            let bare = crate::hir::printer::strip_outer_parens(s).trim();
            ty_opt.is_some_and(|t| {
                !crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                    && !t.starts_with("struct ")
                    && !matches!(t.trim(), "float" | "double")
            }) || parse_any_nonneg_u64_lit(bare).is_some()
                || bare.starts_with('-')
        };
        if l_ptr
            && !r_ptr
            && is_int_side(r_trim, rty.as_deref())
            && !(is_eq && is_null_zero_cmp(r_trim))
            && !l_trim.starts_with("(uintptr_t)")
            && let Some(e) = hir.expressions.get_mut(left_id)
        {
            e.format_override = Some(format!(
                "(uintptr_t){}",
                crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(l_trim)
            ));
        } else if r_ptr
            && !l_ptr
            && is_int_side(l_trim, lty.as_deref())
            && !(is_eq && is_null_zero_cmp(l_trim))
            && !r_trim.starts_with("(uintptr_t)")
            && let Some(e) = hir.expressions.get_mut(right_id)
        {
            e.format_override = Some(format!(
                "(uintptr_t){}",
                crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(r_trim)
            ));
        } else if l_ptr
            && r_ptr
            && let (Some(lt), Some(rt)) = (lty.as_deref(), rty.as_deref())
            && (!is_eq || (!is_void_ptr_ty(lt) && !is_void_ptr_ty(rt)))
            && norm_ptr_base_ty(lt) != norm_ptr_base_ty(rt)
        {
            if !l_trim.starts_with("(uintptr_t)")
                && let Some(e) = hir.expressions.get_mut(left_id)
            {
                e.format_override = Some(format!(
                    "(uintptr_t){}",
                    crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(l_trim)
                ));
            }
            if !r_trim.starts_with("(uintptr_t)")
                && let Some(e) = hir.expressions.get_mut(right_id)
            {
                e.format_override = Some(format!(
                    "(uintptr_t){}",
                    crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(r_trim)
                ));
            }
        }
    }

    // 3. Simplify instruction statements (formatted or AST-rendered) & condition strings.
    let mut stmt_updates: Vec<(usize, String)> = Vec::new();
    for (sid, st) in hir.statements.iter().enumerate() {
        let StatementKind::Instruction { instruction } = &st.kind else {
            continue;
        };
        if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
            continue;
        }
        let orig = instruction.format_override.clone().unwrap_or_else(|| {
            crate::hir::printer::render_instruction(&hir.expressions, instruction)
        });
        let is_ret = instruction.op == Op::Return
            || orig.trim_start().starts_with("return ")
            || orig.contains(" return ");
        let allow_const = !is_ret;
        let simplified = rewrite(
            &orig,
            &mut cast_free_cache,
            allow_const,
            is_ret.then_some(ret_c_type),
        );
        if simplified != orig {
            stmt_updates.push((sid, simplified));
        }
    }
    for (sid, updated) in stmt_updates {
        if let Some(st) = hir.statements.get_mut(sid)
            && let StatementKind::Instruction { instruction } = &mut st.kind
        {
            instruction.format_override = Some(updated);
        }
    }

    // 3b. Straight-line `v = 0;` zero-cast collapse: `(T *)(uintptr_t)((uint32_t)v)` -> `0`.
    collapse_straight_line_zero_ptr_casts_in_slice(
        &mut hir.statements,
        &hir.body,
        &hir.expressions,
    );

    // 4. Unwrap `(uintptr_t)(p1) OP (uintptr_t)(p2)`, `(uintptr_t)(p) == 0` / `!= 0`,
    // same-width sign-cast eq comparisons inside Predicate Comparisons, and AST `Op::Sub` on 1-byte pointers.
    let mut expr_use_counts = vec![0usize; hir.expressions.len()];
    for e in &hir.expressions {
        match &e.kind {
            ExpressionKind::Cast { operand, .. }
            | ExpressionKind::FieldAccess { base: operand, .. }
            | ExpressionKind::AddrOf { operand } => {
                if let Some(c) = expr_use_counts.get_mut(*operand) {
                    *c += 1;
                }
            }
            ExpressionKind::ArrayIndex { base, index } => {
                for id in [*base, *index] {
                    if let Some(c) = expr_use_counts.get_mut(id) {
                        *c += 1;
                    }
                }
            }
            ExpressionKind::Operation { operands, .. } => {
                for &op in operands {
                    if let Some(c) = expr_use_counts.get_mut(op) {
                        *c += 1;
                    }
                }
            }
            ExpressionKind::Ternary {
                cond,
                then_val,
                else_val,
            } => {
                for id in [*cond, *then_val, *else_val] {
                    if let Some(c) = expr_use_counts.get_mut(id) {
                        *c += 1;
                    }
                }
            }
            ExpressionKind::Call { args, .. } => {
                for &a in args {
                    if let Some(c) = expr_use_counts.get_mut(a) {
                        *c += 1;
                    }
                }
            }
            ExpressionKind::LogicalAnd { left, right }
            | ExpressionKind::LogicalOr { left, right } => {
                for id in [*left, *right] {
                    if let Some(c) = expr_use_counts.get_mut(id) {
                        *c += 1;
                    }
                }
            }
            _ => {}
        }
    }
    let count_pred_refs = |p: &Predicate, counts: &mut [usize]| {
        let mut work = vec![p];
        while let Some(cur) = work.pop() {
            if let Some(cmp) = &cur.comparison {
                if let Some(c) = counts.get_mut(cmp.left) {
                    *c += 1;
                }
                if let Some(c) = counts.get_mut(cmp.right) {
                    *c += 1;
                }
            } else if let Some(c) = counts.get_mut(cur.expression) {
                *c += 1;
            }
            if let Some(tree) = &cur.tree {
                match tree {
                    PredicateTree::And(items) | PredicateTree::Or(items) => {
                        work.extend(items.iter());
                    }
                }
            }
        }
    };
    for st in &hir.statements {
        match &st.kind {
            StatementKind::Instruction { instruction } => {
                for &op in &instruction.operands {
                    if let Some(c) = expr_use_counts.get_mut(op) {
                        *c += 1;
                    }
                }
            }
            StatementKind::ConditionalJump { test, .. } => {
                count_pred_refs(test, &mut expr_use_counts)
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        count_pred_refs(test, &mut expr_use_counts);
                    }
                    Region::Switch { selector, .. } => {
                        if let Some(c) = expr_use_counts.get_mut(*selector) {
                            *c += 1;
                        }
                    }
                    _ => {}
                }
                if let Some(pt) = post_test {
                    count_pred_refs(pt, &mut expr_use_counts);
                }
            }
            _ => {}
        }
    }

    let is_opposite_signed_same_width = |c1: &str, c2: &str| -> bool {
        matches!(
            (c1.trim(), c2.trim()),
            ("uint32_t", "int32_t")
                | ("int32_t", "uint32_t")
                | ("uint64_t", "int64_t")
                | ("int64_t", "uint64_t")
        )
    };
    let extract_uptr_cast_with_ptr_ty = |expr: &str| -> Option<(String, String)> {
        let (cty, operand) = parse_full_cast(expr.trim())?;
        if !matches!(cty, "uintptr_t" | "uint64_t") {
            return None;
        }
        let inner = crate::hir::printer::strip_outer_parens(operand).trim();
        if let Some(g) = unwrap_rodata_addr_of(inner, var_c_types) {
            return Some((g.to_owned(), "const uint8_t *".to_owned()));
        }
        let ity = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            inner,
            var_c_types,
            field_types,
        )?;
        if crate::ssa_decompile::types_structs::is_pointer_c_type(&ity) && !ity.contains("(*)") {
            let clean = if inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '>'))
            {
                inner.to_owned()
            } else {
                operand.trim().to_owned()
            };
            Some((clean, norm_c_cast_name(&ity)))
        } else {
            None
        }
    };
    fn strip_const_ptr(ty: &str) -> &str {
        ty.trim_start_matches("const ").trim()
    }
    let mut new_exprs: Vec<HirExpression> = Vec::new();
    let base_expr_len = hir.expressions.len();
    let rewrite_cmp_side = |eid: ExprId,
                            unwrapped: String,
                            orig_exprs: &mut [HirExpression],
                            extra_exprs: &mut Vec<HirExpression>|
     -> ExprId {
        if expr_use_counts.get(eid).copied().unwrap_or(2) <= 1 {
            if let Some(e) = orig_exprs.get_mut(eid) {
                e.format_override = Some(unwrapped);
            }
            eid
        } else if let Some(orig) = orig_exprs.get(eid) {
            let new_id = base_expr_len + extra_exprs.len();
            let mut cloned = orig.clone();
            cloned.format_override = Some(unwrapped);
            extra_exprs.push(cloned);
            new_id
        } else {
            eid
        }
    };
    let is_zero_cmp = |x: &str| {
        matches!(
            crate::hir::printer::strip_outer_parens(x).trim(),
            "0" | "0x0" | "0U" | "0ULL" | "NULL"
        )
    };
    for st in &mut hir.statements {
        let mut rewrite_pred = |p: &mut Predicate| {
            let mut work = vec![p];
            while let Some(cur) = work.pop() {
                if let Some(cmp) = &mut cur.comparison {
                    let ls = crate::hir::printer::render_expr(&hir.expressions, cmp.left);
                    let rs = crate::hir::printer::render_expr(&hir.expressions, cmp.right);
                    let mut paired = false;
                    if matches!(cmp.symbol, "==" | "!=" | "<" | "<=" | ">" | ">=")
                        && let Some((l_inner, l_ty)) = extract_uptr_cast_with_ptr_ty(&ls)
                        && let Some((r_inner, r_ty)) = extract_uptr_cast_with_ptr_ty(&rs)
                    {
                        let l_base = strip_const_ptr(&l_ty);
                        let r_base = strip_const_ptr(&r_ty);
                        let compat = if matches!(cmp.symbol, "==" | "!=") {
                            l_base == r_base || l_base == "void *" || r_base == "void *"
                        } else {
                            l_base == r_base && l_base != "void *"
                        };
                        if compat {
                            cmp.left = rewrite_cmp_side(
                                cmp.left,
                                l_inner,
                                &mut hir.expressions,
                                &mut new_exprs,
                            );
                            cmp.right = rewrite_cmp_side(
                                cmp.right,
                                r_inner,
                                &mut hir.expressions,
                                &mut new_exprs,
                            );
                            paired = true;
                        }
                    }
                    if !paired && matches!(cmp.symbol, "==" | "!=") {
                        let mut new_l = None;
                        let mut new_r = None;
                        if is_zero_cmp(&rs)
                            && let Some(inner) =
                                extract_uptr_cast_on_ptr(&ls, var_c_types, field_types)
                        {
                            new_l = Some(inner);
                        } else if let Some((cty, inner_raw)) = parse_full_cast(ls.trim())
                            && crate::ssa_decompile::types_structs::is_pointer_c_type(cty)
                            && !cty.contains("(*)")
                            && is_zero_cmp(inner_raw)
                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                rs.trim(),
                                var_c_types,
                                field_types,
                            )
                            .is_some_and(|t| {
                                crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                    && !t.contains("(*)")
                            })
                        {
                            new_l = Some("0".to_owned());
                        } else if parse_small_nonneg_int_lit(
                            crate::hir::printer::strip_outer_parens(&rs),
                        )
                        .is_some()
                            && let Some((cty, inner_raw)) = parse_full_cast(ls.trim())
                            && let Some(ity) =
                                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    crate::hir::printer::strip_outer_parens(inner_raw).trim(),
                                    var_c_types,
                                    field_types,
                                )
                            && is_opposite_signed_same_width(cty, &ity)
                        {
                            new_l = Some(
                                crate::hir::printer::strip_outer_parens(inner_raw)
                                    .trim()
                                    .to_owned(),
                            );
                        }
                        if is_zero_cmp(&ls)
                            && let Some(inner) =
                                extract_uptr_cast_on_ptr(&rs, var_c_types, field_types)
                        {
                            new_r = Some(inner);
                        } else if let Some((cty, inner_raw)) = parse_full_cast(rs.trim())
                            && crate::ssa_decompile::types_structs::is_pointer_c_type(cty)
                            && !cty.contains("(*)")
                            && is_zero_cmp(inner_raw)
                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                ls.trim(),
                                var_c_types,
                                field_types,
                            )
                            .is_some_and(|t| {
                                crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                    && !t.contains("(*)")
                            })
                        {
                            new_r = Some("0".to_owned());
                        } else if parse_small_nonneg_int_lit(
                            crate::hir::printer::strip_outer_parens(&ls),
                        )
                        .is_some()
                            && let Some((cty, inner_raw)) = parse_full_cast(rs.trim())
                            && let Some(ity) =
                                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    crate::hir::printer::strip_outer_parens(inner_raw).trim(),
                                    var_c_types,
                                    field_types,
                                )
                            && is_opposite_signed_same_width(cty, &ity)
                        {
                            new_r = Some(
                                crate::hir::printer::strip_outer_parens(inner_raw)
                                    .trim()
                                    .to_owned(),
                            );
                        }
                        if let Some(nl) = new_l {
                            cmp.left = rewrite_cmp_side(
                                cmp.left,
                                nl,
                                &mut hir.expressions,
                                &mut new_exprs,
                            );
                        }
                        if let Some(nr) = new_r {
                            cmp.right = rewrite_cmp_side(
                                cmp.right,
                                nr,
                                &mut hir.expressions,
                                &mut new_exprs,
                            );
                        }
                    }
                }
                if let Some(tree) = &mut cur.tree {
                    match tree {
                        PredicateTree::And(items) | PredicateTree::Or(items) => {
                            for item in items.iter_mut() {
                                work.push(item);
                            }
                        }
                    }
                }
            }
        };
        match &mut st.kind {
            StatementKind::ConditionalJump { test, .. } => rewrite_pred(test),
            StatementKind::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        rewrite_pred(test);
                    }
                    _ => {}
                }
                if let Some(pt) = post_test {
                    rewrite_pred(pt);
                }
            }
            _ => {}
        }
    }
    if !new_exprs.is_empty() {
        hir.expressions.extend(new_exprs);
    }

    // Rule U1 (AST Op::Sub): Simplify `(uintptr_t)p1 - (uintptr_t)p2` for matching 1-byte pointers.
    let mut sub_overrides: Vec<(usize, String)> = Vec::new();
    for (eid, expr) in hir.expressions.iter().enumerate() {
        if expr.format_override.is_none()
            && let ExpressionKind::Operation {
                op: Op::Sub,
                operands,
                ..
            } = &expr.kind
            && operands.len() == 2
        {
            let ls = crate::hir::printer::render_expr(&hir.expressions, operands[0]);
            let rs = crate::hir::printer::render_expr(&hir.expressions, operands[1]);
            if let Some((l_inner, l_ty)) = extract_uptr_cast_with_ptr_ty(&ls)
                && let Some((r_inner, r_ty)) = extract_uptr_cast_with_ptr_ty(&rs)
            {
                let b1 = strip_const_ptr(&l_ty);
                let b2 = strip_const_ptr(&r_ty);
                if b1 == b2 && matches!(b1, "uint8_t *" | "int8_t *" | "char *") {
                    let l_fmt = if l_inner.contains(' ') {
                        format!("({l_inner})")
                    } else {
                        l_inner
                    };
                    let r_fmt = if r_inner.contains(' ') {
                        format!("({r_inner})")
                    } else {
                        r_inner
                    };
                    sub_overrides.push((eid, format!("({l_fmt} - {r_fmt})")));
                }
            }
        }
    }
    for (eid, ov) in sub_overrides {
        if let Some(e) = hir.expressions.get_mut(eid) {
            e.format_override = Some(ov);
        }
    }

    // Sync unsigned comparison flags when C11 operand types match Comparison width so
    // `normalize_cmp_typed` does not inject redundant `(uint64_t)(...)` / `(uint32_t)(...)` casts.
    fn sync_pred_unsigned(
        p: &mut Predicate,
        expressions: &[HirExpression],
        var_c_types: &BTreeMap<String, String>,
        field_types: &BTreeMap<(String, String), String>,
    ) {
        if let Some(tree) = &mut p.tree {
            match tree {
                PredicateTree::And(items) | PredicateTree::Or(items) => {
                    for item in items.iter_mut() {
                        sync_pred_unsigned(item, expressions, var_c_types, field_types);
                    }
                }
            }
        }
        let Some(cmp) = &mut p.comparison else {
            return;
        };
        if cmp.signed || !matches!(cmp.symbol, "<" | "<=" | ">" | ">=") {
            return;
        }
        let ls = crate::hir::printer::strip_outer_parens(&crate::hir::printer::render_expr(
            expressions,
            cmp.left,
        ))
        .trim()
        .to_owned();
        let rs = crate::hir::printer::strip_outer_parens(&crate::hir::printer::render_expr(
            expressions,
            cmp.right,
        ))
        .trim()
        .to_owned();
        let lty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            &ls,
            var_c_types,
            field_types,
        )
        .map(|t| norm_c_cast_name(&t));
        let rty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            &rs,
            var_c_types,
            field_types,
        )
        .map(|t| norm_c_cast_name(&t));
        let is_64u = |t: &str| {
            matches!(
                t.trim(),
                "uint64_t" | "size_t" | "uintptr_t" | "unsigned long" | "unsigned long long"
            )
        };
        let is_64s = |t: &str| {
            matches!(
                t.trim(),
                "int64_t" | "intptr_t" | "ssize_t" | "long" | "long long"
            )
        };
        let is_32u = |t: &str| matches!(t.trim(), "uint32_t" | "unsigned int");
        let is_nonvoid_nonfn_ptr = |t: &str| {
            crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                && !t.contains("(*)")
                && strip_const_ptr(t) != "void *"
        };
        let l_small = parse_small_nonneg_int_lit(&ls).is_some();
        let r_small = parse_small_nonneg_int_lit(&rs).is_some();
        match cmp.width {
            8 => {
                if lty.as_deref().is_some_and(is_64u) {
                    cmp.left_unsigned = true;
                    if r_small || rty.as_deref().is_some_and(is_64s) {
                        cmp.right_unsigned = true;
                    }
                }
                if rty.as_deref().is_some_and(is_64u) {
                    cmp.right_unsigned = true;
                    if l_small || lty.as_deref().is_some_and(is_64s) {
                        cmp.left_unsigned = true;
                    }
                }
                if let (Some(lt), Some(rt)) = (lty.as_deref(), rty.as_deref())
                    && is_nonvoid_nonfn_ptr(lt)
                    && is_nonvoid_nonfn_ptr(rt)
                    && strip_const_ptr(lt) == strip_const_ptr(rt)
                {
                    cmp.left_unsigned = true;
                    cmp.right_unsigned = true;
                }
            }
            4 => {
                let is_le32 = |t: &str| {
                    crate::ssa_decompile::types_structs::scalar_c_int_bits(t)
                        .is_some_and(|(b, _)| b <= 32)
                };
                if lty.as_deref().is_some_and(is_32u) {
                    cmp.left_unsigned = true;
                    if r_small || rty.as_deref().is_some_and(is_le32) {
                        cmp.right_unsigned = true;
                    }
                }
                if rty.as_deref().is_some_and(is_32u) {
                    cmp.right_unsigned = true;
                    if l_small || lty.as_deref().is_some_and(is_le32) {
                        cmp.left_unsigned = true;
                    }
                }
            }
            2 => {
                if lty.as_deref().is_some_and(|t| t == "uint16_t") {
                    cmp.left_unsigned = true;
                }
                if rty.as_deref().is_some_and(|t| t == "uint16_t") {
                    cmp.right_unsigned = true;
                }
            }
            1 => {
                if lty.as_deref().is_some_and(|t| t == "uint8_t") {
                    cmp.left_unsigned = true;
                }
                if rty.as_deref().is_some_and(|t| t == "uint8_t") {
                    cmp.right_unsigned = true;
                }
            }
            _ => {}
        }
    }
    for st in &mut hir.statements {
        match &mut st.kind {
            StatementKind::ConditionalJump { test, .. } => {
                sync_pred_unsigned(test, &hir.expressions, var_c_types, field_types);
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        sync_pred_unsigned(test, &hir.expressions, var_c_types, field_types);
                    }
                    _ => {}
                }
                if let Some(pt) = post_test {
                    sync_pred_unsigned(pt, &hir.expressions, var_c_types, field_types);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn is_valid_cast_type(ty: &str) -> bool {
    let t = ty.trim();
    if t.is_empty()
        || t.contains("(*)")
        || t.contains('(')
        || t.contains(')')
        || t.contains(';')
        || t.contains(',')
        || t.contains('=')
        || t.contains('?')
        || t.contains('+')
        || t.contains('/')
        || t.contains('&')
    {
        return false;
    }
    if crate::ssa_decompile::types_structs::scalar_c_int_bits(t).is_some() {
        return true;
    }
    if matches!(
        t,
        "float" | "double" | "long double" | "unsigned __int128" | "__int128"
    ) {
        return true;
    }
    if let Some(base) = t.strip_suffix('*') {
        let b = base.replace('*', "").trim().to_owned();
        if b.is_empty() {
            return false;
        }
        return b
            .split_whitespace()
            .all(|tok| tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    }
    false
}

pub(super) fn norm_c_cast_name(ty: &str) -> String {
    let t = ty.trim();
    if let Some(base) = t.strip_suffix('*') {
        let stars = t.chars().filter(|&c| c == '*').count();
        let clean_base = base
            .trim_end_matches(|c: char| c == '*' || c.is_whitespace())
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        format!("{clean_base} {}", "*".repeat(stars))
    } else {
        t.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

pub(super) fn parse_simple_cast_operand_end(s: &str, start: usize) -> Option<usize> {
    parse_simple_cast_operand_end_inner(s, start, 0)
}

pub(super) fn parse_simple_cast_operand_end_inner(
    s: &str,
    start: usize,
    depth_lim: usize,
) -> Option<usize> {
    let bytes = s.as_bytes();
    if start >= bytes.len() || depth_lim > 8 {
        return None;
    }
    let mut i = start;
    if bytes[i] == b'&' && bytes.get(i + 1) != Some(&b'&') {
        let after_ws = s[i + 1..].trim_start();
        let ws = s[i + 1..].len() - after_ws.len();
        return parse_simple_cast_operand_end_inner(s, i + 1 + ws, depth_lim + 1);
    }
    if bytes[i] == b'(' {
        let mut depth = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
            } else if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
        if depth != 0 {
            return None;
        }
        let inside = s[start + 1..i - 1].trim();
        if is_valid_cast_type(inside) {
            let after_ws = s[i..].trim_start();
            let ws = s[i..].len() - after_ws.len();
            if let Some(chained_end) = parse_simple_cast_operand_end_inner(s, i + ws, depth_lim + 1)
            {
                return Some(chained_end);
            }
        }
    } else if bytes[i] == b'"' {
        i += 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                break;
            }
            i += 1;
        }
        if i == 0 || bytes.get(i - 1) != Some(&b'"') {
            return None;
        }
    } else if bytes[i].is_ascii_digit() {
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
            i += 1;
        }
    } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
    } else {
        return None;
    }
    // Consume postfix chain (`->field`, `.field`, `[idx]`, `(args)`) that binds tighter than cast.
    loop {
        let rest = &s[i..];
        let trimmed = rest.trim_start();
        let ws = rest.len() - trimmed.len();
        if let Some(after_arrow) = trimmed.strip_prefix("->") {
            let f_trim = after_arrow.trim_start();
            let f_ws = after_arrow.len() - f_trim.len();
            let mut j = 0usize;
            let fb = f_trim.as_bytes();
            while j < fb.len() && (fb[j].is_ascii_alphanumeric() || fb[j] == b'_') {
                j += 1;
            }
            if j == 0 {
                break;
            }
            i += ws + 2 + f_ws + j;
        } else if let Some(after_dot) = trimmed.strip_prefix('.') {
            let f_trim = after_dot.trim_start();
            let f_ws = after_dot.len() - f_trim.len();
            let mut j = 0usize;
            let fb = f_trim.as_bytes();
            while j < fb.len() && (fb[j].is_ascii_alphanumeric() || fb[j] == b'_') {
                j += 1;
            }
            if j == 0 {
                break;
            }
            i += ws + 1 + f_ws + j;
        } else if trimmed.starts_with('[') || trimmed.starts_with('(') {
            let open = trimmed.as_bytes()[0];
            let close = if open == b'[' { b']' } else { b')' };
            let mut j = 0usize;
            let tb = trimmed.as_bytes();
            let mut depth = 0usize;
            let mut in_q: Option<u8> = None;
            while j < tb.len() {
                let b = tb[j];
                if let Some(q) = in_q {
                    if b == b'\\' && j + 1 < tb.len() {
                        j += 2;
                        continue;
                    }
                    if b == q {
                        in_q = None;
                    }
                    j += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = Some(b);
                } else if b == open {
                    depth += 1;
                } else if b == close {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        j += 1;
                        break;
                    }
                }
                j += 1;
            }
            if depth != 0 {
                break;
            }
            i += ws + j;
        } else {
            break;
        }
    }
    Some(i)
}

pub(super) fn parse_deref_prefix_end(r: &str) -> Option<usize> {
    let after_star = r.strip_prefix('*')?;
    let cast_ws = after_star.trim_start();
    let cast_pos = r.len() - cast_ws.len();
    let rest = r.get(cast_pos..)?.strip_prefix('(')?;
    let close = rest.find(')')?;
    let cty = rest[..close].trim();
    if !is_valid_cast_type(cty) {
        return None;
    }
    let after_close = cast_pos + 1 + close + 1;
    let trim_ws = r.get(after_close..)?.trim_start();
    let op_start = after_close + (r[after_close..].len() - trim_ws.len());
    parse_simple_cast_operand_end(r, op_start)
}

pub(super) fn unwrap_rodata_addr_of<'a>(
    inner: &'a str,
    var_c_types: &BTreeMap<String, String>,
) -> Option<&'a str> {
    let after_amp = inner.strip_prefix('&').filter(|s| !s.starts_with('&'))?;
    let g = after_amp.trim();
    let hex = g.strip_prefix("g_")?;
    if !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
        && var_c_types
            .get(g)
            .is_some_and(|t| t.trim() == "const uint8_t *" || t.starts_with("uint8_t["))
    {
        Some(g)
    } else {
        None
    }
}

pub(super) fn parse_full_cast(expr: &str) -> Option<(&str, &str)> {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    let rest = t.strip_prefix('(')?;
    let close = rest.find(')')?;
    let cty = rest[..close].trim();
    if !is_valid_cast_type(cty) {
        return None;
    }
    let after = rest[close + 1..].trim_start();
    let end = parse_simple_cast_operand_end(after, 0)?;
    if end != after.len() {
        return None;
    }
    Some((cty, after))
}

pub(super) fn extract_uptr_cast_on_ptr(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    let (cty, operand) = parse_full_cast(expr)?;
    if !matches!(cty, "uintptr_t" | "uint64_t") {
        return None;
    }
    let inner = crate::hir::printer::strip_outer_parens(operand).trim();
    let ity = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
        inner,
        var_c_types,
        field_types,
    )?;
    if crate::ssa_decompile::types_structs::is_pointer_c_type(&ity) {
        Some(operand.trim().to_owned())
    } else {
        None
    }
}

pub(super) fn needs_parens_around_unwrapped(inner: &str, before: &str, after: &str) -> bool {
    let b = inner.as_bytes();
    let mut depth = 0usize;
    let mut in_q = false;
    let mut has_top_op = false;
    for (idx, &ch) in b.iter().enumerate() {
        if ch == b'"' && (idx == 0 || b[idx - 1] != b'\\') {
            in_q = !in_q;
            continue;
        }
        if in_q {
            continue;
        }
        match ch {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' | b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>' | b'=' | b'!' | b'&' | b'|'
            | b'^' | b'?' | b':'
                if depth == 0
                    && !(ch == b'-' && b.get(idx + 1) == Some(&b'>'))
                    && !(idx > 0 && b[idx - 1] == b'-' && ch == b'>') =>
            {
                has_top_op = true;
                break;
            }
            _ => {}
        }
    }
    if !has_top_op {
        return false;
    }
    let b_t = before.trim_end();
    let a_t = after.trim_start();
    let loose_before = b_t.is_empty()
        || b_t.ends_with('=')
        || b_t.ends_with('(')
        || b_t.ends_with(',')
        || b_t.ends_with(';')
        || b_t.ends_with("return");
    let loose_after =
        a_t.is_empty() || a_t.starts_with(';') || a_t.starts_with(',') || a_t.starts_with(')');
    !(loose_before && loose_after)
}

pub(super) fn is_comparison_only_expr(inner: &str) -> bool {
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    if t.is_empty() || t.starts_with('"') || t.starts_with('\'') {
        return false;
    }
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut has_cmp = false;
    let mut in_q: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = in_q {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_q = Some(ch);
            i += 1;
            continue;
        }
        match ch {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if b[i..].starts_with(b"==")
                    || b[i..].starts_with(b"!=")
                    || b[i..].starts_with(b"<=")
                    || b[i..].starts_with(b">=")
                    || (ch == b'<' && !b[i..].starts_with(b"<<"))
                    || (ch == b'>' && !b[i..].starts_with(b">>") && !(i > 0 && b[i - 1] == b'-'))
                {
                    has_cmp = true;
                } else if (matches!(ch, b'+' | b'-' | b'*' | b'/' | b'%' | b'?' | b':')
                    && !(ch == b'-' && b.get(i + 1) == Some(&b'>')))
                    || (ch == b'<' && b[i..].starts_with(b"<<"))
                    || (ch == b'>' && b[i..].starts_with(b">>"))
                {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    has_cmp
}

pub(super) fn is_cmp_or_logic_expr(inner: &str) -> bool {
    if is_comparison_only_expr(inner) {
        return true;
    }
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    if t.is_empty() || t.starts_with('"') || t.starts_with('\'') {
        return false;
    }
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut has_logic = b[0] == b'!' && !b.starts_with(b"!=");
    let mut in_q: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = in_q {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_q = Some(ch);
            i += 1;
            continue;
        }
        match ch {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if b[i..].starts_with(b"&&")
                    || b[i..].starts_with(b"||")
                    || b[i..].starts_with(b"==")
                    || b[i..].starts_with(b"!=")
                    || b[i..].starts_with(b"<=")
                    || b[i..].starts_with(b">=")
                {
                    has_logic = true;
                    i += 2;
                    continue;
                } else if ch == b'&' || ch == b'|' {
                    return false;
                } else if (ch == b'<' && !b[i..].starts_with(b"<<"))
                    || (ch == b'>' && !b[i..].starts_with(b">>") && !(i > 0 && b[i - 1] == b'-'))
                {
                    has_logic = true;
                } else if (matches!(
                    ch,
                    b'+' | b'-' | b'/' | b'%' | b'?' | b':' | b'^' | b'~' | b',' | b';'
                ) && !(ch == b'-' && b.get(i + 1) == Some(&b'>')))
                    || (ch == b'*'
                        && i > 0
                        && !matches!(
                            t.as_bytes()[..i].iter().rfind(|c| !c.is_ascii_whitespace()),
                            None | Some(
                                b'(' | b'[' | b'!' | b'*' | b'&' | b'=' | b'<' | b'>' | b','
                            )
                        ))
                    || (ch == b'<' && b[i..].starts_with(b"<<"))
                    || (ch == b'>' && b[i..].starts_with(b">>"))
                {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    has_logic
}

pub(super) fn parse_small_nonneg_int_lit(s: &str) -> Option<u64> {
    let t = s.trim();
    let clean = t
        .strip_suffix("ULL")
        .or_else(|| t.strip_suffix("LL"))
        .or_else(|| t.strip_suffix('U'))
        .or_else(|| t.strip_suffix('u'))
        .unwrap_or(t);
    let val = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()?
    } else if clean.chars().all(|c| c.is_ascii_digit()) && !clean.is_empty() {
        clean.parse::<u64>().ok()?
    } else {
        return None;
    };
    (val <= 0x7FFF_FFFF).then_some(val)
}

pub(super) fn adjacent_op_sensitive(before: &str, after: &str) -> bool {
    let b = before.trim_end();
    let a = after.trim_start();
    let sensitive_after = a.starts_with("<<")
        || a.starts_with(">>")
        || a.starts_with('/')
        || a.starts_with('%')
        || a.starts_with('<')
        || a.starts_with('>')
        || a.starts_with('?')
        || a.starts_with(':');
    let sensitive_before = b.ends_with("<<")
        || b.ends_with(">>")
        || b.ends_with("<=")
        || b.ends_with(">=")
        || b.ends_with('/')
        || b.ends_with('%')
        || b.ends_with('~')
        || (b.ends_with('-') && !b.ends_with("--") && !b.ends_with("->"))
        || (b.ends_with('<') && !b.ends_with("<<"))
        || (b.ends_with('>') && !b.ends_with(">>") && !b.ends_with("->"))
        || b.ends_with("sizeof");
    sensitive_after || sensitive_before
}

pub(super) fn unwrap_single_ident_parens(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(q as char);
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                out.push(b as char);
                i += 1;
                if b == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                    continue;
                }
                if b == q {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'(' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let ident_start = j;
            if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let ident_end = j;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b')' {
                    let ident = &input[ident_start..ident_end];
                    let before = out.trim_end();
                    let after = input[j + 1..].trim_start();
                    let before_ident = before
                        .as_bytes()
                        .last()
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    let after_call = after.starts_with('(');
                    let is_cast_before = before.ends_with(')')
                        && crate::ssa_decompile::types_structs::find_matching_open_paren(
                            before,
                            before.len() - 1,
                        )
                        .is_some_and(|open| {
                            is_valid_cast_type(before[open + 1..before.len() - 1].trim())
                        });
                    let after_postfix = after.starts_with("->")
                        || after.starts_with('.')
                        || after.starts_with('[')
                        || after.starts_with("++")
                        || after.starts_with("--");
                    if var_c_types.contains_key(ident)
                        && !before_ident
                        && (!before.ends_with(')') || is_cast_before)
                        && !before.ends_with(']')
                        && !after_call
                        && !after_postfix
                    {
                        out.push_str(ident);
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

pub(super) fn is_void_pointer_expr(
    inner: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) -> bool {
    let inner = crate::hir::printer::strip_outer_parens(inner).trim();
    if crate::ssa_decompile::types_structs::expr_c_type_with_fields(inner, var_c_types, field_types)
        .is_some_and(|t| matches!(t.trim(), "void *" | "const void *"))
    {
        return true;
    }
    const VOID_PTR_FNS: &[&str] = &[
        "malloc",
        "calloc",
        "realloc",
        "memcpy",
        "memmove",
        "memset",
        "memchr",
        "bsearch",
        "HeapAlloc",
        "HeapReAlloc",
        "VirtualAlloc",
        "LocalAlloc",
    ];
    VOID_PTR_FNS.iter().any(|f| {
        inner
            .strip_prefix(f)
            .is_some_and(|rest| rest.trim_start().starts_with('('))
    }) || void_ptr_externs.iter().any(|f| {
        inner
            .strip_prefix(f.as_str())
            .is_some_and(|rest| rest.trim_start().starts_with('('))
    })
}

pub(super) fn parse_any_nonneg_u64_lit(s: &str) -> Option<u64> {
    let t = s.trim();
    let clean = t
        .strip_suffix("ULL")
        .or_else(|| t.strip_suffix("LL"))
        .or_else(|| t.strip_suffix('U'))
        .or_else(|| t.strip_suffix('u'))
        .unwrap_or(t);
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if clean.chars().all(|c| c.is_ascii_digit()) && !clean.is_empty() {
        clean.parse::<u64>().ok()
    } else {
        None
    }
}

pub(super) fn is_return_prefix(before: &str) -> bool {
    let bt = before.trim_end();
    bt == "return"
        || bt.strip_suffix("return").is_some_and(|head| {
            head.chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_whitespace() || matches!(c, ')' | '}' | ';' | ':'))
        })
}

pub(super) fn extract_eq_cmp_partner<'a>(before: &'a str, after: &'a str) -> Option<&'a str> {
    let bt = before.trim_end();
    let at = after.trim_start();
    if let Some(rest) = at.strip_prefix("==").or_else(|| at.strip_prefix("!=")) {
        let lhs_ok = bt.is_empty()
            || bt.ends_with(['(', '!', '&', '|', '?', ':', ',', ';', '='])
            || is_return_prefix(bt);
        if !lhs_ok {
            return None;
        }
        let r = rest.trim_start();
        let rb = r.as_bytes();
        let mut depth = 0usize;
        let mut in_q: Option<u8> = None;
        let mut k = 0usize;
        while k < rb.len() {
            if let Some(q) = in_q {
                if rb[k] == b'\\' && k + 1 < rb.len() {
                    k += 2;
                    continue;
                }
                if rb[k] == q {
                    in_q = None;
                }
                k += 1;
                continue;
            }
            if rb[k] == b'"' || rb[k] == b'\'' {
                in_q = Some(rb[k]);
            } else if rb[k] == b'(' || rb[k] == b'[' {
                depth += 1;
            } else if rb[k] == b')' || rb[k] == b']' {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            } else if depth == 0
                && (matches!(rb[k], b'?' | b':' | b',' | b';')
                    || r[k..].starts_with("&&")
                    || r[k..].starts_with("||")
                    || r[k..].starts_with("==")
                    || r[k..].starts_with("!="))
            {
                break;
            }
            k += 1;
        }
        let slice = r[..k].trim();
        return (!slice.is_empty()).then_some(slice);
    }
    if let Some(lhs) = bt.strip_suffix("==").or_else(|| bt.strip_suffix("!=")) {
        let rhs_ok = at.is_empty()
            || at.starts_with([')', '?', ':', ',', ';'])
            || at.starts_with("&&")
            || at.starts_with("||");
        if !rhs_ok {
            return None;
        }
        let l = lhs.trim_end();
        let lb = l.as_bytes();
        let mut depth = 0usize;
        let mut in_q: Option<u8> = None;
        let mut k = lb.len();
        let mut start = 0usize;
        while k > 0 {
            k -= 1;
            if let Some(q) = in_q {
                if lb[k] == q {
                    let mut bs = 0usize;
                    let mut j = k;
                    while j > 0 && lb[j - 1] == b'\\' {
                        bs += 1;
                        j -= 1;
                    }
                    if bs.is_multiple_of(2) {
                        in_q = None;
                    }
                }
                continue;
            }
            if lb[k] == b'"' || lb[k] == b'\'' {
                in_q = Some(lb[k]);
            } else if lb[k] == b')' || lb[k] == b']' {
                depth += 1;
            } else if lb[k] == b'(' || lb[k] == b'[' {
                if depth == 0 {
                    start = k + 1;
                    break;
                }
                depth -= 1;
            } else if depth == 0
                && ((matches!(lb[k], b'?' | b':' | b',' | b';' | b'=')
                    || (k >= 1
                        && (&lb[k - 1..=k] == b"&&"
                            || &lb[k - 1..=k] == b"||"
                            || &lb[k - 1..=k] == b"=="
                            || &lb[k - 1..=k] == b"!=")))
                    || (l[..=k].ends_with("return")
                        && l[..=k - 5]
                            .chars()
                            .next_back()
                            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')))
            {
                start = k + 1;
                break;
            }
        }
        let slice = l[start..].trim();
        return (!slice.is_empty()).then_some(slice);
    }
    None
}

pub(super) fn strip_void_ptr_call_arg_casts(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) -> String {
    const SPECS: &[(&str, &[(usize, bool)])] = &[
        ("memcmp", &[(0, false), (1, false)]),
        ("bcmp", &[(0, false), (1, false)]),
        ("memchr", &[(0, false)]),
        ("memcpy", &[(0, true), (1, false)]),
        ("memmove", &[(0, true), (1, false)]),
        ("memset", &[(0, true)]),
        ("free", &[(0, true)]),
        ("realloc", &[(0, true)]),
        ("qsort", &[(0, true)]),
        ("bsearch", &[(0, false), (1, false)]),
        ("fwrite", &[(0, false)]),
        ("fread", &[(0, true)]),
    ];
    const CHAR_SPECS: &[(&str, &[(usize, bool)])] = &[
        ("strlen", &[(0, false)]),
        ("strcmp", &[(0, false), (1, false)]),
        ("strncmp", &[(0, false), (1, false)]),
        ("strchr", &[(0, false)]),
        ("strrchr", &[(0, false)]),
        ("strstr", &[(0, false), (1, false)]),
        ("strpbrk", &[(0, false), (1, false)]),
        ("strtok", &[(0, true), (1, false)]),
        ("strspn", &[(0, false), (1, false)]),
        ("strcspn", &[(0, false), (1, false)]),
        ("strcpy", &[(0, true), (1, false)]),
        ("strncpy", &[(0, true), (1, false)]),
        ("strcat", &[(0, true), (1, false)]),
        ("strncat", &[(0, true), (1, false)]),
        ("strdup", &[(0, false)]),
        ("fopen", &[(0, false), (1, false)]),
        ("fputs", &[(0, false)]),
        ("puts", &[(0, false)]),
        ("printf", &[(0, false)]),
        ("fprintf", &[(1, false)]),
        ("sprintf", &[(1, false)]),
        ("snprintf", &[(2, false)]),
        ("dprintf", &[(1, false)]),
        ("vprintf", &[(0, false)]),
        ("vfprintf", &[(1, false)]),
        ("vsprintf", &[(1, false)]),
        ("vsnprintf", &[(2, false)]),
        ("scanf", &[(0, false)]),
        ("fscanf", &[(1, false)]),
        ("sscanf", &[(1, false)]),
        ("atoi", &[(0, false)]),
        ("atol", &[(0, false)]),
        ("strtol", &[(0, false)]),
        ("strtoul", &[(0, false)]),
        ("getenv", &[(0, false)]),
        ("setenv", &[(0, false), (1, false)]),
        ("unlink", &[(0, false)]),
        ("remove", &[(0, false)]),
        ("access", &[(0, false)]),
        ("stat", &[(0, false)]),
        ("open", &[(0, false)]),
        ("creat", &[(0, false)]),
        ("chdir", &[(0, false)]),
        ("mkdir", &[(0, false)]),
        ("rmdir", &[(0, false)]),
        ("rename", &[(0, false), (1, false)]),
        ("opendir", &[(0, false)]),
    ];
    let mut out = input.to_owned();
    let specs_iter = SPECS
        .iter()
        .map(|(f, s)| (*f, *s, false))
        .chain(CHAR_SPECS.iter().map(|(f, s)| (*f, *s, true)));
    for (fname, slots, is_char_spec) in specs_iter {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(fname) {
            let pos = search_from + rel;
            let before_ok = pos == 0
                || !out.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && out.as_bytes()[pos - 1] != b'_';
            let after_name = pos + fname.len();
            let rest = out[after_name..].trim_start();
            let ws = out[after_name..].len() - rest.len();
            if !before_ok || !rest.starts_with('(') {
                search_from = after_name;
                continue;
            }
            let open_idx = after_name + ws;
            let mut depth = 0usize;
            let mut in_q: Option<u8> = None;
            let mut close_idx = None;
            let mut commas = Vec::new();
            let b = out.as_bytes();
            let mut k = open_idx;
            while k < b.len() {
                if let Some(q) = in_q {
                    if b[k] == b'\\' && k + 1 < b.len() {
                        k += 2;
                        continue;
                    }
                    if b[k] == q {
                        in_q = None;
                    }
                    k += 1;
                    continue;
                }
                if b[k] == b'"' || b[k] == b'\'' {
                    in_q = Some(b[k]);
                } else if b[k] == b'(' || b[k] == b'[' {
                    depth += 1;
                } else if b[k] == b')' || b[k] == b']' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && b[k] == b')' {
                        close_idx = Some(k);
                        break;
                    }
                } else if b[k] == b',' && depth == 1 {
                    commas.push(k);
                }
                k += 1;
            }
            let Some(cidx) = close_idx else {
                search_from = open_idx + 1;
                continue;
            };
            let mut spans = Vec::new();
            let mut arg_start = open_idx + 1;
            for cpos in commas {
                spans.push((arg_start, cpos));
                arg_start = cpos + 1;
            }
            spans.push((arg_start, cidx));

            let mut new_args: Vec<(usize, usize, String)> = Vec::new();
            for &(s_idx, e_idx) in &spans {
                let raw_arg = &out[s_idx..e_idx];
                new_args.push((s_idx, e_idx, raw_arg.to_owned()));
            }
            let mut changed_here = false;
            for &(slot, require_mut) in slots {
                if let Some((_, _, arg_s)) = new_args.get_mut(slot) {
                    let trimmed = arg_s.trim();
                    if let Some((cast_ty, inner_raw)) = parse_full_cast(trimmed)
                        && crate::ssa_decompile::types_structs::is_pointer_c_type(cast_ty)
                        && !cast_ty.contains("(*)")
                    {
                        let inner = crate::hir::printer::strip_outer_parens(inner_raw).trim();
                        if is_char_spec {
                            let cnorm = norm_c_cast_name(cast_ty);
                            let char_cast = matches!(
                                cnorm.as_str(),
                                "const char *"
                                    | "char *"
                                    | "int8_t *"
                                    | "uint8_t *"
                                    | "const int8_t *"
                                    | "const uint8_t *"
                            );
                            if char_cast && !inner.contains(',') {
                                let ity_opt =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    );
                                let inner_ok = ity_opt.as_deref().is_some_and(|ity| {
                                    let inorm = norm_c_cast_name(ity);
                                    inorm == "void *"
                                        || (!require_mut && inorm == "const void *")
                                        || inorm == "char *"
                                        || (!require_mut && inorm == "const char *")
                                }) || (!require_mut
                                    && is_void_pointer_expr(
                                        inner,
                                        var_c_types,
                                        field_types,
                                        void_ptr_externs,
                                    ));
                                if inner_ok {
                                    *arg_s = format!(" {inner}").trim_start().to_owned();
                                    changed_here = true;
                                }
                            }
                        } else if crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                            inner,
                            var_c_types,
                            field_types,
                        )
                        .is_some_and(|ity| {
                            crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                                && !ity.contains("(*)")
                                && (!require_mut || !ity.trim_start().starts_with("const "))
                        }) || (!require_mut
                            && is_void_pointer_expr(
                                inner,
                                var_c_types,
                                field_types,
                                void_ptr_externs,
                            ))
                        {
                            *arg_s = format!(" {inner}").trim_start().to_owned();
                            changed_here = true;
                        }
                    }
                }
            }
            if changed_here {
                let joined = new_args
                    .iter()
                    .enumerate()
                    .map(|(idx, (_, _, s))| {
                        let t = s.trim();
                        if idx == 0 {
                            t.to_owned()
                        } else {
                            format!(" {t}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let mut rebuilt = String::with_capacity(out.len());
                rebuilt.push_str(&out[..open_idx + 1]);
                rebuilt.push_str(&joined);
                rebuilt.push_str(&out[cidx..]);
                out = rebuilt;
            }
            search_from = open_idx + 1;
        }
    }
    out
}

pub(super) fn parse_simple_call_name(expr: &str) -> Option<&str> {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    let open = t.find('(')?;
    let fname = t[..open].trim();
    if fname.is_empty()
        || !fname
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        || !fname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut k = open;
    while k < b.len() {
        if let Some(q) = in_q {
            if b[k] == b'\\' && k + 1 < b.len() {
                k += 2;
                continue;
            }
            if b[k] == q {
                in_q = None;
            }
            k += 1;
            continue;
        }
        if b[k] == b'"' || b[k] == b'\'' {
            in_q = Some(b[k]);
        } else if b[k] == b'(' || b[k] == b'[' {
            depth += 1;
        } else if b[k] == b')' || b[k] == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 && b[k] == b')' {
                return (k + 1 == b.len()).then_some(fname);
            }
        }
        k += 1;
    }
    None
}

/// Rule Q: For unprototyped weak extern calls declared with empty `()`, strip same-width integer
/// casts (e.g. `(uint32_t)i32` / `(int32_t)u32` / `(uint64_t)i64`) and, on 64-bit targets,
/// redundant object-pointer or `(uintptr_t)`/`(uint64_t)` casts on pointer or 64-bit args.
pub(super) fn strip_unprototyped_call_arg_casts(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
) -> String {
    let mut out = input.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let bytes = out.as_bytes();
        let mut i = search_from;
        let mut found_open: Option<(usize, bool)> = None;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            if let Some(q) = in_q {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                in_q = Some(bytes[i]);
                i += 1;
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let before = out[..start].trim_end();
                if !before.ends_with('.') && !before.ends_with("->") {
                    let rest = out[i..].trim_start();
                    let cname = &out[start..i];
                    let is_unproto = unprototyped_externs.contains(cname);
                    let is_typed_vptr_libc = matches!(
                        cname,
                        "setsockopt"
                            | "getsockopt"
                            | "send"
                            | "recv"
                            | "sendto"
                            | "recvfrom"
                            | "read"
                            | "write"
                            | "memcpy"
                            | "memmove"
                            | "memset"
                            | "memcmp"
                    );
                    if rest.starts_with('(') && (is_unproto || is_typed_vptr_libc) {
                        let open_idx = i + (out[i..].len() - rest.len());
                        found_open = Some((open_idx, is_unproto));
                        break;
                    }
                }
                continue;
            }
            if bytes[i] == b'(' {
                let before = out[..i].trim_end();
                if before.ends_with("))") {
                    let mut bd = 0usize;
                    let mut group_start = None;
                    for j in (0..before.len()).rev() {
                        if before.as_bytes()[j] == b')' {
                            bd += 1;
                        } else if before.as_bytes()[j] == b'(' {
                            bd -= 1;
                            if bd == 0 {
                                group_start = Some(j);
                                break;
                            }
                        }
                    }
                    if let Some(gs) = group_start
                        && before[gs..].contains("(*)())")
                    {
                        found_open = Some((i, true));
                        break;
                    }
                }
            }
            i += 1;
        }
        let Some((open_idx, is_unproto_call)) = found_open else {
            break;
        };
        let mut depth = 0usize;
        let mut in_q: Option<u8> = None;
        let mut close_idx = None;
        let mut commas = Vec::new();
        let b = out.as_bytes();
        let mut k = open_idx;
        while k < b.len() {
            if let Some(q) = in_q {
                if b[k] == b'\\' && k + 1 < b.len() {
                    k += 2;
                    continue;
                }
                if b[k] == q {
                    in_q = None;
                }
                k += 1;
                continue;
            }
            if b[k] == b'"' || b[k] == b'\'' {
                in_q = Some(b[k]);
            } else if b[k] == b'(' || b[k] == b'[' {
                depth += 1;
            } else if b[k] == b')' || b[k] == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 && b[k] == b')' {
                    close_idx = Some(k);
                    break;
                }
            } else if b[k] == b',' && depth == 1 {
                commas.push(k);
            }
            k += 1;
        }
        let Some(cidx) = close_idx else {
            search_from = open_idx + 1;
            continue;
        };
        let mut spans = Vec::new();
        let mut arg_start = open_idx + 1;
        for cpos in commas {
            spans.push((arg_start, cpos));
            arg_start = cpos + 1;
        }
        spans.push((arg_start, cidx));
        let mut new_args: Vec<String> = spans.iter().map(|&(s, e)| out[s..e].to_owned()).collect();
        let mut changed_here = false;
        for arg_s in &mut new_args {
            let trimmed = arg_s.trim();
            if let Some((cast_ty, inner_raw)) = parse_full_cast(trimmed)
                && !cast_ty.contains("(*)")
            {
                let inner = crate::hir::printer::strip_outer_parens(inner_raw).trim();
                let addr_of_nonfn = inner.strip_prefix('&').is_some_and(|tgt| {
                    let t = crate::hir::printer::strip_outer_parens(tgt).trim();
                    let ity_t = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        t,
                        var_c_types,
                        field_types,
                    );
                    ity_t.as_deref().is_some_and(|ty| !ty.contains("(*)"))
                });
                let ity_opt = if addr_of_nonfn {
                    Some("void *".to_owned())
                } else {
                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        inner,
                        var_c_types,
                        field_types,
                    )
                };
                if let Some(ity) = ity_opt {
                    let c_trimmed = cast_ty.trim();
                    let i_trimmed = ity.trim();
                    let ity_is_nonfn_ptr =
                        crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                            && !ity.contains("(*)");
                    let same_width_int = !matches!(c_trimmed, "bool" | "_Bool")
                        && !matches!(i_trimmed, "bool" | "_Bool" | "float" | "double")
                        && !ity.starts_with("struct ")
                        && !ity.starts_with("union ")
                        && !crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                        && matches!(
                            (
                                crate::ssa_decompile::types_structs::scalar_c_int_bits(c_trimmed),
                                crate::ssa_decompile::types_structs::scalar_c_int_bits(&ity),
                            ),
                            (Some((b1, _)), Some((b2, _))) if b1 == b2 && matches!(b1, 32 | 64)
                        );
                    let ptr_on_ptr =
                        crate::ssa_decompile::types_structs::is_pointer_c_type(c_trimmed)
                            && !c_trimmed.contains("(*)")
                            && ity_is_nonfn_ptr;
                    let ptr_on_64 = pointer_bytes == 8
                        && (ptr_on_ptr
                            || (matches!(
                                c_trimmed,
                                "uintptr_t" | "uint64_t" | "int64_t" | "intptr_t"
                            ) && (ity_is_nonfn_ptr
                                || (!matches!(i_trimmed, "bool" | "_Bool" | "float" | "double")
                                    && crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                        &ity,
                                    )
                                    .is_some_and(|(b, _)| b == 64)))));
                    let ptr_of_64_int = pointer_bytes == 8
                        && crate::ssa_decompile::types_structs::is_pointer_c_type(c_trimmed)
                        && !c_trimmed.contains("(*)")
                        && !ity_is_nonfn_ptr
                        && !matches!(i_trimmed, "bool" | "_Bool" | "float" | "double")
                        && !ity.starts_with("struct ")
                        && !ity.starts_with("union ")
                        && crate::ssa_decompile::types_structs::scalar_c_int_bits(&ity)
                            .is_some_and(|(b, _)| b == 64);
                    let narrow_to_32_promo = matches!(c_trimmed, "uint32_t" | "int32_t")
                        && matches!(
                            i_trimmed,
                            "uint8_t" | "int8_t" | "uint16_t" | "int16_t" | "bool" | "_Bool"
                        );
                    let allow_strip = if is_unproto_call {
                        same_width_int
                            || ptr_on_ptr
                            || ptr_on_64
                            || ptr_of_64_int
                            || narrow_to_32_promo
                    } else {
                        ptr_on_ptr
                    };
                    if allow_strip {
                        let replacement = if inner.contains(',') {
                            inner_raw.trim()
                        } else {
                            inner
                        };
                        *arg_s = replacement.to_owned();
                        changed_here = true;
                        continue;
                    }
                }
            }
            if pointer_bytes == 8 && trimmed.contains("(uintptr_t)") && !trimmed.contains(',') {
                for byte_pty in [
                    "uint8_t *",
                    "int8_t *",
                    "char *",
                    "const uint8_t *",
                    "const int8_t *",
                    "const char *",
                ] {
                    if let Some(rebuilt) =
                        simplify_byte_ptr_arith_cast(byte_pty, trimmed, var_c_types, field_types)
                        && rebuilt.matches("(uintptr_t)").count()
                            < trimmed.matches("(uintptr_t)").count()
                        && !rebuilt.starts_with('(')
                    {
                        *arg_s = rebuilt;
                        changed_here = true;
                        break;
                    }
                }
            }
        }
        if changed_here {
            let joined = new_args
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let t = s.trim();
                    if idx == 0 {
                        t.to_owned()
                    } else {
                        format!(" {t}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            let mut rebuilt = String::with_capacity(out.len());
            rebuilt.push_str(&out[..open_idx + 1]);
            rebuilt.push_str(&joined);
            rebuilt.push_str(&out[cidx..]);
            out = rebuilt;
        }
        search_from = open_idx + 1;
    }
    out
}

pub(super) fn simplify_byte_ptr_arith_cast(
    target_ptr_ty: &str,
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    fn collect_additive_terms(s: &str, neg: bool, out: &mut Vec<(bool, String)>) -> bool {
        let s_trim = s.trim();
        let t = crate::hir::printer::strip_outer_parens(s_trim).trim();
        if t.is_empty() || t.starts_with('-') {
            return false;
        }
        let was_paren = t.len() < s_trim.len();
        let b = t.as_bytes();
        let mut d = 0usize;
        let mut in_q: Option<u8> = None;
        let mut splits: Vec<(usize, u8)> = Vec::new();
        let mut has_low_op = false;
        let mut i = 0usize;
        while i < b.len() {
            if let Some(q) = in_q {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            match b[i] {
                b'"' | b'\'' => in_q = Some(b[i]),
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                b'+' | b'-'
                    if d == 0
                        && i > 0
                        && i + 1 < b.len()
                        && b[i - 1] == b' '
                        && b[i + 1] == b' ' =>
                {
                    splits.push((i, b[i]));
                }
                b'<' | b'=' | b'&' | b'|' | b'^' | b'?' | b':' | b',' if d == 0 => {
                    has_low_op = true;
                }
                b'>' if d == 0 && !(i > 0 && b[i - 1] == b'-') => {
                    has_low_op = true;
                }
                _ => {}
            }
            i += 1;
        }
        if splits.is_empty() {
            if has_low_op && !was_paren {
                return false;
            }
            out.push((neg, t.to_owned()));
            return true;
        }
        if has_low_op {
            return false;
        }
        let mut prev = 0usize;
        for (idx, &(pos, op)) in splits.iter().enumerate() {
            let sub_neg = if idx == 0 {
                neg
            } else {
                neg ^ (splits[idx - 1].1 == b'-')
            };
            if !collect_additive_terms(&t[prev..pos], sub_neg, out) {
                return false;
            }
            prev = pos + 1;
            if idx + 1 == splits.len()
                && !collect_additive_terms(&t[prev..], neg ^ (op == b'-'), out)
            {
                return false;
            }
        }
        true
    }

    let mut terms: Vec<(bool, String)> = Vec::new();
    if !collect_additive_terms(expr, false, &mut terms) || !(2..=12).contains(&terms.len()) {
        return None;
    }

    let mut ptr_slot: Option<(usize, String)> = None;
    for (idx, (is_sub, term)) in terms.iter().enumerate() {
        let tt = crate::hir::printer::strip_outer_parens(term).trim();
        if let Some((cty, inner_raw)) = parse_full_cast(tt)
            && matches!(cty.trim(), "uintptr_t" | "uint64_t")
        {
            let inner = crate::hir::printer::strip_outer_parens(inner_raw).trim();
            if let Some(ity) = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                inner,
                var_c_types,
                field_types,
            ) && crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                && !ity.contains("(*)")
            {
                if *is_sub || ptr_slot.is_some() {
                    return None;
                }
                let repl = if norm_c_cast_name(&ity) == norm_c_cast_name(target_ptr_ty) {
                    if inner.contains(' ') {
                        format!("({inner})")
                    } else {
                        inner.to_owned()
                    }
                } else if inner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '>'))
                {
                    format!("({target_ptr_ty}){inner}")
                } else {
                    format!("({target_ptr_ty})({inner})")
                };
                ptr_slot = Some((idx, repl));
                continue;
            }
        }
        // Reject any other term that could be a pointer or unknown without safe integer form.
        if let Some(ity) = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            tt,
            var_c_types,
            field_types,
        ) {
            if crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                || ity.starts_with("struct ")
                || ity.starts_with("union ")
            {
                return None;
            }
        } else if parse_any_nonneg_u64_lit(tt).is_none()
            && !tt.contains(['*', '/', '%', '&', '|', '^'])
            && !tt.contains("<<")
            && !tt.contains(">>")
        {
            return None;
        }
    }

    let (ptr_idx, ptr_repl) = ptr_slot?;
    // Emit the pointer term first, followed by `+ term` / `- term` so pointer + int stays well-typed in C11.
    let mut out = ptr_repl;
    for (idx, (is_sub, term)) in terms.into_iter().enumerate() {
        if idx == ptr_idx {
            continue;
        }
        let op = if is_sub { " - " } else { " + " };
        out.push_str(op);
        let tt = crate::hir::printer::strip_outer_parens(&term).trim();
        if tt.contains(' ') {
            out.push('(');
            out.push_str(tt);
            out.push(')');
        } else {
            out.push_str(tt);
        }
    }
    Some(out)
}

pub(super) fn is_ull_ul_lit(tok: &str) -> bool {
    let c = tok.trim().strip_prefix('~').unwrap_or(tok.trim()).trim();
    let core = c
        .strip_suffix("ULL")
        .or_else(|| c.strip_suffix("ull"))
        .or_else(|| c.strip_suffix("UL"))
        .or_else(|| c.strip_suffix("ul"));
    let Some(core) = core else {
        return false;
    };
    if let Some(hex) = core.strip_prefix("0x").or_else(|| core.strip_prefix("0X")) {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit())
    }
}

pub(super) fn unwrap_paren_around_single_cast(input: &str) -> String {
    let mut current = input.to_owned();
    loop {
        let mut out = String::with_capacity(current.len());
        let b = current.as_bytes();
        let mut i = 0usize;
        let mut changed = false;
        while i < b.len() {
            if b[i] == b'"' || b[i] == b'\'' {
                let q = b[i];
                out.push(q as char);
                i += 1;
                while i < b.len() {
                    let ch = b[i];
                    out.push(ch as char);
                    i += 1;
                    if ch == b'\\' && i < b.len() {
                        out.push(b[i] as char);
                        i += 1;
                        continue;
                    }
                    if ch == q {
                        break;
                    }
                }
                continue;
            }
            if b[i] == b'(' {
                let mut d = 1usize;
                let mut in_q: Option<u8> = None;
                let mut j = i + 1;
                let mut close_pos = None;
                while j < b.len() {
                    let ch = b[j];
                    if let Some(q) = in_q {
                        if ch == b'\\' && j + 1 < b.len() {
                            j += 2;
                            continue;
                        }
                        if ch == q {
                            in_q = None;
                        }
                    } else if ch == b'"' || ch == b'\'' {
                        in_q = Some(ch);
                    } else if ch == b'(' {
                        d += 1;
                    } else if ch == b')' {
                        d -= 1;
                        if d == 0 {
                            close_pos = Some(j);
                            break;
                        }
                    }
                    j += 1;
                }
                if let Some(cpos) = close_pos {
                    let inner_t = current[i + 1..cpos].trim();
                    let before_t = out.trim_end();
                    let after_t = current[cpos + 1..].trim_start();
                    let before_bad = before_t.ends_with("++")
                        || before_t.ends_with("--")
                        || before_t.chars().next_back().is_some_and(|ch| {
                            ch.is_ascii_alphanumeric()
                                || matches!(ch, '_' | ')' | ']' | '*' | '&' | '~' | '!')
                        });
                    let after_bad = after_t.starts_with(['[', '.', '('])
                        || after_t.starts_with("->")
                        || after_t.starts_with("++")
                        || after_t.starts_with("--");
                    if !before_bad
                        && !after_bad
                        && inner_t.starts_with('(')
                        && parse_full_cast(inner_t).is_some()
                    {
                        out.push_str(inner_t);
                        i = cpos + 1;
                        changed = true;
                        continue;
                    }
                }
            }
            out.push(b[i] as char);
            i += 1;
        }
        current = out;
        if !changed {
            break;
        }
    }
    current
}

pub(super) fn is_small_nonneg_ternary(inner: &str) -> bool {
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut q_pos = None;
    let mut colon_pos = None;
    let mut tern_depth = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = in_q {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_q = Some(ch);
        } else if matches!(ch, b'(' | b'[') {
            depth += 1;
        } else if matches!(ch, b')' | b']') {
            depth = depth.saturating_sub(1);
        } else if depth == 0 {
            if ch == b'?' {
                if q_pos.is_none() {
                    q_pos = Some(i);
                }
                tern_depth += 1;
            } else if ch == b':' {
                if tern_depth == 0 {
                    return false;
                }
                tern_depth -= 1;
                if tern_depth == 0 && colon_pos.is_none() {
                    colon_pos = Some(i);
                }
            }
        }
        i += 1;
    }
    let (Some(qp), Some(cp)) = (q_pos, colon_pos) else {
        return false;
    };
    if tern_depth != 0 {
        return false;
    }
    let true_br = crate::hir::printer::strip_outer_parens(t[qp + 1..cp].trim()).trim();
    let false_br = crate::hir::printer::strip_outer_parens(t[cp + 1..].trim()).trim();
    parse_small_nonneg_int_lit(true_br).is_some() && parse_small_nonneg_int_lit(false_br).is_some()
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn simplify_casts_in_c_text(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    ret_c_type: Option<&str>,
    void_ptr_externs: &BTreeSet<String>,
    int_returning_externs: &BTreeSet<String>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
    allow_const_strip: bool,
    is_little_endian: bool,
) -> String {
    if !input.contains('(') {
        if !input.contains('=')
            && !input.contains(" << ")
            && !input.contains('<')
            && !input.contains('>')
        {
            return input.to_owned();
        }
        let res = simplify_top_level_assign_stmt(
            input,
            var_c_types,
            field_types,
            void_ptr_externs,
            int_returning_externs,
            unprototyped_externs,
        );
        return enforce_c11_uintptr_cast_hygiene(&res, var_c_types, field_types);
    }
    let mut current = unwrap_single_ident_parens(input, var_c_types);
    for _pass in 0..4 {
        if !current.contains('(') {
            break;
        }
        if current.contains("((") {
            current = unwrap_paren_around_single_cast(&current);
        }
        let mut out = String::with_capacity(current.len());
        let bytes = current.as_bytes();
        let mut i = 0usize;
        let mut changed = false;

        while i < bytes.len() {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                out.push(q as char);
                i += 1;
                while i < bytes.len() {
                    let b = bytes[i];
                    out.push(b as char);
                    i += 1;
                    if b == b'\\' && i < bytes.len() {
                        out.push(bytes[i] as char);
                        i += 1;
                        continue;
                    }
                    if b == q {
                        break;
                    }
                }
                continue;
            }
            // Rule B2: `*(T *)&ident -> ident` when `ident` is a non-array scalar/ptr with exact normalized type `T`.
            if bytes[i] == b'*' {
                let before = out.trim_end();
                let before_allows_deref = before.is_empty()
                    || before.ends_with([
                        '=', '(', '[', ',', ';', ':', '?', '!', '~', '&', '|', '^', '+', '-', '*',
                        '/', '%', '<', '>', '{', '}',
                    ])
                    || before.ends_with("return")
                    || before.ends_with("case")
                    || before.ends_with("else");
                let after_star = current[i + 1..].trim_start();
                let star_ws = current[i + 1..].len() - after_star.len();
                let open_pos = i + 1 + star_ws;
                if before_allows_deref
                    && current.as_bytes().get(open_pos) == Some(&b'(')
                    && let Some(close_rel) = current[open_pos + 1..].find(')')
                    && close_rel > 0
                    && close_rel <= 64
                {
                    let cty = current[open_pos + 1..open_pos + 1 + close_rel].trim();
                    let after_cast_start = open_pos + 1 + close_rel + 1;
                    let after_trim_ws = current[after_cast_start..].trim_start();
                    let op_start = after_cast_start
                        + (current[after_cast_start..].len() - after_trim_ws.len());
                    if is_valid_cast_type(cty)
                        && !cty.contains("(*)")
                        && let Some(pointee_raw) = cty.strip_suffix('*')
                        && let Some(op_end) = parse_simple_cast_operand_end(&current, op_start)
                    {
                        let pointee = pointee_raw.trim();
                        let inner =
                            crate::hir::printer::strip_outer_parens(&current[op_start..op_end])
                                .trim();
                        if !matches!(pointee, "void" | "const void")
                            && let Some(after_amp) = inner.strip_prefix('&')
                            && !inner.starts_with("&&")
                        {
                            let ident = after_amp.trim();
                            let valid_ident = !ident.is_empty()
                                && (ident.as_bytes()[0].is_ascii_alphabetic()
                                    || ident.starts_with('_'));
                            if valid_ident
                                && ident
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                                && let Some(vty) = var_c_types.get(ident)
                            {
                                let tail = current[op_end..].trim_start();
                                let is_1d_array = vty.contains('[') && !vty.contains("][");
                                let same_non_array = !vty.contains('[')
                                    && norm_c_cast_name(vty) == norm_c_cast_name(pointee);
                                // Rule B2-ext3: `*(T *)(&g_HEX) -> g_HEX[0]` when `g_HEX` is typed `T *` (from array decl).
                                if ident.starts_with("g_")
                                    && !vty.contains('[')
                                    && norm_c_cast_name(vty) == norm_c_cast_name(cty)
                                    && !before.ends_with('&')
                                    && !tail.starts_with(['[', '.', '('])
                                    && !tail.starts_with("->")
                                    && !tail.starts_with("++")
                                    && !tail.starts_with("--")
                                {
                                    out.push_str(ident);
                                    out.push_str("[0]");
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                let is_pure_assign_lhs = before.is_empty()
                                    && tail.starts_with('=')
                                    && !tail.starts_with("==");
                                let is_any_assign_or_inc = !tail.starts_with("==")
                                    && (tail.starts_with('=')
                                        || tail.starts_with("+=")
                                        || tail.starts_with("-=")
                                        || tail.starts_with("*=")
                                        || tail.starts_with("/=")
                                        || tail.starts_with("%=")
                                        || tail.starts_with("&=")
                                        || tail.starts_with("|=")
                                        || tail.starts_with("^=")
                                        || tail.starts_with("<<=")
                                        || tail.starts_with(">>=")
                                        || tail.starts_with("++")
                                        || tail.starts_with("--"))
                                    || before.ends_with("++")
                                    || before.ends_with("--");
                                let same_int_width = !vty.contains('[')
                                    && !matches!(vty.trim(), "bool" | "_Bool")
                                    && !matches!(pointee.trim(), "bool" | "_Bool")
                                    && matches!(
                                        (
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(vty),
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                                pointee,
                                            ),
                                        ),
                                        (Some((vb, _)), Some((pb, _))) if vb == pb
                                    );
                                let lhs_same_width_pun = is_pure_assign_lhs && same_int_width;
                                let same_elem_array = is_1d_array
                                    && !matches!(pointee.trim(), "bool" | "_Bool")
                                    && vty.split('[').next().is_some_and(|elem_ty| {
                                        norm_c_cast_name(elem_ty.trim())
                                            == norm_c_cast_name(pointee)
                                    });
                                if same_non_array || lhs_same_width_pun {
                                    out.push_str(ident);
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                if same_elem_array {
                                    out.push_str(ident);
                                    out.push_str("[0]");
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                // Rule B2-ext2: RHS same-width integer punning `*(SameWidthIntT *)&scalar_local -> (SameWidthIntT)scalar_local`.
                                if same_int_width
                                    && !is_any_assign_or_inc
                                    && !before.ends_with('&')
                                    && !tail.starts_with(['[', '.', '('])
                                    && !tail.starts_with("->")
                                {
                                    let repl = format!("({pointee}){ident}");
                                    if needs_parens_around_unwrapped(
                                        &repl,
                                        before,
                                        &current[op_end..],
                                    ) {
                                        out.push('(');
                                        out.push_str(&repl);
                                        out.push(')');
                                    } else {
                                        out.push_str(&repl);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            if bytes[i] == b'(' {
                let before = out.trim_end();
                let before_allows_cast = before.is_empty()
                    || before.ends_with([
                        '=', '(', '[', ',', ';', ':', '?', '!', '~', '&', '|', '^', '+', '-', '*',
                        '/', '%', '<', '>', '{', '}',
                    ])
                    || before.ends_with("return")
                    || before.ends_with("case")
                    || before.ends_with("else");
                if before_allows_cast
                    && let Some(close_rel) = current[i + 1..].find(')')
                    && close_rel > 0
                    && close_rel <= 64
                {
                    let cty = current[i + 1..i + 1 + close_rel].trim();
                    let after_cast_start = i + 1 + close_rel + 1;
                    let after_trim_ws = current[after_cast_start..].trim_start();
                    let ws_len = current[after_cast_start..].len() - after_trim_ws.len();
                    let op_start = after_cast_start + ws_len;
                    if is_valid_cast_type(cty)
                        && let Some(op_end) = parse_simple_cast_operand_end(&current, op_start)
                    {
                        let op_raw = &current[op_start..op_end];
                        let after = &current[op_end..];
                        let is_ptr_cast =
                            crate::ssa_decompile::types_structs::is_pointer_c_type(cty);
                        let is_deref_cast = is_ptr_cast && before.ends_with('*');
                        let ptr_arith_adj = is_ptr_cast
                            && ((before.ends_with('+') && !before.ends_with("++"))
                                || (before.ends_with('-')
                                    && !before.ends_with("--")
                                    && !before.ends_with("->"))
                                || (after.trim_start().starts_with('+')
                                    && !after.trim_start().starts_with("++"))
                                || (after.trim_start().starts_with('-')
                                    && !after.trim_start().starts_with("--")
                                    && !after.trim_start().starts_with("->")));
                        let inner = crate::hir::printer::strip_outer_parens(op_raw).trim();

                        if !before.ends_with("sizeof") {
                            // Rule P: `(uintptr_t)p1 OP (uintptr_t)p2` -> `p1 OP p2` for compatible pointers.
                            if !is_deref_cast
                                && matches!(cty, "uintptr_t" | "uint64_t")
                                && !before.ends_with("==")
                                && !before.ends_with("!=")
                                && !before.ends_with("<=")
                                && !before.ends_with(">=")
                                && (before.is_empty()
                                    || before.ends_with([
                                        '=', '(', ',', ';', ':', '?', '&', '|', '^', '!',
                                    ])
                                    || before.ends_with("return")
                                    || before.ends_with("case")
                                    || before.ends_with("else"))
                            {
                                let after_t = after.trim_start();
                                let cmp_info = if let Some(rest) = after_t.strip_prefix("==") {
                                    Some(("==", rest))
                                } else if let Some(rest) = after_t.strip_prefix("!=") {
                                    Some(("!=", rest))
                                } else if let Some(rest) = after_t.strip_prefix("<=") {
                                    Some(("<=", rest))
                                } else if let Some(rest) = after_t.strip_prefix(">=") {
                                    Some((">=", rest))
                                } else if let Some(rest) =
                                    after_t.strip_prefix('<').filter(|r| !r.starts_with('<'))
                                {
                                    Some(("<", rest))
                                } else {
                                    after_t
                                        .strip_prefix('>')
                                        .filter(|r| !r.starts_with('>'))
                                        .map(|rest| (">", rest))
                                };
                                if let Some((cmp_op, rest_after_cmp)) = cmp_info {
                                    let rhs_t = rest_after_cmp.trim_start();
                                    let rhs_ws = rest_after_cmp.len() - rhs_t.len();
                                    let rhs_start_idx = op_end
                                        + (after.len() - after_t.len())
                                        + cmp_op.len()
                                        + rhs_ws;
                                    if current.as_bytes().get(rhs_start_idx) == Some(&b'(')
                                        && let Some(rhs_close_rel) =
                                            current[rhs_start_idx + 1..].find(')')
                                        && rhs_close_rel > 0
                                        && rhs_close_rel <= 64
                                    {
                                        let rhs_cty = current
                                            [rhs_start_idx + 1..rhs_start_idx + 1 + rhs_close_rel]
                                            .trim();
                                        let rhs_after_cast = rhs_start_idx + 1 + rhs_close_rel + 1;
                                        let rhs_trim_ws = current[rhs_after_cast..].trim_start();
                                        let rhs_op_start = rhs_after_cast
                                            + (current[rhs_after_cast..].len() - rhs_trim_ws.len());
                                        if matches!(rhs_cty, "uintptr_t" | "uint64_t")
                                            && let Some(rhs_op_end) = parse_simple_cast_operand_end(
                                                &current,
                                                rhs_op_start,
                                            )
                                        {
                                            let rhs_after = &current[rhs_op_end..];
                                            let rhs_after_t = rhs_after.trim_start();
                                            let rhs_after_ok = rhs_after_t.is_empty()
                                                || rhs_after_t.starts_with([
                                                    ')', ',', ';', ':', '?', '&', '|', '^',
                                                ]);
                                            let rhs_inner =
                                                crate::hir::printer::strip_outer_parens(
                                                    &current[rhs_op_start..rhs_op_end],
                                                )
                                                .trim();
                                            let (lhs_emit, ity1) = if let Some(g) =
                                                unwrap_rodata_addr_of(inner, var_c_types)
                                            {
                                                (g, Some("const uint8_t *".to_owned()))
                                            } else if let Some(arr) = inner
                                                .strip_prefix('&')
                                                .filter(|s| !s.starts_with('&'))
                                                .map(str::trim)
                                                .filter(|a| {
                                                    var_c_types.get(*a).is_some_and(|t| {
                                                        t.contains('[')
                                                            && !t.contains("][")
                                                            && (t.starts_with("uint8_t[")
                                                                || t.starts_with("int8_t[")
                                                                || t.starts_with("char["))
                                                    })
                                                })
                                            {
                                                let at = var_c_types.get(arr).unwrap();
                                                let elem_ptr = if at.starts_with("char[") {
                                                    "char *"
                                                } else if at.starts_with("int8_t[") {
                                                    "int8_t *"
                                                } else {
                                                    "uint8_t *"
                                                };
                                                (arr, Some(elem_ptr.to_owned()))
                                            } else {
                                                (
                                                    inner,
                                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                        inner,
                                                        var_c_types,
                                                        field_types,
                                                    ),
                                                )
                                            };
                                            let (rhs_emit, ity2) = if let Some(g) =
                                                unwrap_rodata_addr_of(rhs_inner, var_c_types)
                                            {
                                                (g, Some("const uint8_t *".to_owned()))
                                            } else if let Some(arr) = rhs_inner
                                                .strip_prefix('&')
                                                .filter(|s| !s.starts_with('&'))
                                                .map(str::trim)
                                                .filter(|a| {
                                                    var_c_types.get(*a).is_some_and(|t| {
                                                        t.contains('[')
                                                            && !t.contains("][")
                                                            && (t.starts_with("uint8_t[")
                                                                || t.starts_with("int8_t[")
                                                                || t.starts_with("char["))
                                                    })
                                                })
                                            {
                                                let at = var_c_types.get(arr).unwrap();
                                                let elem_ptr = if at.starts_with("char[") {
                                                    "char *"
                                                } else if at.starts_with("int8_t[") {
                                                    "int8_t *"
                                                } else {
                                                    "uint8_t *"
                                                };
                                                (arr, Some(elem_ptr.to_owned()))
                                            } else {
                                                (
                                                    rhs_inner,
                                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                        rhs_inner,
                                                        var_c_types,
                                                        field_types,
                                                    ),
                                                )
                                            };
                                            if rhs_after_ok
                                                && let (Some(ity1), Some(ity2)) = (ity1, ity2)
                                                && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                                    &ity1,
                                                )
                                                && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                                    &ity2,
                                                )
                                                && !ity1.contains("(*)")
                                                && !ity2.contains("(*)")
                                            {
                                                let n1 = norm_c_cast_name(&ity1);
                                                let n2 = norm_c_cast_name(&ity2);
                                                let b1 = n1.trim_start_matches("const ").trim();
                                                let b2 = n2.trim_start_matches("const ").trim();
                                                let compat = if matches!(cmp_op, "==" | "!=") {
                                                    b1 == b2 || b1 == "void *" || b2 == "void *"
                                                } else {
                                                    b1 == b2 && b1 != "void *"
                                                };
                                                if compat {
                                                    let lhs_cmp_after = format!(" {cmp_op} ");
                                                    if needs_parens_around_unwrapped(
                                                        lhs_emit,
                                                        before,
                                                        &lhs_cmp_after,
                                                    ) {
                                                        out.push('(');
                                                        out.push_str(lhs_emit);
                                                        out.push(')');
                                                    } else {
                                                        out.push_str(lhs_emit);
                                                    }
                                                    out.push(' ');
                                                    out.push_str(cmp_op);
                                                    out.push(' ');
                                                    if needs_parens_around_unwrapped(
                                                        rhs_emit,
                                                        " ",
                                                        rhs_after,
                                                    ) {
                                                        out.push('(');
                                                        out.push_str(rhs_emit);
                                                        out.push(')');
                                                    } else {
                                                        out.push_str(rhs_emit);
                                                    }
                                                    i = rhs_op_end;
                                                    changed = true;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Rule C: `(uintptr_t)(ptr) == 0` / `!= 0` -> `ptr == 0` / `!= 0`.
                            if !is_deref_cast {
                                let after_t = after.trim_start();
                                let before_null_cmp = (before.ends_with("0 ==")
                                    || before.ends_with("0 !="))
                                    && matches!(cty, "uintptr_t" | "uint64_t");
                                let after_null_cmp = (after_t.starts_with("== 0")
                                    || after_t.starts_with("!= 0"))
                                    && matches!(cty, "uintptr_t" | "uint64_t");
                                if (before_null_cmp || after_null_cmp)
                                    && let Some(ity) =
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            inner,
                                            var_c_types,
                                            field_types,
                                        )
                                    && crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule R: `(uintptr_t)p1 - (uintptr_t)p2` -> `p1 - p2` for matching 1-byte pointers.
                            if !is_deref_cast
                                && matches!(cty, "uintptr_t" | "uint64_t")
                                && !before.ends_with(['/', '%', '*', '-', '+', '<', '>', '~', '!'])
                                && !before.ends_with("<<")
                                && !before.ends_with(">>")
                                && (before.is_empty()
                                    || before.ends_with(['=', '(', ',', ';', ':', '?'])
                                    || before.ends_with("return"))
                            {
                                let after_t = after.trim_start();
                                if let Some(rest_after_minus) = after_t
                                    .strip_prefix('-')
                                    .filter(|r| !r.starts_with('-') && !r.starts_with('>'))
                                {
                                    let rhs_t = rest_after_minus.trim_start();
                                    let rhs_ws = rest_after_minus.len() - rhs_t.len();
                                    let rhs_start_idx =
                                        op_end + (after.len() - after_t.len()) + 1 + rhs_ws;
                                    if current.as_bytes().get(rhs_start_idx) == Some(&b'(')
                                        && let Some(rhs_close_rel) =
                                            current[rhs_start_idx + 1..].find(')')
                                        && rhs_close_rel > 0
                                        && rhs_close_rel <= 64
                                    {
                                        let rhs_cty = current
                                            [rhs_start_idx + 1..rhs_start_idx + 1 + rhs_close_rel]
                                            .trim();
                                        let rhs_after_cast = rhs_start_idx + 1 + rhs_close_rel + 1;
                                        let rhs_trim_ws = current[rhs_after_cast..].trim_start();
                                        let rhs_op_start = rhs_after_cast
                                            + (current[rhs_after_cast..].len() - rhs_trim_ws.len());
                                        if matches!(rhs_cty, "uintptr_t" | "uint64_t")
                                            && let Some(rhs_op_end) = parse_simple_cast_operand_end(
                                                &current,
                                                rhs_op_start,
                                            )
                                        {
                                            let rhs_after = &current[rhs_op_end..];
                                            let rhs_after_t = rhs_after.trim_start();
                                            let outer_cmp_or_div =
                                                rhs_after_t.strip_prefix(')').is_some_and(|tail| {
                                                    let t = tail.trim_start();
                                                    t.starts_with(['<', '>', '/', '%'])
                                                });
                                            let rhs_after_ok = !outer_cmp_or_div
                                                && (rhs_after_t.is_empty()
                                                    || rhs_after_t.starts_with([')', ',', ';']));
                                            let rhs_inner =
                                                crate::hir::printer::strip_outer_parens(
                                                    &current[rhs_op_start..rhs_op_end],
                                                )
                                                .trim();
                                            if rhs_after_ok
                                                && let Some(ity1) =
                                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                        inner,
                                                        var_c_types,
                                                        field_types,
                                                    )
                                                && let Some(ity2) =
                                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                        rhs_inner,
                                                        var_c_types,
                                                        field_types,
                                                    )
                                            {
                                                let n1 = norm_c_cast_name(&ity1);
                                                let n2 = norm_c_cast_name(&ity2);
                                                let b1 = n1.strip_prefix("const ").unwrap_or(&n1).trim();
                                                let b2 = n2.strip_prefix("const ").unwrap_or(&n2).trim();
                                                if b1 == b2
                                                    && matches!(
                                                        b1,
                                                        "uint8_t *" | "int8_t *" | "char *"
                                                    )
                                                {
                                                    if needs_parens_around_unwrapped(
                                                        inner,
                                                        before,
                                                        " - ",
                                                    ) {
                                                        out.push('(');
                                                        out.push_str(inner);
                                                        out.push(')');
                                                    } else {
                                                        out.push_str(inner);
                                                    }
                                                    out.push_str(" - ");
                                                    if needs_parens_around_unwrapped(
                                                        rhs_inner,
                                                        " ",
                                                        rhs_after,
                                                    ) {
                                                        out.push('(');
                                                        out.push_str(rhs_inner);
                                                        out.push(')');
                                                    } else {
                                                        out.push_str(rhs_inner);
                                                    }
                                                    i = rhs_op_end;
                                                    changed = true;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Rule A: Nested cast chains `(Outer)((Inner)x)` when no pointer-arith hazard.
                            if let Some((inner_ty, inner_body)) = parse_full_cast(op_raw) {
                                let same_ty = norm_c_cast_name(cty) == norm_c_cast_name(inner_ty);
                                let both_ptr = is_ptr_cast
                                    && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                        inner_ty,
                                    )
                                    && !inner_ty.contains("(*)");
                                let ptr_of_uptr = is_ptr_cast
                                    && !cty.contains("(*)")
                                    && !ptr_arith_adj
                                    && matches!(
                                        inner_ty.trim(),
                                        "uintptr_t" | "uint64_t" | "int64_t" | "intptr_t"
                                    )
                                    && (pointer_bytes == 8
                                        || matches!(
                                            inner_ty.trim(),
                                            "uintptr_t" | "intptr_t"
                                        ))
                                    && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        crate::hir::printer::strip_outer_parens(inner_body).trim(),
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| {
                                        let tt = t.trim();
                                        (crate::ssa_decompile::types_structs::is_pointer_c_type(
                                            tt,
                                        ) && !tt.contains("(*)"))
                                            || matches!(
                                                tt,
                                                "uint64_t"
                                                    | "int64_t"
                                                    | "uintptr_t"
                                                    | "size_t"
                                                    | "intptr_t"
                                            )
                                    });
                                let u128_of_uint = !is_deref_cast
                                    && cty.trim() == "unsigned __int128"
                                    && matches!(
                                        inner_ty.trim(),
                                        "uint64_t"
                                            | "uintptr_t"
                                            | "size_t"
                                            | "uint32_t"
                                            | "uint16_t"
                                            | "uint8_t"
                                    )
                                    && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        crate::hir::printer::strip_outer_parens(inner_body).trim(),
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| {
                                        let in_bits =
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                                inner_ty,
                                            )
                                            .map_or(0, |(b, _)| b);
                                        !crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                            && crate::ssa_decompile::types_structs::scalar_c_int_bits(&t)
                                                .is_some_and(|(b, s)| !s && b <= in_bits)
                                    });
                                let same_bits_int = !is_deref_cast
                                    && matches!(
                                        (
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(cty),
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                                inner_ty
                                            ),
                                        ),
                                        (Some((b1, _)), Some((b2, _))) if b1 == b2
                                    );
                                let narrow_of_wider_int = !is_deref_cast
                                    && matches!(
                                        (
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(cty),
                                            crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                                inner_ty
                                            ),
                                        ),
                                        (Some((nb, _)), Some((wb, _)))
                                            if nb <= 16 && wb >= 32 && wb > nb
                                    )
                                    && !inner_body.contains('"')
                                    && !inner_body.contains('&')
                                    && !crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        crate::hir::printer::strip_outer_parens(inner_body).trim(),
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| {
                                        crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                            || matches!(t.trim(), "float" | "double")
                                    });
                                if same_ty
                                    || (both_ptr && !ptr_arith_adj)
                                    || ptr_of_uptr
                                    || u128_of_uint
                                    || same_bits_int
                                    || narrow_of_wider_int
                                {
                                    out.push('(');
                                    out.push_str(cty);
                                    out.push(')');
                                    let ib =
                                        crate::hir::printer::strip_outer_parens(inner_body).trim();
                                    if ib.contains(' ')
                                        || !ib.chars().all(|c| {
                                            c.is_ascii_alphanumeric()
                                                || matches!(c, '_' | '.' | '-' | '>')
                                        })
                                    {
                                        out.push_str(inner_body);
                                    } else {
                                        out.push_str(ib);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule F0: Null-pointer cast `(T *)0` in pointer equality comparisons `p == (T *)0` / `(T *)0 == p`.
                            if !is_deref_cast
                                && is_ptr_cast
                                && !cty.contains("(*)")
                                && matches!(inner, "0" | "0x0" | "0U" | "0ULL")
                            {
                                let after_t = after.trim_start();
                                let eq_before = (before.ends_with("==") || before.ends_with("!="))
                                    && (after_t.is_empty()
                                        || after_t.starts_with([')', ',', ';', '?', ':'])
                                        || after_t.starts_with("&&")
                                        || after_t.starts_with("||"))
                                    && {
                                        let lhs_tok = before[..before.len() - 2]
                                            .trim_end()
                                            .rsplit([' ', '\t', '(', ';', ',', '&', '|', '?', ':'])
                                            .next()
                                            .unwrap_or("");
                                        !lhs_tok.is_empty()
                                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                lhs_tok,
                                                var_c_types,
                                                field_types,
                                            )
                                            .is_some_and(|t| {
                                                crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                                    && !t.contains("(*)")
                                            })
                                    };
                                let eq_after = (after_t.starts_with("==")
                                    || after_t.starts_with("!="))
                                    && (before.is_empty()
                                        || before.ends_with(['(', ',', ';', '=', '?', ':'])
                                        || before.ends_with("&&")
                                        || before.ends_with("||"))
                                    && {
                                        let rhs_tok = after_t[2..]
                                            .trim_start()
                                            .split([' ', '\t', ')', ';', ',', '&', '|', '?', ':'])
                                            .next()
                                            .unwrap_or("");
                                        !rhs_tok.is_empty()
                                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                rhs_tok,
                                                var_c_types,
                                                field_types,
                                            )
                                            .is_some_and(|t| {
                                                crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                                    && !t.contains("(*)")
                                            })
                                    };
                                if eq_before || eq_after {
                                    out.push('0');
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                let strip_side_is_nonfn_ptr = |side: &str| -> bool {
                                    let tok = crate::hir::printer::strip_outer_parens(side).trim();
                                    !tok.is_empty()
                                        && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            tok,
                                            var_c_types,
                                            field_types,
                                        )
                                        .is_some_and(|t| {
                                            crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                                && !t.contains("(*)")
                                        })
                                };
                                let tern_after = after_t.starts_with(':')
                                    && before
                                        .trim_end()
                                        .split(['?', '=', ';', ',', '('])
                                        .next_back()
                                        .is_some()
                                    && before.contains('?')
                                    && strip_side_is_nonfn_ptr(
                                        before.rsplit_once('?').map_or("", |(_, l)| l),
                                    );
                                let tern_before = before.trim_end().ends_with('?')
                                    && after_t.split(':').nth(1).is_some_and(|arm| {
                                        let r = arm.split([';', ',', ')']).next().unwrap_or("");
                                        strip_side_is_nonfn_ptr(r)
                                    });
                                if tern_after || tern_before {
                                    out.push('0');
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule P-double: `(PtrT)(IntPtrT)expr -> (PtrT)expr` on 64-bit when inner is ptr or 64-bit int.
                            if !is_deref_cast
                                && is_ptr_cast
                                && !cty.contains("(*)")
                                && pointer_bytes == 8
                                && let Some((inner_cty, inner_op_raw)) = parse_full_cast(inner)
                                && matches!(
                                    inner_cty.trim(),
                                    "uintptr_t" | "intptr_t" | "uint64_t" | "int64_t"
                                )
                            {
                                let deep =
                                    crate::hir::printer::strip_outer_parens(inner_op_raw).trim();
                                let deep_ok =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        deep,
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|dty| {
                                        (crate::ssa_decompile::types_structs::is_pointer_c_type(
                                            &dty,
                                        ) && !dty.contains("(*)"))
                                            || crate::ssa_decompile::types_structs::scalar_c_int_bits(&dty)
                                                .is_some_and(|(b, _)| b == 64)
                                    });
                                if deep_ok {
                                    let rebuilt = format!("({cty}){inner_op_raw}");
                                    if needs_parens_around_unwrapped(&rebuilt, before, after) {
                                        out.push('(');
                                        out.push_str(&rebuilt);
                                        out.push(')');
                                    } else {
                                        out.push_str(&rebuilt);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule B-array-addr: `(uint8_t *)(&arr)` -> `arr`, `(char *)(&arr)` -> `arr`,
                            // and `(uintptr_t)(&arr) + off` -> `arr + off` (in call arg / ptr-assign RHS)
                            // for 1D byte arrays.
                            if !is_deref_cast
                                && !cty.contains("(*)")
                                && let Some(arr_name) = inner
                                    .strip_prefix('&')
                                    .filter(|s| !s.starts_with('&'))
                                    .map(str::trim)
                                && !arr_name.is_empty()
                                && arr_name
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                                && let Some(arr_ty) = var_c_types.get(arr_name)
                                && arr_ty.contains('[')
                                && !arr_ty.contains("][")
                            {
                                let arr_elem = arr_ty.split('[').next().unwrap_or("").trim();
                                let n_elem = norm_c_cast_name(arr_elem);
                                let n_cty = norm_c_cast_name(cty);
                                let arr_const = arr_elem.starts_with("const ");
                                let exact_decay = n_cty == format!("{n_elem} *")
                                    || n_cty == format!("const {n_elem} *")
                                    || (!arr_const && n_cty == "void *")
                                    || n_cty == "const void *";
                                let after_t = after.trim_start();
                                let uptr_add_call_arg = matches!(n_cty.as_str(), "uintptr_t")
                                    && matches!(n_elem.as_str(), "uint8_t" | "int8_t" | "char")
                                    && (after_t.starts_with(" + ") || after_t.starts_with("+"))
                                    && (before.ends_with(',') || before.ends_with('('));
                                let uptr_add_safe = uptr_add_call_arg && {
                                    let mut depth = 0i32;
                                    let bb = before.as_bytes();
                                    let mut open_p = None;
                                    let mut k = bb.len();
                                    while k > 0 {
                                        k -= 1;
                                        match bb[k] {
                                            b')' => depth += 1,
                                            b'(' => {
                                                if depth == 0 {
                                                    open_p = Some(k);
                                                    break;
                                                }
                                                depth -= 1;
                                            }
                                            _ => {}
                                        }
                                    }
                                    open_p.is_some_and(|op| {
                                        let h = before[..op].trim_end();
                                        let fl = h
                                            .bytes()
                                            .rev()
                                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                            .count();
                                        fl > 0 && {
                                            let fn_n = &h[h.len() - fl..];
                                            unprototyped_externs.contains(fn_n)
                                                || matches!(
                                                    fn_n,
                                                    "vsnprintf"
                                                        | "snprintf"
                                                        | "sprintf"
                                                        | "memcpy"
                                                        | "memmove"
                                                        | "memset"
                                                        | "memcmp"
                                                        | "mempcpy"
                                                )
                                        }
                                    })
                                };
                                if exact_decay || uptr_add_safe {
                                    out.push_str(arr_name);
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule B-void-call-arg: strip redundant `(void *)`/`(const void *)`/`(uint8_t *)`
                            // casts on non-function object pointers in stdlib `void *` / `const void *` call args.
                            if !is_deref_cast
                                && is_ptr_cast
                                && !cty.contains("(*)")
                                && !ptr_arith_adj
                                && matches!(
                                    norm_c_cast_name(cty).as_str(),
                                    "void *" | "const void *" | "uint8_t *" | "const uint8_t *"
                                )
                                && after.trim_start().starts_with([',', ')'])
                                && (before.ends_with(',') || before.ends_with('('))
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                    &actual_ty,
                                )
                                && !actual_ty.contains("(*)")
                            {
                                let n_act = norm_c_cast_name(&actual_ty);
                                let act_is_const = n_act.starts_with("const ");
                                let n_cty = norm_c_cast_name(cty);
                                let cty_is_const = n_cty.starts_with("const ");
                                let mut depth = 0i32;
                                let mut slot = 0usize;
                                let bb = before.as_bytes();
                                let mut open_p = None;
                                let mut k = bb.len();
                                while k > 0 {
                                    k -= 1;
                                    match bb[k] {
                                        b')' => depth += 1,
                                        b'(' => {
                                            if depth == 0 {
                                                open_p = Some(k);
                                                break;
                                            }
                                            depth -= 1;
                                        }
                                        b',' if depth == 0 => slot += 1,
                                        _ => {}
                                    }
                                }
                                let void_slot_ok = open_p.is_some_and(|op| {
                                    let h = before[..op].trim_end();
                                    let fl = h
                                        .bytes()
                                        .rev()
                                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                        .count();
                                    if fl == 0 {
                                        return false;
                                    }
                                    let fn_n = &h[h.len() - fl..];
                                    matches!(
                                        (fn_n, slot),
                                        ("memcpy" | "memmove" | "mempcpy", 0)
                                            | ("memset" | "free" | "realloc" | "fread", 0)
                                            | ("qsort", 0)
                                    ) || (cty_is_const
                                        && matches!(
                                            (fn_n, slot),
                                            ("memcpy" | "memmove" | "mempcpy" | "memcmp", 1)
                                                | ("memcmp" | "memchr" | "fwrite", 0)
                                                | ("bsearch", 0 | 1)
                                        ))
                                });
                                if void_slot_ok && (!act_is_const || cty_is_const) {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule B-shift-u8: `(uint32_t)(u8_expr) << k` -> `u8_expr << k` for `k <= 16`
                            // (cannot overflow signed 32-bit `int` after C11 integer promotions).
                            if !is_deref_cast
                                && cty.trim() == "uint32_t"
                                && !before.ends_with(['~', '!'])
                                && let Some(sh_rest) = after.trim_start().strip_prefix("<<")
                                && let Some(sh_tok) = sh_rest
                                    .trim_start()
                                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                    .next()
                                && let Some(k) = parse_any_nonneg_u64_lit(sh_tok)
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && ((actual_ty.trim() == "uint8_t" && k <= 16)
                                    || (actual_ty.trim() == "uint16_t" && k <= 15))
                            {
                                if needs_parens_around_unwrapped(inner, before, after) {
                                    out.push('(');
                                    out.push_str(inner);
                                    out.push(')');
                                } else {
                                    out.push_str(inner);
                                }
                                i = op_end;
                                changed = true;
                                continue;
                            }

                            // Rule B / B2: Same-type identity cast `(T)expr -> expr` (and `T * -> const T *`).
                            if let Some(actual_ty) =
                                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    inner,
                                    var_c_types,
                                    field_types,
                                )
                            {
                                let n_cast = norm_c_cast_name(cty);
                                let n_actual = norm_c_cast_name(&actual_ty);
                                let eq_64u = !is_deref_cast
                                    && matches!(
                                        n_cast.as_str(),
                                        "uint64_t" | "uintptr_t" | "size_t"
                                    )
                                    && matches!(
                                        n_actual.as_str(),
                                        "uint64_t" | "uintptr_t" | "size_t"
                                    );
                                let const_ptr_widening = !is_deref_cast
                                    && !cty.contains("(*)")
                                    && !ptr_arith_adj
                                    && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                        &actual_ty,
                                    )
                                    && n_cast == format!("const {n_actual}");
                                // Rule B-array: `(uint8_t *)buf` -> `buf` for 1D byte array `buf` in non-deref expr.
                                let same_1d_array_elem = !is_deref_cast
                                    && !cty.contains("(*)")
                                    && actual_ty.contains('[')
                                    && !actual_ty.contains("][")
                                    && (!actual_ty.trim_start().starts_with("const ")
                                        || cty.trim_start().starts_with("const "))
                                    && actual_ty.split('[').next().is_some_and(|elem| {
                                        let ne = norm_c_cast_name(elem.trim());
                                        n_cast == format!("{ne} *")
                                    });
                                let deref_void = is_deref_cast && n_cast == "void *";
                                if !deref_void
                                    && (n_cast == n_actual
                                        || eq_64u
                                        || const_ptr_widening
                                        || same_1d_array_elem)
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                // Rule B3: Strip `(void *)`/`(const void *)` on non-fn object pointers and
                                // `(const char *)`/`(char *)` on `void *` in `==`/`!=` comparisons.
                                let actual_nonfn_ptr =
                                    crate::ssa_decompile::types_structs::is_pointer_c_type(
                                        &actual_ty,
                                    ) && !actual_ty.contains("(*)");
                                let eq_void_ptr = !is_deref_cast
                                    && !cty.contains("(*)")
                                    && !ptr_arith_adj
                                    && actual_nonfn_ptr
                                    && matches!(n_cast.as_str(), "void *" | "const void *");
                                let eq_char_of_void = !is_deref_cast
                                    && !cty.contains("(*)")
                                    && !ptr_arith_adj
                                    && ((n_cast == "const char *"
                                        && matches!(n_actual.as_str(), "void *" | "const void *"))
                                        || (n_cast == "char *" && n_actual == "void *"));
                                if (eq_void_ptr || eq_char_of_void)
                                    && let Some(partner) = extract_eq_cmp_partner(before, after)
                                {
                                    let pu =
                                        crate::hir::printer::strip_outer_parens(partner).trim();
                                    let is_null_lit =
                                        matches!(pu, "0" | "0x0" | "0U" | "0ULL" | "NULL");
                                    let partner_ok = if is_null_lit {
                                        true
                                    } else if eq_void_ptr {
                                        is_void_pointer_expr(
                                            pu,
                                            var_c_types,
                                            field_types,
                                            void_ptr_externs,
                                        ) || pu.starts_with("(void *)")
                                            || pu.starts_with("(const void *)")
                                            || crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                pu,
                                                var_c_types,
                                                field_types,
                                            )
                                            .is_some_and(|pty| {
                                                let np = norm_c_cast_name(&pty);
                                                matches!(np.as_str(), "void *" | "const void *")
                                                    || (crate::ssa_decompile::types_structs::is_pointer_c_type(&pty)
                                                        && !pty.contains("(*)")
                                                        && np.trim_start_matches("const ")
                                                            == n_actual.trim_start_matches("const "))
                                            })
                                    } else {
                                        pu.starts_with('"')
                                            || is_void_pointer_expr(
                                                pu,
                                                var_c_types,
                                                field_types,
                                                void_ptr_externs,
                                            )
                                            || crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                pu,
                                                var_c_types,
                                                field_types,
                                            )
                                            .is_some_and(|pty| {
                                                matches!(
                                                    norm_c_cast_name(&pty).as_str(),
                                                    "char *"
                                                        | "const char *"
                                                        | "void *"
                                                        | "const void *"
                                                )
                                            })
                                    };
                                    if partner_ok {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                                // Rule B4: Strip redundant `(uint32_t)`/`(int32_t)` casts adjacent to
                                // `==`/`!=` when `expr` is already `uint32_t`/`int32_t` and partner is
                                // a non-negative literal <= 0x7FFFFFFF or the exact same 32-bit type.
                                if !is_deref_cast
                                    && !ptr_arith_adj
                                    && matches!(n_cast.as_str(), "uint32_t" | "int32_t")
                                    && matches!(n_actual.as_str(), "uint32_t" | "int32_t")
                                    && let Some(partner) = extract_eq_cmp_partner(before, after)
                                {
                                    let pu =
                                        crate::hir::printer::strip_outer_parens(partner).trim();
                                    let small_nonneg = parse_any_nonneg_u64_lit(pu)
                                        .is_some_and(|val| val <= i32::MAX as u64);
                                    let same_partner_ty = !small_nonneg
                                        && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            pu,
                                            var_c_types,
                                            field_types,
                                        )
                                        .is_some_and(|pty| norm_c_cast_name(&pty) == n_actual);
                                    if small_nonneg || same_partner_ty {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                                // Rule B4b: Strip redundant `(uint32_t)`/`(int32_t)` immediately
                                // before `& MASK` where `MASK <= 0x7FFFFFFF`.
                                if !is_deref_cast
                                    && !ptr_arith_adj
                                    && matches!(n_cast.as_str(), "uint32_t" | "int32_t")
                                    && matches!(n_actual.as_str(), "uint32_t" | "int32_t")
                                    && let Some(rest_amp) = after.trim_start().strip_prefix('&')
                                    && !rest_amp.starts_with('&')
                                    && let Some(mask_tok) = rest_amp
                                        .trim_start()
                                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                        .next()
                                    && parse_any_nonneg_u64_lit(mask_tok)
                                        .is_some_and(|m| m <= i32::MAX as u64)
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule E: Little-endian narrowing/sign-flip deref cast fusion `(NarrowT)(*(WideT *)addr) -> *(NarrowT *)addr`.
                            if !is_deref_cast
                                && is_little_endian
                                && !before.ends_with('&')
                                && !matches!(cty.trim(), "bool" | "_Bool")
                                && let Some(after_star) = inner.strip_prefix('*')
                                && let Some((wide_ptr_ty, addr_raw)) =
                                    parse_full_cast(after_star.trim_start())
                                && !wide_ptr_ty.contains("(*)")
                                && !wide_ptr_ty.contains("volatile")
                                && let Some(wide_pointee) = wide_ptr_ty.strip_suffix('*')
                                && let (Some((nb, _)), Some((wb, _))) = (
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(cty),
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                        wide_pointee.trim(),
                                    ),
                                )
                                && nb <= wb
                            {
                                let fused = format!("*({cty} *){addr_raw}");
                                if needs_parens_around_unwrapped(&fused, before, after) {
                                    out.push('(');
                                    out.push_str(&fused);
                                    out.push(')');
                                } else {
                                    out.push_str(&fused);
                                }
                                i = op_end;
                                changed = true;
                                continue;
                            }

                            // Rule H: Redundant 64-bit unsigned ZExt cast on <=32-bit unsigned expression in safe positions.
                            if !is_deref_cast
                                && matches!(cty.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                && !before.ends_with('~')
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && matches!(
                                    actual_ty.trim(),
                                    "uint32_t" | "uint16_t" | "uint8_t" | "bool"
                                )
                            {
                                let a_t = after.trim_start();
                                let safe_subscript = before.ends_with('[') && a_t.starts_with(']');
                                let safe_rshift = a_t
                                    .strip_prefix(">>")
                                    .map(|r| {
                                        r.trim_start()
                                            .split([' ', '\t', ')', ';', ','])
                                            .next()
                                            .unwrap_or("")
                                    })
                                    .and_then(parse_any_nonneg_u64_lit)
                                    .is_some_and(|sh| sh < 32);
                                let safe_mask = a_t
                                    .strip_prefix('&')
                                    .filter(|r| !r.starts_with('&'))
                                    .map(|r| {
                                        r.trim_start()
                                            .split([' ', ')', ';', ','])
                                            .next()
                                            .unwrap_or("")
                                    })
                                    .and_then(parse_any_nonneg_u64_lit)
                                    .is_some_and(|m| m <= 0xFFFF_FFFF);
                                let safe_return =
                                    before.ends_with("return") && a_t.starts_with(';');
                                let safe_cmp = {
                                    let rhs_tok = a_t
                                        .strip_prefix("==")
                                        .or_else(|| a_t.strip_prefix("!="))
                                        .or_else(|| a_t.strip_prefix("<="))
                                        .or_else(|| a_t.strip_prefix(">="))
                                        .or_else(|| {
                                            a_t.strip_prefix('<').filter(|r| !r.starts_with('<'))
                                        })
                                        .or_else(|| {
                                            a_t.strip_prefix('>').filter(|r| !r.starts_with('>'))
                                        })
                                        .map(|r| {
                                            r.trim_start()
                                                .split([' ', ')', ';', ','])
                                                .next()
                                                .unwrap_or("")
                                        });
                                    rhs_tok.is_some_and(|tok| {
                                        parse_small_nonneg_int_lit(tok).is_some()
                                            || var_c_types.get(tok).is_some_and(|vt| {
                                                matches!(
                                                    vt.trim(),
                                                    "uint32_t" | "uint16_t" | "uint8_t" | "bool"
                                                )
                                            })
                                    })
                                };
                                if safe_rshift
                                    || safe_mask
                                    || safe_return
                                    || safe_cmp
                                    || safe_subscript
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }

                                // Rule K: 64-bit unsigned widening cast adjacent to a known 64-bit unsigned (or byte-ptr `+`/`-`) partner.
                                let after_t = a_t;
                                let is_unary_minus = before.ends_with('-')
                                    && !before[..before.len() - 1]
                                        .trim_end()
                                        .chars()
                                        .next_back()
                                        .is_some_and(|c| {
                                            c.is_ascii_alphanumeric()
                                                || c == '_'
                                                || c == ')'
                                                || c == ']'
                                        });
                                let no_prec_hazard = !before.ends_with(['*', '/', '%', '~', '!'])
                                    && !before.ends_with("<<")
                                    && !before.ends_with(">>")
                                    && !is_unary_minus
                                    && !after_t.starts_with(['*', '/', '%'])
                                    && !after_t.starts_with("<<")
                                    && !after_t.starts_with(">>");
                                if no_prec_hazard {
                                    let next_partner_c_type = |rest: &str| -> Option<String> {
                                        let r =
                                            rest.trim_start().trim_start_matches('(').trim_start();
                                        let r_lit = r
                                            .split([' ', '\t', ')', ';', ','])
                                            .next()
                                            .unwrap_or("");
                                        if is_ull_ul_lit(r_lit) {
                                            return Some("uint64_t".to_owned());
                                        }
                                        let expr_tok = if r.starts_with('*') {
                                            let end_idx = parse_deref_prefix_end(r)?;
                                            &r[..end_idx]
                                        } else {
                                            let len = r
                                                .bytes()
                                                .take_while(|b| {
                                                    b.is_ascii_alphanumeric() || *b == b'_'
                                                })
                                                .count();
                                            if len == 0 {
                                                return None;
                                            }
                                            let mut pos = len;
                                            let rb = r.as_bytes();
                                            loop {
                                                while pos < rb.len()
                                                    && rb[pos].is_ascii_whitespace()
                                                {
                                                    pos += 1;
                                                }
                                                if r[pos..].starts_with("->") {
                                                    pos += 2;
                                                    while pos < rb.len()
                                                        && rb[pos].is_ascii_whitespace()
                                                    {
                                                        pos += 1;
                                                    }
                                                    let flen = r[pos..]
                                                        .bytes()
                                                        .take_while(|b| {
                                                            b.is_ascii_alphanumeric() || *b == b'_'
                                                        })
                                                        .count();
                                                    if flen == 0 {
                                                        return None;
                                                    }
                                                    pos += flen;
                                                } else if rb.get(pos) == Some(&b'.') {
                                                    pos += 1;
                                                    let flen = r[pos..]
                                                        .bytes()
                                                        .take_while(|b| {
                                                            b.is_ascii_alphanumeric() || *b == b'_'
                                                        })
                                                        .count();
                                                    if flen == 0 {
                                                        return None;
                                                    }
                                                    pos += flen;
                                                } else if rb.get(pos) == Some(&b'[') {
                                                    let mut bd = 0usize;
                                                    let mut end_b = None;
                                                    for (k, &ch) in rb[pos..].iter().enumerate() {
                                                        if ch == b'[' {
                                                            bd += 1;
                                                        } else if ch == b']' {
                                                            bd -= 1;
                                                            if bd == 0 {
                                                                end_b = Some(pos + k + 1);
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    pos = end_b?;
                                                } else {
                                                    break;
                                                }
                                            }
                                            if r[pos..].trim_start().starts_with('(') {
                                                return None;
                                            }
                                            &r[..pos]
                                        };
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            expr_tok,
                                            var_c_types,
                                            field_types,
                                        )
                                    };
                                    let is_wide_u64_ty = |t: &str| {
                                        matches!(t.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                    };
                                    let is_object_ptr_ty = |t: &str| {
                                        let tt = t.trim();
                                        crate::ssa_decompile::types_structs::is_pointer_c_type(tt)
                                            && !tt.contains("(*)")
                                            && !matches!(
                                                tt,
                                                "void *" | "const void *" | "volatile void *"
                                            )
                                    };
                                    let resolve_cast_or_deref_ty =
                                        |full: &str, cast_prefix: &str| -> Option<String> {
                                            let pb = cast_prefix.as_bytes();
                                            let mut pd = 0usize;
                                            let mut cast_op = None;
                                            for k in (0..pb.len()).rev() {
                                                if pb[k] == b')' {
                                                    pd += 1;
                                                } else if pb[k] == b'(' {
                                                    pd -= 1;
                                                    if pd == 0 {
                                                        cast_op = Some(k);
                                                        break;
                                                    }
                                                }
                                            }
                                            let cop = cast_op?;
                                            let (cast_ty, _) = parse_full_cast(&full[cop..])?;
                                            let head = cast_prefix[..cop].trim_end();
                                            let star_cnt = head
                                                .bytes()
                                                .rev()
                                                .take_while(|&b| b == b'*')
                                                .count();
                                            if star_cnt > 0 {
                                                let ok_before = star_cnt == head.len()
                                                    || matches!(
                                                        head.as_bytes()[head.len() - star_cnt - 1],
                                                        b' ' | b'\t'
                                                            | b'('
                                                            | b'='
                                                            | b','
                                                            | b';'
                                                            | b'+'
                                                            | b'-'
                                                            | b'?'
                                                            | b':'
                                                    );
                                                if !ok_before {
                                                    return None;
                                                }
                                                let mut cur_t = cast_ty.trim();
                                                for _ in 0..star_cnt {
                                                    cur_t = cur_t.strip_suffix('*')?.trim();
                                                }
                                                Some(cur_t.to_owned())
                                            } else {
                                                Some(cast_ty.trim().to_owned())
                                            }
                                        };
                                    let prev_partner_c_type = |lhs_part: &str| -> Option<String> {
                                        let mut s = lhs_part.trim_end();
                                        for _ in 0..8 {
                                            if s.is_empty() {
                                                return None;
                                            }
                                            if s.ends_with(')') {
                                                let sb = s.as_bytes();
                                                let mut bd = 0usize;
                                                let mut open_p = None;
                                                for k in (0..sb.len()).rev() {
                                                    if sb[k] == b')' {
                                                        bd += 1;
                                                    } else if sb[k] == b'(' {
                                                        bd -= 1;
                                                        if bd == 0 {
                                                            open_p = Some(k);
                                                            break;
                                                        }
                                                    }
                                                }
                                                let op = open_p?;
                                                let prefix = s[..op].trim_end();
                                                if prefix.ends_with(')')
                                                    && let Some(cty) =
                                                        resolve_cast_or_deref_ty(s, prefix)
                                                {
                                                    return Some(cty);
                                                }
                                                let sep_before_group = prefix.is_empty()
                                                    || prefix.ends_with([
                                                        '(', '=', ';', ',', '?', ':', '!', '~',
                                                        '+', '-', '*', '/', '%', '&', '|', '^',
                                                        '<', '>',
                                                    ])
                                                    || (prefix.ends_with("return")
                                                        && prefix[..prefix.len() - 6]
                                                            .chars()
                                                            .next_back()
                                                            .is_none_or(|c| {
                                                                !c.is_ascii_alphanumeric()
                                                                    && c != '_'
                                                            }));
                                                if sep_before_group {
                                                    s = s[op + 1..sb.len() - 1].trim();
                                                    continue;
                                                }
                                                return None;
                                            }
                                            break;
                                        }
                                        let lb = s.as_bytes();
                                        let mut pos = s.len();
                                        loop {
                                            if pos == 0 {
                                                return None;
                                            }
                                            if lb[pos - 1] == b']' {
                                                let mut bd = 0usize;
                                                let mut open_b = None;
                                                for k in (0..pos).rev() {
                                                    if lb[k] == b']' {
                                                        bd += 1;
                                                    } else if lb[k] == b'[' {
                                                        bd -= 1;
                                                        if bd == 0 {
                                                            open_b = Some(k);
                                                            break;
                                                        }
                                                    }
                                                }
                                                let ob = open_b?;
                                                pos = s[..ob].trim_end().len();
                                                continue;
                                            }
                                            let rev_len = s[..pos]
                                                .bytes()
                                                .rev()
                                                .take_while(|b| {
                                                    b.is_ascii_alphanumeric() || *b == b'_'
                                                })
                                                .count();
                                            if rev_len == 0 {
                                                return None;
                                            }
                                            pos -= rev_len;
                                            let head = s[..pos].trim_end();
                                            if let Some(h_arrow) = head.strip_suffix("->") {
                                                pos = h_arrow.trim_end().len();
                                                continue;
                                            }
                                            if let Some(h_dot) = head.strip_suffix('.') {
                                                pos = h_dot.trim_end().len();
                                                continue;
                                            }
                                            break;
                                        }
                                        let head = s[..pos].trim_end();
                                        if head.ends_with(')')
                                            && let Some(cty) = resolve_cast_or_deref_ty(s, head)
                                        {
                                            return Some(cty);
                                        }
                                        let amp_slice = head
                                            .strip_suffix('&')
                                            .filter(|h| {
                                                let ht = h.trim_end();
                                                ht.is_empty()
                                                    || ht.ends_with([
                                                        '(', '=', ';', ',', '?', ':', '+', '-', '*',
                                                    ])
                                            })
                                            .map(|_| format!("&{}", s[pos..].trim_start()));
                                        let cand_expr = amp_slice.as_deref().unwrap_or(&s[pos..]);
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            cand_expr,
                                            var_c_types,
                                            field_types,
                                        )
                                        .or_else(|| {
                                            is_ull_ul_lit(&s[pos..]).then(|| "uint64_t".to_owned())
                                        })
                                    };
                                    let safe_after_bin = if let Some(rest) = after_t
                                        .strip_prefix("==")
                                        .or_else(|| after_t.strip_prefix("!="))
                                        .or_else(|| after_t.strip_prefix("<="))
                                        .or_else(|| after_t.strip_prefix(">="))
                                        .or_else(|| {
                                            after_t
                                                .strip_prefix('<')
                                                .filter(|r| !r.starts_with('<'))
                                        })
                                        .or_else(|| {
                                            after_t
                                                .strip_prefix('>')
                                                .filter(|r| !r.starts_with('>'))
                                        })
                                        .or_else(|| {
                                            after_t
                                                .strip_prefix('|')
                                                .filter(|r| !r.starts_with('|'))
                                        })
                                        .or_else(|| after_t.strip_prefix('^'))
                                        .or_else(|| {
                                            after_t
                                                .strip_prefix('&')
                                                .filter(|r| !r.starts_with('&'))
                                        }) {
                                        next_partner_c_type(rest)
                                            .is_some_and(|t| is_wide_u64_ty(&t))
                                    } else if let Some(rest) =
                                        after_t.strip_prefix('+').filter(|r| !r.starts_with('+'))
                                    {
                                        next_partner_c_type(rest).is_some_and(|t| {
                                            is_wide_u64_ty(&t) || is_object_ptr_ty(&t)
                                        })
                                    } else if let Some(rest) =
                                        after_t.strip_prefix('-').filter(|r| !r.starts_with('-'))
                                    {
                                        next_partner_c_type(rest)
                                            .is_some_and(|t| is_wide_u64_ty(&t))
                                    } else if let Some(rest) = after_t
                                        .strip_prefix('/')
                                        .or_else(|| after_t.strip_prefix('%'))
                                        .filter(|r| !r.starts_with('='))
                                    {
                                        next_partner_c_type(rest)
                                            .is_some_and(|t| is_wide_u64_ty(&t))
                                    } else {
                                        false
                                    };
                                    let safe_before_bin = {
                                        let loose_after_for_low = after_t.is_empty()
                                            || after_t.starts_with([')', ',', ';', '?', ':'])
                                            || after_t.starts_with("&&")
                                            || after_t.starts_with("||");
                                        if let Some(lp) = before
                                            .strip_suffix("==")
                                            .or_else(|| before.strip_suffix("!="))
                                            .or_else(|| before.strip_suffix("<="))
                                            .or_else(|| before.strip_suffix(">="))
                                            .or_else(|| {
                                                before
                                                    .strip_suffix('<')
                                                    .filter(|p| !p.ends_with('<'))
                                            })
                                            .or_else(|| {
                                                before.strip_suffix('>').filter(|p| {
                                                    !p.ends_with('>') && !p.ends_with('-')
                                                })
                                            })
                                        {
                                            loose_after_for_low
                                                && prev_partner_c_type(lp)
                                                    .is_some_and(|t| is_wide_u64_ty(&t))
                                        } else if let Some(lp) = before
                                            .strip_suffix('|')
                                            .filter(|p| !p.ends_with('|'))
                                            .or_else(|| before.strip_suffix('^'))
                                            .or_else(|| {
                                                before
                                                    .strip_suffix('&')
                                                    .filter(|p| !p.ends_with('&'))
                                            })
                                        {
                                            !after_t.starts_with(['+', '-'])
                                                && prev_partner_c_type(lp)
                                                    .is_some_and(|t| is_wide_u64_ty(&t))
                                        } else if let Some(lp) = before
                                            .strip_suffix('+')
                                            .filter(|p| !p.ends_with('+'))
                                            .or_else(|| {
                                                before.strip_suffix('-').filter(|p| {
                                                    !p.ends_with('-') && !p.ends_with('>')
                                                })
                                            })
                                        {
                                            prev_partner_c_type(lp).is_some_and(|t| {
                                                is_wide_u64_ty(&t) || is_object_ptr_ty(&t)
                                            })
                                        } else if let Some(lp) = before
                                            .strip_suffix("+=")
                                            .or_else(|| before.strip_suffix("-="))
                                        {
                                            after_t.starts_with([';', ')'])
                                                && prev_partner_c_type(lp).is_some_and(|t| {
                                                    is_wide_u64_ty(&t) || is_object_ptr_ty(&t)
                                                })
                                        } else if let Some(lp) = before
                                            .strip_suffix('/')
                                            .or_else(|| before.strip_suffix('%'))
                                        {
                                            loose_after_for_low
                                                && prev_partner_c_type(lp)
                                                    .is_some_and(|t| is_wide_u64_ty(&t))
                                        } else {
                                            false
                                        }
                                    };
                                    if safe_after_bin || safe_before_bin {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                } else if !before.ends_with(['~', '!'])
                                    && !before.ends_with("<<")
                                    && !before.ends_with(">>")
                                    && !is_unary_minus
                                {
                                    let is_wide_u64_ty = |t: &str| {
                                        matches!(t.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                    };
                                    let next_u64 = |rest: &str| -> bool {
                                        let r =
                                            rest.trim_start().trim_start_matches('(').trim_start();
                                        let r_lit = r
                                            .split([' ', '\t', ')', ';', ','])
                                            .next()
                                            .unwrap_or("");
                                        if is_ull_ul_lit(r_lit) {
                                            return true;
                                        }
                                        let len = r
                                            .bytes()
                                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                            .count();
                                        len > 0
                                            && !r[len..]
                                                .trim_start()
                                                .starts_with(['(', '[', '.', '-'])
                                            && var_c_types
                                                .get(&r[..len])
                                                .is_some_and(|t| is_wide_u64_ty(t))
                                    };
                                    let prev_u64 = |lp: &str| -> bool {
                                        let t = lp.trim_end();
                                        let len = t
                                            .bytes()
                                            .rev()
                                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                            .count();
                                        len > 0
                                            && !t[..t.len() - len].trim_end().ends_with(['.', '>'])
                                            && var_c_types
                                                .get(&t[t.len() - len..])
                                                .is_some_and(|ty| is_wide_u64_ty(ty))
                                    };
                                    let after_div = after_t
                                        .strip_prefix('/')
                                        .or_else(|| after_t.strip_prefix('%'))
                                        .filter(|r| !r.starts_with('='))
                                        .is_some_and(next_u64);
                                    let before_div = !after_t
                                        .starts_with(['*', '/', '%', '<', '>'])
                                        && !after_t.starts_with("<<")
                                        && !after_t.starts_with(">>")
                                        && before
                                            .strip_suffix('/')
                                            .or_else(|| before.strip_suffix('%'))
                                            .is_some_and(prev_u64);
                                    if after_div || before_div {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule H-32: Safe 32-bit widening cast elision under C11 integer promotions.
                            if !is_deref_cast
                                && matches!(cty.trim(), "int32_t" | "uint32_t")
                                && !before.ends_with(['~', '&', '!'])
                            {
                                let a_t = after.trim_start();
                                let no_postfix = !a_t.starts_with(['[', '(', '.'])
                                    && !a_t.starts_with("->")
                                    && !a_t.starts_with("++")
                                    && !a_t.starts_with("--");
                                // Under ISO C11 §6.3.1.1, on 32/64-bit targets every integer
                                // type narrower than `int` unconditionally promotes to `int`.
                                let is_narrow_deref = parse_deref_prefix_end(inner)
                                    == Some(inner.len())
                                    && [
                                        "*(uint8_t *)",
                                        "*(int8_t *)",
                                        "*(uint16_t *)",
                                        "*(int16_t *)",
                                    ]
                                    .iter()
                                    .any(|p| inner.starts_with(p));
                                let actual_ty_opt =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    );
                                let is_narrow_s32_promo = cty.trim() == "int32_t"
                                    && pointer_bytes >= 4
                                    && no_postfix
                                    && (is_narrow_deref
                                        || actual_ty_opt.as_deref().is_some_and(|at| {
                                            matches!(
                                                at.trim(),
                                                "int8_t"
                                                    | "int16_t"
                                                    | "uint8_t"
                                                    | "uint16_t"
                                                    | "bool"
                                                    | "_Bool"
                                            )
                                        }));
                                if is_narrow_s32_promo {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                // Bit-width-preserving right-shift cast elision:
                                // `(uint8_t)(u8 >> k)` / `(uint16_t)(u16 >> k)` / `(uint32_t)(u32 >> k)`.
                                let same_u_rshift = cty.trim() == "uint32_t"
                                    && no_postfix
                                    && !before.ends_with('~')
                                    && inner.split_once(">>").is_some_and(|(lhs, sh)| {
                                        let lt = crate::hir::printer::strip_outer_parens(lhs.trim())
                                            .trim();
                                        let st = sh.trim();
                                        parse_any_nonneg_u64_lit(st).is_some_and(|k| k < 32)
                                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                lt,
                                                var_c_types,
                                                field_types,
                                            )
                                            .is_some_and(|ty| ty.trim() == "uint32_t")
                                    });
                                if same_u_rshift {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }
                            if !is_deref_cast
                                && matches!(cty.trim(), "uint8_t" | "uint16_t")
                                && !before.ends_with(['~', '&', '!'])
                                && !after.trim_start().starts_with(['[', '(', '.'])
                                && !after.trim_start().starts_with("->")
                                && inner.split_once(">>").is_some_and(|(lhs, sh)| {
                                    let max_sh = if cty.trim() == "uint8_t" { 8 } else { 16 };
                                    let lt =
                                        crate::hir::printer::strip_outer_parens(lhs.trim()).trim();
                                    let st = sh.trim();
                                    parse_any_nonneg_u64_lit(st).is_some_and(|k| k < max_sh)
                                        && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            lt,
                                            var_c_types,
                                            field_types,
                                        )
                                        .is_some_and(|ty| ty.trim() == cty.trim())
                                })
                            {
                                if needs_parens_around_unwrapped(inner, before, after) {
                                    out.push('(');
                                    out.push_str(inner);
                                    out.push(')');
                                } else {
                                    out.push_str(inner);
                                }
                                i = op_end;
                                changed = true;
                                continue;
                            }
                            if !is_deref_cast
                                && matches!(cty.trim(), "int32_t" | "uint32_t")
                                && !before.ends_with(['~', '&', '!'])
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                            {
                                let a_t = after.trim_start();
                                let at = actual_ty.trim();
                                let safe_narrow_s32 = cty.trim() == "int32_t"
                                    && matches!(
                                        at,
                                        "int8_t" | "int16_t" | "uint8_t" | "uint16_t" | "bool"
                                    );
                                let safe_narrow_u32 = cty.trim() == "uint32_t"
                                    && matches!(at, "uint8_t" | "uint16_t" | "bool");
                                if safe_narrow_s32 || safe_narrow_u32 {
                                    let before_op_hazard = before.ends_with([
                                        '+', '-', '*', '/', '%', '&', '|', '^', '~', '!', '<', '>',
                                    ]);
                                    let safe_subscript =
                                        before.ends_with('[') && a_t.starts_with(']');
                                    let safe_return =
                                        before.ends_with("return") && a_t.starts_with(';');
                                    let safe_rshift = !before_op_hazard
                                        && a_t
                                            .strip_prefix(">>")
                                            .map(|r| {
                                                r.trim_start()
                                                    .split([' ', '\t', ')', ';', ','])
                                                    .next()
                                                    .unwrap_or("")
                                            })
                                            .and_then(parse_any_nonneg_u64_lit)
                                            .is_some_and(|sh| sh < 32);
                                    let safe_mask = !before_op_hazard
                                        && a_t
                                            .strip_prefix('&')
                                            .filter(|r| !r.starts_with('&'))
                                            .map(|r| {
                                                r.trim_start()
                                                    .split([' ', '\t', ')', ';', ','])
                                                    .next()
                                                    .unwrap_or("")
                                            })
                                            .and_then(parse_any_nonneg_u64_lit)
                                            .is_some_and(|m| m <= 0x7FFF_FFFF);
                                    let safe_cmp = if !before_op_hazard
                                        && let Some(rest_cmp) = a_t
                                            .strip_prefix("==")
                                            .or_else(|| a_t.strip_prefix("!="))
                                            .or_else(|| a_t.strip_prefix("<="))
                                            .or_else(|| a_t.strip_prefix(">="))
                                            .or_else(|| {
                                                a_t.strip_prefix('<')
                                                    .filter(|r| !r.starts_with('<'))
                                            })
                                            .or_else(|| {
                                                a_t.strip_prefix('>')
                                                    .filter(|r| !r.starts_with('>'))
                                            }) {
                                        let r_trim = rest_cmp.trim_start();
                                        let rhs_tok = r_trim
                                            .split([' ', '\t', ')', ';', ',', '&', '|', '?', ':'])
                                            .next()
                                            .unwrap_or("");
                                        let tail_clean = r_trim[rhs_tok.len()..]
                                            .trim_start()
                                            .is_empty()
                                            || r_trim[rhs_tok.len()..]
                                                .trim_start()
                                                .starts_with([')', ';', ',', '&', '|', '?', ':']);
                                        tail_clean
                                            && (parse_any_nonneg_u64_lit(rhs_tok)
                                                .is_some_and(|v| v <= 0x7FFF_FFFF)
                                                || var_c_types.get(rhs_tok).is_some_and(|vt| {
                                                    if safe_narrow_s32 {
                                                        matches!(
                                                            vt.trim(),
                                                            "int32_t"
                                                                | "int16_t"
                                                                | "int8_t"
                                                                | "uint16_t"
                                                                | "uint8_t"
                                                                | "bool"
                                                        )
                                                    } else {
                                                        matches!(
                                                            vt.trim(),
                                                            "uint32_t"
                                                                | "uint16_t"
                                                                | "uint8_t"
                                                                | "bool"
                                                        )
                                                    }
                                                }))
                                    } else {
                                        false
                                    };
                                    let safe_call_arg = safe_narrow_s32
                                        && a_t.starts_with([',', ')'])
                                        && (before.ends_with(',')
                                            || (before.ends_with('(') && {
                                                let head = before[..before.len() - 1].trim_end();
                                                let rev_len = head
                                                    .bytes()
                                                    .rev()
                                                    .take_while(|b| {
                                                        b.is_ascii_alphanumeric() || *b == b'_'
                                                    })
                                                    .count();
                                                rev_len > 0
                                                    && !matches!(
                                                        &head[head.len() - rev_len..],
                                                        "if" | "while"
                                                            | "for"
                                                            | "switch"
                                                            | "return"
                                                            | "sizeof"
                                                    )
                                            }));
                                    if safe_rshift
                                        || safe_mask
                                        || safe_return
                                        || safe_cmp
                                        || safe_subscript
                                        || safe_call_arg
                                    {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule V: C11 Usual Arithmetic Conversions on unsigned 32-bit / 64-bit binary ops.
                            if !is_deref_cast
                                && matches!(
                                    cty.trim(),
                                    "uint32_t" | "uint64_t" | "uintptr_t" | "size_t"
                                )
                                && !before.ends_with(['~', '!'])
                                && !before.ends_with("<<")
                                && !before.ends_with(">>")
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && let Some((in_bits, in_signed)) =
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                        &actual_ty,
                                    )
                            {
                                let cast_is_u32 = cty.trim() == "uint32_t";
                                let inner_ok = if cast_is_u32 {
                                    in_bits <= 32
                                } else {
                                    in_bits == 64 || (in_bits <= 32 && !in_signed)
                                };
                                let partner_matches = |pt: &str| -> bool {
                                    if cast_is_u32 {
                                        pt.trim() == "uint32_t"
                                    } else {
                                        matches!(pt.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                    }
                                };
                                let a_t = after.trim_start();
                                let is_unary_minus_v = before.ends_with('-')
                                    && !before[..before.len() - 1]
                                        .trim_end()
                                        .chars()
                                        .next_back()
                                        .is_some_and(|c| {
                                            c.is_ascii_alphanumeric()
                                                || c == '_'
                                                || c == ')'
                                                || c == ']'
                                        });
                                if inner_ok
                                    && !is_unary_minus_v
                                    && !a_t.starts_with("<<")
                                    && !a_t.starts_with(">>")
                                {
                                    let v_next_partner_ty = |rest: &str| -> Option<String> {
                                        let r = rest.trim_start();
                                        let tok = if r.starts_with('*') {
                                            let end_idx = parse_deref_prefix_end(r)?;
                                            &r[..end_idx]
                                        } else {
                                            let len = r
                                                .bytes()
                                                .take_while(|b| {
                                                    b.is_ascii_alphanumeric() || *b == b'_'
                                                })
                                                .count();
                                            if len == 0 {
                                                return None;
                                            }
                                            let mut pos = len;
                                            let rb = r.as_bytes();
                                            loop {
                                                if r[pos..].starts_with("->") {
                                                    pos += 2;
                                                    let flen = r[pos..]
                                                        .bytes()
                                                        .take_while(|b| {
                                                            b.is_ascii_alphanumeric() || *b == b'_'
                                                        })
                                                        .count();
                                                    if flen == 0 {
                                                        return None;
                                                    }
                                                    pos += flen;
                                                } else if rb.get(pos) == Some(&b'.') {
                                                    pos += 1;
                                                    let flen = r[pos..]
                                                        .bytes()
                                                        .take_while(|b| {
                                                            b.is_ascii_alphanumeric() || *b == b'_'
                                                        })
                                                        .count();
                                                    if flen == 0 {
                                                        return None;
                                                    }
                                                    pos += flen;
                                                } else if rb.get(pos) == Some(&b'[') {
                                                    let mut bd = 0usize;
                                                    let mut end_b = None;
                                                    for (k, &ch) in rb[pos..].iter().enumerate() {
                                                        if ch == b'[' {
                                                            bd += 1;
                                                        } else if ch == b']' {
                                                            bd -= 1;
                                                            if bd == 0 {
                                                                end_b = Some(pos + k + 1);
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    pos = end_b?;
                                                } else {
                                                    break;
                                                }
                                            }
                                            if r[pos..].trim_start().starts_with('(') {
                                                return None;
                                            }
                                            &r[..pos]
                                        };
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            tok,
                                            var_c_types,
                                            field_types,
                                        )
                                    };
                                    let v_prev_partner_ty = |lhs_part: &str| -> Option<String> {
                                        let lp = lhs_part.trim_end();
                                        let lb = lp.as_bytes();
                                        if lp.is_empty() {
                                            return None;
                                        }
                                        let mut pos = lp.len();
                                        loop {
                                            if pos == 0 {
                                                return None;
                                            }
                                            if lb[pos - 1] == b']' {
                                                let mut bd = 0usize;
                                                let mut open_b = None;
                                                for k in (0..pos).rev() {
                                                    if lb[k] == b']' {
                                                        bd += 1;
                                                    } else if lb[k] == b'[' {
                                                        bd -= 1;
                                                        if bd == 0 {
                                                            open_b = Some(k);
                                                            break;
                                                        }
                                                    }
                                                }
                                                pos = lp[..open_b?].trim_end().len();
                                                continue;
                                            }
                                            let rev_len = lp[..pos]
                                                .bytes()
                                                .rev()
                                                .take_while(|b| {
                                                    b.is_ascii_alphanumeric() || *b == b'_'
                                                })
                                                .count();
                                            if rev_len == 0 {
                                                return None;
                                            }
                                            pos -= rev_len;
                                            let head = lp[..pos].trim_end();
                                            if let Some(h_arrow) = head.strip_suffix("->") {
                                                pos = h_arrow.trim_end().len();
                                                continue;
                                            }
                                            if let Some(h_dot) = head.strip_suffix('.') {
                                                pos = h_dot.trim_end().len();
                                                continue;
                                            }
                                            break;
                                        }
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            &lp[pos..],
                                            var_c_types,
                                            field_types,
                                        )
                                        .or_else(|| {
                                            is_ull_ul_lit(&lp[pos..]).then(|| "uint64_t".to_owned())
                                        })
                                    };
                                    let low_outer_before = before.is_empty()
                                        || before.ends_with(['(', ',', ';', '=', '?', ':'])
                                        || before.ends_with("&&")
                                        || before.ends_with("||");
                                    let low_outer_after = a_t.is_empty()
                                        || a_t.starts_with([')', ',', ';', '?', ':'])
                                        || a_t.starts_with("&&")
                                        || a_t.starts_with("||");
                                    let v_after_cmp = low_outer_before
                                        && a_t
                                            .strip_prefix("==")
                                            .or_else(|| a_t.strip_prefix("!="))
                                            .or_else(|| a_t.strip_prefix("<="))
                                            .or_else(|| a_t.strip_prefix(">="))
                                            .or_else(|| {
                                                a_t.strip_prefix('<')
                                                    .filter(|r| !r.starts_with('<'))
                                            })
                                            .or_else(|| {
                                                a_t.strip_prefix('>')
                                                    .filter(|r| !r.starts_with('>'))
                                            })
                                            .and_then(v_next_partner_ty)
                                            .is_some_and(|pt| partner_matches(&pt));
                                    let v_before_cmp = low_outer_after
                                        && before
                                            .strip_suffix("==")
                                            .or_else(|| before.strip_suffix("!="))
                                            .or_else(|| before.strip_suffix("<="))
                                            .or_else(|| before.strip_suffix(">="))
                                            .or_else(|| {
                                                before
                                                    .strip_suffix('<')
                                                    .filter(|p| !p.ends_with('<'))
                                            })
                                            .or_else(|| {
                                                before.strip_suffix('>').filter(|p| {
                                                    !p.ends_with('>') && !p.ends_with('-')
                                                })
                                            })
                                            .and_then(v_prev_partner_ty)
                                            .is_some_and(|pt| partner_matches(&pt));
                                    let v_after_add_bit = !before.ends_with(['*', '/', '%'])
                                        && a_t
                                            .strip_prefix('+')
                                            .filter(|r| !r.starts_with('+'))
                                            .or_else(|| {
                                                a_t.strip_prefix('-').filter(|r| {
                                                    !r.starts_with('-') && !r.starts_with('>')
                                                })
                                            })
                                            .or_else(|| {
                                                a_t.strip_prefix('|')
                                                    .filter(|r| !r.starts_with('|'))
                                            })
                                            .or_else(|| a_t.strip_prefix('^'))
                                            .or_else(|| {
                                                a_t.strip_prefix('&')
                                                    .filter(|r| !r.starts_with('&'))
                                            })
                                            .and_then(v_next_partner_ty)
                                            .is_some_and(|pt| partner_matches(&pt));
                                    let v_before_add_bit = !a_t.starts_with(['*', '/', '%'])
                                        && before
                                            .strip_suffix('+')
                                            .filter(|p| !p.ends_with('+'))
                                            .or_else(|| {
                                                before.strip_suffix('-').filter(|p| {
                                                    !p.ends_with('-') && !p.ends_with('>')
                                                })
                                            })
                                            .or_else(|| {
                                                before
                                                    .strip_suffix('|')
                                                    .filter(|p| !p.ends_with('|'))
                                            })
                                            .or_else(|| before.strip_suffix('^'))
                                            .or_else(|| {
                                                before
                                                    .strip_suffix('&')
                                                    .filter(|p| !p.ends_with('&'))
                                            })
                                            .and_then(v_prev_partner_ty)
                                            .is_some_and(|pt| partner_matches(&pt));
                                    if v_after_cmp
                                        || v_before_cmp
                                        || v_after_add_bit
                                        || v_before_add_bit
                                    {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule M: Mask-absorbed int cast `(W-bit)x & mask` -> `x & mask` when `mask <= (1<<min(W,31))-1`.
                            if !is_deref_cast
                                && !before
                                    .ends_with(['~', '-', '+', '/', '%', '*', '!', '&', '|', '^'])
                                && !before.ends_with("<<")
                                && !before.ends_with(">>")
                                && !matches!(cty.trim(), "bool" | "_Bool")
                                && let Some((w_bits, _)) =
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(cty)
                                && w_bits >= 8
                                && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    inner,
                                    var_c_types,
                                    field_types,
                                )
                                .is_some_and(|ity| {
                                    !matches!(ity.trim(), "bool" | "_Bool")
                                        && crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                            &ity,
                                        )
                                        .is_some()
                                })
                                && let Some(amp_rest) = after
                                    .trim_start()
                                    .strip_prefix('&')
                                    .filter(|r| !r.starts_with('&'))
                            {
                                let mask_part_raw = amp_rest.trim_start();
                                let mask_has_tilde = mask_part_raw.starts_with('~');
                                let mask_part = if mask_has_tilde {
                                    mask_part_raw[1..].trim_start()
                                } else {
                                    mask_part_raw
                                };
                                let tok_len = mask_part
                                    .bytes()
                                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                    .count();
                                let mask_tok = &mask_part[..tok_len];
                                let post_mask = mask_part[tok_len..].trim_start();
                                let post_ok = post_mask.is_empty()
                                    || post_mask.starts_with([')', ',', ';'])
                                    || post_mask.starts_with("==")
                                    || post_mask.starts_with("!=")
                                    || post_mask.starts_with("&&")
                                    || post_mask.starts_with("||");
                                let max_mask = (1u64 << w_bits.min(31)) - 1;
                                let mask_is_ull =
                                    mask_tok.ends_with("ULL") || mask_tok.ends_with("ull");
                                if post_ok
                                    && ((!mask_has_tilde
                                        && parse_any_nonneg_u64_lit(mask_tok)
                                            .is_some_and(|m| m <= max_mask))
                                        || (w_bits == 64
                                            && mask_is_ull
                                            && parse_any_nonneg_u64_lit(mask_tok).is_some()))
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }
                            if !is_deref_cast
                                && cty.trim() == "uint32_t"
                                && before.trim_end().ends_with('(')
                                && !before
                                    .ends_with(['~', '-', '+', '/', '%', '*', '!', '&', '|', '^'])
                                && !before.ends_with("<<")
                                && !before.ends_with(">>")
                                && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    inner,
                                    var_c_types,
                                    field_types,
                                )
                                .is_some_and(|ity| {
                                    matches!(ity.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                })
                                && let Some(rsh_rest) = after.trim_start().strip_prefix(">>")
                            {
                                let sh_part = rsh_rest.trim_start();
                                let sh_len = sh_part
                                    .bytes()
                                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                    .count();
                                let sh_tok = &sh_part[..sh_len];
                                let post_sh = sh_part[sh_len..].trim_start();
                                if let Some(sh) = parse_any_nonneg_u64_lit(sh_tok)
                                    && sh < 32
                                    && let Some(after_rp) = post_sh.strip_prefix(')')
                                    && let Some(amp_rest) = after_rp
                                        .trim_start()
                                        .strip_prefix('&')
                                        .filter(|r| !r.starts_with('&'))
                                {
                                    let mask_part = amp_rest.trim_start();
                                    let tok_len = mask_part
                                        .bytes()
                                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                        .count();
                                    let mask_tok = &mask_part[..tok_len];
                                    let post_mask = mask_part[tok_len..].trim_start();
                                    let post_ok = post_mask.is_empty()
                                        || post_mask.starts_with([')', ',', ';'])
                                        || post_mask.starts_with("==")
                                        || post_mask.starts_with("!=")
                                        || post_mask.starts_with("&&")
                                        || post_mask.starts_with("||");
                                    if post_ok
                                        && parse_any_nonneg_u64_lit(mask_tok).is_some_and(|m| {
                                            m.checked_shl(sh as u32)
                                                .is_some_and(|shifted| shifted <= 0xFFFF_FFFF)
                                        })
                                    {
                                        if needs_parens_around_unwrapped(inner, before, after) {
                                            out.push('(');
                                            out.push_str(inner);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule M-inner: `(W-bit)(lhs & mask)` -> `(lhs & mask)` when `mask <= (1<<min(W,31))-1`.
                            if !is_deref_cast
                                && !before.ends_with('~')
                                && !matches!(cty.trim(), "bool" | "_Bool")
                                && let Some((w_bits, _)) =
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(cty)
                                && w_bits >= 8
                                && let Some((lhs_part, mask_tok)) =
                                    split_top_level_bitand_lit(inner)
                                && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    lhs_part,
                                    var_c_types,
                                    field_types,
                                )
                                .is_some_and(|ity| {
                                    !crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                                        && !matches!(
                                            ity.trim(),
                                            "bool" | "_Bool" | "float" | "double"
                                        )
                                })
                                && parse_any_nonneg_u64_lit(mask_tok).is_some_and(|m| {
                                    let max_m = (1u64 << w_bits.min(31)) - 1;
                                    m <= max_m
                                })
                            {
                                if needs_parens_around_unwrapped(inner, before, after) {
                                    out.push('(');
                                    out.push_str(inner);
                                    out.push(')');
                                } else {
                                    out.push_str(inner);
                                }
                                i = op_end;
                                changed = true;
                                continue;
                            }
                            // Rule U2: `(uint64_t)(lhs & 0xFFFFFFFF)` -> `(lhs & 0xFFFFFFFFULL)`.
                            if !is_deref_cast
                                && cty.trim() == "uint64_t"
                                && !before.ends_with('~')
                                && let Some(lhs_part) = split_top_level_bitand_u32_max(inner)
                                && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    lhs_part,
                                    var_c_types,
                                    field_types,
                                )
                                .is_some_and(|ty| {
                                    !crate::ssa_decompile::types_structs::is_pointer_c_type(&ty)
                                        && !matches!(
                                            ty.trim(),
                                            "bool" | "_Bool" | "float" | "double"
                                        )
                                })
                            {
                                let rebuilt = format!("{lhs_part} & 0xFFFFFFFFULL");
                                if needs_parens_around_unwrapped(&rebuilt, before, after) {
                                    out.push('(');
                                    out.push_str(&rebuilt);
                                    out.push(')');
                                } else {
                                    out.push_str(&rebuilt);
                                }
                                i = op_end;
                                changed = true;
                                continue;
                            }

                            // Rule U3: `(uint64_t)((uint8_t)x >> k)` / `(uint64_t)((uint8_t)x)` in bounded offset scale `* m` or `<< sh`.
                            if !is_deref_cast
                                && matches!(cty.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                && !before.ends_with(['~', '-'])
                                && is_bounded_u8_or_rshift(inner)
                            {
                                let a_t = after.trim_start();
                                let safe_scale = a_t
                                    .strip_prefix('*')
                                    .and_then(|r| {
                                        let tok = r
                                            .trim_start()
                                            .split([' ', '\t', ')', ';', ',', '+', '-'])
                                            .next()
                                            .unwrap_or("");
                                        parse_any_nonneg_u64_lit(tok)
                                            .filter(|&m| (1..=65536).contains(&m))
                                    })
                                    .is_some()
                                    || a_t
                                        .strip_prefix("<<")
                                        .and_then(|r| {
                                            let tok = r
                                                .trim_start()
                                                .split([' ', '\t', ')', ';', ',', '+', '-'])
                                                .next()
                                                .unwrap_or("");
                                            parse_any_nonneg_u64_lit(tok).filter(|&sh| sh <= 20)
                                        })
                                        .is_some();
                                if safe_scale {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule U4: `(uint64_t)u32_expr * K` -> `u32_expr * KULL` (C11 zero-extends unsigned <=32b).
                            if !is_deref_cast
                                && matches!(cty.trim(), "uint64_t" | "uintptr_t" | "size_t")
                                && !before.ends_with(['~', '-', '*', '/', '%'])
                            {
                                let inner_is_u32 = parse_full_cast(inner).is_some_and(|(it, _)| {
                                    matches!(it.trim(), "uint8_t" | "uint16_t" | "uint32_t")
                                }) || crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    inner,
                                    var_c_types,
                                    field_types,
                                )
                                .is_some_and(|ity| {
                                    matches!(ity.trim(), "uint8_t" | "uint16_t" | "uint32_t")
                                });
                                let a_t = after.trim_start();
                                if inner_is_u32
                                    && let Some(mul_rest) = a_t.strip_prefix('*')
                                    && !mul_rest.starts_with('*')
                                {
                                    let k_ws = mul_rest.len() - mul_rest.trim_start().len();
                                    let k_part = mul_rest.trim_start();
                                    let k_len = k_part
                                        .bytes()
                                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                        .count();
                                    let k_tok = &k_part[..k_len];
                                    let k_plain = !k_tok.is_empty()
                                        && !k_tok.ends_with(['u', 'U', 'l', 'L'])
                                        && parse_any_nonneg_u64_lit(k_tok)
                                            .is_some_and(|k| (1..=0x7FFF_FFFF).contains(&k));
                                    if k_plain {
                                        let inner_emit =
                                            crate::hir::printer::strip_outer_parens(inner).trim();
                                        if needs_parens_around_unwrapped(inner_emit, before, " * ")
                                        {
                                            out.push('(');
                                            out.push_str(inner_emit);
                                            out.push(')');
                                        } else {
                                            out.push_str(inner_emit);
                                        }
                                        out.push_str(" * ");
                                        out.push_str(k_tok);
                                        out.push_str("ULL");
                                        let consumed = (after.len() - a_t.len()) + 1 + k_ws + k_len;
                                        i = op_end + consumed;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule J: Same-width sign cast on `==` / `!=` with small non-negative literal <= 0x7FFF_FFFF.
                            if !is_deref_cast
                                && matches!(
                                    cty.trim(),
                                    "uint32_t" | "int32_t" | "uint64_t" | "int64_t"
                                )
                                && let Some(actual_ty) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && matches!(
                                    (cty.trim(), actual_ty.trim()),
                                    ("uint32_t", "int32_t")
                                        | ("int32_t", "uint32_t")
                                        | ("uint64_t", "int64_t")
                                        | ("int64_t", "uint64_t")
                                )
                            {
                                let after_t = after.trim_start();
                                let safe_j_lit = |tok: &str| -> bool {
                                    tok == "-1" || parse_small_nonneg_int_lit(tok).is_some()
                                };
                                let safe_after_eq = (after_t.starts_with("==")
                                    || after_t.starts_with("!="))
                                    && (before.is_empty()
                                        || before.ends_with(['(', ',', ';', '=', '?', ':'])
                                        || before.ends_with("&&")
                                        || before.ends_with("||"))
                                    && safe_j_lit(
                                        after_t[2..]
                                            .trim_start()
                                            .split([' ', '\t', ')', ';', ',', '&', '|', '?', ':'])
                                            .next()
                                            .unwrap_or(""),
                                    );
                                let safe_before_eq = (before.ends_with("==")
                                    || before.ends_with("!="))
                                    && (after_t.is_empty()
                                        || after_t.starts_with([')', ',', ';', '?', ':'])
                                        || after_t.starts_with("&&")
                                        || after_t.starts_with("||"))
                                    && safe_j_lit(
                                        before[..before.len() - 2]
                                            .trim_end()
                                            .rsplit([' ', '\t', '(', ';', ',', '&', '|', '?', ':'])
                                            .next()
                                            .unwrap_or(""),
                                    );
                                if safe_after_eq || safe_before_eq {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule N: Collapse double-cast byte-pointer arithmetic `(uint8_t *)(((x) + (uintptr_t)ptr) + off)`
                            // and eliminate `(uintptr_t)byte_ptr` inside any non-fn pointer arithmetic cast `*(T *)((uintptr_t)p + off)`.
                            if is_ptr_cast
                                && pointer_bytes == 8
                                && !cty.contains("(*)")
                                && let Some(after_uptr) = op_raw.strip_prefix("(uintptr_t)")
                            {
                                let u_in =
                                    crate::hir::printer::strip_outer_parens(after_uptr).trim();
                                let u_ty =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        u_in,
                                        var_c_types,
                                        field_types,
                                    );
                                let already_64_or_ptr = u_ty.as_deref().is_some_and(|t| {
                                    crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                                        || matches!(
                                            t.trim(),
                                            "uint64_t" | "int64_t" | "uintptr_t" | "intptr_t"
                                        )
                                });
                                if already_64_or_ptr {
                                    out.push('(');
                                    out.push_str(cty);
                                    out.push(')');
                                    out.push_str(
                                        &crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(
                                            u_in,
                                        ),
                                    );
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }
                            if !is_ptr_cast
                                && matches!(cty.trim(), "uint64_t" | "uintptr_t")
                                && before.contains('[')
                                && before
                                    .rfind('[')
                                    .is_some_and(|lb| before[lb + 1..].find(']').is_none())
                                && let Some(ity) =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                && crate::ssa_decompile::types_structs::scalar_c_int_bits(&ity)
                                    .is_some_and(|(b, is_s)| !is_s && b <= 64)
                                && (!after.trim_start().starts_with(['*', '/'])
                                    || after.trim_start()[1..]
                                        .trim_start()
                                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                        .next()
                                        .is_some_and(|tok| {
                                            tok.ends_with("ULL") || tok.ends_with("UL")
                                        }))
                            {
                                out.push_str(inner);
                                i = op_end;
                                changed = true;
                                continue;
                            }
                            if is_ptr_cast
                                && !cty.contains("(*)")
                                && !before.ends_with(['&', '~'])
                                && !after.trim_start().starts_with(['.', '[', '('])
                                && !after.trim_start().starts_with("->")
                            {
                                let ct_trim = cty.trim();
                                let direct_byte_ok = !is_deref_cast
                                    && matches!(ct_trim, "uint8_t *" | "char *" | "int8_t *");
                                if direct_byte_ok
                                    && let Some(rebuilt) = simplify_byte_ptr_arith_cast(
                                        ct_trim,
                                        op_raw,
                                        var_c_types,
                                        field_types,
                                    )
                                {
                                    if needs_parens_around_unwrapped(&rebuilt, before, after) {
                                        out.push('(');
                                        out.push_str(&rebuilt);
                                        out.push(')');
                                    } else {
                                        out.push_str(&rebuilt);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                if op_raw.contains("(uintptr_t)") {
                                    let cty_is_const = ct_trim.starts_with("const ");
                                    let candidates: &[&str] = if is_deref_cast || cty_is_const {
                                        &[
                                            "uint8_t *",
                                            "int8_t *",
                                            "char *",
                                            "const uint8_t *",
                                            "const int8_t *",
                                            "const char *",
                                        ]
                                    } else {
                                        &["uint8_t *", "int8_t *", "char *"]
                                    };
                                    let mut rebuilt_hit: Option<(String, bool)> = None;
                                    for byte_pty in candidates {
                                        if let Some(rebuilt) = simplify_byte_ptr_arith_cast(
                                            byte_pty,
                                            op_raw,
                                            var_c_types,
                                            field_types,
                                        ) && rebuilt.matches("(uintptr_t)").count()
                                            < op_raw.matches("(uintptr_t)").count()
                                            && rebuilt.matches('(').count()
                                                <= op_raw.matches('(').count()
                                        {
                                            let unwrap_byte = matches!(
                                                ct_trim,
                                                "uint8_t *" | "char *" | "int8_t *"
                                            ) && norm_c_cast_name(byte_pty)
                                                == norm_c_cast_name(ct_trim)
                                                && !rebuilt.starts_with('(');
                                            rebuilt_hit = Some((rebuilt, unwrap_byte));
                                            break;
                                        }
                                    }
                                    if let Some((rebuilt, unwrap_byte)) = rebuilt_hit {
                                        if unwrap_byte {
                                            if (is_deref_cast && rebuilt.contains(' '))
                                                || needs_parens_around_unwrapped(
                                                    &rebuilt, before, after,
                                                )
                                            {
                                                out.push('(');
                                                out.push_str(&rebuilt);
                                                out.push(')');
                                            } else {
                                                out.push_str(&rebuilt);
                                            }
                                        } else {
                                            out.push('(');
                                            out.push_str(cty);
                                            out.push_str(")(");
                                            out.push_str(&rebuilt);
                                            out.push(')');
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                            }

                            // Rule V2: Symmetric paired-cast elision on binary ops and `==`/`!=`.
                            if !is_deref_cast
                                && matches!(
                                    cty.trim(),
                                    "uint32_t" | "int32_t" | "uint64_t" | "int64_t"
                                )
                                && !before.ends_with(['~', '!', '*', '/', '%'])
                                && !before.ends_with("<<")
                                && !before.ends_with(">>")
                            {
                                let a_t = after.trim_start();
                                let pair_op = if let Some(rest) = a_t.strip_prefix("==") {
                                    Some(("==", rest))
                                } else if let Some(rest) = a_t.strip_prefix("!=") {
                                    Some(("!=", rest))
                                } else if let Some(rest) = a_t.strip_prefix("<=") {
                                    Some(("<=", rest))
                                } else if let Some(rest) = a_t.strip_prefix(">=") {
                                    Some((">=", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('<').filter(|r| !r.starts_with('<'))
                                {
                                    Some(("<", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('>').filter(|r| !r.starts_with('>'))
                                {
                                    Some((">", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('+').filter(|r| !r.starts_with('+'))
                                {
                                    Some(("+", rest))
                                } else if let Some(rest) = a_t
                                    .strip_prefix('-')
                                    .filter(|r| !r.starts_with('-') && !r.starts_with('>'))
                                {
                                    Some(("-", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('*').filter(|r| !r.starts_with('*'))
                                {
                                    Some(("*", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('&').filter(|r| !r.starts_with('&'))
                                {
                                    Some(("&", rest))
                                } else if let Some(rest) =
                                    a_t.strip_prefix('|').filter(|r| !r.starts_with('|'))
                                {
                                    Some(("|", rest))
                                } else {
                                    a_t.strip_prefix('^').map(|rest| ("^", rest))
                                };
                                if let Some((pop, rest_p)) = pair_op {
                                    let rhs_t = rest_p.trim_start();
                                    let rhs_ws = rest_p.len() - rhs_t.len();
                                    let rhs_s =
                                        op_end + (after.len() - a_t.len()) + pop.len() + rhs_ws;
                                    if current.as_bytes().get(rhs_s) == Some(&b'(')
                                        && let Some(rc_rel) = current[rhs_s + 1..].find(')')
                                        && current[rhs_s + 1..rhs_s + 1 + rc_rel].trim()
                                            == cty.trim()
                                    {
                                        let ra_s = rhs_s + 1 + rc_rel + 1;
                                        let ra_t = current[ra_s..].trim_start();
                                        let ro_s = ra_s + (current[ra_s..].len() - ra_t.len());
                                        if let Some(ro_e) =
                                            parse_simple_cast_operand_end(&current, ro_s)
                                        {
                                            let r_after = current[ro_e..].trim_start();
                                            let r_inner = crate::hir::printer::strip_outer_parens(
                                                &current[ro_s..ro_e],
                                            )
                                            .trim();
                                            let r_ok = !r_after.starts_with(['(', '[', '.'])
                                                && !r_after.starts_with("->")
                                                && !r_after.starts_with("<<")
                                                && !r_after.starts_with(">>");
                                            let l_ty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                    inner,
                                                    var_c_types,
                                                    field_types,
                                                );
                                            let r_ty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                    r_inner,
                                                    var_c_types,
                                                    field_types,
                                                );
                                            let target_bits =
                                                if matches!(cty.trim(), "uint32_t" | "int32_t") {
                                                    32u16
                                                } else {
                                                    64u16
                                                };
                                            let eq_same_opp = matches!(pop, "==" | "!=")
                                                    && (before.is_empty()
                                                        || before.ends_with([
                                                            '(', ',', ';', '=', '?', ':',
                                                        ])
                                                        || before.ends_with("&&")
                                                        || before.ends_with("||"))
                                                    && (r_after.is_empty()
                                                        || r_after.starts_with([
                                                            ')', ',', ';', '?', ':',
                                                        ])
                                                        || r_after.starts_with("&&")
                                                        || r_after.starts_with("||"))
                                                    && l_ty.as_deref().is_some_and(|t| {
                                                        crate::ssa_decompile::types_structs::scalar_c_int_bits(t)
                                                            .is_some_and(|(b, _)| b == target_bits)
                                                    })
                                                    && r_ty.as_deref().is_some_and(|t| {
                                                        crate::ssa_decompile::types_structs::scalar_c_int_bits(t)
                                                            .is_some_and(|(b, _)| b == target_bits)
                                                    })
                                                    && l_ty.as_deref().map(norm_c_cast_name)
                                                        == r_ty.as_deref().map(norm_c_cast_name);
                                            let strip_rhs_u32 = cty.trim() == "uint32_t"
                                                    && !matches!(pop, "==" | "!=")
                                                    && r_ty.as_deref().is_some_and(|t| {
                                                        !crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                                                            && crate::ssa_decompile::types_structs::scalar_c_int_bits(t)
                                                                .is_some_and(|(b, _)| b <= 32)
                                                    })
                                                    && !(matches!(pop, "+" | "-" | "*")
                                                        && (r_after.starts_with(['*', '/', '%'])
                                                            || before.ends_with(['*', '/', '%'])));
                                            if r_ok && eq_same_opp {
                                                if needs_parens_around_unwrapped(
                                                    inner,
                                                    before,
                                                    &format!(" {pop} "),
                                                ) {
                                                    out.push('(');
                                                    out.push_str(inner);
                                                    out.push(')');
                                                } else {
                                                    out.push_str(inner);
                                                }
                                                out.push(' ');
                                                out.push_str(pop);
                                                out.push(' ');
                                                if needs_parens_around_unwrapped(
                                                    r_inner,
                                                    " ",
                                                    &current[ro_e..],
                                                ) {
                                                    out.push('(');
                                                    out.push_str(r_inner);
                                                    out.push(')');
                                                } else {
                                                    out.push_str(r_inner);
                                                }
                                                i = ro_e;
                                                changed = true;
                                                continue;
                                            }
                                            if r_ok && strip_rhs_u32 {
                                                out.push_str(&current[i..rhs_s]);
                                                if needs_parens_around_unwrapped(
                                                    r_inner,
                                                    " ",
                                                    &current[ro_e..],
                                                ) {
                                                    out.push('(');
                                                    out.push_str(r_inner);
                                                    out.push(')');
                                                } else {
                                                    out.push_str(r_inner);
                                                }
                                                i = ro_e;
                                                changed = true;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }

                            // Rule L: Return-statement cast matching function return type.
                            if !is_deref_cast
                                && let Some(ret_ty) = ret_c_type
                                && is_return_prefix(before)
                                && after.trim() == ";"
                            {
                                let ity_opt =
                                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    );
                                let inner_is_vptr = is_void_pointer_expr(
                                    inner,
                                    var_c_types,
                                    field_types,
                                    void_ptr_externs,
                                );
                                let strip_ret = if is_ptr_cast
                                    && !cty.contains("(*)")
                                    && crate::ssa_decompile::types_structs::is_pointer_c_type(
                                        ret_ty,
                                    )
                                    && !ret_ty.contains("(*)")
                                    && (inner_is_vptr
                                        || matches!(inner, "0" | "0x0" | "0U" | "0ULL"))
                                {
                                    true
                                } else if matches!(ret_ty.trim(), "void *" | "const void *")
                                    && is_ptr_cast
                                    && !cty.contains("(*)")
                                {
                                    ity_opt.as_deref().is_some_and(|ity| {
                                        crate::ssa_decompile::types_structs::is_pointer_c_type(ity)
                                            && !ity.contains("(*)")
                                            && (ret_ty.trim() == "const void *"
                                                || !ity.trim_start().starts_with("const "))
                                    })
                                } else if let (Some((rb, _)), Some((cb, _))) = (
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(ret_ty),
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(cty),
                                ) && (is_cmp_or_logic_expr(inner)
                                    || (rb >= 32 && cb >= 32 && is_small_nonneg_ternary(inner)))
                                {
                                    true
                                } else if !matches!(ret_ty.trim(), "bool" | "_Bool")
                                    && !matches!(cty.trim(), "bool" | "_Bool")
                                    && let (Some((rb, _)), Some((cb, _))) = (
                                        crate::ssa_decompile::types_structs::scalar_c_int_bits(
                                            ret_ty,
                                        ),
                                        crate::ssa_decompile::types_structs::scalar_c_int_bits(cty),
                                    )
                                    && (rb <= cb
                                        || (cb == 32
                                            && cty.trim() == "uint32_t"
                                            && (ity_opt.as_deref().is_some_and(|ity| {
                                                crate::ssa_decompile::types_structs::scalar_c_int_bits(ity)
                                                    .is_some_and(|(ib, is_s)| !is_s && ib <= 32)
                                            }) || {
                                                let bi = crate::hir::printer::strip_outer_parens(inner).trim();
                                                [" + ", " - ", " | ", " & ", " ^ "].iter().find_map(|op| {
                                                    let (l, r) = bi.split_once(op)?;
                                                    let l = crate::hir::printer::strip_outer_parens(l).trim();
                                                    let r = crate::hir::printer::strip_outer_parens(r).trim();
                                                    if l.contains(['+', '-', '|', '&', '^', '(', ')'])
                                                        || r.contains(['+', '-', '|', '&', '^', '(', ')'])
                                                    {
                                                        return None;
                                                    }
                                                    let is_u32_atom = |a: &str| {
                                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                                            a,
                                                            var_c_types,
                                                            field_types,
                                                        )
                                                        .is_some_and(|t| {
                                                            matches!(t.trim(), "uint32_t" | "uint16_t" | "uint8_t" | "bool")
                                                        })
                                                    };
                                                    let is_nonneg_i32_lit = |a: &str| {
                                                        parse_any_nonneg_u64_lit(a)
                                                            .is_some_and(|v| v <= i32::MAX as u64)
                                                    };
                                                    Some(
                                                        (is_u32_atom(l) && (is_u32_atom(r) || is_nonneg_i32_lit(r)))
                                                            || (is_nonneg_i32_lit(l) && is_u32_atom(r)),
                                                    )
                                                }).unwrap_or(false)
                                            })))
                                {
                                    ity_opt.as_deref().is_some_and(|ity| {
                                        !crate::ssa_decompile::types_structs::is_pointer_c_type(ity)
                                            && !ity.starts_with("struct ")
                                            && !ity.starts_with("union ")
                                            && !matches!(ity.trim(), "float" | "double")
                                    }) || is_definitely_integer_expr(
                                        inner,
                                        var_c_types,
                                        field_types,
                                        void_ptr_externs,
                                    )
                                } else {
                                    false
                                };
                                if strip_ret {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule C2 & bool-shift: run before `!adjacent_op_sensitive` so `(uint32_t)b << K`
                            // and `(T *)(uintptr_t)((uint32_t)expr)` fire cleanly.
                            if !is_deref_cast {
                                if cty.trim() == "uintptr_t"
                                    && let Some((inner_cast, inner_arg)) = parse_full_cast(inner)
                                    && inner_cast.trim() == "uint32_t"
                                    && let Some(aty) =
                                        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                            crate::hir::printer::strip_outer_parens(inner_arg)
                                                .trim(),
                                            var_c_types,
                                            field_types,
                                        )
                                    && crate::ssa_decompile::types_structs::scalar_c_int_bits(&aty)
                                        .is_some_and(|(b, is_s)| !is_s && b <= 32)
                                {
                                    let arg_clean =
                                        crate::hir::printer::strip_outer_parens(inner_arg).trim();
                                    out.push_str("(uintptr_t)");
                                    if needs_parens_around_unwrapped(
                                        arg_clean,
                                        "(uintptr_t)",
                                        after,
                                    ) {
                                        out.push('(');
                                        out.push_str(arg_clean);
                                        out.push(')');
                                    } else {
                                        out.push_str(arg_clean);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                // Rule C3b: `(narrow_int)(uintptr_t)int_expr` -> `(narrow_int)int_expr`
                                // when `int_expr` is already a scalar integer (not a pointer).
                                if matches!(
                                    cty.trim(),
                                    "uint32_t"
                                        | "int32_t"
                                        | "uint16_t"
                                        | "int16_t"
                                        | "uint8_t"
                                        | "int8_t"
                                ) && let Some((inner_cast, inner_arg)) = parse_full_cast(inner)
                                    && inner_cast.trim() == "uintptr_t"
                                {
                                    let arg_clean =
                                        crate::hir::printer::strip_outer_parens(inner_arg).trim();
                                    if crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        arg_clean,
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| {
                                        !crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                            && crate::ssa_decompile::types_structs::scalar_c_int_bits(&t)
                                                .is_some()
                                    }) {
                                        out.push('(');
                                        out.push_str(cty.trim());
                                        out.push(')');
                                        if needs_parens_around_unwrapped(
                                            arg_clean,
                                            &format!("({})", cty.trim()),
                                            after,
                                        ) {
                                            out.push('(');
                                            out.push_str(arg_clean);
                                            out.push(')');
                                        } else {
                                            out.push_str(arg_clean);
                                        }
                                        i = op_end;
                                        changed = true;
                                        continue;
                                    }
                                }
                                // Rule C3: redundant `(uintptr_t)int_expr` when `int_expr` is already a scalar integer
                                // and the outer context is NOT immediately a pointer cast `(T *)`.
                                if cty.trim() == "uintptr_t"
                                    && !before.trim_end().ends_with("*)")
                                    && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| {
                                        !crate::ssa_decompile::types_structs::is_pointer_c_type(&t)
                                            && crate::ssa_decompile::types_structs::scalar_c_int_bits(&t)
                                                .is_some()
                                    })
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                                if cty.trim() == "uint32_t"
                                    && after.trim_start().starts_with("<<")
                                    && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                        inner,
                                        var_c_types,
                                        field_types,
                                    )
                                    .is_some_and(|t| matches!(t.trim(), "bool" | "_Bool"))
                                {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }

                            // Rule D: Small constant literals & comparison-only results under scalar int cast.
                            if !is_deref_cast
                                && !adjacent_op_sensitive(before, after)
                                && !matches!(cty.trim(), "bool" | "_Bool")
                                && let Some((bits, _)) =
                                    crate::ssa_decompile::types_structs::scalar_c_int_bits(cty)
                                && bits >= 8
                            {
                                let strip_lit = bits >= 32
                                    && allow_const_strip
                                    && parse_small_nonneg_int_lit(inner)
                                        .is_some_and(|v| v == 0 || bits == 32)
                                    && !(after.trim_start().starts_with("<<")
                                        || after.trim_start().starts_with(">>"));
                                let strip_cmp_plus_lit = bits == 32
                                    && cty.trim() == "uint32_t"
                                    && inner
                                        .strip_suffix(" + 1")
                                        .is_some_and(|lhs| is_cmp_or_logic_expr(lhs.trim()));
                                let strip_cmp = strip_cmp_plus_lit
                                    || (bits >= 32 && is_comparison_only_expr(inner))
                                    || (bits >= 8
                                        && is_cmp_or_logic_expr(inner)
                                        && !before.ends_with(['~', '&'])
                                        && !after.trim_start().starts_with("<<")
                                        && !after.trim_start().starts_with(">>"));
                                if strip_lit || strip_cmp {
                                    if needs_parens_around_unwrapped(inner, before, after) {
                                        out.push('(');
                                        out.push_str(inner);
                                        out.push(')');
                                    } else {
                                        out.push_str(inner);
                                    }
                                    i = op_end;
                                    changed = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        current = out;
        if !changed {
            break;
        }
    }
    current = strip_void_ptr_call_arg_casts(&current, var_c_types, field_types, void_ptr_externs);
    current = strip_unprototyped_call_arg_casts(
        &current,
        var_c_types,
        field_types,
        unprototyped_externs,
        pointer_bytes,
    );
    current = simplify_bg3_pointer_idioms(&current, var_c_types);
    if pointer_bytes == 4 && current.contains(" + 0xFFFFFF") {
        // Fold 32-bit negative displacements `+ 0xFFFFFFFC` -> `- 4` inside deref/pointer contexts.
        for (pat, repl) in [
            (" + 0xFFFFFFFC)", " - 4)"),
            (" + 0xFFFFFFF8)", " - 8)"),
            (" + 0xFFFFFFF4)", " - 12)"),
            (" + 0xFFFFFFF0)", " - 16)"),
            (" + 0xFFFFFFEC)", " - 20)"),
            (" + 0xFFFFFFE8)", " - 24)"),
        ] {
            if current.contains(pat) {
                current = current.replace(pat, repl);
            }
        }
    }
    // Rule F / G / G2: strip redundant pointer/uintptr_t casts involving `void *` or matching int assignment casts,
    // including inline single-statement `if (...) <then>; [else <else>;]` wrappers.
    let trimmed_cur = current.trim();
    if let Some(after_if) = trimmed_cur.strip_prefix("if (") {
        let ab = after_if.as_bytes();
        let mut d = 1usize;
        let mut close_if = None;
        let mut in_q: Option<u8> = None;
        let mut idx = 0usize;
        while idx < ab.len() {
            let ch = ab[idx];
            if let Some(q) = in_q {
                if ch == b'\\' && idx + 1 < ab.len() {
                    idx += 2;
                    continue;
                }
                if ch == q {
                    in_q = None;
                }
            } else if ch == b'"' || ch == b'\'' {
                in_q = Some(ch);
            } else if ch == b'(' {
                d += 1;
            } else if ch == b')' {
                d -= 1;
                if d == 0 {
                    close_if = Some(idx);
                    break;
                }
            }
            idx += 1;
        }
        if let Some(ci) = close_if {
            let cond_head = &trimmed_cur[..4 + ci + 1];
            let arms = after_if[ci + 1..].trim();
            let mut else_split = None;
            let arb = arms.as_bytes();
            let mut d2 = 0usize;
            let mut iq2: Option<u8> = None;
            let mut k = 0usize;
            while k < arb.len() {
                let ch = arb[k];
                if let Some(q) = iq2 {
                    if ch == b'\\' && k + 1 < arb.len() {
                        k += 2;
                        continue;
                    }
                    if ch == q {
                        iq2 = None;
                    }
                } else if ch == b'"' || ch == b'\'' {
                    iq2 = Some(ch);
                } else if matches!(ch, b'(' | b'[') {
                    d2 += 1;
                } else if matches!(ch, b')' | b']') {
                    d2 = d2.saturating_sub(1);
                } else if d2 == 0 && arms[k..].starts_with(" else ") {
                    else_split = Some(k);
                    break;
                }
                k += 1;
            }
            if let Some(es) = else_split {
                let raw_then = arms[..es].trim();
                let raw_else = arms[es + 6..].trim();
                if !raw_then.contains('{') && (raw_else == "{" || !raw_else.contains('{')) {
                    let then_zeroed = collapse_branch_zero_ptr_assign(
                        cond_head,
                        raw_then,
                        var_c_types,
                        field_types,
                    );
                    let then_arm = simplify_top_level_assign_stmt(
                        then_zeroed.as_deref().unwrap_or(raw_then),
                        var_c_types,
                        field_types,
                        void_ptr_externs,
                        int_returning_externs,
                        unprototyped_externs,
                    );
                    let else_arm = if raw_else == "{" {
                        "{".to_owned()
                    } else {
                        simplify_top_level_assign_stmt(
                            raw_else,
                            var_c_types,
                            field_types,
                            void_ptr_externs,
                            int_returning_externs,
                            unprototyped_externs,
                        )
                    };
                    let joined = format!("{cond_head} {then_arm} else {else_arm}");
                    return enforce_c11_uintptr_cast_hygiene(&joined, var_c_types, field_types);
                }
            } else if !arms.is_empty() && !arms.contains('{') {
                let then_zeroed =
                    collapse_branch_zero_ptr_assign(cond_head, arms, var_c_types, field_types);
                let then_arm = simplify_top_level_assign_stmt(
                    then_zeroed.as_deref().unwrap_or(arms),
                    var_c_types,
                    field_types,
                    void_ptr_externs,
                    int_returning_externs,
                    unprototyped_externs,
                );
                let joined = format!("{cond_head} {then_arm}");
                return enforce_c11_uintptr_cast_hygiene(&joined, var_c_types, field_types);
            }
        }
    }
    let mut res = simplify_top_level_assign_stmt(
        &current,
        var_c_types,
        field_types,
        void_ptr_externs,
        int_returning_externs,
        unprototyped_externs,
    );
    if res.contains("0 /* clobbered */") {
        for pfx in [
            "= (uint8_t *)(0 /* clobbered */)",
            "= (void *)(0 /* clobbered */)",
            "= (const void *)(0 /* clobbered */)",
            "= (int8_t *)(0 /* clobbered */)",
            "= (char *)(0 /* clobbered */)",
            "= (const char *)(0 /* clobbered */)",
            "return (uint8_t *)(0 /* clobbered */)",
            "return (void *)(0 /* clobbered */)",
            "return (const void *)(0 /* clobbered */)",
        ] {
            if res.contains(pfx) {
                let repl = if pfx.starts_with("return ") {
                    "return 0 /* clobbered */"
                } else {
                    "= 0 /* clobbered */"
                };
                res = res.replace(pfx, repl);
            }
        }
    }
    enforce_c11_uintptr_cast_hygiene(&res, var_c_types, field_types)
}

/// Post-promotion C11 `(uintptr_t)` hygiene pass.
/// Runs after all post-HIR variable types are finalized so GCC 15.2 emits zero
/// `-Wint-to-pointer-cast` / `-Wpointer-to-int-cast` warnings without adding casts
/// to already-safe sites.
#[inline(never)]
pub(crate) fn enforce_c11_uintptr_cast_hygiene(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let mut res = if !input.contains('(') {
        input.to_owned()
    } else {
        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len() + 16);
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        let mut changed = false;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                out.push(b as char);
                if b == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                out.push(b as char);
                i += 1;
                continue;
            }
            if b == b'('
                && let Some(close) = input[i + 1..].find(')').map(|rel| i + 1 + rel)
            {
                let cty = input[i + 1..close].trim();
                let is_narrow_cast = matches!(
                    cty,
                    "int32_t" | "uint32_t" | "int16_t" | "uint16_t" | "int8_t" | "uint8_t"
                );
                let is_ptr_cast = (cty.ends_with('*') && !cty.contains("(*)")) || cty == "fn_ptr_t";
                if (is_narrow_cast || is_ptr_cast) && is_valid_cast_type(cty) {
                    let after_ws_pos = close + 1 + input[close + 1..].len()
                        - input[close + 1..].trim_start().len();
                    let after_cast = &input[after_ws_pos..];
                    let before = out.trim_end();
                    let not_sizeof = !before.ends_with("sizeof");
                    if not_sizeof
                        && !after_cast.is_empty()
                        && let Some(op_end) = parse_simple_cast_operand_end(input, after_ws_pos)
                    {
                        let op_raw = input[after_ws_pos..op_end].trim();
                        let inner = crate::hir::printer::strip_outer_parens(op_raw).trim();
                        // Do not skip a parenthesized comparison/logic expr just because its LHS starts with `(uintptr_t)`.
                        let already_uptr = !is_cmp_or_logic_expr(inner)
                            && (after_cast.starts_with("(uintptr_t)")
                                || after_cast.starts_with("((uintptr_t)"));
                        if already_uptr {
                            out.push(b as char);
                            i += 1;
                            continue;
                        }
                        if is_narrow_cast
                            && !inner.is_empty()
                            && crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                inner,
                                var_c_types,
                                field_types,
                            )
                            .as_deref()
                            .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type)
                        {
                            out.push('(');
                            out.push_str(cty);
                            out.push_str(")(uintptr_t)");
                            out.push_str(&enforce_c11_uintptr_cast_hygiene(
                                op_raw,
                                var_c_types,
                                field_types,
                            ));
                            i = op_end;
                            changed = true;
                            continue;
                        }
                        if is_ptr_cast
                            && !inner.is_empty()
                            && !matches!(inner, "0" | "0x0" | "0U" | "0ULL" | "NULL")
                            && (crate::ssa_decompile::types_structs::is_narrow_int_expr_with_fields(
                                inner,
                                var_c_types,
                                field_types,
                            ) || is_cmp_or_logic_expr(inner)
                                || all_refs_narrow_int_expr(inner, var_c_types, field_types)
                                || crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                                    inner,
                                    var_c_types,
                                    field_types,
                                )
                                .as_deref()
                                .is_some_and(|t| {
                                    matches!(t.trim(), "unsigned __int128" | "__int128")
                                }))
                        {
                            out.push('(');
                            out.push_str(cty);
                            out.push_str(")(uintptr_t)");
                            out.push_str(&enforce_c11_uintptr_cast_hygiene(
                                op_raw,
                                var_c_types,
                                field_types,
                            ));
                            i = op_end;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            out.push(b as char);
            i += 1;
        }
        if changed {
            if out.contains("(uintptr_t)((uint8_t *)\"") {
                out = out.replace("(uintptr_t)((uint8_t *)\"", "(uintptr_t)(\"");
            }
            out
        } else if input.contains("(uintptr_t)((uint8_t *)\"") {
            input.replace("(uintptr_t)((uint8_t *)\"", "(uintptr_t)(\"")
        } else {
            input.to_owned()
        }
    };
    // Collapse redundant double `(uintptr_t)` casts.
    while res.contains("(uintptr_t)(uintptr_t)") {
        res = res.replace("(uintptr_t)(uintptr_t)", "(uintptr_t)");
    }
    // Fix bare `1 << N` where N >= 31 to `1ULL << N` to prevent -Wshift-count-overflow.
    res = fix_c11_shift_overflow(&res);
    // Fix pointer-vs-integer and distinct-pointer comparisons.
    res = fix_c11_pointer_comparisons(&res, var_c_types, field_types);
    // Fix `-Wdiscarded-qualifiers` when assigning `const` pointers/rodata globals to non-const ptrs.
    fix_c11_const_discard_assign(&res, var_c_types, field_types)
}

fn fix_c11_const_discard_assign(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with('#') || !trimmed.contains(" = ") {
        return input.to_owned();
    }
    let Some((lhs_raw, rhs_raw)) =
        crate::ssa_decompile::types_structs::split_top_level_assign(trimmed)
    else {
        return input.to_owned();
    };
    let lhs_t = crate::hir::printer::strip_outer_parens(lhs_raw).trim();
    let has_semi = trimmed.ends_with(';');
    let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
    if rhs_t.is_empty() || matches!(rhs_t, "0" | "0x0" | "NULL") {
        return input.to_owned();
    }
    let lhs_ty = if lhs_t.starts_with("*(uint8_t **)") {
        Some("uint8_t *".to_owned())
    } else if lhs_t.starts_with("*(char **)") {
        Some("char *".to_owned())
    } else if lhs_t.starts_with("*(int8_t **)") {
        Some("int8_t *".to_owned())
    } else if let Some(rest) = lhs_t.strip_prefix('*')
        && let Some(vt) = var_c_types.get(rest.trim())
        && let Some(inner) = vt.trim().strip_suffix('*').map(str::trim)
        && crate::ssa_decompile::types_structs::is_pointer_c_type(inner)
    {
        Some(inner.to_owned())
    } else {
        crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            lhs_t,
            var_c_types,
            field_types,
        )
    };
    let Some(lty_raw) = lhs_ty else {
        return input.to_owned();
    };
    let lty = lty_raw.trim();
    if !crate::ssa_decompile::types_structs::is_pointer_c_type(lty)
        || lty.contains("const ")
        || lty.contains("(*)")
    {
        return input.to_owned();
    }
    let is_rodata_global_expr = |s: &str| -> bool {
        let bare = crate::hir::printer::strip_outer_parens(s).trim();
        let base = bare
            .split_once(" + ")
            .or_else(|| bare.split_once(" - "))
            .map_or(bare, |(b, _)| b.trim());
        base.strip_prefix("g_")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            && var_c_types
                .get(base)
                .is_none_or(|t| t.trim_start().starts_with("const "))
    };
    let is_const_ptr_rhs = |s: &str| -> bool {
        let bare = crate::hir::printer::strip_outer_parens(s).trim();
        if bare.starts_with(&format!("({lty})")) || (lty == "void *" && bare.starts_with('"')) {
            return false;
        }
        if crate::ssa_decompile::types_structs::expr_c_type_with_fields(
            bare,
            var_c_types,
            field_types,
        )
        .is_some_and(|t| t.trim_start().starts_with("const "))
        {
            return true;
        }
        matches!(lty, "uint8_t *" | "char *" | "int8_t *" | "void *") && is_rodata_global_expr(bare)
    };
    let leading_ws = &input[..input.len() - input.trim_start().len()];
    let semi = if has_semi { ";" } else { "" };
    // Handle ternary `cond ? a : b`
    let bytes = rhs_t.as_bytes();
    let mut depth = 0usize;
    let mut q_pos = None;
    let mut c_pos = None;
    let mut in_q: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_q {
            if b == b'\\' {
                continue;
            }
            if b == q {
                in_q = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
            continue;
        }
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'?' if depth == 0 && q_pos.is_none() => q_pos = Some(idx),
            b':' if depth == 0 && q_pos.is_some() && c_pos.is_none() => {
                c_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }
    if let (Some(qp), Some(cp)) = (q_pos, c_pos) {
        let cond = rhs_t[..qp].trim();
        let a = rhs_t[qp + 1..cp].trim();
        let b = rhs_t[cp + 1..].trim();
        let fix_a = is_const_ptr_rhs(a);
        let fix_b = is_const_ptr_rhs(b);
        if fix_a || fix_b {
            let na = if fix_a {
                format!(
                    "({lty}){}",
                    crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(a)
                )
            } else {
                a.to_owned()
            };
            let nb = if fix_b {
                format!(
                    "({lty}){}",
                    crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(b)
                )
            } else {
                b.to_owned()
            };
            return format!("{leading_ws}{lhs_t} = {cond} ? {na} : {nb}{semi}");
        }
        return input.to_owned();
    }
    if is_const_ptr_rhs(rhs_t) {
        return format!(
            "{leading_ws}{lhs_t} = ({lty}){}{semi}",
            crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(rhs_t)
        );
    }
    input.to_owned()
}

fn all_refs_narrow_int_expr(
    inner: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> bool {
    let trimmed = inner.trim_start();
    if trimmed.starts_with('&')
        || !inner.contains(['^', '|', '&', '+', '-', '*', '?', ':'])
        || inner.contains("->")
        || inner.contains("sizeof")
    {
        return false;
    }
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut saw_ref = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit()
                    || matches!(bytes[i], b'x' | b'X' | b'u' | b'U' | b'l' | b'L'))
            {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let tok = &inner[start..i];
            if inner[i..].trim_start().starts_with('(') {
                return false;
            }
            let Some(ty) = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                tok,
                var_c_types,
                field_types,
            ) else {
                return false;
            };
            if crate::ssa_decompile::types_structs::is_pointer_c_type(&ty)
                || !crate::ssa_decompile::types_structs::scalar_c_int_bits(&ty)
                    .is_some_and(|(bits, _)| bits <= 32)
            {
                return false;
            }
            saw_ref = true;
            continue;
        }
        i += 1;
    }
    saw_ref
}

fn fix_c11_shift_overflow(input: &str) -> String {
    if !input.contains(" << ") {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len() + 8);
    let mut i = 0usize;
    let mut in_q: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'1'
            && input[i + 1..].starts_with(" << ")
            && !out
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '>')
        {
            let rhs_start = i + 5;
            let rhs_end = input[rhs_start..]
                .find(|c: char| !c.is_ascii_alphanumeric())
                .map_or(input.len(), |r| rhs_start + r);
            let rhs_tok = &input[rhs_start..rhs_end];
            if let Some(sh) = parse_any_nonneg_u64_lit(rhs_tok)
                && sh >= 31
            {
                out.push_str("1ULL << ");
                out.push_str(rhs_tok);
                i = rhs_end;
                continue;
            }
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn fix_c11_pointer_comparisons(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = input.trim_start();
    if trimmed.starts_with('#')
        || (!input.contains(" == ")
            && !input.contains(" != ")
            && !input.contains(" < ")
            && !input.contains(" <= ")
            && !input.contains(" > ")
            && !input.contains(" >= "))
    {
        return input.to_owned();
    }
    let is_null_zero = |s: &str| {
        let t = crate::hir::printer::strip_outer_parens(s).trim();
        matches!(t, "0" | "0x0" | "0U" | "0u" | "0UL" | "0ULL" | "NULL")
    };
    let is_void_ptr = |ty: &str| {
        let t = ty.trim();
        t == "void *" || t == "const void *"
    };
    let norm_ptr_base = |ty: &str| -> String {
        let t = ty.trim();
        let t = t.strip_prefix("const ").unwrap_or(t).trim();
        let t = t.strip_suffix('*').unwrap_or(t).trim();
        t.to_owned()
    };
    let find_lhs_start = |s: &str, op_pos: usize| -> usize {
        let b = s.as_bytes();
        let mut depth = 0usize;
        let mut j = op_pos;
        while j > 0 {
            j -= 1;
            match b[j] {
                b')' | b']' => depth += 1,
                b'(' | b'[' => {
                    if depth == 0 {
                        return j + 1;
                    }
                    depth -= 1;
                }
                b';' | b',' | b'?' | b':' | b'=' | b'&' | b'|' if depth == 0 => {
                    // Check for `->`? No, `>` isn't in this list.
                    return j + 1;
                }
                _ => {}
            }
        }
        0
    };
    let find_rhs_end = |s: &str, rhs_start: usize| -> usize {
        let b = s.as_bytes();
        let mut depth = 0usize;
        let mut j = rhs_start;
        while j < b.len() {
            match b[j] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => {
                    if depth == 0 {
                        return j;
                    }
                    depth -= 1;
                }
                b';' | b',' | b'?' | b':' | b'&' | b'|' if depth == 0 => {
                    return j;
                }
                _ => {}
            }
            j += 1;
        }
        s.len()
    };

    let bytes = input.as_bytes();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut i = 0usize;
    let mut in_q: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
            i += 1;
            continue;
        }
        let op_len = if input[i..].starts_with(" == ")
            || input[i..].starts_with(" != ")
            || input[i..].starts_with(" <= ")
            || input[i..].starts_with(" >= ")
        {
            4
        } else if input[i..].starts_with(" < ") || input[i..].starts_with(" > ") {
            3
        } else {
            0
        };
        if op_len > 0 {
            let lhs_start = find_lhs_start(input, i);
            let rhs_start = i + op_len;
            let rhs_end = find_rhs_end(input, rhs_start);
            let lhs_raw = &input[lhs_start..i];
            let rhs_raw = &input[rhs_start..rhs_end];
            let lhs_trim = lhs_raw.trim();
            let rhs_trim = rhs_raw.trim();
            let is_eq =
                op_len == 4 && (input[i..].starts_with(" == ") || input[i..].starts_with(" != "));
            if !lhs_trim.is_empty() && !rhs_trim.is_empty() {
                let decay_1d_array = |ty: Option<String>| -> Option<String> {
                    let t = ty?;
                    let tr = t.trim();
                    if let Some((elem, rest)) = tr.split_once('[')
                        && rest.ends_with(']')
                        && !rest[..rest.len() - 1].contains('[')
                    {
                        return Some(format!("{} *", elem.trim()));
                    }
                    Some(t)
                };
                let lty = decay_1d_array(
                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        lhs_trim,
                        var_c_types,
                        field_types,
                    ),
                );
                let rty = decay_1d_array(
                    crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        rhs_trim,
                        var_c_types,
                        field_types,
                    ),
                );
                let l_ptr = lty
                    .as_deref()
                    .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type);
                let r_ptr = rty
                    .as_deref()
                    .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type);
                let l_int = {
                    let bare = crate::hir::printer::strip_outer_parens(lhs_trim).trim();
                    lty.as_deref().is_some_and(|t| {
                        !crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                            && !t.starts_with("struct ")
                            && !matches!(t.trim(), "float" | "double")
                    }) || parse_any_nonneg_u64_lit(bare).is_some()
                        || bare.starts_with('-')
                };
                let r_int = {
                    let bare = crate::hir::printer::strip_outer_parens(rhs_trim).trim();
                    rty.as_deref().is_some_and(|t| {
                        !crate::ssa_decompile::types_structs::is_pointer_c_type(t)
                            && !t.starts_with("struct ")
                            && !matches!(t.trim(), "float" | "double")
                    }) || parse_any_nonneg_u64_lit(bare).is_some()
                        || bare.starts_with('-')
                };
                if l_ptr && r_int && !(is_eq && is_null_zero(rhs_trim)) {
                    let l_ws = lhs_raw.len() - lhs_raw.trim_start().len();
                    let l_trail = lhs_raw.len() - lhs_raw.trim_end().len();
                    let ls = lhs_start + l_ws;
                    let le = i - l_trail;
                    edits.push((
                        ls,
                        le,
                        format!(
                            "(uintptr_t){}",
                            crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(lhs_trim)
                        ),
                    ));
                } else if r_ptr && l_int && !(is_eq && is_null_zero(lhs_trim)) {
                    let r_ws = rhs_raw.len() - rhs_raw.trim_start().len();
                    let r_trail = rhs_raw.len() - rhs_raw.trim_end().len();
                    let rs = rhs_start + r_ws;
                    let re = rhs_end - r_trail;
                    edits.push((
                        rs,
                        re,
                        format!(
                            "(uintptr_t){}",
                            crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(rhs_trim)
                        ),
                    ));
                } else if l_ptr
                    && r_ptr
                    && let (Some(lt), Some(rt)) = (lty.as_deref(), rty.as_deref())
                    && (!is_eq || (!is_void_ptr(lt) && !is_void_ptr(rt)))
                    && norm_ptr_base(lt) != norm_ptr_base(rt)
                {
                    let l_ws = lhs_raw.len() - lhs_raw.trim_start().len();
                    let l_trail = lhs_raw.len() - lhs_raw.trim_end().len();
                    let r_ws = rhs_raw.len() - rhs_raw.trim_start().len();
                    let r_trail = rhs_raw.len() - rhs_raw.trim_end().len();
                    edits.push((
                        lhs_start + l_ws,
                        i - l_trail,
                        format!(
                            "(uintptr_t){}",
                            crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(lhs_trim)
                        ),
                    ));
                    edits.push((
                        rhs_start + r_ws,
                        rhs_end - r_trail,
                        format!(
                            "(uintptr_t){}",
                            crate::ssa_decompile::types_structs::wrap_cast_atom_ssa(rhs_trim)
                        ),
                    ));
                }
            }
            i += op_len;
            continue;
        }
        i += 1;
    }
    if edits.is_empty() {
        return input.to_owned();
    }
    edits.sort_by_key(|e| e.0);
    let mut out = String::with_capacity(input.len() + edits.len() * 12);
    let mut cur = 0usize;
    for (s, e, repl) in edits {
        if s < cur {
            continue;
        }
        out.push_str(&input[cur..s]);
        out.push_str(&repl);
        cur = e;
    }
    out.push_str(&input[cur..]);
    out
}

pub(super) fn is_definitely_integer_expr(
    inner: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) -> bool {
    is_definitely_integer_expr_depth(inner, var_c_types, field_types, void_ptr_externs, 0)
}

fn is_definitely_integer_expr_depth(
    inner: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
    depth: usize,
) -> bool {
    if depth > 6 {
        return false;
    }
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    if t.is_empty() || t.starts_with(['"', '\'']) || (t.starts_with('&') && !t.starts_with("&&")) {
        return false;
    }
    if let Some((op_pos, op_len)) = {
        let tb = t.as_bytes();
        let mut d = 0usize;
        let mut found = None;
        let mut k = 0usize;
        while k < tb.len() {
            match tb[k] {
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                _ if d == 0 => {
                    for op in [" << ", " >> ", " + ", " - ", " * ", " & ", " | ", " ^ "] {
                        if t[k..].starts_with(op) {
                            found = Some((k, op.len()));
                        }
                    }
                }
                _ => {}
            }
            k += 1;
        }
        found
    } {
        let lhs = t[..op_pos].trim();
        let rhs = t[op_pos + op_len..].trim();
        if !lhs.is_empty()
            && !rhs.is_empty()
            && is_definitely_integer_expr_depth(
                lhs,
                var_c_types,
                field_types,
                void_ptr_externs,
                depth + 1,
            )
            && is_definitely_integer_expr_depth(
                rhs,
                var_c_types,
                field_types,
                void_ptr_externs,
                depth + 1,
            )
        {
            return true;
        }
    }
    if let Some((cty, _)) = parse_full_cast(t) {
        if crate::ssa_decompile::types_structs::is_pointer_c_type(cty) {
            return false;
        }
        return !matches!(cty.trim(), "float" | "double" | "long double")
            && crate::ssa_decompile::types_structs::scalar_c_int_bits(cty).is_some();
    }
    if let Some(ty) =
        crate::ssa_decompile::types_structs::expr_c_type_with_fields(t, var_c_types, field_types)
        && (crate::ssa_decompile::types_structs::is_pointer_c_type(&ty)
            || ty.starts_with("struct ")
            || ty.starts_with("union ")
            || matches!(ty.trim(), "float" | "double" | "long double"))
    {
        return false;
    }
    if let Some(fname) = parse_simple_call_name(t) {
        if void_ptr_externs.contains(fname) {
            return false;
        }
        return crate::ssa_decompile::default_type_library()
            .get_function_with_builtins(fname)
            .is_some_and(|sig| {
                matches!(
                    sig.return_type.as_ref(),
                    zeus_types::TypeKind::Int { .. } | zeus_types::TypeKind::Bool
                )
            });
    }
    let b = t.as_bytes();
    let mut i = 0usize;
    let mut saw_int_op = false;
    let mut in_q: Option<u8> = None;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = in_q {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            return false;
        }
        if ch == b'(' {
            if let Some(rel) = t[i + 1..].find(')') {
                let maybe_ty = t[i + 1..i + 1 + rel].trim();
                if is_valid_cast_type(maybe_ty) {
                    let is_ptr = crate::ssa_decompile::types_structs::is_pointer_c_type(maybe_ty);
                    let is_fp = matches!(maybe_ty, "float" | "double" | "long double");
                    let before_c = t[..i].trim_end();
                    if before_c.ends_with('*') && is_ptr {
                        // `*(int_T *)addr` deref: check pointee width
                        if maybe_ty.contains("float")
                            || maybe_ty.contains("double")
                            || maybe_ty.contains("struct ")
                            || maybe_ty.contains("union ")
                            || maybe_ty.contains("**")
                        {
                            return false;
                        }
                        saw_int_op = true;
                        let after_c = i + 1 + rel + 1;
                        let ws = t[after_c..].len() - t[after_c..].trim_start().len();
                        if let Some(op_e) = parse_simple_cast_operand_end(t, after_c + ws) {
                            i = op_e;
                            continue;
                        }
                        return false;
                    }
                    if is_fp || is_ptr {
                        return false;
                    }
                    if crate::ssa_decompile::types_structs::scalar_c_int_bits(maybe_ty).is_some() {
                        saw_int_op = true;
                        i = i + 1 + rel + 1;
                        continue;
                    }
                }
            }
            i += 1;
            continue;
        }
        if ch == b')' {
            i += 1;
            continue;
        }
        if ch == b'.' && !(i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) {
            return false; // floating-point literal
        }
        if matches!(
            ch,
            b'+' | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'&'
                | b'|'
                | b'^'
                | b'~'
                | b'<'
                | b'>'
                | b'='
                | b'!'
        ) && !(ch == b'-' && b.get(i + 1) == Some(&b'>'))
        {
            saw_int_op = true;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let s0 = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &t[s0..i];
            let prev = t[..s0].trim_end();
            let next = t[i..].trim_start();
            if prev.ends_with('.') || prev.ends_with("->") {
                continue;
            }
            if next.starts_with('(') {
                if void_ptr_externs.contains(ident)
                    || crate::ssa_decompile::default_type_library()
                        .get_function_with_builtins(ident)
                        .is_some_and(|sig| {
                            !matches!(
                                sig.return_type.as_ref(),
                                zeus_types::TypeKind::Int { .. } | zeus_types::TypeKind::Bool
                            )
                        })
                {
                    return false;
                }
                continue;
            }
            if let Some(vt) = var_c_types.get(ident)
                && !next.starts_with(['.', '['])
                && !next.starts_with("->")
                && (crate::ssa_decompile::types_structs::is_pointer_c_type(vt)
                    || vt.starts_with("struct ")
                    || vt.starts_with("union ")
                    || matches!(vt.trim(), "float" | "double" | "long double"))
            {
                return false;
            }
            continue;
        }
        i += 1;
    }
    saw_int_op
}

fn collapse_straight_line_zero_ptr_casts_in_slice(
    statements: &mut [crate::hir::HirStatement],
    body: &[crate::hir::StatementId],
    expressions: &[HirExpression],
) {
    let mut known_zero: BTreeSet<String> = BTreeSet::new();
    for &sid in body {
        let is_region_like = matches!(
            statements[sid].kind,
            StatementKind::Region { .. }
                | StatementKind::Label { .. }
                | StatementKind::Jump { .. }
                | StatementKind::ConditionalJump { .. }
        );
        if is_region_like {
            known_zero.clear();
            let (child_body, child_alt): (
                Vec<crate::hir::StatementId>,
                Vec<crate::hir::StatementId>,
            ) = match &statements[sid].kind {
                StatementKind::Region {
                    body: b,
                    alternative,
                    ..
                } => (
                    b.clone(),
                    alternative
                        .as_ref()
                        .map_or_else(Vec::new, |a| a.body.clone()),
                ),
                _ => continue,
            };
            collapse_straight_line_zero_ptr_casts_in_slice(statements, &child_body, expressions);
            if !child_alt.is_empty() {
                collapse_straight_line_zero_ptr_casts_in_slice(statements, &child_alt, expressions);
            }
            continue;
        }
        let StatementKind::Instruction { instruction } = &statements[sid].kind else {
            known_zero.clear();
            continue;
        };
        if instruction.op == Op::Call || instruction.op == Op::CallInd {
            known_zero.clear();
            continue;
        }
        let orig = instruction
            .format_override
            .clone()
            .unwrap_or_else(|| crate::hir::printer::render_instruction(expressions, instruction));
        let trimmed = orig.trim();
        if trimmed.contains('&') {
            for z in known_zero.clone() {
                if trimmed.contains(&format!("&{z}")) {
                    known_zero.remove(&z);
                }
            }
        }
        let mut updated = orig.clone();
        if !known_zero.is_empty() && updated.contains("(uintptr_t)") {
            for z in &known_zero {
                for pat in [
                    format!("(uintptr_t)((uint32_t){z})"),
                    format!("(uintptr_t)((int32_t){z})"),
                    format!("(uintptr_t)((uint64_t){z})"),
                    format!("(uintptr_t)((int64_t){z})"),
                    format!("(uintptr_t){z}"),
                ] {
                    if updated.contains(&pat) {
                        for pfx in [
                            "(uint8_t *)",
                            "(int8_t *)",
                            "(char *)",
                            "(void *)",
                            "(const uint8_t *)",
                            "(const int8_t *)",
                            "(const char *)",
                            "(const void *)",
                        ] {
                            let full = format!("{pfx}{pat}");
                            if updated.contains(&full) {
                                updated = updated.replace(&full, "0");
                            }
                        }
                    }
                }
            }
        }
        if let Some((lhs_raw, rhs_raw)) =
            crate::ssa_decompile::types_structs::split_top_level_assign(trimmed)
        {
            let lhs = lhs_raw.trim();
            let rhs = rhs_raw.trim().trim_end_matches(';').trim();
            if !lhs.is_empty()
                && (lhs.as_bytes()[0].is_ascii_alphabetic() || lhs.starts_with('_'))
                && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                if matches!(rhs, "0" | "0x0" | "0U" | "0ULL") {
                    known_zero.insert(lhs.to_owned());
                } else {
                    known_zero.remove(lhs);
                }
            }
        }
        if updated != orig
            && let StatementKind::Instruction { instruction } = &mut statements[sid].kind
        {
            instruction.format_override = Some(updated);
        }
    }
}

fn scalar_or_ptr_int_bits(ty: &str) -> Option<(u16, bool)> {
    match ty.trim() {
        "uintptr_t" | "size_t" => Some((64, false)),
        "intptr_t" | "ptrdiff_t" => Some((64, true)),
        other => crate::ssa_decompile::types_structs::scalar_c_int_bits(other),
    }
}

#[inline(never)]
pub(super) fn simplify_top_level_assign_stmt(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
    int_returning_externs: &BTreeSet<String>,
    unprototyped_externs: &BTreeSet<String>,
) -> String {
    if let Some(ret_rhs_raw) = stmt.trim().strip_prefix("return ") {
        let ret_trim = ret_rhs_raw.trim().trim_end_matches(';').trim();
        let has_semi = stmt.trim_end().ends_with(';');
        if let Some((cast_ty, inner_raw)) = parse_full_cast(ret_trim) {
            let inner = crate::hir::printer::strip_outer_parens(inner_raw).trim();
            if let Some((cb, _)) = scalar_or_ptr_int_bits(cast_ty)
                && cb >= 32
                && parse_simple_call_name(inner).is_some_and(|fname| {
                    int_returning_externs.contains(fname)
                        && !void_ptr_externs.contains(fname)
                        && !is_void_pointer_expr(inner, var_c_types, field_types, void_ptr_externs)
                })
            {
                return if has_semi {
                    format!("return {inner};")
                } else {
                    format!("return {inner}")
                };
            }
        }
    }
    if let Some((lhs_raw, rhs_raw)) =
        crate::ssa_decompile::types_structs::split_top_level_assign(stmt.trim())
    {
        let lhs_t = crate::hir::printer::strip_outer_parens(lhs_raw).trim();
        let rhs_trim = rhs_raw.trim().trim_end_matches(';').trim();
        let has_semi = stmt.trim_end().ends_with(';');
        let lhs_is_complex = lhs_t.contains(['*', '[']);
        let lhs_ty_opt = if lhs_t.starts_with("*(uint32_t *)") {
            Some("uint32_t".to_owned())
        } else if lhs_t.starts_with("*(int32_t *)") {
            Some("int32_t".to_owned())
        } else if lhs_t.starts_with("*(uint16_t *)") {
            Some("uint16_t".to_owned())
        } else if lhs_t.starts_with("*(int16_t *)") {
            Some("int16_t".to_owned())
        } else if lhs_t.starts_with("*(uint8_t *)") {
            Some("uint8_t".to_owned())
        } else if lhs_t.starts_with("*(int8_t *)") {
            Some("int8_t".to_owned())
        } else if lhs_t.starts_with("*(uint64_t *)") {
            Some("uint64_t".to_owned())
        } else if lhs_t.starts_with("*(int64_t *)") {
            Some("int64_t".to_owned())
        } else {
            crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                lhs_t,
                var_c_types,
                field_types,
            )
        };
        if !lhs_t.contains('=')
            && let Some(lhs_ty) = lhs_ty_opt
            && let Some((cast_ty, inner_raw)) = parse_full_cast(rhs_trim)
        {
            let inner = crate::hir::printer::strip_outer_parens(inner_raw).trim();
            if !lhs_is_complex
                && crate::ssa_decompile::types_structs::is_pointer_c_type(&lhs_ty)
                && !lhs_ty.contains("(*)")
                && ((crate::ssa_decompile::types_structs::is_pointer_c_type(cast_ty)
                    && !cast_ty.contains("(*)"))
                    || (matches!(lhs_ty.trim(), "void *" | "const void *")
                        && matches!(
                            cast_ty.trim(),
                            "uintptr_t" | "uint64_t" | "intptr_t" | "int64_t"
                        )))
            {
                let lhs_is_void_ptr = lhs_ty.trim() == "void *";
                let lhs_is_const_void_ptr = lhs_ty.trim() == "const void *";
                let inner_is_obj_ptr = inner.starts_with('"')
                    || crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        inner,
                        var_c_types,
                        field_types,
                    )
                    .is_some_and(|ity| {
                        crate::ssa_decompile::types_structs::is_pointer_c_type(&ity)
                            && !ity.contains("(*)")
                            && (lhs_is_const_void_ptr || !ity.trim_start().starts_with("const "))
                    });
                let inner_is_zero = is_zero_int_cast_expr(inner);
                if ((lhs_is_void_ptr || lhs_is_const_void_ptr) && inner_is_obj_ptr)
                    || inner_is_zero
                    || is_void_pointer_expr(inner, var_c_types, field_types, void_ptr_externs)
                {
                    let val_out = if inner_is_zero { "0" } else { inner };
                    return if has_semi {
                        format!("{lhs_t} = {val_out};")
                    } else {
                        format!("{lhs_t} = {val_out}")
                    };
                }
            } else if let (Some((lb, _)), Some((cb, _))) = (
                crate::ssa_decompile::types_structs::scalar_c_int_bits(&lhs_ty),
                crate::ssa_decompile::types_structs::scalar_c_int_bits(cast_ty),
            ) && (is_cmp_or_logic_expr(inner)
                || (lb >= 32 && cb >= 32 && is_small_nonneg_ternary(inner)))
            {
                return if has_semi {
                    format!("{lhs_t} = {inner};")
                } else {
                    format!("{lhs_t} = {inner}")
                };
            } else if !matches!(lhs_ty.trim(), "bool" | "_Bool")
                && let Some((lb, ls)) = scalar_or_ptr_int_bits(&lhs_ty)
                && let Some((cb, _)) = scalar_or_ptr_int_bits(cast_ty)
                && (norm_c_cast_name(&lhs_ty) == norm_c_cast_name(cast_ty)
                    || lb <= cb
                    || (lb == cb && lb <= 32))
            {
                let inner_ty_opt = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                    inner,
                    var_c_types,
                    field_types,
                );
                let inner_is_ptr = inner_ty_opt
                    .as_deref()
                    .is_some_and(crate::ssa_decompile::types_structs::is_pointer_c_type);
                let inner_int_typed = inner_ty_opt.as_deref().is_some_and(|ity| {
                    !crate::ssa_decompile::types_structs::is_pointer_c_type(ity)
                        && !ity.starts_with("struct ")
                        && !matches!(ity.trim(), "float" | "double")
                        && (lb < 64
                            || (norm_c_cast_name(&lhs_ty) == norm_c_cast_name(cast_ty)
                                || matches!(
                                    (lhs_ty.trim(), cast_ty.trim()),
                                    ("uintptr_t" | "uint64_t" | "int64_t" | "size_t", "uintptr_t")
                                ))
                                && scalar_or_ptr_int_bits(ity)
                                    .is_some_and(|(ib, is)| ib >= 64 || is == ls))
                });
                let inner_int_extern_call = parse_simple_call_name(inner).is_some_and(|fname| {
                    (int_returning_externs.contains(fname)
                        || (unprototyped_externs.contains(fname)
                            && matches!(cast_ty.trim(), "uintptr_t")
                            && matches!(lhs_ty.trim(), "uintptr_t" | "uint64_t" | "int64_t")))
                        && !void_ptr_externs.contains(fname)
                        && !is_void_pointer_expr(inner, var_c_types, field_types, void_ptr_externs)
                        && !matches!(
                            fname,
                            "strchr"
                                | "strrchr"
                                | "strstr"
                                | "strpbrk"
                                | "strtok"
                                | "strcpy"
                                | "strncpy"
                                | "strcat"
                                | "strncat"
                                | "getenv"
                                | "strerror"
                                | "strdup"
                                | "strndup"
                                | "malloc"
                                | "calloc"
                                | "realloc"
                                | "aligned_alloc"
                                | "memcpy"
                                | "memmove"
                                | "memset"
                                | "memchr"
                        )
                        && !crate::ssa_decompile::default_type_library()
                            .get_function_with_builtins(fname)
                            .is_some_and(|sig| {
                                matches!(
                                    sig.return_type.as_ref(),
                                    zeus_types::TypeKind::Void
                                        | zeus_types::TypeKind::Pointer(_)
                                        | zeus_types::TypeKind::Float { .. }
                                )
                            })
                });
                if !inner_is_ptr
                    && (inner_int_typed
                        || inner_int_extern_call
                        || is_definitely_integer_expr(
                            inner,
                            var_c_types,
                            field_types,
                            void_ptr_externs,
                        ))
                {
                    return if has_semi {
                        format!("{lhs_t} = {inner};")
                    } else {
                        format!("{lhs_t} = {inner}")
                    };
                }
            }
        }
    }
    // Narrowing-store low-bit cast elision: when storing to an 8-bit or 16-bit target
    // and RHS only uses low-bit-preserving operators (`+`, `-`, `*`, `<<`, `&`, `|`, `^`, `~`),
    // inner `(uint8_t)` / `(uint16_t)` casts on non-pointer integer subexpressions are redundant.
    if let Some((lhs_raw, rhs_raw)) =
        crate::ssa_decompile::types_structs::split_top_level_assign(stmt.trim())
    {
        let lhs_t = crate::hir::printer::strip_outer_parens(lhs_raw).trim();
        let rhs_trim = rhs_raw.trim().trim_end_matches(';').trim();
        let has_semi = stmt.trim_end().ends_with(';');
        let narrow_cast: Option<&str> =
            if lhs_t.starts_with("*(uint16_t *)") || lhs_t.starts_with("*(int16_t *)") {
                Some("(uint16_t)")
            } else if lhs_t.starts_with("*(uint8_t *)") || lhs_t.starts_with("*(int8_t *)") {
                Some("(uint8_t)")
            } else {
                crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                    lhs_t,
                    var_c_types,
                    field_types,
                )
                .and_then(|ty| match ty.trim() {
                    "uint16_t" | "int16_t" => Some("(uint16_t)"),
                    "uint8_t" | "int8_t" => Some("(uint8_t)"),
                    _ => None,
                })
            };
        // Narrowing-store outer-path elision: check ONLY the context outside `(uint16_t)(...)`
        // / `(uint8_t)(...)` so `/` or `>>` *inside* the cast operand does not block stripping.
        let outer_is_low_bit_safe = |s: &str, cast_start: usize, op_end: usize| -> bool {
            let before = &s[..cast_start];
            let after = &s[op_end..];
            let b_trim = before.trim_end();
            let a_trim = after.trim_start();
            // Reject if immediately consumed by `/`, `%`, `>>`, comparison, or `<<` into wider op?
            // Actually `>>` or `/` anywhere on the path from this cast up to root would read high bits.
            // Walk outward tracking enclosing paren groups.
            if b_trim.ends_with(['/', '%', '?', ':'])
                || b_trim.ends_with(">>")
                || a_trim.starts_with(['/', '%', '?', ':'])
                || a_trim.starts_with(">>")
            {
                return false;
            }
            // Also check same-paren-level tokens outside `[cast_start..op_end]`.
            let sb = s.as_bytes();
            // Find enclosing '(' for cast_start
            let mut d = 0isize;
            let mut k = op_end;
            while k < sb.len() {
                if sb[k] == b'(' {
                    d += 1;
                } else if sb[k] == b')' {
                    d -= 1;
                    if d < 0 {
                        let rest = s[k + 1..].trim_start();
                        if rest.starts_with(['/', '%', '?', ':', ','])
                            || rest.starts_with(">>")
                            || rest.starts_with("==")
                            || rest.starts_with("!=")
                            || rest.starts_with("<=")
                            || rest.starts_with(">=")
                            || (rest.starts_with('<') && !rest.starts_with("<<"))
                            || (rest.starts_with('>') && !rest.starts_with(">>"))
                        {
                            return false;
                        }
                        d = 0;
                    }
                } else if d == 0
                    && (matches!(sb[k], b'/' | b'%' | b'?' | b':' | b',')
                        || s[k..].starts_with(">>")
                        || s[k..].starts_with("==")
                        || s[k..].starts_with("!=")
                        || s[k..].starts_with("<=")
                        || s[k..].starts_with(">=")
                        || (sb[k] == b'<' && sb.get(k + 1) != Some(&b'<'))
                        || (sb[k] == b'>' && !(k > 0 && sb[k - 1] == b'-')))
                {
                    return false;
                }
                k += 1;
            }
            true
        };
        if let Some(nc) = narrow_cast
            && rhs_trim.contains(nc)
        {
            let mut stripped = rhs_trim.to_owned();
            let mut pos = 0usize;
            let mut changed = false;
            while let Some(rel) = stripped[pos..].find(nc) {
                let at = pos + rel;
                let before_c = stripped[..at].trim_end();
                if before_c.ends_with("sizeof") {
                    pos = at + nc.len();
                    continue;
                }
                let after_c_start = at + nc.len();
                let ws =
                    stripped[after_c_start..].len() - stripped[after_c_start..].trim_start().len();
                let op_s = after_c_start + ws;
                if let Some(op_e) = parse_simple_cast_operand_end(&stripped, op_s)
                    && outer_is_low_bit_safe(&stripped, at, op_e)
                {
                    let op_txt = &stripped[op_s..op_e];
                    let op_inner = crate::hir::printer::strip_outer_parens(op_txt).trim();
                    let is_ptr = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
                        op_inner,
                        var_c_types,
                        field_types,
                    )
                    .is_some_and(|t| crate::ssa_decompile::types_structs::is_pointer_c_type(&t));
                    if !is_ptr && !op_txt.is_empty() {
                        stripped.replace_range(at..op_s, "");
                        pos = at;
                        changed = true;
                        continue;
                    }
                }
                pos = at + nc.len();
            }
            if changed {
                return if has_semi {
                    format!("{lhs_t} = {stripped};")
                } else {
                    format!("{lhs_t} = {stripped}")
                };
            }
        }
    }
    stmt.to_owned()
}

pub(super) fn is_zero_int_cast_expr(expr: &str) -> bool {
    let mut cur = crate::hir::printer::strip_outer_parens(expr).trim();
    for _ in 0..4 {
        if matches!(cur, "0" | "0x0" | "0U" | "0ULL" | "NULL") {
            return true;
        }
        if let Some((cty, inner)) = parse_full_cast(cur)
            && (crate::ssa_decompile::types_structs::scalar_c_int_bits(cty).is_some()
                || (crate::ssa_decompile::types_structs::is_pointer_c_type(cty)
                    && !cty.contains("(*)")))
        {
            cur = crate::hir::printer::strip_outer_parens(inner).trim();
            continue;
        }
        break;
    }
    false
}

pub(super) fn collapse_branch_zero_ptr_assign(
    cond_head: &str,
    then_stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    let cond = cond_head
        .strip_prefix("if (")
        .and_then(|s| s.strip_suffix(')'))
        .map(|s| crate::hir::printer::strip_outer_parens(s).trim())?;
    let zero_expr = cond
        .strip_suffix("== 0")
        .or_else(|| cond.strip_prefix("0 =="))
        .map(|s| crate::hir::printer::strip_outer_parens(s).trim())?;
    if zero_expr.is_empty() || zero_expr.contains("&&") || zero_expr.contains("||") {
        return None;
    }
    // Reject expressions with calls or side effects.
    if zero_expr.contains("++") || zero_expr.contains("--") {
        return None;
    }
    let trimmed = then_stmt.trim();
    let has_semi = trimmed.ends_with(';');
    let (lhs_raw, rhs_raw) = crate::ssa_decompile::types_structs::split_top_level_assign(trimmed)?;
    let lhs_t = crate::hir::printer::strip_outer_parens(lhs_raw).trim();
    let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
    let lhs_ty = crate::ssa_decompile::types_structs::expr_c_type_with_fields(
        lhs_t,
        var_c_types,
        field_types,
    )?;
    if !crate::ssa_decompile::types_structs::is_pointer_c_type(&lhs_ty) || lhs_ty.contains("(*)") {
        return None;
    }
    // Unwrap pointer and uintptr_t casts from RHS.
    let mut cur = crate::hir::printer::strip_outer_parens(rhs_t).trim();
    let mut stripped_ptr = false;
    for _ in 0..4 {
        if let Some((cty, inner)) = parse_full_cast(cur)
            && ((crate::ssa_decompile::types_structs::is_pointer_c_type(cty)
                && !cty.contains("(*)"))
                || matches!(
                    cty.trim(),
                    "uintptr_t" | "intptr_t" | "uint64_t" | "int64_t"
                ))
        {
            if crate::ssa_decompile::types_structs::is_pointer_c_type(cty) {
                stripped_ptr = true;
            }
            cur = crate::hir::printer::strip_outer_parens(inner).trim();
            continue;
        }
        break;
    }
    let matches_zero = cur == zero_expr
        || parse_full_cast(zero_expr).is_some_and(|(zc, zi)| {
            cur == crate::hir::printer::strip_outer_parens(zi).trim()
                && matches!(zc.trim(), "uint32_t" | "int32_t")
                && stripped_ptr
        });
    if stripped_ptr && matches_zero {
        return Some(if has_semi {
            format!("{lhs_t} = 0;")
        } else {
            format!("{lhs_t} = 0")
        });
    }
    None
}

pub(super) fn split_top_level_bitand_lit(inner: &str) -> Option<(&str, &str)> {
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut amp_pos = None;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'&' if depth == 0 => {
                if b.get(i + 1) == Some(&b'&') || (i > 0 && b[i - 1] == b'&') {
                    return None;
                }
                if amp_pos.is_some() {
                    return None;
                }
                amp_pos = Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    let pos = amp_pos?;
    let lhs = t[..pos].trim();
    let rhs = t[pos + 1..].trim();
    if lhs.is_empty()
        || rhs.is_empty()
        || !rhs.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return None;
    }
    parse_any_nonneg_u64_lit(rhs)?;
    Some((lhs, rhs))
}

pub(super) fn split_top_level_bitand_u32_max(inner: &str) -> Option<&str> {
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut last_amp: Option<usize> = None;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(q) = in_q {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => in_q = Some(b[i]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'&' if depth == 0 => {
                if b.get(i + 1) == Some(&b'&') {
                    return None;
                }
                last_amp = Some(i);
            }
            b'|' | b'^' | b'?' | b':' | b',' | b'=' | b';' if depth == 0 => return None,
            b'<' if depth == 0 && !b[i..].starts_with(b"<<") => return None,
            b'>' if depth == 0 && !b[i..].starts_with(b">>") && !(i > 0 && b[i - 1] == b'-') => {
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    let amp = last_amp?;
    let rhs = crate::hir::printer::strip_outer_parens(t[amp + 1..].trim()).trim();
    if rhs.eq_ignore_ascii_case("0xFFFFFFFF") {
        let lhs = t[..amp].trim();
        (!lhs.is_empty()).then_some(lhs)
    } else {
        None
    }
}

pub(super) fn is_bounded_u8_or_rshift(inner: &str) -> bool {
    let t = crate::hir::printer::strip_outer_parens(inner).trim();
    let check_u8_cast = |s: &str| -> bool {
        if let Some((cty, op)) = parse_full_cast(s.trim())
            && cty.trim() == "uint8_t"
        {
            let body = crate::hir::printer::strip_outer_parens(op).trim();
            return !body.is_empty() && !body.contains([',', ';', '?', '=']);
        }
        false
    };
    if check_u8_cast(t) {
        return true;
    }
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut rsh_pos: Option<usize> = None;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(q) = in_q {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => in_q = Some(b[i]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'>' if depth == 0 && b[i..].starts_with(b">>") => {
                if rsh_pos.is_some() {
                    return false;
                }
                rsh_pos = Some(i);
                i += 2;
                continue;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'?' | b':' | b',' | b'='
            | b';' | b'<'
                if depth == 0 && !(b[i] == b'-' && b.get(i + 1) == Some(&b'>')) =>
            {
                return false;
            }
            _ => {}
        }
        i += 1;
    }
    let Some(pos) = rsh_pos else {
        return false;
    };
    let lhs = t[..pos].trim();
    let rhs = crate::hir::printer::strip_outer_parens(t[pos + 2..].trim()).trim();
    check_u8_cast(lhs) && parse_any_nonneg_u64_lit(rhs).is_some_and(|sh| (1..=7).contains(&sh))
}

fn find_top_level_op_bf2(s: &str, op: u8) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(q) = in_q {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => in_q = Some(b[i]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            c if depth == 0 && c == op => {
                if (op == b'|' && (b.get(i + 1) == Some(&b'|') || (i > 0 && b[i - 1] == b'|')))
                    || (op == b'&' && (b.get(i + 1) == Some(&b'&') || (i > 0 && b[i - 1] == b'&')))
                {
                    i += 1;
                    continue;
                }
                if op == b'+' && (b.get(i + 1) == Some(&b'+') || (i > 0 && b[i - 1] == b'+')) {
                    i += 1;
                    continue;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_bf2_mask_lit(raw: &str) -> Option<(u64, bool)> {
    let t = crate::hir::printer::strip_outer_parens(raw).trim();
    if let Some(inner) = t.strip_prefix('~') {
        let it = crate::hir::printer::strip_outer_parens(inner).trim();
        let is_u32 = it.ends_with('u') || it.ends_with('U');
        let is_u64 =
            it.ends_with("ULL") || it.ends_with("ull") || it.ends_with("UL") || it.ends_with("ul");
        let v = parse_any_nonneg_u64_lit(it)?;
        if is_u64 {
            Some((!v, false))
        } else if is_u32 || v <= u32::MAX as u64 {
            Some((u64::from(!(v as u32)), true))
        } else {
            Some((!v, false))
        }
    } else {
        let is_u32 =
            (t.ends_with('u') || t.ends_with('U')) && !t.ends_with("UL") && !t.ends_with("ul");
        let v = parse_any_nonneg_u64_lit(t)?;
        Some((v, is_u32))
    }
}

fn is_bool_cond_expr_bf2(cond: &str, var_c_types: &BTreeMap<String, String>) -> bool {
    let t = crate::hir::printer::strip_outer_parens(cond).trim();
    if t.is_empty() || t.contains([';', ',']) {
        return false;
    }
    if var_c_types
        .get(t)
        .is_some_and(|ty| matches!(ty.trim(), "bool" | "_Bool"))
    {
        return true;
    }
    if t.starts_with('!') && !t.starts_with("!=") {
        return true;
    }
    let b = t.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(q) = in_q {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => in_q = Some(b[i]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'<' if depth == 0 && b.get(i + 1) != Some(&b'<') => return true,
            b'>' if depth == 0 && b.get(i + 1) != Some(&b'>') && !(i > 0 && b[i - 1] == b'-') => {
                return true;
            }
            b'=' | b'!' if depth == 0 && b.get(i + 1) == Some(&b'=') => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse_neg_bool_and_mask_bf2(
    s: &str,
    var_c_types: &BTreeMap<String, String>,
) -> Option<(String, u64, bool)> {
    let t = crate::hir::printer::strip_outer_parens(s).trim();
    let pos = find_top_level_op_bf2(t, b'&')?;
    let lhs = crate::hir::printer::strip_outer_parens(t[..pos].trim()).trim();
    let rhs = t[pos + 1..].trim();
    let (mask, is_u32) = parse_bf2_mask_lit(rhs)?;
    let cond_raw = lhs.strip_prefix("0 - ")?.trim();
    if !is_bool_cond_expr_bf2(cond_raw, var_c_types) {
        return None;
    }
    Some((
        crate::hir::printer::strip_outer_parens(cond_raw)
            .trim()
            .to_owned(),
        mask,
        is_u32,
    ))
}

fn fmt_bf2_hex(val: u64) -> String {
    if val < 10 {
        format!("{val}")
    } else {
        format!("0x{val:X}")
    }
}

fn try_fold_branchless_ternary_bf2(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
) -> Option<String> {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    let (cast_pfx, body) = if let Some((cty, inner)) = parse_full_cast(t) {
        (
            Some(cty.trim()),
            crate::hir::printer::strip_outer_parens(inner).trim(),
        )
    } else {
        (None, t)
    };
    let (is_xor, pos) = if let Some(p) = find_top_level_op_bf2(body, b'+') {
        (false, p)
    } else {
        (true, find_top_level_op_bf2(body, b'^')?)
    };
    let a = body[..pos].trim();
    let b = body[pos + 1..].trim();
    let (cond, mask, is_u32, base) = if let Some((c, m, u32m)) =
        parse_neg_bool_and_mask_bf2(a, var_c_types)
        && let Some(base_val) =
            parse_any_nonneg_u64_lit(crate::hir::printer::strip_outer_parens(b).trim())
    {
        (c, m, u32m, base_val)
    } else if let Some((c, m, u32m)) = parse_neg_bool_and_mask_bf2(b, var_c_types)
        && let Some(base_val) =
            parse_any_nonneg_u64_lit(crate::hir::printer::strip_outer_parens(a).trim())
    {
        (c, m, u32m, base_val)
    } else {
        return None;
    };
    let narrow32 = is_u32
        || cast_pfx.is_some_and(|c| matches!(c, "uint32_t" | "int32_t" | "uint16_t" | "uint8_t"));
    let true_val = if is_xor {
        let v = base ^ mask;
        if narrow32 { u64::from(v as u32) } else { v }
    } else if narrow32 {
        u64::from((base as u32).wrapping_add(mask as u32))
    } else {
        base.wrapping_add(mask)
    };
    let core = format!(
        "({cond}) ? {} : {}",
        fmt_bf2_hex(true_val),
        fmt_bf2_hex(base)
    );
    if let Some(cty) = cast_pfx {
        Some(format!("({cty})({core})"))
    } else {
        Some(format!("({core})"))
    }
}

fn expr_fits_bits_bf2(expr: &str, bits: u16, var_c_types: &BTreeMap<String, String>) -> bool {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    if let Some(v) = parse_any_nonneg_u64_lit(t) {
        let max_v = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << u32::from(bits)) - 1
        };
        return v <= max_v;
    }
    if let Some((cty, _)) = parse_full_cast(t)
        && let Some((cb, false)) = crate::ssa_decompile::types_structs::scalar_c_int_bits(cty)
        && cb <= bits
    {
        return true;
    }
    if let Some(vty) = var_c_types.get(t)
        && let Some((vb, false)) = crate::ssa_decompile::types_structs::scalar_c_int_bits(vty)
        && vb <= bits
    {
        return true;
    }
    false
}

fn try_fold_redundant_byte_lane_mask_bf2(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
) -> Option<String> {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    let or_pos = find_top_level_op_bf2(t, b'|')?;
    let l = crate::hir::printer::strip_outer_parens(t[..or_pos].trim()).trim();
    let r = crate::hir::printer::strip_outer_parens(t[or_pos + 1..].trim()).trim();
    let check_pair = |cleared: &str, inserted: &str| -> Option<String> {
        let c_pos = find_top_level_op_bf2(cleared, b'&')?;
        let c_val = cleared[..c_pos].trim();
        let c_mask = crate::hir::printer::strip_outer_parens(cleared[c_pos + 1..].trim()).trim();
        let (bits, cast_ty, expected_mask) = match c_mask {
            "~0xFFULL" | "~0xFFUL" | "~0xFFu" | "~0xFF" => (8u16, "uint8_t", 0xFFu64),
            "~0xFFFFULL" | "~0xFFFFUL" | "~0xFFFFu" | "~0xFFFF" => (16u16, "uint16_t", 0xFFFFu64),
            "~0xFFFFFFFFULL" | "~0xFFFFFFFFUL" | "~0xFFFFFFFFu" | "~0xFFFFFFFF" => {
                (32u16, "uint32_t", 0xFFFF_FFFFu64)
            }
            _ => return None,
        };
        if !expr_fits_bits_bf2(c_val, bits, var_c_types) {
            return None;
        }
        let i_pos = find_top_level_op_bf2(inserted, b'&')?;
        let i_val = crate::hir::printer::strip_outer_parens(inserted[..i_pos].trim()).trim();
        let i_mask_str =
            crate::hir::printer::strip_outer_parens(inserted[i_pos + 1..].trim()).trim();
        let i_mask = parse_any_nonneg_u64_lit(i_mask_str)?;
        if i_mask != expected_mask {
            return None;
        }
        Some(format!("({cast_ty})({i_val})"))
    };
    check_pair(l, r).or_else(|| check_pair(r, l))
}

fn split_top_level_or_bf2(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let b = s.as_bytes();
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(q) = in_q {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => in_q = Some(b[i]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && b.get(i + 1) != Some(&b'|') && !(i > 0 && b[i - 1] == b'|') => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    parts
}

fn parse_bswap_lane_bf2(term: &str) -> Option<(String, u64, u64)> {
    let t = crate::hir::printer::strip_outer_parens(term).trim();
    // Returns (var_expr, src_shift, dst_shift)
    let (inner, dst_shift) = if let Some(pos) = find_top_level_op_bf2(t, b'<')
        && t[pos..].starts_with("<<")
    {
        let sh_s = crate::hir::printer::strip_outer_parens(t[pos + 2..].trim()).trim();
        let sh = parse_any_nonneg_u64_lit(sh_s)?;
        (
            crate::hir::printer::strip_outer_parens(t[..pos].trim()).trim(),
            sh,
        )
    } else {
        (t, 0)
    };
    let and_pos = find_top_level_op_bf2(inner, b'&')?;
    let m_rhs = crate::hir::printer::strip_outer_parens(inner[and_pos + 1..].trim()).trim();
    if parse_any_nonneg_u64_lit(m_rhs)? != 0xFF {
        return None;
    }
    let val_side = crate::hir::printer::strip_outer_parens(inner[..and_pos].trim()).trim();
    if let Some(rpos) = find_top_level_op_bf2(val_side, b'>')
        && val_side[rpos..].starts_with(">>")
    {
        let sh_s = crate::hir::printer::strip_outer_parens(val_side[rpos + 2..].trim()).trim();
        let sh = parse_any_nonneg_u64_lit(sh_s)?;
        let var = crate::hir::printer::strip_outer_parens(val_side[..rpos].trim()).trim();
        Some((var.to_owned(), sh, dst_shift))
    } else {
        Some((val_side.to_owned(), 0, dst_shift))
    }
}

fn try_fold_manual_bswap_bf2(expr: &str) -> Option<String> {
    let t = crate::hir::printer::strip_outer_parens(expr).trim();
    let raw_terms = split_top_level_or_bf2(t);
    if raw_terms.len() != 2 && raw_terms.len() != 4 {
        return None;
    }
    let mut flat = Vec::with_capacity(4);
    for rt in raw_terms {
        let it = crate::hir::printer::strip_outer_parens(rt).trim();
        let sub = split_top_level_or_bf2(it);
        flat.extend(sub);
    }
    if flat.len() != 4 && flat.len() != 2 {
        return None;
    }
    let mut var_name: Option<String> = None;
    let mut seen_mask = 0u8;
    for term in &flat {
        let (v, src_sh, dst_sh) = parse_bswap_lane_bf2(term)?;
        if let Some(prev) = &var_name {
            if prev != &v {
                return None;
            }
        } else {
            var_name = Some(v);
        }
        let expected_dst = if flat.len() == 4 { 24 } else { 8 };
        if src_sh + dst_sh != expected_dst || src_sh % 8 != 0 {
            return None;
        }
        seen_mask |= 1u8 << (src_sh / 8);
    }
    let v = var_name?;
    if flat.len() == 4 && seen_mask == 0x0F {
        Some(format!("__builtin_bswap32((uint32_t)({v}))"))
    } else if flat.len() == 2 && seen_mask == 0x03 {
        Some(format!("__builtin_bswap16((uint16_t)({v}))"))
    } else {
        None
    }
}

pub(crate) fn fold_bf2_idioms_in_c_text(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    if !input.contains("0 - ") && !input.contains("~0xFF") && !input.contains("0xFF") {
        return input.to_owned();
    }
    let trimmed = input.trim();
    if let Some((lhs, rhs_semi)) =
        crate::ssa_decompile::types_structs::split_top_level_assign(trimmed)
    {
        let rhs = rhs_semi.trim();
        if let Some(repl) = try_fold_redundant_byte_lane_mask_bf2(rhs, var_c_types)
            .or_else(|| try_fold_branchless_ternary_bf2(rhs, var_c_types))
            .or_else(|| try_fold_manual_bswap_bf2(rhs))
        {
            return format!("{lhs} = {repl};");
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("return ")
        .and_then(|s| s.strip_suffix(';'))
    {
        let rhs = rest.trim();
        if let Some(repl) = try_fold_redundant_byte_lane_mask_bf2(rhs, var_c_types)
            .or_else(|| try_fold_branchless_ternary_bf2(rhs, var_c_types))
            .or_else(|| try_fold_manual_bswap_bf2(rhs))
        {
            return format!("return {repl};");
        }
    } else if let Some(repl) = try_fold_redundant_byte_lane_mask_bf2(trimmed, var_c_types)
        .or_else(|| try_fold_branchless_ternary_bf2(trimmed, var_c_types))
        .or_else(|| try_fold_manual_bswap_bf2(trimmed))
    {
        return repl;
    }
    input.to_owned()
}

#[inline(never)]
pub(crate) fn simplify_bg3_pointer_idioms(
    input: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    if !input.contains("((&")
        && !input.contains("uint8_t")
        && !input.contains("int8_t")
        && !input.contains("char *")
        && !input.contains('[')
    {
        return input.to_owned();
    }
    let mut s = input.to_owned();
    // 1. Unwrap `((&ident))` -> `&ident` and `((&ident))` inside expressions.
    while let Some(pos) = s.find("((&") {
        let rest = &s[pos + 3..];
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if name_len > 0 && rest[name_len..].starts_with("))") {
            let ident = &rest[..name_len];
            let repl = format!("(&{ident})");
            let end = pos + 3 + name_len + 2;
            let before = s[..pos].trim_end();
            let after = s[end..].trim_start();
            let need_paren = before.ends_with(['*', '&', '!', '~', '-', '+'])
                || after.starts_with(['.', '[', '(', '-', '+'])
                || before.chars().last().is_some_and(|c| c == ')');
            let final_repl = if need_paren {
                repl
            } else {
                format!("&{ident}")
            };
            s.replace_range(pos..end, &final_repl);
        } else {
            break;
        }
    }
    // 2. Rewrite `*((uint8_t *)(&buf) + idx)` / `*((uint8_t *)buf + idx)` -> `buf[idx]`
    //    when `buf` is a byte array or byte pointer.
    for prefix in [
        "*((uint8_t *)(&",
        "*((uint8_t *)&",
        "*((uint8_t *)(",
        "*((uint8_t *)",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(prefix) {
            let pos = search_from + rel;
            let is_addr = prefix.ends_with('&');
            let name_start = pos + prefix.len();
            let rest = &s[name_start..];
            let name_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len == 0 {
                search_from = name_start;
                continue;
            }
            let buf = &rest[..name_len];
            let is_byte_buf = var_c_types.get(buf).is_some_and(|t| {
                let tn = t.trim();
                if is_addr {
                    tn.starts_with("uint8_t[")
                        || tn.starts_with("char[")
                        || tn.starts_with("int8_t[")
                } else {
                    matches!(tn, "uint8_t *" | "const uint8_t *" | "char *" | "int8_t *")
                }
            });
            if !is_byte_buf {
                search_from = name_start;
                continue;
            }
            let after_name = &rest[name_len..];
            let after_buf = if prefix.ends_with("(&") || prefix.ends_with(")(") {
                after_name.strip_prefix(')')
            } else {
                Some(after_name)
            };
            let Some(after_plus) = after_buf.and_then(|r| r.strip_prefix(" + ")) else {
                search_from = name_start;
                continue;
            };
            // Match balanced closing ')' of `*((...) + idx)`.
            let ab = after_plus.as_bytes();
            let mut d = 1usize;
            let mut close = None;
            for (k, &b) in ab.iter().enumerate() {
                match b {
                    b'(' => d += 1,
                    b')' => {
                        d -= 1;
                        if d == 0 {
                            close = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(cidx) = close {
                let idx_expr = after_plus[..cidx].trim();
                let repl = format!("{buf}[{idx_expr}]");
                let end =
                    name_start + name_len + (rest[name_len..].len() - after_plus.len()) + cidx + 1;
                s.replace_range(pos..end, &repl);
                search_from = pos + repl.len();
                continue;
            }
            search_from = name_start;
        }
    }
    // 3. Rewrite `(T *)((uint8_t *)p + K)` -> `p + (K / sizeof(T))` when `p` is `T *`.
    for (pty, elem_sz) in [
        ("int16_t *", 2u64),
        ("uint16_t *", 2u64),
        ("int32_t *", 4u64),
        ("uint32_t *", 4u64),
        ("int64_t *", 8u64),
        ("uint64_t *", 8u64),
    ] {
        let pat = format!("({pty})((uint8_t *)");
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(&pat) {
            let pos = search_from + rel;
            let name_start = pos + pat.len();
            let rest = &s[name_start..];
            let name_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len == 0 {
                search_from = name_start;
                continue;
            }
            let ident = &rest[..name_len];
            if var_c_types.get(ident).map(String::as_str) != Some(pty) {
                search_from = name_start;
                continue;
            }
            let after_name = &rest[name_len..];
            let Some(after_op) = after_name
                .strip_prefix(" + ")
                .map(|r| (true, r))
                .or_else(|| after_name.strip_prefix(" - ").map(|r| (false, r)))
            else {
                search_from = name_start;
                continue;
            };
            let (is_add, after_plus) = after_op;
            let Some(close) = after_plus.find(')') else {
                search_from = name_start;
                continue;
            };
            let lit = after_plus[..close].trim();
            let k_opt = lit
                .strip_prefix("0x")
                .or_else(|| lit.strip_prefix("0X"))
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .or_else(|| lit.parse::<u64>().ok());
            if let Some(k) = k_opt
                && k % elem_sz == 0
            {
                let scaled = k / elem_sz;
                let op = if is_add { "+" } else { "-" };
                let repl = if scaled == 0 {
                    ident.to_owned()
                } else if s[..pos]
                    .trim_end()
                    .ends_with(['*', '&', '!', '~', '-', '+'])
                {
                    format!("({ident} {op} {scaled})")
                } else {
                    format!("{ident} {op} {scaled}")
                };
                let end = name_start + name_len + (after_name.len() - after_plus.len()) + close + 1;
                s.replace_range(pos..end, &repl);
                search_from = pos + repl.len();
                continue;
            }
            search_from = name_start;
        }
    }
    // 4. Rewrite `*(T *)(p + idx)` -> `p[idx]` when `p` is a 1-byte pointer/array matching `T`
    //    (including `const` 1-byte pointers on reads and reversed `idx + p`), and strip redundant
    //    widening casts inside the resulting subscript index.
    let strip_idx_widen_cast = |raw_idx: &str| -> String {
        let idx_t = raw_idx.trim();
        for (pfx, allow_signed) in [
            ("(uint64_t)", false),
            ("(uintptr_t)", false),
            ("(int64_t)", true),
        ] {
            if let Some(rest) = idx_t.strip_prefix(pfx)
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && var_c_types.get(rest).is_some_and(|vt| {
                    let t = vt.trim();
                    if allow_signed {
                        matches!(t, "int8_t" | "int16_t" | "int32_t" | "int64_t")
                    } else {
                        matches!(
                            t,
                            "uint8_t"
                                | "uint16_t"
                                | "uint32_t"
                                | "uint64_t"
                                | "size_t"
                                | "uintptr_t"
                        )
                    }
                })
            {
                return rest.to_owned();
            }
        }
        idx_t.to_owned()
    };
    for (pty, arr_prefix, const_pty, const_arr_prefix) in [
        ("uint8_t *", "uint8_t[", "const uint8_t *", "const uint8_t["),
        ("int8_t *", "int8_t[", "const int8_t *", "const int8_t["),
        ("char *", "char[", "const char *", "const char["),
    ] {
        for cast_pty in [pty, const_pty] {
            let pat = format!("*({cast_pty})(");
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&pat) {
                let pos = search_from + rel;
                let expr_start = pos + pat.len();
                let ab = &s.as_bytes()[expr_start..];
                let mut d = 1usize;
                let mut close = None;
                for (k, &b) in ab.iter().enumerate() {
                    match b {
                        b'(' => d += 1,
                        b')' => {
                            d -= 1;
                            if d == 0 {
                                close = Some(k);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(cidx) = close else {
                    break;
                };
                let end_pos = expr_start + cidx + 1;
                let after_t = s[end_pos..].trim_start();
                let before_t = s[..pos].trim_end();
                let is_write = (before_t.is_empty()
                    || before_t.ends_with([';', '{', '}'])
                    || before_t.ends_with("else"))
                    && ((after_t.starts_with('=') && !after_t.starts_with("=="))
                        || after_t.starts_with("+=")
                        || after_t.starts_with("-=")
                        || after_t.starts_with("++")
                        || after_t.starts_with("--"));
                let inner = s[expr_start..expr_start + cidx].trim();
                if let Some((lhs_raw, rhs_raw)) = inner.split_once(" + ") {
                    let is_matching_p = |cand: &str| {
                        !cand.is_empty()
                            && cand.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            && var_c_types.get(cand).is_some_and(|t| {
                                let tn = t.trim();
                                tn == cast_pty
                                    || tn.starts_with(if cast_pty == pty {
                                        arr_prefix
                                    } else {
                                        const_arr_prefix
                                    })
                                    || (!is_write
                                        && cast_pty == pty
                                        && (tn == const_pty || tn.starts_with(const_arr_prefix)))
                            })
                    };
                    let (ident_opt, idx_expr) = if is_matching_p(lhs_raw.trim()) {
                        (Some(lhs_raw.trim()), rhs_raw.trim())
                    } else if is_matching_p(rhs_raw.trim()) {
                        (Some(rhs_raw.trim()), lhs_raw.trim())
                    } else {
                        (None, "")
                    };
                    if let Some(ident) = ident_opt
                        && !idx_expr.is_empty()
                    {
                        let clean_idx = strip_idx_widen_cast(idx_expr);
                        let repl = format!("{ident}[{clean_idx}]");
                        s.replace_range(pos..end_pos, &repl);
                        search_from = pos + repl.len();
                        continue;
                    }
                }
                search_from = expr_start;
            }
        }
    }
    // 5. Rewrite `*(T *)((uint8_t *)p + (idx * sizeof(T)))` / `(idx << shift)` -> `p[idx]` when `p` is `T *` or `const T *`.
    for (base_ty, elem_sz, shift_amt) in [
        ("int16_t *", 2u64, 1u64),
        ("uint16_t *", 2u64, 1u64),
        ("int32_t *", 4u64, 2u64),
        ("uint32_t *", 4u64, 2u64),
        ("int64_t *", 8u64, 3u64),
        ("uint64_t *", 8u64, 3u64),
    ] {
        let const_ty = format!("const {base_ty}");
        for pty in [base_ty, const_ty.as_str()] {
            let pat = format!("*({pty})((uint8_t *)");
            let pat_bare = format!("*({pty})(");
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&pat) {
                let pos = search_from + rel;
                let name_start = pos + pat.len();
                let rest = &s[name_start..];
                let name_len = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if name_len == 0 {
                    search_from = name_start;
                    continue;
                }
                let ident = &rest[..name_len];
                let vty_match = var_c_types.get(ident).is_some_and(|t| {
                    let tn = t.trim();
                    tn == base_ty || tn == const_ty.as_str()
                });
                if !vty_match {
                    search_from = name_start;
                    continue;
                }
                let after_name = &rest[name_len..];
                let Some(after_plus) = after_name.strip_prefix(" + ") else {
                    search_from = name_start;
                    continue;
                };
                let ab = after_plus.as_bytes();
                let mut d = 1usize;
                let mut close = None;
                for (k, &b) in ab.iter().enumerate() {
                    match b {
                        b'(' => d += 1,
                        b')' => {
                            d -= 1;
                            if d == 0 {
                                close = Some(k);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(cidx) = close else {
                    search_from = name_start;
                    continue;
                };
                let tail = after_plus[..cidx].trim();
                let scale_sfx = format!(" * {elem_sz})");
                let scale_sfx_u = format!(" * {elem_sz}ULL)");
                let shift_sfx = format!(" << {shift_amt})");
                let parsed = if let Some(mid) = tail.strip_prefix('(') {
                    if let Some(idx_e) = mid
                        .strip_suffix(&scale_sfx)
                        .or_else(|| mid.strip_suffix(&scale_sfx_u))
                        .or_else(|| mid.strip_suffix(&shift_sfx))
                    {
                        Some((idx_e.trim(), None))
                    } else if let Some((mul_part, off_part)) = mid.split_once(") + ") {
                        let off_t = off_part.trim();
                        let off_val = parse_any_nonneg_u64_lit(off_t)
                            .filter(|o| o % elem_sz == 0)
                            .map(|o| o / elem_sz);
                        let idx_e = mul_part
                            .strip_suffix(&format!(" * {elem_sz}"))
                            .or_else(|| mul_part.strip_suffix(&format!(" * {elem_sz}ULL")))
                            .or_else(|| mul_part.strip_suffix(&format!(" << {shift_amt}")));
                        match (idx_e, off_val) {
                            (Some(ie), Some(ov)) => Some((ie.trim(), Some(ov))),
                            _ => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((idx_e, off_opt)) = parsed
                    && !idx_e.is_empty()
                {
                    let repl = match off_opt {
                        Some(ov) if ov > 0 => format!("{ident}[{idx_e} + {ov}]"),
                        _ => format!("{ident}[{idx_e}]"),
                    };
                    let end =
                        name_start + name_len + (after_name.len() - after_plus.len()) + cidx + 1;
                    s.replace_range(pos..end, &repl);
                    search_from = pos + repl.len();
                    continue;
                }
                search_from = name_start;
            }
            // Also handle `*(T *)(p + idx * sizeof(T))` / `*(T *)(p + (idx << shift))` when `p` is `T *` or `const T *`.
            let mut search_from2 = 0usize;
            while let Some(rel) = s[search_from2..].find(&pat_bare) {
                let pos = search_from2 + rel;
                let inner_start = pos + pat_bare.len();
                let ab = &s.as_bytes()[inner_start..];
                let mut d = 1usize;
                let mut close = None;
                for (k, &b) in ab.iter().enumerate() {
                    match b {
                        b'(' => d += 1,
                        b')' => {
                            d -= 1;
                            if d == 0 {
                                close = Some(k);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(cidx) = close else {
                    search_from2 = inner_start;
                    continue;
                };
                let inner = s[inner_start..inner_start + cidx].trim();
                let name_len = inner
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if name_len > 0 {
                    let ident = &inner[..name_len];
                    let vty_match = var_c_types.get(ident).is_some_and(|t| {
                        let tn = t.trim();
                        tn == base_ty || tn == const_ty.as_str()
                    });
                    if vty_match && let Some(tail) = inner[name_len..].strip_prefix(" + ") {
                        let t2 = crate::hir::printer::strip_outer_parens(tail.trim()).trim();
                        let idx_opt = t2
                            .strip_suffix(&format!(" * {elem_sz}"))
                            .or_else(|| t2.strip_suffix(&format!(" * {elem_sz}ULL")))
                            .or_else(|| t2.strip_suffix(&format!(" << {shift_amt}")))
                            .map(str::trim)
                            .filter(|x| !x.is_empty());
                        let const_off = parse_any_nonneg_u64_lit(t2)
                            .filter(|o| o % elem_sz == 0)
                            .map(|o| o / elem_sz);
                        if let Some(ie) = idx_opt {
                            let repl = format!("{ident}[{ie}]");
                            s.replace_range(pos..inner_start + cidx + 1, &repl);
                            search_from2 = pos + repl.len();
                            continue;
                        } else if let Some(co) = const_off {
                            let repl = if co == 0 {
                                format!("*{ident}")
                            } else {
                                format!("{ident}[{co}]")
                            };
                            s.replace_range(pos..inner_start + cidx + 1, &repl);
                            search_from2 = pos + repl.len();
                            continue;
                        }
                    }
                }
                search_from2 = inner_start;
            }
        }
    }
    // 5b. Collapse chained narrower-wider-narrower scalar casts (bit-exact in C11).
    for (pat, repl) in [
        ("(uint32_t)(uint64_t)(uint32_t)", "(uint32_t)"),
        ("(uint32_t)(int64_t)(uint32_t)", "(uint32_t)"),
        ("(int32_t)(uint64_t)(int32_t)", "(int32_t)"),
        ("(int32_t)(int64_t)(int32_t)", "(int32_t)"),
        ("(uint32_t)(uint64_t)(int32_t)", "(uint32_t)"),
        ("(int32_t)(uint64_t)(uint32_t)", "(int32_t)"),
        ("(uint32_t)(uintptr_t)(uint32_t)", "(uint32_t)"),
        ("(int32_t)(uintptr_t)(int32_t)", "(int32_t)"),
        ("(uint32_t)(uint64_t)", "(uint32_t)"),
        ("(int32_t)(uint64_t)", "(int32_t)"),
        ("(uint16_t)(uint32_t)(uint16_t)", "(uint16_t)"),
        ("(uint8_t)(uint32_t)(uint8_t)", "(uint8_t)"),
        ("(uint8_t)(uint64_t)(uint8_t)", "(uint8_t)"),
    ] {
        if s.contains(pat) {
            s = s.replace(pat, repl);
        }
    }
    // 5c. Strip redundant `(uint8_t *)` directly before a non-const `uint8_t *` ident or `(ident ± off)`.
    {
        let pat = "(uint8_t *)";
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(pat) {
            let pos = search_from + rel;
            let before = s[..pos].trim_end();
            let before_ok = !before.ends_with(['*', '&', '~', ')']);
            let after_pos = pos + pat.len();
            let rest = &s[after_pos..];
            let next_pos = if rest.starts_with('(') {
                let ab = rest.as_bytes();
                let mut d = 0usize;
                let mut close = None;
                for (k, &b) in ab.iter().enumerate() {
                    match b {
                        b'(' => d += 1,
                        b')' => {
                            d -= 1;
                            if d == 0 {
                                close = Some(k);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                close.map(|cidx| (after_pos + cidx + 1, rest[1..cidx].trim()))
            } else {
                let nlen = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                (nlen > 0).then(|| (after_pos + nlen, &rest[..nlen]))
            };
            if before_ok
                && let Some((end_pos, inner)) = next_pos
                && !s[end_pos..].starts_with(['[', '.', '('])
                && !s[end_pos..].starts_with("->")
            {
                let inner_t = crate::hir::printer::strip_outer_parens(inner).trim();
                let head_len = inner_t
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                let head = &inner_t[..head_len];
                let tail = inner_t[head_len..].trim_start();
                let is_pure_u8p = var_c_types.get(head).is_some_and(|t| {
                    let tn = t.trim();
                    tn == "uint8_t *" || (tn.starts_with("uint8_t[") && !tn.contains("]["))
                });
                let tail_has_ptr_sub = tail.starts_with("- ")
                    && (tail.contains("->")
                        || tail.contains('&')
                        || tail[2..]
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .filter(|w| !w.is_empty())
                            .any(|w| {
                                var_c_types.get(w).is_some_and(|t| {
                                    let tn = t.trim();
                                    tn.ends_with('*') || tn.contains('[')
                                })
                            }));
                // Also reject `head - ident` when `ident` isn't a known scalar int type.
                let tail_safe_sub = !tail.starts_with("- ")
                    || tail[2..].trim().parse::<u64>().is_ok()
                    || tail[2..]
                        .trim()
                        .strip_prefix("0x")
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .is_some()
                    || (!tail_has_ptr_sub
                        && var_c_types
                            .get(tail[2..].trim())
                            .is_some_and(|t| !t.trim().ends_with('*') && !t.trim().contains('[')));
                let tail_ok = tail.is_empty()
                    || ((tail.starts_with("+ ") || (tail.starts_with("- ") && tail_safe_sub))
                        && !tail.contains(['?', ':', ',', ';']));
                if is_pure_u8p && tail_ok {
                    let repl = if tail.is_empty() {
                        head.to_owned()
                    } else {
                        format!("({inner_t})")
                    };
                    s.replace_range(pos..end_pos, &repl);
                    search_from = pos + repl.len();
                    continue;
                }
            }
            search_from = after_pos;
        }
    }
    // 5d. Drop redundant widening casts inside array subscripts `p[(uint64_t)u]` -> `p[u]`
    // and byte loads `*(uint8_t *)(p + (uint64_t)u)` -> `p[u]` (and signed `(int64_t)s`).
    for (cast_pfx, allow_signed) in [
        ("(uint64_t)", false),
        ("(uintptr_t)", false),
        ("(int64_t)", true),
    ] {
        let pat_sub = format!("[{cast_pfx}");
        let mut sf = 0usize;
        while let Some(rel) = s[sf..].find(&pat_sub) {
            let pos = sf + rel;
            let idx_start = pos + pat_sub.len();
            let rest = &s[idx_start..];
            let nlen = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if nlen > 0 && rest[nlen..].starts_with(']') {
                let ident = &rest[..nlen];
                if var_c_types.get(ident).is_some_and(|t| {
                    let tn = t.trim();
                    if allow_signed {
                        matches!(tn, "int8_t" | "int16_t" | "int32_t" | "int64_t")
                    } else {
                        matches!(
                            tn,
                            "uint8_t"
                                | "uint16_t"
                                | "uint32_t"
                                | "uint64_t"
                                | "size_t"
                                | "uintptr_t"
                        )
                    }
                }) {
                    s.replace_range(pos + 1..idx_start, "");
                    sf = pos + 1 + nlen;
                    continue;
                }
            }
            sf = idx_start;
        }
    }
    // 6. Rewrite `*(T *)p` -> `*p` when `p` is an exact non-void, non-fn pointer `T *`.
    {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find("*(") {
            let pos = search_from + rel;
            let after_open = &s[pos + 2..];
            let Some(close) = after_open.find(')') else {
                break;
            };
            let cty = after_open[..close].trim();
            if close == 0
                || close > 40
                || !cty.ends_with('*')
                || cty.contains("(*)")
                || matches!(cty, "void *" | "const void *")
                || !is_valid_cast_type(cty)
            {
                search_from = pos + 2;
                continue;
            }
            let ident_start = pos + 2 + close + 1;
            let rest = &s[ident_start..];
            let name_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len == 0 {
                search_from = ident_start;
                continue;
            }
            let ident = &rest[..name_len];
            let after_ident = &rest[name_len..];
            let after_ok =
                !after_ident.starts_with(['[', '.', '(']) && !after_ident.starts_with("->");
            let before_ok = pos == 0
                || !s[..pos]
                    .trim_end()
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']'));
            if before_ok
                && after_ok
                && let Some(vty) = var_c_types.get(ident)
            {
                let n_vty = norm_c_cast_name(vty);
                let n_cty = norm_c_cast_name(cty);
                let same_w_opp_sign = {
                    let vb = n_vty.strip_suffix('*').map(str::trim);
                    let cb = n_cty.strip_suffix('*').map(str::trim);
                    match (vb, cb) {
                        (Some(v), Some(c)) => matches!(
                            (v, c),
                            ("int32_t", "uint32_t")
                                | ("uint32_t", "int32_t")
                                | ("int64_t", "uint64_t")
                                | ("uint64_t", "int64_t")
                                | ("int16_t", "uint16_t")
                                | ("uint16_t", "int16_t")
                                | ("int8_t" | "char", "uint8_t")
                                | ("uint8_t" | "char", "int8_t")
                                | ("int8_t" | "uint8_t", "char")
                        ),
                        _ => false,
                    }
                };
                if n_vty == n_cty {
                    let repl = format!("*{ident}");
                    s.replace_range(pos..ident_start + name_len, &repl);
                    search_from = pos + repl.len();
                    continue;
                }
                let before_s = s[..pos].trim_end();
                let is_pure_lhs = before_s.is_empty()
                    && after_ident.trim_start().starts_with('=')
                    && !after_ident.trim_start().starts_with("==");
                if same_w_opp_sign && is_pure_lhs {
                    let repl = format!("*{ident}");
                    s.replace_range(pos..ident_start + name_len, &repl);
                    search_from = pos + repl.len();
                    continue;
                }
            }
            search_from = ident_start;
        }
    }
    s
}

#[cfg(test)]
mod bg3_tests {
    use super::*;

    #[test]
    fn pointer_idioms_and_single_ident_parens() {
        let mut vars = BTreeMap::new();
        vars.insert("local_148".to_owned(), "uint8_t[32]".to_owned());
        vars.insert("arg0".to_owned(), "int32_t *".to_owned());
        vars.insert("v0".to_owned(), "uint32_t".to_owned());
        vars.insert("v18".to_owned(), "uint8_t *".to_owned());

        vars.insert("cbuf".to_owned(), "const uint8_t *".to_owned());
        vars.insert("si".to_owned(), "int32_t".to_owned());

        let s1 = simplify_bg3_pointer_idioms(
            "*((uint8_t *)((&local_148)) + local_1d8.field_28) = 0;",
            &vars,
        );
        assert_eq!(s1, "local_148[local_1d8.field_28] = 0;");

        let s2 = simplify_bg3_pointer_idioms("v5 = (int32_t *)((uint8_t *)arg0 + 4);", &vars);
        assert_eq!(s2, "v5 = arg0 + 1;");

        let s2b = simplify_bg3_pointer_idioms("*(int32_t *)((uint8_t *)arg0 + 4) = 9;", &vars);
        assert_eq!(s2b, "*(arg0 + 1) = 9;");

        let s3 = simplify_bg3_pointer_idioms("x = *((uint8_t *)v18 + 3);", &vars);
        assert_eq!(s3, "x = v18[3];");

        let s4 = unwrap_single_ident_parens("if ((uint32_t)(v0) > 0xC)", &vars);
        assert_eq!(s4, "if ((uint32_t)v0 > 0xC)");

        vars.insert("p".to_owned(), "uint8_t *".to_owned());
        vars.insert("local_128".to_owned(), "uint8_t *".to_owned());
        vars.insert("u_idx".to_owned(), "uint32_t".to_owned());
        let s5 = simplify_bg3_pointer_idioms("v51 = (uint8_t *)(p - local_128);", &vars);
        assert_eq!(s5, "v51 = (uint8_t *)(p - local_128);");
        let s6 = simplify_bg3_pointer_idioms("x = p[(uint64_t)u_idx];", &vars);
        assert_eq!(s6, "x = p[u_idx];");
        let s7 = simplify_bg3_pointer_idioms("x = *(uint8_t *)(p + (uint64_t)u_idx);", &vars);
        assert_eq!(s7, "x = p[u_idx];");
        let s8 = simplify_bg3_pointer_idioms("x = *(uint8_t *)(cbuf + (uint64_t)u_idx);", &vars);
        assert_eq!(s8, "x = cbuf[u_idx];");
        let s11 = simplify_bg3_pointer_idioms("x = cbuf[(int64_t)si];", &vars);
        assert_eq!(s11, "x = cbuf[si];");
    }

    #[test]
    fn array_decay_nested_narrowing_shift_and_paren_cast_elision() {
        let mut vars = BTreeMap::new();
        vars.insert("buf".to_owned(), "uint8_t[128]".to_owned());
        vars.insert("p".to_owned(), "uint8_t *".to_owned());
        vars.insert("v4".to_owned(), "uint64_t".to_owned());
        vars.insert("v6".to_owned(), "uint32_t".to_owned());
        vars.insert("v7".to_owned(), "int32_t".to_owned());
        vars.insert("b".to_owned(), "uint8_t".to_owned());
        let fields = BTreeMap::new();
        let empty = BTreeSet::new();

        let n1 = simplify_casts_in_c_text(
            "if ((uint8_t)((uint32_t)(v4 - 0x30)) > 9)",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n1, "if ((uint8_t)(v4 - 0x30) > 9)");

        let n2 = simplify_casts_in_c_text(
            "p = (uint8_t *)(&buf);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n2, "p = buf;");

        let n3 = simplify_casts_in_c_text(
            "if ((uintptr_t)p != (uintptr_t)(&buf))",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n3, "if (p != buf)");

        let n4 = simplify_casts_in_c_text(
            "v6 = (uint32_t)(b) << 8;",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n4, "v6 = b << 8;");

        let n5 = simplify_casts_in_c_text(
            "v6 = v6 + ((uint32_t)v7);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n5, "v6 = v6 + v7;");

        let n6 = simplify_casts_in_c_text(
            "p = (uint8_t *)(0 /* clobbered */);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n6, "p = 0 /* clobbered */;");

        let n7 = simplify_casts_in_c_text(
            "v4 = (uintptr_t)((uint32_t)v6);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n7, "v4 = v6;");

        let n8 = simplify_casts_in_c_text(
            "setsockopt(v6, 0xFFFF, 0x19, (uint8_t *)p);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n8, "setsockopt(v6, 0xFFFF, 0x19, p);");

        let n9 = simplify_casts_in_c_text(
            "memcpy(p, (const uint8_t *)v4, 8);",
            &vars,
            &fields,
            None,
            &empty,
            &empty,
            &empty,
            8,
            true,
            true,
        );
        assert_eq!(n9, "memcpy(p, (const uint8_t *)v4, 8);");
    }
}
