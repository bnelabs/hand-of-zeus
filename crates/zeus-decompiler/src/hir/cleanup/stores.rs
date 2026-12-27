#![forbid(unsafe_code)]

use super::*;

pub(super) fn scan_c_idents_with_addr(text: &str, mut visit: impl FnMut(&str, bool)) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_quotes = false;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let prev = text[..start].trim_end();
            if prev.ends_with('.') || prev.ends_with("->") {
                continue;
            }
            let is_addr = prev.ends_with('&') && !prev.ends_with("&&");
            visit(&text[start..i], is_addr);
            continue;
        }
        i += 1;
    }
}

pub(super) fn replace_c_ident_in_str(
    text: &str,
    target: &str,
    replacement: &str,
) -> Option<String> {
    if !has_c_ident(text, target) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0usize;
    let mut changed = false;
    let mut in_quotes = false;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
            out.push(b as char);
            i += 1;
            continue;
        }
        if !in_quotes && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            let prev = text[..start].trim_end();
            if ident == target && !prev.ends_with('.') && !prev.ends_with("->") {
                out.push_str(replacement);
                changed = true;
            } else {
                out.push_str(ident);
            }
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

pub(super) fn count_c_ident_occurrences(text: &str, target: &str) -> usize {
    let mut count = 0usize;
    scan_c_idents_with_addr(text, |id, _| {
        if id == target {
            count += 1;
        }
    });
    count
}

pub(super) fn text_has_call_or_side_effect(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_quotes = false;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            if matches!(ident, "intrinsic" | "bit_cast" | "phi" | "sizeof")
                || ident.starts_with("__atomic_")
            {
                return true;
            }
            let after = text[i..].trim_start();
            let prev = text[..start].trim_end();
            if after.starts_with('(') && !prev.ends_with('(') && !prev.ends_with(',') {
                return true;
            }
            continue;
        }
        i += 1;
    }
    text.contains("++") || text.contains("--")
}

pub(super) fn split_plain_assign(stmt_text: &str) -> Option<(&str, &str)> {
    let body = stmt_text.trim().strip_suffix(';')?;
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    let mut in_quotes = false;
    for i in 1..bytes.len().saturating_sub(2) {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes {
            continue;
        }
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 && bytes.get(i..i + 3) == Some(b" = ") => {
                let lhs = body[..i].trim();
                let rhs = body[i + 3..].trim();
                if is_valid_latch_var_name(lhs) {
                    return Some((lhs, rhs));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

pub(super) fn is_compound_assign_lhs(stmt_text: &str) -> Option<(&str, &str)> {
    let body = stmt_text.trim().strip_suffix(';')?;
    for op in [
        " += ", " -= ", " *= ", " /= ", " %= ", " &= ", " |= ", " ^= ", " <<= ", " >>= ",
    ] {
        if let Some((l, r)) = body.split_once(op) {
            let lhs = l.trim();
            if is_valid_latch_var_name(lhs) {
                return Some((lhs, r.trim()));
            }
        }
    }
    None
}

pub(super) fn is_scalar_copy_type_compatible(
    var_c_types: &BTreeMap<String, String>,
    lhs: &str,
    rhs: &str,
) -> bool {
    let lt = var_c_types.get(lhs).map(String::as_str);
    let rt = var_c_types.get(rhs).map(String::as_str);
    match (lt, rt) {
        (Some(a), Some(b)) => {
            let at = a.trim();
            let bt = b.trim();
            at == bt
                && !at.contains("struct ")
                && !at.contains('[')
                && !matches!(at, "void *" | "const void *")
        }
        _ => false,
    }
}

pub(super) fn is_typed_non_void_ptr(ty: &str) -> bool {
    let t = ty.trim();
    t.contains('*') && !matches!(t, "void *" | "const void *")
}

pub(super) fn copy_subst_preserves_deref_safety(
    var_c_types: &BTreeMap<String, String>,
    old: &str,
    new_v: &str,
) -> bool {
    let ot = var_c_types.get(old).map(|s| s.trim());
    let nt = var_c_types.get(new_v).map(|s| s.trim());
    if ot.is_some_and(is_typed_non_void_ptr) {
        return ot == nt;
    }
    if nt.is_some_and(|t| matches!(t, "void *" | "const void *")) {
        return ot == nt;
    }
    true
}

pub(super) fn is_safe_dead_local(
    name: &str,
    addr_taken: &std::collections::HashSet<String>,
    var_c_types: &BTreeMap<String, String>,
) -> bool {
    let is_uefi_global = matches!(
        name,
        "gImageHandle" | "gST" | "gBS" | "gRT" | "gConOut" | "gConIn"
    ) || [
        "gImageHandle_",
        "gST_",
        "gBS_",
        "gRT_",
        "gConOut_",
        "gConIn_",
    ]
    .iter()
    .any(|p| name.starts_with(p));
    !is_uefi_global
        && is_valid_latch_var_name(name)
        && !addr_taken.contains(name)
        && !var_c_types
            .get(name)
            .is_some_and(|t| t.contains('[') || (t.contains("struct ") && !t.contains('*')))
}

pub(super) fn collect_expr_subtree_addrs(
    expressions: &[HirExpression],
    expr_id: usize,
    out: &mut Vec<u64>,
    depth: usize,
) {
    if depth >= 32 || expr_id >= expressions.len() {
        return;
    }
    let expr = &expressions[expr_id];
    if expr.address != 0 {
        out.push(expr.address);
    }
    match &expr.kind {
        crate::hir::ExpressionKind::Operation { operands, .. }
        | crate::hir::ExpressionKind::Call { args: operands, .. } => {
            for &op in operands {
                collect_expr_subtree_addrs(expressions, op, out, depth + 1);
            }
        }
        crate::hir::ExpressionKind::LogicalNot { operand }
        | crate::hir::ExpressionKind::Cast { operand, .. }
        | crate::hir::ExpressionKind::FieldAccess { base: operand, .. }
        | crate::hir::ExpressionKind::AddrOf { operand } => {
            collect_expr_subtree_addrs(expressions, *operand, out, depth + 1);
        }
        crate::hir::ExpressionKind::LogicalAnd { left, right }
        | crate::hir::ExpressionKind::LogicalOr { left, right }
        | crate::hir::ExpressionKind::ArrayIndex {
            base: left,
            index: right,
        } => {
            collect_expr_subtree_addrs(expressions, *left, out, depth + 1);
            collect_expr_subtree_addrs(expressions, *right, out, depth + 1);
        }
        crate::hir::ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            collect_expr_subtree_addrs(expressions, *cond, out, depth + 1);
            collect_expr_subtree_addrs(expressions, *then_val, out, depth + 1);
            collect_expr_subtree_addrs(expressions, *else_val, out, depth + 1);
        }
        _ => {}
    }
}

pub(super) fn is_balanced_paren_or_atom(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return true;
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
    }
    false
}

pub(super) fn fold_adjacent_scalar_expr(
    v: &str,
    prhs: &str,
    target: &str,
    target_lhs: &str,
    var_c_types: &BTreeMap<String, String>,
    target_has_call_or_atomic: bool,
) -> Option<String> {
    if v == target_lhs
        || text_has_call_or_side_effect(prhs)
        || prhs.contains('?')
        || prhs.contains(',')
        || has_c_ident(prhs, v)
        || count_c_ident_occurrences(target, v) != 1
    {
        return None;
    }
    let v_ty = var_c_types.get(v)?.trim();
    let prhs_t = prhs.trim();
    let is_str_lit_ptr = matches!(
        v_ty,
        "char *" | "const char *" | "int8_t *" | "const int8_t *" | "uint8_t *" | "const uint8_t *"
    ) && prhs_t.len() <= 80
        && prhs_t.ends_with('"')
        && (prhs_t.starts_with('"')
            || prhs_t.starts_with("(char *)\"")
            || prhs_t.starts_with("(const char *)\"")
            || prhs_t.starts_with("(int8_t *)\"")
            || prhs_t.starts_with("(uint8_t *)\""));
    let is_32bit_call_arg_deref = matches!(v_ty, "int32_t" | "uint32_t")
        && prhs_t.len() <= 56
        && prhs_t.strip_prefix('*').is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    if !is_str_lit_ptr && prhs.len() > 56 {
        return None;
    }
    let is_64bit_scalar = matches!(v_ty, "int64_t" | "uint64_t" | "uintptr_t" | "intptr_t");
    let is_non_ptr_scalar = !v_ty.contains('*')
        && !v_ty.contains('[')
        && !v_ty.starts_with("struct ")
        && !v_ty.starts_with("union ")
        && !matches!(v_ty, "float" | "double");
    let is_bool_cmp = v_ty == "bool"
        && (prhs.contains("==")
            || prhs.contains("!=")
            || prhs.contains('<')
            || prhs.contains('>')
            || prhs.contains("&&")
            || prhs.contains("||"));
    if !(is_64bit_scalar
        || is_bool_cmp
        || is_str_lit_ptr
        || is_32bit_call_arg_deref
        || (is_non_ptr_scalar && prhs.trim_start().starts_with(&format!("({v_ty})"))))
    {
        return None;
    }
    let bytes = target.as_bytes();
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut found: Option<(usize, usize)> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if &target[start..i] == v {
                if found.is_some() {
                    return None;
                }
                found = Some((start, i));
            }
            continue;
        }
        i += 1;
    }
    let (start, end) = found?;
    let before = target[..start].trim_end();
    let after = target[end..].trim_start();
    let is_direct_call_arg = (before.ends_with(',') || before.ends_with('('))
        && (after.starts_with(',') || after.starts_with(')'));
    if is_32bit_call_arg_deref && !(is_direct_call_arg && !target[..start].contains(')')) {
        return None;
    }
    if target_has_call_or_atomic
        && !is_32bit_call_arg_deref
        && (prhs.contains('*') || prhs.contains("->") || prhs.contains('['))
        && target[..start].contains(')')
    {
        return None;
    }
    if before.ends_with('&')
        || before.ends_with('*')
        || before.ends_with('.')
        || before.ends_with("->")
        || before.ends_with("++")
        || before.ends_with("--")
    {
        return None;
    }
    if after.starts_with('.')
        || after.starts_with('[')
        || after.starts_with("->")
        || after.starts_with("++")
        || after.starts_with("--")
        || (after.starts_with('=') && !after.starts_with("=="))
    {
        return None;
    }
    let rep_src = if is_str_lit_ptr && is_direct_call_arg {
        prhs_t
            .strip_prefix("(char *)")
            .or_else(|| prhs_t.strip_prefix("(const char *)"))
            .unwrap_or(prhs_t)
            .trim()
    } else {
        prhs_t
    };
    let rep = if is_balanced_paren_or_atom(rep_src) {
        rep_src.to_owned()
    } else {
        format!("({rep_src})")
    };
    Some(format!("{}{rep}{}", &target[..start], &target[end..]))
}

pub(crate) fn compact_hir_stores_and_copies(
    hir: &mut crate::hir::HirFunction,
    var_c_types: &BTreeMap<String, String>,
) -> Vec<u64> {
    use std::collections::HashSet;

    let collect_stats = |hir: &crate::hir::HirFunction, deleted: &[bool]| {
        let mut read_counts: HashMap<String, usize> = HashMap::new();
        let mut write_counts: HashMap<String, usize> = HashMap::new();
        let mut addr_taken: HashSet<String> = HashSet::new();
        let mut stack = hir.body.clone();
        let mut seen = vec![false; hir.statements.len()];
        while let Some(sid) = stack.pop() {
            if sid >= hir.statements.len() || seen[sid] || deleted[sid] {
                continue;
            }
            seen[sid] = true;
            let st = &hir.statements[sid];
            match &st.kind {
                StatementKind::Declaration { .. } | StatementKind::Label { .. } => {}
                StatementKind::Instruction { instruction } => {
                    if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
                        continue;
                    }
                    let rendered =
                        crate::hir::printer::render_instruction(&hir.expressions, instruction);
                    if let Some((lhs, rhs)) = split_plain_assign(&rendered) {
                        *write_counts.entry(lhs.to_owned()).or_default() += 1;
                        scan_c_idents_with_addr(rhs, |id, is_addr| {
                            *read_counts.entry(id.to_owned()).or_default() += 1;
                            if is_addr {
                                addr_taken.insert(id.to_owned());
                            }
                        });
                    } else if let Some((lhs, rhs)) = is_compound_assign_lhs(&rendered) {
                        *write_counts.entry(lhs.to_owned()).or_default() += 1;
                        *read_counts.entry(lhs.to_owned()).or_default() += 1;
                        scan_c_idents_with_addr(rhs, |id, is_addr| {
                            *read_counts.entry(id.to_owned()).or_default() += 1;
                            if is_addr {
                                addr_taken.insert(id.to_owned());
                            }
                        });
                    } else {
                        scan_c_idents_with_addr(&rendered, |id, is_addr| {
                            *read_counts.entry(id.to_owned()).or_default() += 1;
                            if is_addr {
                                addr_taken.insert(id.to_owned());
                            }
                        });
                    }
                }
                StatementKind::ConditionalJump { test, .. } => {
                    let pred_s = crate::hir::printer::render_predicate(&hir.expressions, test);
                    scan_c_idents_with_addr(&pred_s, |id, is_addr| {
                        *read_counts.entry(id.to_owned()).or_default() += 1;
                        if is_addr {
                            addr_taken.insert(id.to_owned());
                        }
                    });
                }
                StatementKind::Region {
                    header,
                    body,
                    alternative,
                    post_test,
                    ..
                } => {
                    let hdr_s = crate::hir::printer::render_region_header(&hir.expressions, header);
                    scan_c_idents_with_addr(&hdr_s, |id, is_addr| {
                        *read_counts.entry(id.to_owned()).or_default() += 1;
                        if is_addr {
                            addr_taken.insert(id.to_owned());
                        }
                    });
                    if let Region::For { init, step, .. } = header {
                        for cl in [init, step] {
                            if cl.op != ForAssignOp::Nop {
                                let tgt =
                                    crate::hir::printer::render_expr(&hir.expressions, cl.target);
                                if is_valid_latch_var_name(tgt.trim()) {
                                    *write_counts.entry(tgt.trim().to_owned()).or_default() += 1;
                                }
                            }
                        }
                    }
                    if let Some(pt) = post_test {
                        let ps = crate::hir::printer::render_predicate(&hir.expressions, pt);
                        scan_c_idents_with_addr(&ps, |id, is_addr| {
                            *read_counts.entry(id.to_owned()).or_default() += 1;
                            if is_addr {
                                addr_taken.insert(id.to_owned());
                            }
                        });
                    }
                    if let Some(alt) = alternative {
                        stack.extend(alt.body.iter().copied());
                    }
                    stack.extend(body.iter().copied());
                }
                StatementKind::Jump { .. } => {}
                other => {
                    let txt = crate::hir::printer::render_statement_line(&hir.expressions, other);
                    scan_c_idents_with_addr(&txt, |id, is_addr| {
                        *read_counts.entry(id.to_owned()).or_default() += 1;
                        if is_addr {
                            addr_taken.insert(id.to_owned());
                        }
                    });
                }
            }
        }
        for e in &hir.expressions {
            match &e.kind {
                ExpressionKind::AddrOf { operand } => {
                    if let Some(ExpressionKind::Variable { name, .. }) =
                        hir.expressions.get(*operand).map(|x| &x.kind)
                    {
                        addr_taken.insert(name.clone());
                    }
                }
                ExpressionKind::Variable {
                    name,
                    space: zeus_ir::Space::Stack,
                    ..
                } => {
                    addr_taken.insert(name.clone());
                }
                _ => {}
            }
        }
        (read_counts, write_counts, addr_taken)
    };

    let mut deleted = vec![false; hir.statements.len()];

    // Pass 1: Propagate unconditional entry-block single-def immutable copies (`v = arg;` / `v = local_const;`).
    {
        let (_, write_counts, addr_taken) = collect_stats(hir, &deleted);
        let mut copy_subst: HashMap<String, String> = HashMap::new();
        for &sid in &hir.body {
            if sid >= hir.statements.len() {
                continue;
            }
            match &hir.statements[sid].kind {
                StatementKind::Declaration { .. } => continue,
                StatementKind::Instruction { instruction }
                    if !matches!(instruction.op, Op::Call | Op::CallInd | Op::Atomic(_)) =>
                {
                    let rendered =
                        crate::hir::printer::render_instruction(&hir.expressions, instruction);
                    if let Some((lhs, rhs)) = split_plain_assign(&rendered) {
                        let rhs_t = crate::hir::printer::strip_outer_parens(rhs).trim();
                        if lhs != rhs_t
                            && !copy_subst.contains_key(rhs_t)
                            && write_counts.get(lhs).copied().unwrap_or(0) == 1
                            && is_safe_dead_local(lhs, &addr_taken, var_c_types)
                            && is_valid_latch_var_name(rhs_t)
                            && write_counts.get(rhs_t).copied().unwrap_or(0) == 0
                            && !addr_taken.contains(rhs_t)
                            && is_scalar_copy_type_compatible(var_c_types, lhs, rhs_t)
                            && copy_subst_preserves_deref_safety(var_c_types, lhs, rhs_t)
                            && !copy_subst.values().any(|v| v == lhs)
                        {
                            copy_subst.insert(lhs.to_owned(), rhs_t.to_owned());
                            deleted[sid] = true;
                        } else if text_has_call_or_side_effect(&rendered) {
                            break;
                        }
                    } else if text_has_call_or_side_effect(&rendered) {
                        break;
                    }
                }
                _ => break,
            }
        }
        if !copy_subst.is_empty() {
            for expr in &mut hir.expressions {
                if let Some(ov) = &mut expr.format_override {
                    for (old, new_v) in &copy_subst {
                        if let Some(rep) = replace_c_ident_in_str(ov, old, new_v) {
                            *ov = rep;
                        }
                    }
                } else if let ExpressionKind::Variable { name, .. } = &mut expr.kind
                    && let Some(new_v) = copy_subst.get(name.as_str())
                {
                    *name = new_v.clone();
                }
            }
            for (sid, st) in hir.statements.iter_mut().enumerate() {
                if deleted[sid] {
                    continue;
                }
                if let StatementKind::Instruction { instruction } = &mut st.kind
                    && let Some(ov) = &mut instruction.format_override
                {
                    for (old, new_v) in &copy_subst {
                        if let Some(rep) = replace_c_ident_in_str(ov, old, new_v) {
                            *ov = rep;
                        }
                    }
                }
            }
        }
    }

    // Pass 2: Intra-block dead-store before overwrite + adjacent single-use copy/expr folding.
    {
        let (read_counts, write_counts, addr_taken) = collect_stats(hir, &deleted);
        fn process_slice(
            slice: &[usize],
            hir: &mut crate::hir::HirFunction,
            var_c_types: &BTreeMap<String, String>,
            read_counts: &HashMap<String, usize>,
            write_counts: &HashMap<String, usize>,
            addr_taken: &HashSet<String>,
            deleted: &mut [bool],
        ) {
            let mut last_write: HashMap<String, (usize, String, bool)> = HashMap::new();
            let mut prev_pos: Option<usize> = None;
            for (pos, &sid) in slice.iter().enumerate() {
                if sid >= hir.statements.len() || deleted[sid] {
                    continue;
                }
                let kind_tag = match &hir.statements[sid].kind {
                    StatementKind::Declaration { .. } => 0u8,
                    StatementKind::Instruction { .. } => 1u8,
                    StatementKind::Region {
                        body, alternative, ..
                    } => {
                        let b = body.clone();
                        let a = alternative.as_ref().map(|x| x.body.clone());
                        let is_if_or_switch = matches!(
                            &hir.statements[sid].kind,
                            StatementKind::Region {
                                header: Region::If { .. } | Region::Switch { .. },
                                ..
                            }
                        );
                        if is_if_or_switch
                            && let Some(p_pos) = prev_pos
                            && p_pos + 1 == pos
                        {
                            let p_sid = slice[p_pos];
                            if !deleted[p_sid]
                                && let StatementKind::Instruction { instruction } =
                                    &hir.statements[p_sid].kind
                                && !matches!(instruction.op, Op::Call | Op::CallInd | Op::Atomic(_))
                            {
                                let prev_txt = crate::hir::printer::render_instruction(
                                    &hir.expressions,
                                    instruction,
                                );
                                if let Some((v, rhs)) = split_plain_assign(&prev_txt)
                                    && is_safe_dead_local(v, addr_taken, var_c_types)
                                    && read_counts.get(v).copied().unwrap_or(0) == 1
                                    && write_counts.get(v).copied().unwrap_or(0) == 1
                                    && rhs.len() <= 72
                                    && !text_has_call_or_side_effect(rhs)
                                    && !has_c_ident(rhs, v)
                                    && !rhs.contains('?')
                                {
                                    let (hdr_txt, ok_cmp_opt, switch_sel_opt) =
                                        match &hir.statements[sid].kind {
                                            StatementKind::Region { header, .. } => {
                                                let h = crate::hir::printer::render_region_header(
                                                    &hir.expressions,
                                                    header,
                                                );
                                                let ok_cmp = if let Region::If { test } = header {
                                                    let pt = crate::hir::printer::render_predicate(
                                                        &hir.expressions,
                                                        test,
                                                    );
                                                    pt.trim() == v
                                                        || pt.trim() == format!("{v} == 0")
                                                        || pt.trim() == format!("{v} != 0")
                                                } else {
                                                    false
                                                };
                                                let is_sw = matches!(header, Region::Switch { .. });
                                                (h, ok_cmp, is_sw)
                                            }
                                            _ => unreachable!(),
                                        };
                                    if count_c_ident_occurrences(&hdr_txt, v) == 1 {
                                        let wrapped_rhs = if is_valid_latch_var_name(rhs)
                                            || (rhs.starts_with('(') && rhs.ends_with(')'))
                                        {
                                            rhs.to_owned()
                                        } else {
                                            format!("({rhs})")
                                        };
                                        let safe_type = if switch_sel_opt {
                                            is_scalar_copy_type_compatible(var_c_types, v, rhs)
                                        } else {
                                            ok_cmp_opt
                                                || is_scalar_copy_type_compatible(
                                                    var_c_types,
                                                    v,
                                                    rhs,
                                                )
                                        };
                                        if safe_type {
                                            match &mut hir.statements[sid].kind {
                                                StatementKind::Region {
                                                    header: Region::If { test },
                                                    ..
                                                } => {
                                                    if let Some(cmp) = &mut test.comparison {
                                                        let ls = crate::hir::printer::render_expr(
                                                            &hir.expressions,
                                                            cmp.left,
                                                        );
                                                        let rs = crate::hir::printer::render_expr(
                                                            &hir.expressions,
                                                            cmp.right,
                                                        );
                                                        if ls.trim() == v {
                                                            hir.expressions[cmp.left]
                                                                .format_override =
                                                                Some(wrapped_rhs.clone());
                                                            deleted[p_sid] = true;
                                                        } else if rs.trim() == v {
                                                            hir.expressions[cmp.right]
                                                                .format_override =
                                                                Some(wrapped_rhs.clone());
                                                            deleted[p_sid] = true;
                                                        }
                                                    } else if test.comparison.is_none()
                                                        && test.tree.is_none()
                                                    {
                                                        let es = crate::hir::printer::render_expr(
                                                            &hir.expressions,
                                                            test.expression,
                                                        );
                                                        if let Some(rep) = replace_c_ident_in_str(
                                                            &es,
                                                            v,
                                                            &wrapped_rhs,
                                                        ) {
                                                            hir.expressions[test.expression]
                                                                .format_override = Some(rep);
                                                            deleted[p_sid] = true;
                                                        }
                                                    }
                                                }
                                                StatementKind::Region {
                                                    header: Region::Switch { selector, .. },
                                                    ..
                                                } => {
                                                    let ss = crate::hir::printer::render_expr(
                                                        &hir.expressions,
                                                        *selector,
                                                    );
                                                    if ss.trim() == v {
                                                        hir.expressions[*selector]
                                                            .format_override = Some(wrapped_rhs);
                                                        deleted[p_sid] = true;
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        process_slice(
                            &b,
                            hir,
                            var_c_types,
                            read_counts,
                            write_counts,
                            addr_taken,
                            deleted,
                        );
                        if let Some(ab) = a {
                            process_slice(
                                &ab,
                                hir,
                                var_c_types,
                                read_counts,
                                write_counts,
                                addr_taken,
                                deleted,
                            );
                        }
                        2u8
                    }
                    _ => 3u8,
                };
                if kind_tag == 0 {
                    continue;
                }
                if kind_tag != 1 {
                    last_write.clear();
                    prev_pos = None;
                    continue;
                }
                let (has_call_or_atomic, rendered) = {
                    let StatementKind::Instruction { instruction } = &hir.statements[sid].kind
                    else {
                        unreachable!()
                    };
                    if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
                        continue;
                    }
                    (
                        matches!(instruction.op, Op::Call | Op::CallInd | Op::Atomic(_)),
                        crate::hir::printer::render_instruction(&hir.expressions, instruction),
                    )
                };
                if let Some((lhs, mut rhs)) = split_plain_assign(&rendered)
                    && !has_call_or_atomic
                {
                    let mut rhs_owned: Option<String> = None;
                    if !text_has_call_or_side_effect(&rendered) {
                        for back in 1..=3usize {
                            let Some(p_pos) = pos.checked_sub(back) else {
                                break;
                            };
                            let p_sid = slice[p_pos];
                            if deleted[p_sid] {
                                continue;
                            }
                            let prev_txt = match &hir.statements[p_sid].kind {
                                StatementKind::Instruction { instruction }
                                    if !matches!(
                                        instruction.op,
                                        Op::Call | Op::CallInd | Op::Atomic(_) | Op::Return
                                    ) =>
                                {
                                    crate::hir::printer::render_instruction(
                                        &hir.expressions,
                                        instruction,
                                    )
                                }
                                _ => break,
                            };
                            if let Some((v, prhs)) = split_plain_assign(&prev_txt)
                                && v != lhs
                                && is_safe_dead_local(v, addr_taken, var_c_types)
                                && read_counts.get(v).copied().unwrap_or(0) == 1
                                && write_counts.get(v).copied().unwrap_or(0) == 1
                                && prhs.len() <= 72
                                && !text_has_call_or_side_effect(prhs)
                                && !has_c_ident(prhs, v)
                                && !prhs.contains('?')
                                && (back == 1 || (!prhs.contains('*') && !prhs.contains("->")))
                                && count_c_ident_occurrences(rhs, v) == 1
                            {
                                let mut prhs_vars = Vec::new();
                                scan_c_idents_with_addr(prhs, |id, _| {
                                    prhs_vars.push(id.to_owned())
                                });
                                let mut blocked = false;
                                for &mid_sid in &slice[p_pos + 1..pos] {
                                    if deleted[mid_sid] {
                                        continue;
                                    }
                                    let StatementKind::Instruction { instruction } =
                                        &hir.statements[mid_sid].kind
                                    else {
                                        blocked = true;
                                        break;
                                    };
                                    let mt = crate::hir::printer::render_instruction(
                                        &hir.expressions,
                                        instruction,
                                    );
                                    if let Some((mlhs, _)) = split_plain_assign(&mt) {
                                        if mlhs == v || prhs_vars.iter().any(|pv| pv == mlhs) {
                                            blocked = true;
                                            break;
                                        }
                                    } else {
                                        blocked = true;
                                        break;
                                    }
                                }
                                if !blocked {
                                    let rhs_clean =
                                        crate::hir::printer::strip_outer_parens(rhs).trim();
                                    let prhs_clean =
                                        crate::hir::printer::strip_outer_parens(prhs).trim();
                                    if rhs_clean == v
                                        && is_scalar_copy_type_compatible(var_c_types, lhs, v)
                                        && copy_subst_preserves_deref_safety(
                                            var_c_types,
                                            lhs,
                                            prhs_clean,
                                        )
                                        && is_scalar_copy_type_compatible(
                                            var_c_types,
                                            v,
                                            prhs_clean,
                                        )
                                    {
                                        rhs_owned = Some(prhs.to_owned());
                                    } else if is_valid_latch_var_name(prhs_clean)
                                        && is_scalar_copy_type_compatible(
                                            var_c_types,
                                            v,
                                            prhs_clean,
                                        )
                                        && copy_subst_preserves_deref_safety(
                                            var_c_types,
                                            v,
                                            prhs_clean,
                                        )
                                        && let Some(rep) =
                                            replace_c_ident_in_str(rhs, v, prhs_clean)
                                    {
                                        rhs_owned = Some(rep);
                                    } else if back == 1
                                        && let Some(rep) = fold_adjacent_scalar_expr(
                                            v,
                                            prhs,
                                            rhs,
                                            lhs,
                                            var_c_types,
                                            false,
                                        )
                                        && lhs.len() + 3 + rep.len() < 120
                                    {
                                        rhs_owned = Some(rep);
                                    }
                                    if let Some(ref new_r) = rhs_owned {
                                        deleted[p_sid] = true;
                                        last_write.remove(v);
                                        if let StatementKind::Instruction { instruction } =
                                            &mut hir.statements[sid].kind
                                        {
                                            instruction.format_override =
                                                Some(format!("{lhs} = {new_r};"));
                                        }
                                        rhs = new_r.as_str();
                                        break;
                                    }
                                }
                            }
                            if back == 1 && text_has_call_or_side_effect(&prev_txt) {
                                break;
                            }
                        }
                    }
                    let mut read_ids = Vec::new();
                    scan_c_idents_with_addr(rhs, |id, _| read_ids.push(id.to_owned()));
                    for id in &read_ids {
                        last_write.remove(id);
                    }
                    if is_safe_dead_local(lhs, addr_taken, var_c_types)
                        && let Some((old_sid, _, old_pure)) = last_write.get(lhs)
                        && *old_pure
                        && !read_ids.iter().any(|id| id == lhs)
                    {
                        deleted[*old_sid] = true;
                    }
                    let pure_rhs = !text_has_call_or_side_effect(rhs);
                    last_write.insert(lhs.to_owned(), (sid, rhs.to_owned(), pure_rhs));
                    prev_pos = Some(pos);
                } else {
                    let mut folded_non_assign = false;
                    if let Some(ret_val) = rendered
                        .trim()
                        .strip_prefix("return ")
                        .and_then(|s| s.strip_suffix(';'))
                        .map(str::trim)
                        && is_valid_latch_var_name(ret_val)
                        && read_counts.get(ret_val).copied().unwrap_or(0) == 1
                        && write_counts.get(ret_val).copied().unwrap_or(0) == 1
                        && is_safe_dead_local(ret_val, addr_taken, var_c_types)
                        && let Some(p_pos) = prev_pos
                        && p_pos + 1 == pos
                        && !deleted[slice[p_pos]]
                    {
                        let p_sid = slice[p_pos];
                        if let StatementKind::Instruction { instruction } =
                            &hir.statements[p_sid].kind
                            && !matches!(
                                instruction.op,
                                Op::Call | Op::CallInd | Op::Atomic(_) | Op::Return
                            )
                        {
                            let prev_txt = crate::hir::printer::render_instruction(
                                &hir.expressions,
                                instruction,
                            );
                            if let Some((v, prhs)) = split_plain_assign(&prev_txt)
                                && v == ret_val
                                && prhs.len() <= 72
                                && !text_has_call_or_side_effect(prhs)
                                && !prhs.contains('?')
                                && !has_c_ident(prhs, v)
                            {
                                deleted[p_sid] = true;
                                last_write.remove(v);
                                if let StatementKind::Instruction { instruction } =
                                    &mut hir.statements[sid].kind
                                {
                                    instruction.format_override = Some(format!("return {prhs};"));
                                }
                                folded_non_assign = true;
                            }
                        }
                    }
                    if !folded_non_assign
                        && let Some(p_pos) = prev_pos
                        && slice[p_pos + 1..pos].iter().all(|&s| deleted[s])
                        && !deleted[slice[p_pos]]
                        && is_compound_assign_lhs(&rendered).is_none()
                    {
                        let p_sid = slice[p_pos];
                        let prev_txt_opt = match &hir.statements[p_sid].kind {
                            StatementKind::Instruction { instruction }
                                if !matches!(
                                    instruction.op,
                                    Op::Call | Op::CallInd | Op::Atomic(_) | Op::Return
                                ) =>
                            {
                                Some(crate::hir::printer::render_instruction(
                                    &hir.expressions,
                                    instruction,
                                ))
                            }
                            _ => None,
                        };
                        if let Some(prev_txt) = prev_txt_opt
                            && let Some((v, prhs)) = split_plain_assign(&prev_txt)
                            && is_safe_dead_local(v, addr_taken, var_c_types)
                            && {
                                let single_def_use = read_counts.get(v).copied().unwrap_or(0) == 1
                                    && write_counts.get(v).copied().unwrap_or(0) == 1;
                                let mut dead_in_tail = false;
                                for &next_sid in &slice[pos + 1..] {
                                    if deleted[next_sid] {
                                        continue;
                                    }
                                    let StatementKind::Instruction { instruction } =
                                        &hir.statements[next_sid].kind
                                    else {
                                        break;
                                    };
                                    if matches!(instruction.op, Op::Nop)
                                        && instruction.format_override.is_none()
                                    {
                                        continue;
                                    }
                                    let next_txt = crate::hir::printer::render_instruction(
                                        &hir.expressions,
                                        instruction,
                                    );
                                    if instruction.op == Op::Return {
                                        if !has_c_ident(&next_txt, v) {
                                            dead_in_tail = true;
                                        }
                                        break;
                                    }
                                    if let Some((nlhs, nrhs)) = split_plain_assign(&next_txt)
                                        && nlhs == v
                                        && !has_c_ident(nrhs, v)
                                    {
                                        dead_in_tail = true;
                                        break;
                                    }
                                    if has_c_ident(&next_txt, v) {
                                        break;
                                    }
                                }
                                single_def_use || dead_in_tail
                            }
                            && let Some(rep) = fold_adjacent_scalar_expr(
                                v,
                                prhs,
                                &rendered,
                                split_plain_assign(&rendered).map_or("", |(l, _)| l),
                                var_c_types,
                                has_call_or_atomic,
                            )
                            && rep.len() <= 120
                        {
                            deleted[p_sid] = true;
                            last_write.remove(v);
                            if let StatementKind::Instruction { instruction } =
                                &mut hir.statements[sid].kind
                            {
                                instruction.format_override = Some(rep);
                            }
                        }
                    }
                    if text_has_call_or_side_effect(&rendered) || has_call_or_atomic {
                        last_write.clear();
                    } else {
                        let mut read_ids = Vec::new();
                        scan_c_idents_with_addr(&rendered, |id, _| read_ids.push(id.to_owned()));
                        for id in &read_ids {
                            last_write.remove(id);
                        }
                    }
                    prev_pos = None;
                }
            }
        }
        let top = hir.body.clone();
        for _pass in 0..3 {
            let before_del = deleted.iter().filter(|&&d| d).count();
            process_slice(
                &top,
                hir,
                var_c_types,
                &read_counts,
                &write_counts,
                &addr_taken,
                &mut deleted,
            );
            if deleted.iter().filter(|&&d| d).count() == before_del {
                break;
            }
        }
    }

    // Pass 3: Write-only dead local assignment elimination (2 O(N) rounds).
    for _ in 0..2 {
        let (read_counts, _, addr_taken) = collect_stats(hir, &deleted);
        let mut round_deleted = false;
        for (sid, st) in hir.statements.iter().enumerate() {
            if deleted[sid] {
                continue;
            }
            if let StatementKind::Instruction { instruction } = &st.kind {
                if matches!(
                    instruction.op,
                    Op::Nop | Op::Call | Op::CallInd | Op::Atomic(_)
                ) {
                    continue;
                }
                let rendered =
                    crate::hir::printer::render_instruction(&hir.expressions, instruction);
                if let Some((lhs, rhs)) = split_plain_assign(&rendered)
                    && is_safe_dead_local(lhs, &addr_taken, var_c_types)
                    && read_counts.get(lhs).copied().unwrap_or(0) == 0
                    && !text_has_call_or_side_effect(rhs)
                {
                    deleted[sid] = true;
                    round_deleted = true;
                }
            }
        }
        if !round_deleted {
            break;
        }
    }

    let mut elided_addrs = Vec::new();
    if deleted.iter().any(|&d| d) {
        fn prune_slice(slice: &mut Vec<usize>, deleted: &[bool]) {
            slice.retain(|&id| id < deleted.len() && !deleted[id]);
        }
        prune_slice(&mut hir.body, &deleted);
        for (sid, st) in hir.statements.iter_mut().enumerate() {
            if deleted[sid] {
                if st.address != 0 {
                    elided_addrs.push(st.address);
                }
                if let StatementKind::Instruction { instruction } = &st.kind {
                    if let Some(res) = instruction.result {
                        collect_expr_subtree_addrs(&hir.expressions, res, &mut elided_addrs, 0);
                    }
                    for &op in &instruction.operands {
                        collect_expr_subtree_addrs(&hir.expressions, op, &mut elided_addrs, 0);
                    }
                }
                st.kind = StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                };
            } else if let StatementKind::Region {
                body, alternative, ..
            } = &mut st.kind
            {
                prune_slice(body, &deleted);
                if let Some(alt) = alternative {
                    prune_slice(&mut alt.body, &deleted);
                }
            }
        }
        hir.compact_expressions();
    }

    // Pass 4: Conservative write-once deref-only pointer-alias folding (e.g. ARM64 `[xN, #off]` aliases).
    let (read_counts4, write_counts4, addr_taken4) = collect_stats(hir, &deleted);
    let mut inst_read_counts: HashMap<String, usize> = HashMap::new();
    let mut candidates: Vec<(usize, String, String, Vec<String>)> = Vec::new();
    let mut deleted4 = vec![false; hir.statements.len()];
    for (sid, st) in hir.statements.iter().enumerate() {
        if deleted[sid] {
            continue;
        }
        if let StatementKind::Instruction { instruction } = &st.kind {
            if matches!(instruction.op, Op::Nop) && instruction.format_override.is_none() {
                continue;
            }
            let rendered = crate::hir::printer::render_instruction(&hir.expressions, instruction);
            scan_c_idents_with_addr(&rendered, |id, _| {
                *inst_read_counts.entry(id.to_owned()).or_insert(0) += 1;
            });
            if let Some((lhs, rhs)) = split_plain_assign(&rendered)
                && is_safe_dead_local(lhs, &addr_taken4, var_c_types)
                && write_counts4.get(lhs).copied().unwrap_or(0) == 1
                && (1..=2).contains(&read_counts4.get(lhs).copied().unwrap_or(0))
                && var_c_types.get(lhs).is_some_and(|t| t.contains('*'))
                && rhs.len() <= 56
                && !rhs.contains('?')
                && !text_has_call_or_side_effect(rhs)
                && !has_c_ident(rhs, lhs)
                && (rhs.contains('+') || rhs.contains('-'))
            {
                let mut deps = Vec::new();
                let mut deps_ok = true;
                scan_c_idents_with_addr(rhs, |id, is_addr| {
                    if is_addr
                        || write_counts4.get(id).copied().unwrap_or(0) > 0
                        || addr_taken4.contains(id)
                    {
                        deps_ok = false;
                    } else if !deps.iter().any(|d| d == id) {
                        deps.push(id.to_owned());
                    }
                });
                if deps_ok && !deps.is_empty() {
                    candidates.push((sid, lhs.to_owned(), rhs.to_owned(), deps));
                }
            }
        }
    }
    for (def_sid, var, rhs, _) in candidates {
        // Every read of `var` in instructions also counts the LHS write once in `inst_read_counts`.
        let total_reads = read_counts4.get(&var).copied().unwrap_or(0);
        let inst_total = inst_read_counts.get(&var).copied().unwrap_or(0);
        if total_reads == 0 || inst_total != total_reads + 1 {
            continue;
        }
        let mut use_sites: Vec<(usize, String)> = Vec::new();
        let mut all_deref = true;
        let single_outer_parens = {
            if rhs.starts_with('(') && rhs.ends_with(')') {
                let mut depth = 0usize;
                let mut wrapped = true;
                for (pos, ch) in rhs.char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 && pos + 1 < rhs.len() {
                                wrapped = false;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                wrapped
            } else {
                false
            }
        };
        let ptr_atom = if single_outer_parens {
            rhs.clone()
        } else {
            format!("({rhs})")
        };
        let replace_deref = |stmt_txt: &str| -> Option<String> {
            let bytes = stmt_txt.as_bytes();
            let mut out = String::with_capacity(stmt_txt.len() + 32);
            let mut i = 0usize;
            let mut in_quotes = false;
            let mut any_replaced = false;
            while i < bytes.len() {
                let b = bytes[i];
                if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
                    in_quotes = !in_quotes;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if !in_quotes && b == b'*' && stmt_txt[i + 1..].starts_with(&var) {
                    let after_idx = i + 1 + var.len();
                    let next_ok = bytes
                        .get(after_idx)
                        .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == b'_' || *c == b'['));
                    let prev = out.trim_end();
                    let unary_return = prev.strip_suffix("return").is_some_and(|before| {
                        before.is_empty()
                            || before.ends_with(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    });
                    let unary_ok = prev.is_empty()
                        || unary_return
                        || prev.ends_with(|c: char| {
                            matches!(c, '(' | '[' | '=' | ',' | '&' | '!' | '~' | ';' | '?' | ':')
                        });
                    if next_ok && unary_ok {
                        out.push('*');
                        out.push_str(&ptr_atom);
                        i = after_idx;
                        any_replaced = true;
                        continue;
                    }
                }
                if !in_quotes && (b.is_ascii_alphabetic() || b == b'_') {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let ident = &stmt_txt[start..i];
                    let prev = out.trim_end();
                    if ident == var && !prev.ends_with('.') && !prev.ends_with("->") {
                        let after = &stmt_txt[i..];
                        if !prev.ends_with('&')
                            && let Some(bracketed) = after.strip_prefix("[0]")
                        {
                            let _ = bracketed;
                            out.push('*');
                            out.push_str(&ptr_atom);
                            i += 3;
                            any_replaced = true;
                            continue;
                        }
                        if !prev.ends_with('&') && after.starts_with('[') {
                            out.push_str(&ptr_atom);
                            any_replaced = true;
                            continue;
                        }
                        return None;
                    }
                    out.push_str(ident);
                    continue;
                }
                let ch = stmt_txt[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
            any_replaced.then_some(out)
        };
        for (sid, st) in hir.statements.iter().enumerate() {
            if sid == def_sid || deleted[sid] || deleted4[sid] {
                continue;
            }
            if let StatementKind::Instruction { instruction } = &st.kind {
                let rendered =
                    crate::hir::printer::render_instruction(&hir.expressions, instruction);
                if has_c_ident(&rendered, &var) {
                    if let Some(replaced) = replace_deref(&rendered) {
                        use_sites.push((sid, replaced));
                    } else {
                        all_deref = false;
                        break;
                    }
                }
            }
        }
        if all_deref && !use_sites.is_empty() {
            deleted4[def_sid] = true;
            for (sid, new_txt) in use_sites {
                if let StatementKind::Instruction { instruction } = &mut hir.statements[sid].kind {
                    instruction.format_override = Some(new_txt);
                }
            }
        }
    }
    if deleted4.iter().any(|&d| d) {
        fn prune_slice4(slice: &mut Vec<usize>, deleted: &[bool]) {
            slice.retain(|&id| id < deleted.len() && !deleted[id]);
        }
        prune_slice4(&mut hir.body, &deleted4);
        for (sid, st) in hir.statements.iter_mut().enumerate() {
            if deleted4[sid] {
                if st.address != 0 {
                    elided_addrs.push(st.address);
                }
                st.kind = StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                };
            } else if let StatementKind::Region {
                body, alternative, ..
            } = &mut st.kind
            {
                prune_slice4(body, &deleted4);
                if let Some(alt) = alternative {
                    prune_slice4(&mut alt.body, &deleted4);
                }
            }
        }
        hir.compact_expressions();
    }
    elided_addrs
}
