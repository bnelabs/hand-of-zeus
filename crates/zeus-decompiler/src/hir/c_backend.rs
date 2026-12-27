#![forbid(unsafe_code)]
//! Unified HIR-to-C rendering backend for both interactive pseudocode and compilable C export.

use super::{HirFunction, StatementId, StatementKind, printer};
use crate::tokens::{
    DisplayOverrides, TokenizeContext, apply_display_overrides_to_line, enrich_tokens_from_hir,
};
use crate::{Line, LineKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CEmitMode {
    Interactive,
    CompilableExport,
}

enum RenderTask {
    Visit {
        id: StatementId,
        indent_shift: usize,
        is_else_if: bool,
    },
    GroupedDecl {
        address: u64,
        indent: usize,
        text: String,
    },
    Line {
        address: u64,
        indent: usize,
        text: String,
        kind: LineKind,
        statement_id: Option<usize>,
    },
}

fn is_groupable_scalar(c_type: &str) -> bool {
    let t = c_type.trim();
    !t.is_empty()
        && !t.contains('[')
        && !t.contains("(*)")
        && !t.contains("/*")
        && !t.contains('*')
        && !t.starts_with("const ")
}

fn is_groupable_single_ptr(c_type: &str) -> Option<&str> {
    let t = c_type.trim();
    if t.contains('[') || t.contains("(*)") || t.contains("/*") {
        return None;
    }
    let base = t.strip_suffix(" *")?.trim();
    if base.is_empty() || base.contains('*') {
        return None;
    }
    Some(base)
}

fn format_grouped_decl(c_type: &str, names: &[&str]) -> String {
    if names.len() == 1 {
        return printer::format_c_decl(c_type, names[0]);
    }
    if let Some(base) = is_groupable_single_ptr(c_type) {
        return format!("{base} *{};", names.join(", *"));
    }
    format!("{} {};", c_type.trim(), names.join(", "))
}

fn push_stmt_slice(
    hir: &HirFunction,
    ids: &[StatementId],
    indent_shift: usize,
    pending: &mut Vec<RenderTask>,
) {
    let mut staged: Vec<RenderTask> = Vec::with_capacity(ids.len());
    let mut i = 0usize;
    while i < ids.len() {
        let first_st = &hir.statements[ids[i]];
        if matches!(first_st.kind, StatementKind::Declaration { .. }) {
            let indent = first_st.indent.saturating_sub(indent_shift);
            let mut j = i + 1;
            while j < ids.len()
                && hir.statements[ids[j]].indent == first_st.indent
                && matches!(
                    hir.statements[ids[j]].kind,
                    StatementKind::Declaration { .. }
                )
            {
                j += 1;
            }
            let mut decls: Vec<(u64, &str, &str)> = (i..j)
                .filter_map(|k| {
                    let st = &hir.statements[ids[k]];
                    if let StatementKind::Declaration { name, c_type } = &st.kind {
                        Some((st.address, c_type.trim(), name.as_str()))
                    } else {
                        None
                    }
                })
                .collect();
            // Sort declarations by (c_type, name) so identical scalar/pointer types group tightly.
            decls.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.2.cmp(b.2)));
            let mut k = 0usize;
            while k < decls.len() {
                let (addr, c_type, first_name) = decls[k];
                if is_groupable_scalar(c_type) || is_groupable_single_ptr(c_type).is_some() {
                    let mut names = vec![first_name];
                    let mut total_len = c_type.len() + first_name.len() + 2;
                    let mut m = k + 1;
                    while m < decls.len()
                        && names.len() < 24
                        && decls[m].1 == c_type
                        && total_len + decls[m].2.len() + 3 <= 160
                    {
                        names.push(decls[m].2);
                        total_len += decls[m].2.len() + 3;
                        m += 1;
                    }
                    staged.push(RenderTask::GroupedDecl {
                        address: addr,
                        indent,
                        text: format_grouped_decl(c_type, &names),
                    });
                    k = m;
                } else {
                    staged.push(RenderTask::GroupedDecl {
                        address: addr,
                        indent,
                        text: printer::format_c_decl(c_type, first_name),
                    });
                    k += 1;
                }
            }
            i = j;
            continue;
        }
        staged.push(RenderTask::Visit {
            id: ids[i],
            indent_shift,
            is_else_if: false,
        });
        i += 1;
    }
    pending.extend(staged.into_iter().rev());
}

fn make_line(
    hir: &HirFunction,
    address: u64,
    indent: usize,
    text: String,
    kind: LineKind,
    statement_id: Option<usize>,
    provenance: Option<(&TokenizeContext, &DisplayOverrides)>,
) -> Line {
    if let Some((tok_ctx, display)) = provenance {
        let (rendered_text, mut tokens) =
            apply_display_overrides_to_line(&text, address, kind, tok_ctx, display);
        enrich_tokens_from_hir(&mut tokens, statement_id, address, hir, tok_ctx);
        Line {
            address,
            indent,
            text: rendered_text,
            kind,
            tokens,
        }
    } else {
        Line {
            address,
            indent,
            text,
            kind,
            tokens: Vec::new(),
        }
    }
}

pub(crate) fn wrap_long_c_line(text: &str, indent: usize) -> String {
    let trimmed = text.trim_start();
    if text.contains('\n')
        || indent.saturating_mul(4) + text.len() <= 190
        || trimmed.starts_with('#')
        || trimmed.starts_with("extern ")
        || trimmed.starts_with("__attribute__")
    {
        return text.to_owned();
    }
    let limit = 165usize.saturating_sub(indent.saturating_mul(4)).max(72);
    let bytes = text.as_bytes();
    let mut candidates: Vec<(usize, bool, usize, u8)> = Vec::new();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_quote = Some(b);
                i += 1;
                continue;
            }
            b'(' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }
        let rest = &text[i..];
        let is_ctrl = trimmed.starts_with("if (") || trimmed.starts_with("while (");
        if is_ctrl && depth == 1 && (rest.starts_with(" && ") || rest.starts_with(" || ")) {
            candidates.push((i, false, depth, 0));
            i += 4;
            continue;
        }
        if rest.starts_with(" && ") || rest.starts_with(" || ") {
            candidates.push((i, false, depth, 1));
            i += 4;
            continue;
        }
        if rest.starts_with(" ^ ")
            || rest.starts_with(" | ")
            || rest.starts_with(" ? ")
            || rest.starts_with(" : ")
        {
            candidates.push((i, false, depth, 1));
            i += 3;
            continue;
        }
        if rest.starts_with(", ") {
            candidates.push((i, true, depth, 2));
            i += 2;
            continue;
        }
        if rest.starts_with(" + ") {
            candidates.push((i, false, depth, 3));
            i += 3;
            continue;
        }
        i += 1;
    }
    if candidates.is_empty() {
        return split_long_string_literals(text, indent);
    }
    let mut points: Vec<(usize, bool)> = Vec::new();
    for max_prio in 0..=3u8 {
        let pts: Vec<(usize, bool)> = candidates
            .iter()
            .filter(|c| c.3 <= max_prio && c.2 <= 8)
            .map(|c| (c.0, c.1))
            .collect();
        if max_prio == 2 && pts.is_empty() {
            continue;
        }
        if !pts.is_empty() {
            let max_gap = pts
                .iter()
                .map(|&(p, _)| p)
                .chain(std::iter::once(text.len()))
                .scan(0usize, |prev, cur| {
                    let g = cur.saturating_sub(*prev);
                    *prev = cur;
                    Some(g)
                })
                .max()
                .unwrap_or(0);
            points = pts;
            if max_gap <= limit.max(200) {
                break;
            }
        }
    }
    if points.is_empty() {
        points = candidates
            .iter()
            .filter(|c| c.2 <= 10)
            .map(|c| (c.0, c.1))
            .collect();
    }
    if points.is_empty() {
        return split_long_string_literals(text, indent);
    }
    let mut out = String::with_capacity(text.len() + points.len() * 6);
    let mut start = 0usize;
    let mut line_start = 0usize;
    for (pos, after_comma) in points {
        let split_at = if after_comma { pos + 2 } else { pos };
        if split_at <= start {
            continue;
        }
        let seg_end = if after_comma { pos + 1 } else { pos };
        let mut broke = false;
        if seg_end.saturating_sub(line_start) > limit && start > line_start {
            if out.ends_with(' ') {
                out.pop();
            }
            out.push('\n');
            out.push_str("    ");
            line_start = start;
            broke = true;
        }
        let seg = if broke {
            text[start..split_at].trim_start()
        } else {
            &text[start..split_at]
        };
        out.push_str(seg);
        start = split_at;
    }
    if text.len().saturating_sub(line_start) > limit && start > line_start {
        if out.ends_with(' ') {
            out.pop();
        }
        out.push('\n');
        out.push_str("    ");
    }
    let tail = if out.ends_with("\n    ") {
        text[start..].trim_start()
    } else {
        &text[start..]
    };
    out.push_str(tail);
    let result = if out.contains('\n') {
        out
    } else {
        text.to_owned()
    };
    // Hard wrap any remaining ultra-long lines (e.g. mangled C++ callee names) at ` = ` or `(`.
    let base_ind = indent.saturating_mul(4);
    let max_seen = result
        .lines()
        .map(|l| base_ind + l.len())
        .max()
        .unwrap_or(0);
    if max_seen <= 200 {
        return split_long_string_literals(&result, indent);
    }
    let mut final_lines: Vec<String> = Vec::new();
    for line in result.lines() {
        if base_ind + line.len() <= 200 {
            final_lines.push(line.to_owned());
            continue;
        }
        let mut cur_line = line.to_owned();
        if let Some(eq_pos) = cur_line.find(" = ")
            && eq_pos + 3 < cur_line.len()
        {
            let lhs = cur_line[..eq_pos + 2].to_owned();
            let rhs = cur_line[eq_pos + 3..].trim_start().to_owned();
            final_lines.push(lhs);
            cur_line = format!("    {rhs}");
        }
        if base_ind + cur_line.len() > 200
            && let Some(paren_pos) = cur_line.find('(')
            && paren_pos > 40
            && !cur_line[..paren_pos].trim_end().is_empty()
        {
            let head = cur_line[..paren_pos].trim_end().to_owned();
            let rest = cur_line[paren_pos..].to_owned();
            final_lines.push(head);
            final_lines.push(format!("    {rest}"));
        } else {
            final_lines.push(cur_line);
        }
    }
    split_long_string_literals(&final_lines.join("\n"), indent)
}

/// Split long quoted C string literals into adjacent ISO C11 string literals (zero truncation).
fn split_long_string_literals(text: &str, indent: usize) -> String {
    let base_ind = indent.saturating_mul(4);
    if !text.contains('"') || text.lines().all(|l| base_ind + l.len() <= 205) {
        return text.to_owned();
    }
    let chunk_max = 180usize.saturating_sub(base_ind + 8).clamp(48, 120);
    let mut wrapped_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        if base_ind + line.len() <= 205 || !line.contains('"') {
            wrapped_lines.push(line.to_owned());
            continue;
        }
        let b = line.as_bytes();
        let mut best: Option<(usize, usize)> = None;
        let mut pos = 0usize;
        while pos < b.len() {
            if b[pos] == b'"' {
                let start = pos;
                pos += 1;
                while pos < b.len() {
                    if b[pos] == b'\\' && pos + 1 < b.len() {
                        pos += 2;
                        continue;
                    }
                    if b[pos] == b'"' {
                        let end = pos + 1;
                        if end - start >= 72 && best.is_none_or(|(s, e)| end - start > e - s) {
                            best = Some((start, end));
                        }
                        pos = end;
                        break;
                    }
                    pos += 1;
                }
            } else {
                pos += 1;
            }
        }
        let Some((q_start, q_end)) = best else {
            wrapped_lines.push(line.to_owned());
            continue;
        };
        let prefix = &line[..q_start];
        let inner = &line[q_start + 1..q_end - 1];
        let suffix = &line[q_end..];
        let ib = inner.as_bytes();
        let mut chunks: Vec<&str> = Vec::new();
        let mut cstart = 0usize;
        let mut j = 0usize;
        while j < ib.len() {
            let step = if ib[j] == b'\\' && j + 1 < ib.len() {
                if ib[j + 1] == b'x' {
                    let mut k = j + 2;
                    while k < ib.len() && ib[k].is_ascii_hexdigit() {
                        k += 1;
                    }
                    k - j
                } else {
                    2
                }
            } else {
                1
            };
            if j > cstart && j + step - cstart > chunk_max {
                chunks.push(&inner[cstart..j]);
                cstart = j;
            }
            j += step;
        }
        if cstart < ib.len() {
            chunks.push(&inner[cstart..]);
        }
        if chunks.len() <= 1 {
            wrapped_lines.push(line.to_owned());
            continue;
        }
        for (idx, ch) in chunks.iter().enumerate() {
            if idx == 0 {
                wrapped_lines.push(format!("{prefix}\"{ch}\""));
            } else if idx + 1 == chunks.len() {
                wrapped_lines.push(format!("    \"{ch}\"{suffix}"));
            } else {
                wrapped_lines.push(format!("    \"{ch}\""));
            }
        }
    }
    wrapped_lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
fn push_rendered_lines(
    lines: &mut Vec<Line>,
    hir: &HirFunction,
    address: u64,
    indent: usize,
    text: String,
    kind: LineKind,
    statement_id: Option<usize>,
    provenance: Option<(&TokenizeContext, &DisplayOverrides)>,
) {
    let wrapped = wrap_long_c_line(&text, indent);
    if !wrapped.contains('\n') {
        lines.push(make_line(
            hir,
            address,
            indent,
            wrapped,
            kind,
            statement_id,
            provenance,
        ));
        return;
    }
    for (sub_idx, sub) in wrapped.split('\n').enumerate() {
        let sub_indent = if sub_idx > 0 && indent.saturating_mul(4) + sub.len() > 205 {
            1
        } else {
            indent
        };
        lines.push(make_line(
            hir,
            address,
            sub_indent,
            sub.to_owned(),
            kind,
            statement_id,
            provenance,
        ));
    }
}

fn is_else_if_region(hir: &HirFunction, id: StatementId) -> bool {
    matches!(
        &hir.statements[id].kind,
        StatementKind::Region {
            header: super::Region::If { .. },
            post_test: None,
            ..
        }
    )
}

fn single_line_if_stmt(
    hir: &HirFunction,
    header: &super::Region,
    body: &[StatementId],
    eff_indent: usize,
) -> Option<String> {
    let super::Region::If { test } = header else {
        return None;
    };
    if body.len() != 1 {
        return None;
    }
    let inner = &hir.statements[body[0]];
    let max_len = match &inner.kind {
        StatementKind::Jump { jump } if !matches!(jump, super::Jump::Address(_)) => 136usize,
        StatementKind::Instruction { instruction }
            if instruction.line_kind != LineKind::Review
                && !(matches!(instruction.op, zeus_ir::Op::Nop)
                    && instruction.format_override.is_none()) =>
        {
            136usize
        }
        _ => return None,
    };
    let cond = printer::render_predicate(&hir.expressions, test);
    let stmt = printer::render_statement_line(&hir.expressions, &inner.kind);
    let stmt_trimmed = stmt.trim();
    if stmt_trimmed.contains('\n') || !stmt_trimmed.ends_with(';') {
        return None;
    }
    if stmt_trimmed[..stmt_trimmed.len() - 1].contains(';') {
        return None;
    }
    let combined = format!("if ({cond}) {stmt_trimmed}");
    let total_len = eff_indent.saturating_mul(4) + combined.len();
    (combined.len() <= max_len && total_len <= 190).then_some(combined)
}

fn single_line_else_stmt(
    hir: &HirFunction,
    body: &[StatementId],
    eff_indent: usize,
) -> Option<String> {
    if body.len() != 1 {
        return None;
    }
    let inner = &hir.statements[body[0]];
    match &inner.kind {
        StatementKind::Jump { jump } if !matches!(jump, super::Jump::Address(_)) => {}
        StatementKind::Instruction { instruction }
            if instruction.line_kind != LineKind::Review
                && !(matches!(instruction.op, zeus_ir::Op::Nop)
                    && instruction.format_override.is_none()) => {}
        _ => return None,
    }
    let stmt = printer::render_statement_line(&hir.expressions, &inner.kind);
    let stmt_trimmed = stmt.trim();
    if stmt_trimmed.contains('\n') || !stmt_trimmed.ends_with(';') || stmt_trimmed.len() > 120 {
        return None;
    }
    if stmt_trimmed[..stmt_trimmed.len() - 1].contains(';') {
        return None;
    }
    (eff_indent.saturating_mul(4) + 7 + stmt_trimmed.len() <= 190)
        .then_some(stmt_trimmed.to_owned())
}

pub fn render_hir(
    hir: &HirFunction,
    _mode: CEmitMode,
    provenance: Option<(&TokenizeContext, &DisplayOverrides)>,
) -> Vec<Line> {
    let mut pending: Vec<RenderTask> = Vec::with_capacity(hir.body.len());
    push_stmt_slice(hir, &hir.body, 0, &mut pending);
    let mut lines = Vec::new();
    while let Some(task) = pending.pop() {
        let (id, indent_shift, is_else_if) = match task {
            RenderTask::GroupedDecl {
                address,
                indent,
                text,
            } => {
                push_rendered_lines(
                    &mut lines,
                    hir,
                    address,
                    indent,
                    text,
                    LineKind::Statement,
                    None,
                    provenance,
                );
                continue;
            }
            RenderTask::Line {
                address,
                indent,
                text,
                kind,
                statement_id,
            } => {
                push_rendered_lines(
                    &mut lines,
                    hir,
                    address,
                    indent,
                    text,
                    kind,
                    statement_id,
                    provenance,
                );
                continue;
            }
            RenderTask::Visit {
                id,
                indent_shift,
                is_else_if,
            } => (id, indent_shift, is_else_if),
        };
        let statement = &hir.statements[id];
        let eff_indent = statement.indent.saturating_sub(indent_shift);
        let kind = match &statement.kind {
            StatementKind::Declaration { .. } => LineKind::Statement,
            StatementKind::Instruction { instruction } => instruction.line_kind,
            StatementKind::Label { .. } => LineKind::Block,
            StatementKind::Jump { .. }
            | StatementKind::ConditionalJump { .. }
            | StatementKind::WindowsSehTransfer { .. }
            | StatementKind::WindowsCppFunclet { .. }
            | StatementKind::WindowsCppCleanup { .. } => LineKind::Control,
            StatementKind::Region {
                header,
                body,
                alternative,
                end_address,
                post_test,
                ..
            } => {
                if matches!(header, super::Region::Case { .. }) {
                    if body.is_empty() {
                        pending.push(RenderTask::Line {
                            address: *end_address,
                            indent: eff_indent + 1,
                            text: ";".into(),
                            kind: LineKind::Control,
                            statement_id: Some(id),
                        });
                    } else if let Some(one_stmt) = single_line_else_stmt(hir, body, eff_indent)
                        && let hdr =
                            printer::render_statement_line(&hir.expressions, &statement.kind)
                        && !hdr.contains('\n')
                        && hdr.len() + 1 + one_stmt.len() <= 136
                        && eff_indent.saturating_mul(4) + hdr.len() + 1 + one_stmt.len() <= 190
                    {
                        let mut line = make_line(
                            hir,
                            statement.address,
                            eff_indent,
                            format!("{hdr} {one_stmt}"),
                            LineKind::Control,
                            Some(id),
                            provenance,
                        );
                        if let Some(last) = line.tokens.last_mut() {
                            last.statement_id = Some(body[0]);
                        }
                        lines.push(line);
                        continue;
                    } else if body.len() == 2
                        && let Some(s0) = single_line_else_stmt(hir, &body[0..1], eff_indent)
                        && let StatementKind::Jump {
                            jump: super::Jump::Break | super::Jump::Continue,
                        } = &hir.statements[body[1]].kind
                    {
                        let s1 = if matches!(
                            hir.statements[body[1]].kind,
                            StatementKind::Jump {
                                jump: super::Jump::Break
                            }
                        ) {
                            "break;"
                        } else {
                            "continue;"
                        };
                        let hdr = printer::render_statement_line(&hir.expressions, &statement.kind);
                        if !hdr.contains('\n')
                            && hdr.len() + 2 + s0.len() + s1.len() <= 136
                            && eff_indent.saturating_mul(4) + hdr.len() + 2 + s0.len() + s1.len()
                                <= 190
                        {
                            let mut line = make_line(
                                hir,
                                statement.address,
                                eff_indent,
                                format!("{hdr} {s0} {s1}"),
                                LineKind::Control,
                                Some(id),
                                provenance,
                            );
                            if let Some(last) = line.tokens.last_mut() {
                                last.statement_id = Some(body[0]);
                            }
                            lines.push(line);
                            continue;
                        }
                        push_stmt_slice(hir, body, indent_shift, &mut pending);
                    } else {
                        push_stmt_slice(hir, body, indent_shift, &mut pending);
                    }
                    LineKind::Control
                } else if matches!(header, super::Region::While { .. })
                    && alternative.is_none()
                    && post_test.is_none()
                    && let Some(one_stmt) = single_line_else_stmt(hir, body, eff_indent)
                    && let hdr = printer::render_statement_line(&hir.expressions, &statement.kind)
                    && let Some(while_hdr) = hdr.strip_suffix('{').map(str::trim_end)
                    && !while_hdr.contains('\n')
                    && while_hdr.len() + 1 + one_stmt.len() <= 120
                    && eff_indent.saturating_mul(4) + while_hdr.len() + 1 + one_stmt.len() <= 190
                {
                    let mut line = make_line(
                        hir,
                        statement.address,
                        eff_indent,
                        format!("{while_hdr} {one_stmt}"),
                        LineKind::Control,
                        Some(id),
                        provenance,
                    );
                    if let Some(last) = line.tokens.last_mut() {
                        last.statement_id = Some(body[0]);
                    }
                    lines.push(line);
                    continue;
                } else if alternative.is_none()
                    && post_test.is_none()
                    && let Some(one_line) = single_line_if_stmt(hir, header, body, eff_indent)
                    && (!is_else_if || eff_indent.saturating_mul(4) + 7 + one_line.len() <= 190)
                {
                    let text = if is_else_if {
                        format!("}} else {one_line}")
                    } else {
                        one_line
                    };
                    let mut line = make_line(
                        hir,
                        statement.address,
                        eff_indent,
                        text,
                        LineKind::Control,
                        Some(id),
                        provenance,
                    );
                    if let Some(last) = line.tokens.last_mut() {
                        last.statement_id = Some(body[0]);
                    }
                    lines.push(line);
                    continue;
                } else if !is_else_if
                    && post_test.is_none()
                    && let Some(alt) = alternative
                    && !(alt.body.len() == 1 && is_else_if_region(hir, alt.body[0]))
                    && let Some(one_then) = single_line_if_stmt(hir, header, body, eff_indent)
                {
                    if let Some(one_else) = single_line_else_stmt(hir, &alt.body, eff_indent)
                        && one_then.len() + 6 + one_else.len() <= 136
                        && eff_indent.saturating_mul(4) + one_then.len() + 6 + one_else.len() <= 190
                    {
                        let mut line = make_line(
                            hir,
                            statement.address,
                            eff_indent,
                            format!("{one_then} else {one_else}"),
                            LineKind::Control,
                            Some(id),
                            provenance,
                        );
                        if let Some(last) = line.tokens.last_mut() {
                            last.statement_id = Some(alt.body[0]);
                        }
                        lines.push(line);
                        continue;
                    } else if one_then.len() + 7 <= 136 {
                        pending.push(RenderTask::Line {
                            address: *end_address,
                            indent: eff_indent,
                            text: "}".into(),
                            kind: LineKind::Control,
                            statement_id: Some(id),
                        });
                        push_stmt_slice(hir, &alt.body, indent_shift, &mut pending);
                        let mut line = make_line(
                            hir,
                            statement.address,
                            eff_indent,
                            format!("{one_then} else {{"),
                            LineKind::Control,
                            Some(id),
                            provenance,
                        );
                        if let Some(last) = line.tokens.last_mut() {
                            last.statement_id = Some(body[0]);
                        }
                        lines.push(line);
                        continue;
                    }
                    pending.push(RenderTask::Line {
                        address: *end_address,
                        indent: eff_indent,
                        text: "}".into(),
                        kind: LineKind::Control,
                        statement_id: Some(id),
                    });
                    push_stmt_slice(hir, &alt.body, indent_shift, &mut pending);
                    pending.push(RenderTask::Line {
                        address: alt.address,
                        indent: eff_indent,
                        text: "} else {".into(),
                        kind: LineKind::Control,
                        statement_id: Some(id),
                    });
                    push_stmt_slice(hir, body, indent_shift, &mut pending);
                    LineKind::Control
                } else {
                    let alt_else_if = if post_test.is_none()
                        && matches!(header, super::Region::If { .. })
                        && let Some(alt) = alternative
                        && alt.body.len() == 1
                        && is_else_if_region(hir, alt.body[0])
                    {
                        Some(alt.body[0])
                    } else {
                        None
                    };
                    if let Some(alt_id) = alt_else_if {
                        pending.push(RenderTask::Visit {
                            id: alt_id,
                            indent_shift: indent_shift + 1,
                            is_else_if: true,
                        });
                    } else if post_test.is_none()
                        && let Some(alt) = alternative
                        && let Some(one_else) = single_line_else_stmt(hir, &alt.body, eff_indent)
                    {
                        pending.push(RenderTask::Line {
                            address: hir.statements[alt.body[0]].address,
                            indent: eff_indent,
                            text: format!("}} else {one_else}"),
                            kind: LineKind::Control,
                            statement_id: Some(alt.body[0]),
                        });
                    } else {
                        let end = post_test.as_ref().map_or_else(
                            || "}".into(),
                            |test| {
                                format!(
                                    "}} while ({});",
                                    printer::render_predicate(&hir.expressions, test)
                                )
                            },
                        );
                        pending.push(RenderTask::Line {
                            address: *end_address,
                            indent: eff_indent,
                            text: end,
                            kind: LineKind::Control,
                            statement_id: Some(id),
                        });
                        if let Some(alternative) = alternative {
                            push_stmt_slice(hir, &alternative.body, indent_shift, &mut pending);
                            pending.push(RenderTask::Line {
                                address: alternative.address,
                                indent: eff_indent,
                                text: "} else {".into(),
                                kind: LineKind::Control,
                                statement_id: Some(id),
                            });
                        }
                    }
                    push_stmt_slice(hir, body, indent_shift, &mut pending);
                    LineKind::Control
                }
            }
        };
        let raw_text = printer::render_statement_line(&hir.expressions, &statement.kind);
        let text = if is_else_if {
            format!("}} else {raw_text}")
        } else {
            raw_text
        };
        push_rendered_lines(
            &mut lines,
            hir,
            statement.address,
            eff_indent,
            text,
            kind,
            Some(id),
            provenance,
        );
    }
    // ISO C11 forbids a label at the end of a compound statement (`block_N: }` or EOF).
    for i in 0..lines.len() {
        if lines[i].kind == LineKind::Block && !lines[i].text.trim_end().ends_with(';') {
            let needs_semi = match lines.get(i + 1) {
                None => true,
                Some(next) => next.text.trim_start().starts_with('}'),
            };
            if needs_semi {
                lines[i].text.push_str(" ;");
            }
        }
    }
    lines
}

pub fn render_hir_plain(hir: &HirFunction, mode: CEmitMode) -> Vec<Line> {
    render_hir(hir, mode, None)
}

pub fn render_hir_with_tokens(
    hir: &HirFunction,
    mode: CEmitMode,
    tok_ctx: &TokenizeContext,
    display: &DisplayOverrides,
) -> Vec<Line> {
    render_hir(hir, mode, Some((tok_ctx, display)))
}
