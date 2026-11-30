#![forbid(unsafe_code)]
//! Interactive span-tagged pseudocode token rendering, occurrence highlighting, and hit-testing.

use crate::theme::{code_font, palette};
use eframe::egui::{
    Color32, CornerRadius, Painter, Pos2, Rect, Stroke, StrokeKind, TextFormat,
    text::{CCursor, LayoutJob},
};
use serde::{Deserialize, Serialize};
use zeus_decompiler::{
    Line, LineKind, Pseudocode, Token, TokenKind, TokenizeContext, tokenize_line,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTokenSelection {
    pub kind: Option<TokenKind>,
    pub text: String,
    pub line_index: usize,
    pub token_index: usize,
    pub address: Option<u64>,
    pub symbol_id: Option<String>,
    pub var_id: Option<String>,
    pub type_name: Option<String>,
    pub function_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr_id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub const_value: Option<u64>,
}

impl ActiveTokenSelection {
    pub fn from_token(
        token: &Token,
        line_index: usize,
        token_index: usize,
        function_addr: Option<u64>,
    ) -> Self {
        Self {
            kind: Some(token.kind),
            text: token.text.clone(),
            line_index,
            token_index,
            address: token.address,
            symbol_id: token.symbol_id.clone(),
            var_id: token.var_id.clone(),
            type_name: token.type_name.clone(),
            function_addr,
            expr_id: token.expr_id,
            statement_id: token.statement_id,
            inferred_type: token
                .inferred_type
                .clone()
                .or_else(|| token.type_name.clone()),
            location: token.location.clone(),
            const_value: token.const_value,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TokenPaintOutcome {
    pub clicked_primary: Option<(usize, Token)>,
    pub clicked_secondary: Option<(usize, Token, Pos2)>,
    pub hovered: Option<(usize, Token, Rect)>,
}

pub fn format_token_hover_tooltip(tok: &Token) -> String {
    let mut lines = Vec::new();
    let kind_label = match tok.kind {
        TokenKind::Keyword => "Keyword",
        TokenKind::Type => "Type",
        TokenKind::Var => "Variable",
        TokenKind::Func => "Function",
        TokenKind::Field => "Struct Field",
        TokenKind::Const => "Constant",
        TokenKind::Addr => "Address",
        TokenKind::Punct => "Punctuation",
        TokenKind::Comment => "Comment",
    };
    lines.push(format!("{kind_label}: {}", tok.text));
    if let Some(ty) = tok.inferred_type.as_deref().or(tok.type_name.as_deref()) {
        lines.push(format!("Type: {ty}"));
    }
    if let Some(loc) = &tok.location {
        lines.push(format!("Location: {loc}"));
    }
    if let Some(val) = tok.const_value {
        let signed = val as i64;
        let ascii = u8::try_from(val)
            .ok()
            .filter(|&b| b.is_ascii_graphic() || b == b' ')
            .map(|b| format!(" '{}'", b as char))
            .unwrap_or_default();
        lines.push(format!(
            "Value: 0x{val:X} | dec {val} | signed {signed}{ascii}"
        ));
    }
    if let Some(addr) = tok.address {
        lines.push(format!("Address: 0x{addr:X}"));
    }
    if let Some(eid) = tok.expr_id {
        lines.push(format!("HIR expr#{eid}"));
    }
    lines.join("\n")
}

#[derive(Clone, Debug)]
pub struct RenderedTokenRect {
    pub rect: Rect,
    pub token: Token,
}

pub fn token_color(kind: TokenKind) -> Color32 {
    let pal = palette();
    match kind {
        TokenKind::Keyword => pal.blue,
        TokenKind::Type => pal.teal,
        TokenKind::Var => pal.fg,
        TokenKind::Func => pal.accent,
        TokenKind::Field => pal.teal,
        TokenKind::Const => pal.warm,
        TokenKind::Addr => pal.accent,
        TokenKind::Punct => pal.soft,
        TokenKind::Comment => pal.muted,
    }
}

pub fn token_matches_selection(tok: &Token, sel: &ActiveTokenSelection) -> bool {
    if matches!(
        tok.kind,
        TokenKind::Punct | TokenKind::Comment | TokenKind::Keyword
    ) || tok.text.trim().is_empty()
    {
        return false;
    }
    if let (Some(a), Some(b)) = (&tok.var_id, &sel.var_id) {
        return a == b;
    }
    if let (Some(a), Some(b)) = (&tok.symbol_id, &sel.symbol_id) {
        return a == b;
    }
    if matches!(tok.kind, TokenKind::Type | TokenKind::Field)
        && let (Some(a), Some(b)) = (&tok.type_name, &sel.type_name)
    {
        return a == b;
    }
    if tok.kind == TokenKind::Addr
        && sel.kind == Some(TokenKind::Addr)
        && let (Some(a), Some(b)) = (tok.address, sel.address)
    {
        return a == b;
    }
    !sel.text.is_empty() && tok.text == sel.text && Some(tok.kind) == sel.kind
}

pub fn count_highlighted_occurrences(code: &Pseudocode, sel: &ActiveTokenSelection) -> usize {
    let default_ctx = TokenizeContext::with_builtins();
    let mut count = 0usize;
    for line in &code.lines {
        if line.tokens.is_empty() {
            let fallback = tokenize_line(&line.text, line.address, line.kind, &default_ctx);
            count += fallback
                .iter()
                .filter(|t| token_matches_selection(t, sel))
                .count();
        } else {
            count += line
                .tokens
                .iter()
                .filter(|t| token_matches_selection(t, sel))
                .count();
        }
    }
    count
}

#[allow(clippy::too_many_arguments)]
pub fn paint_tokenized_line(
    painter: &Painter,
    position: Pos2,
    line: &Line,
    note: Option<&str>,
    active_selection: Option<&ActiveTokenSelection>,
    token_rects_out: &mut Vec<RenderedTokenRect>,
    click_pos: Option<Pos2>,
    secondary_click_pos: Option<Pos2>,
    hover_pos: Option<Pos2>,
) -> TokenPaintOutcome {
    let font = code_font(13.0);
    let owned_tokens;
    let tokens: &[Token] = if line.tokens.is_empty() {
        owned_tokens = tokenize_line(
            &line.text,
            line.address,
            line.kind,
            &TokenizeContext::with_builtins(),
        );
        &owned_tokens
    } else {
        &line.tokens
    };

    let mut job = LayoutJob::default();
    let mut char_spans: Vec<(usize, usize)> = Vec::with_capacity(tokens.len());
    let mut char_cursor = 0usize;

    for tok in tokens {
        let color = if line.kind == LineKind::Review && tok.kind == TokenKind::Comment {
            palette().warm
        } else if line.kind == LineKind::Block && tok.kind != TokenKind::Punct {
            palette().muted
        } else {
            token_color(tok.kind)
        };
        job.append(&tok.text, 0.0, TextFormat::simple(font.clone(), color));
        let char_len = tok.text.chars().count();
        char_spans.push((char_cursor, char_cursor + char_len));
        char_cursor += char_len;
    }

    if let Some(note_text) = note.map(str::trim).filter(|s| !s.is_empty())
        && line.kind != LineKind::Block
    {
        job.append(
            &format!("  // {note_text}"),
            0.0,
            TextFormat::simple(font, palette().muted),
        );
    }

    let galley = painter.layout_job(job);
    let offset = position.to_vec2();
    let mut outcome = TokenPaintOutcome::default();

    for (tok_idx, (tok, &(c_start, c_end))) in tokens.iter().zip(char_spans.iter()).enumerate() {
        if tok.text.trim().is_empty() || tok.kind == TokenKind::Punct {
            continue;
        }
        let r_start = galley.pos_from_cursor(CCursor::new(c_start));
        let r_end = galley.pos_from_cursor(CCursor::new(c_end));
        let token_rect = Rect::from_min_max(
            Pos2::new(r_start.min.x + offset.x - 1.0, r_start.min.y + offset.y),
            Pos2::new(r_end.max.x + offset.x + 1.0, r_end.max.y + offset.y),
        );

        let is_hovered = hover_pos.is_some_and(|hp| token_rect.contains(hp));
        if active_selection.is_some_and(|sel| token_matches_selection(tok, sel)) {
            painter.rect_filled(token_rect, CornerRadius::same(3), palette().selected);
            painter.rect_stroke(
                token_rect,
                CornerRadius::same(3),
                Stroke::new(1.0_f32, palette().accent),
                StrokeKind::Inside,
            );
        } else if is_hovered {
            painter.rect_filled(token_rect, CornerRadius::same(3), palette().hover);
        }

        token_rects_out.push(RenderedTokenRect {
            rect: token_rect,
            token: tok.clone(),
        });

        if outcome.clicked_primary.is_none()
            && let Some(pos) = click_pos
            && token_rect.contains(pos)
        {
            outcome.clicked_primary = Some((tok_idx, tok.clone()));
        }
        if outcome.clicked_secondary.is_none()
            && let Some(pos) = secondary_click_pos
            && token_rect.contains(pos)
        {
            outcome.clicked_secondary = Some((tok_idx, tok.clone(), pos));
        }
        if outcome.hovered.is_none() && is_hovered {
            outcome.hovered = Some((tok_idx, tok.clone(), token_rect));
        }
    }

    painter.galley(position, galley, palette().fg);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_selection_matches_var_id_and_counts_occurrences() {
        let ctx = TokenizeContext::with_builtins();
        let l1 = Line {
            address: 0x1000,
            indent: 1,
            text: "uint64_t acc = x + 1;".into(),
            kind: LineKind::Statement,
            tokens: tokenize_line("uint64_t acc = x + 1;", 0x1000, LineKind::Statement, &ctx),
        };
        let l2 = Line {
            address: 0x1004,
            indent: 1,
            text: "return acc + 2;".into(),
            kind: LineKind::Control,
            tokens: tokenize_line("return acc + 2;", 0x1004, LineKind::Control, &ctx),
        };
        let code = Pseudocode {
            lines: vec![l1, l2],
            instructions: 2,
            blocks: 1,
            review: 0,
            signature: None,
        };
        let acc_tok = code.lines[0]
            .tokens
            .iter()
            .find(|t| t.text == "acc")
            .unwrap()
            .clone();
        let sel = ActiveTokenSelection::from_token(&acc_tok, 0, 2, Some(0x1000));
        assert_eq!(count_highlighted_occurrences(&code, &sel), 2);
    }
}
