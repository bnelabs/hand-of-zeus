#![forbid(unsafe_code)]
//! Span-tagged AST token representation and deterministic tokenizer for decompiled pseudocode.

use crate::LineKind;
use crate::hir::{ExpressionKind, HirFunction, Region, StatementKind};
use crate::ssa_decompile::LocalVarInfo;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeus_analysis::analysis::{Analysis, SymbolLookup};
use zeus_ir::{Op, Space};
use zeus_types::{TypeFact, TypeKind, TypeLibrary, TypeTokenIndex};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Keyword,
    Type,
    Var,
    Func,
    Field,
    Const,
    Addr,
    Punct,
    Comment,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub byte_range: (usize, usize),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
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

impl Token {
    fn plain(kind: TokenKind, text: String, byte_range: (usize, usize), address: u64) -> Self {
        Self {
            kind,
            text,
            byte_range,
            address: Some(address),
            symbol_id: None,
            var_id: None,
            type_name: None,
            expr_id: None,
            statement_id: None,
            inferred_type: None,
            location: None,
            const_value: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConstFormat {
    #[default]
    Auto,
    Hex,
    Decimal,
    Char,
    Enum {
        type_name: String,
        member: String,
    },
    StructOffset {
        type_name: String,
        field: String,
    },
}

mod tuple_key_map {
    use super::{BTreeMap, ConstFormat, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(
        map: &BTreeMap<(u64, u64), ConstFormat>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<(u64, u64, &ConstFormat)> =
            map.iter().map(|(&(a, b), fmt)| (a, b, fmt)).collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<(u64, u64), ConstFormat>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries: Vec<(u64, u64, ConstFormat)> = Vec::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (a, b, fmt) in entries {
            out.insert((a, b), fmt);
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayOverrides {
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "tuple_key_map"
    )]
    pub const_formats: BTreeMap<(u64, u64), ConstFormat>,
    #[serde(default)]
    pub hide_casts: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TokenizeContext {
    pub var_ids: BTreeMap<String, (String, Option<String>)>,
    pub symbols: BTreeMap<String, u64>,
    pub addr_to_symbol: BTreeMap<u64, String>,
    pub type_names: BTreeSet<String>,
    pub field_names: BTreeMap<String, String>,
    pub var_locations: BTreeMap<String, String>,
    pub expr_by_var: BTreeMap<String, (usize, String)>,
    pub const_exprs: BTreeMap<(u64, u64), usize>,
    pub shared_symbols: Option<Arc<SymbolLookup>>,
    pub shared_types: Option<Arc<TypeTokenIndex>>,
}

const C_KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "default",
    "break",
    "continue",
    "return",
    "goto",
    "struct",
    "union",
    "enum",
    "typedef",
    "const",
    "volatile",
    "static",
    "extern",
    "sizeof",
    "try",
    "catch",
    "cleanup",
    "__try",
    "__except",
    "__finally",
    "function",
];

const C_PRIMITIVE_TYPES: &[&str] = &[
    "void",
    "bool",
    "_Bool",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "unsigned",
    "size_t",
    "ssize_t",
    "intptr_t",
    "uintptr_t",
    "ptrdiff_t",
    "int8_t",
    "uint8_t",
    "int16_t",
    "uint16_t",
    "int32_t",
    "uint32_t",
    "int64_t",
    "uint64_t",
    "int128_t",
    "uint128_t",
];

impl TokenizeContext {
    pub fn with_builtins() -> Self {
        let mut ctx = Self::default();
        for ty in C_PRIMITIVE_TYPES {
            ctx.type_names.insert((*ty).to_owned());
        }
        ctx
    }

    pub fn from_analysis(analysis: &Analysis) -> Self {
        let mut ctx = Self::with_builtins();
        ctx.shared_symbols = Some(analysis.symbol_lookup());
        ctx
    }

    fn lookup_symbol_addr(&self, name: &str) -> Option<u64> {
        self.symbols
            .get(name)
            .copied()
            .or_else(|| {
                self.shared_symbols
                    .as_ref()
                    .and_then(|s| s.by_name.get(name).copied())
            })
            .or_else(|| {
                self.shared_types
                    .as_ref()
                    .and_then(|t| t.function_names.contains(name).then_some(0))
            })
    }

    fn lookup_addr_symbol(&self, addr: u64) -> Option<&str> {
        self.addr_to_symbol
            .get(&addr)
            .map(String::as_str)
            .or_else(|| {
                self.shared_symbols
                    .as_ref()
                    .and_then(|s| s.by_addr.get(&addr).map(String::as_str))
            })
    }

    fn has_type_name(&self, name: &str) -> bool {
        self.type_names.contains(name)
            || self
                .shared_types
                .as_ref()
                .is_some_and(|t| t.type_names.contains(name))
    }

    fn lookup_field_owner(&self, field: &str) -> Option<&str> {
        self.field_names.get(field).map(String::as_str).or_else(|| {
            self.shared_types
                .as_ref()
                .and_then(|t| t.field_names.get(field).map(String::as_str))
        })
    }

    pub fn for_ssa(
        analysis: Option<&Analysis>,
        library: Option<&TypeLibrary>,
        hir: &HirFunction,
        locals: &[LocalVarInfo],
    ) -> Self {
        let mut ctx = analysis
            .map(Self::from_analysis)
            .unwrap_or_else(Self::with_builtins);

        ctx.symbols.insert(hir.name.clone(), hir.address);
        ctx.addr_to_symbol
            .entry(hir.address)
            .or_insert_with(|| hir.name.clone());

        for (idx, param) in hir.parameters.iter().enumerate() {
            let ptype = format_type_fact(&param.ty);
            ctx.var_ids
                .entry(param.name.clone())
                .or_insert_with(|| (param.name.clone(), ptype.clone()));
            let loc = match (&param.register, param.stack_offset) {
                (Some(reg), _) => format!("arg{idx} ({reg})"),
                (None, Some(off)) if off >= 0 => format!("arg{idx} ([sp+0x{off:x}])"),
                (None, Some(off)) => format!("arg{idx} ([sp-0x{:x}])", off.unsigned_abs()),
                (None, None) => format!("arg{idx}"),
            };
            ctx.var_locations.entry(param.name.clone()).or_insert(loc);
        }
        for info in locals {
            ctx.var_ids.insert(
                info.display_name.clone(),
                (info.key.clone(), Some(info.c_type.clone())),
            );
            if !ctx.var_locations.contains_key(&info.display_name) {
                let loc = if info.key.starts_with("arg") {
                    info.key.clone()
                } else if let Some(hex) = info.key.strip_prefix("local_") {
                    format!("stack [sp-0x{hex}]")
                } else if let Some(hex) = info.key.strip_prefix("arg_stack_") {
                    format!("stack [sp+0x{hex}]")
                } else {
                    format!("slot {}", info.key)
                };
                ctx.var_locations.insert(info.display_name.clone(), loc);
            }
        }
        for (expr_id, expr) in hir.expressions.iter().enumerate() {
            match &expr.kind {
                ExpressionKind::Variable {
                    name,
                    space,
                    offset,
                    ..
                } => {
                    let ty_str = format_type_fact(&expr.ty);
                    ctx.var_ids
                        .entry(name.clone())
                        .or_insert_with(|| (name.clone(), ty_str.clone()));
                    if let Some(ty) = ty_str {
                        ctx.expr_by_var.entry(name.clone()).or_insert((expr_id, ty));
                    } else {
                        ctx.expr_by_var
                            .entry(name.clone())
                            .or_insert_with(|| (expr_id, "unknown".into()));
                    }
                    ctx.var_locations
                        .entry(name.clone())
                        .or_insert_with(|| format_var_location(name, *space, *offset));
                }
                ExpressionKind::Constant { value } => {
                    ctx.const_exprs
                        .entry((expr.address, *value))
                        .or_insert(expr_id);
                }
                _ => {}
            }
        }
        for agg in &hir.aggregate_layouts {
            let owner = agg
                .container_hint
                .clone()
                .unwrap_or_else(|| format!("{}_t", agg.parameter));
            if let Some(hint) = &agg.container_hint {
                ctx.type_names.insert(hint.clone());
            } else if agg.uniform_element.is_none()
                && (agg.array_struct.is_some()
                    || !agg.union_groups.is_empty()
                    || (agg.fields.len() >= 2
                        && agg.fields.windows(2).any(|w| w[0].bytes != w[1].bytes)))
            {
                ctx.type_names.insert(owner.clone());
            }
            for ug in &agg.union_groups {
                let uname = format!("u_{:x}", ug.offset);
                ctx.field_names
                    .entry(uname)
                    .or_insert_with(|| owner.clone());
                for m in &ug.members {
                    ctx.field_names
                        .entry(m.field_name.clone())
                        .or_insert_with(|| owner.clone());
                }
            }
            for f in &agg.fields {
                if let Some(fname) = &f.field_name {
                    for part in fname.split('.') {
                        let clean = part.split('[').next().unwrap_or(part);
                        if !clean.is_empty() {
                            ctx.field_names
                                .entry(clean.to_owned())
                                .or_insert_with(|| owner.clone());
                        }
                    }
                } else if f.stride.is_none() && !f.overlaps {
                    ctx.field_names
                        .entry(format!("field_{:x}", f.offset))
                        .or_insert_with(|| owner.clone());
                }
            }
        }
        if let Some(lib) = library {
            ctx.shared_types = Some(lib.token_index());
        }
        ctx
    }
}

fn format_var_location(name: &str, space: Space, offset: u64) -> String {
    match space {
        Space::Register => format!("reg {name}"),
        Space::Stack => {
            let signed = offset as i64;
            if signed < 0 {
                format!("stack [sp-0x{:x}]", signed.unsigned_abs())
            } else {
                format!("stack [sp+0x{signed:x}]")
            }
        }
        Space::Temp => format!("temp {name}"),
        Space::Ram => format!("mem 0x{offset:X}"),
        Space::Constant => format!("const 0x{offset:X}"),
    }
}

pub fn format_type_fact(fact: &TypeFact) -> Option<String> {
    match fact {
        TypeFact::Unknown => None,
        TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => Some(format!("uint{b}_t")),
        TypeFact::Concrete(ty) => Some(format_type_kind(ty)),
        TypeFact::Conflict => Some("conflict_t".into()),
    }
}

fn format_type_kind(ty: &TypeKind) -> String {
    match ty {
        TypeKind::Void => "void".into(),
        TypeKind::Bool => "bool".into(),
        TypeKind::Int { bits, signed } => {
            format!("{}{bits}_t", if *signed { "int" } else { "uint" })
        }
        TypeKind::Float { bits } => if *bits == 32 { "float" } else { "double" }.into(),
        TypeKind::Pointer(inner) => format!("{} *", format_type_kind(inner)),
        TypeKind::Array { elem, len } => format!("{}[{len}]", format_type_kind(elem)),
        TypeKind::Named(name) => name.clone(),
        TypeKind::Struct { .. } => "struct".into(),
        TypeKind::Union { .. } => "union".into(),
        TypeKind::Enum { .. } => "enum".into(),
        TypeKind::Function(_) => "fn(*)".into(),
    }
}

fn is_keyword(word: &str) -> bool {
    C_KEYWORDS.contains(&word)
}

fn is_builtin_type(word: &str, ctx: &TokenizeContext) -> bool {
    ctx.has_type_name(word) || C_PRIMITIVE_TYPES.contains(&word)
}

fn is_ident_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic()
}

fn is_ident_continue(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn next_non_ws_byte(bytes: &[u8], mut idx: usize) -> Option<u8> {
    while idx < bytes.len() {
        if !bytes[idx].is_ascii_whitespace() {
            return Some(bytes[idx]);
        }
        idx += 1;
    }
    None
}

fn prev_non_ws_slice(text: &str, idx: usize) -> &str {
    text[..idx].trim_end()
}

pub fn parse_c_int(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(ch) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return match ch {
            "\\n" => Some(b'\n' as u64),
            "\\r" => Some(b'\r' as u64),
            "\\t" => Some(b'\t' as u64),
            "\\0" => Some(0),
            "\\\\" => Some(b'\\' as u64),
            "\\'" => Some(b'\'' as u64),
            _ if ch.chars().count() == 1 => ch.chars().next().map(|c| c as u64),
            _ => None,
        };
    }
    let clean = s.trim_end_matches(['u', 'U', 'l', 'L']);
    if clean.is_empty() || clean.contains('.') {
        return None;
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        u64::from_str_radix(bin, 2).ok()
    } else {
        clean.parse::<u64>().ok()
    }
}

pub fn format_const_override(value: u64, fmt: &ConstFormat) -> Option<String> {
    match fmt {
        ConstFormat::Auto => None,
        ConstFormat::Hex => Some(format!("0x{value:X}")),
        ConstFormat::Decimal => Some(format!("{value}")),
        ConstFormat::Char => {
            if let Ok(b) = u8::try_from(value) {
                match b {
                    b'\n' => Some("'\\n'".into()),
                    b'\r' => Some("'\\r'".into()),
                    b'\t' => Some("'\\t'".into()),
                    0 => Some("'\\0'".into()),
                    b'\'' => Some("'\\''".into()),
                    b'\\' => Some("'\\\\'".into()),
                    0x20..=0x7e => Some(format!("'{}'", b as char)),
                    _ => Some(format!("0x{value:02X}")),
                }
            } else {
                Some(format!("0x{value:X}"))
            }
        }
        ConstFormat::Enum { member, .. } => Some(member.clone()),
        ConstFormat::StructOffset { type_name, field } => {
            Some(format!("offsetof({type_name}, {field})"))
        }
    }
}

fn is_cast_type_inner(inner: &str, ctx: &TokenizeContext) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut saw_type_word = false;
    for part in trimmed.replace('*', " * ").split_whitespace() {
        if part == "*" {
            continue;
        }
        if matches!(part, "struct" | "union" | "enum" | "const" | "volatile") {
            continue;
        }
        if is_builtin_type(part, ctx) || part.ends_with("_t") {
            saw_type_word = true;
            continue;
        }
        return false;
    }
    saw_type_word
}

/// Strip redundant C type casts such as `(uint32_t)x` or `(struct Foo *)p` without altering calls.
pub fn strip_c_casts(text: &str, ctx: &TokenizeContext) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'(' {
            let prev_char = text[..i].trim_end().chars().next_back();
            let prev_word = text[..i]
                .trim_end()
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            let valid_prev = prev_char.is_none()
                || matches!(
                    prev_char,
                    Some(
                        '=' | '('
                            | ','
                            | '?'
                            | ':'
                            | '+'
                            | '-'
                            | '*'
                            | '/'
                            | '%'
                            | '&'
                            | '|'
                            | '^'
                            | '<'
                            | '>'
                            | '!'
                            | '~'
                            | ';'
                            | '['
                    )
                )
                || is_keyword(prev_word);

            if valid_prev {
                let mut j = i + 1;
                let mut depth = 1usize;
                while j < len && depth > 0 {
                    if bytes[j] == b'(' {
                        depth += 1;
                    } else if bytes[j] == b')' {
                        depth -= 1;
                    }
                    j += 1;
                }
                if depth == 0 {
                    let inner = &text[i + 1..j - 1];
                    let after_ws = text[j..].trim_start();
                    let next_non_ws = after_ws.as_bytes().first().copied();
                    let followed_by_expr = next_non_ws.is_some_and(|nb| {
                        is_ident_start(nb)
                            || nb.is_ascii_digit()
                            || matches!(nb, b'(' | b'*' | b'&' | b'-' | b'!' | b'~' | b'"' | b'\'')
                    });
                    if followed_by_expr && is_cast_type_inner(inner, ctx) {
                        i = j;
                        while i < len && bytes[i] == b' ' {
                            i += 1;
                        }
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Tokenize a single pseudocode line into contiguous, non-overlapping span-tagged tokens
/// covering `0..text.len()`.
pub fn tokenize_line(
    text: &str,
    line_address: u64,
    kind: LineKind,
    ctx: &TokenizeContext,
) -> Vec<Token> {
    if text.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let is_preprocessor = text.trim_start().starts_with('#');
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut prev_non_ws = String::new();
    let mut expect_attr_parens = false;
    let mut attr_paren_depth: usize = 0;

    while i < len {
        let start = i;
        let b = bytes[i];

        // 1. Whitespace run -> Punct
        if b.is_ascii_whitespace() {
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(Token::plain(
                TokenKind::Punct,
                text[start..i].to_owned(),
                (start, i),
                line_address,
            ));
            continue;
        }

        // 2. Line comment `// ...`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i = len;
            tokens.push(Token::plain(
                TokenKind::Comment,
                text[start..i].to_owned(),
                (start, i),
                line_address,
            ));
            prev_non_ws.clear();
            continue;
        }

        // 3. Block comment `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            tokens.push(Token::plain(
                TokenKind::Comment,
                text[start..i].to_owned(),
                (start, i),
                line_address,
            ));
            prev_non_ws.clear();
            continue;
        }

        // 4. String or char literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let raw = text[start..i].to_owned();
            let mut tok = Token::plain(TokenKind::Const, raw.clone(), (start, i), line_address);
            if quote == b'\'' {
                tok.const_value = parse_c_int(&raw);
                if let Some(val) = tok.const_value {
                    tok.expr_id = ctx.const_exprs.get(&(line_address, val)).copied();
                }
            }
            tokens.push(tok);
            prev_non_ws = raw;
            continue;
        }

        // 5. Numeric / hex literal
        if b.is_ascii_digit() {
            if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < len && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                while i < len && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
                    i += 1;
                }
                let raw = &text[start..i];
                let parsed = parse_c_int(raw);
                let before = prev_non_ws_slice(text, start);
                let is_addr = parsed.is_some_and(|val| {
                    ctx.lookup_addr_symbol(val).is_some()
                        || before.ends_with("goto")
                        || before.ends_with("jump(")
                        || before.ends_with("at")
                        || before.ends_with("enter")
                        || (kind == LineKind::Control && val >= 0x1000)
                });
                if is_addr && let Some(addr_val) = parsed {
                    let mut tok =
                        Token::plain(TokenKind::Addr, raw.to_owned(), (start, i), addr_val);
                    tok.symbol_id = ctx.lookup_addr_symbol(addr_val).map(str::to_owned);
                    tok.const_value = Some(addr_val);
                    tokens.push(tok);
                } else {
                    let mut tok =
                        Token::plain(TokenKind::Const, raw.to_owned(), (start, i), line_address);
                    tok.const_value = parsed;
                    if let Some(val) = parsed {
                        tok.expr_id = ctx.const_exprs.get(&(line_address, val)).copied();
                    }
                    tokens.push(tok);
                }
                prev_non_ws = raw.to_owned();
                continue;
            }
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            while i < len && matches!(bytes[i], b'u' | b'U' | b'l' | b'L' | b'f' | b'F') {
                i += 1;
            }
            let raw = &text[start..i];
            let mut tok = Token::plain(TokenKind::Const, raw.to_owned(), (start, i), line_address);
            tok.const_value = parse_c_int(raw);
            if let Some(val) = tok.const_value {
                tok.expr_id = ctx.const_exprs.get(&(line_address, val)).copied();
            }
            tokens.push(tok);
            prev_non_ws = raw.to_owned();
            continue;
        }

        // 6. Identifier
        if is_ident_start(b) {
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &text[start..i];
            let next_ch = next_non_ws_byte(bytes, i);
            let after_member_op = prev_non_ws == "." || prev_non_ws == "->";
            let after_tag_kw = matches!(prev_non_ws.as_str(), "struct" | "union" | "enum");

            let mut handled_attr = false;
            let token = if after_member_op {
                let mut tok =
                    Token::plain(TokenKind::Field, ident.to_owned(), (start, i), line_address);
                tok.symbol_id = Some(ident.to_owned());
                tok.type_name = ctx.lookup_field_owner(ident).map(str::to_owned);
                tok
            } else if ident == "__attribute__" {
                expect_attr_parens = true;
                handled_attr = true;
                Token::plain(
                    TokenKind::Keyword,
                    ident.to_owned(),
                    (start, i),
                    line_address,
                )
            } else if ident == "__VA_ARGS__"
                || (is_preprocessor && prev_non_ws == "#")
                || attr_paren_depth > 0
                || is_keyword(ident)
            {
                Token::plain(
                    TokenKind::Keyword,
                    ident.to_owned(),
                    (start, i),
                    line_address,
                )
            } else if let Some((var_id, ty)) = ctx.var_ids.get(ident) {
                let mut tok =
                    Token::plain(TokenKind::Var, ident.to_owned(), (start, i), line_address);
                tok.var_id = Some(var_id.clone());
                tok.type_name = ty.clone();
                tok.inferred_type = ty.clone();
                tok.location = ctx.var_locations.get(ident).cloned();
                if let Some((eid, ety)) = ctx.expr_by_var.get(ident) {
                    tok.expr_id = Some(*eid);
                    if tok.inferred_type.is_none() {
                        tok.inferred_type = Some(ety.clone());
                    }
                }
                tok
            } else if let Some(sym_addr) = ctx.lookup_symbol_addr(ident) {
                let mut tok = Token::plain(
                    TokenKind::Func,
                    ident.to_owned(),
                    (start, i),
                    if sym_addr != 0 {
                        sym_addr
                    } else {
                        line_address
                    },
                );
                tok.symbol_id = Some(ident.to_owned());
                tok
            } else if after_tag_kw || is_builtin_type(ident, ctx) {
                let mut tok =
                    Token::plain(TokenKind::Type, ident.to_owned(), (start, i), line_address);
                tok.type_name = Some(ident.to_owned());
                tok
            } else if next_ch == Some(b'(') {
                let mut tok =
                    Token::plain(TokenKind::Func, ident.to_owned(), (start, i), line_address);
                tok.symbol_id = Some(ident.to_owned());
                tok
            } else if ident.starts_with("block_") {
                let mut tok =
                    Token::plain(TokenKind::Addr, ident.to_owned(), (start, i), line_address);
                tok.symbol_id = Some(ident.to_owned());
                tok
            } else if is_preprocessor {
                Token::plain(TokenKind::Punct, ident.to_owned(), (start, i), line_address)
            } else {
                let mut tok =
                    Token::plain(TokenKind::Var, ident.to_owned(), (start, i), line_address);
                tok.var_id = Some(ident.to_owned());
                tok.location = ctx.var_locations.get(ident).cloned();
                if let Some((eid, ety)) = ctx.expr_by_var.get(ident) {
                    tok.expr_id = Some(*eid);
                    tok.inferred_type = Some(ety.clone());
                }
                tok
            };
            if !handled_attr {
                expect_attr_parens = false;
            }
            prev_non_ws = ident.to_owned();
            tokens.push(token);
            continue;
        }

        // 7. Multi-char operators & single punctuation (UTF-8 safe)
        let two = if i + 1 < len { &text[i..i + 2] } else { "" };
        if matches!(
            two,
            "->" | "=="
                | "!="
                | "<="
                | ">="
                | "&&"
                | "||"
                | "<<"
                | ">>"
                | "+="
                | "-="
                | "*="
                | "/="
                | "&="
                | "|="
                | "^="
                | "++"
                | "--"
        ) {
            i += 2;
        } else if let Some(ch) = text[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            i += 1;
        }
        let punct = &text[start..i];
        if punct == "(" && (expect_attr_parens || attr_paren_depth > 0) {
            expect_attr_parens = false;
            attr_paren_depth += 1;
        } else if punct == ")" && attr_paren_depth > 0 {
            attr_paren_depth -= 1;
        } else {
            expect_attr_parens = false;
        }
        prev_non_ws = punct.to_owned();
        tokens.push(Token::plain(
            TokenKind::Punct,
            punct.to_owned(),
            (start, i),
            line_address,
        ));
    }

    tokens
}

fn collect_statement_expr_ids(stmt: &StatementKind, hir: &HirFunction) -> Vec<usize> {
    let mut seeds = Vec::new();
    match stmt {
        StatementKind::Instruction { instruction } => {
            if let Some(r) = instruction.result {
                seeds.push(r);
            }
            seeds.extend(&instruction.operands);
        }
        StatementKind::ConditionalJump { test, .. } => {
            seeds.push(test.expression);
        }
        StatementKind::Region {
            header, post_test, ..
        } => {
            match header {
                Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                    seeds.push(test.expression);
                }
                Region::Switch { selector, .. } => seeds.push(*selector),
                _ => {}
            }
            if let Some(pt) = post_test {
                seeds.push(pt.expression);
            }
        }
        _ => {}
    }
    let mut all = Vec::new();
    let mut stack = seeds;
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) || id >= hir.expressions.len() {
            continue;
        }
        all.push(id);
        match &hir.expressions[id].kind {
            ExpressionKind::Operation { operands, .. } => {
                stack.extend(operands.iter().copied());
            }
            ExpressionKind::LogicalNot { operand } => stack.push(*operand),
            ExpressionKind::LogicalAnd { left, right }
            | ExpressionKind::LogicalOr { left, right } => {
                stack.push(*left);
                stack.push(*right);
            }
            _ => {}
        }
    }
    all
}

/// Enrich tokenized line spans with direct AST provenance from `HirFunction`.
pub fn enrich_tokens_from_hir(
    tokens: &mut [Token],
    statement_id: Option<usize>,
    line_addr: u64,
    hir: &HirFunction,
    ctx: &TokenizeContext,
) {
    let stmt_exprs = statement_id
        .and_then(|sid| hir.statements.get(sid))
        .map(|s| collect_statement_expr_ids(&s.kind, hir))
        .unwrap_or_default();

    let decl_info = statement_id
        .and_then(|sid| hir.statements.get(sid))
        .and_then(|s| match &s.kind {
            StatementKind::Declaration { name, c_type, .. } => {
                Some((name.as_str(), c_type.as_str()))
            }
            _ => None,
        });

    for tok in tokens {
        if statement_id.is_some() {
            tok.statement_id = statement_id;
        }
        match tok.kind {
            TokenKind::Var => {
                if let Some((decl_name, decl_ty)) = decl_info
                    && tok.text == decl_name
                {
                    tok.inferred_type.get_or_insert_with(|| decl_ty.to_owned());
                }
                if tok.expr_id.is_none() {
                    let var_name = tok.var_id.as_deref().unwrap_or(&tok.text);
                    for &eid in &stmt_exprs {
                        let expr = &hir.expressions[eid];
                        if let ExpressionKind::Variable {
                            name,
                            space,
                            offset,
                            ..
                        } = &expr.kind
                            && (name == &tok.text || name == var_name)
                        {
                            tok.expr_id = Some(eid);
                            if tok.inferred_type.is_none() {
                                tok.inferred_type = format_type_fact(&expr.ty);
                            }
                            if tok.location.is_none() {
                                tok.location = Some(format_var_location(name, *space, *offset));
                            }
                            break;
                        }
                    }
                }
                if tok.expr_id.is_none()
                    && let Some((eid, ety)) = ctx.expr_by_var.get(&tok.text)
                {
                    tok.expr_id = Some(*eid);
                    if tok.inferred_type.is_none() {
                        tok.inferred_type = Some(ety.clone());
                    }
                }
                if tok.location.is_none() {
                    tok.location = ctx.var_locations.get(&tok.text).cloned();
                }
                if tok.inferred_type.is_none() {
                    tok.inferred_type = tok.type_name.clone();
                }
            }
            TokenKind::Const => {
                if tok.const_value.is_none() {
                    tok.const_value = parse_c_int(&tok.text);
                }
                if let Some(val) = tok.const_value {
                    if tok.expr_id.is_none() {
                        for &eid in &stmt_exprs {
                            let expr = &hir.expressions[eid];
                            if let ExpressionKind::Constant { value } = expr.kind
                                && value == val
                            {
                                tok.expr_id = Some(eid);
                                if tok.inferred_type.is_none() {
                                    tok.inferred_type = format_type_fact(&expr.ty);
                                }
                                break;
                            }
                        }
                    }
                    if tok.expr_id.is_none() {
                        tok.expr_id = ctx.const_exprs.get(&(line_addr, val)).copied();
                    }
                }
            }
            TokenKind::Func => {
                if tok.expr_id.is_none() {
                    for &eid in &stmt_exprs {
                        let expr = &hir.expressions[eid];
                        if let ExpressionKind::Operation {
                            op: Op::Call | Op::CallInd,
                            ..
                        } = expr.kind
                        {
                            tok.expr_id = Some(eid);
                            if tok.inferred_type.is_none() {
                                tok.inferred_type = format_type_fact(&expr.ty);
                            }
                            break;
                        }
                    }
                }
            }
            TokenKind::Field if tok.location.is_none() => {
                for agg in &hir.aggregate_layouts {
                    for f in &agg.fields {
                        if f.field_name.as_deref() == Some(tok.text.as_str()) {
                            tok.location = Some(format!(
                                "{}+0x{:x} ({} B)",
                                agg.parameter, f.offset, f.bytes
                            ));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Apply analyst display overrides (`hide_casts`, constant formatting) to a pseudocode line
/// and emit contiguous span-tagged tokens preserving `const_value` and provenance.
pub fn apply_display_overrides_to_line(
    text: &str,
    line_addr: u64,
    kind: LineKind,
    ctx: &TokenizeContext,
    overrides: &DisplayOverrides,
) -> (String, Vec<Token>) {
    let working = if overrides.hide_casts {
        strip_c_casts(text, ctx)
    } else {
        text.to_owned()
    };
    let raw_tokens = tokenize_line(&working, line_addr, kind, ctx);
    if overrides.const_formats.is_empty() {
        return (working, raw_tokens);
    }

    let mut out_text = String::with_capacity(working.len());
    let mut out_tokens = Vec::with_capacity(raw_tokens.len());
    for mut tok in raw_tokens {
        let val = tok.const_value;
        if tok.kind == TokenKind::Const
            && let Some(cval) = val
            && let Some(fmt) = overrides.const_formats.get(&(line_addr, cval))
            && let Some(formatted) = format_const_override(cval, fmt)
        {
            let start = out_text.len();
            out_text.push_str(&formatted);
            let end = out_text.len();
            tok.kind = match fmt {
                ConstFormat::Enum { .. } => TokenKind::Const,
                ConstFormat::StructOffset { .. } => TokenKind::Field,
                _ => TokenKind::Const,
            };
            if let ConstFormat::Enum { type_name, .. }
            | ConstFormat::StructOffset { type_name, .. } = fmt
            {
                tok.type_name = Some(type_name.clone());
            }
            tok.text = formatted;
            tok.byte_range = (start, end);
            out_tokens.push(tok);
            continue;
        }
        let start = out_text.len();
        out_text.push_str(&tok.text);
        let end = out_text.len();
        tok.byte_range = (start, end);
        out_tokens.push(tok);
    }
    (out_text, out_tokens)
}

pub fn tokenize_signature(signature: &str, func_address: u64, ctx: &TokenizeContext) -> Vec<Token> {
    tokenize_line(signature, func_address, LineKind::Control, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn tokenizer_produces_contiguous_spans_and_classifies_ast_tokens() {
        let mut ctx = TokenizeContext::with_builtins();
        ctx.var_ids.insert(
            "pkt".into(),
            ("arg_0".into(), Some("struct Packet *".into())),
        );
        ctx.symbols.insert("checksum".into(), 0x401000);
        ctx.addr_to_symbol.insert(0x401000, "checksum".into());
        ctx.type_names.insert("Packet".into());
        ctx.field_names.insert("len".into(), "Packet".into());

        let line = "uint32_t res = checksum(pkt->len, 0x20); // ok";
        let tokens = tokenize_line(line, 0x400500, LineKind::Statement, &ctx);

        // Contiguity invariant
        let mut cursor = 0usize;
        let mut rebuilt = String::new();
        for tok in &tokens {
            assert_eq!(tok.byte_range.0, cursor);
            assert_eq!(&line[tok.byte_range.0..tok.byte_range.1], tok.text);
            cursor = tok.byte_range.1;
            rebuilt.push_str(&tok.text);
        }
        assert_eq!(cursor, line.len());
        assert_eq!(rebuilt, line);

        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Type && t.text == "uint32_t")
        );
        assert!(tokens.iter().any(|t| {
            t.kind == TokenKind::Func
                && t.text == "checksum"
                && t.address == Some(0x401000)
                && t.symbol_id.as_deref() == Some("checksum")
        }));
        assert!(tokens.iter().any(|t| {
            t.kind == TokenKind::Var && t.text == "pkt" && t.var_id.as_deref() == Some("arg_0")
        }));
        assert!(tokens.iter().any(|t| {
            t.kind == TokenKind::Field
                && t.text == "len"
                && t.type_name.as_deref() == Some("Packet")
        }));
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Const && t.text == "0x20")
        );
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Comment && t.text == "// ok")
        );
    }

    #[test]
    fn ssa_decompile_populates_contiguous_tokens_on_every_line() {
        // Simple x86-64 function: mov eax, edi; add eax, 5; ret
        let code = [0x89u8, 0xf8, 0x83, 0xc0, 0x05, 0xc3];
        let analysis = Analysis::analyze(
            Arc::from(code.as_slice()),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let res = crate::decompile_ssa(&analysis, 0x4000, None).unwrap();
        assert!(!res.pseudocode.lines.is_empty());
        for line in &res.pseudocode.lines {
            assert!(!line.tokens.is_empty(), "missing tokens on {:?}", line.text);
            let mut pos = 0usize;
            for tok in &line.tokens {
                assert_eq!(tok.byte_range.0, pos);
                assert_eq!(&line.text[tok.byte_range.0..tok.byte_range.1], tok.text);
                pos = tok.byte_range.1;
            }
            assert_eq!(pos, line.text.len());
        }
    }

    #[test]
    fn parameter_override_renames_arg_and_preserves_canonical_var_id() {
        // ARM64: add x0, x0, x1; ret
        let bytes: Vec<u8> = [0x0001_0000_u32 | 0x8b01_0000, 0xd65f_03c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let analysis = Analysis::analyze(
            Arc::from(bytes.as_slice()),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "arg1".to_owned(),
            crate::LocalVarOverride {
                name: Some("salt_input".into()),
                c_type: Some("uint64_t".into()),
            },
        );
        let res =
            crate::decompile_ssa_with_overrides(&analysis, 0x4000, None, Some(&overrides)).unwrap();
        assert!(
            res.pseudocode
                .lines
                .iter()
                .any(|l| l.text.contains("salt_input"))
        );
        let tok = res
            .pseudocode
            .lines
            .iter()
            .flat_map(|l| l.tokens.iter())
            .find(|t| t.text == "salt_input")
            .expect("expected renamed parameter token");
        assert_eq!(tok.kind, TokenKind::Var);
        assert_eq!(tok.var_id.as_deref(), Some("arg1"));
        assert_eq!(tok.type_name.as_deref(), Some("uint64_t"));
        assert!(tok.location.is_some(), "expected location provenance");
        assert!(
            tok.inferred_type.is_some(),
            "expected inferred type provenance"
        );
    }

    #[test]
    fn display_overrides_format_constants_strip_casts_and_preserve_provenance() {
        let mut ctx = TokenizeContext::with_builtins();
        ctx.var_ids
            .insert("arg0".into(), ("arg0".into(), Some("uint64_t".into())));
        ctx.var_locations.insert("arg0".into(), "arg0 (x0)".into());
        ctx.expr_by_var
            .insert("arg0".into(), (0, "uint64_t".into()));
        ctx.const_exprs.insert((0x4010, 65), 1);

        let mut overrides = DisplayOverrides {
            hide_casts: true,
            ..DisplayOverrides::default()
        };
        overrides
            .const_formats
            .insert((0x4010, 65), ConstFormat::Char);
        overrides.const_formats.insert(
            (0x4010, 16),
            ConstFormat::StructOffset {
                type_name: "Packet".into(),
                field: "flags".into(),
            },
        );
        overrides.const_formats.insert(
            (0x4010, 1),
            ConstFormat::Enum {
                type_name: "Status".into(),
                member: "STATUS_ERR".into(),
            },
        );

        let line = "if ((uint32_t)arg0 == 65) { return 16 + 1; }";
        let (rendered, tokens) =
            apply_display_overrides_to_line(line, 0x4010, LineKind::Control, &ctx, &overrides);

        assert!(
            !rendered.contains("(uint32_t)"),
            "cast should be hidden: {rendered}"
        );
        assert!(
            rendered.contains("'A'"),
            "65 should render as 'A': {rendered}"
        );
        assert!(
            rendered.contains("offsetof(Packet, flags)"),
            "16 should render as struct offset: {rendered}"
        );
        assert!(
            rendered.contains("STATUS_ERR"),
            "1 should render as enum member: {rendered}"
        );
        // Contiguity invariant
        let mut cursor = 0usize;
        for tok in &tokens {
            assert_eq!(tok.byte_range.0, cursor);
            assert_eq!(&rendered[tok.byte_range.0..tok.byte_range.1], tok.text);
            cursor = tok.byte_range.1;
        }
        assert_eq!(cursor, rendered.len());

        let char_tok = tokens.iter().find(|t| t.text == "'A'").unwrap();
        assert_eq!(char_tok.const_value, Some(65));
        assert_eq!(char_tok.expr_id, Some(1));

        let hex = format_const_override(255, &ConstFormat::Hex);
        assert_eq!(hex.as_deref(), Some("0xFF"));
        let dec = format_const_override(255, &ConstFormat::Decimal);
        assert_eq!(dec.as_deref(), Some("255"));

        // Ensure function calls are never mistaken for C casts
        let call_line = "foo(arg0);";
        assert_eq!(strip_c_casts(call_line, &ctx), call_line);
    }

    #[test]
    fn ssa_decompile_emits_multi_il_stages_and_ast_provenance() {
        // ARM64: mov w0, #0x41; add x0, x0, x1; ret
        let bytes: Vec<u8> = [0x5280_0820_u32, 0x8b01_0000_u32, 0xd65f_03c0_u32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let analysis = Analysis::analyze(
            Arc::from(bytes.as_slice()),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x5000,
                endian: None,
            }),
        )
        .unwrap();
        let res = crate::decompile_ssa(&analysis, 0x5000, None).unwrap();
        assert!(!res.zir_lines.is_empty(), "expected zir_lines");
        assert!(!res.ssa_lines.is_empty(), "expected ssa_lines");
        assert!(!res.hir_lines.is_empty(), "expected hir_lines");
        assert!(
            res.pseudocode
                .lines
                .iter()
                .flat_map(|l| l.tokens.iter())
                .any(|t| t.statement_id.is_some()),
            "expected statement_id provenance on AST tokens"
        );
    }

    #[test]
    fn preprocessor_and_attribute_lines_do_not_emit_var_tokens() {
        let ctx = TokenizeContext::default();
        for line in [
            "    #define _printf(...) ((_printf) ? (_printf)(__VA_ARGS__) : 0)",
            "    __attribute__((weak)) extern uintptr_t _printf ( );",
            "    #define g_3000 ((const uint8_t *)0x3000ULL)",
        ] {
            let toks = tokenize_line(line, 0x1000, LineKind::Statement, &ctx);
            let mut cursor = 0usize;
            for tok in &toks {
                assert_eq!(tok.byte_range.0, cursor, "contiguous tokens on `{line}`");
                cursor = tok.byte_range.1;
                assert!(
                    !(tok.kind == TokenKind::Var && tok.var_id.is_some()),
                    "unexpected Var token {:?} in `{line}`",
                    tok
                );
            }
            assert_eq!(cursor, line.len());
        }
    }
}
