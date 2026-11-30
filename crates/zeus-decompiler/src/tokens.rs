#![forbid(unsafe_code)]
//! Span-tagged AST token representation and deterministic tokenizer for decompiled pseudocode.

use crate::LineKind;
use crate::hir::{ExpressionKind, HirFunction};
use crate::ssa_decompile::LocalVarInfo;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_types::{TypeKind, TypeLibrary};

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
}

#[derive(Clone, Debug, Default)]
pub struct TokenizeContext {
    pub var_ids: BTreeMap<String, (String, Option<String>)>,
    pub symbols: BTreeMap<String, u64>,
    pub addr_to_symbol: BTreeMap<u64, String>,
    pub type_names: BTreeSet<String>,
    pub field_names: BTreeMap<String, String>,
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
        for f in &analysis.functions {
            ctx.symbols.insert(f.name.clone(), f.start);
            ctx.addr_to_symbol
                .entry(f.start)
                .or_insert_with(|| f.name.clone());
        }
        for (addr, sym) in analysis.named_addresses() {
            ctx.symbols.entry(sym.to_owned()).or_insert(addr);
            ctx.addr_to_symbol
                .entry(addr)
                .or_insert_with(|| sym.to_owned());
        }
        ctx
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

        for param in &hir.parameters {
            ctx.var_ids
                .entry(param.name.clone())
                .or_insert_with(|| (param.name.clone(), None));
        }
        for info in locals {
            ctx.var_ids.insert(
                info.display_name.clone(),
                (info.key.clone(), Some(info.c_type.clone())),
            );
        }
        for expr in &hir.expressions {
            if let ExpressionKind::Variable { name, .. } = &expr.kind {
                ctx.var_ids
                    .entry(name.clone())
                    .or_insert_with(|| (name.clone(), None));
            }
        }
        for agg in &hir.aggregate_layouts {
            let owner = agg
                .container_hint
                .clone()
                .unwrap_or_else(|| agg.parameter.clone());
            if let Some(hint) = &agg.container_hint {
                ctx.type_names.insert(hint.clone());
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
                }
            }
        }
        if let Some(lib) = library {
            for (name, ty) in &lib.definitions {
                ctx.type_names.insert(name.clone());
                collect_struct_fields(name, ty, &mut ctx.field_names);
            }
            for fname in lib.functions.keys() {
                ctx.symbols.entry(fname.clone()).or_insert(0);
            }
        }
        ctx
    }
}

fn collect_struct_fields(owner: &str, ty: &TypeKind, field_names: &mut BTreeMap<String, String>) {
    match ty {
        TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
            for field in fields {
                field_names
                    .entry(field.name.clone())
                    .or_insert_with(|| owner.to_owned());
            }
        }
        _ => {}
    }
}

fn is_keyword(word: &str) -> bool {
    C_KEYWORDS.contains(&word)
}

fn is_builtin_type(word: &str, ctx: &TokenizeContext) -> bool {
    ctx.type_names.contains(word) || C_PRIMITIVE_TYPES.contains(&word)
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
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut prev_non_ws = String::new();

    while i < len {
        let start = i;
        let b = bytes[i];

        // 1. Whitespace run -> Punct
        if b.is_ascii_whitespace() {
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Punct,
                text: text[start..i].to_owned(),
                byte_range: (start, i),
                address: Some(line_address),
                symbol_id: None,
                var_id: None,
                type_name: None,
            });
            continue;
        }

        // 2. Line comment `// ...`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i = len;
            tokens.push(Token {
                kind: TokenKind::Comment,
                text: text[start..i].to_owned(),
                byte_range: (start, i),
                address: Some(line_address),
                symbol_id: None,
                var_id: None,
                type_name: None,
            });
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
            tokens.push(Token {
                kind: TokenKind::Comment,
                text: text[start..i].to_owned(),
                byte_range: (start, i),
                address: Some(line_address),
                symbol_id: None,
                var_id: None,
                type_name: None,
            });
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
            tokens.push(Token {
                kind: TokenKind::Const,
                text: text[start..i].to_owned(),
                byte_range: (start, i),
                address: Some(line_address),
                symbol_id: None,
                var_id: None,
                type_name: None,
            });
            prev_non_ws = text[start..i].to_owned();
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
                let hex_digits = raw
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .trim_end_matches(['u', 'U', 'l', 'L']);
                let parsed = u64::from_str_radix(hex_digits, 16).ok();
                let before = prev_non_ws_slice(text, start);
                let is_addr = parsed.is_some_and(|val| {
                    ctx.addr_to_symbol.contains_key(&val)
                        || before.ends_with("goto")
                        || before.ends_with("jump(")
                        || before.ends_with("at")
                        || before.ends_with("enter")
                        || (kind == LineKind::Control && val >= 0x1000)
                });
                if is_addr && let Some(addr_val) = parsed {
                    tokens.push(Token {
                        kind: TokenKind::Addr,
                        text: raw.to_owned(),
                        byte_range: (start, i),
                        address: Some(addr_val),
                        symbol_id: ctx.addr_to_symbol.get(&addr_val).cloned(),
                        var_id: None,
                        type_name: None,
                    });
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Const,
                        text: raw.to_owned(),
                        byte_range: (start, i),
                        address: Some(line_address),
                        symbol_id: None,
                        var_id: None,
                        type_name: None,
                    });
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
            tokens.push(Token {
                kind: TokenKind::Const,
                text: raw.to_owned(),
                byte_range: (start, i),
                address: Some(line_address),
                symbol_id: None,
                var_id: None,
                type_name: None,
            });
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

            let token = if after_member_op {
                Token {
                    kind: TokenKind::Field,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: Some(ident.to_owned()),
                    var_id: None,
                    type_name: ctx.field_names.get(ident).cloned(),
                }
            } else if is_keyword(ident) {
                Token {
                    kind: TokenKind::Keyword,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: None,
                    var_id: None,
                    type_name: None,
                }
            } else if let Some((var_id, ty)) = ctx.var_ids.get(ident) {
                Token {
                    kind: TokenKind::Var,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: None,
                    var_id: Some(var_id.clone()),
                    type_name: ty.clone(),
                }
            } else if let Some(&sym_addr) = ctx.symbols.get(ident) {
                Token {
                    kind: TokenKind::Func,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(if sym_addr != 0 {
                        sym_addr
                    } else {
                        line_address
                    }),
                    symbol_id: Some(ident.to_owned()),
                    var_id: None,
                    type_name: None,
                }
            } else if after_tag_kw || is_builtin_type(ident, ctx) {
                Token {
                    kind: TokenKind::Type,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: None,
                    var_id: None,
                    type_name: Some(ident.to_owned()),
                }
            } else if next_ch == Some(b'(') {
                Token {
                    kind: TokenKind::Func,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: Some(ident.to_owned()),
                    var_id: None,
                    type_name: None,
                }
            } else if ident.starts_with("block_") {
                Token {
                    kind: TokenKind::Addr,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: Some(ident.to_owned()),
                    var_id: None,
                    type_name: None,
                }
            } else {
                Token {
                    kind: TokenKind::Var,
                    text: ident.to_owned(),
                    byte_range: (start, i),
                    address: Some(line_address),
                    symbol_id: None,
                    var_id: Some(ident.to_owned()),
                    type_name: None,
                }
            };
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
        prev_non_ws = punct.to_owned();
        tokens.push(Token {
            kind: TokenKind::Punct,
            text: punct.to_owned(),
            byte_range: (start, i),
            address: Some(line_address),
            symbol_id: None,
            var_id: None,
            type_name: None,
        });
    }

    tokens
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
    }
}
