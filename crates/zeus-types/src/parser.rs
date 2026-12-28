//! Pure-Rust recursive-descent C header & declaration parser supporting
//! `struct`, `union`, `enum`, `typedef`, nested function pointers, multi-dimensional
//! arrays, `#pragma pack`, `__attribute__((aligned(N)))`, `__declspec`, calling
//! conventions, bitfields, and sparse `@offset` annotations.

use crate::{CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary};

#[derive(Clone, Debug, PartialEq, Eq)]
enum PragmaPackCmd {
    Set(Option<u64>),
    Push(Option<String>, Option<u64>),
    Pop(Option<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(i128),
    Ellipsis,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Semi,
    Comma,
    Star,
    Colon,
    Eq,
    At,
    Plus,
    Minus,
    Slash,
    Percent,
    Shl,
    Shr,
    Amp,
    Pipe,
    Caret,
    Tilde,
    PragmaPack(PragmaPackCmd),
}

pub fn parse_c_declarations(source: &str) -> Result<TypeLibrary, String> {
    let joined = join_line_continuations(source);
    let cleaned = strip_comments(&joined);
    let tokens = tokenize(&cleaned)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        pack_stack: Vec::new(),
        current_pack: None,
    };
    let mut lib = TypeLibrary::default();
    while !parser.at_eof() {
        parser.parse_top_level(&mut lib)?;
    }
    Ok(lib)
}

pub fn parse_type_expr(expr: &str) -> Result<TypeKind, String> {
    let joined = join_line_continuations(expr);
    let cleaned = strip_comments(&joined);
    let tokens = tokenize(&cleaned)?;
    if tokens.is_empty() {
        return Err(format!("Unrecognized C type `{expr}`."));
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        pack_stack: Vec::new(),
        current_pack: None,
    };
    let mut dummy = TypeLibrary::default();
    let specs = parser.parse_decl_specs(&mut dummy, true)?;
    let (ty, _, _) = parser.parse_declarator(specs.ty, specs.convention, true)?;
    if !parser.at_eof() {
        return Err(format!("Unrecognized C type `{expr}`."));
    }
    Ok(ty)
}

fn join_line_continuations(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut in_char = false;
    while i < bytes.len() {
        if in_str {
            out.push(bytes[i] as char);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_char {
            out.push(bytes[i] as char);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                in_char = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if bytes[i] == b'\'' {
            in_char = true;
            out.push('\'');
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn parse_pragma_pack_line(line: &str) -> Option<PragmaPackCmd> {
    let rest = line.trim().strip_prefix('#')?.trim_start();
    let rest = rest.strip_prefix("pragma")?.trim_start();
    let rest = rest.strip_prefix("pack")?.trim_start();
    let inner = rest.strip_prefix('(')?.rsplit_once(')')?.0.trim();
    if inner.is_empty() {
        return Some(PragmaPackCmd::Set(None));
    }
    let parts: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        ["push"] => Some(PragmaPackCmd::Push(None, None)),
        ["push", arg] => {
            if let Ok(n) = parse_int_literal(arg) {
                Some(PragmaPackCmd::Push(None, u64::try_from(n).ok()))
            } else {
                Some(PragmaPackCmd::Push(Some((*arg).to_owned()), None))
            }
        }
        ["push", id, arg] => {
            let n = parse_int_literal(arg)
                .ok()
                .and_then(|v| u64::try_from(v).ok());
            Some(PragmaPackCmd::Push(Some((*id).to_owned()), n))
        }
        ["pop"] => Some(PragmaPackCmd::Pop(None)),
        ["pop", id] => Some(PragmaPackCmd::Pop(Some((*id).to_owned()))),
        [arg] => {
            let n = parse_int_literal(arg)
                .ok()
                .and_then(|v| u64::try_from(v).ok());
            Some(PragmaPackCmd::Set(n))
        }
        _ => None,
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let mut tokens = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut at_line_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            at_line_start = true;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if at_line_start && b == b'#' {
            let line_start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if let Some(cmd) = parse_pragma_pack_line(&src[line_start..i]) {
                tokens.push(Tok::PragmaPack(cmd));
            }
            continue;
        }
        at_line_start = false;
        if b == b'.' && i + 2 < bytes.len() && bytes[i + 1] == b'.' && bytes[i + 2] == b'.' {
            tokens.push(Tok::Ellipsis);
            i += 3;
            continue;
        }
        if b == b'<' && i + 1 < bytes.len() && bytes[i + 1] == b'<' {
            tokens.push(Tok::Shl);
            i += 2;
            continue;
        }
        if b == b'>' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            tokens.push(Tok::Shr);
            i += 2;
            continue;
        }
        match b {
            b'{' => {
                tokens.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Tok::RBrace);
                i += 1;
            }
            b'(' => {
                tokens.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Tok::RBracket);
                i += 1;
            }
            b';' => {
                tokens.push(Tok::Semi);
                i += 1;
            }
            b',' => {
                tokens.push(Tok::Comma);
                i += 1;
            }
            b'*' => {
                tokens.push(Tok::Star);
                i += 1;
            }
            b':' => {
                tokens.push(Tok::Colon);
                i += 1;
            }
            b'=' => {
                tokens.push(Tok::Eq);
                i += 1;
            }
            b'@' => {
                tokens.push(Tok::At);
                i += 1;
            }
            b'+' => {
                tokens.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Tok::Minus);
                i += 1;
            }
            b'/' => {
                tokens.push(Tok::Slash);
                i += 1;
            }
            b'%' => {
                tokens.push(Tok::Percent);
                i += 1;
            }
            b'&' => {
                tokens.push(Tok::Amp);
                i += 1;
            }
            b'|' => {
                tokens.push(Tok::Pipe);
                i += 1;
            }
            b'^' => {
                tokens.push(Tok::Caret);
                i += 1;
            }
            b'~' => {
                tokens.push(Tok::Tilde);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw = &src[start..i];
                let val = parse_int_literal(raw)?;
                tokens.push(Tok::Int(val));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
                {
                    i += 1;
                }
                tokens.push(Tok::Ident(src[start..i].to_owned()));
            }
            other => {
                return Err(format!(
                    "Unexpected character `{}` in C declaration.",
                    other as char
                ));
            }
        }
    }
    Ok(tokens)
}

struct DeclSpecs {
    ty: TypeKind,
    convention: CallingConvention,
    align: Option<u64>,
    packed: bool,
    is_typedef: bool,
    noreturn: bool,
}

impl DeclSpecs {
    fn new() -> Self {
        Self {
            ty: TypeKind::Void,
            convention: CallingConvention::Unknown,
            align: None,
            packed: false,
            is_typedef: false,
            noreturn: false,
        }
    }
}

#[derive(Default)]
struct AttrMod {
    packed: bool,
    align: Option<u64>,
    noreturn: bool,
    convention: Option<CallingConvention>,
}

enum DeclaratorOp {
    Array(usize),
    Function {
        params: Vec<(String, TypeKind)>,
        variadic: bool,
    },
}

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
    pack_stack: Vec<(Option<String>, Option<u64>)>,
    current_pack: Option<u64>,
}

impl<'a> Parser<'a> {
    fn at_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&Tok> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<&Tok> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn apply_pragma_pack(&mut self, cmd: PragmaPackCmd) {
        match cmd {
            PragmaPackCmd::Set(val) => self.current_pack = val,
            PragmaPackCmd::Push(id, val) => {
                self.pack_stack.push((id, self.current_pack));
                if let Some(v) = val {
                    self.current_pack = Some(v);
                }
            }
            PragmaPackCmd::Pop(id) => {
                if let Some(target_id) = id {
                    if let Some(idx) = self
                        .pack_stack
                        .iter()
                        .rposition(|(entry_id, _)| entry_id.as_deref() == Some(target_id.as_str()))
                    {
                        self.current_pack = self.pack_stack[idx].1;
                        self.pack_stack.truncate(idx);
                    }
                } else if let Some((_, prior)) = self.pack_stack.pop() {
                    self.current_pack = prior;
                }
            }
        }
    }

    fn consume_pragmas(&mut self) {
        while let Some(Tok::PragmaPack(cmd)) = self.peek().cloned() {
            self.pos += 1;
            self.apply_pragma_pack(cmd);
        }
    }

    fn parse_top_level(&mut self, lib: &mut TypeLibrary) -> Result<(), String> {
        self.consume_pragmas();
        while self.eat(&Tok::Semi) {
            self.consume_pragmas();
        }
        if self.at_eof() {
            return Ok(());
        }

        let specs = self.parse_decl_specs(lib, false)?;
        if self.eat(&Tok::Semi) {
            return Ok(());
        }

        loop {
            let (ty, name_opt, field_align) =
                self.parse_declarator(specs.ty.clone(), specs.convention, false)?;
            let mut ty = ty;
            if let Some(align_val) = field_align.or(specs.align)
                && let TypeKind::Struct { align, .. } = &mut ty
            {
                *align = Some((*align).map_or(align_val, |a| a.max(align_val)));
            }
            if specs.is_typedef {
                let name = name_opt.ok_or("Missing typedef alias identifier.")?;
                lib.insert(name, ty);
            } else if let Some(name) = name_opt {
                match ty {
                    TypeKind::Function(mut sig) => {
                        if specs.noreturn {
                            sig.noreturn = true;
                        }
                        lib.insert_function(name, sig);
                    }
                    other => {
                        lib.insert(name, other);
                    }
                }
            }
            if self.eat(&Tok::Comma) {
                continue;
            }
            break;
        }

        if !self.eat(&Tok::Semi) {
            return Err("Unterminated C declaration (missing `;`).".into());
        }
        Ok(())
    }

    fn parse_decl_specs(
        &mut self,
        lib: &mut TypeLibrary,
        allow_type_expr: bool,
    ) -> Result<DeclSpecs, String> {
        let mut specs = DeclSpecs::new();
        let mut type_words: Vec<String> = Vec::new();
        let mut explicit_ty: Option<TypeKind> = None;

        loop {
            self.consume_pragmas();
            let Some(tok) = self.peek().cloned() else {
                break;
            };
            match tok {
                Tok::Ident(ref kw) if kw == "typedef" => {
                    self.pos += 1;
                    specs.is_typedef = true;
                }
                Tok::Ident(ref kw) if matches!(kw.as_str(), "_Noreturn" | "noreturn") => {
                    self.pos += 1;
                    specs.noreturn = true;
                }
                Tok::Ident(ref kw)
                    if matches!(
                        kw.as_str(),
                        "const"
                            | "volatile"
                            | "restrict"
                            | "__restrict"
                            | "__restrict__"
                            | "static"
                            | "extern"
                            | "inline"
                            | "__inline"
                            | "__inline__"
                            | "WINAPIV"
                    ) =>
                {
                    self.pos += 1;
                }
                Tok::Ident(ref kw) if is_calling_conv_kw(kw) => {
                    self.pos += 1;
                    if let Some(conv) = calling_conv_from_kw(kw) {
                        specs.convention = conv;
                    }
                }
                Tok::Ident(ref kw)
                    if kw == "__attribute__" || kw == "__declspec" || kw == "_Alignas" =>
                {
                    let attr = self.parse_attribute()?;
                    if attr.packed {
                        specs.packed = true;
                    }
                    if attr.noreturn {
                        specs.noreturn = true;
                    }
                    if let Some(al) = attr.align {
                        specs.align = Some(specs.align.map_or(al, |a| a.max(al)));
                    }
                    if let Some(conv) = attr.convention {
                        specs.convention = conv;
                    }
                }
                Tok::Ident(ref kw) if matches!(kw.as_str(), "struct" | "union" | "enum") => {
                    if explicit_ty.is_some() || !type_words.is_empty() {
                        break;
                    }
                    let composite_ty = self.parse_composite_specifier(lib)?;
                    explicit_ty = Some(composite_ty);
                }
                Tok::Ident(ref kw) if is_builtin_type_keyword(kw) => {
                    if explicit_ty.is_some() {
                        break;
                    }
                    self.pos += 1;
                    type_words.push(kw.clone());
                }
                Tok::Ident(ref id) => {
                    if explicit_ty.is_some() || !type_words.is_empty() {
                        break;
                    }
                    // Identifier is the type name if followed by another identifier, `*`, `(`, `[`, `,`, `)`, `;`, or EOF (in type_expr).
                    let next_starts_declarator_or_end = match self.peek_at(1) {
                        Some(
                            Tok::Ident(_)
                            | Tok::Star
                            | Tok::LParen
                            | Tok::LBracket
                            | Tok::Comma
                            | Tok::RParen
                            | Tok::Semi
                            | Tok::Colon,
                        ) => true,
                        None => allow_type_expr,
                        _ => false,
                    };
                    if next_starts_declarator_or_end {
                        self.pos += 1;
                        explicit_ty = Some(resolve_single_type_name(id));
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }

        specs.ty = if let Some(mut ty) = explicit_ty {
            if let TypeKind::Struct { packed, align, .. } = &mut ty {
                if specs.packed {
                    *packed = true;
                }
                if let Some(al) = specs.align {
                    *align = Some((*align).map_or(al, |a| a.max(al)));
                }
            }
            ty
        } else if !type_words.is_empty() {
            resolve_type_words(&type_words)?
        } else {
            return Err("Missing C type specifier.".into());
        };
        Ok(specs)
    }

    fn parse_attribute(&mut self) -> Result<AttrMod, String> {
        let mut out = AttrMod::default();
        let Some(Tok::Ident(kw)) = self.next().cloned() else {
            return Ok(out);
        };
        if !self.eat(&Tok::LParen) {
            return Ok(out);
        }
        if kw == "_Alignas" {
            if let Ok(val) = self.parse_const_expr() {
                out.align = u64::try_from(val).ok().filter(|&v| v > 0);
            } else {
                self.skip_balanced_parens_inner();
            }
            let _ = self.eat(&Tok::RParen);
            return Ok(out);
        }
        let is_double_paren = kw == "__attribute__" && self.eat(&Tok::LParen);
        let mut depth = 1usize;
        while !self.at_eof() && depth > 0 {
            match self.peek().cloned() {
                Some(Tok::LParen) => {
                    self.pos += 1;
                    depth += 1;
                }
                Some(Tok::RParen) => {
                    self.pos += 1;
                    depth -= 1;
                }
                Some(Tok::Ident(name)) => {
                    self.pos += 1;
                    match name.as_str() {
                        "packed" | "__packed__" => out.packed = true,
                        "noreturn" | "__noreturn__" => out.noreturn = true,
                        "aligned" | "__aligned__" | "align" => {
                            if self.eat(&Tok::LParen) {
                                if let Ok(v) = self.parse_const_expr() {
                                    out.align = u64::try_from(v).ok().filter(|&a| a > 0);
                                }
                                // consume until matching ')'
                                let mut d = 1usize;
                                while !self.at_eof() && d > 0 {
                                    match self.next() {
                                        Some(Tok::LParen) => d += 1,
                                        Some(Tok::RParen) => d -= 1,
                                        _ => {}
                                    }
                                }
                            }
                        }
                        other => {
                            if let Some(conv) = calling_conv_from_kw(other) {
                                out.convention = Some(conv);
                            }
                        }
                    }
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        if is_double_paren {
            let _ = self.eat(&Tok::RParen);
        }
        Ok(out)
    }

    fn skip_balanced_parens_inner(&mut self) {
        let mut depth = 1usize;
        while !self.at_eof() && depth > 0 {
            match self.peek() {
                Some(Tok::LParen) => {
                    self.pos += 1;
                    depth += 1;
                }
                Some(Tok::RParen) => {
                    depth -= 1;
                    if depth > 0 {
                        self.pos += 1;
                    }
                }
                _ => self.pos += 1,
            }
        }
    }

    fn parse_composite_specifier(&mut self, lib: &mut TypeLibrary) -> Result<TypeKind, String> {
        let Some(Tok::Ident(kind_kw)) = self.next().cloned() else {
            return Err("Expected struct/union/enum keyword.".into());
        };
        let mut attr = AttrMod::default();
        while matches!(self.peek(), Some(Tok::Ident(s)) if s == "__attribute__" || s == "__declspec" || s == "_Alignas")
        {
            let a = self.parse_attribute()?;
            attr.packed |= a.packed;
            if let Some(al) = a.align {
                attr.align = Some(attr.align.map_or(al, |cur| cur.max(al)));
            }
        }

        let tag = if let Some(Tok::Ident(id)) = self.peek().cloned() {
            if id != "__attribute__" && id != "__declspec" {
                self.pos += 1;
                Some(id)
            } else {
                None
            }
        } else {
            None
        };

        while matches!(self.peek(), Some(Tok::Ident(s)) if s == "__attribute__" || s == "__declspec" || s == "_Alignas")
        {
            let a = self.parse_attribute()?;
            attr.packed |= a.packed;
            if let Some(al) = a.align {
                attr.align = Some(attr.align.map_or(al, |cur| cur.max(al)));
            }
        }

        if !self.eat(&Tok::LBrace) {
            let tag_name = tag.ok_or_else(|| format!("Anonymous `{kind_kw}` without body."))?;
            return Ok(TypeKind::Named(tag_name));
        }

        let mut ty = if kind_kw == "enum" {
            let mut variants = Vec::new();
            let mut next_val: i128 = 0;
            while !self.at_eof() && self.peek() != Some(&Tok::RBrace) {
                let Some(Tok::Ident(vname)) = self.next().cloned() else {
                    return Err("Expected enumerator identifier in `enum`.".into());
                };
                if self.eat(&Tok::Eq) {
                    next_val = self.parse_const_expr()?;
                }
                variants.push((vname, next_val));
                next_val = next_val.saturating_add(1);
                let _ = self.eat(&Tok::Comma);
            }
            if !self.eat(&Tok::RBrace) {
                return Err("Unterminated `enum` definition.".into());
            }
            TypeKind::Enum {
                bits: 32,
                signed: true,
                variants,
            }
        } else {
            let mut fields = Vec::new();
            let mut anon_idx = 0usize;
            while !self.at_eof() && self.peek() != Some(&Tok::RBrace) {
                self.consume_pragmas();
                while self.eat(&Tok::Semi) {
                    self.consume_pragmas();
                }
                if self.peek() == Some(&Tok::RBrace) {
                    break;
                }
                let fspecs = self.parse_decl_specs(lib, false)?;
                // Handle anonymous nested struct/union member (`struct { ... };`)
                if self.eat(&Tok::Semi) {
                    if matches!(fspecs.ty, TypeKind::Struct { .. } | TypeKind::Union { .. }) {
                        fields.push(Field {
                            name: format!("anon_{anon_idx}"),
                            ty: fspecs.ty,
                            offset: None,
                            bit_width: None,
                            align: fspecs.align,
                        });
                        anon_idx += 1;
                    }
                    continue;
                }
                loop {
                    if self.eat(&Tok::Colon) {
                        // Unnamed bitfield (`uint32_t : 0;` or `: 5`)
                        let bits = self.parse_const_expr()?;
                        let bit_width = u16::try_from(bits)
                            .map_err(|_| format!("Invalid bitfield width `{bits}`."))?;
                        let explicit_offset = self.parse_optional_offset_tag()?;
                        fields.push(Field {
                            name: format!("_pad_bits_{}", fields.len()),
                            ty: fspecs.ty.clone(),
                            offset: explicit_offset,
                            bit_width: Some(bit_width),
                            align: fspecs.align,
                        });
                    } else {
                        let (mut fty, fname_opt, decl_align) =
                            self.parse_declarator(fspecs.ty.clone(), fspecs.convention, false)?;
                        if let Some(al) = decl_align
                            && let TypeKind::Struct { align, .. } = &mut fty
                        {
                            *align = Some((*align).map_or(al, |a| a.max(al)));
                        }
                        let bit_width = if self.eat(&Tok::Colon) {
                            let bits = self.parse_const_expr()?;
                            Some(
                                u16::try_from(bits)
                                    .map_err(|_| format!("Invalid bitfield width `{bits}`."))?,
                            )
                        } else {
                            None
                        };
                        let explicit_offset = self.parse_optional_offset_tag()?;
                        let fname = fname_opt.unwrap_or_else(|| {
                            let name = format!("anon_{anon_idx}");
                            anon_idx += 1;
                            name
                        });
                        fields.push(Field {
                            name: fname,
                            ty: fty,
                            offset: explicit_offset,
                            bit_width,
                            align: decl_align.or(fspecs.align),
                        });
                    }
                    if self.eat(&Tok::Comma) {
                        continue;
                    }
                    break;
                }
                if !self.eat(&Tok::Semi) && self.peek() != Some(&Tok::RBrace) {
                    return Err("Missing `;` after struct/union field.".into());
                }
            }
            if !self.eat(&Tok::RBrace) {
                return Err("Unterminated `struct`/`union` definition.".into());
            }
            if kind_kw == "union" {
                TypeKind::Union { fields }
            } else {
                TypeKind::Struct {
                    fields,
                    packed: attr.packed,
                    pack: self.current_pack,
                    align: attr.align,
                }
            }
        };

        // Trailing `__attribute__((...))` after closing `}`
        while matches!(self.peek(), Some(Tok::Ident(s)) if s == "__attribute__" || s == "__declspec")
        {
            let post = self.parse_attribute()?;
            if let TypeKind::Struct { packed, align, .. } = &mut ty {
                if post.packed {
                    *packed = true;
                }
                if let Some(al) = post.align {
                    *align = Some((*align).map_or(al, |a| a.max(al)));
                }
            }
        }

        if let Some(tag_name) = tag {
            lib.insert(tag_name, ty.clone());
        }
        Ok(ty)
    }

    fn parse_optional_offset_tag(&mut self) -> Result<Option<u64>, String> {
        if !self.eat(&Tok::At) {
            return Ok(None);
        }
        let off = self.parse_const_expr()?;
        let off_u64 = u64::try_from(off).map_err(|_| format!("Negative offset `{off}`."))?;
        Ok(Some(off_u64))
    }

    fn parse_declarator(
        &mut self,
        mut base_ty: TypeKind,
        mut conv: CallingConvention,
        allow_abstract: bool,
    ) -> Result<(TypeKind, Option<String>, Option<u64>), String> {
        let mut ptr_count = 0usize;
        let mut attr_align = None;
        loop {
            match self.peek().cloned() {
                Some(Tok::Star) => {
                    self.pos += 1;
                    ptr_count += 1;
                    while let Some(Tok::Ident(q)) = self.peek().cloned() {
                        if matches!(
                            q.as_str(),
                            "const" | "volatile" | "restrict" | "__restrict" | "__restrict__"
                        ) {
                            self.pos += 1;
                        } else if is_calling_conv_kw(&q) {
                            self.pos += 1;
                            if let Some(c) = calling_conv_from_kw(&q) {
                                conv = c;
                            }
                        } else {
                            break;
                        }
                    }
                }
                Some(Tok::Ident(ref kw)) if is_calling_conv_kw(kw) => {
                    self.pos += 1;
                    if let Some(c) = calling_conv_from_kw(kw) {
                        conv = c;
                    }
                }
                Some(Tok::Ident(ref kw))
                    if kw == "__attribute__" || kw == "__declspec" || kw == "_Alignas" =>
                {
                    let a = self.parse_attribute()?;
                    if let Some(al) = a.align {
                        attr_align = Some(attr_align.map_or(al, |cur: u64| cur.max(al)));
                    }
                    if let Some(c) = a.convention {
                        conv = c;
                    }
                }
                _ => break,
            }
        }

        // Direct declarator core: identifier, `( inner_declarator )`, or abstract.
        let mut inner_tokens_slice: Option<(usize, usize)> = None;
        let mut direct_name: Option<String> = None;

        if self.peek() == Some(&Tok::LParen) {
            // Distinguish `( inner_declarator )` vs abstract `( params )`
            let is_grouped_declarator = match self.peek_at(1) {
                Some(Tok::Star | Tok::LParen) => true,
                Some(Tok::Ident(kw)) => is_calling_conv_kw(kw),
                _ => false,
            };
            if is_grouped_declarator {
                self.pos += 1; // consume '('
                let start = self.pos;
                let mut depth = 1usize;
                while !self.at_eof() && depth > 0 {
                    match self.next() {
                        Some(Tok::LParen) => depth += 1,
                        Some(Tok::RParen) => depth -= 1,
                        _ => {}
                    }
                }
                if depth != 0 {
                    return Err("Unmatched `(` in C declarator.".into());
                }
                let end = self.pos - 1;
                inner_tokens_slice = Some((start, end));
            }
        } else if let Some(Tok::Ident(id)) = self.peek().cloned()
            && !matches!(id.as_str(), "__attribute__" | "__declspec")
        {
            self.pos += 1;
            direct_name = Some(id);
        }

        // Trailing suffixes: `[N]` and `(params...)`
        let mut suffixes = Vec::new();
        loop {
            match self.peek() {
                Some(Tok::LBracket) => {
                    self.pos += 1;
                    let len = if self.eat(&Tok::RBracket) {
                        0usize
                    } else {
                        let v = self.parse_const_expr()?;
                        if !self.eat(&Tok::RBracket) {
                            return Err("Unmatched `[` in array declarator.".into());
                        }
                        usize::try_from(v).map_err(|_| format!("Invalid array dimension `{v}`."))?
                    };
                    suffixes.push(DeclaratorOp::Array(len));
                }
                Some(Tok::LParen) => {
                    self.pos += 1;
                    let (params, variadic) = self.parse_param_list()?;
                    suffixes.push(DeclaratorOp::Function { params, variadic });
                }
                Some(Tok::Ident(kw)) if kw == "__attribute__" || kw == "__declspec" => {
                    let a = self.parse_attribute()?;
                    if let Some(al) = a.align {
                        attr_align = Some(attr_align.map_or(al, |cur: u64| cur.max(al)));
                    }
                    if let Some(c) = a.convention {
                        conv = c;
                    }
                }
                _ => break,
            }
        }

        // Apply pointer stars to the base/return type first, then outer `[N]` / `(params)` right-to-left.
        for _ in 0..ptr_count {
            base_ty = TypeKind::Pointer(Box::new(base_ty));
        }
        for op in suffixes.into_iter().rev() {
            base_ty = match op {
                DeclaratorOp::Array(len) => TypeKind::Array {
                    elem: Box::new(base_ty),
                    len,
                },
                DeclaratorOp::Function { params, variadic } => {
                    TypeKind::Function(FunctionSignature {
                        convention: conv,
                        return_type: Box::new(base_ty),
                        params,
                        variadic,
                        noreturn: false,
                        format_arg_index: None,
                    })
                }
            };
        }

        if let Some((start, end)) = inner_tokens_slice {
            let mut sub = Parser {
                tokens: &self.tokens[start..end],
                pos: 0,
                pack_stack: Vec::new(),
                current_pack: self.current_pack,
            };
            let (ty, name, inner_align) = sub.parse_declarator(base_ty, conv, allow_abstract)?;
            if !sub.at_eof() {
                return Err("Unexpected trailing tokens inside parenthesized declarator.".into());
            }
            let merged_align = match (attr_align, inner_align) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            return Ok((ty, name, merged_align));
        }

        if !allow_abstract && direct_name.is_none() {
            return Err("Missing identifier in C declarator.".into());
        }
        Ok((base_ty, direct_name, attr_align))
    }

    fn parse_param_list(&mut self) -> Result<(Vec<(String, TypeKind)>, bool), String> {
        let mut params = Vec::new();
        let mut variadic = false;
        if self.eat(&Tok::RParen) {
            return Ok((params, false));
        }
        if self.peek() == Some(&Tok::Ident("void".into())) && self.peek_at(1) == Some(&Tok::RParen)
        {
            self.pos += 2;
            return Ok((params, false));
        }

        loop {
            if self.eat(&Tok::Ellipsis) {
                variadic = true;
                if self.eat(&Tok::Comma) {
                    continue;
                }
                break;
            }
            let mut dummy = TypeLibrary::default();
            let specs = self.parse_decl_specs(&mut dummy, true)?;
            let (mut pty, pname, _) = self.parse_declarator(specs.ty, specs.convention, true)?;
            // In C parameter lists, `T arr[N]` decays to `T *arr`.
            if let TypeKind::Array { elem, .. } = pty {
                pty = TypeKind::Pointer(elem);
            }
            let name = pname.unwrap_or_else(|| format!("arg{}", params.len()));
            params.push((name, pty));
            if self.eat(&Tok::Comma) {
                continue;
            }
            break;
        }
        if !self.eat(&Tok::RParen) {
            return Err("Unterminated function parameter list.".into());
        }
        Ok((params, variadic))
    }

    fn parse_const_expr(&mut self) -> Result<i128, String> {
        self.parse_bit_or()
    }

    fn parse_bit_or(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_bit_xor()?;
        while self.eat(&Tok::Pipe) {
            lhs |= self.parse_bit_xor()?;
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_bit_and()?;
        while self.eat(&Tok::Caret) {
            lhs ^= self.parse_bit_and()?;
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_shift()?;
        while self.eat(&Tok::Amp) {
            lhs &= self.parse_shift()?;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat(&Tok::Shl) {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shl(u32::try_from(rhs).unwrap_or(0));
            } else if self.eat(&Tok::Shr) {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shr(u32::try_from(rhs).unwrap_or(0));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat(&Tok::Plus) {
                lhs = lhs.saturating_add(self.parse_mul()?);
            } else if self.eat(&Tok::Minus) {
                lhs = lhs.saturating_sub(self.parse_mul()?);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat(&Tok::Star) {
                lhs = lhs.saturating_mul(self.parse_unary()?);
            } else if self.eat(&Tok::Slash) {
                let rhs = self.parse_unary()?;
                if rhs == 0 {
                    return Err("Division by zero in C constant expression.".into());
                }
                lhs /= rhs;
            } else if self.eat(&Tok::Percent) {
                let rhs = self.parse_unary()?;
                if rhs == 0 {
                    return Err("Modulo by zero in C constant expression.".into());
                }
                lhs %= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128, String> {
        if self.eat(&Tok::Minus) {
            return Ok(-self.parse_unary()?);
        }
        if self.eat(&Tok::Plus) {
            return self.parse_unary();
        }
        if self.eat(&Tok::Tilde) {
            return Ok(!self.parse_unary()?);
        }
        if self.eat(&Tok::LParen) {
            let v = self.parse_const_expr()?;
            if !self.eat(&Tok::RParen) {
                return Err("Unmatched `(` in constant expression.".into());
            }
            return Ok(v);
        }
        match self.next().cloned() {
            Some(Tok::Int(v)) => Ok(v),
            other => Err(format!(
                "Expected integer constant expression, found `{other:?}`."
            )),
        }
    }
}

fn is_calling_conv_kw(kw: &str) -> bool {
    matches!(
        kw,
        "__cdecl"
            | "_cdecl"
            | "__stdcall"
            | "_stdcall"
            | "__fastcall"
            | "_fastcall"
            | "__thiscall"
            | "_thiscall"
            | "__vectorcall"
            | "_vectorcall"
            | "WINAPI"
            | "APIENTRY"
            | "CALLBACK"
            | "NTAPI"
            | "WSAAPI"
    )
}

fn calling_conv_from_kw(kw: &str) -> Option<CallingConvention> {
    match kw {
        "__cdecl" | "_cdecl" | "cdecl" => Some(CallingConvention::Cdecl),
        "__stdcall" | "_stdcall" | "stdcall" | "WINAPI" | "APIENTRY" | "CALLBACK" | "NTAPI"
        | "WSAAPI" => Some(CallingConvention::Stdcall),
        "__fastcall" | "_fastcall" | "fastcall" => Some(CallingConvention::Fastcall),
        "__thiscall" | "_thiscall" | "thiscall" => Some(CallingConvention::Thiscall),
        "__vectorcall" | "_vectorcall" | "vectorcall" => Some(CallingConvention::Vectorcall),
        _ => None,
    }
}

fn is_builtin_type_keyword(kw: &str) -> bool {
    matches!(
        kw,
        "void"
            | "bool"
            | "_Bool"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "float"
            | "double"
    )
}

fn resolve_single_type_name(name: &str) -> TypeKind {
    match name {
        "int8_t" => TypeKind::Int {
            bits: 8,
            signed: true,
        },
        "uint8_t" => TypeKind::Int {
            bits: 8,
            signed: false,
        },
        "int16_t" => TypeKind::Int {
            bits: 16,
            signed: true,
        },
        "uint16_t" => TypeKind::Int {
            bits: 16,
            signed: false,
        },
        "int32_t" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "uint32_t" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "int64_t" | "ssize_t" | "isize" | "intptr_t" | "ptrdiff_t" | "off_t" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        "uint64_t" | "size_t" | "usize" | "uintptr_t" => TypeKind::Int {
            bits: 64,
            signed: false,
        },
        other => TypeKind::Named(other.to_owned()),
    }
}

fn resolve_type_words(words: &[String]) -> Result<TypeKind, String> {
    let refs: Vec<&str> = words.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["void"] => Ok(TypeKind::Void),
        ["bool" | "_Bool"] => Ok(TypeKind::Bool),
        ["char"] | ["signed", "char"] => Ok(TypeKind::Int {
            bits: 8,
            signed: true,
        }),
        ["unsigned", "char"] => Ok(TypeKind::Int {
            bits: 8,
            signed: false,
        }),
        ["short"] | ["short", "int"] | ["signed", "short"] | ["signed", "short", "int"] => {
            Ok(TypeKind::Int {
                bits: 16,
                signed: true,
            })
        }
        ["unsigned", "short"] | ["unsigned", "short", "int"] => Ok(TypeKind::Int {
            bits: 16,
            signed: false,
        }),
        ["int"] | ["signed"] | ["signed", "int"] => Ok(TypeKind::Int {
            bits: 32,
            signed: true,
        }),
        ["unsigned"] | ["unsigned", "int"] => Ok(TypeKind::Int {
            bits: 32,
            signed: false,
        }),
        ["long"]
        | ["long", "int"]
        | ["signed", "long"]
        | ["signed", "long", "int"]
        | ["long", "long"]
        | ["long", "long", "int"]
        | ["signed", "long", "long"]
        | ["signed", "long", "long", "int"] => Ok(TypeKind::Int {
            bits: 64,
            signed: true,
        }),
        ["unsigned", "long"]
        | ["unsigned", "long", "int"]
        | ["unsigned", "long", "long"]
        | ["unsigned", "long", "long", "int"] => Ok(TypeKind::Int {
            bits: 64,
            signed: false,
        }),
        ["float"] => Ok(TypeKind::Float { bits: 32 }),
        ["double"] | ["long", "double"] => Ok(TypeKind::Float { bits: 64 }),
        _ => Err(format!("Unrecognized C type `{}`.", refs.join(" "))),
    }
}

fn parse_int_literal(text: &str) -> Result<i128, String> {
    let t = text.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex literal `{text}`."))
    } else if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        i128::from_str_radix(bin, 2).map_err(|_| format!("Invalid binary literal `{text}`."))
    } else if t.len() > 1 && t.starts_with('0') && t.bytes().all(|b| b.is_ascii_digit()) {
        i128::from_str_radix(&t[1..], 8).map_err(|_| format!("Invalid octal literal `{text}`."))
    } else {
        t.parse::<i128>()
            .map_err(|_| format!("Invalid integer literal `{text}`."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::compute_layout;

    #[test]
    fn parses_c_header_structs_enums_prototypes_and_computes_abi_layout() {
        let header = r#"
            /* Telemetry packet definitions */
            typedef struct Packet {
                uint8_t tag;
                uint32_t seq;
                const char *payload;
                uint8_t mac[16];
            } Packet;

            enum Status {
                STATUS_OK = 0,
                STATUS_ERR = 0x10,
                STATUS_TIMEOUT
            };

            int summarize_readings(const int *samples, unsigned int count);
        "#;

        let mut lib = TypeLibrary::default();
        let added = lib.load_c_header(header).unwrap();
        assert!(added >= 3);

        let layout = compute_layout(lib.get("Packet").unwrap(), &lib, 8).unwrap();
        // tag @ 0 (1B), pad 3B, seq @ 4 (4B), payload @ 8 (8B), mac @ 16 (16B) => total 32B align 8
        assert_eq!(layout.size, 32);
        assert_eq!(layout.align, 8);
        assert_eq!(layout.fields[0].offset, 0);
        assert_eq!(layout.fields[1].offset, 4);
        assert_eq!(layout.fields[2].offset, 8);
        assert_eq!(layout.fields[3].offset, 16);

        let sig = lib.get_function("_summarize_readings").unwrap();
        assert_eq!(sig.params.len(), 2);
        assert_eq!(sig.params[0].0, "samples");
        assert_eq!(sig.params[1].0, "count");
    }

    #[test]
    fn parses_bitfields_fn_pointers_nested_structs_and_sparse_offsets() {
        let header = r#"
            typedef struct VTableHost {
                uint32_t flags : 5;
                uint32_t mode : 3;
                uint32_t big_bits : 28;
                int (*eval)(void *ctx, int a, int b);
                struct {
                    uint16_t lo;
                    uint16_t hi;
                } pair;
                union {
                    uint32_t as_u32;
                    float as_f32;
                } val;
                uint64_t magic @0x48;
            } VTableHost;
        "#;

        let mut lib = TypeLibrary::default();
        lib.load_c_header(header).unwrap();
        let ty = lib.get("VTableHost").expect("VTableHost missing");
        let layout = compute_layout(ty, &lib, 8).unwrap();

        assert_eq!(layout.fields[0].offset, 0);
        assert_eq!(layout.fields[0].bit_offset, Some(0));
        assert_eq!(layout.fields[0].bit_width, Some(5));
        assert_eq!(layout.fields[1].offset, 0);
        assert_eq!(layout.fields[1].bit_offset, Some(5));
        assert_eq!(layout.fields[1].bit_width, Some(3));
        assert_eq!(layout.fields[2].offset, 4);
        assert_eq!(layout.fields[2].bit_offset, Some(0));
        assert_eq!(layout.fields[2].bit_width, Some(28));
        assert_eq!(layout.fields[3].name, "eval");
        assert_eq!(layout.fields[3].offset, 8);
        assert_eq!(layout.fields[3].size, 8);
        assert_eq!(layout.fields[4].name, "pair");
        assert_eq!(layout.fields[4].offset, 16);
        assert_eq!(layout.fields[4].size, 4);
        assert_eq!(layout.fields[5].name, "val");
        assert_eq!(layout.fields[5].offset, 20);
        assert_eq!(layout.fields[5].size, 4);
        assert_eq!(layout.fields[6].name, "magic");
        assert_eq!(layout.fields[6].offset, 0x48);
        assert_eq!(layout.size, 0x50);

        let fn_ptr = parse_type_expr("int (*)(void *, size_t)").unwrap();
        assert!(
            matches!(fn_ptr, TypeKind::Pointer(inner) if matches!(*inner, TypeKind::Function(_)))
        );

        let inline_struct = parse_type_expr("struct { uint16_t lo; uint16_t hi; }").unwrap();
        assert_eq!(compute_layout(&inline_struct, &lib, 8).unwrap().size, 4);
        let inline_union = parse_type_expr("union { uint32_t i; float f; }").unwrap();
        assert_eq!(compute_layout(&inline_union, &lib, 8).unwrap().size, 4);
    }

    #[test]
    fn parses_pragma_pack_attributes_nested_fn_ptrs_and_multi_aliases() {
        let header = r#"
            #define MY_MACRO(x) \
                ((x) + 1)

            #pragma pack(push, 1)
            typedef struct PackedHdr {
                uint8_t tag;
                uint64_t id;
            } PackedHdr, *PPackedHdr;
            #pragma pack(pop)

            struct AlignedBuf {
                uint8_t kind;
                uint32_t val __attribute__((aligned(16)));
            } __attribute__((aligned(32)));

            int register_cb(void *ctx, int (*cb)(void *user, int a, int b));
        "#;

        let mut lib = TypeLibrary::default();
        lib.load_c_header(header).unwrap();

        let packed_layout = compute_layout(lib.get("PackedHdr").unwrap(), &lib, 8).unwrap();
        assert_eq!(packed_layout.size, 9);
        assert_eq!(packed_layout.align, 1);
        assert_eq!(packed_layout.fields[1].offset, 1);
        assert!(matches!(lib.get("PPackedHdr"), Some(TypeKind::Pointer(_))));

        let aligned_layout = compute_layout(lib.get("AlignedBuf").unwrap(), &lib, 8).unwrap();
        assert_eq!(aligned_layout.fields[1].offset, 16);
        assert_eq!(aligned_layout.align, 32);
        assert_eq!(aligned_layout.size, 32);

        let sig = lib.get_function("register_cb").unwrap();
        assert_eq!(sig.params.len(), 2);
        assert_eq!(sig.params[1].0, "cb");
        assert!(matches!(
            sig.params[1].1,
            TypeKind::Pointer(ref f) if matches!(&**f, TypeKind::Function(fs) if fs.params.len() == 3)
        ));
    }
}
