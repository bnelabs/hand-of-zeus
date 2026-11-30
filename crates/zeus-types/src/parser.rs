//! Pure-Rust C header & declaration parser supporting `struct`, `union`, `enum`,
//! `typedef`, pointers, arrays, and function prototypes.

use crate::{CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary};

pub fn parse_c_declarations(source: &str) -> Result<TypeLibrary, String> {
    let cleaned = strip_comments(source);
    let mut lib = TypeLibrary::default();
    let mut rest = cleaned.as_str().trim();

    while !rest.is_empty() {
        if rest.starts_with('#') {
            rest = rest.split_once('\n').map_or("", |(_, after)| after).trim();
            continue;
        }
        let (decl, next) = take_declaration(rest)?;
        let decl = decl.trim();
        if !decl.is_empty() {
            parse_single_declaration(decl, &mut lib)?;
        }
        rest = next.trim();
    }

    Ok(lib)
}

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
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

fn take_declaration(input: &str) -> Result<(&str, &str), String> {
    let mut depth = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => {
                return Ok((&input[..idx], &input[idx + 1..]));
            }
            _ => {}
        }
    }
    Err("Unterminated C declaration (missing `;`).".into())
}

fn parse_single_declaration(decl: &str, lib: &mut TypeLibrary) -> Result<(), String> {
    if let Some(after_td) = decl.strip_prefix("typedef")
        && after_td.starts_with(char::is_whitespace)
    {
        let body = after_td.trim();
        if let Some(open) = body.find('{')
            && let Some(close) = body.rfind('}')
        {
            let prefix = body[..open].trim();
            let inner = &body[open + 1..close];
            let alias = body[close + 1..].trim();
            let ty = parse_composite(prefix, inner)?;
            if !alias.is_empty() {
                lib.insert(alias, ty.clone());
            }
            if let Some(tag) = composite_tag(prefix) {
                lib.insert(tag, ty);
            }
            return Ok(());
        }
        let (ty, name) = parse_typed_declarator(body)?;
        lib.insert(name, ty);
        return Ok(());
    }

    if (decl.starts_with("struct ") || decl.starts_with("union ") || decl.starts_with("enum "))
        && let Some(open) = decl.find('{')
        && let Some(close) = decl.rfind('}')
    {
        let prefix = decl[..open].trim();
        let inner = &decl[open + 1..close];
        let ty = parse_composite(prefix, inner)?;
        if let Some(tag) = composite_tag(prefix) {
            lib.insert(tag, ty);
        }
        return Ok(());
    }

    // Function prototype: `ret_type name(params...)`
    if let Some(open_paren) = decl.find('(')
        && let Some(close_paren) = decl.rfind(')')
        && close_paren > open_paren
    {
        let head = decl[..open_paren].trim();
        let params_str = decl[open_paren + 1..close_paren].trim();
        let (ret_type, func_name) = parse_typed_declarator(head)?;
        let mut params = Vec::new();
        let mut variadic = false;
        if !params_str.is_empty() && params_str != "void" {
            for (idx, param) in params_str.split(',').enumerate() {
                let p = param.trim();
                if p == "..." {
                    variadic = true;
                    continue;
                }
                if let Ok((pty, pname)) = parse_typed_declarator(p) {
                    params.push((pname, pty));
                } else {
                    params.push((format!("arg{idx}"), parse_type_expr(p)?));
                }
            }
        }
        lib.insert_function(
            func_name,
            FunctionSignature {
                convention: CallingConvention::Unknown,
                return_type: Box::new(ret_type),
                params,
                variadic,
            },
        );
        return Ok(());
    }

    Err(format!("Unsupported C declaration: `{decl}`"))
}

fn composite_tag(prefix: &str) -> Option<String> {
    let tokens: Vec<&str> = prefix
        .split_whitespace()
        .filter(|t| !t.starts_with("__attribute__") && *t != "packed")
        .collect();
    tokens.get(1).map(|s| (*s).to_owned())
}

fn split_top_level_fields(inner: &str) -> Result<Vec<&str>, String> {
    let mut fields = Vec::new();
    let mut depth_brace = 0usize;
    let mut depth_paren = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '{' => depth_brace += 1,
            '}' => {
                if depth_brace == 0 {
                    return Err("Unmatched `}` in composite type.".into());
                }
                depth_brace -= 1;
            }
            '(' => depth_paren += 1,
            ')' => {
                if depth_paren == 0 {
                    return Err("Unmatched `)` in composite type.".into());
                }
                depth_paren -= 1;
            }
            ';' if depth_brace == 0 && depth_paren == 0 => {
                let piece = inner[start..idx].trim();
                if !piece.is_empty() {
                    fields.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        fields.push(tail);
    }
    Ok(fields)
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth_paren = 0usize;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            ',' if depth_paren == 0 => {
                parts.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn extract_offset_tag(raw: &str) -> Result<(&str, Option<u64>), String> {
    if let Some((before, after)) = raw.rsplit_once('@') {
        let off = parse_int_literal(after.trim())?;
        let off_u64 = u64::try_from(off).map_err(|_| format!("Negative offset `{after}`."))?;
        return Ok((before.trim(), Some(off_u64)));
    }
    Ok((raw.trim(), None))
}

fn parse_composite(prefix: &str, inner: &str) -> Result<TypeKind, String> {
    let packed = prefix.contains("packed");
    if prefix.starts_with("enum") {
        let mut variants = Vec::new();
        let mut next_val: i128 = 0;
        for entry in inner.split(',') {
            let e = entry.trim();
            if e.is_empty() {
                continue;
            }
            if let Some((name, val)) = e.split_once('=') {
                let parsed = parse_int_literal(val.trim())?;
                variants.push((name.trim().to_owned(), parsed));
                next_val = parsed + 1;
            } else {
                variants.push((e.to_owned(), next_val));
                next_val += 1;
            }
        }
        return Ok(TypeKind::Enum {
            bits: 32,
            signed: true,
            variants,
        });
    }

    let mut fields = Vec::new();
    for (idx, raw_field) in split_top_level_fields(inner)?.into_iter().enumerate() {
        let (f, explicit_offset) = extract_offset_tag(raw_field)?;
        if f.is_empty() {
            continue;
        }
        // Nested inline `struct { ... } name;` or `union { ... } name;`
        if (f.starts_with("struct") || f.starts_with("union"))
            && let Some(open) = f.find('{')
            && let Some(close) = f.rfind('}')
        {
            let nested_prefix = f[..open].trim();
            let nested_inner = &f[open + 1..close];
            let nested_ty = parse_composite(nested_prefix, nested_inner)?;
            let tail = f[close + 1..].trim();
            let (ty, name) = if tail.is_empty() {
                (nested_ty, format!("anon_{idx}"))
            } else {
                apply_declarator_suffix(nested_ty, tail)?
            };
            fields.push(Field {
                name,
                ty,
                offset: explicit_offset,
                bit_width: None,
            });
            continue;
        }

        // Bitfield declarator: `uint32_t flags : 5` or `uint32_t : 0`
        if let Some((lhs, rhs)) = f.rsplit_once(':')
            && !lhs.contains('(')
        {
            let bits = parse_int_literal(rhs.trim())?;
            let bit_width =
                u16::try_from(bits).map_err(|_| format!("Invalid bitfield width `{rhs}`."))?;
            let lhs = lhs.trim();
            let (ty, name) = match parse_typed_declarator(lhs) {
                Ok(pair) => pair,
                Err(_) => (parse_type_expr(lhs)?, format!("_pad_bits_{idx}")),
            };
            fields.push(Field {
                name,
                ty,
                offset: explicit_offset,
                bit_width: Some(bit_width),
            });
            continue;
        }

        let (ty, name) = parse_typed_declarator(f)?;
        fields.push(Field {
            name,
            ty,
            offset: explicit_offset,
            bit_width: None,
        });
    }

    if prefix.starts_with("union") {
        Ok(TypeKind::Union { fields })
    } else {
        Ok(TypeKind::Struct { fields, packed })
    }
}

fn apply_declarator_suffix(mut base: TypeKind, tail: &str) -> Result<(TypeKind, String), String> {
    let mut s = tail.trim();
    while let Some(rest) = s.strip_prefix('*') {
        base = TypeKind::Pointer(Box::new(base));
        s = rest.trim();
    }
    let (without_arr, array_len) = if let Some(open) = s.rfind('[')
        && s.ends_with(']')
    {
        let len = parse_int_literal(&s[open + 1..s.len() - 1])? as usize;
        (s[..open].trim(), Some(len))
    } else {
        (s, None)
    };
    if let Some(len) = array_len {
        base = TypeKind::Array {
            elem: Box::new(base),
            len,
        };
    }
    let name = if without_arr.is_empty() {
        "field".into()
    } else {
        without_arr.to_owned()
    };
    Ok((base, name))
}

fn parse_function_params(params_str: &str) -> Result<(Vec<(String, TypeKind)>, bool), String> {
    let mut params = Vec::new();
    let mut variadic = false;
    let p_trimmed = params_str.trim();
    if !p_trimmed.is_empty() && p_trimmed != "void" {
        for (idx, param) in split_top_level_commas(p_trimmed).into_iter().enumerate() {
            let p = param.trim();
            if p == "..." {
                variadic = true;
                continue;
            }
            if let Ok((pty, pname)) = parse_typed_declarator(p) {
                params.push((pname, pty));
            } else {
                params.push((format!("arg{idx}"), parse_type_expr(p)?));
            }
        }
    }
    Ok((params, variadic))
}

fn try_parse_fn_ptr(input: &str) -> Option<Result<(TypeKind, String), String>> {
    // Pattern: `<ret_type> (*[const] <name>[[N]])(<params>)` or `<ret_type> (*)(<params>)`
    let star_paren = input.find("(*")?;
    let mut depth = 1usize;
    let mut close_ptr = None;
    for (rel_idx, ch) in input[star_paren + 2..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_ptr = Some(star_paren + 2 + rel_idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_ptr = close_ptr?;
    let after_ptr = input[close_ptr + 1..].trim();
    if !after_ptr.starts_with('(') || !after_ptr.ends_with(')') {
        return None;
    }
    let ret_part = input[..star_paren].trim();
    let mid_part = input[star_paren + 2..close_ptr].trim();
    let params_str = &after_ptr[1..after_ptr.len() - 1];

    let parsed = (|| {
        let ret_type = parse_type_expr(ret_part)?;
        let (params, variadic) = parse_function_params(params_str)?;
        let fn_ptr = TypeKind::Pointer(Box::new(TypeKind::Function(FunctionSignature {
            convention: CallingConvention::Unknown,
            return_type: Box::new(ret_type),
            params,
            variadic,
        })));
        let clean_mid = mid_part
            .strip_prefix("const ")
            .or_else(|| mid_part.strip_prefix("volatile "))
            .unwrap_or(mid_part)
            .trim();
        let (ty, name) = apply_declarator_suffix(fn_ptr, clean_mid)?;
        Ok((ty, name))
    })();
    Some(parsed)
}

fn parse_typed_declarator(input: &str) -> Result<(TypeKind, String), String> {
    let s = input.trim();
    if let Some(res) = try_parse_fn_ptr(s) {
        return res;
    }
    // Handle trailing array `[N]`
    let (without_arr, array_len) = if let Some(open) = s.rfind('[')
        && s.ends_with(']')
    {
        let len_str = s[open + 1..s.len() - 1].trim();
        let len = parse_int_literal(len_str)? as usize;
        (s[..open].trim(), Some(len))
    } else {
        (s, None)
    };

    // Split off trailing identifier name
    let name_start = without_arr
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = without_arr[name_start..].trim();
    if name.is_empty() {
        return Err(format!("Missing identifier in `{input}`."));
    }
    let type_part = without_arr[..name_start].trim();
    if type_part.is_empty() {
        return Err(format!("Missing type specifier in `{input}`."));
    }
    let mut ty = parse_type_expr(type_part)?;
    if let Some(len) = array_len {
        ty = TypeKind::Array {
            elem: Box::new(ty),
            len,
        };
    }
    Ok((ty, name.to_owned()))
}

pub fn parse_type_expr(expr: &str) -> Result<TypeKind, String> {
    let mut trimmed = expr.trim();
    if let Some(res) = try_parse_fn_ptr(trimmed) {
        return res.map(|(ty, _)| ty);
    }
    let mut ptr_depth = 0usize;
    while let Some(rest) = trimmed.strip_suffix('*') {
        ptr_depth += 1;
        trimmed = rest.trim();
    }
    if trimmed.ends_with('}')
        && let Some(brace) = trimmed.find('{')
    {
        let prefix = trimmed[..brace].trim();
        let inner = &trimmed[brace + 1..trimmed.len() - 1];
        if prefix.starts_with("struct") || prefix.starts_with("union") {
            let mut result = parse_composite(prefix, inner)?;
            for _ in 0..ptr_depth {
                result = TypeKind::Pointer(Box::new(result));
            }
            return Ok(result);
        }
    }
    let tokens: Vec<&str> = trimmed
        .split_whitespace()
        .filter(|&t| !matches!(t, "const" | "volatile" | "restrict" | "static" | "extern"))
        .collect();
    let base = match tokens.as_slice() {
        ["void"] => TypeKind::Void,
        ["bool" | "_Bool"] => TypeKind::Bool,
        ["char"] | ["signed", "char"] | ["int8_t"] => TypeKind::Int {
            bits: 8,
            signed: true,
        },
        ["unsigned", "char"] | ["uint8_t"] => TypeKind::Int {
            bits: 8,
            signed: false,
        },
        ["short"] | ["short", "int"] | ["signed", "short"] | ["int16_t"] => TypeKind::Int {
            bits: 16,
            signed: true,
        },
        ["unsigned", "short"] | ["unsigned", "short", "int"] | ["uint16_t"] => TypeKind::Int {
            bits: 16,
            signed: false,
        },
        ["int"] | ["signed"] | ["signed", "int"] | ["int32_t"] => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        ["unsigned"] | ["unsigned", "int"] | ["uint32_t"] => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        ["long"]
        | ["long", "int"]
        | ["long", "long"]
        | ["long", "long", "int"]
        | ["int64_t"]
        | ["ssize_t"]
        | ["isize"]
        | ["intptr_t"] => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        ["unsigned", "long"]
        | ["unsigned", "long", "int"]
        | ["unsigned", "long", "long"]
        | ["uint64_t"]
        | ["size_t"]
        | ["usize"]
        | ["uintptr_t"] => TypeKind::Int {
            bits: 64,
            signed: false,
        },
        ["float"] => TypeKind::Float { bits: 32 },
        ["double"] => TypeKind::Float { bits: 64 },
        ["struct", name] | ["union", name] | ["enum", name] | [name] => {
            TypeKind::Named((*name).to_owned())
        }
        _ => return Err(format!("Unrecognized C type `{expr}`.")),
    };

    let mut result = base;
    for _ in 0..ptr_depth {
        result = TypeKind::Pointer(Box::new(result));
    }
    Ok(result)
}

fn parse_int_literal(text: &str) -> Result<i128, String> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex literal `{text}`."))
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

        // flags (bits 0..5) + mode (bits 5..8) packed into offset 0 (4B),
        // big_bits overflows 32 bits -> starts new uint32_t at offset 4 (4B),
        // eval (8B fn ptr) @ offset 8, pair (4B struct) @ 16, val (4B union) @ 20,
        // magic pinned @ 0x48 (72), aligned size = 80 (0x50).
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
}
