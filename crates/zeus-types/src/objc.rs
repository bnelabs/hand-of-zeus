//! Objective-C runtime method type-encoding parser and signature synthesizer.

use crate::{CallingConvention, FunctionSignature, TypeKind};

fn sanitize_selector_part(raw: &str, fallback_index: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() || trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("a{fallback_index}")
    } else {
        trimmed.to_owned()
    }
}

fn skip_qualifiers_and_digits(s: &str) -> &str {
    s.trim_start_matches(|c: char| {
        matches!(c, 'r' | 'n' | 'N' | 'o' | 'O' | 'R' | 'V' | 'A') || c.is_ascii_digit()
    })
}

fn consume_balanced(s: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&s[idx + 1..]);
            }
        }
    }
    Some("")
}

fn parse_one_type(input: &str, ptr_bits: u16) -> Option<(TypeKind, &str)> {
    let s = skip_qualifiers_and_digits(input);
    let mut chars = s.chars();
    let ch = chars.next()?;
    if !ch.is_ascii() {
        return None;
    }
    let first = ch as u8;
    let rest = chars.as_str();
    match first {
        b'v' => Some((TypeKind::Void, rest)),
        b'B' => Some((TypeKind::Bool, rest)),
        b'c' => Some((
            TypeKind::Int {
                bits: 8,
                signed: true,
            },
            rest,
        )),
        b'C' => Some((
            TypeKind::Int {
                bits: 8,
                signed: false,
            },
            rest,
        )),
        b's' => Some((
            TypeKind::Int {
                bits: 16,
                signed: true,
            },
            rest,
        )),
        b'S' => Some((
            TypeKind::Int {
                bits: 16,
                signed: false,
            },
            rest,
        )),
        b'i' | b'l' => Some((
            TypeKind::Int {
                bits: 32,
                signed: true,
            },
            rest,
        )),
        b'I' | b'L' => Some((
            TypeKind::Int {
                bits: 32,
                signed: false,
            },
            rest,
        )),
        b'q' => Some((
            TypeKind::Int {
                bits: 64,
                signed: true,
            },
            rest,
        )),
        b'Q' => Some((
            TypeKind::Int {
                bits: 64,
                signed: false,
            },
            rest,
        )),
        b'f' => Some((TypeKind::Float { bits: 32 }, rest)),
        b'd' => Some((TypeKind::Float { bits: 64 }, rest)),
        b'D' => Some((TypeKind::Float { bits: 64 }, rest)),
        b'@' => {
            if let Some(after_quote) = rest.strip_prefix('"')
                && let Some(end_quote) = after_quote.find('"')
            {
                let cls_name = &after_quote[..end_quote];
                let after = &after_quote[end_quote + 1..];
                let ty = if cls_name.is_empty() {
                    TypeKind::Pointer(Box::new(TypeKind::Void))
                } else {
                    TypeKind::Pointer(Box::new(TypeKind::Named(cls_name.to_owned())))
                };
                return Some((ty, after));
            }
            if let Some(after_block) = rest.strip_prefix('?') {
                let after = consume_balanced(after_block, b'<', b'>').unwrap_or(after_block);
                return Some((TypeKind::Pointer(Box::new(TypeKind::Void)), after));
            }
            Some((TypeKind::Pointer(Box::new(TypeKind::Void)), rest))
        }
        b'#' | b':' | b'*' => Some((TypeKind::Pointer(Box::new(TypeKind::Void)), rest)),
        b'^' => {
            if let Some((inner, rem)) = parse_one_type(rest, ptr_bits) {
                Some((TypeKind::Pointer(Box::new(inner)), rem))
            } else {
                Some((TypeKind::Pointer(Box::new(TypeKind::Void)), rest))
            }
        }
        b'{' => {
            let rem = consume_balanced(s, b'{', b'}').unwrap_or("");
            Some((
                TypeKind::Int {
                    bits: ptr_bits,
                    signed: false,
                },
                rem,
            ))
        }
        b'(' => {
            let rem = consume_balanced(s, b'(', b')').unwrap_or("");
            Some((
                TypeKind::Int {
                    bits: ptr_bits,
                    signed: false,
                },
                rem,
            ))
        }
        b'[' => {
            let rem = consume_balanced(s, b'[', b']').unwrap_or("");
            Some((TypeKind::Pointer(Box::new(TypeKind::Void)), rem))
        }
        b'?' | b'b' => Some((
            TypeKind::Int {
                bits: ptr_bits,
                signed: false,
            },
            rest,
        )),
        _ => None,
    }
}

/// Parse a single Objective-C type encoding token (e.g. `@`, `q`, `B`, `@"NSString"`).
pub fn parse_objc_type_encoding(encoding: &str, ptr_bits: u16) -> Option<TypeKind> {
    parse_one_type(encoding.trim(), ptr_bits).map(|(ty, _)| ty)
}

/// Parse an Objective-C method type encoding (e.g. `q32@0:8q16d24`) into a `FunctionSignature`.
///
/// For `__objc_stubs` conventions (`ObjcStubArm64` / `ObjcStubX64`), the hidden `_cmd` selector
/// register (`x1` / `rsi`) is pre-loaded by the stub island and omitted from the synthesized parameter list.
pub fn parse_objc_method_signature(
    encoding: &str,
    selector: &str,
    receiver_class: Option<&str>,
    conv: CallingConvention,
    ptr_bits: u16,
) -> Option<FunctionSignature> {
    let mut cur = encoding.trim();
    let (return_type, next) = parse_one_type(cur, ptr_bits)?;
    cur = next;

    let mut raw_params = Vec::new();
    while !cur.is_empty() && raw_params.len() < 16 {
        cur = cur.trim_start_matches(|c: char| c.is_ascii_digit() || c == '+' || c == '-');
        if cur.is_empty() {
            break;
        }
        let Some((ty, rem)) = parse_one_type(cur, ptr_bits) else {
            break;
        };
        raw_params.push(ty);
        cur = rem;
    }

    let is_stub = matches!(
        conv,
        CallingConvention::ObjcStubArm64 | CallingConvention::ObjcStubX64
    );
    let self_ty = receiver_class
        .filter(|c| !c.is_empty())
        .map(|cls| TypeKind::Pointer(Box::new(TypeKind::Named(cls.to_owned()))))
        .unwrap_or_else(|| {
            raw_params
                .first()
                .cloned()
                .unwrap_or_else(|| TypeKind::Pointer(Box::new(TypeKind::Void)))
        });

    let mut params = vec![("self".to_owned(), self_ty)];
    if !is_stub && raw_params.len() >= 2 {
        params.push(("_cmd".to_owned(), raw_params[1].clone()));
    }

    let sel_parts: Vec<&str> = selector.split(':').collect();
    for (arg_idx, ty) in raw_params.into_iter().skip(2).enumerate() {
        let label = sel_parts
            .get(arg_idx)
            .map(|part| sanitize_selector_part(part, arg_idx))
            .unwrap_or_else(|| format!("a{arg_idx}"));
        let final_name = if params.iter().any(|(existing, _)| existing == &label) {
            format!("{label}_{arg_idx}")
        } else {
            label
        };
        params.push((final_name, ty));
    }

    Some(FunctionSignature {
        convention: conv,
        return_type: Box::new(return_type),
        params,
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    })
}

/// Synthesize a fallback `__objc_stubs` `objc_msgSend$<selector>` signature purely from colon count
/// when no exact Objective-C method type encoding was discovered.
pub fn synthesize_objc_stub_signature_from_selector(
    selector: &str,
    conv: CallingConvention,
    ptr_bits: u16,
) -> FunctionSignature {
    let bits = ptr_bits.max(32);
    let mut params = vec![(
        "self".to_owned(),
        TypeKind::Pointer(Box::new(TypeKind::Void)),
    )];
    let argc = selector.matches(':').count().min(6);
    let sel_parts: Vec<&str> = selector.split(':').collect();
    for i in 0..argc {
        let label = sel_parts
            .get(i)
            .map(|part| sanitize_selector_part(part, i))
            .unwrap_or_else(|| format!("a{i}"));
        let final_name = if params.iter().any(|(existing, _)| existing == &label) {
            format!("{label}_{i}")
        } else {
            label
        };
        params.push((
            final_name,
            TypeKind::Int {
                bits,
                signed: false,
            },
        ));
    }
    FunctionSignature {
        convention: conv,
        return_type: Box::new(TypeKind::Int {
            bits,
            signed: false,
        }),
        params,
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    }
}

/// Parse an Objective-C block signature encoding (e.g. `q24@?0q8q16`) into a `FunctionSignature`.
/// Parameter 0 is the block literal pointer (`block: BlockLiteral_* *`) with NO hidden `_cmd`.
pub fn parse_objc_block_signature(
    encoding: &str,
    block_struct_name: Option<&str>,
    conv: CallingConvention,
    ptr_bits: u16,
) -> Option<FunctionSignature> {
    let mut cur = encoding.trim();
    let (return_type, next) = parse_one_type(cur, ptr_bits)?;
    cur = next;

    let mut raw_params = Vec::new();
    while !cur.is_empty() && raw_params.len() < 16 {
        cur = cur.trim_start_matches(|c: char| c.is_ascii_digit() || c == '+' || c == '-');
        if cur.is_empty() {
            break;
        }
        let Some((ty, rem)) = parse_one_type(cur, ptr_bits) else {
            break;
        };
        raw_params.push(ty);
        cur = rem;
    }

    let block_ty = block_struct_name
        .filter(|n| !n.is_empty())
        .map(|n| TypeKind::Pointer(Box::new(TypeKind::Named(n.to_owned()))))
        .unwrap_or_else(|| TypeKind::Pointer(Box::new(TypeKind::Void)));

    let mut params = vec![("block".to_owned(), block_ty)];
    for (idx, ty) in raw_params.into_iter().skip(1).enumerate() {
        params.push((format!("arg{idx}"), ty));
    }

    Some(FunctionSignature {
        convention: conv,
        return_type: Box::new(return_type),
        params,
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AbiLocation, ScalarAbi, TypeLibrary};

    #[test]
    fn parses_objc_method_encodings_for_imps_and_stubs() {
        let imp = parse_objc_method_signature(
            "q32@0:8q16q24",
            "computeWithA:scale:",
            Some("VaultObj"),
            CallingConvention::Aapcs64,
            64,
        )
        .unwrap();
        assert_eq!(
            *imp.return_type,
            TypeKind::Int {
                bits: 64,
                signed: true
            }
        );
        assert_eq!(imp.params.len(), 4);
        assert_eq!(imp.params[0].0, "self");
        assert_eq!(imp.params[1].0, "_cmd");
        assert_eq!(imp.params[2].0, "computeWithA");
        assert_eq!(imp.params[3].0, "scale");

        let void_imp = parse_objc_method_signature(
            "v24@0:8q16",
            "resetBias:",
            Some("VaultObj"),
            CallingConvention::Aapcs64,
            64,
        )
        .unwrap();
        assert_eq!(*void_imp.return_type, TypeKind::Void);
        assert_eq!(void_imp.params.len(), 3);

        let stub = parse_objc_method_signature(
            "B32@0:8q16d24",
            "checkValue:scale:",
            None,
            CallingConvention::ObjcStubArm64,
            64,
        )
        .unwrap();
        assert_eq!(*stub.return_type, TypeKind::Bool);
        assert_eq!(stub.params.len(), 3);
        assert_eq!(stub.params[0].0, "self");
        assert_eq!(stub.params[1].0, "checkValue");
        assert_eq!(stub.params[2].0, "scale");

        let lib = TypeLibrary::default();
        let abi = ScalarAbi::classify(&stub, &lib, CallingConvention::Aapcs64).unwrap();
        assert_eq!(abi.arguments[0].location, AbiLocation::Register("x0"));
        assert_eq!(abi.arguments[1].location, AbiLocation::Register("x2"));
        assert_eq!(abi.arguments[2].location, AbiLocation::Register("v0"));

        let blk = parse_objc_block_signature(
            "q24@?0q8q16",
            Some("BlockLiteral_1000"),
            CallingConvention::Aapcs64,
            64,
        )
        .unwrap();
        assert_eq!(blk.params.len(), 3);
        assert_eq!(blk.params[0].0, "block");
        assert_eq!(blk.params[1].0, "arg0");
        assert_eq!(blk.params[2].0, "arg1");
    }
}
