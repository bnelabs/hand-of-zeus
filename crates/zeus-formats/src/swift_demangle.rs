//! Pure-Rust Swift 5+ mangled symbol parser and signature extractor (`$s` / `_$s`).

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwiftOwnerKind {
    Class,
    Struct,
    Enum,
    Protocol,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SwiftParamType {
    Void,
    Bool,
    Int(u16, bool),
    Float(u16),
    Pointer(Option<String>),
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwiftSymbolInfo {
    pub full_name: String,
    pub module: String,
    pub owner_type: Option<String>,
    pub owner_kind: Option<SwiftOwnerKind>,
    pub member_name: String,
    pub is_method: bool,
    pub is_throwing: bool,
    pub is_async: bool,
    pub is_init: bool,
    pub is_field_offset: bool,
    pub params: Vec<(String, SwiftParamType)>,
    pub return_type: SwiftParamType,
}

struct Cursor<'a> {
    s: &'a str,
    pos: usize,
    subs: Vec<String>,
    module: String,
    owner: Option<String>,
}

impl<'a> Cursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            pos: 0,
            subs: Vec::new(),
            module: String::new(),
            owner: None,
        }
    }

    fn rem(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rem().chars().next()
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.rem().starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        while let Some(b) = self.s.as_bytes().get(self.pos)
            && b.is_ascii_digit()
        {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let val = self.s[start..self.pos].parse::<usize>().ok()?;
        Some(val)
    }

    fn parse_ident(&mut self) -> Option<String> {
        if let Some(len) = self.parse_uint() {
            let end = self.pos.checked_add(len)?;
            let ident = self.s.get(self.pos..end)?.to_owned();
            self.pos = end;
            // Word substitutions may leave trailing '0' style index only on substitution tokens; skip optional 'X' punycode not handled here.
            self.subs.push(ident.clone());
            return Some(ident);
        }
        None
    }

    fn resolve_sub(&self, idx: usize) -> Option<&str> {
        self.subs.get(idx).map(String::as_str)
    }

    /// Parse a single Swift mangled type, expanding standard compressions (`S2i`, etc.) into a vector of 1+ types.
    fn parse_types_item(&mut self) -> Option<Vec<SwiftParamType>> {
        let rem = self.rem();
        if rem.is_empty() {
            return None;
        }
        // Empty tuple / Void
        if self.eat("yt") || self.eat("y") {
            return Some(vec![SwiftParamType::Void]);
        }
        // Standard library shortcuts (`S...`), possibly with repeat count (`S2i`, `S3d`).
        if self.eat("S") {
            let mut repeat = 1usize;
            if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                repeat = self.parse_uint()?.clamp(1, 16);
            }
            let code = self.rem().chars().next()?;
            self.pos += code.len_utf8();
            let ty = match code {
                'i' => SwiftParamType::Int(64, true),
                'u' => SwiftParamType::Int(64, false),
                'b' => SwiftParamType::Bool,
                'd' => SwiftParamType::Float(64),
                'f' => SwiftParamType::Float(32),
                'S' => SwiftParamType::Pointer(Some("SwiftString".into())),
                'a' => SwiftParamType::Pointer(Some("SwiftArray".into())),
                'D' => SwiftParamType::Pointer(Some("SwiftDictionary".into())),
                'v' | 'V' | 'p' | 'P' => SwiftParamType::Pointer(None),
                'q' | 'r' | 'R' => SwiftParamType::Pointer(None),
                _ => SwiftParamType::Unknown,
            };
            return Some(vec![ty; repeat]);
        }
        // Tuple type in return/param position: `_` or `<T0>_<T1>...t` handled by caller,
        // or standalone substitution reference `AA...` / `AC` / `<mod><len><name><kind>`.
        if self.eat("AC") {
            return Some(vec![SwiftParamType::Pointer(self.owner.clone())]);
        }
        if self.eat("A") {
            // Substitution/symbolic context (`AA<ident><C|V|O|P>` or `A<digit><C|V|O>` or `AA0<C|V|O>`).
            let mut sub_name = None;
            if self.eat("A") {
                if let Some(name) = self.parse_ident() {
                    sub_name = Some(name);
                } else if self.eat("0") {
                    let sub_idx_char = self.rem().chars().next()?;
                    if sub_idx_char.is_ascii_uppercase() {
                        let idx = (sub_idx_char as usize) - ('A' as usize);
                        self.pos += 1;
                        let _ = self.eat("0");
                        sub_name = self.resolve_sub(idx).map(str::to_owned);
                    }
                }
            } else if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                let _ = self.parse_uint();
            }
            let kind_char = self.peek().filter(|c| matches!(c, 'C' | 'V' | 'O' | 'P'));
            if let Some(k) = kind_char {
                self.pos += 1;
                let ty = if k == 'C' {
                    SwiftParamType::Pointer(sub_name.or_else(|| self.owner.clone()))
                } else if sub_name.is_some() {
                    SwiftParamType::Unknown
                } else {
                    SwiftParamType::Pointer(None)
                };
                return Some(vec![ty]);
            }
            return Some(vec![SwiftParamType::Pointer(sub_name)]);
        }
        // Explicit nominal type (`<len><ident><C|V|O|P>`), optionally prefixed by module ident.
        if self.peek().is_some_and(|c| c.is_ascii_digit()) {
            let ident = self.parse_ident()?;
            let kind = self.peek().filter(|c| matches!(c, 'C' | 'V' | 'O' | 'P'));
            if let Some(k) = kind {
                self.pos += 1;
                if k == 'C' {
                    return Some(vec![SwiftParamType::Pointer(Some(ident))]);
                }
                return Some(vec![SwiftParamType::Unknown]);
            }
            if self.peek().is_some_and(|c| c.is_ascii_digit())
                && let Some(inner) = self.parse_ident()
            {
                let k2 = self.peek().filter(|c| matches!(c, 'C' | 'V' | 'O' | 'P'));
                if let Some(k) = k2 {
                    self.pos += 1;
                    if k == 'C' {
                        return Some(vec![SwiftParamType::Pointer(Some(inner))]);
                    }
                    return Some(vec![SwiftParamType::Unknown]);
                }
            }
            return Some(vec![SwiftParamType::Pointer(Some(ident))]);
        }
        // Backreference substitution like `0A`, `0B`, `0C0`
        if self.eat("0") {
            let tag = self.rem().chars().next()?;
            self.pos += tag.len_utf8();
            let _ = self.eat("0");
            return Some(vec![SwiftParamType::Unknown]);
        }
        None
    }
}

fn format_param_type(ty: &SwiftParamType) -> &'static str {
    match ty {
        SwiftParamType::Void => "Void",
        SwiftParamType::Bool => "Bool",
        SwiftParamType::Int(_, true) => "Int",
        SwiftParamType::Int(_, false) => "UInt",
        SwiftParamType::Float(32) => "Float",
        SwiftParamType::Float(_) => "Double",
        SwiftParamType::Pointer(Some(_)) => "Object",
        SwiftParamType::Pointer(None) => "UnsafeRawPointer",
        SwiftParamType::Unknown => "Any",
    }
}

/// Parse a Swift 5+ mangled symbol (`$s` / `_$s` / `$S` / `_$S`) into structured metadata and parameter types.
pub fn parse_swift_symbol(raw: &str) -> Option<SwiftSymbolInfo> {
    let body = raw
        .trim()
        .strip_prefix("_$s")
        .or_else(|| raw.trim().strip_prefix("$s"))
        .or_else(|| raw.trim().strip_prefix("_$S"))
        .or_else(|| raw.trim().strip_prefix("$S"))?;
    if body.is_empty() {
        return None;
    }

    let mut cur = Cursor::new(body);
    let module = cur.parse_ident()?;
    if module.is_empty() {
        return None;
    }
    cur.module = module.clone();

    // Parse chain of `<len><ident>[C|V|O|P]` until we reach the member identifier or type suffix.
    let mut owner_type: Option<String> = None;
    let mut owner_kind: Option<SwiftOwnerKind> = None;
    let mut member_name = String::new();

    if cur.peek().is_some_and(|c| c.is_ascii_digit()) {
        let first = cur.parse_ident()?;
        if let Some(k) = cur.peek().and_then(|c| match c {
            'C' => Some(SwiftOwnerKind::Class),
            'V' => Some(SwiftOwnerKind::Struct),
            'O' => Some(SwiftOwnerKind::Enum),
            'P' => Some(SwiftOwnerKind::Protocol),
            _ => None,
        }) {
            cur.pos += 1;
            owner_type = Some(first.clone());
            cur.owner = Some(first);
            owner_kind = Some(k);
            // Parse member name unless this is a metadata symbol (`CMa`, `CN`, `CMn`, `cfC`, etc.)
            if cur.peek().is_some_and(|c| c.is_ascii_digit()) {
                member_name = cur.parse_ident().unwrap_or_default();
            }
        } else {
            member_name = first;
        }
    }

    // Check for property field offset global (`vpWvd`) or metadata accessors (`Ma`, `Mn`, `N`, `fD`, `fd`).
    let rem = cur.rem();
    if rem.ends_with("vpWvd") {
        let full_name = if let Some(ref ot) = owner_type {
            format!("{module}.{ot}.{member_name}.fieldOffset")
        } else {
            format!("{module}.{member_name}.fieldOffset")
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name,
            is_method: false,
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: true,
            params: Vec::new(),
            return_type: SwiftParamType::Int(64, false),
        });
    }

    // Constructors `CACycfC` / `CACycfc` / `<labels>AC...cfC`
    if (rem.ends_with("cfC") || rem.ends_with("cfc")) && !member_name.is_empty() {
        let is_alloc = rem.ends_with("cfC");
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.init({member_name})"),
            None => format!("{module}.init({member_name})"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: "init".into(),
            is_method: !is_alloc,
            is_throwing: false,
            is_async: false,
            is_init: true,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Pointer(None),
        });
    }
    if rem.starts_with("ACycf") && member_name.is_empty() {
        let is_alloc = rem.ends_with("cfC");
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.init()"),
            None => format!("{module}.init()"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: "init".into(),
            is_method: !is_alloc,
            is_throwing: false,
            is_async: false,
            is_init: true,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Pointer(None),
        });
    }

    // Accessors (`vg` getter, `vs` setter, `vM` modify)
    if let Some(acc) = rem.strip_suffix("vg") {
        let mut tcur = Cursor::new(acc);
        tcur.subs = cur.subs.clone();
        tcur.owner = owner_type.clone();
        let ret = tcur
            .parse_types_item()
            .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
            .unwrap_or(SwiftParamType::Unknown);
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.{member_name}.getter"),
            None => format!("{module}.{member_name}.getter"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type: owner_type.clone(),
            owner_kind,
            member_name,
            is_method: owner_type.is_some(),
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: ret,
        });
    }
    if let Some(acc) = rem.strip_suffix("vs") {
        let mut tcur = Cursor::new(acc);
        tcur.subs = cur.subs.clone();
        tcur.owner = owner_type.clone();
        let val_ty = tcur
            .parse_types_item()
            .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
            .unwrap_or(SwiftParamType::Unknown);
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.{member_name}.setter"),
            None => format!("{module}.{member_name}.setter"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type: owner_type.clone(),
            owner_kind,
            member_name,
            is_method: owner_type.is_some(),
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: vec![("newValue".into(), val_ty)],
            return_type: SwiftParamType::Void,
        });
    }

    // Standard functions / methods ending in `F`, `KF`, `YaF`, `YaKF`, resume continuations (`TY0_` / `TQ0_`),
    // async function pointers (`Tu`), generic specializations (`Tf4...`), witness thunks (`TW`), witness tables (`WP`),
    // value witness tables (`WV`/`VW`), and protocol requirement descriptors (`Tq`).
    let stripped_resume = (0..10).find_map(|idx| {
        let ty_suf = format!("TY{idx}_");
        let tq_suf = format!("TQ{idx}_");
        rem.strip_suffix(&ty_suf)
            .or_else(|| rem.strip_suffix(&tq_suf))
    });
    let (sig_core, is_throwing, is_async) = if let Some(s) = stripped_resume {
        if let Some(base) = s.strip_suffix("YaKF") {
            (base, true, true)
        } else if let Some(base) = s.strip_suffix("YaF") {
            (base, false, true)
        } else {
            (s, false, true)
        }
    } else if let Some(_s) = rem
        .strip_suffix("YaKFTu")
        .or_else(|| rem.strip_suffix("YaFTu"))
    {
        let throwing = rem.ends_with("YaKFTu");
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.{member_name} async_fn_ptr"),
            None => format!("{module}.{member_name} async_fn_ptr"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: if member_name.is_empty() {
                "async_fn_ptr".into()
            } else {
                member_name
            },
            is_method: false,
            is_throwing: throwing,
            is_async: true,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Unknown,
        });
    } else if let Some(s) = rem.strip_suffix("YaKF") {
        (s, true, true)
    } else if let Some(s) = rem.strip_suffix("YaF") {
        (s, false, true)
    } else if let Some(s) = rem.strip_suffix("KF") {
        (s, true, false)
    } else if let Some(s) = rem.strip_suffix('F') {
        (s, false, false)
    } else if let Some(base) = rem.strip_suffix("FTW").or_else(|| rem.strip_suffix("TW")) {
        let _ = base;
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.{member_name}.witness_thunk"),
            None => format!("{module}.{member_name}.witness_thunk"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: if member_name.is_empty() {
                "witness_thunk".into()
            } else {
                member_name
            },
            is_method: false,
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Unknown,
        });
    } else if rem.ends_with("Tq") {
        let is_method = owner_type.is_some();
        let full_name = match &owner_type {
            Some(ot) => format!("{module}.{ot}.{member_name}"),
            None => format!("{module}.{member_name}"),
        };
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name,
            is_method,
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Unknown,
        });
    } else if rem.ends_with("WP") || rem.ends_with("WV") || rem.ends_with("VW") {
        let tag = if rem.ends_with("WP") {
            "witness_table"
        } else {
            "value_witness_table"
        };
        let ot = owner_type.as_deref().unwrap_or(member_name.as_str());
        let full_name = format!("{module}.{ot}.{tag}");
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: tag.into(),
            is_method: false,
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Unknown,
        });
    } else if rem.contains("Tf4") {
        // Function signature specialization: `<core>Tf4...`
        let core = rem.split("Tf4").next().unwrap_or(rem);
        let core = core
            .strip_suffix("YaKF")
            .or_else(|| core.strip_suffix("YaF"))
            .or_else(|| core.strip_suffix("KF"))
            .or_else(|| core.strip_suffix('F'))
            .unwrap_or(core);
        (
            core,
            rem.contains("KFTf4") || rem.contains("YaKFTf4"),
            rem.contains("YaFTf4") || rem.contains("YaKFTf4"),
        )
    } else if owner_type.is_some() && member_name.is_empty() {
        let ot = owner_type.as_deref().unwrap_or("");
        let suffix_tag = match rem {
            "Ma" => "type metadata accessor",
            "Mn" => "nominal type descriptor",
            "N" => "type metadata",
            "Mm" => "metaclass",
            "fD" => "dealloc",
            "fd" => "destroy",
            _ => rem,
        };
        let full_name = format!("{module}.{ot}.{suffix_tag}");
        return Some(SwiftSymbolInfo {
            full_name,
            module,
            owner_type,
            owner_kind,
            member_name: suffix_tag.into(),
            is_method: false,
            is_throwing: false,
            is_async: false,
            is_init: false,
            is_field_offset: false,
            params: Vec::new(),
            return_type: SwiftParamType::Unknown,
        });
    } else {
        return None;
    };

    if member_name.is_empty() {
        return None;
    }

    // Parse optional label list right after `member_name`:
    // Either `y` (no named labels) OR a sequence of `_` and `<len><label>` tokens before the function type signature.
    let mut lcur = Cursor::new(sig_core);
    lcur.subs = cur.subs.clone();
    lcur.module = module.clone();
    lcur.owner = owner_type.clone();

    let mut labels: Vec<Option<String>> = Vec::new();
    if lcur.eat("y") {
        // empty label list; signatures immediately follow
    } else {
        while let Some(c) = lcur.peek() {
            if c == '_' {
                lcur.pos += 1;
                labels.push(None);
            } else if c.is_ascii_digit() {
                if let Some(lbl) = lcur.parse_ident() {
                    labels.push(Some(lbl));
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    // Remaining bytes in `lcur` encode `<ret><paramTypes>`.
    // Example: `S2i_Sit` -> types `[Int, Int, Int]` -> return `Int`, params `[Int, Int]`.
    // Example: `ySi` -> types `[Void, Int]` -> return `Int`? Wait: `ySi` means `ret = Void`, `param0 = Int`.
    // Example: `yy` -> types `[Void, Void]` -> return `Void`, params `[]`.
    // Example: `SbSS_Sit` -> `[Bool, SwiftString, Int]` -> return `Bool`, params `[SwiftString, Int]`.
    // Example: `SdSi_SiSdt` -> `[Double, Int, Int, Double]` -> return `Double`, params `[Int, Int, Double]`.
    let mut collected: Vec<SwiftParamType> = Vec::new();
    let mut seen_tuple_sep = false;
    while !lcur.rem().is_empty() {
        if lcur.eat("_") {
            seen_tuple_sep = true;
            continue;
        }
        if lcur.rem() == "t" {
            lcur.pos += 1;
            break;
        }
        if let Some(chunk) = lcur.parse_types_item() {
            collected.extend(chunk);
        } else {
            break;
        }
        if !seen_tuple_sep && lcur.peek() == Some('t') && lcur.pos + 1 == lcur.s.len() {
            lcur.pos += 1;
            break;
        }
    }

    let (return_type, raw_params) = if collected.is_empty() {
        (SwiftParamType::Unknown, Vec::new())
    } else {
        let ret = collected.remove(0);
        if collected.len() == 1 && matches!(collected[0], SwiftParamType::Void) {
            (ret, Vec::new())
        } else {
            (ret, collected)
        }
    };

    let params: Vec<(String, SwiftParamType)> = raw_params
        .into_iter()
        .enumerate()
        .map(|(i, ty)| {
            let name = labels
                .get(i)
                .and_then(|l| l.clone())
                .unwrap_or_else(|| format!("a{i}"));
            (name, ty)
        })
        .collect();

    let mut full_name = String::new();
    let _ = write!(&mut full_name, "{module}.");
    if let Some(ref ot) = owner_type {
        let _ = write!(&mut full_name, "{ot}.");
    }
    let _ = write!(&mut full_name, "{member_name}(");
    for (idx, (pname, pty)) in params.iter().enumerate() {
        if idx > 0 {
            full_name.push_str(", ");
        }
        let _ = write!(&mut full_name, "{pname}: {}", format_param_type(pty));
    }
    full_name.push(')');
    if is_async {
        full_name.push_str(" async");
    }
    if is_throwing {
        full_name.push_str(" throws");
    }
    if return_type != SwiftParamType::Void {
        let _ = write!(&mut full_name, " -> {}", format_param_type(&return_type));
    }

    Some(SwiftSymbolInfo {
        full_name,
        module,
        owner_type: owner_type.clone(),
        owner_kind,
        member_name,
        is_method: owner_type.is_some(),
        is_throwing,
        is_async,
        is_init: false,
        is_field_offset: false,
        params,
        return_type,
    })
}

/// Demangle a Swift field/reflection mangled type string (from `__swift5_fieldmd` or `__swift5_assocty`)
/// into a readable Swift type name.
pub fn demangle_swift_type_ref(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains('.') && !s.starts_with('$') {
        // Already expanded with inline symbolic references like `Demo.VaultC` or `Module.Proto_p`.
        if let Some(proto) = s.strip_suffix("_p") {
            return format!("any {proto}");
        }
        if let Some(opt) = s.strip_suffix("Sg") {
            return format!("{opt}?");
        }
        return s.to_owned();
    }
    let clean = s
        .strip_prefix("_$s")
        .or_else(|| s.strip_prefix("$s"))
        .or_else(|| s.strip_prefix("_$S"))
        .or_else(|| s.strip_prefix("$S"))
        .unwrap_or(s);

    match clean {
        "Si" => return "Int".into(),
        "Su" => return "UInt".into(),
        "Sb" => return "Bool".into(),
        "Sd" => return "Double".into(),
        "Sf" => return "Float".into(),
        "SS" => return "String".into(),
        "yt" | "y" => return "Void".into(),
        "yp" => return "Any".into(),
        "yXl" => return "AnyObject".into(),
        "s4Int8V" => return "Int8".into(),
        "s5Int16V" => return "Int16".into(),
        "s5Int32V" => return "Int32".into(),
        "s5Int64V" => return "Int64".into(),
        "s5UInt8V" => return "UInt8".into(),
        "s6UInt16V" => return "UInt16".into(),
        "s6UInt32V" => return "UInt32".into(),
        "s6UInt64V" => return "UInt64".into(),
        "Sv" => return "UnsafeRawPointer".into(),
        "SV" => return "UnsafeMutableRawPointer".into(),
        _ => {}
    }

    if let Some(inner) = clean.strip_prefix("Say").and_then(|r| r.strip_suffix('G')) {
        return format!("[{}]", demangle_swift_type_ref(inner));
    }
    if let Some(inner) = clean.strip_suffix("Sg") {
        return format!("{}?", demangle_swift_type_ref(inner));
    }
    if let Some(inner) = clean.strip_suffix("_p") {
        let base = demangle_swift_type_ref(inner);
        return format!("any {base}");
    }

    // `<module><len><name>[C|V|O|P]` or `<len><name>[C|V|O|P]`
    let mut cur = Cursor::new(clean);
    let mut parts = Vec::new();
    while !cur.rem().is_empty() && parts.len() < 4 {
        if let Some(ident) = cur.parse_ident() {
            parts.push(ident);
            if cur
                .peek()
                .is_some_and(|c| matches!(c, 'C' | 'V' | 'O' | 'P'))
            {
                cur.pos += 1;
            }
        } else {
            break;
        }
    }
    if !parts.is_empty() && cur.rem().is_empty() {
        return parts.join(".");
    }
    if parts.len() >= 2 {
        return parts.join(".");
    }
    if let Some(first) = parts.first() {
        return first.clone();
    }
    clean.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_swift_methods_throwing_async_and_field_offsets() {
        let mix = parse_swift_symbol("_$s4Demo5VaultC3mix_5scaleS2i_SitF").unwrap();
        assert_eq!(mix.module, "Demo");
        assert_eq!(mix.owner_type.as_deref(), Some("Vault"));
        assert_eq!(mix.owner_kind, Some(SwiftOwnerKind::Class));
        assert_eq!(mix.member_name, "mix");
        assert!(mix.is_method);
        assert!(!mix.is_throwing);
        assert_eq!(
            mix.params,
            vec![
                ("a0".into(), SwiftParamType::Int(64, true)),
                ("scale".into(), SwiftParamType::Int(64, true)),
            ]
        );
        assert_eq!(mix.return_type, SwiftParamType::Int(64, true));

        let checked = parse_swift_symbol("_$s4Demo5VaultC7checkedyS2iKF").unwrap();
        assert!(checked.is_method);
        assert!(checked.is_throwing);
        assert_eq!(
            checked.params,
            vec![("a0".into(), SwiftParamType::Int(64, true))]
        );
        assert_eq!(checked.return_type, SwiftParamType::Int(64, true));

        let drive = parse_swift_symbol("_$s4Demo10driveSwiftySiAA5VaultC_SitF").unwrap();
        assert!(!drive.is_method);
        assert_eq!(drive.owner_type, None);
        assert_eq!(drive.member_name, "driveSwift");
        assert_eq!(
            drive.params,
            vec![
                ("a0".into(), SwiftParamType::Pointer(Some("Vault".into()))),
                ("a1".into(), SwiftParamType::Int(64, true)),
            ]
        );
        assert_eq!(drive.return_type, SwiftParamType::Int(64, true));

        let fld = parse_swift_symbol("_$s4Demo5VaultC4seedSivpWvd").unwrap();
        assert!(fld.is_field_offset);
        assert_eq!(fld.owner_type.as_deref(), Some("Vault"));
        assert_eq!(fld.member_name, "seed");

        let ping = parse_swift_symbol("_$s1M3SvcC4pingyyF").unwrap();
        assert!(ping.params.is_empty());
        assert_eq!(ping.return_type, SwiftParamType::Void);

        let async_fn = parse_swift_symbol("_$s1M3SvcC9workAsyncyS2iYaF").unwrap();
        assert!(async_fn.is_async);
        assert_eq!(async_fn.params.len(), 1);
        assert_eq!(async_fn.return_type, SwiftParamType::Int(64, true));

        let resume_fn = parse_swift_symbol("_$s1M3SvcC9workAsyncyS2iYaFTY0_").unwrap();
        assert!(resume_fn.is_async);
        assert_eq!(resume_fn.member_name, "workAsync");

        let async_ptr = parse_swift_symbol("_$s1M3SvcC9workAsyncyS2iYaFTu").unwrap();
        assert!(async_ptr.is_async);

        let wt = parse_swift_symbol("_$s4Demo6EngineVAA15ComputeProtocolAAWP").unwrap();
        assert_eq!(wt.member_name, "witness_table");

        let req = parse_swift_symbol("_$s4Demo15ComputeProtocolP7computeyS2iFTq").unwrap();
        assert_eq!(req.member_name, "compute");

        assert_eq!(demangle_swift_type_ref("Si"), "Int");
        assert_eq!(demangle_swift_type_ref("SaySiG"), "[Int]");
        assert_eq!(
            demangle_swift_type_ref("4Demo7HandlerP_p"),
            "any Demo.Handler"
        );
        assert_eq!(demangle_swift_type_ref("SSSg"), "String?");
        assert_eq!(demangle_swift_type_ref("4Demo5VaultC"), "Demo.Vault");

        let add3 = parse_swift_symbol("_$s1M3SvcC4add3ySdSi_SiSdtF").unwrap();
        assert_eq!(add3.params.len(), 3);
        assert_eq!(add3.return_type, SwiftParamType::Float(64));
    }
}
