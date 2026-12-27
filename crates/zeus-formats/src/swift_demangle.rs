//! Pure-Rust Swift 5 & 6 mangled symbol parser, full demangler, and signature extractor (`$s` / `_$s`).

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwiftOwnerKind {
    Class,
    Struct,
    Enum,
    Protocol,
    Actor,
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

/// Decode Swift's modified RFC 3492 Punycode (`_` delimiter, `[a-z]`=0..25, `[A-J]`=26..35).
pub fn decode_swift_punycode(encoded: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
        delta = if first_time { delta / DAMP } else { delta / 2 };
        delta += delta / num_points.max(1);
        let mut k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
    }

    fn digit_val(b: u8) -> Option<u32> {
        match b {
            b'a'..=b'z' => Some(u32::from(b - b'a')),
            b'A'..=b'J' => Some(u32::from(b - b'A') + 26),
            _ => None,
        }
    }

    if encoded.is_empty() || encoded.len() > 4096 {
        return None;
    }

    let (basic_str, ext_str) = match encoded.rfind('_') {
        Some(pos) => (&encoded[..pos], &encoded[pos + 1..]),
        None => ("", encoded),
    };

    let mut output: Vec<char> = basic_str.chars().collect();
    let mut n = INITIAL_N;
    let mut i = 0u32;
    let mut bias = INITIAL_BIAS;
    let ext = ext_str.as_bytes();
    let mut idx = 0usize;

    while idx < ext.len() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let b = *ext.get(idx)?;
            idx += 1;
            let digit = digit_val(b)?;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let out_len = u32::try_from(output.len() + 1).ok()?;
        bias = adapt(i - old_i, out_len, old_i == 0);
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i += 1;
    }

    Some(output.into_iter().collect())
}

fn decode_swift_operator(op_code: &str) -> String {
    let mut out = String::with_capacity(op_code.len());
    for ch in op_code.chars() {
        let mapped = match ch {
            'a' => '&',
            'c' => ',',
            'd' => '.',
            'e' => '=',
            'g' => '>',
            'l' => '<',
            'm' => '-',
            'n' => '~',
            'o' => '|',
            'p' => '+',
            'q' => '?',
            'r' => '%',
            's' => '/',
            't' => '*',
            'x' => '^',
            'z' => '!',
            other => other,
        };
        out.push(mapped);
    }
    out
}

struct Cursor<'a> {
    s: &'a str,
    pos: usize,
    subs: Vec<String>,
    type_subs: Vec<String>,
    module: String,
    owner: Option<String>,
}

impl<'a> Cursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            pos: 0,
            subs: Vec::new(),
            type_subs: Vec::new(),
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
        self.s[start..self.pos].parse::<usize>().ok()
    }

    fn parse_ident(&mut self) -> Option<String> {
        // Swift Punycode identifier: `00<len><punycode>`
        if self.rem().starts_with("00") {
            let save = self.pos;
            self.pos += 2;
            if let Some(len) = self.parse_uint()
                && let Some(end) = self.pos.checked_add(len)
                && let Some(raw) = self.s.get(self.pos..end)
                && let Some(decoded) = decode_swift_punycode(raw)
            {
                self.pos = end;
                self.subs.push(decoded.clone());
                return Some(decoded);
            }
            self.pos = save;
        }
        if let Some(len) = self.parse_uint() {
            let end = self.pos.checked_add(len)?;
            let raw = self.s.get(self.pos..end)?;
            self.pos = end;
            // Word-substituted identifiers can contain `0`? No, raw ident here:
            let ident = if self.rem().starts_with("oi")
                || self.rem().starts_with("op")
                || self.rem().starts_with("oP")
            {
                decode_swift_operator(raw)
            } else {
                raw.to_owned()
            };
            self.subs.push(ident.clone());
            return Some(ident);
        }
        None
    }

    fn resolve_sub(&self, idx: usize) -> Option<&str> {
        self.subs
            .get(idx)
            .map(String::as_str)
            .or_else(|| self.type_subs.get(idx).map(String::as_str))
    }

    /// Parse Swift compressed substitution index (`A..=Z` or `[0-9]+[A-Z]`, lowercase chain supported).
    fn parse_sub_index_tail(&mut self) -> Option<usize> {
        // Check for `<digits><A-Z>` or `<a-z>*<A-Z>`
        let save = self.pos;
        if self.peek().is_some_and(|c| c.is_ascii_uppercase()) {
            let ch = self.peek()?;
            self.pos += 1;
            return Some((ch as usize) - ('A' as usize));
        }
        if self.peek().is_some_and(|c| c.is_ascii_digit())
            && let Some(num) = self.parse_uint()
            && let Some(ch) = self.peek()
            && ch.is_ascii_uppercase()
        {
            self.pos += 1;
            return Some(num * 26 + ((ch as usize) - ('A' as usize)));
        }
        self.pos = save;
        None
    }

    /// Parse a readable Swift type node (for `demangle_swift` full string rendering).
    fn parse_type_name(&mut self) -> Option<String> {
        self.parse_types_names()
            .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
    }

    /// Parse 1 or more comma-separated Swift type nodes (handling repeat counts like `S2i`).
    fn parse_types_names(&mut self) -> Option<Vec<String>> {
        let rem = self.rem();
        if rem.is_empty() {
            return None;
        }
        // Parameter modifiers: inout (`z`), __owned (`n`), __shared (`h`), isolated (`Yi`), @Sendable (`Yb`)
        if self.eat("z") {
            let inner = self.parse_type_name()?;
            return Some(vec![format!("inout {inner}")]);
        }
        if self.eat("n") && !self.rem().starts_with(|c: char| c.is_ascii_digit()) {
            let inner = self.parse_type_name()?;
            return Some(vec![format!("consuming {inner}")]);
        }
        if self.eat("h") && !self.rem().starts_with(|c: char| c.is_ascii_digit()) {
            let inner = self.parse_type_name()?;
            return Some(vec![format!("borrowing {inner}")]);
        }
        if self.eat("Yi") {
            let inner = self.parse_type_name()?;
            return Some(vec![format!("isolated {inner}")]);
        }

        // Empty tuple / Any / AnyObject / metatype / existential
        if self.eat("yXl") {
            return Some(vec!["AnyObject".into()]);
        }
        if self.eat("yp") {
            return Some(vec!["Any".into()]);
        }
        if self.eat("yt") {
            return Some(vec!["Void".into()]);
        }

        // Generic parameter `x`, `q_`, `q<idx>_`, `qd_`, `qd<idx>_`
        if self.eat("x") {
            return Some(vec!["A".into()]);
        }
        if self.eat("qd") {
            let sub = if self.eat("_") {
                1usize
            } else {
                let n = self.parse_uint().unwrap_or(0) + 1;
                let _ = self.eat("_");
                n
            };
            return Some(vec![format!("{}1", (b'A' + (sub.min(25) as u8)) as char)]);
        }
        if self.eat("q") {
            let idx = if self.eat("_") {
                1usize
            } else {
                let n = self.parse_uint().unwrap_or(0) + 1;
                let _ = self.eat("_");
                n
            };
            let letter = (b'A' + (idx.min(25) as u8)) as char;
            return Some(vec![letter.to_string()]);
        }
        // Dependent member type `Q` (`Qy_`, `<name>Qz`, etc.)
        if self.eat("Qy_") || self.eat("Qz") {
            return Some(vec!["A.Element".into()]);
        }

        // Concurrency & standard substitutions (`S...`)
        if self.eat("ScA") {
            let full = "_Concurrency.Actor".to_owned();
            self.type_subs.push(full.clone());
            return Some(vec![full]);
        }
        if self.eat("ScM") {
            let full = "_Concurrency.MainActor".to_owned();
            self.type_subs.push(full.clone());
            return Some(vec![full]);
        }
        if self.eat("ScT") || self.eat("ScP") {
            let full = "_Concurrency.Task".to_owned();
            self.type_subs.push(full.clone());
            return Some(vec![full]);
        }
        if self.eat("ScS") {
            let full = "_Concurrency.AsyncStream".to_owned();
            self.type_subs.push(full.clone());
            return Some(vec![full]);
        }
        if self.eat("Scg") {
            let full = "_Concurrency.TaskGroup".to_owned();
            self.type_subs.push(full.clone());
            return Some(vec![full]);
        }

        if self.eat("S") {
            let mut repeat = 1usize;
            if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                repeat = self.parse_uint()?.clamp(1, 16);
            }
            let code = self.rem().chars().next()?;
            self.pos += code.len_utf8();
            let base = match code {
                'i' => "Swift.Int".to_owned(),
                'u' => "Swift.UInt".to_owned(),
                'b' => "Swift.Bool".to_owned(),
                'd' => "Swift.Double".to_owned(),
                'f' => "Swift.Float".to_owned(),
                'S' => "Swift.String".to_owned(),
                'a' => "Swift.Array".to_owned(),
                'D' => "Swift.Dictionary".to_owned(),
                'h' => "Swift.Set".to_owned(),
                'q' => "Swift.Optional".to_owned(),
                'P' => "Swift.UnsafePointer".to_owned(),
                'p' => "Swift.UnsafeMutablePointer".to_owned(),
                'R' => "Swift.UnsafeBufferPointer".to_owned(),
                'r' => "Swift.UnsafeMutableBufferPointer".to_owned(),
                'V' => "Swift.UnsafeRawPointer".to_owned(),
                'v' => "Swift.UnsafeMutableRawPointer".to_owned(),
                _ => format!("Swift.{code}"),
            };
            // Check bound generic `y<args>G` or existential `g` / optional shorthand `Sg`
            if matches!(code, 'a' | 'D' | 'h' | 'q' | 'P' | 'p' | 'R' | 'r') && self.eat("y") {
                let mut args = Vec::new();
                while !self.rem().is_empty() && !self.rem().starts_with('G') {
                    let save = self.pos;
                    if let Some(chunk) = self.parse_types_names() {
                        args.extend(chunk);
                    } else {
                        self.pos = save;
                        break;
                    }
                    let _ = self.eat("_");
                }
                let _ = self.eat("G");
                let gen_ty = if code == 'q' && args.len() == 1 {
                    format!("{}?", args[0])
                } else if code == 'a' && args.len() == 1 {
                    format!("[{}]", args[0])
                } else {
                    format!("{base}<{}>", args.join(", "))
                };
                self.type_subs.push(gen_ty.clone());
                return Some(vec![gen_ty; repeat]);
            }
            return Some(vec![base; repeat]);
        }

        // Empty tuple `( )` or tuple/bound generic start `y`
        if self.eat("y") {
            return Some(vec!["()".into()]);
        }

        // Current context nominal type `AC`
        if self.eat("AC") {
            let name = match &self.owner {
                Some(ot) => format!("{}.{ot}", self.module),
                None => self.module.clone(),
            };
            return Some(vec![name]);
        }

        // Substitution `A...`
        if self.eat("A") {
            if let Some(sub_idx) = self.parse_sub_index_tail() {
                let resolved = self
                    .resolve_sub(sub_idx)
                    .map(str::to_owned)
                    .unwrap_or_else(|| self.module.clone());
                // Check if `<module><len><ident>[C|V|O|P]`
                let ty_name = if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    let inner = self.parse_ident()?;
                    let full = format!("{resolved}.{inner}");
                    if self
                        .peek()
                        .is_some_and(|c| matches!(c, 'C' | 'V' | 'O' | 'P'))
                    {
                        self.pos += 1;
                    }
                    full
                } else {
                    resolved
                };
                let full = self.consume_type_suffixes(ty_name);
                return Some(vec![full]);
            }
            if let Some(k) = self.peek().filter(|c| matches!(c, 'C' | 'V' | 'O' | 'P')) {
                self.pos += 1;
                let _ = k;
                let name = self.owner.clone().unwrap_or_else(|| self.module.clone());
                return Some(vec![self.consume_type_suffixes(name)]);
            }
        }

        // Backreference `0[A-Z]`
        if self.eat("0")
            && let Some(ch) = self.peek()
            && ch.is_ascii_uppercase()
        {
            self.pos += 1;
            let idx = (ch as usize) - ('A' as usize);
            let _ = self.eat("0");
            let name = self
                .resolve_sub(idx)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("T{idx}"));
            return Some(vec![self.consume_type_suffixes(name)]);
        }

        // Explicit `<modOrMember><ident>[C|V|O|P]`
        if self.peek().is_some_and(|c| c.is_ascii_digit()) {
            let first = self.parse_ident()?;
            if self
                .peek()
                .is_some_and(|c| matches!(c, 'C' | 'V' | 'O' | 'P'))
            {
                self.pos += 1;
                let full = format!("{}.{first}", self.module);
                return Some(vec![self.consume_type_suffixes(full)]);
            }
            if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                let inner = self.parse_ident()?;
                let full = format!("{first}.{inner}");
                if self
                    .peek()
                    .is_some_and(|c| matches!(c, 'C' | 'V' | 'O' | 'P'))
                {
                    self.pos += 1;
                }
                return Some(vec![self.consume_type_suffixes(full)]);
            }
            // Dependent member `<member>Qz`
            if self.eat("Qz") {
                return Some(vec![format!("A.{first}")]);
            }
            return Some(vec![self.consume_type_suffixes(first)]);
        }

        None
    }

    fn consume_type_suffixes(&mut self, mut base: String) -> String {
        loop {
            // Bound generic `y<args>G`
            if self.eat("y") {
                let mut args = Vec::new();
                while !self.rem().is_empty() && !self.rem().starts_with('G') {
                    let save = self.pos;
                    if let Some(chunk) = self.parse_types_names() {
                        args.extend(chunk);
                    } else {
                        self.pos = save;
                        break;
                    }
                    let _ = self.eat("_");
                }
                let _ = self.eat("G");
                if !args.is_empty() {
                    base = format!("{base}<{}>", args.join(", "));
                }
                self.type_subs.push(base.clone());
                continue;
            }
            // Optional `Sg`
            if self.eat("Sg") {
                base = format!("{base}?");
                self.type_subs.push(base.clone());
                continue;
            }
            // Existential `p` or `_p` or `&` composition (`_<proto2>_p`)
            if self.eat("_p") || (self.peek() == Some('p') && self.rem().len() == 1) {
                if self.peek() == Some('p') {
                    self.pos += 1;
                }
                base = format!("any {base}");
                continue;
            }
            // Opaque type `Qo` / `Qr`
            if self.eat("Qo") || self.eat("Qr") {
                base = format!("some {base}");
                continue;
            }
            break;
        }
        base
    }

    /// Parse a single Swift mangled type, expanding standard compressions (`S2i`, etc.) into a vector of `SwiftParamType`.
    fn parse_types_item(&mut self) -> Option<Vec<SwiftParamType>> {
        let rem = self.rem();
        if rem.is_empty() {
            return None;
        }
        if self.eat("yt") || self.eat("y") {
            return Some(vec![SwiftParamType::Void]);
        }
        if self.eat("x") || self.eat("q_") || self.eat("qd_") || self.eat("Qz") {
            return Some(vec![SwiftParamType::Unknown]);
        }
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
                'q' | 'r' | 'R' | 'c' => SwiftParamType::Pointer(None),
                _ => SwiftParamType::Unknown,
            };
            return Some(vec![ty; repeat]);
        }
        if self.eat("AC") {
            return Some(vec![SwiftParamType::Pointer(self.owner.clone())]);
        }
        if self.eat("A") {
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
            } else if let Some(idx) = self.parse_sub_index_tail() {
                sub_name = self.resolve_sub(idx).map(str::to_owned);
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

fn split_specialization_suffix(rem: &str) -> (&str, Option<String>) {
    // Generic specialization `<args>Tg5` / `<args>Tg`
    if let Some(tg_pos) = rem.rfind("Tg") {
        let before_tg = &rem[..tg_pos];
        let tag = &rem[tg_pos + 2..];
        if tag.is_empty()
            || tag
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'q' | 'n' | 's' | '_'))
        {
            // Walk back across `<ret/param-end>` (`F`, `KF`, `YaF`, `YaKF`) to isolate spec types.
            if let Some(f_end) = before_tg
                .rfind("YaYKF")
                .map(|p| p + 5)
                .or_else(|| before_tg.rfind("YaKF").map(|p| p + 4))
                .or_else(|| before_tg.rfind("YKF").map(|p| p + 3))
                .or_else(|| before_tg.rfind("YaF").map(|p| p + 3))
                .or_else(|| before_tg.rfind("KF").map(|p| p + 2))
                .or_else(|| before_tg.rfind('F').map(|p| p + 1))
                .or_else(|| before_tg.rfind('l').map(|p| p + 1))
                && f_end < before_tg.len()
            {
                let spec_slice = &before_tg[f_end..];
                let mut scur = Cursor::new(spec_slice);
                let mut spec_types = Vec::new();
                while !scur.rem().is_empty() {
                    if scur.eat("_") || scur.eat("q_") {
                        continue;
                    }
                    if let Some(chunk) = scur.parse_types_names() {
                        spec_types.extend(chunk);
                    } else {
                        break;
                    }
                }
                let rendered = if spec_types.is_empty() {
                    "generic specialization".to_owned()
                } else {
                    format!("generic specialization <{}> of", spec_types.join(", "))
                };
                return (&rem[..f_end], Some(rendered));
            }
        }
    }
    // Function signature specialization `...Tf<kind>_...`
    if let Some(tf_pos) = rem.rfind("Tf") {
        let base = &rem[..tf_pos];
        return (base, Some("function signature specialization of".into()));
    }
    (rem, None)
}

/// Demangle any Swift 5 or Swift 6 symbol (`$s` / `_$s` / `$S` / `_$S`) into full human-readable Swift.
pub fn demangle_swift(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(body) = trimmed
        .strip_prefix("_$s")
        .or_else(|| trimmed.strip_prefix("$s"))
        .or_else(|| trimmed.strip_prefix("_$S"))
        .or_else(|| trimmed.strip_prefix("$S"))
    else {
        return trimmed.to_owned();
    };
    if body.is_empty() {
        return trimmed.to_owned();
    }

    // Handle wrapper prefixes/suffixes before delegating core signature.
    let (core_raw, spec_prefix) = split_specialization_suffix(body);

    // Check closures: `...fU_` / `...fU0_` / `...cfU_` / `...cfU0_`
    let mut closure_prefix: Option<String> = None;
    let core_no_closure = if let Some(fu_pos) = core_raw.rfind("fU") {
        let after_fu = &core_raw[fu_pos + 2..];
        let closure_idx = after_fu
            .trim_end_matches('_')
            .parse::<usize>()
            .map(|n| n + 2)
            .unwrap_or(1);
        if after_fu == "_" || after_fu.ends_with('_') {
            closure_prefix = Some(format!("closure #{closure_idx} in "));
            &core_raw[..fu_pos]
        } else {
            core_raw
        }
    } else {
        core_raw
    };

    // Strip thunk/wrapper suffixes (`TA`, `TR`, `To`, `TD`, `Tu`, `TYn_`, `TQn_`).
    let mut thunk_prefix: Option<&'static str> = None;
    let mut core = core_no_closure;
    if let Some(s) = core.strip_suffix("TA") {
        thunk_prefix = Some("partial apply forwarder for ");
        core = s;
    } else if let Some(s) = core.strip_suffix("TR") {
        thunk_prefix = Some("reabstraction thunk helper from ");
        core = s;
    } else if let Some(s) = core.strip_suffix("To") {
        thunk_prefix = Some("@objc ");
        core = s;
    } else if let Some(s) = core.strip_suffix("TD") {
        thunk_prefix = Some("dynamic ");
        core = s;
    } else if let Some(s) = core.strip_suffix("Tu") {
        thunk_prefix = Some("async function pointer to ");
        core = s;
    } else if let Some(s) = (0..10).find_map(|idx| {
        core.strip_suffix(&format!("TY{idx}_"))
            .or_else(|| core.strip_suffix(&format!("TQ{idx}_")))
    }) {
        thunk_prefix = Some("(1) suspend resume partial function for ");
        core = s;
    }

    let mut cur = Cursor::new(core);
    let Some(module) = cur.parse_ident() else {
        return trimmed.to_owned();
    };
    cur.module = module.clone();

    let mut owner_parts: Vec<String> = Vec::new();
    let mut is_actor = false;
    let mut member_name = String::new();

    if cur
        .peek()
        .is_some_and(|c| c.is_ascii_digit() || cur.rem().starts_with("00"))
    {
        if let Some(first) = cur.parse_ident() {
            if let Some(k) = cur.peek().filter(|c| matches!(c, 'C' | 'V' | 'O' | 'P')) {
                cur.pos += 1;
                if k == 'C' && cur.rem().contains("ScA") {
                    is_actor = true;
                }
                owner_parts.push(first.clone());
                cur.owner = Some(first);
                if cur
                    .peek()
                    .is_some_and(|c| c.is_ascii_digit() || cur.rem().starts_with("00"))
                    && let Some(m) = cur.parse_ident()
                {
                    member_name = m;
                }
            } else {
                member_name = first;
            }
        }
    } else if cur.eat("ScA") {
        is_actor = true;
        owner_parts.push("_Concurrency.Actor".into());
        cur.owner = Some("Actor".into());
    }

    let owner_path = if owner_parts.is_empty() {
        module.clone()
    } else {
        format!("{module}.{}", owner_parts.join("."))
    };
    let rem = cur.rem();
    let mut closure_sig_rendered: Option<String> = None;
    let rem = if let Some(ref mut cp) = closure_prefix
        && let Some(f_pos) = rem.rfind('F')
        && f_pos + 1 < rem.len()
    {
        let mut ccur = Cursor::new(&rem[f_pos + 1..]);
        ccur.subs = cur.subs.clone();
        ccur.module = module.clone();
        ccur.owner = cur.owner.clone();
        let mut ctys = Vec::new();
        while !ccur.rem().is_empty() && !ccur.rem().starts_with('c') {
            if ccur.eat("_") || ccur.eat("t") {
                continue;
            }
            if let Some(chunk) = ccur.parse_types_names() {
                ctys.extend(chunk);
            } else {
                break;
            }
        }
        let sig_str = if ctys.len() >= 2 {
            let ret = ctys.remove(0);
            let params = if ctys.len() == 1 && (ctys[0] == "()" || ctys[0] == "Void") {
                String::new()
            } else {
                ctys.join(", ")
            };
            format!("({params}) -> {ret}")
        } else {
            "() -> ()".into()
        };
        closure_sig_rendered = Some(format!("{cp}{sig_str} in "));
        &rem[..=f_pos]
    } else {
        rem
    };

    // Check non-function metadata/witness/descriptor suffixes
    let formatted_core = if rem == "WP" || rem.ends_with("WP") {
        let mut pcur = Cursor::new(rem.trim_end_matches("WP"));
        pcur.subs = cur.subs.clone();
        pcur.module = module.clone();
        let proto = pcur
            .parse_type_name()
            .unwrap_or_else(|| rem.trim_end_matches("WP").to_owned());
        format!("protocol witness table for {owner_path} : {proto}")
    } else if rem.ends_with("Mc") {
        format!("protocol conformance descriptor for {owner_path}")
    } else if rem.ends_with("TW") {
        format!("protocol witness for {owner_path}.{member_name}")
    } else if rem.ends_with("Ma") {
        format!("type metadata accessor for {owner_path}")
    } else if rem.ends_with("Mn") {
        format!("nominal type descriptor for {owner_path}")
    } else if rem == "N" {
        format!("type metadata for {owner_path}")
    } else if rem.ends_with("vpWvd") {
        format!("direct field offset for {owner_path}.{member_name}")
    } else if rem.ends_with("cfC") || rem.ends_with("cfc") {
        let lbl = if member_name.is_empty() {
            ""
        } else {
            member_name.as_str()
        };
        format!("{owner_path}.init({lbl})")
    } else {
        // Parse function modifiers (`Ya`, `K`, `YK`, generic sig `r...l`) and `F`
        let mut effects = Vec::new();
        let mut typed_err: Option<String> = None;
        let mut sig_body = rem.strip_suffix('F').unwrap_or(rem);

        // Strip trailing generic signature suffix (`l`, `r0_l`, `Rzl`) cleanly
        let mut generic_params: Vec<String> = Vec::new();
        let mut generic_where: Option<String> = None;
        if let Some(body_no_gen) = sig_body.strip_suffix("SHRzl") {
            generic_params.push("A".into());
            generic_where = Some("A: Swift.Hashable".into());
            sig_body = body_no_gen;
        } else if let Some(body_no_gen) = sig_body.strip_suffix("Rzl") {
            generic_params.push("A".into());
            sig_body = body_no_gen;
        } else if let Some(body_no_gen) = sig_body.strip_suffix('l') {
            if let Some(r_pos) = body_no_gen.rfind('r') {
                let count_str = &body_no_gen[r_pos + 1..];
                let n = count_str
                    .trim_end_matches('_')
                    .parse::<usize>()
                    .map(|k| k + 2)
                    .unwrap_or(2);
                for g in 0..n.min(8) {
                    generic_params.push(((b'A' + g as u8) as char).to_string());
                }
                sig_body = &body_no_gen[..r_pos];
            } else {
                generic_params.push("A".into());
                sig_body = body_no_gen;
            }
        }

        // Strip Swift 6 typed throws (`YK`) / `throws` (`K`) / `async` (`Ya`)
        if let Some(s) = sig_body.strip_suffix("YaYK") {
            effects.push("async".to_owned());
            effects.push("throws(<error>)".to_owned());
            sig_body = s;
        } else if let Some(s) = sig_body.strip_suffix("YK") {
            effects.push("throws(<error>)".to_owned());
            sig_body = s;
        } else if let Some(s) = sig_body.strip_suffix("YaK") {
            effects.push("async".to_owned());
            effects.push("throws".to_owned());
            sig_body = s;
        } else if let Some(s) = sig_body.strip_suffix("Ya") {
            effects.push("async".to_owned());
            sig_body = s;
        } else if let Some(s) = sig_body.strip_suffix('K') {
            effects.push("throws".to_owned());
            sig_body = s;
        }

        let mut lcur = Cursor::new(sig_body);
        lcur.subs = cur.subs.clone();
        lcur.module = module.clone();
        lcur.owner = cur.owner.clone();

        let mut labels: Vec<Option<String>> = Vec::new();
        if lcur.eat("y") {
            // empty label list
        } else {
            while let Some(c) = lcur.peek() {
                if c == '_' {
                    lcur.pos += 1;
                    labels.push(None);
                } else if c.is_ascii_digit() || lcur.rem().starts_with("00") {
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

        let mut types = Vec::new();
        let mut seen_sep = false;
        while !lcur.rem().is_empty() {
            if lcur.eat("_") {
                seen_sep = true;
                continue;
            }
            if lcur.rem() == "t" {
                lcur.pos += 1;
                break;
            }
            if lcur.eat("Yb") {
                if let Some(prev) = types.last_mut() {
                    *prev = format!("@Sendable {prev}");
                }
                continue;
            }
            if lcur.eat("XC") {
                if let Some(prev) = types.last_mut() {
                    *prev = format!("@convention(c) {prev}");
                }
                continue;
            }
            if lcur.eat("Xb") {
                if let Some(prev) = types.last_mut() {
                    *prev = format!("@convention(block) {prev}");
                }
                continue;
            }
            if lcur.eat("c") && types.len() >= 2 {
                let p_ty = types.pop().unwrap_or_default();
                let r_ty = types.pop().unwrap_or_else(|| "()".into());
                let fn_ty = if p_ty == "()" {
                    format!("() -> {r_ty}")
                } else {
                    format!("({p_ty}) -> {r_ty}")
                };
                types.push(fn_ty);
                continue;
            }
            if let Some(chunk) = lcur.parse_types_names() {
                types.extend(chunk);
            } else {
                break;
            }
            if !seen_sep && lcur.peek() == Some('t') && lcur.pos + 1 == lcur.s.len() {
                lcur.pos += 1;
                break;
            }
        }

        // If typed throws (`YK`), the last parsed type item is the thrown error type when >= 2 types exist!
        if effects.iter().any(|e| e == "throws(<error>)") && types.len() >= 2 {
            typed_err = types.pop();
        }
        if let Some(err_ty) = typed_err {
            for e in &mut effects {
                if e == "throws(<error>)" {
                    *e = format!("throws({err_ty})");
                }
            }
        }

        let (ret_ty, param_tys) = if types.is_empty() {
            ("()".to_owned(), Vec::new())
        } else {
            let ret = types.remove(0);
            if types.len() == 1 && (types[0] == "()" || types[0] == "Void") {
                (ret, Vec::new())
            } else {
                (ret, types)
            }
        };

        let mut out = String::new();
        if is_actor {
            out.push_str("actor ");
        }
        let _ = write!(&mut out, "{owner_path}");
        if !member_name.is_empty() {
            let _ = write!(&mut out, ".{member_name}");
        }
        if !generic_params.is_empty() {
            if let Some(ref gw) = generic_where {
                let _ = write!(&mut out, "<{} where {gw}>", generic_params.join(", "));
            } else {
                let _ = write!(&mut out, "<{}>", generic_params.join(", "));
            }
        }
        out.push('(');
        for (i, pty) in param_tys.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            if let Some(Some(lbl)) = labels.get(i) {
                let _ = write!(&mut out, "{lbl}: {pty}");
            } else {
                let _ = write!(&mut out, "{pty}");
            }
        }
        out.push(')');
        for eff in &effects {
            let _ = write!(&mut out, " {eff}");
        }
        if ret_ty != "()" && ret_ty != "Void" {
            let _ = write!(&mut out, " -> {ret_ty}");
        } else {
            out.push_str(" -> ()");
        }
        out
    };

    let mut final_out = String::new();
    if let Some(ref sp) = spec_prefix {
        final_out.push_str(sp);
        final_out.push(' ');
    }
    if let Some(ref cs) = closure_sig_rendered {
        final_out.push_str(cs);
    } else if let Some(ref cp) = closure_prefix {
        final_out.push_str(cp);
    }
    if let Some(tp) = thunk_prefix {
        final_out.push_str(tp);
    }
    final_out.push_str(&formatted_core);
    final_out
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

    let (body_no_spec, _) = split_specialization_suffix(body);
    let mut cur = Cursor::new(body_no_spec);
    let module = cur.parse_ident()?;
    if module.is_empty() {
        return None;
    }
    cur.module = module.clone();

    // Parse chain of `<len><ident>[C|V|O|P]` until we reach the member identifier or type suffix.
    let mut owner_type: Option<String> = None;
    let mut owner_kind: Option<SwiftOwnerKind> = None;
    let mut member_name = String::new();

    if cur
        .peek()
        .is_some_and(|c| c.is_ascii_digit() || cur.rem().starts_with("00"))
    {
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
            if cur
                .peek()
                .is_some_and(|c| c.is_ascii_digit() || cur.rem().starts_with("00"))
            {
                member_name = cur.parse_ident().unwrap_or_default();
            }
        } else {
            member_name = first;
        }
    }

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

    let stripped_resume = (0..10).find_map(|idx| {
        let ty_suf = format!("TY{idx}_");
        let tq_suf = format!("TQ{idx}_");
        rem.strip_suffix(&ty_suf)
            .or_else(|| rem.strip_suffix(&tq_suf))
    });
    let (sig_core, is_throwing, is_async, has_typed_error) = if let Some(s) = stripped_resume {
        if let Some(base) = s.strip_suffix("YaYKF") {
            (base, true, true, true)
        } else if let Some(base) = s.strip_suffix("YaKF") {
            (base, true, true, false)
        } else if let Some(base) = s.strip_suffix("YaF") {
            (base, false, true, false)
        } else {
            (s, false, true, false)
        }
    } else if rem.strip_suffix("YaKFTu").is_some() || rem.strip_suffix("YaFTu").is_some() {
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
    } else if let Some(s) = rem.strip_suffix("YaYKF") {
        (s, true, true, true)
    } else if let Some(s) = rem.strip_suffix("YaKF") {
        (s, true, true, false)
    } else if let Some(s) = rem.strip_suffix("YaF") {
        (s, false, true, false)
    } else if let Some(s) = rem.strip_suffix("YKF") {
        (s, true, false, true)
    } else if let Some(s) = rem.strip_suffix("KF") {
        (s, true, false, false)
    } else if let Some(s) = rem.strip_suffix('F') {
        (s, false, false, false)
    } else if rem.strip_suffix("FTW").is_some() || rem.strip_suffix("TW").is_some() {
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
        let core = rem.split("Tf4").next().unwrap_or(rem);
        let core = core
            .strip_suffix("YaYKF")
            .or_else(|| core.strip_suffix("YaKF"))
            .or_else(|| core.strip_suffix("YaF"))
            .or_else(|| core.strip_suffix("YKF"))
            .or_else(|| core.strip_suffix("KF"))
            .or_else(|| core.strip_suffix('F'))
            .unwrap_or(core);
        (
            core,
            rem.contains("KFTf4") || rem.contains("YaKFTf4"),
            rem.contains("YaFTf4") || rem.contains("YaKFTf4"),
            false,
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

    let mut lcur = Cursor::new(sig_core);
    lcur.subs = cur.subs.clone();
    lcur.module = module.clone();
    lcur.owner = owner_type.clone();

    let mut labels: Vec<Option<String>> = Vec::new();
    if lcur.eat("y") {
        // empty label list
    } else {
        while let Some(c) = lcur.peek() {
            if c == '_' {
                lcur.pos += 1;
                labels.push(None);
            } else if c.is_ascii_digit() || lcur.rem().starts_with("00") {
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

    if has_typed_error && collected.len() >= 2 {
        let _ = collected.pop();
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

    #[test]
    fn punycode_and_swift6_demangler_roundtrip() {
        assert_eq!(decode_swift_punycode("caf_dma").as_deref(), Some("café"));
        assert_eq!(decode_swift_punycode("tda").as_deref(), Some("ü"));
        let puny = demangle_swift("_$s4Demo007caf_dmayyF");
        assert!(puny.contains("Demo.café"), "{puny}");

        let typed_throws = demangle_swift("_$s4Demo9parseDataySiSSAA10ParseErrorOYKF");
        assert!(
            typed_throws.contains("throws(Demo.ParseError)")
                && typed_throws.contains("-> Swift.Int"),
            "{typed_throws}"
        );

        let spec = demangle_swift("_$s4Demo8identityyxxlFSi_Tg5");
        assert!(
            spec.contains("generic specialization <Swift.Int>") && spec.contains("Demo.identity"),
            "{spec}"
        );
    }
}
