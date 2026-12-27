use crate::ast::*;
use crate::cache::compute_source_digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeus_core::arch::Endian;

pub type IncludeResolver<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn parse_slaspec(
    source: &str,
    resolver: Option<IncludeResolver<'_>>,
) -> Result<SleighSpec, String> {
    let mut defines = BTreeMap::<String, String>::new();
    let mut active_stack = vec!["<inline>".to_string()];
    let mut collected = Vec::<(String, String)>::new();
    let expanded = preprocess_with_stack(
        "<inline>",
        source,
        &mut defines,
        resolver,
        &mut active_stack,
        &mut collected,
        0,
    )?;
    let mut spec = SleighSpec::default();
    let mut parser = Parser::new(&expanded);
    parser.parse_file(&mut spec, None)?;
    Ok(spec)
}

pub fn parse_slaspec_file(
    path: &Path,
    include_dirs: &[PathBuf],
) -> Result<(SleighSpec, SleighSourceBundle), String> {
    let canonical_root = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let root_source = std::fs::read_to_string(&canonical_root)
        .map_err(|e| format!("Could not read SLEIGH spec '{}': {e}", path.display()))?;
    let root_name = canonical_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("root.slaspec")
        .to_string();

    let mut defines = BTreeMap::<String, String>::new();
    let mut active_stack = vec![canonical_root.to_string_lossy().into_owned()];
    let mut collected = Vec::<(String, String)>::new();
    let expanded = preprocess_fs(
        &canonical_root,
        &root_source,
        include_dirs,
        &mut defines,
        &mut active_stack,
        &mut collected,
        0,
    )?;

    let mut spec = SleighSpec::default();
    let mut parser = Parser::new(&expanded);
    parser.parse_file(&mut spec, None)?;

    let sha256 = compute_source_digest(&root_name, &root_source, &collected);
    let includes = collected.into_iter().map(|(name, _)| name).collect();
    let bundle = SleighSourceBundle {
        root: root_name,
        includes,
        sha256,
    };
    Ok((spec, bundle))
}

fn resolve_include_fs(
    current_file: &Path,
    inc_path: &str,
    include_dirs: &[PathBuf],
) -> Option<(PathBuf, String)> {
    let mut candidates = Vec::new();
    if let Some(parent) = current_file.parent() {
        candidates.push(parent.join(inc_path));
    }
    for dir in include_dirs {
        candidates.push(dir.join(inc_path));
    }
    let rel = PathBuf::from(inc_path);
    if rel.is_absolute() {
        candidates.insert(0, rel);
    }
    for cand in candidates {
        if cand.is_file()
            && let Ok(text) = std::fs::read_to_string(&cand)
        {
            let canon = std::fs::canonicalize(&cand).unwrap_or(cand);
            return Some((canon, text));
        }
    }
    None
}

fn preprocess_fs(
    current_file: &Path,
    source: &str,
    include_dirs: &[PathBuf],
    defines: &mut BTreeMap<String, String>,
    active_stack: &mut Vec<String>,
    collected: &mut Vec<(String, String)>,
    depth: usize,
) -> Result<String, String> {
    let file_label = current_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    preprocess_core(
        file_label,
        source,
        defines,
        depth,
        &mut |inc_path, line_no, defines, active_stack, collected, next_depth| {
            let Some((resolved_path, inc_text)) =
                resolve_include_fs(current_file, inc_path, include_dirs)
            else {
                return Err(format!(
                    "{file_label}:{line_no}: could not resolve @include \"{inc_path}\""
                ));
            };
            let key = resolved_path.to_string_lossy().into_owned();
            if active_stack.contains(&key) {
                let mut chain = active_stack.clone();
                chain.push(key);
                return Err(format!(
                    "{file_label}:{line_no}: circular @include detected: {}",
                    chain.join(" -> ")
                ));
            }
            if !collected.iter().any(|(k, _)| k == inc_path) {
                collected.push((inc_path.to_string(), inc_text.clone()));
            }
            active_stack.push(key);
            let res = preprocess_fs(
                &resolved_path,
                &inc_text,
                include_dirs,
                defines,
                active_stack,
                collected,
                next_depth,
            );
            active_stack.pop();
            res
        },
        active_stack,
        collected,
    )
}

fn preprocess_with_stack(
    file_label: &str,
    source: &str,
    defines: &mut BTreeMap<String, String>,
    resolver: Option<IncludeResolver<'_>>,
    active_stack: &mut Vec<String>,
    collected: &mut Vec<(String, String)>,
    depth: usize,
) -> Result<String, String> {
    preprocess_core(
        file_label,
        source,
        defines,
        depth,
        &mut |inc_path, line_no, defines, active_stack, collected, next_depth| {
            let resolver = resolver.ok_or_else(|| {
                format!(
                    "{file_label}:{line_no}: @include \"{inc_path}\" requires an include resolver"
                )
            })?;
            if active_stack.iter().any(|entry| entry == inc_path) {
                let mut chain = active_stack.clone();
                chain.push(inc_path.to_string());
                return Err(format!(
                    "{file_label}:{line_no}: circular @include detected: {}",
                    chain.join(" -> ")
                ));
            }
            let inc = resolver(inc_path).ok_or_else(|| {
                format!("{file_label}:{line_no}: could not resolve @include \"{inc_path}\"")
            })?;
            if !collected.iter().any(|(k, _)| k == inc_path) {
                collected.push((inc_path.to_string(), inc.clone()));
            }
            active_stack.push(inc_path.to_string());
            let res = preprocess_with_stack(
                inc_path,
                &inc,
                defines,
                Some(resolver),
                active_stack,
                collected,
                next_depth,
            );
            active_stack.pop();
            res
        },
        active_stack,
        collected,
    )
}

#[allow(clippy::too_many_arguments)]
fn preprocess_core<F>(
    file_label: &str,
    source: &str,
    defines: &mut BTreeMap<String, String>,
    depth: usize,
    include_fn: &mut F,
    active_stack: &mut Vec<String>,
    collected: &mut Vec<(String, String)>,
) -> Result<String, String>
where
    F: FnMut(
        &str,
        usize,
        &mut BTreeMap<String, String>,
        &mut Vec<String>,
        &mut Vec<(String, String)>,
        usize,
    ) -> Result<String, String>,
{
    if depth > 16 {
        return Err(format!(
            "{file_label}: SLEIGH @include recursion depth exceeded."
        ));
    }
    let mut out = String::with_capacity(source.len());
    let mut cond_stack: Vec<(bool, bool)> = Vec::new(); // (currently_active, any_branch_taken)

    let is_active = |stack: &[(bool, bool)]| stack.iter().all(|(active, _)| *active);

    for (line_idx, raw_line) in source.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_comment(raw_line);
        let trimmed = line.trim();
        if let Some(directive) = trimmed.strip_prefix('@') {
            let mut parts = directive.split_whitespace();
            let kw = parts.next().unwrap_or("");
            match kw {
                "ifdef" => {
                    let name = parts
                        .next()
                        .ok_or_else(|| format!("{file_label}:{line_no}: @ifdef missing symbol"))?;
                    let parent = is_active(&cond_stack);
                    let taken = parent && defines.contains_key(name);
                    cond_stack.push((taken, taken));
                }
                "ifndef" => {
                    let name = parts
                        .next()
                        .ok_or_else(|| format!("{file_label}:{line_no}: @ifndef missing symbol"))?;
                    let parent = is_active(&cond_stack);
                    let taken = parent && !defines.contains_key(name);
                    cond_stack.push((taken, taken));
                }
                "if" => {
                    let rest = directive.strip_prefix("if").unwrap_or("").trim();
                    let parent = is_active(&cond_stack);
                    let taken = parent && eval_preproc_cond(rest, defines);
                    cond_stack.push((taken, taken));
                }
                "elif" => {
                    let rest = directive.strip_prefix("elif").unwrap_or("").trim();
                    let Some((_, already_taken)) = cond_stack.pop() else {
                        return Err(format!("{file_label}:{line_no}: unexpected @elif"));
                    };
                    let parent = is_active(&cond_stack);
                    let taken = parent && !already_taken && eval_preproc_cond(rest, defines);
                    cond_stack.push((taken, already_taken || taken));
                }
                "else" => {
                    let Some((_, already_taken)) = cond_stack.pop() else {
                        return Err(format!("{file_label}:{line_no}: unexpected @else"));
                    };
                    let parent = is_active(&cond_stack);
                    let taken = parent && !already_taken;
                    cond_stack.push((taken, true));
                }
                "endif" => {
                    if cond_stack.pop().is_none() {
                        return Err(format!("{file_label}:{line_no}: unexpected @endif"));
                    }
                }
                "define" if is_active(&cond_stack) => {
                    let rest = directive.strip_prefix("define").unwrap_or("").trim();
                    let (name, val) = match rest.split_once(char::is_whitespace) {
                        Some((n, v)) => {
                            let expanded_v = expand_macros(v.trim(), defines);
                            (n.trim(), expanded_v.trim().trim_matches('"').to_string())
                        }
                        None => (rest, "1".to_string()),
                    };
                    if name.is_empty() {
                        return Err(format!("{file_label}:{line_no}: @define missing name"));
                    }
                    defines.insert(name.to_string(), val);
                }
                "undef" if is_active(&cond_stack) => {
                    if let Some(name) = parts.next() {
                        defines.remove(name);
                    }
                }
                "include" if is_active(&cond_stack) => {
                    let rest = directive.strip_prefix("include").unwrap_or("").trim();
                    let expanded_rest = expand_macros(rest, defines);
                    let inc_path = expanded_rest.trim().trim_matches('"');
                    let expanded_inc = include_fn(
                        inc_path,
                        line_no,
                        defines,
                        active_stack,
                        collected,
                        depth + 1,
                    )?;
                    out.push_str(&expanded_inc);
                    out.push('\n');
                }
                _ => {
                    if !is_active(&cond_stack) {
                        out.push('\n');
                        continue;
                    }
                }
            }
            out.push('\n');
            continue;
        }
        if !is_active(&cond_stack) {
            out.push('\n');
            continue;
        }
        let expanded_line = expand_macros(line, defines);
        out.push_str(&expanded_line);
        out.push('\n');
    }
    if !cond_stack.is_empty() {
        return Err(format!(
            "{file_label}: Unterminated @ifdef/@ifndef/@if block."
        ));
    }
    Ok(out)
}

fn eval_preproc_cond(expr: &str, defines: &BTreeMap<String, String>) -> bool {
    let mut parser = PreprocCondParser {
        src: expr.trim(),
        pos: 0,
        defines,
    };
    parser.parse_or()
}

struct PreprocCondParser<'a> {
    src: &'a str,
    pos: usize,
    defines: &'a BTreeMap<String, String>,
}

impl<'a> PreprocCondParser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn eat_str(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.rest().starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> bool {
        let mut lhs = self.parse_and();
        while self.eat_str("||") {
            let rhs = self.parse_and();
            lhs = lhs || rhs;
        }
        lhs
    }

    fn parse_and(&mut self) -> bool {
        let mut lhs = self.parse_unary();
        while self.eat_str("&&") {
            let rhs = self.parse_unary();
            lhs = lhs && rhs;
        }
        lhs
    }

    fn parse_unary(&mut self) -> bool {
        self.skip_ws();
        if self.rest().starts_with('!') && !self.rest().starts_with("!=") {
            self.pos += 1;
            return !self.parse_unary();
        }
        if self.eat_str("(") {
            let val = self.parse_or();
            let _ = self.eat_str(")");
            return val;
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> bool {
        let lhs = self.parse_atom();
        self.skip_ws();
        let op = if self.eat_str("==") {
            Some("==")
        } else if self.eat_str("!=") {
            Some("!=")
        } else if self.eat_str("<=") {
            Some("<=")
        } else if self.eat_str(">=") {
            Some(">=")
        } else if self.eat_str("<") {
            Some("<")
        } else if self.eat_str(">") {
            Some(">")
        } else {
            None
        };
        if let Some(op) = op {
            let rhs = self.parse_atom();
            return match op {
                "==" => lhs == rhs,
                "!=" => lhs != rhs,
                _ => match (parse_preproc_int(&lhs), parse_preproc_int(&rhs)) {
                    (Some(a), Some(b)) => match op {
                        "<=" => a <= b,
                        ">=" => a >= b,
                        "<" => a < b,
                        ">" => a > b,
                        _ => false,
                    },
                    _ => match op {
                        "<=" => lhs <= rhs,
                        ">=" => lhs >= rhs,
                        "<" => lhs < rhs,
                        ">" => lhs > rhs,
                        _ => false,
                    },
                },
            };
        }
        if let Some(n) = parse_preproc_int(&lhs) {
            n != 0
        } else {
            !lhs.is_empty() && lhs != "0" && lhs != "false"
        }
    }

    fn parse_atom(&mut self) -> String {
        self.skip_ws();
        let rest = self.rest();
        if let Some(after) = rest.strip_prefix("defined") {
            let after_ws = after.trim_start();
            if let Some(inner) = after_ws.strip_prefix('(')
                && let Some(end) = inner.find(')')
            {
                let sym = inner[..end].trim();
                let consumed = rest.len() - inner[end + 1..].len();
                self.pos += consumed;
                return if self.defines.contains_key(sym) {
                    "1".to_string()
                } else {
                    "0".to_string()
                };
            }
        }
        if let Some(after_q) = rest.strip_prefix('"') {
            self.pos += 1;
            let mut s = String::new();
            for (i, ch) in after_q.char_indices() {
                if ch == '"' {
                    self.pos += i + 1;
                    return expand_macros(&s, self.defines);
                }
                s.push(ch);
            }
            self.pos = self.src.len();
            return expand_macros(&s, self.defines);
        }
        if let Some(after_d) = rest.strip_prefix("$(")
            && let Some(end) = after_d.find(')')
        {
            let key = after_d[..end].trim();
            self.pos += 2 + end + 1;
            return self
                .defines
                .get(key)
                .map(|v| expand_macros(v, self.defines))
                .unwrap_or_default();
        }
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() || matches!(ch, '(' | ')' | '=' | '!' | '<' | '>' | '&' | '|') {
                break;
            }
            self.pos += ch.len_utf8();
        }
        let tok = self.src[start..self.pos].trim();
        if let Some(val) = self.defines.get(tok) {
            expand_macros(val, self.defines)
        } else if parse_preproc_int(tok).is_some() {
            tok.to_string()
        } else {
            String::new()
        }
    }
}

fn parse_preproc_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

fn expand_macros(line: &str, defines: &BTreeMap<String, String>) -> String {
    if !line.contains("$(") {
        return line.to_string();
    }
    let mut current = line.to_string();
    for _ in 0..16 {
        if !current.contains("$(") {
            break;
        }
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        let mut changed = false;
        while let Some(pos) = rest.find("$(") {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + 2..];
            if let Some(end) = after.find(')') {
                let key = after[..end].trim();
                if let Some(val) = defines.get(key) {
                    out.push_str(val);
                    changed = true;
                } else {
                    out.push_str("$(");
                    out.push_str(key);
                    out.push(')');
                }
                rest = &after[end + 1..];
            } else {
                out.push_str("$(");
                rest = after;
            }
        }
        out.push_str(rest);
        current = out;
        if !changed {
            break;
        }
    }
    current
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' && in_string {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_string = !in_string;
            continue;
        }
        if ch == '#' && !in_string {
            return &line[..idx];
        }
    }
    line
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(u64),
    Sym(&'static str),
}

struct Lexer<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> Result<Option<Tok>, String> {
        self.skip_ws();
        let rest = self.rest();
        if rest.is_empty() {
            return Ok(None);
        }
        let ch = rest.chars().next().unwrap();
        if ch == '"' {
            self.pos += 1;
            let mut s = String::new();
            let mut escape = false;
            while let Some(c) = self.rest().chars().next() {
                self.pos += c.len_utf8();
                if escape {
                    s.push(match c {
                        'n' => '\n',
                        't' => '\t',
                        '\\' => '\\',
                        '"' => '"',
                        other => other,
                    });
                    escape = false;
                } else if c == '\\' {
                    escape = true;
                } else if c == '"' {
                    return Ok(Some(Tok::Str(s)));
                } else {
                    s.push(c);
                }
            }
            return Err("Unterminated string literal in SLEIGH spec.".into());
        }

        // Three-char / two-char operators
        const MULTI: [&str; 23] = [
            "...", "s>>", "s<<", "s<=", "s>=", "f==", "f!=", "f<=", "f>=", "==", "!=", "<=", ">=",
            "<<", ">>", "&&", "||", "^^", "s/", "s%", "s<", "s>", "f+",
        ];
        for op in MULTI {
            if rest.starts_with(op) {
                self.pos += op.len();
                return Ok(Some(Tok::Sym(op)));
            }
        }
        const MULTI_F: [&str; 5] = ["f-", "f*", "f/", "f<", "f>"];
        for op in MULTI_F {
            if rest.starts_with(op) {
                self.pos += op.len();
                return Ok(Some(Tok::Sym(op)));
            }
        }

        if ch.is_ascii_digit() {
            let start = self.pos;
            if rest.starts_with("0x") || rest.starts_with("0X") {
                self.pos += 2;
                while let Some(c) = self.rest().chars().next() {
                    if c.is_ascii_hexdigit() || c == '_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let raw = self.src[start + 2..self.pos].replace('_', "");
                let val = u64::from_str_radix(&raw, 16)
                    .map_err(|e| format!("Invalid hex integer 0x{raw}: {e}"))?;
                return Ok(Some(Tok::Num(val)));
            }
            if rest.starts_with("0b") || rest.starts_with("0B") {
                self.pos += 2;
                while let Some(c) = self.rest().chars().next() {
                    if matches!(c, '0' | '1' | '_') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let raw = self.src[start + 2..self.pos].replace('_', "");
                let val = u64::from_str_radix(&raw, 2)
                    .map_err(|e| format!("Invalid binary integer 0b{raw}: {e}"))?;
                return Ok(Some(Tok::Num(val)));
            }
            while let Some(c) = self.rest().chars().next() {
                if c.is_ascii_digit() || c == '_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let raw = self.src[start..self.pos].replace('_', "");
            let val = raw
                .parse::<u64>()
                .map_err(|e| format!("Invalid integer {raw}: {e}"))?;
            return Ok(Some(Tok::Num(val)));
        }

        if ch.is_ascii_alphabetic() || ch == '_' || ch == '.' {
            let start = self.pos;
            while let Some(c) = self.rest().chars().next() {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '.') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            return Ok(Some(Tok::Ident(self.src[start..self.pos].to_string())));
        }

        let single = match ch {
            ';' => ";",
            ':' => ":",
            ',' => ",",
            '=' => "=",
            '<' => "<",
            '>' => ">",
            '&' => "&",
            '|' => "|",
            '^' => "^",
            '~' => "~",
            '!' => "!",
            '+' => "+",
            '-' => "-",
            '*' => "*",
            '/' => "/",
            '%' => "%",
            '(' => "(",
            ')' => ")",
            '[' => "[",
            ']' => "]",
            '{' => "{",
            '}' => "}",
            '@' => "@",
            '$' => "$",
            '#' => "#",
            _ => {
                self.pos += ch.len_utf8();
                return Err(format!("Unexpected character '{ch}' in SLEIGH spec."));
            }
        };
        self.pos += ch.len_utf8();
        Ok(Some(Tok::Sym(single)))
    }
}

struct WithContext {
    table: Option<String>,
    pattern: PatternExpr,
    ctx_actions: Vec<ContextAction>,
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    tokens: Vec<Tok>,
    macro_seq: u64,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            tokens: Vec::new(),
            macro_seq: 1,
        }
    }

    fn ensure_tokenized(&mut self) -> Result<(), String> {
        if !self.tokens.is_empty() {
            return Ok(());
        }
        let mut lex = Lexer::new(self.src);
        while let Some(tok) = lex.next_token()? {
            self.tokens.push(tok);
        }
        Ok(())
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, delta: usize) -> Option<&Tok> {
        self.tokens.get(self.pos + delta)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.tokens.get(self.pos).cloned()?;
        self.pos += 1;
        Some(tok)
    }

    fn peek_ident(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Ident(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn peek_sym(&self, sym: &str) -> bool {
        matches!(self.peek(), Some(Tok::Sym(s)) if *s == sym)
    }

    fn eat_sym(&mut self, sym: &str) -> bool {
        if self.peek_sym(sym) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, sym: &str) -> Result<(), String> {
        if self.eat_sym(sym) {
            Ok(())
        } else {
            Err(format!("Expected '{sym}', got {:?}", self.peek()))
        }
    }

    fn eat_ident(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Ident(s)) => Ok(s),
            other => Err(format!("Expected identifier, got {other:?}")),
        }
    }

    fn expect_num(&mut self) -> Result<u64, String> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(n),
            other => Err(format!("Expected integer, got {other:?}")),
        }
    }

    fn expect_signed_num(&mut self) -> Result<i64, String> {
        if self.eat_sym("-") {
            let n = self.expect_num()?;
            Ok(-(n as i64))
        } else {
            Ok(self.expect_num()? as i64)
        }
    }

    fn parse_file(
        &mut self,
        spec: &mut SleighSpec,
        with_ctx: Option<&WithContext>,
    ) -> Result<(), String> {
        self.ensure_tokenized()?;
        while self.peek().is_some() {
            if with_ctx.is_some() && self.eat_sym("}") {
                return Ok(());
            }
            match self.peek_ident() {
                Some("define") => self.parse_define(spec)?,
                Some("attach") => self.parse_attach(spec)?,
                Some("macro") => self.parse_macro(spec)?,
                Some("with") => self.parse_with(spec, with_ctx)?,
                _ => self.parse_constructor(spec, with_ctx)?,
            }
        }
        Ok(())
    }

    fn parse_define(&mut self, spec: &mut SleighSpec) -> Result<(), String> {
        self.expect_ident()?; // "define"
        let kind = self.expect_ident()?;
        match kind.as_str() {
            "endian" => {
                self.expect_sym("=")?;
                let val = self.expect_ident()?;
                spec.endian = match val.as_str() {
                    "big" => Endian::Big,
                    "little" => Endian::Little,
                    _ => return Err(format!("Unknown endian '{val}'")),
                };
                self.expect_sym(";")?;
            }
            "alignment" => {
                self.expect_sym("=")?;
                spec.alignment = self.expect_num()? as u8;
                self.expect_sym(";")?;
            }
            "space" => {
                let name = self.expect_ident()?;
                let mut kind_sp = SpaceKind::Ram;
                let mut size = 4u16;
                let mut wordsize = 1u16;
                let mut is_default = false;
                while !self.eat_sym(";") {
                    let attr = self.expect_ident()?;
                    match attr.as_str() {
                        "default" => is_default = true,
                        "type" => {
                            self.expect_sym("=")?;
                            let t = self.expect_ident()?;
                            kind_sp = match t.as_str() {
                                "ram_space" => SpaceKind::Ram,
                                "register_space" => SpaceKind::Register,
                                "unique_space" => SpaceKind::Unique,
                                "const_space" => SpaceKind::Const,
                                _ => SpaceKind::Ram,
                            };
                        }
                        "size" => {
                            self.expect_sym("=")?;
                            size = self.expect_num()? as u16;
                        }
                        "wordsize" => {
                            self.expect_sym("=")?;
                            wordsize = self.expect_num()? as u16;
                        }
                        _ => {
                            if self.eat_sym("=") {
                                let _ = self.next();
                            }
                        }
                    }
                }
                if is_default {
                    spec.default_space = name.clone();
                    spec.pointer_bytes = size;
                }
                spec.spaces.push(SpaceDef {
                    name,
                    kind: kind_sp,
                    size,
                    wordsize,
                    is_default,
                });
            }
            "register" => {
                let mut offset = 0u64;
                let mut size = 4u16;
                while !self.peek_sym("[") {
                    let attr = self.expect_ident()?;
                    self.expect_sym("=")?;
                    match attr.as_str() {
                        "offset" => offset = self.expect_num()?,
                        "size" => size = self.expect_num()? as u16,
                        _ => {
                            let _ = self.next();
                        }
                    }
                }
                self.expect_sym("[")?;
                let mut cur_offset = offset;
                while !self.eat_sym("]") {
                    let _ = self.eat_sym(",");
                    if self.eat_sym("]") {
                        break;
                    }
                    let reg_name = self.expect_ident()?;
                    if reg_name != "_" {
                        spec.registers.insert(
                            reg_name.clone(),
                            RegisterDef {
                                name: reg_name,
                                offset: cur_offset,
                                size,
                            },
                        );
                    }
                    cur_offset += u64::from(size);
                }
                self.expect_sym(";")?;
            }
            "token" => {
                let name = self.expect_ident()?;
                self.expect_sym("(")?;
                let bit_size = self.expect_num()? as u16;
                self.expect_sym(")")?;
                let mut endian = None;
                let mut fields = Vec::new();
                while !self.eat_sym(";") {
                    let ident = self.expect_ident()?;
                    if ident == "endian" {
                        self.expect_sym("=")?;
                        let val = self.expect_ident()?;
                        endian = Some(match val.as_str() {
                            "big" => Endian::Big,
                            "little" => Endian::Little,
                            _ => return Err(format!("Unknown token endian '{val}'")),
                        });
                        continue;
                    }
                    self.expect_sym("=")?;
                    self.expect_sym("(")?;
                    let bit_start = self.expect_num()? as u16;
                    self.expect_sym(",")?;
                    let bit_end = self.expect_num()? as u16;
                    self.expect_sym(")")?;
                    let mut signed = false;
                    let mut hex = false;
                    while let Some(mod_kw) = self.peek_ident() {
                        if !matches!(mod_kw, "signed" | "dec" | "hex") {
                            break;
                        }
                        // Make sure next token isn't '=', which would mean another field named e.g. `dec=(...)`
                        if matches!(self.peek_at(1), Some(Tok::Sym("="))) {
                            break;
                        }
                        let kw = self.expect_ident()?;
                        match kw.as_str() {
                            "signed" => signed = true,
                            "hex" => hex = true,
                            "dec" => hex = false,
                            _ => {}
                        }
                    }
                    spec.field_tokens.insert(ident.clone(), name.clone());
                    fields.push(FieldDef {
                        name: ident,
                        bit_start,
                        bit_end,
                        signed,
                        hex,
                        is_context: false,
                    });
                }
                spec.tokens.insert(
                    name.clone(),
                    TokenDef {
                        name,
                        bit_size,
                        endian,
                        fields,
                    },
                );
            }
            "context" => {
                let _reg = self.expect_ident()?;
                let paren = self.eat_sym("(");
                while !self.eat_sym(";") {
                    if paren && self.eat_sym(")") {
                        self.expect_sym(";")?;
                        break;
                    }
                    let _ = self.eat_sym(",");
                    if paren && self.eat_sym(")") {
                        self.expect_sym(";")?;
                        break;
                    }
                    if !paren && self.eat_sym(";") {
                        break;
                    }
                    let fname = self.expect_ident()?;
                    self.expect_sym("=")?;
                    self.expect_sym("(")?;
                    let bit_start = self.expect_num()? as u16;
                    self.expect_sym(",")?;
                    let bit_end = self.expect_num()? as u16;
                    self.expect_sym(")")?;
                    let mut signed = false;
                    let mut hex = false;
                    let mut noflow = false;
                    while let Some(mod_kw) = self.peek_ident() {
                        if !matches!(mod_kw, "signed" | "dec" | "hex" | "noflow") {
                            break;
                        }
                        if matches!(self.peek_at(1), Some(Tok::Sym("="))) {
                            break;
                        }
                        let kw = self.expect_ident()?;
                        match kw.as_str() {
                            "signed" => signed = true,
                            "hex" => hex = true,
                            "dec" => hex = false,
                            "noflow" => noflow = true,
                            _ => {}
                        }
                    }
                    spec.context_noflow.insert(fname.clone(), noflow);
                    spec.context_fields.insert(
                        fname.clone(),
                        FieldDef {
                            name: fname,
                            bit_start,
                            bit_end,
                            signed,
                            hex,
                            is_context: true,
                        },
                    );
                }
            }
            "bitrange" => {
                while !self.eat_sym(";") {
                    let _ = self.eat_sym(",");
                    if self.eat_sym(";") {
                        break;
                    }
                    let alias = self.expect_ident()?;
                    self.expect_sym("=")?;
                    let reg = self.expect_ident()?;
                    self.expect_sym("[")?;
                    let bit_off = self.expect_num()? as u16;
                    self.expect_sym(",")?;
                    let bit_len = self.expect_num()? as u16;
                    self.expect_sym("]")?;
                    spec.bitranges.insert(alias, (reg, bit_off, bit_len));
                }
            }
            "pcodeop" => {
                if self.eat_sym("[") {
                    while !self.eat_sym("]") {
                        let _ = self.eat_sym(",");
                        if self.eat_sym("]") {
                            break;
                        }
                        spec.pcode_ops.push(self.expect_ident()?);
                    }
                } else {
                    spec.pcode_ops.push(self.expect_ident()?);
                }
                self.expect_sym(";")?;
            }
            _ => {
                // Skip unknown define directive up to ';'
                while let Some(tok) = self.next() {
                    if tok == Tok::Sym(";") {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn parse_attach(&mut self, spec: &mut SleighSpec) -> Result<(), String> {
        self.expect_ident()?; // "attach"
        let kind = self.expect_ident()?;
        self.expect_sym("[")?;
        let mut fields = Vec::new();
        while !self.eat_sym("]") {
            let _ = self.eat_sym(",");
            if self.eat_sym("]") {
                break;
            }
            fields.push(self.expect_ident()?);
        }
        self.expect_sym("[")?;
        let attachment = match kind.as_str() {
            "variables" => {
                let mut regs = Vec::new();
                while !self.eat_sym("]") {
                    let _ = self.eat_sym(",");
                    if self.eat_sym("]") {
                        break;
                    }
                    let r = self.expect_ident()?;
                    regs.push((r != "_").then_some(r));
                }
                AttachKind::Variables(regs)
            }
            "values" => {
                let mut vals = Vec::new();
                while !self.eat_sym("]") {
                    let _ = self.eat_sym(",");
                    if self.eat_sym("]") {
                        break;
                    }
                    if self.eat_ident("_") {
                        vals.push(None);
                    } else {
                        vals.push(Some(self.expect_signed_num()?));
                    }
                }
                AttachKind::Values(vals)
            }
            "names" => {
                let mut names = Vec::new();
                while !self.eat_sym("]") {
                    let _ = self.eat_sym(",");
                    if self.eat_sym("]") {
                        break;
                    }
                    match self.next() {
                        Some(Tok::Str(s)) => names.push(Some(s)),
                        Some(Tok::Ident(s)) if s == "_" => names.push(None),
                        Some(Tok::Ident(s)) => names.push(Some(s)),
                        other => {
                            return Err(format!("Unexpected token in attach names: {other:?}"));
                        }
                    }
                }
                AttachKind::Names(names)
            }
            _ => return Err(format!("Unknown attach kind '{kind}'")),
        };
        self.expect_sym(";")?;
        for f in fields {
            spec.attachments.insert(f, attachment.clone());
        }
        Ok(())
    }

    fn parse_macro(&mut self, spec: &mut SleighSpec) -> Result<(), String> {
        self.expect_ident()?; // "macro"
        let name = self.expect_ident()?;
        self.expect_sym("(")?;
        let mut params = Vec::new();
        if !self.peek_sym(")") {
            loop {
                params.push(self.expect_ident()?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_sym(")")?;
        let body = self.parse_pcode_block(spec)?;
        spec.macros
            .insert(name.clone(), MacroDef { name, params, body });
        Ok(())
    }

    fn parse_with(
        &mut self,
        spec: &mut SleighSpec,
        outer: Option<&WithContext>,
    ) -> Result<(), String> {
        self.expect_ident()?; // "with"
        let table = if !self.peek_sym(":") {
            Some(self.expect_ident()?)
        } else {
            None
        };
        self.expect_sym(":")?;
        let mut pattern = if self.peek_sym("[") || self.peek_sym("{") {
            PatternExpr::Any
        } else {
            self.parse_pattern_expr(spec)?
        };
        let mut ctx_actions = if self.peek_sym("[") {
            self.parse_context_block()?
        } else {
            Vec::new()
        };
        let resolved_table = if let Some(out) = outer {
            pattern = PatternExpr::And(Box::new(out.pattern.clone()), Box::new(pattern));
            let mut combined = out.ctx_actions.clone();
            combined.extend(ctx_actions);
            ctx_actions = combined;
            table.or_else(|| out.table.clone())
        } else {
            table
        };
        self.expect_sym("{")?;
        let ctx = WithContext {
            table: resolved_table,
            pattern,
            ctx_actions,
        };
        self.parse_file(spec, Some(&ctx))
    }

    fn parse_constructor(
        &mut self,
        spec: &mut SleighSpec,
        with_ctx: Option<&WithContext>,
    ) -> Result<(), String> {
        let table = if self.peek_sym(":") {
            "instruction".to_string()
        } else {
            self.expect_ident()?
        };
        self.expect_sym(":")?;

        let mut display = Vec::new();
        let mut saw_mnemonic_sep = false;
        let mut first_piece = true;
        while !self.eat_ident("is") {
            let tok = self
                .next()
                .ok_or_else(|| "Unexpected EOF in constructor display".to_string())?;
            if tok == Tok::Sym("^") {
                continue;
            }
            if !first_piece && !saw_mnemonic_sep {
                display.push(DisplayPiece::MnemonicSep);
                saw_mnemonic_sep = true;
            }
            first_piece = false;
            match tok {
                Tok::Str(s) => display.push(DisplayPiece::Literal(s)),
                Tok::Ident(s) => display.push(DisplayPiece::Symbol(s)),
                Tok::Num(n) => display.push(DisplayPiece::Literal(n.to_string())),
                Tok::Sym(s) => display.push(DisplayPiece::Literal(s.to_string())),
            }
        }

        let mut pattern = self.parse_pattern_expr(spec)?;
        let mut context_actions = if self.peek_sym("[") {
            self.parse_context_block()?
        } else {
            Vec::new()
        };
        if let Some(ctx) = with_ctx
            && ctx.table.as_deref().is_none_or(|t| t == table)
        {
            pattern = PatternExpr::And(Box::new(ctx.pattern.clone()), Box::new(pattern));
            let mut merged = ctx.ctx_actions.clone();
            merged.extend(context_actions);
            context_actions = merged;
        }
        let (semantics, unimpl) = if self.eat_ident("unimpl") {
            (Vec::new(), true)
        } else {
            (self.parse_pcode_block(spec)?, false)
        };
        let specificity = pattern_specificity(&pattern, spec);
        let list = spec.tables.entry(table.clone()).or_default();
        let ordinal = list.len();
        list.push(ConstructorDef {
            table,
            display,
            pattern,
            context_actions,
            semantics,
            unimpl,
            specificity,
            ordinal,
        });
        Ok(())
    }

    fn parse_pattern_expr(&mut self, spec: &SleighSpec) -> Result<PatternExpr, String> {
        self.parse_pattern_concat(spec)
    }

    fn parse_pattern_concat(&mut self, spec: &SleighSpec) -> Result<PatternExpr, String> {
        let mut left = self.parse_pattern_or(spec)?;
        while self.eat_sym(";") {
            let right = self.parse_pattern_or(spec)?;
            left = PatternExpr::Concat(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_pattern_or(&mut self, spec: &SleighSpec) -> Result<PatternExpr, String> {
        let mut left = self.parse_pattern_and(spec)?;
        while self.eat_sym("|") {
            let right = self.parse_pattern_and(spec)?;
            left = PatternExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_pattern_and(&mut self, spec: &SleighSpec) -> Result<PatternExpr, String> {
        let mut left = self.parse_pattern_atom(spec)?;
        while self.eat_sym("&") {
            let right = self.parse_pattern_atom(spec)?;
            left = PatternExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_pattern_atom(&mut self, spec: &SleighSpec) -> Result<PatternExpr, String> {
        let leading_ellipsis = self.eat_sym("...");
        let mut expr = if self.eat_sym("(") {
            let inner = self.parse_pattern_expr(spec)?;
            self.expect_sym(")")?;
            inner
        } else {
            let name = self.expect_ident()?;
            if name == "epsilon" {
                PatternExpr::Any
            } else if self.eat_sym(":") {
                let table_name = self.expect_ident()?;
                PatternExpr::SubtableRef {
                    binding_name: name,
                    table_name,
                }
            } else {
                let op = match self.peek() {
                    Some(Tok::Sym("=")) => Some(CmpOp::Eq),
                    Some(Tok::Sym("!=")) => Some(CmpOp::Ne),
                    Some(Tok::Sym("<")) => Some(CmpOp::Lt),
                    Some(Tok::Sym(">")) => Some(CmpOp::Gt),
                    Some(Tok::Sym("<=")) => Some(CmpOp::Le),
                    Some(Tok::Sym(">=")) => Some(CmpOp::Ge),
                    _ => None,
                };
                if let Some(op) = op {
                    self.next();
                    let value = self.expect_signed_num()?;
                    if spec.context_fields.contains_key(&name) {
                        PatternExpr::ContextConstraint {
                            field: name,
                            op,
                            value,
                        }
                    } else {
                        let token =
                            spec.field_tokens.get(&name).cloned().ok_or_else(|| {
                                format!("Unknown token field '{name}' in pattern")
                            })?;
                        PatternExpr::BitConstraint {
                            token,
                            field: name,
                            op,
                            value,
                        }
                    }
                } else if let Some(token) = spec.field_tokens.get(&name).cloned() {
                    PatternExpr::BitConstraint {
                        token,
                        field: name,
                        op: CmpOp::Any,
                        value: 0,
                    }
                } else if spec.context_fields.contains_key(&name) {
                    PatternExpr::ContextConstraint {
                        field: name,
                        op: CmpOp::Any,
                        value: 0,
                    }
                } else {
                    PatternExpr::SubtableRef {
                        binding_name: name.clone(),
                        table_name: name,
                    }
                }
            }
        };
        if leading_ellipsis {
            expr = PatternExpr::EllipsisLeft(Box::new(expr));
        }
        if self.eat_sym("...") {
            expr = PatternExpr::EllipsisRight(Box::new(expr));
        }
        Ok(expr)
    }

    fn parse_context_block(&mut self) -> Result<Vec<ContextAction>, String> {
        self.expect_sym("[")?;
        let mut actions = Vec::new();
        while !self.eat_sym("]") {
            if self.eat_ident("globalset") {
                self.expect_sym("(")?;
                let addr_sym = self.expect_ident()?;
                self.expect_sym(",")?;
                let field = self.expect_ident()?;
                self.expect_sym(")")?;
                actions.push(ContextAction::GlobalSet { addr_sym, field });
            } else {
                let field = self.expect_ident()?;
                self.expect_sym("=")?;
                let expr = self.parse_ctx_expr()?;
                actions.push(ContextAction::Assign { field, expr });
            }
            let _ = self.eat_sym(";");
        }
        Ok(actions)
    }

    fn parse_ctx_expr(&mut self) -> Result<ContextExpr, String> {
        self.parse_ctx_or()
    }

    fn parse_ctx_or(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_xor()?;
        while self.eat_sym("|") {
            let rhs = self.parse_ctx_xor()?;
            lhs = ContextExpr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_ctx_xor(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_and()?;
        while self.eat_sym("^") {
            let rhs = self.parse_ctx_and()?;
            lhs = ContextExpr::Binary(BinOp::Xor, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_ctx_and(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_shift()?;
        while self.eat_sym("&") {
            let rhs = self.parse_ctx_shift()?;
            lhs = ContextExpr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_ctx_shift(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_add()?;
        loop {
            if self.eat_sym("<<") {
                let rhs = self.parse_ctx_add()?;
                lhs = ContextExpr::Binary(BinOp::Shl, Box::new(lhs), Box::new(rhs));
            } else if self.eat_sym(">>") {
                let rhs = self.parse_ctx_add()?;
                lhs = ContextExpr::Binary(BinOp::LShr, Box::new(lhs), Box::new(rhs));
            } else if self.eat_sym("s>>") {
                let rhs = self.parse_ctx_add()?;
                lhs = ContextExpr::Binary(BinOp::AShr, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_ctx_add(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_mul()?;
        loop {
            if self.eat_sym("+") {
                let rhs = self.parse_ctx_mul()?;
                lhs = ContextExpr::Binary(BinOp::Add, Box::new(lhs), Box::new(rhs));
            } else if self.eat_sym("-") {
                let rhs = self.parse_ctx_mul()?;
                lhs = ContextExpr::Binary(BinOp::Sub, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_ctx_mul(&mut self) -> Result<ContextExpr, String> {
        let mut lhs = self.parse_ctx_atom()?;
        loop {
            if self.eat_sym("*") {
                let rhs = self.parse_ctx_atom()?;
                lhs = ContextExpr::Binary(BinOp::Mul, Box::new(lhs), Box::new(rhs));
            } else if self.eat_sym("/") {
                let rhs = self.parse_ctx_atom()?;
                lhs = ContextExpr::Binary(BinOp::UDiv, Box::new(lhs), Box::new(rhs));
            } else if self.eat_sym("%") {
                let rhs = self.parse_ctx_atom()?;
                lhs = ContextExpr::Binary(BinOp::URem, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_ctx_atom(&mut self) -> Result<ContextExpr, String> {
        if self.eat_sym("(") {
            let inner = self.parse_ctx_expr()?;
            self.expect_sym(")")?;
            return Ok(inner);
        }
        if self.eat_sym("-") {
            return Ok(ContextExpr::Unary(
                UnaryOp::Neg,
                Box::new(self.parse_ctx_atom()?),
            ));
        }
        if self.eat_sym("~") {
            return Ok(ContextExpr::Unary(
                UnaryOp::Not,
                Box::new(self.parse_ctx_atom()?),
            ));
        }
        match self.next() {
            Some(Tok::Num(n)) => Ok(ContextExpr::Const(n as i64)),
            Some(Tok::Ident(s)) => Ok(ContextExpr::Sym(s)),
            other => Err(format!("Unexpected token in context expression: {other:?}")),
        }
    }

    fn parse_pcode_block(&mut self, spec: &SleighSpec) -> Result<Vec<PcodeStmt>, String> {
        self.expect_sym("{")?;
        let mut stmts = Vec::new();
        while !self.eat_sym("}") {
            if self.eat_sym(";") {
                continue;
            }
            let stmt = self.parse_pcode_stmt(spec)?;
            if let PcodeStmt::UserOp {
                name,
                dst: None,
                args,
            } = &stmt
                && let Some(mac) = spec.macros.get(name)
            {
                stmts.extend(expand_macro_body(mac, args, &mut self.macro_seq, spec, 0)?);
                continue;
            }
            if let PcodeStmt::Assign {
                dst:
                    PcodeLhs::Sym {
                        name,
                        size: Some(sz),
                    },
                ..
            } = &stmt
                && !spec.registers.contains_key(name)
                && !stmts
                    .iter()
                    .any(|s| matches!(s, PcodeStmt::LocalDecl { name: n, .. } if n == name))
            {
                stmts.push(PcodeStmt::LocalDecl {
                    name: name.clone(),
                    size: *sz,
                });
            }
            stmts.push(stmt);
        }
        Ok(stmts)
    }

    fn parse_pcode_stmt(&mut self, spec: &SleighSpec) -> Result<PcodeStmt, String> {
        if self.eat_sym("<") {
            let label = self.expect_ident()?;
            self.expect_sym(">")?;
            return Ok(PcodeStmt::Label(label));
        }
        if self.eat_ident("local") {
            let name = self.expect_ident()?;
            let size = if self.eat_sym(":") {
                Some(self.expect_num()? as u16)
            } else {
                None
            };
            let decl_size = size.unwrap_or(spec.pointer_bytes);
            if self.eat_sym("=") {
                let expr = self.parse_expr(spec)?;
                self.expect_sym(";")?;
                return Ok(PcodeStmt::Assign {
                    dst: PcodeLhs::Sym {
                        name,
                        size: Some(decl_size),
                    },
                    expr,
                });
            }
            self.expect_sym(";")?;
            return Ok(PcodeStmt::LocalDecl {
                name,
                size: decl_size,
            });
        }
        if self.eat_ident("export") {
            let expr = self.parse_expr(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Export(expr));
        }
        if self.eat_ident("build") {
            let name = self.expect_ident()?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Build(name));
        }
        if self.eat_ident("delayslot") {
            self.expect_sym("(")?;
            let n = self.expect_num()? as u8;
            self.expect_sym(")")?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::DelaySlot(n));
        }
        if self.eat_ident("if") {
            let cond = self.parse_expr(spec)?;
            self.expect_ident_exact("goto")?;
            let target = self.parse_branch_target(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::CBranch { cond, target });
        }
        if self.eat_ident("goto") {
            if self.eat_sym("[") {
                let expr = self.parse_expr(spec)?;
                self.expect_sym("]")?;
                self.expect_sym(";")?;
                return Ok(PcodeStmt::BranchInd(expr));
            }
            let target = self.parse_branch_target(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Branch(target));
        }
        if self.eat_ident("call") {
            if self.eat_sym("[") {
                let expr = self.parse_expr(spec)?;
                self.expect_sym("]")?;
                self.expect_sym(";")?;
                return Ok(PcodeStmt::CallInd(expr));
            }
            let target = self.parse_branch_target(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Call(target));
        }
        if self.eat_ident("return") {
            if self.eat_sym("[") {
                let expr = self.parse_expr(spec)?;
                self.expect_sym("]")?;
                self.expect_sym(";")?;
                return Ok(PcodeStmt::Return(Some(expr)));
            }
            if !self.peek_sym(";") {
                let expr = self.parse_expr(spec)?;
                self.expect_sym(";")?;
                return Ok(PcodeStmt::Return(Some(expr)));
            }
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Return(None));
        }
        if self.eat_sym("*") {
            let (space, size) = self.parse_mem_prefix(spec)?;
            let addr = self.parse_expr_until_assign(spec)?;
            self.expect_sym("=")?;
            let val = self.parse_expr(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::Store {
                space,
                size,
                addr,
                val,
            });
        }

        // Assignment or function/macro call
        let name = self.expect_ident()?;
        if self.eat_sym("(") {
            let args = self.parse_arg_list(spec)?;
            self.expect_sym(";")?;
            return Ok(PcodeStmt::UserOp {
                name,
                dst: None,
                args,
            });
        }
        let dst = if self.eat_sym("[") {
            let bit_offset = self.expect_num()? as u16;
            self.expect_sym(",")?;
            let bit_len = self.expect_num()? as u16;
            self.expect_sym("]")?;
            PcodeLhs::BitSlice {
                name,
                bit_offset,
                bit_len,
            }
        } else if self.eat_sym(":") {
            let size = self.expect_num()? as u16;
            PcodeLhs::Sym {
                name,
                size: Some(size),
            }
        } else {
            PcodeLhs::Sym { name, size: None }
        };
        self.expect_sym("=")?;
        let expr = self.parse_expr(spec)?;
        self.expect_sym(";")?;
        Ok(PcodeStmt::Assign { dst, expr })
    }

    fn expect_ident_exact(&mut self, expected: &str) -> Result<(), String> {
        let got = self.expect_ident()?;
        if got == expected {
            Ok(())
        } else {
            Err(format!("Expected '{expected}', got '{got}'"))
        }
    }

    fn parse_branch_target(&mut self, spec: &SleighSpec) -> Result<BranchTarget, String> {
        if self.eat_sym("<") {
            let label = self.expect_ident()?;
            self.expect_sym(">")?;
            Ok(BranchTarget::LocalLabel(label))
        } else {
            Ok(BranchTarget::Direct(self.parse_expr(spec)?))
        }
    }

    fn parse_mem_prefix(&mut self, spec: &SleighSpec) -> Result<(String, u16), String> {
        let space = if self.eat_sym("[") {
            let s = self.expect_ident()?;
            self.expect_sym("]")?;
            s
        } else {
            spec.default_space.clone()
        };
        let size = if self.eat_sym(":") {
            self.expect_num()? as u16
        } else {
            spec.pointer_bytes
        };
        Ok((space, size))
    }

    fn parse_arg_list(&mut self, spec: &SleighSpec) -> Result<Vec<PcodeExpr>, String> {
        let mut args = Vec::new();
        if !self.peek_sym(")") {
            loop {
                args.push(self.parse_expr(spec)?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_sym(")")?;
        Ok(args)
    }

    fn parse_expr_until_assign(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        // Parse expression where top-level '=' is NOT consumed as comparison (used on LHS of `*=`).
        self.parse_unary(spec)
    }

    fn parse_expr(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        self.parse_bool_or(spec)
    }

    fn parse_bool_or(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_bool_xor(spec)?;
        while self.eat_sym("||") {
            let rhs = self.parse_bool_xor(spec)?;
            lhs = PcodeExpr::Binary(BinOp::BoolOr, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bool_xor(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_bool_and(spec)?;
        while self.eat_sym("^^") {
            let rhs = self.parse_bool_and(spec)?;
            lhs = PcodeExpr::Binary(BinOp::BoolXor, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bool_and(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_cmp(spec)?;
        while self.eat_sym("&&") {
            let rhs = self.parse_cmp(spec)?;
            lhs = PcodeExpr::Binary(BinOp::BoolAnd, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_bit_or(spec)?;
        loop {
            let op = if self.eat_sym("==") {
                BinOp::Eq
            } else if self.eat_sym("!=") {
                BinOp::Ne
            } else if self.eat_sym("<") {
                BinOp::ULt
            } else if self.eat_sym("<=") {
                BinOp::ULe
            } else if self.eat_sym(">") {
                BinOp::UGt
            } else if self.eat_sym(">=") {
                BinOp::UGe
            } else if self.eat_sym("s<") {
                BinOp::SLt
            } else if self.eat_sym("s<=") {
                BinOp::SLe
            } else if self.eat_sym("s>") {
                BinOp::SGt
            } else if self.eat_sym("s>=") {
                BinOp::SGe
            } else if self.eat_sym("f==") {
                BinOp::FEq
            } else if self.eat_sym("f!=") {
                BinOp::FNe
            } else if self.eat_sym("f<") {
                BinOp::FLt
            } else if self.eat_sym("f<=") {
                BinOp::FLe
            } else if self.eat_sym("f>") {
                BinOp::FGt
            } else if self.eat_sym("f>=") {
                BinOp::FGe
            } else {
                break;
            };
            let rhs = self.parse_bit_or(spec)?;
            lhs = PcodeExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bit_or(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_bit_xor(spec)?;
        while self.eat_sym("|") {
            let rhs = self.parse_bit_xor(spec)?;
            lhs = PcodeExpr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_bit_and(spec)?;
        while self.eat_sym("^") {
            let rhs = self.parse_bit_and(spec)?;
            lhs = PcodeExpr::Binary(BinOp::Xor, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_shift(spec)?;
        while self.eat_sym("&") {
            let rhs = self.parse_shift(spec)?;
            lhs = PcodeExpr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_add(spec)?;
        loop {
            let op = if self.eat_sym("<<") {
                BinOp::Shl
            } else if self.eat_sym(">>") {
                BinOp::LShr
            } else if self.eat_sym("s>>") {
                BinOp::AShr
            } else {
                break;
            };
            let rhs = self.parse_add(spec)?;
            lhs = PcodeExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_mul(spec)?;
        loop {
            let op = if self.eat_sym("+") {
                BinOp::Add
            } else if self.eat_sym("-") {
                BinOp::Sub
            } else if self.eat_sym("f+") {
                BinOp::FAdd
            } else if self.eat_sym("f-") {
                BinOp::FSub
            } else {
                break;
            };
            let rhs = self.parse_mul(spec)?;
            lhs = PcodeExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut lhs = self.parse_unary(spec)?;
        loop {
            let op = if self.eat_sym("*") {
                BinOp::Mul
            } else if self.eat_sym("/") {
                BinOp::UDiv
            } else if self.eat_sym("%") {
                BinOp::URem
            } else if self.eat_sym("s/") {
                BinOp::SDiv
            } else if self.eat_sym("s%") {
                BinOp::SRem
            } else if self.eat_sym("f*") {
                BinOp::FMul
            } else if self.eat_sym("f/") {
                BinOp::FDiv
            } else {
                break;
            };
            let rhs = self.parse_unary(spec)?;
            lhs = PcodeExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        if self.eat_sym("~") {
            return Ok(PcodeExpr::Unary(
                UnaryOp::Not,
                Box::new(self.parse_unary(spec)?),
            ));
        }
        if self.eat_sym("!") {
            return Ok(PcodeExpr::Unary(
                UnaryOp::BoolNot,
                Box::new(self.parse_unary(spec)?),
            ));
        }
        if self.eat_sym("-") {
            return Ok(PcodeExpr::Unary(
                UnaryOp::Neg,
                Box::new(self.parse_unary(spec)?),
            ));
        }
        if self.eat_sym("*") {
            let (space, size) = self.parse_mem_prefix(spec)?;
            let addr = self.parse_unary(spec)?;
            return Ok(PcodeExpr::Load {
                space,
                size,
                addr: Box::new(addr),
            });
        }
        if self.eat_sym("&") {
            let sym = self.expect_ident()?;
            let size = if self.eat_sym(":") {
                Some(self.expect_num()? as u16)
            } else {
                None
            };
            return Ok(PcodeExpr::AddrOf { sym, size });
        }
        self.parse_postfix(spec)
    }

    fn parse_postfix(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        let mut expr = self.parse_primary(spec)?;
        loop {
            if self.eat_sym("[") {
                let bit_offset = self.expect_num()? as u16;
                self.expect_sym(",")?;
                let bit_len = self.expect_num()? as u16;
                self.expect_sym("]")?;
                expr = PcodeExpr::BitSlice {
                    expr: Box::new(expr),
                    bit_offset,
                    bit_len,
                };
            } else if self.eat_sym("(") {
                let byte_offset = self.expect_num()? as u16;
                self.expect_sym(")")?;
                expr = PcodeExpr::Subpiece {
                    expr: Box::new(expr),
                    byte_offset,
                    size: None,
                };
            } else if self.eat_sym(":") {
                let bytes = self.expect_num()? as u16;
                if let PcodeExpr::Const(v, None) = expr {
                    expr = PcodeExpr::Const(v, Some(bytes));
                } else if let PcodeExpr::Subpiece {
                    expr: inner,
                    byte_offset,
                    size: None,
                } = expr
                {
                    expr = PcodeExpr::Subpiece {
                        expr: inner,
                        byte_offset,
                        size: Some(bytes),
                    };
                } else {
                    expr = PcodeExpr::Trunc {
                        expr: Box::new(expr),
                        bytes,
                    };
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, spec: &SleighSpec) -> Result<PcodeExpr, String> {
        if self.eat_sym("(") {
            let inner = self.parse_expr(spec)?;
            self.expect_sym(")")?;
            return Ok(inner);
        }
        match self.next() {
            Some(Tok::Num(n)) => Ok(PcodeExpr::Const(n, None)),
            Some(Tok::Ident(name)) => {
                if self.eat_sym("(") {
                    let args = self.parse_arg_list(spec)?;
                    let is_intrinsic = matches!(
                        name.as_str(),
                        "zext"
                            | "sext"
                            | "carry"
                            | "scarry"
                            | "sborrow"
                            | "int2float"
                            | "trunc"
                            | "lzcount"
                            | "popcount"
                            | "abs"
                            | "sqrt"
                            | "ceil"
                            | "floor"
                            | "round"
                            | "nan"
                            | "float2float"
                            | "cpool"
                            | "newobject"
                    ) || spec.pcode_ops.iter().any(|op| op == &name);
                    if !is_intrinsic
                        && args.len() == 1
                        && let PcodeExpr::Const(byte_offset, None) = args[0]
                    {
                        Ok(PcodeExpr::Subpiece {
                            expr: Box::new(PcodeExpr::Sym(name)),
                            byte_offset: byte_offset as u16,
                            size: None,
                        })
                    } else {
                        Ok(PcodeExpr::CallIntrinsic { name, args })
                    }
                } else {
                    Ok(PcodeExpr::Sym(name))
                }
            }
            other => Err(format!("Unexpected token in p-code expression: {other:?}")),
        }
    }
}

fn pattern_specificity(pat: &PatternExpr, spec: &SleighSpec) -> u32 {
    match pat {
        PatternExpr::BitConstraint {
            token, field, op, ..
        } => {
            if *op == CmpOp::Any {
                return 0;
            }
            if *op != CmpOp::Eq {
                return 1;
            }
            spec.tokens
                .get(token)
                .and_then(|t| t.fields.iter().find(|f| &f.name == field))
                .map_or(1, |f| u32::from(f.bit_len()))
        }
        PatternExpr::ContextConstraint { field, op, .. } => {
            if *op == CmpOp::Any {
                return 0;
            }
            if *op != CmpOp::Eq {
                return 1;
            }
            spec.context_fields
                .get(field)
                .map_or(1, |f| u32::from(f.bit_len()))
        }
        PatternExpr::SubtableRef { .. } | PatternExpr::Any => 0,
        PatternExpr::And(a, b) | PatternExpr::Concat(a, b) => {
            pattern_specificity(a, spec).saturating_add(pattern_specificity(b, spec))
        }
        PatternExpr::Or(a, b) => pattern_specificity(a, spec).min(pattern_specificity(b, spec)),
        PatternExpr::EllipsisLeft(p) | PatternExpr::EllipsisRight(p) => {
            pattern_specificity(p, spec)
        }
        PatternExpr::ByteMask { mask, .. } => mask.iter().map(|b| b.count_ones()).sum(),
        PatternExpr::ContextMask { mask, .. } => mask.count_ones(),
        PatternExpr::SlaMatch { pat, .. } => pattern_specificity(pat, spec),
    }
}

fn expand_macro_body(
    mac: &MacroDef,
    args: &[PcodeExpr],
    macro_seq: &mut u64,
    spec: &SleighSpec,
    depth: usize,
) -> Result<Vec<PcodeStmt>, String> {
    if depth > 16 {
        return Err(format!(
            "Macro '{}' expansion recursion depth exceeded",
            mac.name
        ));
    }
    if mac.params.len() != args.len() {
        return Err(format!(
            "Macro '{}' expected {} arguments, got {}",
            mac.name,
            mac.params.len(),
            args.len()
        ));
    }
    let inv_id = *macro_seq;
    *macro_seq += 1;

    let map: BTreeMap<&str, &PcodeExpr> = mac
        .params
        .iter()
        .map(String::as_str)
        .zip(args.iter())
        .collect();
    let mut local_map = BTreeMap::<String, String>::new();
    let mut label_map = BTreeMap::<String, String>::new();
    for s in &mac.body {
        match s {
            PcodeStmt::LocalDecl { name, .. } if !map.contains_key(name.as_str()) => {
                local_map
                    .entry(name.clone())
                    .or_insert_with(|| format!("__m{inv_id}_{name}"));
            }
            PcodeStmt::Label(lbl) => {
                label_map
                    .entry(lbl.clone())
                    .or_insert_with(|| format!("__m{inv_id}_{lbl}"));
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(mac.body.len());
    for stmt in &mac.body {
        let substituted = subst_stmt(stmt, &map, &local_map, &label_map);
        if let PcodeStmt::UserOp {
            name,
            dst: None,
            args: nested_args,
        } = &substituted
            && let Some(nested_mac) = spec.macros.get(name)
        {
            out.extend(expand_macro_body(
                nested_mac,
                nested_args,
                macro_seq,
                spec,
                depth + 1,
            )?);
            continue;
        }
        out.push(substituted);
    }
    Ok(out)
}

fn subst_stmt(
    stmt: &PcodeStmt,
    map: &BTreeMap<&str, &PcodeExpr>,
    locals: &BTreeMap<String, String>,
    labels: &BTreeMap<String, String>,
) -> PcodeStmt {
    match stmt {
        PcodeStmt::LocalDecl { name, size } => PcodeStmt::LocalDecl {
            name: locals.get(name).cloned().unwrap_or_else(|| name.clone()),
            size: *size,
        },
        PcodeStmt::Label(lbl) => {
            PcodeStmt::Label(labels.get(lbl).cloned().unwrap_or_else(|| lbl.clone()))
        }
        PcodeStmt::Assign { dst, expr } => PcodeStmt::Assign {
            dst: subst_lhs(dst, map, locals),
            expr: subst_expr(expr, map, locals),
        },
        PcodeStmt::Store {
            space,
            size,
            addr,
            val,
        } => PcodeStmt::Store {
            space: space.clone(),
            size: *size,
            addr: subst_expr(addr, map, locals),
            val: subst_expr(val, map, locals),
        },
        PcodeStmt::Branch(t) => PcodeStmt::Branch(subst_target(t, map, locals, labels)),
        PcodeStmt::CBranch { cond, target } => PcodeStmt::CBranch {
            cond: subst_expr(cond, map, locals),
            target: subst_target(target, map, locals, labels),
        },
        PcodeStmt::BranchInd(e) => PcodeStmt::BranchInd(subst_expr(e, map, locals)),
        PcodeStmt::Call(t) => PcodeStmt::Call(subst_target(t, map, locals, labels)),
        PcodeStmt::CallInd(e) => PcodeStmt::CallInd(subst_expr(e, map, locals)),
        PcodeStmt::Return(e) => PcodeStmt::Return(e.as_ref().map(|x| subst_expr(x, map, locals))),
        PcodeStmt::Export(e) => PcodeStmt::Export(subst_expr(e, map, locals)),
        PcodeStmt::UserOp { name, dst, args } => PcodeStmt::UserOp {
            name: name.clone(),
            dst: dst.as_ref().map(|l| subst_lhs(l, map, locals)),
            args: args.iter().map(|a| subst_expr(a, map, locals)).collect(),
        },
        other => other.clone(),
    }
}

fn subst_target(
    target: &BranchTarget,
    map: &BTreeMap<&str, &PcodeExpr>,
    locals: &BTreeMap<String, String>,
    labels: &BTreeMap<String, String>,
) -> BranchTarget {
    match target {
        BranchTarget::Direct(e) => BranchTarget::Direct(subst_expr(e, map, locals)),
        BranchTarget::LocalLabel(l) => {
            BranchTarget::LocalLabel(labels.get(l).cloned().unwrap_or_else(|| l.clone()))
        }
    }
}

fn subst_lhs(
    lhs: &PcodeLhs,
    map: &BTreeMap<&str, &PcodeExpr>,
    locals: &BTreeMap<String, String>,
) -> PcodeLhs {
    match lhs {
        PcodeLhs::Sym { name, size } => {
            if let Some(PcodeExpr::Sym(rep)) = map.get(name.as_str()) {
                PcodeLhs::Sym {
                    name: rep.clone(),
                    size: *size,
                }
            } else if let Some(renamed) = locals.get(name) {
                PcodeLhs::Sym {
                    name: renamed.clone(),
                    size: *size,
                }
            } else {
                lhs.clone()
            }
        }
        PcodeLhs::BitSlice {
            name,
            bit_offset,
            bit_len,
        } => {
            if let Some(PcodeExpr::Sym(rep)) = map.get(name.as_str()) {
                PcodeLhs::BitSlice {
                    name: rep.clone(),
                    bit_offset: *bit_offset,
                    bit_len: *bit_len,
                }
            } else if let Some(renamed) = locals.get(name) {
                PcodeLhs::BitSlice {
                    name: renamed.clone(),
                    bit_offset: *bit_offset,
                    bit_len: *bit_len,
                }
            } else {
                lhs.clone()
            }
        }
    }
}

fn subst_expr(
    expr: &PcodeExpr,
    map: &BTreeMap<&str, &PcodeExpr>,
    locals: &BTreeMap<String, String>,
) -> PcodeExpr {
    match expr {
        PcodeExpr::Sym(name) => {
            if let Some(rep) = map.get(name.as_str()) {
                (*rep).clone()
            } else if let Some(renamed) = locals.get(name) {
                PcodeExpr::Sym(renamed.clone())
            } else {
                expr.clone()
            }
        }
        PcodeExpr::BitSlice {
            expr,
            bit_offset,
            bit_len,
        } => PcodeExpr::BitSlice {
            expr: Box::new(subst_expr(expr, map, locals)),
            bit_offset: *bit_offset,
            bit_len: *bit_len,
        },
        PcodeExpr::Trunc { expr, bytes } => PcodeExpr::Trunc {
            expr: Box::new(subst_expr(expr, map, locals)),
            bytes: *bytes,
        },
        PcodeExpr::Subpiece {
            expr,
            byte_offset,
            size,
        } => PcodeExpr::Subpiece {
            expr: Box::new(subst_expr(expr, map, locals)),
            byte_offset: *byte_offset,
            size: *size,
        },
        PcodeExpr::Load { space, size, addr } => PcodeExpr::Load {
            space: space.clone(),
            size: *size,
            addr: Box::new(subst_expr(addr, map, locals)),
        },
        PcodeExpr::Unary(op, inner) => {
            PcodeExpr::Unary(*op, Box::new(subst_expr(inner, map, locals)))
        }
        PcodeExpr::Binary(op, l, r) => PcodeExpr::Binary(
            *op,
            Box::new(subst_expr(l, map, locals)),
            Box::new(subst_expr(r, map, locals)),
        ),
        PcodeExpr::CallIntrinsic { name, args } => PcodeExpr::CallIntrinsic {
            name: name.clone(),
            args: args.iter().map(|a| subst_expr(a, map, locals)).collect(),
        },
        other => other.clone(),
    }
}
