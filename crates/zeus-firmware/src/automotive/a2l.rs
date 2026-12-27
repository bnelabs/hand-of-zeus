#![forbid(unsafe_code)]

use super::databases::parse_num_u64;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};
use zeus_core::arch::Endian;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2lDataType {
    U8,
    I8,
    #[default]
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
}

impl A2lDataType {
    pub fn from_asap2(name: &str) -> Option<Self> {
        Some(match name {
            "UBYTE" => Self::U8,
            "SBYTE" => Self::I8,
            "UWORD" => Self::U16,
            "SWORD" => Self::I16,
            "ULONG" => Self::U32,
            "SLONG" => Self::I32,
            "A_UINT64" => Self::U64,
            "A_INT64" => Self::I64,
            "FLOAT32_IEEE" => Self::F32,
            "FLOAT64_IEEE" => Self::F64,
            _ => return None,
        })
    }

    pub fn asap2(self) -> &'static str {
        match self {
            Self::U8 => "UBYTE",
            Self::I8 => "SBYTE",
            Self::U16 => "UWORD",
            Self::I16 => "SWORD",
            Self::U32 => "ULONG",
            Self::I32 => "SLONG",
            Self::U64 => "A_UINT64",
            Self::I64 => "A_INT64",
            Self::F32 => "FLOAT32_IEEE",
            Self::F64 => "FLOAT64_IEEE",
        }
    }

    pub fn width(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    fn alignment_keyword(self) -> &'static str {
        match self {
            Self::U8 | Self::I8 => "ALIGNMENT_BYTE",
            Self::U16 | Self::I16 => "ALIGNMENT_WORD",
            Self::U32 | Self::I32 => "ALIGNMENT_LONG",
            Self::U64 | Self::I64 => "ALIGNMENT_INT64",
            Self::F32 => "ALIGNMENT_FLOAT32_IEEE",
            Self::F64 => "ALIGNMENT_FLOAT64_IEEE",
        }
    }

    pub fn limits(self) -> [f64; 2] {
        match self {
            Self::U8 => [0.0, f64::from(u8::MAX)],
            Self::I8 => [f64::from(i8::MIN), f64::from(i8::MAX)],
            Self::U16 => [0.0, f64::from(u16::MAX)],
            Self::I16 => [f64::from(i16::MIN), f64::from(i16::MAX)],
            Self::U32 => [0.0, f64::from(u32::MAX)],
            Self::I32 => [f64::from(i32::MIN), f64::from(i32::MAX)],
            Self::U64 => [0.0, u64::MAX as f64],
            Self::I64 => [i64::MIN as f64, i64::MAX as f64],
            Self::F32 => [f64::from(f32::MIN), f64::from(f32::MAX)],
            Self::F64 => [f64::MIN, f64::MAX],
        }
    }

    pub fn decode(self, bytes: &[u8], endian: Endian) -> Option<f64> {
        self.decode_masked(bytes, endian, None)
    }

    pub fn decode_masked(self, bytes: &[u8], endian: Endian, mask: Option<u64>) -> Option<f64> {
        let bytes = bytes.get(..self.width())?;
        let mut word = [0; 8];
        let raw = match endian {
            Endian::Little => {
                word[..bytes.len()].copy_from_slice(bytes);
                u64::from_le_bytes(word)
            }
            Endian::Big => {
                word[8 - bytes.len()..].copy_from_slice(bytes);
                u64::from_be_bytes(word)
            }
        };
        if let Some(mask) = mask {
            let full = u64::MAX >> (64 - bytes.len() * 8);
            if mask != full {
                if mask == 0
                    || mask & !full != 0
                    || !matches!(self, Self::U8 | Self::U16 | Self::U32 | Self::U64)
                {
                    return None;
                }
                return Some(((raw & mask) >> mask.trailing_zeros()) as f64);
            }
        }
        let value = match self {
            Self::U8 | Self::U16 | Self::U32 | Self::U64 => raw as f64,
            Self::I8 => f64::from(raw as i8),
            Self::I16 => f64::from(raw as i16),
            Self::I32 => f64::from(raw as i32),
            Self::I64 => (raw as i64) as f64,
            Self::F32 => f64::from(f32::from_bits(raw as u32)),
            Self::F64 => f64::from_bits(raw),
        };
        value.is_finite().then_some(value)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuMethod {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub unit: String,
    pub coeffs: Option<[f64; 6]>,
    pub vtab: BTreeMap<i64, String>,
    #[serde(default)]
    pub conversion_type: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub coeffs_linear: Option<[f64; 2]>,
    #[serde(default)]
    pub compu_tab_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuVtab {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub pairs: BTreeMap<i64, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<(f64, f64, String)>,
    pub default_value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuTab {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub conversion_type: String,
    pub pairs: Vec<(f64, f64)>,
    pub default_value: Option<f64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2lLayoutField {
    pub kind: String,
    pub position: u16,
    pub datatype: A2lDataType,
    pub index_mode: Option<String>,
    pub address_type: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2lRecordLayout {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub fields: Vec<A2lLayoutField>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alignments: BTreeMap<String, u16>,
    #[serde(default)]
    pub unmodeled_storage: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lAxisDescription {
    pub kind: String,
    pub compu_method: String,
    pub max_pts: u32,
    pub limits: [f64; 2],
    pub axis_pts_ref: Option<String>,
    pub byte_order: Option<Endian>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_axis: Option<A2lFixedAxis>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2lFixedAxis {
    Uniform { first: f64, step: f64, count: usize },
    Explicit(Vec<f64>),
}

impl A2lFixedAxis {
    pub fn points(&self, maximum: usize) -> Option<Vec<f64>> {
        match self {
            Self::Uniform { first, step, count } if (1..=maximum).contains(count) => (0..*count)
                .map(|i| {
                    let point = step.mul_add(i as f64, *first);
                    point.is_finite().then_some(point)
                })
                .collect(),
            Self::Explicit(points) if (1..=maximum).contains(&points.len()) => Some(points.clone()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCharacteristic {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub description: String,
    pub kind: String,
    pub address: u64,
    pub record_layout: String,
    pub compu_method: String,
    pub lower_limit: f64,
    pub upper_limit: f64,
    pub axis_refs: Vec<String>,
    #[serde(default)]
    pub axes: Vec<A2lAxisDescription>,
    #[serde(default)]
    pub byte_order: Option<Endian>,
    #[serde(default)]
    pub address_extension: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_mask: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lAxisPts {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub address: u64,
    pub max_pts: u32,
    pub compu_method: String,
    #[serde(default)]
    pub record_layout: String,
    #[serde(default)]
    pub limits: Option<[f64; 2]>,
    #[serde(default)]
    pub byte_order: Option<Endian>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lMeasurement {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub datatype: String,
    pub address: u64,
    pub compu_method: String,
    #[serde(default)]
    pub address_present: bool,
    #[serde(default)]
    pub limits: Option<[f64; 2]>,
    #[serde(default)]
    pub byte_order: Option<Endian>,
    #[serde(default)]
    pub address_extension: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_mask: Option<u64>,
    #[serde(default)]
    pub non_scalar_storage: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct A2lModuleDefaults {
    pub byte_order: Option<Endian>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alignments: BTreeMap<String, u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct A2lDatabase {
    pub project_name: String,
    pub characteristics: Vec<A2lCharacteristic>,
    pub axis_pts: Vec<A2lAxisPts>,
    pub measurements: Vec<A2lMeasurement>,
    pub compu_methods: Vec<A2lCompuMethod>,
    #[serde(default)]
    pub compu_vtabs: Vec<A2lCompuVtab>,
    #[serde(default)]
    pub compu_tabs: Vec<A2lCompuTab>,
    #[serde(default)]
    pub record_layouts: Vec<A2lRecordLayout>,
    #[serde(default)]
    pub byte_order: Option<Endian>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alignments: BTreeMap<String, u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub modules: BTreeMap<String, A2lModuleDefaults>,
}

impl A2lDatabase {
    pub fn record_layout(&self, name: &str) -> Option<&A2lRecordLayout> {
        unique(
            self.record_layouts
                .iter()
                .filter(|layout| layout.name == name),
        )
    }

    pub fn record_layout_in(&self, module: Option<&str>, name: &str) -> Option<&A2lRecordLayout> {
        unique(
            self.record_layouts
                .iter()
                .filter(|layout| layout.name == name && layout.module.as_deref() == module),
        )
    }

    pub fn compu_method(&self, name: &str) -> Option<&A2lCompuMethod> {
        unique(
            self.compu_methods
                .iter()
                .filter(|method| method.name == name),
        )
    }

    pub fn compu_method_in(&self, module: Option<&str>, name: &str) -> Option<&A2lCompuMethod> {
        unique(
            self.compu_methods
                .iter()
                .filter(|method| method.name == name && method.module.as_deref() == module),
        )
    }

    pub fn axis_pts_in(&self, module: Option<&str>, name: &str) -> Option<&A2lAxisPts> {
        unique(
            self.axis_pts
                .iter()
                .filter(|axis| axis.name == name && axis.module.as_deref() == module),
        )
    }

    pub fn byte_order_in(&self, module: Option<&str>) -> Option<Endian> {
        match module {
            Some(name) => self.modules.get(name)?.byte_order,
            None => self.byte_order,
        }
    }

    /// Compute the next aligned field address in a direct record layout.
    pub fn align_field(
        &self,
        layout: &A2lRecordLayout,
        datatype: A2lDataType,
        address: u64,
    ) -> Option<u64> {
        let key = datatype.alignment_keyword();
        let defaults = match layout.module.as_deref() {
            Some(module) => self.modules.get(module).map(|module| &module.alignments),
            None => Some(&self.alignments),
        };
        let alignment = u64::from(
            layout
                .alignments
                .get(key)
                .copied()
                .or_else(|| defaults.and_then(|defaults| defaults.get(key).copied()))
                .unwrap_or(1),
        );
        let remainder = address.checked_rem(alignment)?;
        address.checked_add(if remainder == 0 {
            0
        } else {
            alignment - remainder
        })
    }
}

fn unique<T>(mut choices: impl Iterator<Item = T>) -> Option<T> {
    let choice = choices.next()?;
    choices.next().is_none().then_some(choice)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum A2lPhysicalValue {
    Number(f64),
    Text(String),
}

fn integer_key(value: f64) -> Option<i64> {
    let rounded = value.round();
    (rounded >= i64::MIN as f64 && rounded < -(i64::MIN as f64)).then_some(rounded as i64)
}

fn inverse_rational(raw: f64, coeffs: [f64; 6], limits: Option<[f64; 2]>) -> Option<f64> {
    let [a, b, c, d, e, f] = coeffs;
    let [p, q, r] = [
        (-d).mul_add(raw, a),
        (-e).mul_add(raw, b),
        (-f).mul_add(raw, c),
    ];
    let valid = |physical: f64| {
        let denominator = if physical.abs() > 1.0 {
            // Scale by physical squared to keep the zero test finite.
            (f / physical + e) / physical + d
        } else {
            d.mul_add(physical, e).mul_add(physical, f)
        };
        physical.is_finite()
            && denominator.is_finite()
            && denominator != 0.0
            && limits.is_none_or(|[low, high]| (low..=high).contains(&physical))
    };
    if p == 0.0 {
        let root = -r / q;
        return (q != 0.0 && valid(root)).then_some(root);
    }
    let scale = p.abs().max(q.abs()).max(r.abs());
    let (p, q, r) = (p / scale, q / scale, r / scale);
    let discriminant = q.mul_add(q, -4.0 * p * r);
    if discriminant < 0.0 || !discriminant.is_finite() {
        return None;
    }
    if discriminant == 0.0 {
        let root = -q / (2.0 * p);
        return valid(root).then_some(root);
    }
    // Use the well-conditioned numerator, then recover the other root from
    // their product. Two admissible roots need an external branch choice.
    let numerator = -0.5 * (q + discriminant.sqrt().copysign(q));
    match [numerator / p, r / numerator] {
        [first, second] if valid(first) && (!valid(second) || first == second) => Some(first),
        [first, second] if !valid(first) && valid(second) => Some(second),
        _ => None,
    }
}

/// Decode an ECU-internal value using the named ASAP2 computation method.
pub fn convert_raw_to_physical(
    db: &A2lDatabase,
    method_name: &str,
    raw: f64,
    limits: Option<[f64; 2]>,
) -> Option<A2lPhysicalValue> {
    convert(db, db.compu_method(method_name), method_name, raw, limits)
}

pub fn convert_raw_to_physical_in(
    db: &A2lDatabase,
    module: Option<&str>,
    method_name: &str,
    raw: f64,
    limits: Option<[f64; 2]>,
) -> Option<A2lPhysicalValue> {
    convert(
        db,
        db.compu_method_in(module, method_name),
        method_name,
        raw,
        limits,
    )
}

fn convert(
    db: &A2lDatabase,
    method: Option<&A2lCompuMethod>,
    method_name: &str,
    raw: f64,
    limits: Option<[f64; 2]>,
) -> Option<A2lPhysicalValue> {
    if !raw.is_finite() {
        return None;
    }
    if matches!(method_name, "" | "NO_COMPU_METHOD") {
        return Some(A2lPhysicalValue::Number(raw));
    }
    let method = method?;
    let conversion = match method.conversion_type.as_str() {
        "" if method.coeffs.is_some() => "RAT_FUNC",
        "" if !method.vtab.is_empty() => "TAB_VERB",
        "" => "IDENTICAL",
        known => known,
    };
    let value = match conversion {
        "IDENTICAL" => raw,
        "LINEAR" => {
            let [a, b] = method.coeffs_linear?;
            a.mul_add(raw, b)
        }
        "RAT_FUNC" => inverse_rational(raw, method.coeffs?, limits)?,
        "FORM" => evaluate_formula(method.formula.as_deref()?, raw)?,
        "TAB_VERB" => {
            let key = integer_key(raw);
            let text = if let Some(name) = &method.compu_tab_ref {
                let table = unique(
                    db.compu_vtabs
                        .iter()
                        .filter(|table| table.name == *name && table.module == method.module),
                )?;
                let range = table.ranges.partition_point(|range| range.0 <= raw);
                let range = range.checked_sub(1).and_then(|i| table.ranges.get(i));
                range
                    .filter(|range| raw <= range.1)
                    .map(|range| &range.2)
                    .or_else(|| key.and_then(|key| table.pairs.get(&key)))
                    .or(table.default_value.as_ref())
            } else {
                key.and_then(|key| method.vtab.get(&key))
            };
            return text.cloned().map(A2lPhysicalValue::Text);
        }
        "TAB_NOINTP" | "TAB_INTP" => {
            let name = method.compu_tab_ref.as_ref()?;
            let table = unique(db.compu_tabs.iter().filter(|table| {
                table.name == *name
                    && table.module == method.module
                    && table.conversion_type == conversion
            }))?;
            let raw = if raw == 0.0 { 0.0 } else { raw };
            match table.pairs.binary_search_by(|(x, _)| x.total_cmp(&raw)) {
                Ok(i) => table.pairs[i].1,
                Err(i) if conversion == "TAB_INTP" && i > 0 && i < table.pairs.len() => {
                    let ((x0, y0), (x1, y1)) = (table.pairs[i - 1], table.pairs[i]);
                    let fraction = (raw - x0) / (x1 - x0);
                    (1.0 - fraction).mul_add(y0, fraction * y1)
                }
                Err(_) => table.default_value?,
            }
        }
        _ => return None,
    };
    value.is_finite().then_some(A2lPhysicalValue::Number(value))
}

fn evaluate_formula(formula: &str, raw: f64) -> Option<f64> {
    if formula.len() > 4096 {
        return None;
    }
    let mut source = formula;
    let value = expression(&mut source, raw, 0, 0)?;
    (source.trim().is_empty() && value.is_finite()).then_some(value)
}

fn expression(source: &mut &str, raw: f64, minimum_precedence: u8, depth: u8) -> Option<f64> {
    if depth >= 32 {
        return None;
    }
    *source = source.trim_start();
    let mut value = match source.as_bytes().first().copied() {
        Some(operator @ (b'+' | b'-')) => {
            *source = &source[1..];
            let operand = expression(source, raw, 3, depth + 1)?;
            if operator == b'-' { -operand } else { operand }
        }
        Some(b'(') => {
            *source = &source[1..];
            let inner = expression(source, raw, 0, depth + 1)?;
            *source = source.trim_start().strip_prefix(')')?;
            inner
        }
        Some(b'X') if source.starts_with("X1") => {
            *source = &source[2..];
            raw
        }
        _ => formula_number(source)?,
    };
    loop {
        *source = source.trim_start();
        let operator = source.as_bytes().first().copied();
        let precedence = match operator {
            Some(b'+' | b'-') => 1,
            Some(b'*' | b'/') => 2,
            _ => break,
        };
        if precedence < minimum_precedence {
            break;
        }
        *source = &source[1..];
        let rhs = expression(source, raw, precedence + 1, depth + 1)?;
        value = match operator {
            Some(b'+') => value + rhs,
            Some(b'-') => value - rhs,
            Some(b'*') => value * rhs,
            Some(b'/') => value / rhs,
            _ => unreachable!(),
        };
    }
    value.is_finite().then_some(value)
}

fn formula_number(source: &mut &str) -> Option<f64> {
    let bytes = source.as_bytes();
    let mut end = bytes
        .iter()
        .take_while(|b| b.is_ascii_digit() || **b == b'.')
        .count();
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        end += 1;
        if matches!(bytes.get(end), Some(b'+' | b'-')) {
            end += 1;
        }
        end += bytes[end..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
    }
    let value = source[..end].parse().ok()?;
    *source = &source[end..];
    Some(value)
}

#[derive(Clone)]
struct Token<'a> {
    value: Cow<'a, str>,
    quoted: bool,
}

impl Token<'_> {
    fn is(&self, symbol: &str) -> bool {
        !self.quoted && self.value == symbol
    }
}

struct Tokens<'a>(&'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.0 = self.0.trim_start_matches(|ch: char| ch.is_whitespace());
            if let Some(comment) = self.0.strip_prefix("/*") {
                self.0 = comment.split_once("*/")?.1;
            } else if let Some(comment) = self.0.strip_prefix("//") {
                self.0 = comment.split_once('\n')?.1;
            } else {
                break;
            }
        }
        if self.0.is_empty() {
            return None;
        }
        if let Some(quoted) = self.0.strip_prefix('"') {
            let mut escaped = false;
            for (i, ch) in quoted.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    self.0 = &quoted[i + 1..];
                    let value = &quoted[..i];
                    return Some(Token {
                        value: if value.contains('\\') {
                            Cow::Owned(unescape(value))
                        } else {
                            Cow::Borrowed(value)
                        },
                        quoted: true,
                    });
                }
            }
            self.0 = "";
            return None;
        }
        let end = self
            .0
            .char_indices()
            .find(|&(i, ch)| {
                ch.is_whitespace() || self.0[i..].starts_with("/*") || self.0[i..].starts_with("//")
            })
            .map_or(self.0.len(), |(i, _)| i);
        let (value, rest) = self.0.split_at(end);
        self.0 = rest;
        Some(Token {
            value: Cow::Borrowed(value),
            quoted: false,
        })
    }
}

fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(ch @ ('\\' | '"')) => out.push(ch),
                Some(ch) => {
                    out.push('\\');
                    out.push(ch);
                }
                None => out.push('\\'),
            },
            ch => out.push(ch),
        }
    }
    out
}

fn block<'a>(tokens: &mut Tokens<'a>, tag: &str, collect: bool) -> Result<Vec<Token<'a>>, String> {
    let mut names = vec![tag.to_owned()];
    let mut fields = Vec::new();
    while let Some(token) = tokens.next() {
        if token.is("/begin") || token.is("/end") {
            let name = tokens.next().ok_or("Missing A2L block name.")?;
            if token.is("/begin") {
                names.push(name.value.to_string());
            } else {
                if names.pop().as_deref() != Some(name.value.as_ref()) {
                    return Err(format!("Mismatched A2L block end: {}.", name.value));
                }
                if names.is_empty() {
                    return Ok(fields);
                }
            }
            if collect {
                fields.extend([token, name]);
            }
        } else if collect {
            fields.push(token);
        }
    }
    Err(format!("Unterminated A2L {tag} block."))
}

fn value<'t>(fields: &'t [Token<'_>], index: usize) -> Option<&'t str> {
    fields.get(index).map(|token| token.value.as_ref())
}

fn option<'t>(fields: &'t [Token<'_>], key: &str) -> Option<&'t str> {
    let mut depth = 0usize;
    for pair in fields.windows(2) {
        if pair[0].is("/begin") {
            depth += 1;
        } else if pair[0].is("/end") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && pair[0].is(key) {
            return value(pair, 1);
        }
    }
    None
}

fn number(raw: &str) -> Option<f64> {
    let value = raw.parse::<f64>().ok().or_else(|| {
        let (sign, raw) = raw.strip_prefix('-').map_or((1.0, raw), |s| (-1.0, s));
        parse_num_u64(raw.strip_prefix('+').unwrap_or(raw)).map(|n| sign * n as f64)
    })?;
    value.is_finite().then_some(value)
}

fn limits(fields: &[Token<'_>], index: usize) -> Option<[f64; 2]> {
    Some([
        number(value(fields, index)?)?,
        number(value(fields, index + 1)?)?,
    ])
}

fn byte_order(fields: &[Token<'_>]) -> Option<Endian> {
    match option(fields, "BYTE_ORDER")? {
        "MSB_FIRST" | "BIG_ENDIAN" => Some(Endian::Big),
        "MSB_LAST" | "LITTLE_ENDIAN" => Some(Endian::Little),
        _ => None,
    }
}

fn address_extension(fields: &[Token<'_>]) -> Option<u8> {
    u8::try_from(parse_num_u64(option(fields, "ECU_ADDRESS_EXTENSION")?)?).ok()
}

fn bit_mask(fields: &[Token<'_>]) -> Option<u64> {
    option(fields, "BIT_MASK").map(|value| parse_num_u64(value).unwrap_or_default())
}

const ALIGNMENTS: &[&str] = &[
    "ALIGNMENT_BYTE",
    "ALIGNMENT_WORD",
    "ALIGNMENT_LONG",
    "ALIGNMENT_INT64",
    "ALIGNMENT_FLOAT32_IEEE",
    "ALIGNMENT_FLOAT64_IEEE",
    "ALIGNMENT_FLOAT16_IEEE",
];

fn alignments(fields: &[Token<'_>]) -> BTreeMap<String, u16> {
    ALIGNMENTS
        .iter()
        .filter_map(|&key| Some((key.to_owned(), option(fields, key)?.parse::<u16>().ok()?)))
        .collect()
}

fn record_layout(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lRecordLayout> {
    let name = value(fields, 0)?.to_owned();
    let mut layout = Vec::new();
    let mut unmodeled_storage = false;
    let mut i = 1;
    while let Some(kind) = value(fields, i) {
        if ALIGNMENTS.contains(&kind) {
            value(fields, i + 1)?.parse::<u16>().ok()?;
            i += 2;
            continue;
        }
        let indexed = matches!(
            kind,
            "FNC_VALUES" | "AXIS_PTS_X" | "AXIS_PTS_Y" | "AXIS_PTS_Z"
        );
        if !indexed
            && !matches!(
                kind,
                "NO_AXIS_PTS_X" | "NO_AXIS_PTS_Y" | "NO_AXIS_PTS_Z" | "RESERVED"
            )
        {
            unmodeled_storage = true;
            break;
        }
        let ty = value(fields, i + 2)?;
        let datatype = if kind == "RESERVED" {
            match ty {
                "BYTE" => A2lDataType::U8,
                "WORD" => A2lDataType::U16,
                "LONG" => A2lDataType::U32,
                "INT64" => A2lDataType::U64,
                _ => return None,
            }
        } else {
            A2lDataType::from_asap2(ty)?
        };
        layout.push(A2lLayoutField {
            kind: kind.to_owned(),
            position: value(fields, i + 1)?.parse().ok()?,
            datatype,
            index_mode: indexed
                .then(|| value(fields, i + 3).map(str::to_owned))
                .flatten(),
            address_type: indexed
                .then(|| value(fields, i + 4).map(str::to_owned))
                .flatten(),
        });
        i += if indexed { 5 } else { 3 };
    }
    layout.sort_by_key(|field| field.position);
    unmodeled_storage |= layout
        .windows(2)
        .any(|pair| pair[0].position == pair[1].position);
    Some(A2lRecordLayout {
        name,
        module: module.map(str::to_owned),
        fields: layout,
        alignments: alignments(fields),
        unmodeled_storage,
    })
}

fn characteristic(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lCharacteristic> {
    let [lower_limit, upper_limit] = limits(fields, 7)?;
    let mut axes = Vec::new();
    for (i, pair) in fields.windows(2).enumerate() {
        if !pair[0].is("/begin") || !pair[1].is("AXIS_DESCR") {
            continue;
        }
        let tail = &fields[i + 2..];
        let end = tail
            .windows(2)
            .position(|pair| pair[0].is("/end") && pair[1].is("AXIS_DESCR"))?;
        let axis = &tail[..end];
        axes.push(A2lAxisDescription {
            kind: value(axis, 0)?.to_owned(),
            compu_method: value(axis, 2)?.to_owned(),
            max_pts: value(axis, 3)?.parse().ok()?,
            limits: limits(axis, 4)?,
            axis_pts_ref: option(axis, "AXIS_PTS_REF").map(str::to_owned),
            byte_order: byte_order(axis),
            fixed_axis: fixed_axis(axis),
        });
    }
    let axis_refs = fields
        .windows(2)
        .filter(|pair| pair[0].is("AXIS_PTS_REF"))
        .map(|pair| pair[1].value.to_string())
        .collect();
    Some(A2lCharacteristic {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        description: value(fields, 1)?.to_owned(),
        kind: value(fields, 2)?.to_owned(),
        address: parse_num_u64(value(fields, 3)?)?,
        record_layout: value(fields, 4)?.to_owned(),
        compu_method: value(fields, 6)?.to_owned(),
        lower_limit,
        upper_limit,
        axis_refs,
        axes,
        byte_order: byte_order(fields),
        address_extension: address_extension(fields),
        bit_mask: bit_mask(fields),
    })
}

fn coefficients<const N: usize>(fields: &[Token<'_>], key: &str) -> Option<[f64; N]> {
    let start = fields.iter().position(|token| token.is(key))? + 1;
    let mut coefficients = [0.0; N];
    for (coefficient, token) in coefficients.iter_mut().zip(fields.get(start..start + N)?) {
        *coefficient = number(&token.value)?;
    }
    Some(coefficients)
}

fn fixed_axis(fields: &[Token<'_>]) -> Option<A2lFixedAxis> {
    if let Some(position) = fields
        .windows(2)
        .position(|pair| pair[0].is("/begin") && pair[1].is("FIX_AXIS_PAR_LIST"))
    {
        let tail = &fields[position + 2..];
        let end = tail
            .windows(2)
            .position(|pair| pair[0].is("/end") && pair[1].is("FIX_AXIS_PAR_LIST"))?;
        let points = tail[..end]
            .iter()
            .map(|token| number(&token.value))
            .collect::<Option<Vec<_>>>()?;
        return Some(A2lFixedAxis::Explicit(points));
    }
    let [first, step, count] = if let Some(parts) = coefficients(fields, "FIX_AXIS_PAR_DIST") {
        parts
    } else {
        let [first, exponent, count] = coefficients(fields, "FIX_AXIS_PAR")?;
        if exponent.fract() != 0.0 || !(-1022.0..=1023.0).contains(&exponent) {
            return None;
        }
        [first, 2_f64.powi(exponent as i32), count]
    };
    if step == 0.0 || count.fract() != 0.0 || !(1.0..=f64::from(u32::MAX)).contains(&count) {
        return None;
    }
    Some(A2lFixedAxis::Uniform {
        first,
        step,
        count: count as usize,
    })
}

fn compu_method(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lCompuMethod> {
    let first = value(fields, 3)?;
    let second = fields.get(4);
    let (format, unit) = if let Some(unit) = second.filter(|token| token.quoted) {
        (first.to_owned(), unit.value.to_string())
    } else {
        (String::new(), first.to_owned())
    };
    Some(A2lCompuMethod {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        unit,
        coeffs: coefficients(fields, "COEFFS"),
        vtab: BTreeMap::new(),
        conversion_type: value(fields, 2)?.to_owned(),
        format,
        coeffs_linear: coefficients(fields, "COEFFS_LINEAR"),
        compu_tab_ref: option(fields, "COMPU_TAB_REF").map(str::to_owned),
        formula: fields
            .windows(3)
            .find(|parts| parts[0].is("/begin") && parts[1].is("FORMULA") && parts[2].quoted)
            .map(|parts| parts[2].value.to_string()),
    })
}

fn table_pairs<'t, 'a>(fields: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    let count = value(fields, 3)?.parse::<usize>().ok()?;
    fields.get(4..4usize.checked_add(count.checked_mul(2)?)?)
}

fn compu_vtab(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lCompuVtab> {
    let tokens = table_pairs(fields)?;
    let mut pairs = BTreeMap::new();
    for pair in tokens.as_chunks::<2>().0 {
        let raw = number(&pair[0].value)?;
        let key = integer_key(raw).filter(|key| *key as f64 == raw)?;
        if pairs.insert(key, pair[1].value.to_string()).is_some() {
            return None;
        }
    }
    Some(A2lCompuVtab {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        pairs,
        ranges: Vec::new(),
        default_value: option(&fields[4 + tokens.len()..], "DEFAULT_VALUE").map(str::to_owned),
    })
}

fn compu_vtab_range(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lCompuVtab> {
    let count = value(fields, 2)?.parse::<usize>().ok()?;
    let end = 3usize.checked_add(count.checked_mul(3)?)?;
    let mut ranges = Vec::new();
    for [low, high, label] in fields.get(3..end)?.as_chunks::<3>().0 {
        let (low, high) = (number(&low.value)?, number(&high.value)?);
        if low > high {
            return None;
        }
        ranges.push((low, high, label.value.to_string()));
    }
    ranges.sort_by(|a, b| a.0.total_cmp(&b.0));
    if ranges.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
        return None;
    }
    Some(A2lCompuVtab {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        pairs: BTreeMap::new(),
        ranges,
        default_value: option(&fields[end..], "DEFAULT_VALUE").map(str::to_owned),
    })
}

fn compu_tab(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lCompuTab> {
    let tokens = table_pairs(fields)?;
    let mut pairs = Vec::new();
    for pair in tokens.as_chunks::<2>().0 {
        let raw = number(&pair[0].value)?;
        pairs.push((if raw == 0.0 { 0.0 } else { raw }, number(&pair[1].value)?));
    }
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    if pairs.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }
    Some(A2lCompuTab {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        conversion_type: value(fields, 2)?.to_owned(),
        pairs,
        default_value: option(&fields[4 + tokens.len()..], "DEFAULT_VALUE_NUMERIC")
            .and_then(number),
    })
}

fn axis_pts(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lAxisPts> {
    Some(A2lAxisPts {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        address: parse_num_u64(value(fields, 2)?)?,
        record_layout: value(fields, 4)?.to_owned(),
        compu_method: value(fields, 6)?.to_owned(),
        max_pts: value(fields, 7)?.parse().ok()?,
        limits: limits(fields, 8),
        byte_order: byte_order(fields),
    })
}

fn measurement(fields: &[Token<'_>], module: Option<&str>) -> Option<A2lMeasurement> {
    let address = option(fields, "ECU_ADDRESS").and_then(parse_num_u64);
    Some(A2lMeasurement {
        name: value(fields, 0)?.to_owned(),
        module: module.map(str::to_owned),
        datatype: value(fields, 2)?.to_owned(),
        compu_method: value(fields, 3)?.to_owned(),
        address: address.unwrap_or(0),
        address_present: address.is_some(),
        limits: limits(fields, 6),
        byte_order: byte_order(fields),
        address_extension: address_extension(fields),
        bit_mask: bit_mask(fields),
        non_scalar_storage: fields.windows(2).any(|parts| {
            parts[0].is("/begin") && matches!(parts[1].value.as_ref(), "BIT_OPERATION" | "VIRTUAL")
        }),
    })
}

/// Parse ASAP2 measurement and calibration records, including computation tables.
pub fn parse_a2l(text: &str) -> Result<A2lDatabase, String> {
    let mut db = A2lDatabase::default();
    let mut tokens = Tokens(text.trim_start_matches('\u{feff}'));
    parse_a2l_scope(&mut db, &mut tokens, None, None)?;
    if db.characteristics.is_empty()
        && db.axis_pts.is_empty()
        && db.measurements.is_empty()
        && db.compu_methods.is_empty()
        && db.compu_vtabs.is_empty()
        && db.compu_tabs.is_empty()
        && db.record_layouts.is_empty()
    {
        return Err("No supported A2L measurement or calibration records found.".into());
    }
    for method in &mut db.compu_methods {
        if method.conversion_type == "TAB_VERB"
            && let Some(name) = &method.compu_tab_ref
            && let Some(table) = unique(
                db.compu_vtabs
                    .iter()
                    .filter(|table| table.name == *name && table.module == method.module),
            )
        {
            method.vtab.clone_from(&table.pairs);
        }
    }
    Ok(db)
}

fn parse_a2l_scope(
    db: &mut A2lDatabase,
    tokens: &mut Tokens<'_>,
    enclosing: Option<&str>,
    module: Option<&str>,
) -> Result<(), String> {
    while let Some(token) = tokens.next() {
        if token.is("/end") {
            let tag = tokens.next().ok_or("Missing A2L block name.")?;
            return if Some(tag.value.as_ref()) == enclosing {
                Ok(())
            } else {
                Err(format!("Mismatched A2L block end: {}.", tag.value))
            };
        }
        if !token.is("/begin") {
            continue;
        }
        let tag = tokens.next().ok_or("Missing A2L block name.")?;
        let kind = tag.value.as_ref();
        if kind == "PROJECT" && enclosing.is_none() {
            let name = tokens.next().filter(|t| !t.value.starts_with('/'));
            db.project_name = name.ok_or("Missing A2L project name.")?.value.into_owned();
            parse_a2l_scope(db, tokens, Some("PROJECT"), None)?;
            continue;
        }
        if kind == "MODULE" && module.is_none() {
            let name = tokens.next().filter(|t| !t.value.starts_with('/'));
            let name = name.ok_or("Missing A2L module name.")?.value;
            if db.modules.contains_key(name.as_ref()) {
                return Err(format!("Duplicate A2L module name: {name}."));
            }
            db.modules
                .insert(name.to_string(), A2lModuleDefaults::default());
            parse_a2l_scope(db, tokens, Some("MODULE"), Some(&name))?;
            continue;
        }
        let supported = matches!(
            kind,
            "CHARACTERISTIC"
                | "AXIS_PTS"
                | "MEASUREMENT"
                | "COMPU_METHOD"
                | "COMPU_VTAB"
                | "COMPU_VTAB_RANGE"
                | "COMPU_TAB"
                | "RECORD_LAYOUT"
                | "MOD_COMMON"
        );
        let fields = block(tokens, kind, supported)?;
        match kind {
            "CHARACTERISTIC" => db.characteristics.extend(characteristic(&fields, module)),
            "AXIS_PTS" => db.axis_pts.extend(axis_pts(&fields, module)),
            "MEASUREMENT" => db.measurements.extend(measurement(&fields, module)),
            "COMPU_METHOD" => db.compu_methods.extend(compu_method(&fields, module)),
            "COMPU_VTAB" => db.compu_vtabs.extend(compu_vtab(&fields, module)),
            "COMPU_VTAB_RANGE" => db.compu_vtabs.extend(compu_vtab_range(&fields, module)),
            "COMPU_TAB" => db.compu_tabs.extend(compu_tab(&fields, module)),
            "RECORD_LAYOUT" => db.record_layouts.extend(record_layout(&fields, module)),
            "MOD_COMMON" => {
                let byte_order = byte_order(&fields);
                let alignments = alignments(&fields);
                if let Some(defaults) = module.and_then(|name| db.modules.get_mut(name)) {
                    defaults.byte_order = byte_order.or(defaults.byte_order);
                    defaults.alignments.extend(alignments);
                } else {
                    db.byte_order = byte_order.or(db.byte_order);
                    db.alignments.extend(alignments);
                }
            }
            _ => {}
        }
    }
    if let Some(tag) = enclosing {
        return Err(format!("Unterminated A2L {tag} block."));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct A2lExportAxis {
    pub point_count: usize,
    /// Separate axis start, including its count prefix when present.
    pub address: Option<u64>,
    pub count_prefix: bool,
    pub datatype: Option<A2lDataType>,
    pub byte_order: Option<Endian>,
    pub shared_name: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct A2lExportMap {
    pub name: String,
    pub address: u64,
    pub datatype: A2lDataType,
    pub byte_order: Option<Endian>,
    pub axes: Vec<A2lExportAxis>,
    pub value_count: usize,
    pub column_major: bool,
    pub compu_linear: Option<[f64; 2]>,
    pub unit: Option<String>,
    pub header_padding_bytes: usize,
    pub row_padding_bytes: usize,
}

fn emit_reserved_fields(out: &mut String, position: &mut usize, mut bytes: usize) {
    while bytes > 0 {
        let (step, kw) = if bytes >= 8 {
            (8, "INT64")
        } else if bytes >= 4 {
            (4, "LONG")
        } else if bytes >= 2 {
            (2, "WORD")
        } else {
            (1, "BYTE")
        };
        let _ = writeln!(out, "      RESERVED {} {kw}", *position);
        *position += 1;
        bytes -= step;
    }
}

fn identifier(name: &str) -> String {
    let name: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '[' | ']') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_') {
        name
    } else {
        format!("_{name}")
    }
}

fn order_keyword(order: Endian) -> &'static str {
    match order {
        Endian::Little => "MSB_LAST",
        Endian::Big => "MSB_FIRST",
    }
}

/// Export direct, sequential record layouts for inline and separate-axis calibrations.
pub fn synthesize_typed_a2l(project_name: &str, entries: &[A2lExportMap]) -> String {
    let project = identifier(project_name);
    let mut out = format!(
        "ASAP2_VERSION 1 71\n/begin PROJECT {project} \"Hand-of-Zeus Auto-Synthesized A2L\"\n  /begin MODULE ECU \"\"\n"
    );
    out.push_str("    /begin COMPU_METHOD CM_RAW \"Raw scaling\" IDENTICAL \"%6.2\" \"raw\" /end COMPU_METHOD\n");
    let mut names = BTreeSet::new();
    let mut emitted_axes: BTreeMap<(u64, usize, bool, &'static str, Option<&'static str>), String> =
        BTreeMap::new();
    let mut used_axis_names = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let base_name = identifier(&entry.name);
        let mut name = base_name.clone();
        let mut suffix = 1;
        while !names.insert(name.clone()) {
            name = format!("{base_name}_{suffix}");
            suffix += 1;
        }
        let [mut low, mut high] = entry.datatype.limits();
        let compu_name = if let Some([a, b]) = entry.compu_linear
            && a.is_finite()
            && b.is_finite()
            && ((a - 1.0).abs() > 1e-12 || b.abs() > 1e-12)
        {
            let cm = format!("CM_MAP_{index}");
            let unit_str = entry.unit.as_deref().unwrap_or("");
            let _ = writeln!(
                out,
                "    /begin COMPU_METHOD {cm} \"Linear scaling\" LINEAR \"%6.2\" {}\n      COEFFS_LINEAR {a} {b}\n    /end COMPU_METHOD",
                quote_a2l(unit_str)
            );
            let p0 = a.mul_add(low, b);
            let p1 = a.mul_add(high, b);
            if p0.is_finite() && p1.is_finite() {
                low = p0.min(p1);
                high = p0.max(p1);
            }
            cm
        } else {
            "CM_RAW".to_owned()
        };
        let datatype = entry.datatype.asap2();
        let layout = format!("RL_MAP_{index}");
        let axes = &entry.axes[..entry.axes.len().min(3)];
        let kind = match axes.len() {
            1 => "CURVE",
            2 => "MAP",
            3 => "CUBOID",
            _ if entry.value_count > 1 => "VAL_BLK",
            _ => "VALUE",
        };

        let _ = writeln!(out, "    /begin RECORD_LAYOUT {layout}");
        let mut position = 1;
        for (axis, letter) in axes.iter().zip(['X', 'Y', 'Z']) {
            if axis.address.is_none() && axis.count_prefix {
                let _ = writeln!(out, "      NO_AXIS_PTS_{letter} {position} UWORD");
                position += 1;
            }
        }
        if entry.header_padding_bytes > 0 {
            emit_reserved_fields(&mut out, &mut position, entry.header_padding_bytes);
        }
        for (axis, letter) in axes.iter().zip(['X', 'Y', 'Z']) {
            if axis.address.is_none() {
                let axis_type = axis.datatype.unwrap_or(entry.datatype).asap2();
                let _ = writeln!(
                    out,
                    "      AXIS_PTS_{letter} {position} {axis_type} INDEX_INCR DIRECT"
                );
                position += 1;
            }
        }
        let order = if entry.column_major {
            "COLUMN_DIR"
        } else {
            "ROW_DIR"
        };
        let _ = writeln!(out, "      FNC_VALUES {position} {datatype} {order} DIRECT");
        position += 1;
        if entry.row_padding_bytes > 0 {
            emit_reserved_fields(&mut out, &mut position, entry.row_padding_bytes);
        }
        out.push_str("    /end RECORD_LAYOUT\n");
        let mut resolved_axis_names: [Option<String>; 3] = [None, None, None];
        for (slot_idx, (axis, letter)) in axes.iter().zip(['X', 'Y', 'Z']).enumerate() {
            if let Some(address) = axis.address {
                let axis_dtype = axis.datatype.unwrap_or(entry.datatype);
                let axis_order = axis.byte_order.or(entry.byte_order);
                let key = (
                    address,
                    axis.point_count,
                    axis.count_prefix,
                    axis_dtype.asap2(),
                    axis_order.map(order_keyword),
                );
                if let Some(existing) = emitted_axes.get(&key) {
                    resolved_axis_names[slot_idx] = Some(existing.clone());
                    continue;
                }
                let base_axis_name = axis
                    .shared_name
                    .as_deref()
                    .map(identifier)
                    .unwrap_or_else(|| format!("HOZ_AXIS_{index}_{letter}"));
                let mut axis_name = base_axis_name.clone();
                let mut ax_suffix = 1;
                while !used_axis_names.insert(axis_name.clone()) {
                    axis_name = format!("{base_axis_name}_{ax_suffix}");
                    ax_suffix += 1;
                }
                emitted_axes.insert(key, axis_name.clone());
                resolved_axis_names[slot_idx] = Some(axis_name.clone());

                let axis_layout = format!("RL_{axis_name}");
                let count = axis.point_count;
                let _ = writeln!(out, "    /begin RECORD_LAYOUT {axis_layout}");
                if axis.count_prefix {
                    out.push_str("      NO_AXIS_PTS_X 1 UWORD\n");
                }
                let position = 1 + usize::from(axis.count_prefix);
                let [low, high] = axis_dtype.limits();
                let axis_type = axis_dtype.asap2();
                let _ = writeln!(
                    out,
                    "      AXIS_PTS_X {position} {axis_type} INDEX_INCR DIRECT\n    /end RECORD_LAYOUT"
                );
                let _ = writeln!(
                    out,
                    "    /begin AXIS_PTS {axis_name} \"Recovered {letter} axis\" 0x{address:08X} NO_INPUT_QUANTITY {axis_layout} 0 CM_RAW {count} {low:e} {high:e}"
                );
                if let Some(order) = axis_order {
                    let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
                }
                out.push_str("    /end AXIS_PTS\n");
            }
        }
        let address = entry.address;
        let _ = writeln!(
            out,
            "    /begin CHARACTERISTIC {name} \"Auto-discovered {kind}\" {kind} 0x{address:08X} {layout} 0 {compu_name} {low:e} {high:e}"
        );
        if let Some(order) = entry.byte_order {
            let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
        }
        if kind == "VAL_BLK" {
            let _ = writeln!(out, "      NUMBER {}", entry.value_count);
        }
        for (slot_idx, axis) in axes.iter().enumerate() {
            let kind = if axis.address.is_some() {
                "COM_AXIS"
            } else {
                "STD_AXIS"
            };
            let count = axis.point_count;
            let [low, high] = axis.datatype.unwrap_or(entry.datatype).limits();
            let _ = writeln!(
                out,
                "      /begin AXIS_DESCR {kind} NO_INPUT_QUANTITY CM_RAW {count} {low:e} {high:e}"
            );
            if let Some(order) = axis.byte_order {
                let _ = writeln!(out, "        BYTE_ORDER {}", order_keyword(order));
            }
            if let Some(ref axis_name) = resolved_axis_names[slot_idx] {
                let _ = writeln!(out, "        AXIS_PTS_REF {axis_name}");
            }
            out.push_str("      /end AXIS_DESCR\n");
        }
        out.push_str("    /end CHARACTERISTIC\n");
    }
    out.push_str("  /end MODULE\n/end PROJECT\n");
    out
}

/// Export the legacy inline unsigned-word map descriptions.
pub fn synthesize_a2l(
    project_name: &str,
    entries: &[(String, u64, String, usize, usize)],
) -> String {
    let entries: Vec<_> = entries
        .iter()
        .map(|(name, address, kind, nx, ny)| {
            let dims: &[usize] = match kind.as_str() {
                "curve_1d" | "CURVE" => &[*nx],
                "map_2d" | "MAP" => &[*nx, *ny],
                _ => &[],
            };
            A2lExportMap {
                name: name.clone(),
                address: *address,
                datatype: A2lDataType::U16,
                byte_order: None,
                axes: dims
                    .iter()
                    .map(|&point_count| A2lExportAxis {
                        point_count,
                        address: None,
                        count_prefix: true,
                        datatype: None,
                        byte_order: None,
                        shared_name: None,
                    })
                    .collect(),
                value_count: nx.saturating_mul(*ny),
                column_major: false,
                ..A2lExportMap::default()
            }
        })
        .collect();
    synthesize_typed_a2l(project_name, &entries)
}

fn quote_a2l(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_mod_common(
    out: &mut String,
    byte_order: Option<Endian>,
    alignments: &BTreeMap<String, u16>,
    indent: &str,
) {
    if byte_order.is_none() && alignments.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}/begin MOD_COMMON \"\"");
    if let Some(order) = byte_order {
        let _ = writeln!(out, "{indent}  BYTE_ORDER {}", order_keyword(order));
    }
    for (k, v) in alignments {
        let _ = writeln!(out, "{indent}  {k} {v}");
    }
    let _ = writeln!(out, "{indent}/end MOD_COMMON");
}

fn write_module_items(
    out: &mut String,
    db: &A2lDatabase,
    module_filter: Option<&str>,
    characteristic_addrs: &BTreeMap<(Option<String>, String), u64>,
    axis_addrs: &BTreeMap<(Option<String>, String), u64>,
    measurement_addrs: &BTreeMap<(Option<String>, String), u64>,
) {
    for layout in db
        .record_layouts
        .iter()
        .filter(|l| l.module.as_deref() == module_filter)
    {
        let _ = writeln!(out, "    /begin RECORD_LAYOUT {}", layout.name);
        for (k, v) in &layout.alignments {
            let _ = writeln!(out, "      {k} {v}");
        }
        for field in &layout.fields {
            if field.kind == "RESERVED" {
                let rtype = match field.datatype {
                    A2lDataType::U8 => "BYTE",
                    A2lDataType::U16 => "WORD",
                    A2lDataType::U32 => "LONG",
                    _ => "INT64",
                };
                let _ = writeln!(out, "      RESERVED {} {rtype}", field.position);
            } else if let (Some(idx_mode), Some(addr_type)) =
                (&field.index_mode, &field.address_type)
            {
                let _ = writeln!(
                    out,
                    "      {} {} {} {} {}",
                    field.kind,
                    field.position,
                    field.datatype.asap2(),
                    idx_mode,
                    addr_type
                );
            } else {
                let _ = writeln!(
                    out,
                    "      {} {} {}",
                    field.kind,
                    field.position,
                    field.datatype.asap2()
                );
            }
        }
        out.push_str("    /end RECORD_LAYOUT\n");
    }

    for cm in db
        .compu_methods
        .iter()
        .filter(|m| m.module.as_deref() == module_filter)
    {
        let conv = if cm.conversion_type.is_empty() {
            if cm.coeffs.is_some() {
                "RAT_FUNC"
            } else if !cm.vtab.is_empty() {
                "TAB_VERB"
            } else {
                "IDENTICAL"
            }
        } else {
            cm.conversion_type.as_str()
        };
        let fmt = if cm.format.is_empty() {
            "%6.2"
        } else {
            cm.format.as_str()
        };
        let _ = writeln!(
            out,
            "    /begin COMPU_METHOD {} \"\" {} {} {}",
            cm.name,
            conv,
            quote_a2l(fmt),
            quote_a2l(&cm.unit)
        );
        if let Some([a, b, c, d, e, f]) = cm.coeffs {
            let _ = writeln!(out, "      COEFFS {a} {b} {c} {d} {e} {f}");
        }
        if let Some([a, b]) = cm.coeffs_linear {
            let _ = writeln!(out, "      COEFFS_LINEAR {a} {b}");
        }
        if let Some(tab_ref) = &cm.compu_tab_ref {
            let _ = writeln!(out, "      COMPU_TAB_REF {tab_ref}");
        }
        if let Some(formula) = &cm.formula {
            let _ = writeln!(
                out,
                "      /begin FORMULA {} /end FORMULA",
                quote_a2l(formula)
            );
        }
        out.push_str("    /end COMPU_METHOD\n");
    }

    for vtab in db
        .compu_vtabs
        .iter()
        .filter(|t| t.module.as_deref() == module_filter)
    {
        if !vtab.ranges.is_empty() {
            let _ = writeln!(
                out,
                "    /begin COMPU_VTAB_RANGE {} \"\" {}",
                vtab.name,
                vtab.ranges.len()
            );
            for (lo, hi, label) in &vtab.ranges {
                let _ = writeln!(out, "      {lo} {hi} {}", quote_a2l(label));
            }
            if let Some(def) = &vtab.default_value {
                let _ = writeln!(out, "      DEFAULT_VALUE {}", quote_a2l(def));
            }
            out.push_str("    /end COMPU_VTAB_RANGE\n");
        } else {
            let _ = writeln!(
                out,
                "    /begin COMPU_VTAB {} \"\" TAB_VERB {}",
                vtab.name,
                vtab.pairs.len()
            );
            for (k, v) in &vtab.pairs {
                let _ = writeln!(out, "      {k} {}", quote_a2l(v));
            }
            if let Some(def) = &vtab.default_value {
                let _ = writeln!(out, "      DEFAULT_VALUE {}", quote_a2l(def));
            }
            out.push_str("    /end COMPU_VTAB\n");
        }
    }

    for tab in db
        .compu_tabs
        .iter()
        .filter(|t| t.module.as_deref() == module_filter)
    {
        let _ = writeln!(
            out,
            "    /begin COMPU_TAB {} \"\" {} {}",
            tab.name,
            tab.conversion_type,
            tab.pairs.len()
        );
        for (x, y) in &tab.pairs {
            let _ = writeln!(out, "      {x} {y}");
        }
        if let Some(def) = tab.default_value {
            let _ = writeln!(out, "      DEFAULT_VALUE_NUMERIC {def}");
        }
        out.push_str("    /end COMPU_TAB\n");
    }

    for ax in db
        .axis_pts
        .iter()
        .filter(|a| a.module.as_deref() == module_filter)
    {
        let Some(&new_addr) = axis_addrs.get(&(ax.module.clone(), ax.name.clone())) else {
            continue;
        };
        let [lo, hi] = ax.limits.unwrap_or([0.0, 65535.0]);
        let _ = writeln!(
            out,
            "    /begin AXIS_PTS {} \"Migrated axis\" 0x{new_addr:08X} NO_INPUT_QUANTITY {} 0 {} {} {lo} {hi}",
            ax.name, ax.record_layout, ax.compu_method, ax.max_pts
        );
        if let Some(order) = ax.byte_order {
            let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
        }
        out.push_str("    /end AXIS_PTS\n");
    }

    for ch in db
        .characteristics
        .iter()
        .filter(|c| c.module.as_deref() == module_filter)
    {
        let Some(&new_addr) = characteristic_addrs.get(&(ch.module.clone(), ch.name.clone()))
        else {
            continue;
        };
        let _ = writeln!(
            out,
            "    /begin CHARACTERISTIC {} {} {} 0x{new_addr:08X} {} 0 {} {} {}",
            ch.name,
            quote_a2l(&ch.description),
            ch.kind,
            ch.record_layout,
            ch.compu_method,
            ch.lower_limit,
            ch.upper_limit
        );
        if let Some(order) = ch.byte_order {
            let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
        }
        if let Some(ext) = ch.address_extension {
            let _ = writeln!(out, "      ECU_ADDRESS_EXTENSION {ext}");
        }
        if let Some(mask) = ch.bit_mask {
            let _ = writeln!(out, "      BIT_MASK 0x{mask:X}");
        }
        for ax in &ch.axes {
            let _ = writeln!(
                out,
                "      /begin AXIS_DESCR {} NO_INPUT_QUANTITY {} {} {} {}",
                ax.kind, ax.compu_method, ax.max_pts, ax.limits[0], ax.limits[1]
            );
            if let Some(order) = ax.byte_order {
                let _ = writeln!(out, "        BYTE_ORDER {}", order_keyword(order));
            }
            if let Some(ref_name) = &ax.axis_pts_ref {
                let _ = writeln!(out, "        AXIS_PTS_REF {ref_name}");
            }
            if let Some(fixed) = &ax.fixed_axis {
                match fixed {
                    A2lFixedAxis::Uniform { first, step, count } => {
                        let _ = writeln!(out, "        FIX_AXIS_PAR_DIST {first} {step} {count}");
                    }
                    A2lFixedAxis::Explicit(pts) => {
                        out.push_str("        /begin FIX_AXIS_PAR_LIST");
                        for p in pts {
                            let _ = write!(out, " {p}");
                        }
                        out.push_str(" /end FIX_AXIS_PAR_LIST\n");
                    }
                }
            }
            out.push_str("      /end AXIS_DESCR\n");
        }
        out.push_str("    /end CHARACTERISTIC\n");
    }

    for meas in db
        .measurements
        .iter()
        .filter(|m| m.module.as_deref() == module_filter)
    {
        let Some(&new_addr) = measurement_addrs.get(&(meas.module.clone(), meas.name.clone()))
        else {
            continue;
        };
        let [lo, hi] = meas.limits.unwrap_or([0.0, 65535.0]);
        let _ = writeln!(
            out,
            "    /begin MEASUREMENT {} \"Migrated measurement\" {} {} 0 0 {lo} {hi}",
            meas.name, meas.datatype, meas.compu_method
        );
        let _ = writeln!(out, "      ECU_ADDRESS 0x{new_addr:08X}");
        if let Some(order) = meas.byte_order {
            let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
        }
        if let Some(ext) = meas.address_extension {
            let _ = writeln!(out, "      ECU_ADDRESS_EXTENSION {ext}");
        }
        if let Some(mask) = meas.bit_mask {
            let _ = writeln!(out, "      BIT_MASK 0x{mask:X}");
        }
        out.push_str("    /end MEASUREMENT\n");
    }
}

/// Emit a valid ASAP2 `.a2l` database with ported addresses for migrated entries while preserving
/// original `COMPU_METHOD`, `RECORD_LAYOUT`, units, limits, and axis descriptors.
pub fn render_ported_a2l(
    source_db: &A2lDatabase,
    characteristic_addrs: &BTreeMap<(Option<String>, String), u64>,
    axis_addrs: &BTreeMap<(Option<String>, String), u64>,
    measurement_addrs: &BTreeMap<(Option<String>, String), u64>,
    summary_comment: Option<&str>,
) -> String {
    let project = if source_db.project_name.is_empty() {
        "HOZ_PORTED".to_owned()
    } else {
        identifier(&source_db.project_name)
    };
    let mut out = String::from("ASAP2_VERSION 1 71\n");
    if let Some(comment) = summary_comment {
        let safe = comment.replace("*/", "* /");
        let _ = writeln!(out, "/* {safe} */");
    }
    let _ = writeln!(
        out,
        "/begin PROJECT {project} \"Hand-of-Zeus Cross-Version Ported A2L\""
    );
    write_mod_common(&mut out, source_db.byte_order, &source_db.alignments, "  ");

    if source_db.modules.is_empty() {
        out.push_str("  /begin MODULE ECU \"\"\n");
        write_module_items(
            &mut out,
            source_db,
            None,
            characteristic_addrs,
            axis_addrs,
            measurement_addrs,
        );
        out.push_str("  /end MODULE\n");
    } else {
        for (mod_name, defaults) in &source_db.modules {
            let _ = writeln!(out, "  /begin MODULE {mod_name} \"\"");
            write_mod_common(&mut out, defaults.byte_order, &defaults.alignments, "    ");
            write_module_items(
                &mut out,
                source_db,
                Some(mod_name.as_str()),
                characteristic_addrs,
                axis_addrs,
                measurement_addrs,
            );
            out.push_str("  /end MODULE\n");
        }
    }
    out.push_str("/end PROJECT\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_axis_points_use_the_declared_equation_or_explicit_list() {
        for (description, expected) in [
            ("FIX_AXIS_PAR -10 -1 4", vec![-10.0, -9.5, -9.0, -8.5]),
            ("FIX_AXIS_PAR_DIST 7 3 4", vec![7.0, 10.0, 13.0, 16.0]),
            (
                "/begin FIX_AXIS_PAR_LIST -2 0 5 6 /end FIX_AXIS_PAR_LIST",
                vec![-2.0, 0.0, 5.0, 6.0],
            ),
        ] {
            let tokens: Vec<_> = Tokens(description).collect();
            let axis = fixed_axis(&tokens).unwrap();
            assert_eq!(axis.points(expected.len()), Some(expected));
            assert!(axis.points(3).is_none());
        }
    }

    #[test]
    fn asap2_conversion_methods_and_limits() {
        let input = r#"
        /begin PROJECT Example "a /* b */" /begin MODULE ECU ""
        /* /begin COMPU_METHOD fake "" IDENTICAL "" "" /end COMPU_METHOD */
        /begin COMPU_METHOD I "" IDENTICAL "%6.2" "raw" /end COMPU_METHOD
        /begin COMPU_METHOD L "Gain \"and offset\"" LINEAR "%6.2" "Nm" COEFFS_LINEAR 0.25 -10 /end COMPU_METHOD
        /begin COMPU_METHOD R "" RAT_FUNC "rpm" COEFFS 0 2 1 0 0 1 /end COMPU_METHOD
        /begin COMPU_METHOD T "" RAT_FUNC "" "" COEFFS 0 4 6 0 2 8 /end COMPU_METHOD
        /begin COMPU_METHOD Q "" RAT_FUNC "" "" COEFFS 1 2 1 0 0 1 /end COMPU_METHOD
        /begin COMPU_METHOD S "" RAT_FUNC "" "" COEFFS 1 0 -1 0 1 -1 /end COMPU_METHOD
        /begin COMPU_METHOD V "" TAB_VERB "" "" COMPU_TAB_REF VT /end COMPU_METHOD
        /begin COMPU_METHOD E "" TAB_NOINTP "" "V" COMPU_TAB_REF ET /end COMPU_METHOD
        /begin COMPU_METHOD N "" TAB_INTP "" "V" COMPU_TAB_REF NT /end COMPU_METHOD
        /begin COMPU_VTAB VT "" TAB_VERB 2 -1 "Descent" 2 "Climb" DEFAULT_VALUE "Other" /end COMPU_VTAB
        /begin COMPU_TAB ET "" TAB_NOINTP 2 10 31 0 -3 DEFAULT_VALUE_NUMERIC -1 /end COMPU_TAB
        /begin COMPU_TAB NT "" TAB_INTP 3 5 9 10 29 -0 -1 /end COMPU_TAB
        /end MODULE /end PROJECT
        "#;
        let db = parse_a2l(input).expect("parse");
        let cv = |method, raw, limits| convert_raw_to_physical(&db, method, raw, limits);
        let num = |value| Some(A2lPhysicalValue::Number(value));
        let text = |value: &str| Some(A2lPhysicalValue::Text(value.into()));
        assert_eq!(db.project_name, "Example");
        let lin = db.compu_method("L").unwrap();
        assert_eq!(
            (&*lin.format, &*lin.unit, &*lin.conversion_type),
            ("%6.2", "Nm", "LINEAR")
        );
        let legacy = db.compu_method("R").unwrap();
        assert_eq!((&*legacy.format, &*legacy.unit), ("", "rpm"));
        assert_eq!(cv("I", -4.5, None), num(-4.5));
        assert_eq!(cv("L", 100.0, None), num(15.0));
        assert_eq!(cv("R", 11.0, None), num(5.0));
        assert_eq!(cv("T", 1.5, None), num(6.0));
        assert_eq!(cv("T", 2.0, None), None);
        assert_eq!(cv("Q", 9.0, Some([0.0, 10.0])), num(2.0));
        assert_eq!(cv("Q", 9.0, Some([-10.0, 0.0])), num(-4.0));
        assert_eq!(cv("Q", 9.0, None), None);
        assert_eq!(cv("Q", -1.0, None), None);
        assert_eq!(cv("S", 2.0, None), None);
        assert_eq!(cv("V", 1.6, None), text("Climb"));
        assert_eq!(cv("V", 3.0, None), text("Other"));
        assert_eq!(cv("E", 10.0, None), num(31.0));
        assert_eq!(cv("E", 5.0, None), num(-1.0));
        assert_eq!(cv("N", 2.5, None), num(4.0));
        assert_eq!(cv("N", 7.5, None), num(19.0));
        assert_eq!(cv("N", 11.0, None), None);
        assert_eq!(cv("N", -0.0, None), num(-1.0));
        assert_eq!(cv("I", f64::NAN, None), None);
    }

    #[test]
    fn typed_cuboid_round_trip_preserves_layout_and_external_axes() {
        let entry = A2lExportMap {
            name: "Torque".into(),
            address: 0x8000_2000,
            datatype: A2lDataType::I32,
            byte_order: Some(Endian::Big),
            axes: [10, 12, 8]
                .into_iter()
                .enumerate()
                .map(|(i, point_count)| A2lExportAxis {
                    point_count,
                    address: Some(0x8000_6000 + i as u64 * 0x100),
                    count_prefix: i == 0,
                    datatype: None,
                    byte_order: None,
                    shared_name: None,
                })
                .collect(),
            value_count: 10 * 12 * 8,
            column_major: false,
            ..A2lExportMap::default()
        };
        let a2l = synthesize_typed_a2l("HoZ", &[entry]);
        let db = parse_a2l(&a2l).unwrap();
        let ch = &db.characteristics[0];
        assert_eq!(ch.kind, "CUBOID");
        assert_eq!(ch.byte_order, Some(Endian::Big));
        assert_eq!(ch.lower_limit, f64::from(i32::MIN));
        assert_eq!(
            ch.axes.iter().map(|a| a.max_pts).collect::<Vec<_>>(),
            [10, 12, 8]
        );
        let layout = db.record_layout(&ch.record_layout).unwrap();
        assert_eq!(layout.fields[0].datatype, A2lDataType::I32);
        assert_eq!(db.axis_pts[0].address, 0x8000_6000);
        assert_eq!(
            db.record_layout(&db.axis_pts[0].record_layout)
                .unwrap()
                .fields[0]
                .kind,
            "NO_AXIS_PTS_X"
        );
        assert_eq!(db.axis_pts[1].compu_method, "CM_RAW");
    }

    #[test]
    fn shared_axis_com_axis_deduplicates_axis_pts_across_characteristics() {
        let shared = A2lExportAxis {
            point_count: 4,
            address: Some(0x0800_4000),
            count_prefix: false,
            datatype: Some(A2lDataType::F32),
            byte_order: Some(Endian::Little),
            shared_name: Some("HOZ_SHARED_AXIS_08004000".into()),
        };
        let entries = vec![
            A2lExportMap {
                name: "FuelBase".into(),
                address: 0x0800_4100,
                datatype: A2lDataType::F32,
                byte_order: Some(Endian::Little),
                axes: vec![shared.clone()],
                value_count: 4,
                column_major: false,
                ..A2lExportMap::default()
            },
            A2lExportMap {
                name: "SparkBase".into(),
                address: 0x0800_4200,
                datatype: A2lDataType::F32,
                byte_order: Some(Endian::Little),
                axes: vec![shared],
                value_count: 4,
                column_major: false,
                ..A2lExportMap::default()
            },
        ];
        let a2l = synthesize_typed_a2l("SharedTest", &entries);
        let db = parse_a2l(&a2l).expect("parse shared COM_AXIS A2L");
        assert_eq!(db.axis_pts.len(), 1, "shared axis should emit once");
        assert_eq!(db.axis_pts[0].name, "HOZ_SHARED_AXIS_08004000");
        assert_eq!(db.characteristics.len(), 2);
        for ch in &db.characteristics {
            assert_eq!(ch.axes[0].kind, "COM_AXIS");
            assert_eq!(
                ch.axes[0].axis_pts_ref.as_deref(),
                Some("HOZ_SHARED_AXIS_08004000")
            );
        }
    }

    #[test]
    fn synthesize_typed_a2l_preserves_linear_compu_and_reserved_padding() {
        let entry = A2lExportMap {
            name: "StridedSignedBE".into(),
            address: 0x0802_1000,
            datatype: A2lDataType::I16,
            byte_order: Some(Endian::Big),
            axes: Vec::new(),
            value_count: 32,
            column_major: false,
            compu_linear: Some([0.25, -10.0]),
            unit: Some("Nm".into()),
            header_padding_bytes: 8,
            row_padding_bytes: 4,
        };
        let a2l = synthesize_typed_a2l("PromotedTest", &[entry]);
        let db = parse_a2l(&a2l).expect("parse promoted A2L");
        let ch = &db.characteristics[0];
        assert_eq!(ch.kind, "VAL_BLK");
        assert_eq!(ch.compu_method, "CM_MAP_0");
        let cm = db.compu_method(&ch.compu_method).unwrap();
        assert_eq!(cm.conversion_type, "LINEAR");
        assert_eq!(cm.unit, "Nm");
        assert_eq!(cm.coeffs_linear, Some([0.25, -10.0]));
        let rl = db.record_layout(&ch.record_layout).unwrap();
        assert!(!rl.unmodeled_storage);
        assert_eq!(rl.fields[0].kind, "RESERVED");
        assert_eq!(rl.fields[0].datatype, A2lDataType::U64);
        assert_eq!(rl.fields[1].kind, "FNC_VALUES");
        assert_eq!(rl.fields[2].kind, "RESERVED");
        assert_eq!(rl.fields[2].datatype, A2lDataType::U32);
    }
}
