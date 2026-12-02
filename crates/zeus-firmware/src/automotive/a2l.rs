#![forbid(unsafe_code)]

use super::databases::parse_num_u64;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap, fmt::Write};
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
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuVtab {
    pub name: String,
    pub pairs: BTreeMap<i64, String>,
    pub default_value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuTab {
    pub name: String,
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
    pub fields: Vec<A2lLayoutField>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lAxisDescription {
    pub kind: String,
    pub compu_method: String,
    pub max_pts: u32,
    pub limits: [f64; 2],
    pub axis_pts_ref: Option<String>,
    pub byte_order: Option<Endian>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCharacteristic {
    pub name: String,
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
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lAxisPts {
    pub name: String,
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
}

impl A2lDatabase {
    pub fn record_layout(&self, name: &str) -> Option<&A2lRecordLayout> {
        self.record_layouts
            .iter()
            .find(|layout| layout.name == name)
    }

    pub fn compu_method(&self, name: &str) -> Option<&A2lCompuMethod> {
        self.compu_methods.iter().find(|method| method.name == name)
    }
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
    if !raw.is_finite() {
        return None;
    }
    if matches!(method_name, "" | "NO_COMPU_METHOD") {
        return Some(A2lPhysicalValue::Number(raw));
    }
    let method = db.compu_method(method_name)?;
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
        "TAB_VERB" => {
            let key = integer_key(raw);
            let table = method
                .compu_tab_ref
                .as_ref()
                .and_then(|name| db.compu_vtabs.iter().find(|table| table.name == *name));
            let text = if let Some(table) = table {
                key.and_then(|key| table.pairs.get(&key))
                    .or(table.default_value.as_ref())
            } else {
                key.and_then(|key| method.vtab.get(&key))
            };
            return text.cloned().map(A2lPhysicalValue::Text);
        }
        "TAB_NOINTP" | "TAB_INTP" => {
            let name = method.compu_tab_ref.as_ref()?;
            let table = db.compu_tabs.iter().find(|table| table.name == *name)?;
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

fn block<'a>(tokens: &mut Tokens<'a>, tag: &str) -> Result<Vec<Token<'a>>, String> {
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
            fields.extend([token, name]);
        } else {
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

fn record_layout(fields: &[Token<'_>]) -> Option<A2lRecordLayout> {
    let name = value(fields, 0)?.to_owned();
    let mut layout = Vec::new();
    for (i, field) in fields.iter().enumerate().skip(1) {
        let kind = field.value.as_ref();
        let indexed =
            kind == "FNC_VALUES" || matches!(kind, "AXIS_PTS_X" | "AXIS_PTS_Y" | "AXIS_PTS_Z");
        if !indexed && !matches!(kind, "NO_AXIS_PTS_X" | "NO_AXIS_PTS_Y" | "NO_AXIS_PTS_Z") {
            continue;
        }
        layout.push(A2lLayoutField {
            kind: kind.to_owned(),
            position: value(fields, i + 1)?.parse().ok()?,
            datatype: A2lDataType::from_asap2(value(fields, i + 2)?)?,
            index_mode: indexed
                .then(|| value(fields, i + 3).map(str::to_owned))
                .flatten(),
            address_type: indexed
                .then(|| value(fields, i + 4).map(str::to_owned))
                .flatten(),
        });
    }
    layout.sort_by_key(|field| field.position);
    Some(A2lRecordLayout {
        name,
        fields: layout,
    })
}

fn characteristic(fields: &[Token<'_>]) -> Option<A2lCharacteristic> {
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
        });
    }
    let axis_refs = fields
        .windows(2)
        .filter(|pair| pair[0].is("AXIS_PTS_REF"))
        .map(|pair| pair[1].value.to_string())
        .collect();
    Some(A2lCharacteristic {
        name: value(fields, 0)?.to_owned(),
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

fn compu_method(fields: &[Token<'_>]) -> Option<A2lCompuMethod> {
    let first = value(fields, 3)?;
    let second = fields.get(4);
    let (format, unit) = if let Some(unit) = second.filter(|token| token.quoted) {
        (first.to_owned(), unit.value.to_string())
    } else {
        (String::new(), first.to_owned())
    };
    Some(A2lCompuMethod {
        name: value(fields, 0)?.to_owned(),
        unit,
        coeffs: coefficients(fields, "COEFFS"),
        vtab: BTreeMap::new(),
        conversion_type: value(fields, 2)?.to_owned(),
        format,
        coeffs_linear: coefficients(fields, "COEFFS_LINEAR"),
        compu_tab_ref: option(fields, "COMPU_TAB_REF").map(str::to_owned),
    })
}

fn table_pairs<'t, 'a>(fields: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    let count = value(fields, 3)?.parse::<usize>().ok()?;
    fields.get(4..4usize.checked_add(count.checked_mul(2)?)?)
}

fn compu_vtab(fields: &[Token<'_>]) -> Option<A2lCompuVtab> {
    let tokens = table_pairs(fields)?;
    let mut pairs = BTreeMap::new();
    for pair in tokens.as_chunks::<2>().0 {
        let raw = number(&pair[0].value)?;
        let key = integer_key(raw).filter(|key| *key as f64 == raw)?;
        pairs.insert(key, pair[1].value.to_string());
    }
    Some(A2lCompuVtab {
        name: value(fields, 0)?.to_owned(),
        pairs,
        default_value: option(&fields[4 + tokens.len()..], "DEFAULT_VALUE").map(str::to_owned),
    })
}

fn compu_tab(fields: &[Token<'_>]) -> Option<A2lCompuTab> {
    let tokens = table_pairs(fields)?;
    let mut pairs = Vec::new();
    for pair in tokens.as_chunks::<2>().0 {
        let raw = number(&pair[0].value)?;
        pairs.push((if raw == 0.0 { 0.0 } else { raw }, number(&pair[1].value)?));
    }
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    pairs.dedup_by(|a, b| a.0 == b.0);
    Some(A2lCompuTab {
        name: value(fields, 0)?.to_owned(),
        conversion_type: value(fields, 2)?.to_owned(),
        pairs,
        default_value: option(&fields[4 + tokens.len()..], "DEFAULT_VALUE_NUMERIC")
            .and_then(number),
    })
}

fn axis_pts(fields: &[Token<'_>]) -> Option<A2lAxisPts> {
    Some(A2lAxisPts {
        name: value(fields, 0)?.to_owned(),
        address: parse_num_u64(value(fields, 2)?)?,
        record_layout: value(fields, 4)?.to_owned(),
        compu_method: value(fields, 6)?.to_owned(),
        max_pts: value(fields, 7)?.parse().ok()?,
        limits: limits(fields, 8),
        byte_order: byte_order(fields),
    })
}

fn measurement(fields: &[Token<'_>]) -> Option<A2lMeasurement> {
    let address = option(fields, "ECU_ADDRESS").and_then(parse_num_u64);
    Some(A2lMeasurement {
        name: value(fields, 0)?.to_owned(),
        datatype: value(fields, 2)?.to_owned(),
        compu_method: value(fields, 3)?.to_owned(),
        address: address.unwrap_or(0),
        address_present: address.is_some(),
        limits: limits(fields, 6),
        byte_order: byte_order(fields),
        address_extension: address_extension(fields),
    })
}

/// Parse ASAP2 measurement and calibration records, including computation tables.
pub fn parse_a2l(text: &str) -> Result<A2lDatabase, String> {
    let mut db = A2lDatabase::default();
    let mut tokens = Tokens(text.trim_start_matches('\u{feff}'));
    let mut recognized = false;
    while let Some(token) = tokens.next() {
        if !token.is("/begin") {
            continue;
        }
        let tag = tokens.next().ok_or("Missing A2L block name.")?;
        let kind = tag.value.as_ref();
        if kind == "PROJECT" {
            if let Some(name) = tokens.next() {
                db.project_name = name.value.into_owned();
            }
            continue;
        }
        if !matches!(
            kind,
            "CHARACTERISTIC"
                | "AXIS_PTS"
                | "MEASUREMENT"
                | "COMPU_METHOD"
                | "COMPU_VTAB"
                | "COMPU_TAB"
                | "RECORD_LAYOUT"
                | "MOD_COMMON"
        ) {
            continue;
        }
        let fields = block(&mut tokens, kind)?;
        let before = db.characteristics.len()
            + db.axis_pts.len()
            + db.measurements.len()
            + db.compu_methods.len()
            + db.compu_vtabs.len()
            + db.compu_tabs.len()
            + db.record_layouts.len();
        match kind {
            "CHARACTERISTIC" => db.characteristics.extend(characteristic(&fields)),
            "AXIS_PTS" => db.axis_pts.extend(axis_pts(&fields)),
            "MEASUREMENT" => db.measurements.extend(measurement(&fields)),
            "COMPU_METHOD" => db.compu_methods.extend(compu_method(&fields)),
            "COMPU_VTAB" => db.compu_vtabs.extend(compu_vtab(&fields)),
            "COMPU_TAB" => db.compu_tabs.extend(compu_tab(&fields)),
            "RECORD_LAYOUT" => db.record_layouts.extend(record_layout(&fields)),
            "MOD_COMMON" => db.byte_order = byte_order(&fields).or(db.byte_order),
            _ => unreachable!(),
        }
        let after = db.characteristics.len()
            + db.axis_pts.len()
            + db.measurements.len()
            + db.compu_methods.len()
            + db.compu_vtabs.len()
            + db.compu_tabs.len()
            + db.record_layouts.len();
        recognized |= after > before;
    }
    if !recognized {
        return Err("No supported A2L measurement or calibration records found.".into());
    }
    for method in &mut db.compu_methods {
        if method.conversion_type == "TAB_VERB"
            && let Some(name) = &method.compu_tab_ref
            && let Some(table) = db.compu_vtabs.iter().find(|table| table.name == *name)
        {
            method.vtab.clone_from(&table.pairs);
        }
    }
    Ok(db)
}

#[derive(Clone, Debug)]
pub struct A2lExportAxis {
    pub point_count: usize,
    /// Separate axis start, including its count prefix when present.
    pub address: Option<u64>,
    pub count_prefix: bool,
    pub datatype: Option<A2lDataType>,
    pub byte_order: Option<Endian>,
}

#[derive(Clone, Debug)]
pub struct A2lExportMap {
    pub name: String,
    pub address: u64,
    pub datatype: A2lDataType,
    pub byte_order: Option<Endian>,
    pub axes: Vec<A2lExportAxis>,
    pub value_count: usize,
    pub column_major: bool,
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
    for (index, entry) in entries.iter().enumerate() {
        let name = identifier(&entry.name);
        let [low, high] = entry.datatype.limits();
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
            if axis.address.is_none() {
                let _ = writeln!(out, "      NO_AXIS_PTS_{letter} {position} UWORD");
                position += 1;
            }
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
        let _ = writeln!(
            out,
            "      FNC_VALUES {position} {datatype} {order} DIRECT\n    /end RECORD_LAYOUT"
        );
        for (axis, letter) in axes.iter().zip(['X', 'Y', 'Z']) {
            if let Some(address) = axis.address {
                let axis_layout = format!("RL_AXIS_{index}_{letter}");
                let axis_name = format!("HOZ_AXIS_{index}_{letter}");
                let count = axis.point_count;
                let _ = writeln!(out, "    /begin RECORD_LAYOUT {axis_layout}");
                if axis.count_prefix {
                    out.push_str("      NO_AXIS_PTS_X 1 UWORD\n");
                }
                let position = 1 + usize::from(axis.count_prefix);
                let axis_type = axis.datatype.unwrap_or(entry.datatype);
                let [low, high] = axis_type.limits();
                let axis_type = axis_type.asap2();
                let _ = writeln!(
                    out,
                    "      AXIS_PTS_X {position} {axis_type} INDEX_INCR DIRECT\n    /end RECORD_LAYOUT"
                );
                let _ = writeln!(
                    out,
                    "    /begin AXIS_PTS {axis_name} \"Recovered {letter} axis\" 0x{address:08X} NO_INPUT_QUANTITY {axis_layout} 0 CM_RAW {count} {low:e} {high:e}"
                );
                if let Some(order) = axis.byte_order.or(entry.byte_order) {
                    let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
                }
                out.push_str("    /end AXIS_PTS\n");
            }
        }
        let address = entry.address;
        let _ = writeln!(
            out,
            "    /begin CHARACTERISTIC {name} \"Auto-discovered {kind}\" {kind} 0x{address:08X} {layout} 0 CM_RAW {low:e} {high:e}"
        );
        if let Some(order) = entry.byte_order {
            let _ = writeln!(out, "      BYTE_ORDER {}", order_keyword(order));
        }
        if kind == "VAL_BLK" {
            let _ = writeln!(out, "      NUMBER {}", entry.value_count);
        }
        for (axis, letter) in axes.iter().zip(['X', 'Y', 'Z']) {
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
            if axis.address.is_some() {
                let _ = writeln!(out, "        AXIS_PTS_REF HOZ_AXIS_{index}_{letter}");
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
                        count_prefix: false,
                        datatype: None,
                        byte_order: None,
                    })
                    .collect(),
                value_count: nx.saturating_mul(*ny),
                column_major: false,
            }
        })
        .collect();
    synthesize_typed_a2l(project_name, &entries)
}

#[cfg(test)]
mod tests {
    use super::*;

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
                })
                .collect(),
            value_count: 10 * 12 * 8,
            column_major: false,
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
}
