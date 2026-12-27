#![forbid(unsafe_code)]

use roxmltree::Node;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

const MAX_DIMENSION: usize = 4096;
const MAX_ELEMENTS: usize = 131_072;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SvdAccess {
    ReadOnly,
    WriteOnly,
    ReadWrite,
    #[serde(rename = "writeOnce")]
    WriteOnce,
    #[serde(rename = "read-writeOnce")]
    ReadWriteOnce,
}

impl SvdAccess {
    fn parse(access: &str) -> Option<Self> {
        Some(match access {
            "read-only" => Self::ReadOnly,
            "write-only" => Self::WriteOnly,
            "read-write" => Self::ReadWrite,
            "writeOnce" => Self::WriteOnce,
            "read-writeOnce" => Self::ReadWriteOnce,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SvdField {
    pub name: String,
    pub bit_offset: u32,
    pub bit_width: u32,
    pub mask: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<SvdAccess>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SvdRegister {
    pub peripheral: String,
    pub name: String,
    pub address: u64,
    pub size_bits: u32,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<SvdAccess>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SvdField>,
}

impl SvdRegister {
    pub fn qualified_name(&self) -> String {
        format!("{}->{}", self.peripheral, self.name)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SvdMap {
    pub device_name: String,
    pub registers: BTreeMap<u64, SvdRegister>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peripheral_types: BTreeMap<u64, String>,
}

impl SvdMap {
    pub fn lookup(&self, address: u64) -> Option<&SvdRegister> {
        self.registers.get(&address)
    }

    /// Resolve a whole access or a subword access inside one register.
    pub fn lookup_access(&self, address: u64, width: u8) -> Option<&SvdRegister> {
        let (_, register) = self.registers.range(..=address).next_back()?;
        let end = address.checked_add(u64::from(width))?;
        let register_end = register
            .address
            .checked_add(u64::from(register.size_bits.div_ceil(8)))?;
        (width != 0 && end <= register_end).then_some(register)
    }
}

type Element<'a> = Node<'a, 'a>;

#[derive(Clone, Copy)]
struct Properties {
    size_bits: u32,
    access: Option<SvdAccess>,
}

impl Properties {
    fn with(self, derived: &[Element<'_>]) -> Self {
        Self {
            size_bits: property(derived, "size")
                .and_then(number)
                .and_then(|size| u32::try_from(size).ok())
                .filter(|&size| size != 0)
                .unwrap_or(self.size_bits),
            access: property(derived, "access")
                .and_then(SvdAccess::parse)
                .or(self.access),
        }
    }
}

struct Parser<'a> {
    nodes: BTreeMap<String, Element<'a>>,
    remaining: usize,
}

struct RegisterScope<'a> {
    peripheral: &'a str,
    prefix: &'a str,
    base: u64,
    properties: Properties,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn chain(&self, mut node: Element<'a>) -> Result<Vec<Element<'a>>, String> {
        let mut chain = Vec::new();
        loop {
            if chain.contains(&node) || chain.len() == MAX_DEPTH {
                return Err("Cyclic or overly deep CMSIS-SVD inheritance.".into());
            }
            chain.push(node);
            let Some(reference) = node.attribute("derivedFrom") else {
                break;
            };
            let path = qualified_path(node);
            let relative = path
                .rsplit_once('.')
                .map(|(parent, _)| format!("{parent}.{reference}"));
            let next = relative
                .and_then(|name| self.nodes.get(&name).copied())
                .or_else(|| self.nodes.get(reference).copied());
            let Some(next) = next.filter(|candidate| candidate.tag_name() == node.tag_name())
            else {
                // Some vendor descriptions omit the referenced node. Preserve
                // local definitions that supply their own offsets and fields.
                break;
            };
            node = next;
        }
        Ok(chain)
    }

    fn array(&mut self, chain: &[Element<'a>]) -> Result<Vec<(String, u64)>, String> {
        let Some(name) = property(chain, "name") else {
            return Ok(Vec::new());
        };
        let Some(dim) = property(chain, "dim") else {
            self.consume(1)?;
            return Ok(vec![(name.to_owned(), 0)]);
        };
        let count = number(dim)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|count| (1..=MAX_DIMENSION).contains(count))
            .ok_or("Invalid CMSIS-SVD array dimension.")?;
        let increment = property(chain, "dimIncrement")
            .and_then(number)
            .ok_or("CMSIS-SVD array is missing dimIncrement.")?;
        self.consume(count)?;
        let labels = dim_indices(property(chain, "dimIndex"), count)?;
        labels
            .into_iter()
            .enumerate()
            .map(|(i, label)| {
                let name = if name.contains("%s") {
                    name.replace("%s", &label)
                } else {
                    format!("{name}[{label}]")
                };
                let offset = increment
                    .checked_mul(i as u64)
                    .ok_or("CMSIS-SVD array offset overflow.")?;
                Ok((name, offset))
            })
            .collect()
    }

    fn consume(&mut self, count: usize) -> Result<(), String> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or("CMSIS-SVD expansion is too large.")?;
        Ok(())
    }

    fn registers(
        &mut self,
        map: &mut SvdMap,
        nodes: Vec<Element<'a>>,
        scope: RegisterScope<'_>,
    ) -> Result<(), String> {
        if scope.depth == MAX_DEPTH {
            return Err("CMSIS-SVD clusters are nested too deeply.".into());
        }
        for node in nodes {
            let chain = self.chain(node)?;
            let Some(offset) = property(&chain, "addressOffset").and_then(number) else {
                continue;
            };
            let properties = scope.properties.with(&chain);
            for (name, stride) in self.array(&chain)? {
                let address = scope
                    .base
                    .checked_add(offset)
                    .and_then(|value| value.checked_add(stride))
                    .ok_or("CMSIS-SVD register address overflow.")?;
                let name = format!("{}{name}", scope.prefix);
                if node.has_tag_name("cluster") {
                    self.registers(
                        map,
                        children(&chain, None, &["register", "cluster"]),
                        RegisterScope {
                            peripheral: scope.peripheral,
                            prefix: &format!("{name}."),
                            base: address,
                            properties,
                            depth: scope.depth + 1,
                        },
                    )?;
                    continue;
                }
                let fields = self.fields(&chain, properties)?;
                let description = property(&chain, "description")
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                map.registers.insert(
                    address,
                    SvdRegister {
                        peripheral: scope.peripheral.to_owned(),
                        name,
                        address,
                        size_bits: properties.size_bits,
                        description,
                        access: properties.access,
                        fields,
                    },
                );
            }
        }
        Ok(())
    }

    fn fields(
        &mut self,
        register: &[Element<'a>],
        properties: Properties,
    ) -> Result<Vec<SvdField>, String> {
        let mut output = Vec::new();
        for node in children(register, Some("fields"), &["field"]) {
            let chain = self.chain(node)?;
            let Some((start, width)) = field_range(&chain) else {
                continue;
            };
            let access = properties.with(&chain).access;
            for (name, stride) in self.array(&chain)? {
                let Some(offset) = start.checked_add(stride) else {
                    continue;
                };
                if width == 0
                    || width > 64
                    || offset >= 64
                    || offset + width > u64::from(properties.size_bits.min(64))
                {
                    continue;
                }
                let mask = (u64::MAX >> (64 - width)) << offset;
                output.push(SvdField {
                    name,
                    bit_offset: offset as u32,
                    bit_width: width as u32,
                    mask,
                    access,
                });
            }
        }
        output.sort_unstable_by(|a, b| (a.bit_offset, &a.name).cmp(&(b.bit_offset, &b.name)));
        Ok(output)
    }
}

/// Resolve register inheritance and arrays in a CMSIS-SVD document.
pub fn parse_cmsis_svd(xml: &str) -> Result<SvdMap, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("Invalid CMSIS-SVD XML: {e}"))?;
    let root = doc.root_element();
    let mut map = SvdMap {
        device_name: property(&[root], "name")
            .unwrap_or("UnknownDevice")
            .to_owned(),
        ..SvdMap::default()
    };
    let mut parser = Parser {
        nodes: root
            .descendants()
            .filter(|&node| named(node))
            .map(|node| (qualified_path(node), node))
            .collect(),
        remaining: MAX_ELEMENTS,
    };
    let defaults = Properties {
        size_bits: 32,
        access: None,
    }
    .with(&[root]);
    let mut ambiguous_bases = BTreeSet::new();
    for node in children(&[root], Some("peripherals"), &["peripheral"]) {
        let chain = parser.chain(node)?;
        let Some(base) = property(&chain, "baseAddress").and_then(number) else {
            continue;
        };
        let properties = defaults.with(&chain);
        for (peripheral, offset) in parser.array(&chain)? {
            let start = base
                .checked_add(offset)
                .ok_or("CMSIS-SVD peripheral address overflow.")?;
            let header = property(&chain, "headerStructName");
            let type_name = header
                .or_else(|| property(&chain, "groupName"))
                .unwrap_or(&peripheral)
                .trim();
            if !ambiguous_bases.contains(&start)
                && !type_name.is_empty()
                && type_name.chars().enumerate().all(|(index, ch)| {
                    ch == '_' || ch.is_ascii_alphabetic() || (index != 0 && ch.is_ascii_digit())
                })
            {
                let type_name = if header.is_some() || type_name.ends_with("_TypeDef") {
                    type_name.to_owned()
                } else {
                    format!("{type_name}_TypeDef")
                };
                match map.peripheral_types.entry(start) {
                    Entry::Vacant(row) => {
                        row.insert(type_name);
                    }
                    Entry::Occupied(row) if row.get() != &type_name => {
                        row.remove();
                        ambiguous_bases.insert(start);
                    }
                    Entry::Occupied(_) => {}
                }
            }
            parser.registers(
                &mut map,
                children(&chain, Some("registers"), &["register", "cluster"]),
                RegisterScope {
                    peripheral: &peripheral,
                    prefix: "",
                    base: start,
                    properties,
                    depth: 0,
                },
            )?;
        }
    }
    Ok(map)
}

fn children<'a>(
    derived: &[Element<'a>],
    container: Option<&str>,
    tags: &[&str],
) -> Vec<Element<'a>> {
    let mut named = BTreeMap::new();
    for &node in derived.iter().rev() {
        let group = match container {
            Some(tag) => node.children().find(|node| node.has_tag_name(tag)),
            None => Some(node),
        };
        if let Some(group) = group {
            for child in group
                .children()
                .filter(|node| tags.iter().any(|tag| node.has_tag_name(*tag)))
            {
                if let Some(name) = property(&[child], "name") {
                    named.insert(name, child);
                }
            }
        }
    }
    let mut children: Vec<_> = named.into_values().collect();
    children.sort_unstable_by_key(|node| node.range().start);
    children
}

fn property<'a>(derived: &[Element<'a>], tag: &str) -> Option<&'a str> {
    derived.iter().find_map(|node| {
        node.children()
            .find(|node| node.has_tag_name(tag))?
            .text()
            .map(str::trim)
    })
}

fn named(node: Element<'_>) -> bool {
    node.is_element()
        && matches!(
            node.tag_name().name(),
            "peripheral" | "cluster" | "register" | "field"
        )
}

fn qualified_path(node: Element<'_>) -> String {
    let names: Vec<_> = node
        .ancestors()
        .filter(|&node| named(node))
        .filter_map(|node| property(&[node], "name"))
        .collect();
    names.into_iter().rev().collect::<Vec<_>>().join(".")
}

fn number(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(bits) = text.strip_prefix("0b").or_else(|| text.strip_prefix('#')) {
        u64::from_str_radix(bits, 2).ok()
    } else {
        text.parse().ok()
    }
}

fn dim_indices(text: Option<&str>, count: usize) -> Result<Vec<String>, String> {
    let Some(text) = text else {
        return Ok((0..count).map(|index| index.to_string()).collect());
    };
    let mut labels = Vec::new();
    for part in text.split(',').map(str::trim) {
        if let Some((lo, hi)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (lo.parse::<u64>(), hi.parse::<u64>()) {
                labels.extend((lo..=hi).take(count + 1).map(|index| index.to_string()));
            } else if let ([lo], [hi]) = (lo.as_bytes(), hi.as_bytes())
                && lo.is_ascii_alphabetic()
                && hi.is_ascii_alphabetic()
            {
                labels.extend((*lo..=*hi).map(|index| char::from(index).to_string()));
            }
        } else {
            labels.push(part.to_owned());
        }
        if labels.len() > count {
            break;
        }
    }
    if labels.len() != count {
        return Err("CMSIS-SVD dimIndex does not match dim.".into());
    }
    Ok(labels)
}

fn field_range(chain: &[Element<'_>]) -> Option<(u64, u64)> {
    if let Some(offset) = property(chain, "bitOffset").and_then(number) {
        let width = property(chain, "bitWidth").and_then(number).unwrap_or(1);
        return Some((offset, width));
    }
    let (lo, hi) = if let Some(range) = property(chain, "bitRange") {
        let (hi, lo) = range
            .strip_prefix('[')?
            .strip_suffix(']')?
            .split_once(':')?;
        (number(lo.trim())?, number(hi.trim())?)
    } else {
        (
            number(property(chain, "lsb")?)?,
            number(property(chain, "msb")?)?,
        )
    };
    Some((lo, hi.checked_sub(lo)?.checked_add(1)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherits_register_fields_and_expands_register_arrays() {
        let xml = r#"<device><name>Fixture</name><size>32</size><access>read-write</access>
          <peripherals><peripheral><name>ADC0</name><groupName>ADC</groupName><baseAddress>0x40000000</baseAddress>
          <registers><register><name>DR</name><addressOffset>0x4</addressOffset>
          <access>read-only</access><fields>
            <field><name>RESULT</name><bitRange>[11:0]</bitRange></field>
            <field><name>VALID</name><lsb>15</lsb><msb>15</msb></field>
          </fields></register>
          <register derivedFrom="DR"><dim>2</dim><dimIncrement>4</dimIncrement><dimIndex>1-2</dimIndex>
            <name>JDR%s</name><addressOffset>0x10</addressOffset>
          </register></registers></peripheral>
          <peripheral derivedFrom="ADC0"><name>ADC1</name><baseAddress>0x40000100</baseAddress></peripheral>
          </peripherals></device>"#;
        let map = parse_cmsis_svd(xml).unwrap();
        assert_eq!(map.peripheral_types[&0x4000_0000], "ADC_TypeDef");
        assert_eq!(map.peripheral_types[&0x4000_0100], "ADC_TypeDef");
        let jdr2 = map.lookup_access(0x4000_0116, 2).unwrap();
        assert_eq!(jdr2.qualified_name(), "ADC1->JDR2");
        assert_eq!(jdr2.access, Some(SvdAccess::ReadOnly));
        assert_eq!(
            jdr2.fields
                .iter()
                .map(|field| field.mask)
                .collect::<Vec<_>>(),
            [0xFFF, 0x8000]
        );
        assert!(map.lookup_access(0x4000_0116, 4).is_none());
    }

    #[test]
    fn rejects_cycles_in_derived_peripherals() {
        let xml = r#"<device><peripherals><peripheral derivedFrom="B"><name>A</name>
          </peripheral><peripheral derivedFrom="A"><name>B</name></peripheral></peripherals></device>"#;
        assert!(parse_cmsis_svd(xml).unwrap_err().contains("Cyclic"));
    }
}
