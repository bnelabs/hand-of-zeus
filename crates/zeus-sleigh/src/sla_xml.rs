use crate::ast::*;
use roxmltree::{Document, Node};
use std::collections::BTreeMap;
use zeus_core::arch::Endian;

/// Parse a Ghidra compiled `.sla` XML specification into `SleighSpec`.
pub fn parse_sla_xml(xml: &str) -> Result<SleighSpec, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Invalid .sla XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "sleigh" {
        return Err("Expected <sleigh> root element in .sla XML.".into());
    }

    let mut spec = SleighSpec {
        endian: if root.attribute("bigendian") == Some("true") {
            Endian::Big
        } else {
            Endian::Little
        },
        alignment: root
            .attribute("align")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(1),
        ..SleighSpec::default()
    };

    if let Some(spaces_node) = root.children().find(|n| n.has_tag_name("spaces")) {
        if let Some(def) = spaces_node.attribute("defaultspace") {
            spec.default_space = def.to_string();
        }
        for child in spaces_node.children().filter(Node::is_element) {
            let name = child.attribute("name").unwrap_or("ram").to_string();
            let size = child
                .attribute("size")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(4);
            let wordsize = child
                .attribute("wordsize")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1);
            let kind = match child.tag_name().name() {
                "space_unique" => SpaceKind::Unique,
                "space_const" => SpaceKind::Const,
                _ if name == "register" => SpaceKind::Register,
                _ => SpaceKind::Ram,
            };
            let is_default = name == spec.default_space;
            if is_default {
                spec.pointer_bytes = size;
            }
            spec.spaces.push(SpaceDef {
                name,
                kind,
                size,
                wordsize,
                is_default,
            });
        }
    }

    let mut sym_by_id = BTreeMap::<String, SlaSym>::new();
    let mut subtable_names = BTreeMap::<String, String>::new();

    if let Some(symtab) = root.children().find(|n| n.has_tag_name("symbol_table")) {
        // Pass 1: collect symbol metadata
        for node in symtab.children().filter(Node::is_element) {
            let Some(id) = node.attribute("id").map(str::to_string) else {
                continue;
            };
            let name = node.attribute("name").unwrap_or("").to_string();
            match node.tag_name().name() {
                "varnode_sym" => {
                    let space = node.attribute("space").unwrap_or("");
                    let offset = parse_hex_or_dec(node.attribute("offset").unwrap_or("0"));
                    let size = node
                        .attribute("size")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(4);
                    if space == "register" && !name.is_empty() {
                        spec.registers.insert(
                            name.clone(),
                            RegisterDef {
                                name: name.clone(),
                                offset,
                                size,
                            },
                        );
                    }
                    sym_by_id.insert(id, SlaSym::Named);
                }
                "token_field" => {
                    let bit_start = node
                        .attribute("bitstart")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let bit_end = node
                        .attribute("bitend")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(bit_start);
                    let bigendian = node.attribute("bigendian") == Some("true");
                    let signed = node.attribute("signbit") == Some("true");
                    let hex = node.attribute("hex") == Some("true");
                    let bytesize = (bit_end / 8) + 1;
                    let token_name =
                        format!("tok_{bytesize}_{}", if bigendian { "be" } else { "le" });
                    let token = spec
                        .tokens
                        .entry(token_name.clone())
                        .or_insert_with(|| TokenDef {
                            name: token_name.clone(),
                            bit_size: bytesize * 8,
                            endian: Some(if bigendian {
                                Endian::Big
                            } else {
                                Endian::Little
                            }),
                            fields: Vec::new(),
                        });
                    if !token.fields.iter().any(|f| f.name == name) {
                        token.fields.push(FieldDef {
                            name: name.clone(),
                            bit_start,
                            bit_end,
                            signed,
                            hex,
                            is_context: false,
                        });
                    }
                    spec.field_tokens.insert(name.clone(), token_name.clone());
                    sym_by_id.insert(
                        id,
                        SlaSym::TokenField {
                            token: token_name,
                            field: name,
                        },
                    );
                }
                "context_field" => {
                    let bit_start = node
                        .attribute("bitstart")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let bit_end = node
                        .attribute("bitend")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(bit_start);
                    let signed = node.attribute("signbit") == Some("true");
                    let hex = node.attribute("hex") == Some("true");
                    let noflow = node.attribute("flow") == Some("false");
                    spec.context_noflow.insert(name.clone(), noflow);
                    spec.context_fields.insert(
                        name.clone(),
                        FieldDef {
                            name: name.clone(),
                            bit_start,
                            bit_end,
                            signed,
                            hex,
                            is_context: true,
                        },
                    );
                    sym_by_id.insert(id, SlaSym::ContextField(name));
                }
                "subtable_sym" => {
                    subtable_names.insert(id.clone(), name.clone());
                    sym_by_id.insert(id, SlaSym::Subtable(name));
                }
                "userop" => {
                    spec.pcode_ops.push(name.clone());
                    sym_by_id.insert(id, SlaSym::Named);
                }
                "operand_sym" => {
                    let sub_id = node.attribute("subsym").unwrap_or("").to_string();
                    sym_by_id.insert(
                        id,
                        SlaSym::Operand {
                            name,
                            subsym: sub_id,
                        },
                    );
                }
                _ => {
                    if !name.is_empty() {
                        sym_by_id.insert(id, SlaSym::Named);
                    }
                }
            }
        }

        // Pass 2: parse constructors inside <subtable_sym>
        for node in symtab.children().filter(|n| n.has_tag_name("subtable_sym")) {
            let table_name = node.attribute("name").unwrap_or("instruction").to_string();
            let list = spec.tables.entry(table_name.clone()).or_default();
            for ctor in node.children().filter(|n| n.has_tag_name("constructor")) {
                let mut display = Vec::new();
                if let Some(print_node) = ctor.children().find(|n| n.has_tag_name("print")) {
                    let piece = print_node.attribute("piece").unwrap_or("");
                    if !piece.is_empty() {
                        let trimmed = piece.trim();
                        if let Some((mnem, rest)) = trimmed.split_once(char::is_whitespace) {
                            display.push(DisplayPiece::Literal(mnem.to_string()));
                            display.push(DisplayPiece::MnemonicSep);
                            if !rest.trim().is_empty() {
                                display.push(DisplayPiece::Literal(rest.trim().to_string()));
                            }
                        } else {
                            display.push(DisplayPiece::Literal(trimmed.to_string()));
                        }
                    }
                }
                for oper in ctor.children().filter(|n| n.has_tag_name("oper")) {
                    if let Some(sym_id) = oper.attribute("id")
                        && let Some(SlaSym::Operand { name, .. }) = sym_by_id.get(sym_id)
                    {
                        if !display.is_empty()
                            && !display
                                .iter()
                                .any(|p| matches!(p, DisplayPiece::MnemonicSep))
                        {
                            display.push(DisplayPiece::MnemonicSep);
                        } else if !display.is_empty() {
                            display.push(DisplayPiece::Literal(", ".into()));
                        }
                        display.push(DisplayPiece::Symbol(name.clone()));
                    }
                }

                let pattern = ctor
                    .children()
                    .find(|n| n.has_tag_name("pat_block"))
                    .map(|pat| parse_pat_block(pat, &sym_by_id))
                    .unwrap_or(PatternExpr::Any);

                let ordinal = list.len();
                list.push(ConstructorDef {
                    table: table_name.clone(),
                    display,
                    pattern,
                    context_actions: Vec::new(),
                    semantics: Vec::new(),
                    unimpl: ctor.attribute("unimpl") == Some("true"),
                    specificity: 1,
                    ordinal,
                });
            }
        }
    }

    Ok(spec)
}

#[derive(Clone, Debug)]
enum SlaSym {
    Named,
    TokenField { token: String, field: String },
    ContextField(String),
    Subtable(String),
    Operand { name: String, subsym: String },
}

fn parse_pat_block(node: Node<'_, '_>, syms: &BTreeMap<String, SlaSym>) -> PatternExpr {
    for child in node.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "and_pat" => {
                let mut parts = child
                    .children()
                    .filter(Node::is_element)
                    .map(|n| parse_pat_block(n, syms));
                let a = parts.next().unwrap_or(PatternExpr::Any);
                let b = parts.next().unwrap_or(PatternExpr::Any);
                return PatternExpr::And(Box::new(a), Box::new(b));
            }
            "or_pat" => {
                let mut parts = child
                    .children()
                    .filter(Node::is_element)
                    .map(|n| parse_pat_block(n, syms));
                let a = parts.next().unwrap_or(PatternExpr::Any);
                let b = parts.next().unwrap_or(PatternExpr::Any);
                return PatternExpr::Or(Box::new(a), Box::new(b));
            }
            "cat_pat" => {
                let mut parts = child
                    .children()
                    .filter(Node::is_element)
                    .map(|n| parse_pat_block(n, syms));
                let a = parts.next().unwrap_or(PatternExpr::Any);
                let b = parts.next().unwrap_or(PatternExpr::Any);
                return PatternExpr::Concat(Box::new(a), Box::new(b));
            }
            "mask_value" => {
                if let (Some(sym_id), Some(val_str)) =
                    (child.attribute("sym"), child.attribute("val"))
                    && let Some(sym) = syms.get(sym_id)
                {
                    let val = parse_hex_or_dec(val_str) as i64;
                    match sym {
                        SlaSym::TokenField { token, field } => {
                            return PatternExpr::BitConstraint {
                                token: token.clone(),
                                field: field.clone(),
                                op: CmpOp::Eq,
                                value: val,
                            };
                        }
                        SlaSym::ContextField(field) => {
                            return PatternExpr::ContextConstraint {
                                field: field.clone(),
                                op: CmpOp::Eq,
                                value: val,
                            };
                        }
                        _ => {}
                    }
                }
            }
            "sub_pat" => {
                if let Some(sym_id) = child.attribute("sym")
                    && let Some(SlaSym::Operand { name, subsym }) = syms.get(sym_id)
                    && let Some(SlaSym::Subtable(table)) = syms.get(subsym)
                {
                    return PatternExpr::SubtableRef {
                        binding_name: name.clone(),
                        table_name: table.clone(),
                    };
                }
            }
            _ => {}
        }
    }
    PatternExpr::Any
}

fn parse_hex_or_dec(text: &str) -> u64 {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        trimmed.parse::<u64>().unwrap_or(0)
    }
}
