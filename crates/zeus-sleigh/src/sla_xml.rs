//! Compiled SLEIGH `.sla` XML parser.
//!
//! Populates spaces, registers, token/context fields, symbol attachments
//! (`varnode_list`, `value_map`, `name_sym`), pattern constraints, `<context_op>`
//! / `<commit>` actions, and full `<construct_tpl>` / `<op_tpl>` / `<handle_tpl>`
//! P-code semantics into [`SleighSpec`].

use crate::ast::*;
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::Endian;

#[derive(Clone, Debug)]
enum SlaSym {
    Named,
    Varnode { name: String },
    TokenField { token: String, field: String },
    ContextField(String),
    Subtable(String),
    Operand { name: String, subsym: String },
    UserOp,
    Start,
    End,
    Next2,
    Label,
}

struct ParseCtx<'a> {
    spec: &'a SleighSpec,
    syms: &'a BTreeMap<String, SlaSym>,
    reg_by_offset: &'a BTreeMap<(u64, u16), String>,
    reg_by_off_only: &'a BTreeMap<u64, String>,
    userops_by_idx: &'a BTreeMap<usize, String>,
    spaces_by_idx: &'a BTreeMap<usize, String>,
    oper_names: &'a [String],
}

#[derive(Clone, Debug)]
struct OperandMeta {
    name: String,
    subsym: String,
    off: i16,
    base: i16,
    min_len: u8,
    token_slice: Option<TokenSliceDef>,
    expr: Option<RawCtxExpr>,
}

#[derive(Clone, Debug)]
enum RawCtxExpr {
    Const(i64),
    Sym(String),
    OperIdx(usize),
    Unary(UnaryOp, Box<RawCtxExpr>),
    Binary(BinOp, Box<RawCtxExpr>, Box<RawCtxExpr>),
}

/// Parse a SLEIGH `.sla` binary v4 (`b"sla\x04"`) or XML payload into [`SleighSpec`].
pub fn parse_sla_bytes(bytes: &[u8]) -> Result<SleighSpec, String> {
    if crate::sla_v4::is_sla_v4(bytes) {
        let xml = crate::sla_v4::decode_sla_v4_to_xml(bytes)?;
        return parse_sla_xml(&xml);
    }
    let xml = std::str::from_utf8(bytes)
        .map_err(|e| format!("Invalid UTF-8 in .sla specification: {e}"))?;
    parse_sla_xml(xml)
}

/// Parse a compiled SLEIGH `.sla` XML specification into [`SleighSpec`].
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

    let mut spaces_by_idx = BTreeMap::<usize, String>::new();
    spaces_by_idx.insert(0, "const".to_string());
    if let Some(spaces_node) = root.children().find(|n| n.has_tag_name("spaces")) {
        if let Some(def) = spaces_node.attribute("defaultspace") {
            spec.default_space = def.to_string();
        }
        let mut next_idx = 0usize;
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
            let idx = child
                .attribute("index")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(next_idx);
            next_idx = idx.saturating_add(1);
            spaces_by_idx.insert(idx, name.clone());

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
    if !spec.spaces.iter().any(|s| s.name == "const") {
        spec.spaces.insert(
            0,
            SpaceDef {
                name: "const".into(),
                kind: SpaceKind::Const,
                size: 4,
                wordsize: 1,
                is_default: false,
            },
        );
    }

    let mut sym_by_id = BTreeMap::<String, SlaSym>::new();
    let mut sym_names = BTreeMap::<String, String>::new();
    let mut sym_slices = BTreeMap::<String, TokenSliceDef>::new();
    let mut operand_metas = BTreeMap::<String, OperandMeta>::new();
    let mut reg_by_offset = BTreeMap::<(u64, u16), String>::new();
    let mut reg_by_off_only = BTreeMap::<u64, String>::new();
    let mut userops_by_idx = BTreeMap::<usize, String>::new();

    if let Some(symtab) = root.children().find(|n| n.has_tag_name("symbol_table")) {
        // Pass 1a-pre: in `.sla` v4, symbol names live on `*_sym_head` declarations.
        for node in symtab.children().filter(Node::is_element) {
            if let (Some(id), Some(name)) = (node.attribute("id"), node.attribute("name")) {
                sym_names.insert(id.to_string(), name.to_string());
            }
        }

        // Pass 1a: collect primitive symbols before resolving varnode_list attachments.
        for node in symtab.children().filter(Node::is_element) {
            let Some(id) = node.attribute("id").map(str::to_string) else {
                continue;
            };
            let name = node
                .attribute("name")
                .map(str::to_string)
                .or_else(|| sym_names.get(&id).cloned())
                .unwrap_or_default();
            match node.tag_name().name() {
                "varnode_sym" => {
                    let space = node.attribute("space").unwrap_or("").to_string();
                    let offset = parse_hex_or_dec(
                        node.attribute("offset")
                            .or_else(|| node.attribute("off"))
                            .unwrap_or("0"),
                    );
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
                        reg_by_offset
                            .entry((offset, size))
                            .or_insert_with(|| name.clone());
                        reg_by_off_only
                            .entry(offset)
                            .or_insert_with(|| name.clone());
                    }
                    sym_by_id.insert(id, SlaSym::Varnode { name });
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
                "value_sym" => {
                    if let Some(tf) = node.children().find(|n| n.has_tag_name("tokenfield")) {
                        sym_slices.insert(id.clone(), parse_tokenfield_slice(tf));
                    }
                    sym_by_id.insert(
                        id,
                        SlaSym::TokenField {
                            token: String::new(),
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
                "context_sym" => {
                    let noflow = node.attribute("flow") == Some("false");
                    if let Some(cf) = node.children().find(|n| n.has_tag_name("contextfield")) {
                        let sb = cf
                            .attribute("startbit")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(0);
                        let eb = cf
                            .attribute("endbit")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(sb);
                        let width = eb.saturating_sub(sb) + 1;
                        let word = sb / 32;
                        let bit_start = 3u16.saturating_sub(word) * 32 + (31 - (eb % 32));
                        let bit_end = bit_start.saturating_add(width.saturating_sub(1));
                        let signed = cf.attribute("signbit") == Some("true");
                        if !name.is_empty() && bit_end < 128 {
                            spec.context_noflow.insert(name.clone(), noflow);
                            spec.context_fields.insert(
                                name.clone(),
                                FieldDef {
                                    name: name.clone(),
                                    bit_start,
                                    bit_end,
                                    signed,
                                    hex: false,
                                    is_context: true,
                                },
                            );
                        }
                    }
                    sym_by_id.insert(id, SlaSym::ContextField(name));
                }
                "subtable_sym" => {
                    sym_by_id.insert(id, SlaSym::Subtable(name));
                }
                "userop" | "userop_sym" => {
                    let idx = node
                        .attribute("index")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(spec.pcode_ops.len());
                    if !name.is_empty() {
                        if !spec.pcode_ops.iter().any(|p| p == &name) {
                            spec.pcode_ops.push(name.clone());
                        }
                        userops_by_idx.insert(idx, name);
                        sym_by_id.insert(id, SlaSym::UserOp);
                    }
                }
                "operand_sym" => {
                    let sub_id = node.attribute("subsym").unwrap_or("").to_string();
                    let off = node
                        .attribute("off")
                        .and_then(|s| s.parse::<i16>().ok())
                        .unwrap_or(0);
                    let base = node
                        .attribute("base")
                        .and_then(|s| s.parse::<i16>().ok())
                        .unwrap_or(-1);
                    let min_len = node
                        .attribute("minlen")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(0);
                    let elems: Vec<Node<'_, '_>> =
                        node.children().filter(Node::is_element).collect();
                    let def_node = elems
                        .iter()
                        .copied()
                        .find(|n| !n.has_tag_name("operand_exp"));
                    let mut token_slice = None;
                    let mut expr = None;
                    if let Some(dn) = def_node {
                        if dn.has_tag_name("tokenfield") {
                            token_slice = Some(parse_tokenfield_slice(dn));
                        } else if sub_id.is_empty() {
                            expr = parse_raw_ctx_expr(dn, &sym_names);
                        }
                    }
                    operand_metas.insert(
                        id.clone(),
                        OperandMeta {
                            name: name.clone(),
                            subsym: sub_id.clone(),
                            off,
                            base,
                            min_len,
                            token_slice,
                            expr,
                        },
                    );
                    sym_by_id.insert(
                        id,
                        SlaSym::Operand {
                            name,
                            subsym: sub_id,
                        },
                    );
                }
                "start_sym" => {
                    sym_by_id.insert(id, SlaSym::Start);
                }
                "end_sym" => {
                    sym_by_id.insert(id, SlaSym::End);
                }
                "next2_sym" => {
                    sym_by_id.insert(id, SlaSym::Next2);
                }
                "label_sym" => {
                    sym_by_id.insert(id, SlaSym::Label);
                }
                _ => {
                    if !name.is_empty() {
                        sym_by_id.insert(id, SlaSym::Named);
                    }
                }
            }
        }

        // Pass 1b: collect varnode_list / varlist_sym / value_map / valuemap_sym / name_sym attachments.
        for node in symtab.children().filter(Node::is_element) {
            let Some(id) = node.attribute("id").map(str::to_string) else {
                continue;
            };
            let name = node
                .attribute("name")
                .map(str::to_string)
                .or_else(|| sym_names.get(&id).cloned())
                .unwrap_or_default();
            match node.tag_name().name() {
                "varnode_list" | "varlist_sym" => {
                    if let Some(tf) = node.children().find(|n| n.has_tag_name("tokenfield")) {
                        sym_slices.insert(id.clone(), parse_tokenfield_slice(tf));
                    }
                    let mut vars = Vec::new();
                    for child in node.children().filter(Node::is_element) {
                        if child.has_tag_name("var") {
                            let resolved = child
                                .attribute("id")
                                .or_else(|| child.attribute("sym"))
                                .and_then(|sid| sym_by_id.get(sid))
                                .and_then(|sym| match sym {
                                    SlaSym::Varnode { name, .. } if !name.is_empty() => {
                                        Some(name.clone())
                                    }
                                    _ => None,
                                });
                            vars.push(resolved);
                        } else if child.has_tag_name("null") {
                            vars.push(None);
                        }
                    }
                    let key = if name.is_empty() { id.clone() } else { name };
                    spec.attachments
                        .insert(key.clone(), AttachKind::Variables(vars));
                    sym_names.entry(id.clone()).or_insert(key);
                    sym_by_id.insert(id, SlaSym::Named);
                }
                "value_map" | "valuemap_sym" => {
                    if let Some(tf) = node.children().find(|n| n.has_tag_name("tokenfield")) {
                        sym_slices.insert(id.clone(), parse_tokenfield_slice(tf));
                    }
                    let mut vals = Vec::new();
                    for child in node.children().filter(Node::is_element) {
                        if child.has_tag_name("val") || child.has_tag_name("valuetab") {
                            let v = child
                                .attribute("val")
                                .or_else(|| child.text())
                                .map(parse_signed_hex_or_dec);
                            vals.push(v);
                        }
                    }
                    let key = if name.is_empty() { id.clone() } else { name };
                    spec.attachments
                        .insert(key.clone(), AttachKind::Values(vals));
                    sym_names.entry(id.clone()).or_insert(key);
                    sym_by_id.insert(id, SlaSym::Named);
                }
                "name_sym" => {
                    if let Some(tf) = node.children().find(|n| n.has_tag_name("tokenfield")) {
                        sym_slices.insert(id.clone(), parse_tokenfield_slice(tf));
                    }
                    let mut names = Vec::new();
                    for child in node.children().filter(Node::is_element) {
                        if child.has_tag_name("nametab") || child.has_tag_name("name") {
                            let s = child
                                .attribute("name")
                                .or_else(|| child.text())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            names.push(s);
                        }
                    }
                    let key = if name.is_empty() { id.clone() } else { name };
                    spec.attachments
                        .insert(key.clone(), AttachKind::Names(names));
                    sym_names.entry(id.clone()).or_insert(key);
                    sym_by_id.insert(id, SlaSym::Named);
                }
                _ => {}
            }
        }

        // Pass 2: parse constructors inside <subtable_sym> including patterns, context ops, and P-code templates.
        for node in symtab.children().filter(Node::is_element) {
            if !node.has_tag_name("subtable_sym") {
                continue;
            }
            let table_name = node
                .attribute("name")
                .map(str::to_string)
                .or_else(|| {
                    node.attribute("id")
                        .and_then(|id| sym_names.get(id).cloned())
                })
                .unwrap_or_else(|| "instruction".to_string());
            let base_ordinal = spec.tables.get(&table_name).map_or(0, Vec::len);

            // In `.sla` v4, constructor match patterns live in a nested <decision> tree with <pair id="ctor_idx">.
            let mut decision_pats: BTreeMap<usize, Vec<PatternExpr>> = BTreeMap::new();
            let has_decision = node.children().any(|n| n.has_tag_name("decision"));
            if let Some(dec_node) = node.children().find(|n| n.has_tag_name("decision")) {
                collect_decision_pairs(dec_node, &spec, &sym_by_id, &mut decision_pats);
            }

            let mut new_ctors = Vec::new();

            for (ctor_idx, ctor) in node
                .children()
                .filter(|n| n.has_tag_name("constructor"))
                .enumerate()
            {
                let oper_ids: Vec<String> = ctor
                    .children()
                    .filter(|n| n.has_tag_name("oper"))
                    .filter_map(|n| n.attribute("id").map(str::to_string))
                    .collect();

                let mut oper_names = Vec::with_capacity(oper_ids.len());
                let mut sla_operands = Vec::with_capacity(oper_ids.len());
                let mut extra_ctx_actions = Vec::new();

                for (op_idx, op_id) in oper_ids.iter().enumerate() {
                    if let Some(meta) = operand_metas.get(op_id) {
                        let sub_sym = sym_by_id.get(&meta.subsym);
                        let (subtable, context_field, token_slice, binding_name) = match sub_sym {
                            Some(SlaSym::Subtable(tbl)) => (
                                Some(tbl.clone()),
                                None,
                                None,
                                format!("{}#{op_idx}", meta.name),
                            ),
                            Some(SlaSym::ContextField(cf)) => (
                                None,
                                Some(cf.clone()),
                                None,
                                format!("{}#{op_idx}", meta.name),
                            ),
                            _ => {
                                let ts = meta
                                    .token_slice
                                    .clone()
                                    .or_else(|| sym_slices.get(&meta.subsym).cloned());
                                let bname = if !meta.subsym.is_empty()
                                    && let Some(aname) = sym_names.get(&meta.subsym)
                                    && spec.attachments.contains_key(aname)
                                {
                                    format!("{aname}#{op_idx}")
                                } else {
                                    format!("{}#{op_idx}", meta.name)
                                };
                                (None, None, ts, bname)
                            }
                        };
                        oper_names.push(binding_name.clone());
                        if has_decision {
                            sla_operands.push(SlaOperandDef {
                                binding_name,
                                offset: meta.off,
                                base_idx: meta.base,
                                min_len: meta.min_len,
                                subtable,
                                token_slice,
                                context_field,
                            });
                        }
                    } else if let Some(SlaSym::Operand { name, .. }) = sym_by_id.get(op_id) {
                        oper_names.push(name.clone());
                    }
                }

                // Materialize computed operand expressions after all `oper_names` are assigned.
                if has_decision {
                    for (op_idx, op_id) in oper_ids.iter().enumerate() {
                        if let Some(meta) = operand_metas.get(op_id)
                            && let Some(raw_expr) = &meta.expr
                            && let Some(resolved) =
                                resolve_raw_ctx_expr(raw_expr, &oper_names, &sym_names)
                        {
                            extra_ctx_actions.push(ContextAction::Assign {
                                field: oper_names[op_idx].clone(),
                                expr: resolved,
                            });
                        }
                    }
                }

                let display = parse_display_pieces(ctor, &oper_names);

                let inline_pattern = ctor
                    .children()
                    .find(|n| {
                        n.has_tag_name("pat_block")
                            || n.has_tag_name("combine_pat")
                            || n.has_tag_name("or_pat")
                            || n.has_tag_name("and_pat")
                            || n.has_tag_name("cat_pat")
                            || n.has_tag_name("context_pat")
                            || n.has_tag_name("instruct_pat")
                    })
                    .map(|pat| parse_pat_block(pat, &spec, &sym_by_id));

                let pattern = if let Some(pat) = inline_pattern {
                    pat
                } else if has_decision {
                    let pair_list = decision_pats.remove(&ctor_idx).unwrap_or_default();
                    let dec_pat = balanced_or(pair_list);
                    let fixed_len = ctor
                        .attribute("length")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(0);
                    PatternExpr::SlaMatch {
                        fixed_len,
                        pat: Box::new(dec_pat),
                        operands: sla_operands,
                    }
                } else {
                    PatternExpr::Any
                };

                let extra_before_ctx =
                    parse_context_actions(ctor, &mut spec, &sym_by_id, &sym_names, &oper_names);
                let mut context_actions = extra_before_ctx;
                context_actions.extend(extra_ctx_actions);

                let pctx = ParseCtx {
                    spec: &spec,
                    syms: &sym_by_id,
                    reg_by_offset: &reg_by_offset,
                    reg_by_off_only: &reg_by_off_only,
                    userops_by_idx: &userops_by_idx,
                    spaces_by_idx: &spaces_by_idx,
                    oper_names: &oper_names,
                };

                let semantics = parse_constructor_semantics(ctor, &pctx);
                let specificity = pattern_specificity(&pattern).max(1);
                let ordinal = base_ordinal + new_ctors.len();

                new_ctors.push(ConstructorDef {
                    table: table_name.clone(),
                    display,
                    pattern,
                    context_actions,
                    semantics,
                    unimpl: ctor.attribute("unimpl") == Some("true"),
                    specificity,
                    ordinal,
                });
            }

            spec.tables.entry(table_name).or_default().extend(new_ctors);
        }
    }

    Ok(spec)
}

fn parse_display_pieces(ctor: Node<'_, '_>, oper_names: &[String]) -> Vec<DisplayPiece> {
    let mut display = Vec::new();
    let has_opprint = ctor
        .children()
        .any(|n| n.has_tag_name("opprint") || n.has_tag_name("print"));
    if has_opprint {
        let mut saw_mnemonic_sep = false;
        for child in ctor.children().filter(Node::is_element) {
            if child.has_tag_name("print") {
                let piece = child.attribute("piece").unwrap_or("");
                if !piece.is_empty() {
                    if display.is_empty() {
                        let trimmed = piece.trim_start();
                        if let Some((mnem, rest)) = trimmed.split_once(char::is_whitespace) {
                            display.push(DisplayPiece::Literal(mnem.to_string()));
                            display.push(DisplayPiece::MnemonicSep);
                            saw_mnemonic_sep = true;
                            if !rest.trim().is_empty() {
                                display.push(DisplayPiece::Literal(rest.trim().to_string()));
                            }
                        } else {
                            display.push(DisplayPiece::Literal(trimmed.to_string()));
                        }
                    } else {
                        if !saw_mnemonic_sep && piece.starts_with(char::is_whitespace) {
                            display.push(DisplayPiece::MnemonicSep);
                            saw_mnemonic_sep = true;
                        }
                        let trimmed = piece.trim();
                        if !trimmed.is_empty() {
                            display.push(DisplayPiece::Literal(trimmed.to_string()));
                        }
                    }
                }
            } else if child.has_tag_name("opprint")
                && let Some(idx) = child.attribute("id").and_then(|s| s.parse::<usize>().ok())
                && let Some(op_name) = oper_names.get(idx)
            {
                if !saw_mnemonic_sep && !display.is_empty() {
                    display.push(DisplayPiece::MnemonicSep);
                    saw_mnemonic_sep = true;
                }
                display.push(DisplayPiece::Symbol(op_name.clone()));
            }
        }
        // Handle shorthand HoZ `.sla` where <oper> follows <print piece="mnem"/> directly without <opprint>
        if !ctor.children().any(|n| n.has_tag_name("opprint")) {
            for op_name in oper_names {
                if !display.is_empty()
                    && !display
                        .iter()
                        .any(|p| matches!(p, DisplayPiece::MnemonicSep))
                {
                    display.push(DisplayPiece::MnemonicSep);
                } else if !display.is_empty() {
                    display.push(DisplayPiece::Literal(", ".into()));
                }
                display.push(DisplayPiece::Symbol(op_name.clone()));
            }
        }
    }
    display
}

fn parse_pat_block(
    node: Node<'_, '_>,
    spec: &SleighSpec,
    syms: &BTreeMap<String, SlaSym>,
) -> PatternExpr {
    match node.tag_name().name() {
        "and_pat" => {
            let mut parts = node
                .children()
                .filter(Node::is_element)
                .map(|n| parse_pat_block(n, spec, syms));
            let a = parts.next().unwrap_or(PatternExpr::Any);
            let b = parts.next().unwrap_or(PatternExpr::Any);
            return combine_pat_and(a, b);
        }
        "or_pat" => {
            let mut parts = node
                .children()
                .filter(Node::is_element)
                .map(|n| parse_pat_block(n, spec, syms));
            let a = parts.next().unwrap_or(PatternExpr::Any);
            let b = parts.next().unwrap_or(PatternExpr::Any);
            return PatternExpr::Or(Box::new(a), Box::new(b));
        }
        "cat_pat" => {
            let mut parts = node
                .children()
                .filter(Node::is_element)
                .map(|n| parse_pat_block(n, spec, syms));
            let a = parts.next().unwrap_or(PatternExpr::Any);
            let b = parts.next().unwrap_or(PatternExpr::Any);
            return PatternExpr::Concat(Box::new(a), Box::new(b));
        }
        "combine_pat" => {
            let children: Vec<PatternExpr> = node
                .children()
                .filter(Node::is_element)
                .map(|n| parse_pat_block(n, spec, syms))
                .collect();
            return children
                .into_iter()
                .reduce(combine_pat_and)
                .unwrap_or(PatternExpr::Any);
        }
        "context_pat" => {
            if node
                .children()
                .any(|n| n.has_tag_name("pat_block") && n.attribute("nonzero").is_some())
            {
                return parse_v4_context_pat(node);
            }
            return parse_pat_block_mask(node, &spec.context_fields, None);
        }
        "instruct_pat" => {
            if node
                .children()
                .any(|n| n.has_tag_name("pat_block") && n.attribute("nonzero").is_some())
            {
                return parse_v4_instruct_pat(node);
            }
            let mut token_fields = BTreeMap::new();
            for (tok_name, tok) in &spec.tokens {
                for f in &tok.fields {
                    token_fields.insert(f.name.clone(), (tok_name.clone(), f.clone()));
                }
            }
            return parse_instruct_pat(node, &token_fields);
        }
        "mask_value" => {
            if let (Some(sym_id), Some(val_str)) = (node.attribute("sym"), node.attribute("val"))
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
            return PatternExpr::Any;
        }
        "sub_pat" => {
            if let Some(sym_id) = node.attribute("sym")
                && let Some(SlaSym::Operand { name, subsym }) = syms.get(sym_id)
                && let Some(SlaSym::Subtable(table)) = syms.get(subsym)
            {
                return PatternExpr::SubtableRef {
                    binding_name: name.clone(),
                    table_name: table.clone(),
                };
            }
            return PatternExpr::Any;
        }
        _ => {}
    }

    let children: Vec<PatternExpr> = node
        .children()
        .filter(Node::is_element)
        .map(|c| parse_pat_block(c, spec, syms))
        .collect();
    children
        .into_iter()
        .reduce(combine_pat_and)
        .unwrap_or(PatternExpr::Any)
}

fn combine_pat_and(a: PatternExpr, b: PatternExpr) -> PatternExpr {
    match (a, b) {
        (PatternExpr::Any, x) | (x, PatternExpr::Any) => x,
        (lhs, rhs) => PatternExpr::And(Box::new(lhs), Box::new(rhs)),
    }
}

fn parse_pat_block_mask(
    node: Node<'_, '_>,
    fields: &BTreeMap<String, FieldDef>,
    token_name: Option<&str>,
) -> PatternExpr {
    let mut constraints = Vec::new();
    for pat_blk in node.children().filter(|n| n.has_tag_name("pat_block")) {
        for (word_idx, mb) in pat_blk
            .children()
            .filter(|n| n.has_tag_name("mask_word"))
            .enumerate()
        {
            let mask = parse_hex_or_dec(mb.attribute("mask").unwrap_or("0")) as u32;
            let val = parse_hex_or_dec(mb.attribute("val").unwrap_or("0")) as u32;
            let word_base = (word_idx * 32) as u16;
            for f in fields.values() {
                if f.bit_start >= word_base && f.bit_end < word_base + 32 {
                    let width = f.bit_len().min(32);
                    let f_mask = if width >= 32 {
                        u32::MAX
                    } else {
                        ((1u32 << width) - 1) << (32 - width - (f.bit_start - word_base))
                    };
                    if (mask & f_mask) == f_mask && f_mask != 0 {
                        let f_val =
                            ((val & f_mask) >> (32 - width - (f.bit_start - word_base))) as i64;
                        let expr = if let Some(tok) = token_name {
                            PatternExpr::BitConstraint {
                                token: tok.to_string(),
                                field: f.name.clone(),
                                op: CmpOp::Eq,
                                value: f_val,
                            }
                        } else {
                            PatternExpr::ContextConstraint {
                                field: f.name.clone(),
                                op: CmpOp::Eq,
                                value: f_val,
                            }
                        };
                        constraints.push(expr);
                    }
                }
            }
        }
    }
    constraints
        .into_iter()
        .reduce(combine_pat_and)
        .unwrap_or(PatternExpr::Any)
}

fn parse_instruct_pat(
    node: Node<'_, '_>,
    token_fields: &BTreeMap<String, (String, FieldDef)>,
) -> PatternExpr {
    let mut constraints = Vec::new();
    for pat_blk in node.children().filter(|n| n.has_tag_name("pat_block")) {
        for mb in pat_blk.children().filter(|n| n.has_tag_name("mask_word")) {
            let mask = parse_hex_or_dec(mb.attribute("mask").unwrap_or("0")) as u32;
            let val = parse_hex_or_dec(mb.attribute("val").unwrap_or("0")) as u32;
            for (tok_name, f) in token_fields.values() {
                let width = f.bit_len().min(32);
                let shift = f.bit_start.min(31);
                let f_mask = if width >= 32 {
                    u32::MAX
                } else {
                    ((1u32 << width) - 1)
                        .checked_shl(u32::from(shift))
                        .unwrap_or(0)
                };
                if f_mask != 0 && (mask & f_mask) == f_mask {
                    let f_val = ((val & f_mask) >> shift) as i64;
                    constraints.push(PatternExpr::BitConstraint {
                        token: tok_name.clone(),
                        field: f.name.clone(),
                        op: CmpOp::Eq,
                        value: f_val,
                    });
                }
            }
        }
    }
    constraints
        .into_iter()
        .reduce(combine_pat_and)
        .unwrap_or(PatternExpr::Any)
}

fn pattern_specificity(pat: &PatternExpr) -> u32 {
    match pat {
        PatternExpr::Any => 0,
        PatternExpr::BitConstraint { .. } | PatternExpr::ContextConstraint { .. } => 1,
        PatternExpr::SubtableRef { .. } => 1,
        PatternExpr::And(a, b) | PatternExpr::Concat(a, b) => {
            pattern_specificity(a) + pattern_specificity(b)
        }
        PatternExpr::Or(a, b) => pattern_specificity(a).min(pattern_specificity(b)),
        PatternExpr::EllipsisLeft(a) | PatternExpr::EllipsisRight(a) => pattern_specificity(a),
        PatternExpr::ByteMask { mask, .. } => mask.iter().map(|b| b.count_ones()).sum(),
        PatternExpr::ContextMask { mask, .. } => mask.count_ones(),
        PatternExpr::SlaMatch { pat, .. } => pattern_specificity(pat),
    }
}

fn parse_tokenfield_slice(tf: Node<'_, '_>) -> TokenSliceDef {
    TokenSliceDef {
        start_byte: tf
            .attribute("startbyte")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0),
        end_byte: tf
            .attribute("endbyte")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0),
        start_bit: tf
            .attribute("startbit")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0),
        end_bit: tf
            .attribute("endbit")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0),
        shift: tf
            .attribute("shift")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0),
        big_endian: tf.attribute("bigendian") == Some("true"),
        signed: tf.attribute("signbit") == Some("true"),
    }
}

fn parse_raw_ctx_expr(
    node: Node<'_, '_>,
    sym_names: &BTreeMap<String, String>,
) -> Option<RawCtxExpr> {
    match node.tag_name().name() {
        "intb" | "constant_value" => Some(RawCtxExpr::Const(parse_signed_hex_or_dec(
            node.attribute("val").unwrap_or("0"),
        ))),
        "start_exp" => Some(RawCtxExpr::Sym("inst_start".into())),
        "end_exp" => Some(RawCtxExpr::Sym("inst_next".into())),
        "next2_exp" => Some(RawCtxExpr::Sym("inst_next2".into())),
        "operand_exp" => {
            let idx = node
                .attribute("index")
                .and_then(|s| s.parse::<usize>().ok())?;
            Some(RawCtxExpr::OperIdx(idx))
        }
        "tokenfield" | "contextfield" => node
            .attribute("id")
            .or_else(|| node.attribute("sym"))
            .and_then(|id| sym_names.get(id).cloned())
            .or_else(|| node.attribute("name").map(str::to_string))
            .map(RawCtxExpr::Sym),
        "minus_exp" => {
            let c = node.children().find(Node::is_element)?;
            Some(RawCtxExpr::Unary(
                UnaryOp::Neg,
                Box::new(parse_raw_ctx_expr(c, sym_names)?),
            ))
        }
        "not_exp" => {
            let c = node.children().find(Node::is_element)?;
            Some(RawCtxExpr::Unary(
                UnaryOp::Not,
                Box::new(parse_raw_ctx_expr(c, sym_names)?),
            ))
        }
        "plus_exp" | "sub_exp" | "mult_exp" | "div_exp" | "lshift_exp" | "rshift_exp"
        | "and_exp" | "or_exp" | "xor_exp" => {
            let mut elems = node.children().filter(Node::is_element);
            let lhs = parse_raw_ctx_expr(elems.next()?, sym_names)?;
            let rhs = parse_raw_ctx_expr(elems.next()?, sym_names)?;
            let op = match node.tag_name().name() {
                "plus_exp" => BinOp::Add,
                "sub_exp" => BinOp::Sub,
                "mult_exp" => BinOp::Mul,
                "div_exp" => BinOp::UDiv,
                "lshift_exp" => BinOp::Shl,
                "rshift_exp" => BinOp::AShr,
                "and_exp" => BinOp::And,
                "or_exp" => BinOp::Or,
                _ => BinOp::Xor,
            };
            Some(RawCtxExpr::Binary(op, Box::new(lhs), Box::new(rhs)))
        }
        _ => None,
    }
}

fn resolve_raw_ctx_expr(
    raw: &RawCtxExpr,
    oper_names: &[String],
    _sym_names: &BTreeMap<String, String>,
) -> Option<ContextExpr> {
    match raw {
        RawCtxExpr::Const(v) => Some(ContextExpr::Const(*v)),
        RawCtxExpr::Sym(s) => Some(ContextExpr::Sym(s.clone())),
        RawCtxExpr::OperIdx(idx) => oper_names.get(*idx).map(|s| ContextExpr::Sym(s.clone())),
        RawCtxExpr::Unary(op, inner) => Some(ContextExpr::Unary(
            *op,
            Box::new(resolve_raw_ctx_expr(inner, oper_names, _sym_names)?),
        )),
        RawCtxExpr::Binary(op, l, r) => Some(ContextExpr::Binary(
            *op,
            Box::new(resolve_raw_ctx_expr(l, oper_names, _sym_names)?),
            Box::new(resolve_raw_ctx_expr(r, oper_names, _sym_names)?),
        )),
    }
}

fn balanced_or(mut items: Vec<PatternExpr>) -> PatternExpr {
    if items.is_empty() {
        return PatternExpr::Any;
    }
    while items.len() > 1 {
        let mut next = Vec::with_capacity(items.len().div_ceil(2));
        let mut it = items.into_iter();
        while let Some(a) = it.next() {
            if let Some(b) = it.next() {
                next.push(PatternExpr::Or(Box::new(a), Box::new(b)));
            } else {
                next.push(a);
            }
        }
        items = next;
    }
    items.pop().unwrap_or(PatternExpr::Any)
}

fn collect_decision_pairs(
    node: Node<'_, '_>,
    spec: &SleighSpec,
    syms: &BTreeMap<String, SlaSym>,
    out: &mut BTreeMap<usize, Vec<PatternExpr>>,
) {
    if node.has_tag_name("pair") {
        if let Some(id_str) = node.attribute("id")
            && let Some(ctor_idx) = parse_signed_hex_or_dec(id_str).try_into().ok()
        {
            let parts: Vec<PatternExpr> = node
                .children()
                .filter(Node::is_element)
                .map(|c| parse_pat_block(c, spec, syms))
                .collect();
            let pat = parts
                .into_iter()
                .reduce(combine_pat_and)
                .unwrap_or(PatternExpr::Any);
            out.entry(ctor_idx).or_default().push(pat);
        }
        return;
    }
    for child in node.children().filter(Node::is_element) {
        collect_decision_pairs(child, spec, syms, out);
    }
}

fn unpack_pat_block_bytes(pat_blk: Node<'_, '_>) -> (u16, Vec<u8>, Vec<u8>) {
    let off = pat_blk
        .attribute("off")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let words: Vec<(u32, u32)> = pat_blk
        .children()
        .filter(|n| n.has_tag_name("mask_word"))
        .map(|mb| {
            (
                parse_hex_or_dec(mb.attribute("mask").unwrap_or("0")) as u32,
                parse_hex_or_dec(mb.attribute("val").unwrap_or("0")) as u32,
            )
        })
        .collect();
    let max_bytes = words.len() * 4;
    let nonzero = pat_blk
        .attribute("nonzero")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut mask = Vec::with_capacity(nonzero);
    let mut value = Vec::with_capacity(nonzero);
    for (w_mask, w_val) in words {
        let mb = w_mask.to_be_bytes();
        let vb = w_val.to_be_bytes();
        for i in 0..4 {
            if mask.len() >= nonzero {
                break;
            }
            mask.push(mb[i]);
            value.push(vb[i] & mb[i]);
        }
    }
    (off, mask, value)
}

fn parse_v4_instruct_pat(node: Node<'_, '_>) -> PatternExpr {
    let mut constraints = Vec::new();
    for pat_blk in node.children().filter(|n| n.has_tag_name("pat_block")) {
        let (off, mask, value) = unpack_pat_block_bytes(pat_blk);
        if !mask.is_empty() {
            constraints.push(PatternExpr::ByteMask {
                offset: off,
                mask,
                value,
            });
        }
    }
    constraints
        .into_iter()
        .reduce(combine_pat_and)
        .unwrap_or(PatternExpr::Any)
}

fn parse_v4_context_pat(node: Node<'_, '_>) -> PatternExpr {
    let mut full_mask = [0u8; 16];
    let mut full_val = [0u8; 16];
    let mut any = false;
    for pat_blk in node.children().filter(|n| n.has_tag_name("pat_block")) {
        let (off, mask, value) = unpack_pat_block_bytes(pat_blk);
        let base = usize::from(off);
        for (i, (&m, &v)) in mask.iter().zip(value.iter()).enumerate() {
            if base + i < 16 {
                full_mask[base + i] |= m;
                full_val[base + i] |= v & m;
                any = true;
            }
        }
    }
    if !any {
        return PatternExpr::Any;
    }
    PatternExpr::ContextMask {
        mask: u128::from_be_bytes(full_mask),
        value: u128::from_be_bytes(full_val),
    }
}

fn parse_context_actions(
    ctor: Node<'_, '_>,
    spec: &mut SleighSpec,
    syms: &BTreeMap<String, SlaSym>,
    sym_names: &BTreeMap<String, String>,
    oper_names: &[String],
) -> Vec<ContextAction> {
    let mut actions = Vec::new();
    for child in ctor.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "context_op" => {
                let field_name = if let Some(explicit) = child.attribute("field") {
                    Some(explicit.to_string())
                } else if let Some(word_str) = child.attribute("i") {
                    let word_idx = word_str.parse::<u16>().unwrap_or(0);
                    let mask = parse_hex_or_dec(child.attribute("mask").unwrap_or("0")) as u32;
                    if mask != 0 && word_idx < 4 {
                        let tz = mask.trailing_zeros() as u16;
                        let width = (mask >> tz).count_ones() as u16;
                        let bit_start = 3u16.saturating_sub(word_idx) * 32 + tz;
                        let bit_end = bit_start.saturating_add(width.saturating_sub(1));
                        let existing = spec
                            .context_fields
                            .iter()
                            .find(|(_, f)| f.bit_start == bit_start && f.bit_end == bit_end)
                            .map(|(k, _)| k.clone());
                        Some(existing.unwrap_or_else(|| {
                            let fname = format!("__ctx_{word_idx}_{tz}_{width}");
                            spec.context_fields.insert(
                                fname.clone(),
                                FieldDef {
                                    name: fname.clone(),
                                    bit_start,
                                    bit_end,
                                    signed: false,
                                    hex: false,
                                    is_context: true,
                                },
                            );
                            fname
                        }))
                    } else {
                        None
                    }
                } else {
                    let shift = child
                        .attribute("shift")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let mask = parse_hex_or_dec(child.attribute("mask").unwrap_or("0")) as u32;
                    find_context_field_for_mask(spec, shift, mask)
                };
                let expr_node = child.children().find(Node::is_element);
                if let (Some(field), Some(en)) = (field_name, expr_node)
                    && let Some(expr) = parse_context_expr(en, syms, sym_names, oper_names)
                {
                    actions.push(ContextAction::Assign { field, expr });
                }
            }
            "commit" => {
                let sym_idx = child
                    .attribute("sym")
                    .or_else(|| child.attribute("id"))
                    .and_then(|s| s.parse::<usize>().ok());
                let addr_sym = child
                    .attribute("addr_sym")
                    .map(str::to_string)
                    .or_else(|| sym_idx.and_then(|i| oper_names.get(i).cloned()))
                    .or_else(|| oper_names.first().cloned());
                let field = child
                    .attribute("field")
                    .map(str::to_string)
                    .or_else(|| spec.context_fields.keys().next().cloned());
                if let (Some(addr_sym), Some(field)) = (addr_sym, field) {
                    actions.push(ContextAction::GlobalSet { addr_sym, field });
                }
            }
            _ => {}
        }
    }
    actions
}

fn find_context_field_for_mask(spec: &SleighSpec, shift: u16, mask: u32) -> Option<String> {
    if mask == 0 {
        return spec.context_fields.keys().next().cloned();
    }
    let lo_lsb = 31u16.saturating_sub(shift.min(31));
    let tz = mask.trailing_zeros() as u16;
    let width = mask.count_ones() as u16;
    for (name, f) in &spec.context_fields {
        if f.bit_len() == width
            && (f.bit_start == lo_lsb || f.bit_start == shift || f.bit_start == tz)
        {
            return Some(name.clone());
        }
    }
    spec.context_fields.keys().next().cloned()
}

fn parse_context_expr(
    node: Node<'_, '_>,
    syms: &BTreeMap<String, SlaSym>,
    sym_names: &BTreeMap<String, String>,
    oper_names: &[String],
) -> Option<ContextExpr> {
    match node.tag_name().name() {
        "constant_value" | "intb" => {
            let val = parse_signed_hex_or_dec(node.attribute("val").unwrap_or("0"));
            Some(ContextExpr::Const(val))
        }
        "tokenfield" | "contextfield" => {
            if let Some(id) = node.attribute("id").or_else(|| node.attribute("sym")) {
                match syms.get(id) {
                    Some(SlaSym::TokenField { field, .. }) | Some(SlaSym::ContextField(field)) => {
                        return Some(ContextExpr::Sym(field.clone()));
                    }
                    _ => {
                        if let Some(name) = sym_names.get(id) {
                            return Some(ContextExpr::Sym(name.clone()));
                        }
                    }
                }
            }
            node.attribute("name")
                .map(|n| ContextExpr::Sym(n.to_string()))
        }
        "operand_exp" => {
            let idx = node
                .attribute("index")
                .and_then(|s| s.parse::<usize>().ok())?;
            oper_names.get(idx).map(|n| ContextExpr::Sym(n.clone()))
        }
        "start_exp" => Some(ContextExpr::Sym("inst_start".into())),
        "end_exp" => Some(ContextExpr::Sym("inst_next".into())),
        "next2_exp" => Some(ContextExpr::Sym("inst_next2".into())),
        "minus_exp" => {
            let child = node.children().find(Node::is_element)?;
            Some(ContextExpr::Unary(
                UnaryOp::Neg,
                Box::new(parse_context_expr(child, syms, sym_names, oper_names)?),
            ))
        }
        "not_exp" => {
            let child = node.children().find(Node::is_element)?;
            Some(ContextExpr::Unary(
                UnaryOp::Not,
                Box::new(parse_context_expr(child, syms, sym_names, oper_names)?),
            ))
        }
        "plus_exp" | "sub_exp" | "mult_exp" | "div_exp" | "lshift_exp" | "rshift_exp"
        | "and_exp" | "or_exp" | "xor_exp" => {
            let mut elems = node.children().filter(Node::is_element);
            let lhs = parse_context_expr(elems.next()?, syms, sym_names, oper_names)?;
            let rhs = parse_context_expr(elems.next()?, syms, sym_names, oper_names)?;
            let op = match node.tag_name().name() {
                "plus_exp" => BinOp::Add,
                "sub_exp" => BinOp::Sub,
                "mult_exp" => BinOp::Mul,
                "div_exp" => BinOp::UDiv,
                "lshift_exp" => BinOp::Shl,
                "rshift_exp" => BinOp::AShr,
                "and_exp" => BinOp::And,
                "or_exp" => BinOp::Or,
                _ => BinOp::Xor,
            };
            Some(ContextExpr::Binary(op, Box::new(lhs), Box::new(rhs)))
        }
        _ => None,
    }
}

fn parse_constructor_semantics(ctor: Node<'_, '_>, ctx: &ParseCtx<'_>) -> Vec<PcodeStmt> {
    let mut stmts = Vec::new();
    let mut declared_temps = BTreeSet::new();

    if let Some(tpl) = ctor.children().find(|n| n.has_tag_name("construct_tpl")) {
        parse_construct_tpl(tpl, ctx, &mut declared_temps, &mut stmts);
    } else {
        // Also support top-level <build>/<op_tpl>/<handle_tpl> children inside <constructor>
        for child in ctor.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "build" | "op_tpl" | "handle_tpl" => {
                    parse_tpl_item(child, ctx, &mut declared_temps, &mut stmts);
                }
                _ => {}
            }
        }
    }
    stmts
}

fn parse_construct_tpl(
    tpl: Node<'_, '_>,
    ctx: &ParseCtx<'_>,
    declared_temps: &mut BTreeSet<String>,
    stmts: &mut Vec<PcodeStmt>,
) {
    if let Some(slots) = tpl
        .attribute("delay_slot")
        .and_then(|s| s.parse::<u8>().ok())
        && slots > 0
    {
        stmts.push(PcodeStmt::DelaySlot(slots));
    }
    let mut exports = Vec::new();
    for child in tpl.children().filter(Node::is_element) {
        if child.has_tag_name("handle_tpl") {
            exports.push(child);
        } else {
            parse_tpl_item(child, ctx, declared_temps, stmts);
        }
    }
    for exp in exports {
        parse_tpl_item(exp, ctx, declared_temps, stmts);
    }
}

fn parse_tpl_item(
    node: Node<'_, '_>,
    ctx: &ParseCtx<'_>,
    declared_temps: &mut BTreeSet<String>,
    stmts: &mut Vec<PcodeStmt>,
) {
    match node.tag_name().name() {
        "build" => {
            if let Some(op_name) = resolve_build_target(node, ctx) {
                stmts.push(PcodeStmt::Build(op_name));
            }
        }
        "handle_tpl" => {
            if let Some(expr) = parse_handle_tpl_export(node, ctx, declared_temps, stmts) {
                stmts.push(PcodeStmt::Export(expr));
            }
        }
        "op_tpl" => {
            parse_op_tpl(node, ctx, declared_temps, stmts);
        }
        _ => {}
    }
}

fn resolve_build_target(node: Node<'_, '_>, ctx: &ParseCtx<'_>) -> Option<String> {
    if let Some(index) = node
        .attribute("index")
        .and_then(|s| s.parse::<usize>().ok())
    {
        return ctx.oper_names.get(index).cloned();
    }
    if let Some(sym_id) = node.attribute("sym").or_else(|| node.attribute("id")) {
        if let Some(SlaSym::Operand { name, .. }) = ctx.syms.get(sym_id) {
            return Some(name.clone());
        }
        if let Ok(idx) = sym_id.parse::<usize>()
            && let Some(op_name) = ctx.oper_names.get(idx)
        {
            return Some(op_name.clone());
        }
    }
    node.attribute("name").map(str::to_string)
}

#[derive(Clone, Debug)]
enum ResolvedConst {
    Real(u64),
    HandleOffset { sym: String, plus: u64 },
    HandleSize,
    HandleSpace { sym: String },
    Sym(String),
    SpaceName(String),
    RelativeLabel(u64),
}

fn parse_const_tpl(node: Node<'_, '_>, ctx: &ParseCtx<'_>) -> Option<ResolvedConst> {
    match node.tag_name().name() {
        "const_real" => {
            return Some(ResolvedConst::Real(parse_hex_or_dec(
                node.attribute("val").unwrap_or("0"),
            )));
        }
        "const_spaceid" => {
            let name = node
                .attribute("space")
                .or_else(|| node.attribute("name"))
                .map(str::to_string)
                .or_else(|| {
                    node.attribute("val")
                        .and_then(|s| s.parse::<usize>().ok())
                        .and_then(|idx| ctx.spaces_by_idx.get(&idx).cloned())
                })
                .unwrap_or_else(|| ctx.spec.default_space.clone());
            return Some(ResolvedConst::SpaceName(name));
        }
        "const_start" => return Some(ResolvedConst::Sym("inst_start".into())),
        "const_next" => return Some(ResolvedConst::Sym("inst_next".into())),
        "const_next2" => return Some(ResolvedConst::Sym("inst_next2".into())),
        "const_curspace"
        | "const_curspace_size"
        | "const_flowref"
        | "const_flowref_size"
        | "const_flowdest"
        | "const_flowdest_size" => {
            return Some(ResolvedConst::SpaceName(ctx.spec.default_space.clone()));
        }
        "const_relative" => {
            return Some(ResolvedConst::RelativeLabel(parse_hex_or_dec(
                node.attribute("val").unwrap_or("0"),
            )));
        }
        "const_handle" => {
            let idx = node
                .attribute("val")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let sym = ctx
                .oper_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("op{idx}"));
            return match node.attribute("s").unwrap_or("1") {
                "0" => Some(ResolvedConst::HandleSpace { sym }),
                "2" => Some(ResolvedConst::HandleSize),
                "3" => {
                    let plus = node.attribute("plus").map(parse_hex_or_dec).unwrap_or(0);
                    Some(ResolvedConst::HandleOffset { sym, plus })
                }
                _ => Some(ResolvedConst::HandleOffset { sym, plus: 0 }),
            };
        }
        _ => {}
    }

    let ty = node.attribute("type").unwrap_or("real");
    match ty {
        "real" => Some(ResolvedConst::Real(parse_hex_or_dec(
            node.attribute("val").unwrap_or("0"),
        ))),
        "spaceid" => {
            let name = node
                .attribute("name")
                .map(str::to_string)
                .or_else(|| {
                    node.attribute("val")
                        .and_then(|s| s.parse::<usize>().ok())
                        .and_then(|idx| ctx.spaces_by_idx.get(&idx).cloned())
                })
                .unwrap_or_else(|| ctx.spec.default_space.clone());
            Some(ResolvedConst::SpaceName(name))
        }
        "j_start" => Some(ResolvedConst::Sym("inst_start".into())),
        "j_next" => Some(ResolvedConst::Sym("inst_next".into())),
        "j_next2" => Some(ResolvedConst::Sym("inst_next2".into())),
        "j_curspace" | "j_curspace_size" => {
            Some(ResolvedConst::SpaceName(ctx.spec.default_space.clone()))
        }
        "j_relative" => Some(ResolvedConst::RelativeLabel(parse_hex_or_dec(
            node.attribute("val").unwrap_or("0"),
        ))),
        "handle" => {
            let idx = node
                .attribute("val")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let sym = ctx
                .oper_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("op{idx}"));
            let select = node.attribute("select").unwrap_or("offset");
            match select {
                "space" => Some(ResolvedConst::HandleSpace { sym }),
                "size" => Some(ResolvedConst::HandleSize),
                "offset_plus" => {
                    let plus = node.attribute("plus").map(parse_hex_or_dec).unwrap_or(0);
                    Some(ResolvedConst::HandleOffset { sym, plus })
                }
                _ => Some(ResolvedConst::HandleOffset { sym, plus: 0 }),
            }
        }
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct ResolvedVarnode {
    expr: PcodeExpr,
    lhs: Option<PcodeLhs>,
    size: u16,
    is_label: Option<String>,
}

fn parse_varnode_tpl(
    node: Node<'_, '_>,
    ctx: &ParseCtx<'_>,
    declared_temps: &mut BTreeSet<String>,
    stmts: &mut Vec<PcodeStmt>,
) -> Option<ResolvedVarnode> {
    if node.has_tag_name("null") {
        return None;
    }
    let consts: Vec<ResolvedConst> = node
        .children()
        .filter(|n| n.has_tag_name("const_tpl") || n.tag_name().name().starts_with("const_"))
        .filter_map(|c| parse_const_tpl(c, ctx))
        .collect();
    let space_tpl = consts.first()?;
    let off_tpl = consts.get(1)?;
    let size_tpl = consts.get(2);

    let size = match size_tpl {
        Some(ResolvedConst::Real(sz)) => (*sz as u16).max(1),
        _ => ctx.spec.pointer_bytes.max(1),
    };

    // Handle direct symbolic operand reference (`space="handle"` or offset="handle")
    if let ResolvedConst::HandleOffset { sym, plus } = off_tpl
        && (matches!(space_tpl, ResolvedConst::HandleSpace { .. })
            || matches!(space_tpl, ResolvedConst::SpaceName(s) if s == "const"))
    {
        if matches!(space_tpl, ResolvedConst::SpaceName(s) if s == "const") {
            let base_expr = PcodeExpr::Sym(sym.clone());
            let expr = if *plus == 0 {
                base_expr
            } else {
                PcodeExpr::Binary(
                    BinOp::Add,
                    Box::new(base_expr),
                    Box::new(PcodeExpr::Const(*plus, Some(size))),
                )
            };
            return Some(ResolvedVarnode {
                expr,
                lhs: Some(PcodeLhs::Sym {
                    name: sym.clone(),
                    size: Some(size),
                }),
                size,
                is_label: None,
            });
        }
        return Some(ResolvedVarnode {
            expr: PcodeExpr::Sym(sym.clone()),
            lhs: Some(PcodeLhs::Sym {
                name: sym.clone(),
                size: None,
            }),
            size,
            is_label: None,
        });
    }

    let space_name = match space_tpl {
        ResolvedConst::SpaceName(s) => s.clone(),
        ResolvedConst::HandleSpace { sym } => sym.clone(),
        ResolvedConst::Real(id) => ctx
            .spaces_by_idx
            .get(&(*id as usize))
            .cloned()
            .unwrap_or_else(|| ctx.spec.default_space.clone()),
        _ => ctx.spec.default_space.clone(),
    };

    if space_name == "const" {
        return match off_tpl {
            ResolvedConst::Real(v) => Some(ResolvedVarnode {
                expr: PcodeExpr::Const(*v, Some(size)),
                lhs: None,
                size,
                is_label: None,
            }),
            ResolvedConst::Sym(s) => Some(ResolvedVarnode {
                expr: PcodeExpr::Sym(s.clone()),
                lhs: None,
                size,
                is_label: None,
            }),
            ResolvedConst::HandleOffset { sym, plus } => {
                let expr = if *plus == 0 {
                    PcodeExpr::Sym(sym.clone())
                } else {
                    PcodeExpr::Binary(
                        BinOp::Add,
                        Box::new(PcodeExpr::Sym(sym.clone())),
                        Box::new(PcodeExpr::Const(*plus, Some(size))),
                    )
                };
                Some(ResolvedVarnode {
                    expr,
                    lhs: Some(PcodeLhs::Sym {
                        name: sym.clone(),
                        size: Some(size),
                    }),
                    size,
                    is_label: None,
                })
            }
            ResolvedConst::HandleSize => Some(ResolvedVarnode {
                expr: PcodeExpr::Const(u64::from(size), Some(size)),
                lhs: None,
                size,
                is_label: None,
            }),
            ResolvedConst::SpaceName(sp) => Some(ResolvedVarnode {
                expr: PcodeExpr::Sym(sp.clone()),
                lhs: None,
                size,
                is_label: None,
            }),
            ResolvedConst::RelativeLabel(id) => {
                let lbl = format!("L_{id}");
                Some(ResolvedVarnode {
                    expr: PcodeExpr::Sym(lbl.clone()),
                    lhs: None,
                    size,
                    is_label: Some(lbl),
                })
            }
            _ => None,
        };
    }

    if space_name == "unique" {
        let off = match off_tpl {
            ResolvedConst::Real(v) => *v,
            _ => 0,
        };
        let tname = format!("u_{off:x}");
        if declared_temps.insert(tname.clone()) {
            stmts.push(PcodeStmt::LocalDecl {
                name: tname.clone(),
                size,
            });
        }
        return Some(ResolvedVarnode {
            expr: PcodeExpr::Sym(tname.clone()),
            lhs: Some(PcodeLhs::Sym {
                name: tname,
                size: Some(size),
            }),
            size,
            is_label: None,
        });
    }

    if space_name == "register" {
        if let ResolvedConst::HandleOffset { sym, .. } = off_tpl {
            return Some(ResolvedVarnode {
                expr: PcodeExpr::Sym(sym.clone()),
                lhs: Some(PcodeLhs::Sym {
                    name: sym.clone(),
                    size: Some(size),
                }),
                size,
                is_label: None,
            });
        }
        let off = match off_tpl {
            ResolvedConst::Real(v) => *v,
            _ => 0,
        };
        let reg_name = ctx
            .reg_by_offset
            .get(&(off, size))
            .or_else(|| ctx.reg_by_off_only.get(&off))
            .cloned()
            .unwrap_or_else(|| format!("reg_{off:x}"));
        return Some(ResolvedVarnode {
            expr: PcodeExpr::Sym(reg_name.clone()),
            lhs: Some(PcodeLhs::Sym {
                name: reg_name,
                size: Some(size),
            }),
            size,
            is_label: None,
        });
    }

    // RAM / default memory space or handle-based target
    match off_tpl {
        ResolvedConst::HandleOffset { sym, plus } => {
            let expr = if *plus == 0 {
                PcodeExpr::Sym(sym.clone())
            } else {
                PcodeExpr::Binary(
                    BinOp::Add,
                    Box::new(PcodeExpr::Sym(sym.clone())),
                    Box::new(PcodeExpr::Const(*plus, Some(ctx.spec.pointer_bytes))),
                )
            };
            Some(ResolvedVarnode {
                expr,
                lhs: Some(PcodeLhs::Sym {
                    name: sym.clone(),
                    size: Some(size),
                }),
                size,
                is_label: None,
            })
        }
        ResolvedConst::Sym(s) => Some(ResolvedVarnode {
            expr: PcodeExpr::Sym(s.clone()),
            lhs: None,
            size,
            is_label: None,
        }),
        ResolvedConst::Real(addr) => Some(ResolvedVarnode {
            expr: PcodeExpr::Const(*addr, Some(ctx.spec.pointer_bytes)),
            lhs: None,
            size,
            is_label: None,
        }),
        ResolvedConst::RelativeLabel(id) => {
            let lbl = format!("L_{id}");
            Some(ResolvedVarnode {
                expr: PcodeExpr::Sym(lbl.clone()),
                lhs: None,
                size,
                is_label: Some(lbl),
            })
        }
        _ => None,
    }
}

fn parse_handle_tpl_export(
    node: Node<'_, '_>,
    ctx: &ParseCtx<'_>,
    declared_temps: &mut BTreeSet<String>,
    stmts: &mut Vec<PcodeStmt>,
) -> Option<PcodeExpr> {
    let consts: Vec<ResolvedConst> = node
        .children()
        .filter(|n| n.has_tag_name("const_tpl") || n.tag_name().name().starts_with("const_"))
        .filter_map(|c| parse_const_tpl(c, ctx))
        .collect();
    // 7-slot <handle_tpl>: [space, size, ptrspace, ptroffset, ptrsize, temp_space, temp_offset].
    let (ptr_space, ptr_off, size_const) = if consts.len() >= 4 {
        let is_direct = matches!(&consts[2], ResolvedConst::Real(0))
            || matches!(&consts[2], ResolvedConst::SpaceName(s) if s == "const");
        if !is_direct && matches!(&consts[2], ResolvedConst::SpaceName(_)) {
            let ptr_size = match consts.get(1) {
                Some(ResolvedConst::Real(sz)) if *sz > 0 => *sz as u16,
                _ => ctx.spec.pointer_bytes.max(1),
            };
            let sp = match &consts[2] {
                ResolvedConst::SpaceName(s) => s.clone(),
                _ => ctx.spec.default_space.clone(),
            };
            let addr = match &consts[3] {
                ResolvedConst::Real(v) => PcodeExpr::Const(*v, Some(ctx.spec.pointer_bytes)),
                ResolvedConst::HandleOffset { sym, plus } => {
                    if *plus == 0 {
                        PcodeExpr::Sym(sym.clone())
                    } else {
                        PcodeExpr::Binary(
                            BinOp::Add,
                            Box::new(PcodeExpr::Sym(sym.clone())),
                            Box::new(PcodeExpr::Const(*plus, Some(ctx.spec.pointer_bytes))),
                        )
                    }
                }
                ResolvedConst::Sym(s) => PcodeExpr::Sym(s.clone()),
                _ => return None,
            };
            return Some(PcodeExpr::Load {
                space: sp,
                size: ptr_size,
                addr: Box::new(addr),
            });
        }
        (&consts[0], &consts[3], consts.get(1))
    } else {
        (consts.first()?, consts.get(1)?, consts.get(2))
    };
    let ptr_size = size_const
        .and_then(|c| match c {
            ResolvedConst::Real(sz) => Some((*sz as u16).max(1)),
            _ => None,
        })
        .unwrap_or(ctx.spec.pointer_bytes.max(1));

    match ptr_space {
        ResolvedConst::SpaceName(sp) if sp == "const" => match ptr_off {
            ResolvedConst::Real(v) => Some(PcodeExpr::Const(*v, Some(ptr_size))),
            ResolvedConst::HandleOffset { sym, plus } => Some(if *plus == 0 {
                PcodeExpr::Sym(sym.clone())
            } else {
                PcodeExpr::Binary(
                    BinOp::Add,
                    Box::new(PcodeExpr::Sym(sym.clone())),
                    Box::new(PcodeExpr::Const(*plus, Some(ptr_size))),
                )
            }),
            ResolvedConst::Sym(s) => Some(PcodeExpr::Sym(s.clone())),
            _ => None,
        },
        ResolvedConst::SpaceName(sp) if sp == "register" => match ptr_off {
            ResolvedConst::Real(off) => {
                let name = ctx
                    .reg_by_offset
                    .get(&(*off, ptr_size))
                    .or_else(|| ctx.reg_by_off_only.get(off))
                    .cloned()
                    .unwrap_or_else(|| format!("reg_{off:x}"));
                Some(PcodeExpr::Sym(name))
            }
            ResolvedConst::HandleOffset { sym, .. } => Some(PcodeExpr::Sym(sym.clone())),
            _ => None,
        },
        ResolvedConst::SpaceName(sp) if sp == "unique" => {
            if let ResolvedConst::Real(off) = ptr_off {
                let tname = format!("u_{off:x}");
                if declared_temps.insert(tname.clone()) {
                    stmts.push(PcodeStmt::LocalDecl {
                        name: tname.clone(),
                        size: ptr_size,
                    });
                }
                Some(PcodeExpr::Sym(tname))
            } else {
                None
            }
        }
        ResolvedConst::SpaceName(sp) => {
            let addr = match ptr_off {
                ResolvedConst::Real(v) => PcodeExpr::Const(*v, Some(ctx.spec.pointer_bytes)),
                ResolvedConst::HandleOffset { sym, plus } => {
                    if *plus == 0 {
                        PcodeExpr::Sym(sym.clone())
                    } else {
                        PcodeExpr::Binary(
                            BinOp::Add,
                            Box::new(PcodeExpr::Sym(sym.clone())),
                            Box::new(PcodeExpr::Const(*plus, Some(ctx.spec.pointer_bytes))),
                        )
                    }
                }
                ResolvedConst::Sym(s) => PcodeExpr::Sym(s.clone()),
                _ => return None,
            };
            Some(PcodeExpr::Load {
                space: sp.clone(),
                size: ptr_size,
                addr: Box::new(addr),
            })
        }
        ResolvedConst::HandleSpace { sym } => Some(PcodeExpr::Sym(sym.clone())),
        _ => None,
    }
}

fn parse_op_tpl(
    node: Node<'_, '_>,
    ctx: &ParseCtx<'_>,
    declared_temps: &mut BTreeSet<String>,
    stmts: &mut Vec<PcodeStmt>,
) {
    let Some(raw_code) = node.attribute("code") else {
        return;
    };
    let code = map_numeric_pcode_op(raw_code);
    let children: Vec<Node<'_, '_>> = node.children().filter(Node::is_element).collect();
    let out_node = children.first().copied();
    let out = out_node.and_then(|n| parse_varnode_tpl(n, ctx, declared_temps, stmts));

    let mut ins = Vec::new();
    for &in_node in children.iter().skip(1) {
        if let Some(rv) = parse_varnode_tpl(in_node, ctx, declared_temps, stmts) {
            ins.push(rv);
        }
    }

    let assign = |out: Option<ResolvedVarnode>, expr: PcodeExpr, stmts: &mut Vec<PcodeStmt>| {
        if let Some(o) = out
            && let Some(dst) = o.lhs
        {
            stmts.push(PcodeStmt::Assign { dst, expr });
        }
    };

    let branch_target = |v: &ResolvedVarnode| -> BranchTarget {
        if let Some(lbl) = &v.is_label {
            BranchTarget::LocalLabel(lbl.clone())
        } else {
            BranchTarget::Direct(v.expr.clone())
        }
    };

    match code {
        "BUILD" => {
            if let Some(first) = ins.first()
                && let PcodeExpr::Const(idx, _) = first.expr
                && let Some(op_name) = ctx.oper_names.get(idx as usize)
            {
                stmts.push(PcodeStmt::Build(op_name.clone()));
            } else if let Some(first) = out
                && let PcodeExpr::Const(idx, _) = first.expr
                && let Some(op_name) = ctx.oper_names.get(idx as usize)
            {
                stmts.push(PcodeStmt::Build(op_name.clone()));
            }
        }
        "LABEL" => {
            if let Some(lbl) = ins.first().and_then(|v| v.is_label.clone()) {
                stmts.push(PcodeStmt::Label(lbl));
            }
        }
        "COPY" => {
            if let Some(src) = ins.into_iter().next() {
                assign(out, src.expr, stmts);
            }
        }
        "LOAD" => {
            if ins.len() >= 2 {
                let sp = match &ins[0].expr {
                    PcodeExpr::Sym(s) => s.clone(),
                    _ => ctx.spec.default_space.clone(),
                };
                let size = out
                    .as_ref()
                    .map(|o| o.size)
                    .unwrap_or(ctx.spec.pointer_bytes);
                let addr = Box::new(ins[1].expr.clone());
                assign(
                    out,
                    PcodeExpr::Load {
                        space: sp,
                        size,
                        addr,
                    },
                    stmts,
                );
            }
        }
        "STORE" => {
            if ins.len() >= 3 {
                let sp = match &ins[0].expr {
                    PcodeExpr::Sym(s) => s.clone(),
                    _ => ctx.spec.default_space.clone(),
                };
                stmts.push(PcodeStmt::Store {
                    space: sp,
                    size: ins[2].size,
                    addr: ins[1].expr.clone(),
                    val: ins[2].expr.clone(),
                });
            }
        }
        "BRANCH" => {
            if let Some(tgt) = ins.first() {
                stmts.push(PcodeStmt::Branch(branch_target(tgt)));
            }
        }
        "CBRANCH" => {
            if ins.len() >= 2 {
                stmts.push(PcodeStmt::CBranch {
                    cond: ins[1].expr.clone(),
                    target: branch_target(&ins[0]),
                });
            }
        }
        "BRANCHIND" => {
            if let Some(tgt) = ins.into_iter().next() {
                stmts.push(PcodeStmt::BranchInd(tgt.expr));
            }
        }
        "CALL" => {
            if let Some(tgt) = ins.first() {
                stmts.push(PcodeStmt::Call(branch_target(tgt)));
            }
        }
        "CALLIND" => {
            if let Some(tgt) = ins.into_iter().next() {
                stmts.push(PcodeStmt::CallInd(tgt.expr));
            }
        }
        "RETURN" => {
            stmts.push(PcodeStmt::Return(ins.into_iter().next().map(|v| v.expr)));
        }
        "DELAY_SLOT" => {
            let slots = ins
                .first()
                .and_then(|v| match v.expr {
                    PcodeExpr::Const(c, _) => Some(c as u8),
                    _ => None,
                })
                .unwrap_or(1);
            stmts.push(PcodeStmt::DelaySlot(slots));
        }
        "CALLOTHER" => {
            if !ins.is_empty() {
                let uop_name = match &ins[0].expr {
                    PcodeExpr::Const(idx, _) => ctx
                        .userops_by_idx
                        .get(&(*idx as usize))
                        .cloned()
                        .unwrap_or_else(|| format!("userop_{idx}")),
                    PcodeExpr::Sym(s) => s.clone(),
                    _ => "userop".into(),
                };
                let args = ins.into_iter().skip(1).map(|v| v.expr).collect();
                stmts.push(PcodeStmt::UserOp {
                    name: uop_name,
                    dst: out.and_then(|o| o.lhs),
                    args,
                });
            }
        }
        "SUBPIECE" => {
            if ins.len() >= 2 {
                let byte_offset = match ins[1].expr {
                    PcodeExpr::Const(off, _) => off as u16,
                    _ => 0,
                };
                let out_size = out.as_ref().map(|o| o.size);
                assign(
                    out,
                    PcodeExpr::Subpiece {
                        expr: Box::new(ins[0].expr.clone()),
                        byte_offset,
                        size: out_size,
                    },
                    stmts,
                );
            }
        }
        "PIECE" => {
            if ins.len() >= 2 {
                let lo_bits = u64::from(ins[1].size) * 8;
                let out_sz = out.as_ref().map(|o| o.size);
                let hi_z = PcodeExpr::CallIntrinsic {
                    name: "zext".into(),
                    args: vec![ins[0].expr.clone()],
                };
                let lo_z = PcodeExpr::CallIntrinsic {
                    name: "zext".into(),
                    args: vec![ins[1].expr.clone()],
                };
                let shifted = PcodeExpr::Binary(
                    BinOp::Shl,
                    Box::new(hi_z),
                    Box::new(PcodeExpr::Const(lo_bits, out_sz)),
                );
                assign(
                    out,
                    PcodeExpr::Binary(BinOp::Or, Box::new(shifted), Box::new(lo_z)),
                    stmts,
                );
            }
        }
        "INT_2COMP" | "INT_NEGATE" | "BOOL_NEGATE" | "FLOAT_NEG" => {
            if let Some(a) = ins.into_iter().next() {
                let uop = match code {
                    "INT_2COMP" | "FLOAT_NEG" => UnaryOp::Neg,
                    "INT_NEGATE" => UnaryOp::Not,
                    _ => UnaryOp::BoolNot,
                };
                assign(out, PcodeExpr::Unary(uop, Box::new(a.expr)), stmts);
            }
        }
        "INT_ZEXT" | "INT_SEXT" | "INT_CARRY" | "INT_SCARRY" | "INT_SBORROW" | "INT_2FLOAT"
        | "FLOAT_INT2FLOAT" | "FLOAT_FLOAT2FLOAT" | "FLOAT_TRUNC" | "FLOAT_ABS" | "FLOAT_SQRT"
        | "FLOAT_CEIL" | "FLOAT_FLOOR" | "FLOAT_ROUND" | "FLOAT_NAN" | "POPCOUNT" | "LZCOUNT" => {
            let name = match code {
                "INT_ZEXT" => "zext",
                "INT_SEXT" => "sext",
                "INT_CARRY" => "carry",
                "INT_SCARRY" => "scarry",
                "INT_SBORROW" => "sborrow",
                "INT_2FLOAT" | "FLOAT_INT2FLOAT" => "int2float",
                "FLOAT_FLOAT2FLOAT" => "float2float",
                "FLOAT_TRUNC" => "trunc",
                "FLOAT_ABS" => "abs",
                "FLOAT_SQRT" => "sqrt",
                "FLOAT_CEIL" => "ceil",
                "FLOAT_FLOOR" => "floor",
                "FLOAT_ROUND" => "round",
                "FLOAT_NAN" => "nan",
                "POPCOUNT" => "popcount",
                _ => "lzcount",
            };
            let args = ins.into_iter().map(|v| v.expr).collect();
            assign(
                out,
                PcodeExpr::CallIntrinsic {
                    name: name.into(),
                    args,
                },
                stmts,
            );
        }
        _ => {
            if ins.len() >= 2
                && let Some(bop) = map_binary_pcode_op(code)
            {
                let lhs = Box::new(ins[0].expr.clone());
                let rhs = Box::new(ins[1].expr.clone());
                assign(out, PcodeExpr::Binary(bop, lhs, rhs), stmts);
            }
        }
    }
}

fn map_binary_pcode_op(code: &str) -> Option<BinOp> {
    Some(match code {
        "INT_ADD" => BinOp::Add,
        "INT_SUB" => BinOp::Sub,
        "INT_MULT" => BinOp::Mul,
        "INT_DIV" => BinOp::UDiv,
        "INT_SDIV" => BinOp::SDiv,
        "INT_REM" => BinOp::URem,
        "INT_SREM" => BinOp::SRem,
        "INT_AND" => BinOp::And,
        "INT_OR" => BinOp::Or,
        "INT_XOR" => BinOp::Xor,
        "INT_LEFT" => BinOp::Shl,
        "INT_RIGHT" => BinOp::LShr,
        "INT_SRIGHT" => BinOp::AShr,
        "INT_EQUAL" => BinOp::Eq,
        "INT_NOTEQUAL" => BinOp::Ne,
        "INT_LESS" => BinOp::ULt,
        "INT_LESSEQUAL" => BinOp::ULe,
        "INT_SLESS" => BinOp::SLt,
        "INT_SLESSEQUAL" => BinOp::SLe,
        "BOOL_AND" => BinOp::BoolAnd,
        "BOOL_OR" => BinOp::BoolOr,
        "BOOL_XOR" => BinOp::BoolXor,
        "FLOAT_ADD" => BinOp::FAdd,
        "FLOAT_SUB" => BinOp::FSub,
        "FLOAT_MULT" => BinOp::FMul,
        "FLOAT_DIV" => BinOp::FDiv,
        "FLOAT_EQUAL" => BinOp::FEq,
        "FLOAT_NOTEQUAL" => BinOp::FNe,
        "FLOAT_LESS" => BinOp::FLt,
        "FLOAT_LESSEQUAL" => BinOp::FLe,
        _ => return None,
    })
}

fn map_numeric_pcode_op(code: &str) -> &str {
    match code {
        "0" => "UNIMPLEMENTED",
        "1" => "COPY",
        "2" => "LOAD",
        "3" => "STORE",
        "4" => "BRANCH",
        "5" => "CBRANCH",
        "6" => "BRANCHIND",
        "7" => "CALL",
        "8" => "CALLIND",
        "9" => "CALLOTHER",
        "10" => "RETURN",
        "11" => "INT_EQUAL",
        "12" => "INT_NOTEQUAL",
        "13" => "INT_SLESS",
        "14" => "INT_SLESSEQUAL",
        "15" => "INT_LESS",
        "16" => "INT_LESSEQUAL",
        "17" => "INT_ZEXT",
        "18" => "INT_SEXT",
        "19" => "INT_ADD",
        "20" => "INT_SUB",
        "21" => "INT_CARRY",
        "22" => "INT_SCARRY",
        "23" => "INT_SBORROW",
        "24" => "INT_2COMP",
        "25" => "INT_NEGATE",
        "26" => "INT_XOR",
        "27" => "INT_AND",
        "28" => "INT_OR",
        "29" => "INT_LEFT",
        "30" => "INT_RIGHT",
        "31" => "INT_SRIGHT",
        "32" => "INT_MULT",
        "33" => "INT_DIV",
        "34" => "INT_SDIV",
        "35" => "INT_REM",
        "36" => "INT_SREM",
        "37" => "BOOL_NEGATE",
        "38" => "BOOL_XOR",
        "39" => "BOOL_AND",
        "40" => "BOOL_OR",
        "41" => "FLOAT_EQUAL",
        "42" => "FLOAT_NOTEQUAL",
        "43" => "FLOAT_LESS",
        "44" => "FLOAT_LESSEQUAL",
        "46" => "FLOAT_NAN",
        "47" => "FLOAT_ADD",
        "48" => "FLOAT_DIV",
        "49" => "FLOAT_MULT",
        "50" => "FLOAT_SUB",
        "51" => "FLOAT_NEG",
        "52" => "FLOAT_ABS",
        "53" => "FLOAT_SQRT",
        "54" => "FLOAT_INT2FLOAT",
        "55" => "FLOAT_FLOAT2FLOAT",
        "56" => "FLOAT_TRUNC",
        "57" => "FLOAT_CEIL",
        "58" => "FLOAT_FLOOR",
        "59" => "FLOAT_ROUND",
        "60" => "BUILD",
        "61" => "DELAY_SLOT",
        "62" => "PIECE",
        "63" => "SUBPIECE",
        "65" => "LABEL",
        "66" => "CROSSBUILD",
        "72" => "POPCOUNT",
        "73" => "LZCOUNT",
        other => other,
    }
}

fn parse_signed_hex_or_dec(text: &str) -> i64 {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix('-') {
        -(parse_hex_or_dec(rest) as i64)
    } else {
        parse_hex_or_dec(trimmed) as i64
    }
}

fn parse_hex_or_dec(text: &str) -> u64 {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else if let Some(neg) = trimmed.strip_prefix('-') {
        neg.parse::<u64>().unwrap_or(0).wrapping_neg()
    } else {
        trimmed.parse::<u64>().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SleighEngine;

    #[test]
    fn parses_sla_xml_semantics_context_ops_and_lifts_machine_bytes() {
        let xml = r#"
<sleigh bigendian="false" align="2">
  <spaces defaultspace="ram">
    <space_const name="const" size="4" wordsize="1" index="0"/>
    <space name="ram" size="4" wordsize="1" index="1"/>
    <space name="register" size="4" wordsize="1" index="2"/>
    <space_unique name="unique" size="4" wordsize="1" index="3"/>
  </spaces>
  <symbol_table>
    <varnode_sym id="0x1" name="r0" space="register" offset="0x0" size="4"/>
    <varnode_sym id="0x2" name="r1" space="register" offset="0x4" size="4"/>
    <varnode_sym id="0x3" name="r2" space="register" offset="0x8" size="4"/>
    <varnode_sym id="0x4" name="r3" space="register" offset="0xc" size="4"/>
    <varnode_list id="0x10" name="reglist">
      <var id="0x1"/><var id="0x2"/><var id="0x3"/><var id="0x4"/>
    </varnode_list>
    <token_field id="0x20" name="op" bitstart="12" bitend="15" bigendian="false" signbit="false" hex="true"/>
    <token_field id="0x21" name="rd" bitstart="8" bitend="11" bigendian="false" signbit="false" hex="false"/>
    <token_field id="0x22" name="imm8" bitstart="0" bitend="7" bigendian="false" signbit="false" hex="true"/>
    <context_field id="0x23" name="mode" bitstart="0" bitend="0" signbit="false" hex="false" flow="true"/>
    <subtable_sym id="0x30" name="regop"/>
    <subtable_sym id="0x31" name="instruction"/>
    <operand_sym id="0x40" name="rd" subsym="0x30"/>
    <operand_sym id="0x41" name="imm8" subsym="0x22"/>

    <subtable_sym id="0x30" name="regop">
      <constructor>
        <print piece="r0"/>
        <pat_block>
          <mask_value sym="0x21" val="0"/>
        </pat_block>
        <construct_tpl>
          <handle_tpl>
            <const_tpl type="spaceid" name="register"/>
            <const_tpl type="real" val="0x0"/>
            <const_tpl type="real" val="4"/>
          </handle_tpl>
        </construct_tpl>
      </constructor>
      <constructor>
        <print piece="r1"/>
        <pat_block>
          <mask_value sym="0x21" val="1"/>
        </pat_block>
        <construct_tpl>
          <handle_tpl>
            <const_tpl type="spaceid" name="register"/>
            <const_tpl type="real" val="0x4"/>
            <const_tpl type="real" val="4"/>
          </handle_tpl>
        </construct_tpl>
      </constructor>
    </subtable_sym>

    <subtable_sym id="0x31" name="instruction">
      <constructor>
        <oper id="0x40"/>
        <oper id="0x41"/>
        <print piece="add"/>
        <pat_block>
          <and_pat>
            <mask_value sym="0x20" val="0x1"/>
            <sub_pat sym="0x40"/>
          </and_pat>
        </pat_block>
        <context_op field="mode">
          <constant_value val="1"/>
        </context_op>
        <construct_tpl>
          <build index="0"/>
          <op_tpl code="INT_ADD">
            <varnode_tpl>
              <const_tpl type="spaceid" name="unique"/>
              <const_tpl type="real" val="0x100"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x4"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="const"/>
              <const_tpl type="real" val="0x7"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
          <op_tpl code="COPY">
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x4"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="unique"/>
              <const_tpl type="real" val="0x100"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
        </construct_tpl>
      </constructor>
    </subtable_sym>
  </symbol_table>
</sleigh>
"#;
        let engine = SleighEngine::from_sla_xml(xml).expect("parse SLEIGH .sla XML");
        // Little-endian 16-bit word: op=0x1, rd=1, imm8=0x07 -> 0x1107 -> [0x07, 0x11]
        let lifted = engine
            .lift_result(&[0x07, 0x11], 0x1000, None, 0)
            .unwrap_or_else(|e| panic!("lift encoded .sla XML insn failed: {e}"));
        assert_eq!(lifted.decoded.context_out, 1);
        assert!(
            lifted
                .ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::Add { .. })),
            "expected Add pcode op from <op_tpl code='INT_ADD'>, got {:?}",
            lifted.ops
        );
        assert!(
            lifted
                .ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::Copy { output, .. } if output.space == SleighSpace::Register && output.offset == 4)),
            "expected COPY into r1 (offset 4), got {:?}",
            lifted.ops
        );
    }
}
