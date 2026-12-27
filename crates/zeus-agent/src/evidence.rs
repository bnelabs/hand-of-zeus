use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write};
use zeus_analysis::{
    analysis::{Analysis, Function, Graph, Reference},
    document::Document,
};
use zeus_arch::decode::Instruction;
use zeus_core::{
    arch::RawOptions,
    db::{IndexKind, ProjectIndex},
    project::Annotation,
};
use zeus_decompiler::{LineKind, Pseudocode};
use zeus_firmware::{Kind, Mapping, Region};

pub const MAX_PAGE: usize = 64;
pub const MAX_BYTES: usize = 512;
pub type ToolResult = Result<Value, String>;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

impl Page {
    pub fn limit(&self) -> usize {
        self.limit.unwrap_or(24)
    }

    fn budget_too_small_response(&self, budget: usize, required_bytes: usize) -> Value {
        json!({
            "status": "budget_too_small",
            "budget_too_small": true,
            "offset": self.offset,
            "retry_offset": self.offset,
            "next_offset": Value::Null,
            "max_bytes": budget,
            "required_bytes": required_bytes,
            "items": []
        })
    }

    pub fn read<T>(
        &self,
        values: impl IntoIterator<Item = T>,
        mut item: impl FnMut(T) -> Value,
    ) -> ToolResult {
        let limit = self.limit.unwrap_or(24);
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(format!("A page must contain 1 to {MAX_PAGE} items."));
        }
        if let Some(budget) = self.max_bytes
            && budget < 256
        {
            return Ok(self.budget_too_small_response(budget, 256));
        }
        let item_budget = self.max_bytes.map(|b| b.saturating_sub(192));
        let mut iter = values.into_iter().skip(self.offset);
        let mut items = Vec::new();
        let mut more = false;
        let mut truncated_by_budget = false;
        let mut bytes_used = 0usize;

        for raw in iter.by_ref() {
            if items.len() >= limit {
                more = true;
                break;
            }
            let val = item(raw);
            if let Some(budget_cap) = item_budget {
                let sz = serde_json::to_vec(&val).map_or(0, |v| v.len())
                    + usize::from(!items.is_empty());
                if items.is_empty() && sz > budget_cap {
                    return Ok(self.budget_too_small_response(
                        self.max_bytes.unwrap_or(0),
                        sz.saturating_add(192),
                    ));
                }
                if !items.is_empty() && bytes_used.saturating_add(sz) > budget_cap {
                    more = true;
                    truncated_by_budget = true;
                    break;
                }
                bytes_used = bytes_used.saturating_add(sz);
            }
            items.push(val);
        }

        let mut out = json!({
            "offset": self.offset,
            "next_offset": more.then(|| self.offset + items.len()),
            "items": items
        });
        if self.max_bytes.is_some() {
            out["bytes_used"] = json!(bytes_used);
            out["truncated_by_budget"] = json!(truncated_by_budget);
        }
        Ok(out)
    }

    pub fn read_index(
        &self,
        store: &ProjectIndex,
        kind: IndexKind,
        range: std::ops::RangeInclusive<u64>,
        mut row: impl FnMut(u64, &[u8]) -> Result<Option<Value>, String>,
    ) -> ToolResult {
        let limit = self.limit.unwrap_or(24);
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(format!("A page must contain 1 to {MAX_PAGE} items."));
        }
        if let Some(budget) = self.max_bytes
            && budget < 256
        {
            return Ok(self.budget_too_small_response(budget, 256));
        }
        let item_budget = self.max_bytes.map(|b| b.saturating_sub(192));
        let mut skip = self.offset;
        let mut more = false;
        let mut truncated_by_budget = false;
        let mut budget_too_small_req: Option<usize> = None;
        let mut bytes_used = 0usize;
        let mut items = Vec::new();
        store.scan(kind, range, |address, data| {
            let Some(val) = row(address, data)? else {
                return Ok(true);
            };
            if skip > 0 {
                skip -= 1;
            } else if items.len() == limit {
                more = true;
                return Ok(false);
            } else if let Some(budget_cap) = item_budget {
                let sz = serde_json::to_vec(&val).map_or(0, |v| v.len())
                    + usize::from(!items.is_empty());
                if items.is_empty() && sz > budget_cap {
                    budget_too_small_req = Some(sz.saturating_add(192));
                    return Ok(false);
                }
                if !items.is_empty() && bytes_used.saturating_add(sz) > budget_cap {
                    more = true;
                    truncated_by_budget = true;
                    return Ok(false);
                }
                bytes_used = bytes_used.saturating_add(sz);
                items.push(val);
            } else {
                items.push(val);
            }
            Ok(true)
        })?;
        if let Some(req) = budget_too_small_req {
            return Ok(self.budget_too_small_response(self.max_bytes.unwrap_or(0), req));
        }
        let mut out = json!({
            "offset": self.offset,
            "next_offset": more.then(|| self.offset.saturating_add(items.len())),
            "items": items,
            "scope": "project_index"
        });
        if self.max_bytes.is_some() {
            out["bytes_used"] = json!(bytes_used);
            out["truncated_by_budget"] = json!(truncated_by_budget);
        }
        Ok(out)
    }
}

pub fn hex(value: u64) -> String {
    format!("0x{value:X}")
}

pub fn address(text: &str) -> Result<u64, String> {
    let text = text.trim();
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or_else(|| "Supply a hexadecimal address beginning with 0x.".into())
}

fn excerpt(text: &str, max_bytes: usize) -> &str {
    &text[..text.floor_char_boundary(max_bytes.min(text.len()))]
}

pub fn mapping(document: &Document) -> Value {
    let selection = document.selection();
    let raw = |options: RawOptions| {
        json!({
            "architecture": options.architecture,
            "base": hex(options.base)
        })
    };
    let mut value = match selection.firmware {
        Some(Mapping::Image) => json!({"mode": "image"}),
        Some(Mapping::Native { offset, length }) => {
            json!({"mode": "embedded", "file_offset": offset, "length": length})
        }
        Some(Mapping::Raw {
            offset,
            length,
            options,
            code_start,
            entry,
        }) => {
            json!({
                "mode": "raw", "file_offset": offset, "length": length,
                "architecture": options.architecture, "base": hex(options.base),
                "code_start": code_start, "entry": entry
            })
        }
        None => match selection.raw {
            Some(options) => {
                let mut value = raw(options);
                value["mode"] = json!("whole_file_raw");
                value
            }
            None if document.image_only() => json!({"mode": "contents"}),
            None => json!({"mode": "native"}),
        },
    };
    value["slice"] = json!(selection.slice);
    value
}

pub fn coverage(analysis: &Analysis) -> Value {
    let undecoded = if analysis.has_compact_instructions() {
        analysis
            .compact_instructions
            .iter()
            .filter(|row| row.is_invalid())
            .count()
    } else {
        analysis
            .instructions
            .iter()
            .filter(|row| row.mnemonic == ".byte")
            .count()
    };
    json!({
        "code_mode": if analysis.is_on_demand() { "on_demand" } else { "eager" },
        "instructions": analysis.instruction_count(),
        "undecoded_rows": undecoded,
        "functions": analysis.functions.len(),
        "strings": analysis.strings.len(),
        "sections": analysis.layout.sections.len(),
        "symbols": analysis.layout.symbols.len(),
        "project_index": analysis.project_index().map(|index| &index.metadata.counts),
        "warnings": analysis.warnings
    })
}

pub fn overview(document: &Document, focus: u64) -> Value {
    let analysis = &document.analysis;
    let layout = &analysis.layout;
    let slices: Vec<_> = layout
        .slices
        .iter()
        .enumerate()
        .map(|(index, slice)| {
            json!({
                "index": index,
                "architecture": slice.architecture,
                "subtype": slice.subtype,
                "file_offset": slice.range.start,
                "length": slice.range.len()
            })
        })
        .collect();
    json!({
        "format": layout.format,
        "architecture": layout.architecture,
        "subtype": layout.subtype,
        "endian": format!("{:?}", layout.endian).to_lowercase(),
        "bits": layout.bits,
        "file_bytes": analysis.bytes.len(),
        "mapped_file_offset": layout.slice.start,
        "mapped_file_length": layout.slice.len(),
        "entry": layout.entry.map(|address| location(analysis, address)),
        "focus": location(analysis, focus),
        "slices": slices,
        "coverage": coverage(analysis),
        "contents": document.artifact.as_ref().map(|report| json!({
            "format": report.format,
            "indexed_entries": report.entries.len(),
            "truncated": report.truncated,
            "warnings": report.warnings
        })),
        "firmware": document.firmware.as_ref().map(|firmware| json!({
            "regions": firmware.report.regions.len(),
            "scanned_bytes": firmware.report.scanned_bytes,
            "bytes_in_sized_regions": firmware.report.sized_bytes,
            "entropy_window_bytes": firmware.report.entropy_window,
            "scan_limited": firmware.report.limited
        })),
        "wasm_module": layout.wasm.as_deref().map(|wasm| json!({
            "types": wasm.types.len(),
            "imports": wasm.imports.iter().map(|imp| json!({
                "module": imp.module,
                "name": imp.name,
                "kind": format!("{:?}", imp.kind).to_lowercase(),
                "type_idx": imp.type_idx,
                "va": imp.va.map(|va| format!("0x{va:X}")),
            })).collect::<Vec<_>>(),
            "exports": wasm.exports.iter().map(|exp| json!({
                "name": exp.name,
                "kind": exp.kind,
                "index": exp.index,
            })).collect::<Vec<_>>(),
            "tables": wasm.tables.iter().enumerate().map(|(i, tbl)| json!({
                "index": i,
                "min": tbl.min,
                "max": tbl.max,
                "populated_slots": tbl.entries.iter().filter(|e| e.is_some()).count(),
            })).collect::<Vec<_>>(),
            "memories": wasm.memories.iter().map(|mem| json!({
                "min_pages": mem.min_pages,
                "max_pages": mem.max_pages,
            })).collect::<Vec<_>>(),
            "globals": wasm.globals.len(),
            "functions": wasm.functions.len(),
            "start_func": wasm.start_func,
        })),
        "next": if document.artifact.is_some() {
            "Use zeus_artifact to page through the indexed contents."
        } else if document.image_only() {
            "List regions, then remap a suggested region or an explicitly chosen code range."
        } else {
            "List functions or instructions. Compare pseudocode review lines with assembly and original bytes."
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactArgs {
    #[serde(default)]
    query: String,
    #[serde(default)]
    page: Page,
}

pub fn artifact(document: &Document, args: ArtifactArgs) -> ToolResult {
    let Some(report) = &document.artifact else {
        return Ok(json!({
            "available": false,
            "reason": "This file has no supported package or bytecode index."
        }));
    };
    let mut result = args
        .page
        .read(report.matching(&args.query), |entry| json!(entry))?;
    result["available"] = json!(true);
    result["format"] = json!(report.format);
    result["indexed_entries"] = json!(report.entries.len());
    result["truncated"] = json!(report.truncated);
    result["warnings"] = json!(report.warnings);
    Ok(result)
}

pub fn origin_for_function(function: &Function, has_user_note: bool) -> &'static str {
    if has_user_note {
        return "user_annotation";
    }
    let src = function.source.to_ascii_lowercase();
    if src.contains("dwarf") || src.contains("pdb") {
        "dwarf"
    } else if src.contains("warp") {
        "warp"
    } else if src.contains("flirt") {
        "flirt"
    } else if src.contains("symbol") || src.contains("export") || src.contains("import") {
        "symbol_table"
    } else {
        "inferred"
    }
}

pub fn attach_next_call(
    result: &mut Value,
    tool: &str,
    mut base_args: Value,
    page_key: Option<&str>,
    limit: usize,
) {
    let Some(next_offset) = result.get("next_offset").and_then(Value::as_u64) else {
        return;
    };
    let page_obj = json!({ "offset": next_offset, "limit": limit });
    if let Some(obj) = base_args.as_object_mut() {
        obj.insert(page_key.unwrap_or("page").to_string(), page_obj);
    }
    if let Some(map) = result.as_object_mut() {
        map.insert(
            "next_call".to_string(),
            json!({ "tool": tool, "arguments": base_args }),
        );
    }
}

pub fn location(analysis: &Analysis, address: u64) -> Value {
    json!({"address": hex(address), "file_offset": analysis.layout.file_offset(address)})
}

fn optional_location(analysis: &Analysis, address: Option<u64>) -> Value {
    address.map_or(Value::Null, |address| location(analysis, address))
}

pub fn function(analysis: &Analysis, function: &Function) -> Value {
    json!({
        "start": location(analysis, function.start), "end_exclusive": hex(function.end),
        "name": excerpt(&function.name, 256), "discovery": function.source,
        "entry_decoded": analysis.instruction_index(function.start).is_some_and(|index| {
            analysis.instruction_address_at(index) == Some(function.start)
        }),
        "decode_budget_reached": analysis.is_body_capped(function.start)
    })
}

pub fn annotation(analysis: &Analysis, address: u64, annotation: &Annotation) -> Value {
    json!({
        "location": location(analysis, address),
        "label": excerpt(&annotation.label, 256),
        "note": excerpt(&annotation.note, 4096),
        "text_truncated": annotation.label.len() > 256 || annotation.note.len() > 4096,
        "bookmarked": annotation.bookmarked
    })
}

pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn instruction(analysis: &Analysis, row: &Instruction) -> Value {
    json!({
        "location": location(analysis, row.address),
        "size": row.size,
        "bytes_hex": hex_bytes(analysis.bytes_at(row.address, usize::from(row.size))),
        "mnemonic": row.mnemonic,
        "operands": row.operands,
        "flow": format!("{:?}", row.flow).to_lowercase(),
        "target": optional_location(analysis, row.target),
        "data_target": optional_location(analysis, row.data_target)
    })
}

pub fn reference(analysis: &Analysis, reference: &Reference) -> Value {
    let label = reference.kind.label();
    let origin = if label.contains("import") || label.contains("symbol") {
        "symbol_table"
    } else {
        "inferred"
    };
    json!({
        "from": location(analysis, reference.from),
        "to": location(analysis, reference.to),
        "kind": label,
        "origin": origin
    })
}

fn region(index: usize, region: &Region) -> Value {
    let mut result = json!({
        "index": index,
        "file_offset": region.offset,
        "length": region.length,
        "kind": region.kind.label(),
        "evidence": region.kind.evidence(),
        "detail": excerpt(&region.detail, 512),
        "can_map_code": region.code_mapping().is_some()
    });
    if let Kind::CortexM(hint) = region.kind {
        result["suggested_thumb_layout"] = json!({
            "base": hex(hint.base), "code_start": hint.code_start,
            "entry": hint.reset, "matching_handlers": hint.handlers
        });
    }
    result
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Collection {
    Functions,
    Instructions,
    Sections,
    Symbols,
    Strings,
    Types,
    Regions,
    Entropy,
    Notes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    kind: Collection,
    query: Option<String>,
    #[serde(default)]
    page: Page,
}

pub fn list(document: &Document, notes: &BTreeMap<u64, Annotation>, args: ListArgs) -> ToolResult {
    let analysis = &document.analysis;
    let layout = &analysis.layout;
    let kind_str = match args.kind {
        Collection::Functions => "functions",
        Collection::Instructions => "instructions",
        Collection::Sections => "sections",
        Collection::Symbols => "symbols",
        Collection::Strings => "strings",
        Collection::Types => "types",
        Collection::Regions => "regions",
        Collection::Entropy => "entropy",
        Collection::Notes => "notes",
    };
    let query_opt = args.query.clone();
    let query = args.query.unwrap_or_default().to_lowercase();
    let matches = |text: &str| query.is_empty() || text.to_lowercase().contains(&query);
    let page = args.page;
    let limit = page.limit();
    let mut base_args = json!({ "kind": kind_str });
    if let Some(ref q) = query_opt {
        base_args["query"] = json!(q);
    }
    let finish = |mut res: Value| -> Value {
        attach_next_call(&mut res, "zeus_list", base_args.clone(), None, limit);
        res
    };
    if let Some(store) = analysis.project_index() {
        match args.kind {
            Collection::Instructions => {
                return page
                    .read_index(
                        store,
                        IndexKind::Instruction,
                        0..=u64::MAX,
                        |address, data| {
                            let row = zeus_analysis::index::read_instruction(address, data)?;
                            Ok((matches(&row.mnemonic) || matches(&row.operands)).then(|| {
                                let mut v = instruction(analysis, &row);
                                v["origin"] = json!("direct_bytes");
                                v
                            }))
                        },
                    )
                    .map(finish);
            }
            Collection::Strings => {
                return page
                    .read_index(store, IndexKind::String, 0..=u64::MAX, |address, data| {
                        let row = zeus_analysis::index::read_string(address, data)?;
                        Ok(matches(&row.text).then(|| {
                            let mut v = string(analysis, &row);
                            v["origin"] = json!("direct_bytes");
                            v
                        }))
                    })
                    .map(finish);
            }
            Collection::Types => {
                return page
                    .read_index(store, IndexKind::Type, 0..=u64::MAX, |_, data| {
                        let mut row: Value = zeus_analysis::index::decode_value(data)?;
                        let origin = if row["source"].as_str().is_some_and(|s| {
                            s.to_ascii_lowercase().contains("dwarf")
                                || s.to_ascii_lowercase().contains("pdb")
                        }) {
                            "dwarf"
                        } else {
                            "inferred"
                        };
                        row["origin"] = json!(origin);
                        Ok(matches(row["name"].as_str().unwrap_or_default()).then_some(row))
                    })
                    .map(finish);
            }
            _ => {}
        }
    }
    let result = match args.kind {
        Collection::Functions => page.read(
            analysis.functions.iter().filter(|row| {
                matches(&row.name) || notes.get(&row.start).is_some_and(|note| matches(&note.label))
            }),
            |row| {
                let mut value = function(analysis, row);
                value["draft_label"] = json!(notes.get(&row.start).map(|note| excerpt(&note.label, 256)));
                value["origin"] = json!(origin_for_function(row, notes.contains_key(&row.start)));
                value
            },
        )?,
        Collection::Instructions => {
            if analysis.has_compact_instructions() {
                let decoded_all = analysis.decode_index_range(0..analysis.instruction_count());
                page.read(
                    decoded_all
                        .iter()
                        .filter(|row| matches(&row.mnemonic) || matches(&row.operands)),
                    |row| {
                        let mut value = instruction(analysis, row);
                        value["origin"] = json!("direct_bytes");
                        value
                    },
                )?
            } else {
                page.read(
                    analysis
                        .instructions
                        .iter()
                        .filter(|row| matches(&row.mnemonic) || matches(&row.operands)),
                    |row| {
                        let mut value = instruction(analysis, row);
                        value["origin"] = json!("direct_bytes");
                        value
                    },
                )?
            }
        }
        Collection::Sections => page.read(
            layout.sections.iter().filter(|row| matches(&row.name) || matches(&row.group)),
            |row| json!({
                "name": excerpt(&row.name, 256), "group": excerpt(&row.group, 256),
                "address": hex(row.address), "virtual_size": row.size,
                "file_offset": (row.file_size > 0).then_some(layout.slice.start + row.offset),
                "file_size": row.file_size, "executable": row.executable, "writable": row.writable,
                "origin": "direct_bytes"
            }),
        )?,
        Collection::Symbols => page.read(
            layout.symbols.iter().filter(|row| matches(&row.name)),
            |row| json!({
                "name": excerpt(&row.name, 256), "location": optional_location(analysis, row.address),
                "size": row.size, "kind": format!("{:?}", row.kind).to_lowercase(),
                "origin": "symbol_table"
            }),
        )?,
        Collection::Strings => page.read(
            analysis.strings.iter().filter(|row| matches(&row.text)),
            |row| {
                let mut value = string(analysis, row);
                value["origin"] = json!("direct_bytes");
                value
            },
        )?,
        Collection::Types => return Err("Open an indexed .zeusdb project to list recovered types.".into()),
        Collection::Notes => page.read(
            notes.iter().filter(|(_, row)| matches(&row.label) || matches(&row.note)),
            |(&address, note)| {
                let mut value = annotation(analysis, address, note);
                value["origin"] = json!("user_annotation");
                value
            },
        )?,
        Collection::Regions | Collection::Entropy => {
            let report = &document.firmware.as_ref()
                .ok_or("Switch to the image mapping with zeus_remap to scan the file.")?.report;
            let mut result = if matches!(args.kind, Collection::Regions) {
                page.read(
                    report.regions.iter().enumerate().filter(|(_, row)| matches(row.kind.label()) || matches(&row.detail)),
                    |(index, row)| {
                        let mut value = region(index, row);
                        value["origin"] = json!("direct_bytes");
                        value
                    },
                )?
            } else {
                if !query.is_empty() {
                    return Err("Entropy is ordered by file offset. Use page to choose a range.".into());
                }
                page.read(report.entropy.iter().enumerate(), |(index, entropy)| {
                    let offset = index * report.entropy_window;
                    json!({
                        "file_offset": offset, "bits_per_byte": entropy,
                        "length": report.entropy_window.min(report.scanned_bytes - offset),
                        "origin": "direct_bytes"
                    })
                })?
            };
            result["scan_limited"] = json!(report.limited);
            result
        }
    };
    Ok(finish(result))
}

fn string(analysis: &Analysis, row: &zeus_analysis::TextString) -> Value {
    json!({
        "text": excerpt(&row.text, 512), "text_truncated": row.text.len() > 512,
        "location": location(analysis, row.address), "length": row.length, "encoding": row.encoding
    })
}

pub fn indexed_blocks(
    analysis: &Analysis,
    function: &Function,
    page: &Page,
    store: &ProjectIndex,
) -> ToolResult {
    page.read_index(store, IndexKind::Block, function.start..=function.start, |_, data| {
        let block = zeus_analysis::index::read_block(data)?;
        Ok(Some(json!({
            "start": location(analysis, block.start), "last": location(analysis, block.last),
            "instructions": block.instructions,
            "successors": block.successors.into_iter().map(|(to, kind)| json!({"to": location(analysis, to), "kind": kind})).collect::<Vec<_>>()
        })))
    })
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionView {
    #[default]
    Pseudocode,
    Review,
    Assembly,
    Blocks,
}

pub fn assembly(analysis: &Analysis, function: &Function, page: &Page) -> ToolResult {
    let range = analysis.instruction_range(function.start, function.end);
    let rows = analysis.decode_index_range(range);
    page.read(rows.as_ref(), |row| instruction(analysis, row))
}

pub fn blocks(analysis: &Analysis, graph: &Graph, page: &Page) -> ToolResult {
    page.read(graph.nodes.iter().enumerate(), |(index, block)| {
        let first = graph.edges.partition_point(|edge| edge.from < index);
        let successors: Vec<_> = graph.edges[first..]
            .iter()
            .take_while(|edge| edge.from == index)
            .map(|edge| {
                json!({
                    "to": location(analysis, graph.nodes[edge.to].address),
                    "kind": format!("{:?}", edge.kind).to_lowercase()
                })
            })
            .collect();
        let last_addr = analysis
            .instruction_address_at(block.instructions.end.saturating_sub(1))
            .unwrap_or(block.address);
        json!({
            "start": location(analysis, block.address),
            "last": location(analysis, last_addr),
            "instructions": block.instructions.len(),
            "successors": successors
        })
    })
}

pub fn pseudocode(
    analysis: &Analysis,
    code: &Pseudocode,
    name: &str,
    page: &Page,
    review_only: bool,
) -> ToolResult {
    let mut data = page.read(
        code.lines
            .iter()
            .filter(|line| !review_only || line.kind == LineKind::Review),
        |line| {
            let mut row = json!({
                "location": location(analysis, line.address),
                "indent": line.indent,
                "text": excerpt(&line.text, 768),
                "text_truncated": line.text.len() > 768,
                "needs_review": line.kind == LineKind::Review
            });
            if review_only
                && let Some(index) = analysis.instruction_index(line.address)
                && let Some(insn) = analysis.decode_instruction_at_index(index)
            {
                row["instruction"] = instruction(analysis, &insn);
            }
            row
        },
    )?;
    data["signature"] = json!(Pseudocode::signature(excerpt(name, 256)));
    data["instructions"] = json!(code.instructions);
    data["blocks"] = json!(code.blocks);
    data["review_lines"] = json!(code.review);
    Ok(data)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytesArgs {
    file_offset: Option<usize>,
    address: Option<String>,
    length: Option<usize>,
}

pub fn bytes(analysis: &Analysis, args: BytesArgs) -> ToolResult {
    let length = args.length.unwrap_or(64);
    if !(1..=MAX_BYTES).contains(&length) {
        return Err(format!("Read 1 to {MAX_BYTES} bytes at a time."));
    }
    let (offset, available, start_address) = match (args.file_offset, args.address) {
        (Some(offset), None) if offset < analysis.bytes.len() => {
            (offset, analysis.bytes.len() - offset, None)
        }
        (Some(_), None) => return Err("The offset is outside the file.".into()),
        (None, Some(value)) => {
            let address = address(&value)?;
            let section = analysis.layout.sections.iter()
                .find(|section| section.contains_file_address(address))
                .ok_or("This address has no bytes in the file. Check the mapping or use a file offset.")?;
            let delta = (address - section.address) as usize;
            (
                analysis.layout.slice.start + section.offset + delta,
                section.file_size - delta,
                Some(address),
            )
        }
        _ => return Err("Supply exactly one file_offset or address.".into()),
    };
    let count = length.min(available);
    let data = analysis
        .bytes
        .get(offset..offset + count)
        .ok_or("The mapping extends beyond the end of the file.")?;
    let more = count < available;
    Ok(json!({
        "file_offset": offset,
        "address": start_address.or_else(|| analysis.layout.address_at(offset)).map(hex),
        "length": count,
        "truncated_at_boundary": count < length,
        "bytes_hex": hex_bytes(data),
        "next_file_offset": (more && start_address.is_none()).then_some(offset + count),
        "next_address": start_address.filter(|_| more).map(|address| hex(address + count as u64))
    }))
}
