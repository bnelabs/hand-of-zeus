use crate::{
    Analysis, Document, EdgeKind, Function, Graph, Reference, ReferenceKind, TextString,
    analysis::{
        VIRTUAL_FUNCTION_SOURCE, collect_functions, collect_references, discover_jump_tables,
        visit_strings,
    },
    arm_vtables::find_vptr_stores,
    demand::{BodyCoverage, FUNCTION_BUDGET, decode_body},
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::{
    arch::{Architecture, Layout, SymbolKind},
    db::{IndexCounts, IndexEntry, IndexKind, IndexMetadata, IndexReference, ProjectIndex, ZeusDb},
    project::{Project, is_zeusdb},
    sha256_hex, sha256_reader,
};

const INDEX_VERSION: u32 = 2;
const BODY_BATCH: usize = 32;
const ROW_BATCH: usize = 65_536;

mod codec;
use codec::{
    pack_block, pack_function, pack_instruction, pack_string, pack_value, read_indexed_string,
};
pub(crate) use codec::{pack_body, read_body as read_cached_body, read_function};
pub use codec::{read_block, read_instruction, read_value as decode_value};

#[derive(Serialize, Deserialize)]
pub(crate) struct IndexedFunction {
    pub start: u64,
    pub end: u64,
    pub limit: u64,
    pub name: String,
    pub source: String,
    pub(crate) coverage: BodyCoverage,
}

impl IndexedFunction {
    pub(crate) fn into_function(self) -> Function {
        let source = match self.source.as_str() {
            "Symbol table" => "Symbol table",
            "Function starts table" => "Function starts table",
            "File entry point" => "File entry point",
            "Direct call target" => "Direct call target",
            "Section start" => "Section start",
            VIRTUAL_FUNCTION_SOURCE => VIRTUAL_FUNCTION_SOURCE,
            crate::cortex_m::VECTOR_SOURCE => crate::cortex_m::VECTOR_SOURCE,
            crate::cortex_m::INSTALL_SOURCE => crate::cortex_m::INSTALL_SOURCE,
            crate::cortex_m::CALLBACK_SOURCE => crate::cortex_m::CALLBACK_SOURCE,
            crate::thumb_tail::TAIL_FUNCTION_SOURCE => crate::thumb_tail::TAIL_FUNCTION_SOURCE,
            _ => "Project index",
        };
        Function {
            start: self.start,
            end: self.end,
            name: self.name,
            source,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct IndexedString {
    text: String,
    length: usize,
    wide: bool,
}

pub fn read_string(address: u64, encoded: &[u8]) -> Result<TextString, String> {
    let row = read_indexed_string(encoded)?;
    Ok(TextString {
        address,
        text: row.text,
        length: row.length,
        encoding: if row.wide { "UTF-16" } else { "ASCII" },
    })
}

#[derive(Serialize, Deserialize)]
pub struct IndexedBlock {
    pub start: u64,
    pub last: u64,
    pub instructions: usize,
    pub successors: Vec<(u64, EdgeKind)>,
}

pub fn decode<T: DeserializeOwned>(encoded: &[u8]) -> Result<T, String> {
    serde_json::from_slice(encoded)
        .map_err(|error| format!("Invalid project index record. {error}"))
}

pub(crate) fn identity(
    hash: &str,
    layout: &Layout,
    firmware: Option<zeus_core::mapping::Mapping>,
    path: Option<&Path>,
) -> Result<String, String> {
    let pdb = if layout.format == "PE" {
        path.map(|path| path.with_extension("pdb"))
            .filter(|path| path.is_file())
            .map(|path| {
                std::fs::File::open(path)
                    .and_then(sha256_reader)
                    .map_err(|error| format!("Could not fingerprint the companion PDB. {error}"))
            })
            .transpose()?
    } else {
        None
    };
    let identity = serde_json::to_vec(&(
        match (layout.format, layout.architecture) {
            ("ELF", Architecture::Thumb) => INDEX_VERSION + 4,
            (_, Architecture::Thumb) => INDEX_VERSION + 2,
            ("ELF", Architecture::Arm) => INDEX_VERSION + 1,
            _ => INDEX_VERSION,
        },
        hash,
        pdb,
        layout.format,
        layout.architecture,
        layout.endian,
        layout.bits,
        layout.slice_index,
        &layout.slice,
        layout.raw,
        firmware,
        layout.image_base,
        &layout.banks,
    ))
    .map_err(|error| format!("Could not fingerprint the analysis mapping. {error}"))?;
    Ok(sha256_hex(&identity))
}

pub(crate) fn read_body(
    store: &ProjectIndex,
    start: u64,
    instruction_limit: usize,
) -> Result<Option<(Vec<Instruction>, BodyCoverage)>, String> {
    let mut function = None;
    store.scan(IndexKind::Function, start..=start, |_, data| {
        function = Some(read_function(data)?);
        Ok(false)
    })?;
    let Some(function) = function else {
        return Ok(None);
    };
    let mut rows = Vec::new();
    if function.coverage.end > start {
        store.scan(
            IndexKind::Instruction,
            start..=function.coverage.end - 1,
            |address, data| {
                let row = read_instruction(address, data)?;
                if address.saturating_add(u64::from(row.size)) > function.coverage.end {
                    return Err("Invalid instruction window in the project index.".into());
                }
                if rows.len() >= instruction_limit.min(FUNCTION_BUDGET) {
                    return Err("The indexed function exceeds the instruction budget.".into());
                }
                rows.push(row);
                Ok(true)
            },
        )?;
    }
    Ok(Some((rows, function.coverage)))
}

pub fn reference((from, to, kind): IndexReference) -> Option<Reference> {
    let kind = match kind {
        0 => ReferenceKind::Call,
        1 => ReferenceKind::Branch,
        2 => ReferenceKind::Data,
        _ => return None,
    };
    Some(Reference { from, to, kind })
}

/// Index the original mapping. User patches and type edits are preserved as project state.
pub fn build_project_index(
    document: &Document,
    project: &Project,
    input_project: Option<&Path>,
    output: &Path,
    stage: &mut dyn FnMut(&'static str),
) -> Result<IndexCounts, String> {
    if !is_zeusdb(output) {
        return Err("Use a .zeusdb file for the index output.".into());
    }
    let mut project = project.clone();
    project.binary.clone_from(&document.path);
    let source_identity = || {
        identity(
            &document.analysis.hash,
            &document.analysis.layout,
            document.selection().firmware,
            document.path.as_deref(),
        )
    };
    let fingerprint = source_identity()?;
    ZeusDb::build_indexed(output, &project, |db| {
        if let Some(path) = input_project.filter(|path| is_zeusdb(path)) {
            db.copy_workspace_edits(&ZeusDb::open(path)?)?;
        }
        let analysis = &document.analysis;
        let payload = &analysis.bytes[analysis.layout.slice.clone()];
        stage("discover_index_functions");
        let (functions, indirect_references) = if analysis.is_on_demand() {
            discover_functions(analysis)
        } else {
            (analysis.functions.clone(), BTreeSet::new())
        };
        stage("index_instructions_and_references");
        let counts = db.with_index_bulk_writer(|bulk_tx| {
            let mut writer = IndexWriter {
                tx: bulk_tx,
                layout: &analysis.layout,
                entries: Vec::new(),
                references: Vec::new(),
                counts: IndexCounts::default(),
            };
            if analysis.is_on_demand() {
                for batch in functions.chunks(BODY_BATCH) {
                    let decoded: Vec<_> = batch
                        .par_iter()
                        .map(|function| {
                            let (rows, coverage) = decode_body(
                                &analysis.layout,
                                payload,
                                function,
                                &analysis.noreturn_functions,
                                FUNCTION_BUDGET,
                            );
                            let mut references =
                                collect_references(&rows, &analysis.layout, payload);
                            references.extend(discover_jump_tables(
                                &rows,
                                &analysis.layout,
                                payload,
                            ));
                            references.sort_unstable();
                            references.dedup();
                            (rows, coverage, references)
                        })
                        .collect();
                    for (function, (rows, coverage, references)) in batch.iter().zip(decoded) {
                        writer.function(function, coverage, &rows, &references)?;
                        writer.code(&rows, &references)?;
                    }
                }
                writer.code(&[], &indirect_references.into_iter().collect::<Vec<_>>())?;
            } else if analysis.has_compact_instructions() {
                let compact = &analysis.compact_instructions;
                let mut fn_ranges: Vec<(&Function, usize, usize)> =
                    Vec::with_capacity(functions.len());
                let mut covered_ranges: Vec<(usize, usize)> = Vec::with_capacity(functions.len());
                for function in &functions {
                    let lo = compact.partition_point(|c| c.address < function.start);
                    let hi = compact.partition_point(|c| c.address < function.end);
                    fn_ranges.push((function, lo, hi));
                    if lo < hi {
                        covered_ranges.push((lo, hi));
                    }
                }
                covered_ranges.sort_unstable();
                let mut gap_ranges: Vec<(usize, usize)> = Vec::new();
                let mut cursor = 0usize;
                for (lo, hi) in covered_ranges {
                    if cursor < lo {
                        gap_ranges.push((cursor, lo));
                    }
                    cursor = cursor.max(hi);
                }
                if cursor < compact.len() {
                    gap_ranges.push((cursor, compact.len()));
                }
                const COMPACT_FN_CHUNK: usize = 256;
                for batch in fn_ranges.chunks(COMPACT_FN_CHUNK) {
                    let fn_results = batch
                        .par_iter()
                        .map(
                            |&(function, lo, hi)| -> Result<(Vec<IndexEntry>, IndexCounts), String> {
                                let raw_rows = analysis.decode_compact_slice(&compact[lo..hi]);
                                let fn_refs = analysis.outgoing(function.start, function.end);
                                let trimmed = (raw_rows.len() > FUNCTION_BUDGET)
                                    .then(|| {
                                        crate::analysis::trim_to_reachable_span(
                                            &raw_rows,
                                            fn_refs,
                                            [],
                                            FUNCTION_BUDGET,
                                        )
                                    })
                                    .flatten();
                                let rows =
                                    trimmed.map_or(raw_rows.as_slice(), |len| &raw_rows[..len]);
                                let cap = rows.len().min(FUNCTION_BUDGET);
                                let end = rows[..cap]
                                    .last()
                                    .map_or(function.start, |row| {
                                        row.address + u64::from(row.size)
                                    });
                                let coverage = BodyCoverage {
                                    end,
                                    capped: rows.len() > cap,
                                    budget: cap,
                                };
                                let mut local_entries = Vec::with_capacity(raw_rows.len() + 8);
                                let mut local_counts = IndexCounts::default();
                                for row in &raw_rows {
                                    local_entries.push(IndexEntry {
                                        kind: IndexKind::Instruction,
                                        address: row.address,
                                        ordinal: 0,
                                        data: pack_instruction(row)?,
                                    });
                                }
                                if let Some(section) = analysis.layout.sections.iter().find(
                                    |section| {
                                        section.executable
                                            && analysis
                                                .layout
                                                .contains_file_address(section, function.start)
                                    },
                                ) {
                                    let unit =
                                        u64::from(analysis.layout.address_unit_bytes().max(1));
                                    let sec_file_end = section
                                        .address
                                        .saturating_add((section.backed_size() as u64) / unit);
                                    let limit = function.end.min(sec_file_end);
                                    if limit > function.start {
                                        let fn_end = if coverage.capped
                                            || coverage.end <= function.start
                                        {
                                            limit
                                        } else {
                                            limit.min(coverage.end)
                                        };
                                        let mut clamped_cov = coverage;
                                        clamped_cov.end = clamped_cov.end.min(fn_end);
                                        local_entries.push(IndexEntry {
                                            kind: IndexKind::Function,
                                            address: function.start,
                                            ordinal: 0,
                                            data: pack_function(&IndexedFunction {
                                                start: function.start,
                                                end: fn_end,
                                                limit,
                                                name: function.name.clone(),
                                                source: function.source.into(),
                                                coverage: clamped_cov,
                                            }),
                                        });
                                        local_counts.functions += 1;
                                        local_counts.capped_functions +=
                                            u64::from(clamped_cov.capped);
                                        local_counts.undecoded_functions +=
                                            u64::from(rows.is_empty());
                                        if let Ok(graph) =
                                            Graph::from_rows(rows, fn_refs, 0, usize::MAX)
                                        {
                                            for (position, node) in graph.nodes.iter().enumerate() {
                                                let first = graph
                                                    .edges
                                                    .partition_point(|edge| edge.from < position);
                                                let successors = graph.edges[first..]
                                                    .iter()
                                                    .take_while(|edge| edge.from == position)
                                                    .map(|edge| {
                                                        (graph.nodes[edge.to].address, edge.kind)
                                                    })
                                                    .collect();
                                                local_entries.push(IndexEntry {
                                                    kind: IndexKind::Block,
                                                    address: function.start,
                                                    ordinal: node.address,
                                                    data: pack_block(&IndexedBlock {
                                                        start: node.address,
                                                        last: rows[node.instructions.end - 1]
                                                            .address,
                                                        instructions: node.instructions.len(),
                                                        successors,
                                                    })?,
                                                });
                                                local_counts.blocks += 1;
                                            }
                                        }
                                    }
                                }
                                Ok((local_entries, local_counts))
                            },
                        )
                        .collect::<Result<Vec<_>, String>>()?;
                    for (local_entries, local_counts) in fn_results {
                        writer.entries.extend(local_entries);
                        writer.counts.functions += local_counts.functions;
                        writer.counts.capped_functions += local_counts.capped_functions;
                        writer.counts.undecoded_functions += local_counts.undecoded_functions;
                        writer.counts.blocks += local_counts.blocks;
                        if writer.entries.len() >= ROW_BATCH {
                            writer.flush()?;
                        }
                    }
                }
                for batch in gap_ranges.chunks(COMPACT_FN_CHUNK) {
                    let gap_results = batch
                        .par_iter()
                        .map(|&(lo, hi)| -> Result<Vec<IndexEntry>, String> {
                            let rows = analysis.decode_compact_slice(&compact[lo..hi]);
                            let mut local_entries = Vec::with_capacity(rows.len());
                            for row in &rows {
                                local_entries.push(IndexEntry {
                                    kind: IndexKind::Instruction,
                                    address: row.address,
                                    ordinal: 0,
                                    data: pack_instruction(row)?,
                                });
                            }
                            Ok(local_entries)
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    for local_entries in gap_results {
                        writer.entries.extend(local_entries);
                        if writer.entries.len() >= ROW_BATCH {
                            writer.flush()?;
                        }
                    }
                }
                for reference in analysis.outgoing(0, u64::MAX) {
                    writer
                        .references
                        .push((reference.from, reference.to, reference.kind as u8));
                    if writer.references.len() >= ROW_BATCH {
                        writer.flush()?;
                    }
                }
            } else {
                writer.code(&analysis.instructions, analysis.outgoing(0, u64::MAX))?;
                for function in &functions {
                    let raw_rows = &analysis.instructions
                        [analysis.instruction_range(function.start, function.end)];
                    let trimmed = (raw_rows.len() > FUNCTION_BUDGET)
                        .then(|| {
                            crate::analysis::trim_to_reachable_span(
                                raw_rows,
                                analysis.outgoing(function.start, function.end),
                                [],
                                FUNCTION_BUDGET,
                            )
                        })
                        .flatten();
                    let rows = trimmed.map_or(raw_rows, |len| &raw_rows[..len]);
                    let cap = rows.len().min(FUNCTION_BUDGET);
                    let end = rows[..cap]
                        .last()
                        .map_or(function.start, |row| row.address + u64::from(row.size));
                    let coverage = BodyCoverage {
                        end,
                        capped: rows.len() > cap,
                        budget: cap,
                    };
                    writer.function(
                        function,
                        coverage,
                        rows,
                        analysis.outgoing(function.start, function.end),
                    )?;
                }
            }
            stage("index_strings");
            visit_strings(&analysis.layout, payload, None, |value| {
                let wide = value.encoding == "UTF-16";
                writer.string(value.address, &value.text, value.length, wide)?;
                Ok::<_, String>(true)
            })?;
            stage("index_types");
            for class in &analysis.metadata.cpp_classes {
                writer.debug_type(class)?;
            }
            zeus_formats::debuginfo::visit_dwarf_types(&analysis.bytes, &analysis.layout, |ty| {
                writer.debug_type(&ty)
            })?;
            if analysis.layout.format == "PE"
                && let Some(path) = document.path.as_deref()
            {
                let path = path.with_extension("pdb");
                if path.is_file() {
                    zeus_formats::debuginfo::visit_pdb_types(&path, |ty| writer.debug_type(&ty))?;
                }
            }
            writer.flush()?;
            Ok(writer.counts)
        })?;
        if analysis.layout.format == "PE" && source_identity()? != fingerprint {
            return Err(
                "The companion PDB changed while indexing. Reopen it and rebuild the index.".into(),
            );
        }
        let metadata = IndexMetadata {
            identity: fingerprint,
            counts: counts.clone(),
        };
        Ok((metadata, counts))
    })
}

fn discover_functions(analysis: &Analysis) -> (Vec<Function>, BTreeSet<Reference>) {
    let layout = &analysis.layout;
    let payload = &analysis.bytes[layout.slice.clone()];
    let vector_table = crate::cortex_m::table_references(layout, payload);
    let mut indirect_references: BTreeSet<_> = analysis
        .cpp_virtual_references
        .iter()
        .copied()
        .chain(vector_table.iter().copied())
        .collect();
    let mut functions: BTreeMap<_, _> = collect_functions(
        &[],
        layout,
        None,
        Some(&BTreeMap::new()),
        &analysis.cpp_virtual_references,
        (&vector_table, &[], &[]),
    )
    .into_iter()
    .map(|function| (function.start, function))
    .collect();
    let mut declared = layout.unwind_ends.clone();
    for symbol in &layout.symbols {
        if symbol.kind == SymbolKind::Function
            && symbol.size != 0
            && let Some(start) = symbol.address
        {
            declared.insert(start, start.saturating_add(symbol.size));
        }
    }
    let mut pending: VecDeque<_> = functions.keys().copied().collect();
    while !pending.is_empty() {
        let byte_limit = |start: u64| {
            functions
                .range(start.saturating_add(1)..)
                .next()
                .map_or(u64::MAX, |(&next, _)| next)
        };
        let batch: Vec<_> = pending
            .drain(..pending.len().min(BODY_BATCH))
            .map(|start| {
                let function = &functions[&start];
                Function {
                    end: function.end.min(byte_limit(start)),
                    ..function.clone()
                }
            })
            .collect();
        let discovered: Vec<_> = batch
            .par_iter()
            .map(|function| {
                let (rows, _) = decode_body(
                    layout,
                    payload,
                    function,
                    &analysis.noreturn_functions,
                    FUNCTION_BUDGET,
                );
                let calls = rows
                    .iter()
                    .filter(|row| row.flow == Flow::Call)
                    .filter_map(|row| row.target)
                    .collect::<Vec<_>>();
                let slots = find_vptr_stores(&rows, layout, payload);
                let installs = crate::analysis::installed_vectors(&rows, layout, payload);
                (calls, slots, installs)
            })
            .collect();
        let mut new_slots = Vec::new();
        let mut new_installs = Vec::new();
        let direct_calls = discovered
            .into_iter()
            .flat_map(|(calls, slots, installs)| {
                new_slots.extend(slots);
                new_installs.extend(installs);
                calls
            })
            .collect::<Vec<_>>();
        let candidates = direct_calls
            .into_iter()
            .map(|target| (target, "Direct call target"))
            .chain(
                new_slots
                    .iter()
                    .map(|slot| (slot.to, VIRTUAL_FUNCTION_SOURCE)),
            )
            .chain(
                new_installs
                    .iter()
                    .map(|reference| (reference.to, crate::cortex_m::INSTALL_SOURCE)),
            );
        for (target, source) in candidates {
            if functions.contains_key(&target)
                || declared
                    .range(..=target)
                    .next_back()
                    .is_some_and(|(_, &end)| target < end)
            {
                continue;
            }
            let Some(section) = layout
                .sections
                .iter()
                .find(|section| section.executable && section.contains_file_address(target))
            else {
                continue;
            };
            if section.name.contains("stubs") || section.name.starts_with(".plt") {
                continue;
            }
            let end = section.address.saturating_add(section.backed_size() as u64);
            functions.insert(
                target,
                Function {
                    start: target,
                    end,
                    name: format!("sub_{target:X}"),
                    source,
                },
            );
            pending.push_back(target);
        }
        indirect_references.extend(new_slots);
        indirect_references.extend(new_installs);
    }
    let mut functions = functions.into_values().peekable();
    let mut bounded = Vec::new();
    while let Some(mut function) = functions.next() {
        if let Some(next) = functions.peek() {
            function.end = function.end.min(next.start);
        }
        bounded.push(function);
    }
    (bounded, indirect_references)
}

struct IndexWriter<'a, 'txn> {
    tx: &'a mut zeus_core::db::IndexBulkTx<'txn>,
    layout: &'a Layout,
    entries: Vec<IndexEntry>,
    references: Vec<IndexReference>,
    counts: IndexCounts,
}

impl IndexWriter<'_, '_> {
    fn encoded_row(
        &mut self,
        kind: IndexKind,
        address: u64,
        ordinal: u64,
        data: Vec<u8>,
    ) -> Result<(), String> {
        self.entries.push(IndexEntry {
            kind,
            address,
            ordinal,
            data,
        });
        if self.entries.len() >= ROW_BATCH * 4 {
            self.flush()?;
        }
        Ok(())
    }

    fn code(&mut self, rows: &[Instruction], references: &[Reference]) -> Result<(), String> {
        for row in rows {
            self.encoded_row(
                IndexKind::Instruction,
                row.address,
                0,
                pack_instruction(row)?,
            )?;
        }
        for reference in references {
            self.references
                .push((reference.from, reference.to, reference.kind as u8));
            if self.references.len() >= ROW_BATCH {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn function(
        &mut self,
        function: &Function,
        coverage: BodyCoverage,
        rows: &[Instruction],
        references: &[Reference],
    ) -> Result<(), String> {
        let Some(section) = self.layout.sections.iter().find(|section| {
            section.executable && self.layout.contains_file_address(section, function.start)
        }) else {
            return Ok(());
        };
        let unit = u64::from(self.layout.address_unit_bytes().max(1));
        let sec_file_end = section
            .address
            .saturating_add((section.backed_size() as u64) / unit);
        let limit = function.end.min(sec_file_end);
        if limit <= function.start {
            return Ok(());
        }
        let end = if coverage.capped || coverage.end <= function.start {
            limit
        } else {
            limit.min(coverage.end)
        };
        let mut clamped_cov = coverage;
        clamped_cov.end = clamped_cov.end.min(end);
        let packed = pack_function(&IndexedFunction {
            start: function.start,
            end,
            limit,
            name: function.name.clone(),
            source: function.source.into(),
            coverage: clamped_cov,
        });
        self.encoded_row(IndexKind::Function, function.start, 0, packed)?;
        self.counts.functions += 1;
        self.counts.capped_functions += u64::from(clamped_cov.capped);
        self.counts.undecoded_functions += u64::from(rows.is_empty());
        if let Ok(graph) = Graph::from_rows(rows, references, 0, usize::MAX) {
            for (position, node) in graph.nodes.iter().enumerate() {
                let first = graph.edges.partition_point(|edge| edge.from < position);
                let successors = graph.edges[first..]
                    .iter()
                    .take_while(|edge| edge.from == position)
                    .map(|edge| (graph.nodes[edge.to].address, edge.kind))
                    .collect();
                self.encoded_row(
                    IndexKind::Block,
                    function.start,
                    node.address,
                    pack_block(&IndexedBlock {
                        start: node.address,
                        last: rows[node.instructions.end - 1].address,
                        instructions: node.instructions.len(),
                        successors,
                    })?,
                )?;
                self.counts.blocks += 1;
            }
        }
        Ok(())
    }

    fn string(
        &mut self,
        address: u64,
        text: &str,
        length: usize,
        wide: bool,
    ) -> Result<(), String> {
        self.encoded_row(
            IndexKind::String,
            address,
            u64::from(wide),
            pack_string(text, length, wide),
        )
    }

    fn debug_type(&mut self, ty: &impl Serialize) -> Result<(), String> {
        let val = serde_json::to_value(ty).map_err(|error| error.to_string())?;
        self.encoded_row(IndexKind::Type, self.counts.types, 0, pack_value(&val))?;
        self.counts.types += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.entries.is_empty() && self.references.is_empty() {
            return Ok(());
        }
        let (instructions, strings, references) = self
            .tx
            .append_sorted(&mut self.entries, &mut self.references)?;
        self.counts.instructions += instructions;
        self.counts.strings += strings;
        self.counts.references += references;
        self.entries.clear();
        self.references.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn compact_project_index_is_deterministic_across_repeated_builds() {
        let mut src = String::new();
        for i in 0..32 {
            src.push_str(&format!(
                "__attribute__((noinline)) int fn_{i}(int x) {{ return (x * {}) + {i}; }}\n",
                i + 3
            ));
        }
        src.push_str("int main(int argc, char **argv) { (void)argv; int s = argc;\n");
        for i in 0..32 {
            src.push_str(&format!("  s ^= fn_{i}(s);\n"));
        }
        src.push_str("  return s;\n}\n");

        let dir = std::env::temp_dir().join(format!("zeus_idx_det_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let c_path = dir.join("sample.c");
        let bin_path = dir.join("sample");
        let db1 = dir.join("a.zeusdb");
        let db2 = dir.join("b.zeusdb");
        std::fs::write(&c_path, src).expect("write c");
        let status = std::process::Command::new("gcc")
            .args(["-O2", "-s"])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("gcc");
        assert!(status.success(), "gcc failed");
        let raw = std::fs::read(&bin_path).expect("read bin");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze");
        let doc = Document::from_analysis("sample".into(), Some(bin_path.clone()), analysis);
        let project = doc.project(doc.start_address(), BTreeMap::new());
        let mut noop = |_s: &'static str| {};
        let c1 = build_project_index(&doc, &project, None, &db1, &mut noop).expect("index 1");
        let c2 = build_project_index(&doc, &project, None, &db2, &mut noop).expect("index 2");
        assert_eq!(c1.functions, c2.functions);
        assert_eq!(c1.blocks, c2.blocks);
        assert_eq!(c1.instructions, c2.instructions);
        assert_eq!(c1.references, c2.references);
        assert_eq!(c1.strings, c2.strings);
        assert!(c1.functions >= 32, "expected indexed functions");

        let ident = identity(
            &doc.analysis.hash,
            &doc.analysis.layout,
            doc.selection().firmware,
            doc.path.as_deref(),
        )
        .expect("identity");
        let idx_a = ProjectIndex::open(&db1, &ident)
            .expect("open 1")
            .expect("index 1");
        let idx_b = ProjectIndex::open(&db2, &ident)
            .expect("open 2")
            .expect("index 2");
        let mut rows1 = Vec::new();
        let mut rows2 = Vec::new();
        idx_a
            .scan(IndexKind::Function, 0..=u64::MAX, |a, d| {
                rows1.push((a, d.to_vec()));
                Ok(true)
            })
            .expect("scan 1");
        idx_b
            .scan(IndexKind::Function, 0..=u64::MAX, |a, d| {
                rows2.push((a, d.to_vec()));
                Ok(true)
            })
            .expect("scan 2");
        assert_eq!(rows1, rows2, "function records must be byte-identical");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
