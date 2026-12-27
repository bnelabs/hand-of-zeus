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
const ROW_BATCH: usize = 4096;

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
        let mut writer = IndexWriter {
            db,
            layout: &analysis.layout,
            entries: Vec::new(),
            references: Vec::new(),
            counts: IndexCounts::default(),
        };
        stage("discover_index_functions");
        let (functions, indirect_references) = if analysis.is_on_demand() {
            discover_functions(analysis)
        } else {
            (analysis.functions.clone(), BTreeSet::new())
        };
        stage("index_instructions_and_references");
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
                        let mut references = collect_references(&rows, &analysis.layout, payload);
                        references.extend(discover_jump_tables(&rows, &analysis.layout, payload));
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
            for chunk in analysis.compact_instructions.chunks(4096) {
                let rows = analysis.decode_compact_slice(chunk);
                writer.code(&rows, &[])?;
            }
            writer.code(&[], analysis.outgoing(0, u64::MAX))?;
            for function in &functions {
                let raw_rows = analysis.decode_range(function.start, function.end);
                let trimmed = (raw_rows.len() > FUNCTION_BUDGET)
                    .then(|| {
                        crate::analysis::trim_to_reachable_span(
                            &raw_rows,
                            analysis.outgoing(function.start, function.end),
                            [],
                            FUNCTION_BUDGET,
                        )
                    })
                    .flatten();
                let rows = trimmed.map_or(raw_rows.as_ref(), |len| &raw_rows[..len]);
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
        if analysis.layout.format == "PE" && source_identity()? != fingerprint {
            return Err(
                "The companion PDB changed while indexing. Reopen it and rebuild the index.".into(),
            );
        }
        let counts = writer.counts;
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

struct IndexWriter<'a> {
    db: &'a ZeusDb,
    layout: &'a Layout,
    entries: Vec<IndexEntry>,
    references: Vec<IndexReference>,
    counts: IndexCounts,
}

impl IndexWriter<'_> {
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
        if self.entries.len() >= ROW_BATCH {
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
        let (instructions, strings, references) =
            self.db.append_index(&self.entries, &self.references)?;
        self.counts.instructions += instructions;
        self.counts.strings += strings;
        self.counts.references += references;
        self.entries.clear();
        self.references.clear();
        Ok(())
    }
}
