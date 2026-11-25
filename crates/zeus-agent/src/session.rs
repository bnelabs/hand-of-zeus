use super::{
    InputKind, Launch,
    evidence::{self, FunctionView, Page, ToolResult},
    suite_tools,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use zeus_analysis::{
    analysis::Graph,
    document::{Document, Selection, file_title},
};
use zeus_core::{
    arch::{Architecture, RawOptions},
    patch::PatchLayer,
    project::{self, Annotation},
};
use zeus_decompiler::{self as decompiler, Pseudocode};
use zeus_firmware::Mapping;
use zeus_types::TypeLibrary;

const HISTORY_LENGTH: usize = 24;

pub struct Session {
    launch: Launch,
    active: Option<Case>,
    next_call: u64,
    history: VecDeque<Run>,
}

#[derive(Serialize)]
struct Run {
    call: u64,
    tool: String,
    elapsed_ms: u64,
    mapping_revision: Option<u64>,
    stages: Vec<Stage>,
    error: Option<String>,
}

#[derive(Serialize)]
struct Stage {
    name: &'static str,
    elapsed_ms: u64,
}

struct Case {
    document: Arc<Document>,
    original_bytes: Arc<[u8]>,
    original: Selection,
    revision: u64,
    draft: Draft,
    drafts: Vec<(Selection, Draft)>,
    cached_code: Option<(u64, Result<Pseudocode, &'static str>)>,
    types: TypeLibrary,
    patches: PatchLayer,
}

struct Draft {
    focus: u64,
    notes: BTreeMap<u64, Annotation>,
}

impl Session {
    pub fn new(launch: Launch) -> Self {
        Self {
            launch,
            active: None,
            next_call: 1,
            history: VecDeque::new(),
        }
    }

    pub fn can_save(&self) -> bool {
        self.launch.output_dir.is_some()
    }

    pub(crate) fn open_document(
        &mut self,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Document>, String> {
        if self.active.is_none() {
            self.active = Some(Case::open(&self.launch, stage)?);
        }
        Ok(Arc::clone(
            &self.active.as_ref().expect("case opened").document,
        ))
    }

    pub fn call(
        &mut self,
        name: &str,
        arguments: Value,
        progress: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        if name == "zeus_status" {
            inputs::<Empty>(arguments)?;
            return Ok(json!({
                "artifact": self.active.as_ref().map(Case::identity),
                "input": self.launch.input.as_deref().map(file_title),
                "loaded": self.active.is_some(),
                "can_save_findings": self.can_save(),
                "recent_calls": self.history
            }));
        }
        let call = self.next_call;
        self.next_call += 1;
        let start = Instant::now();
        let mut stages = Vec::new();
        let mut current = None;
        let result = self.execute(name, arguments, call, &mut |stage| {
            finish_stage(&mut stages, current.take());
            progress(stage);
            current = Some((stage, Instant::now()));
        });
        finish_stage(&mut stages, current);
        if self.history.len() == HISTORY_LENGTH {
            self.history.pop_front();
        }
        self.history.push_back(Run {
            call,
            tool: name.into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            mapping_revision: self.active.as_ref().map(|case| case.revision),
            stages,
            error: result.as_ref().err().cloned(),
        });
        result.map(|mut result| {
            result["artifact"] = self.active.as_ref().map_or(Value::Null, Case::identity);
            result["call"] = json!(call);
            result
        })
    }

    fn execute(
        &mut self,
        name: &str,
        arguments: Value,
        call: u64,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        if name == "zeus_save_findings" && !self.can_save() {
            return Err("Choose a findings folder in AI access settings to save a project.".into());
        }
        match name {
            "zeus_debug_info" => {
                inputs::<Empty>(arguments)?;
                stage("query_debug_backend");
                return suite_tools::run_debug_info();
            }
            "zeus_debug_gdb" => {
                stage("inspect_gdb_stub");
                return suite_tools::run_debug_gdb(inputs(arguments)?);
            }
            _ => {}
        }
        if self.active.is_none() {
            self.active = Some(Case::open(&self.launch, stage)?);
        }
        let case = self.active.as_mut().expect("case was opened");
        match name {
            "zeus_overview" => {
                inputs::<Empty>(arguments)?;
                stage("summarize_coverage");
                Ok(evidence::overview(&case.document, case.draft.focus))
            }
            "zeus_list" => {
                stage("read_index");
                evidence::list(&case.document, &case.draft.notes, inputs(arguments)?)
            }
            "zeus_artifact" => {
                stage("read_file_contents");
                evidence::artifact(&case.document, inputs(arguments)?)
            }
            "zeus_function" => case.function(inputs(arguments)?, stage),
            "zeus_bytes" => {
                stage("read_original_bytes");
                evidence::bytes(&case.document.analysis, inputs(arguments)?)
            }
            "zeus_references" => {
                stage("read_static_references");
                case.references(inputs(arguments)?)
            }
            "zeus_call_path" => {
                stage("search_direct_calls");
                case.call_path(inputs(arguments)?)
            }
            "zeus_remap" => case.remap(inputs(arguments)?, stage),
            "zeus_note" => {
                stage("update_draft_note");
                case.note(inputs(arguments)?)
            }
            "zeus_save_findings" => {
                inputs::<Empty>(arguments)?;
                stage("save_findings_project");
                case.save(
                    self.launch
                        .output_dir
                        .as_deref()
                        .expect("configured output"),
                    call,
                )
            }
            "zeus_yara" => {
                stage("scan_yara_rules");
                suite_tools::run_yara(&case.document, inputs(arguments)?)
            }
            "zeus_signatures" => {
                stage("scan_signatures");
                let args: suite_tools::SignaturesArgs = inputs(arguments)?;
                suite_tools::run_signatures(
                    &mut case.document,
                    &mut case.revision,
                    &mut case.cached_code,
                    args,
                )
            }
            "zeus_types" => {
                stage("manage_type_library");
                suite_tools::run_types(&case.document, &mut case.types, inputs(arguments)?)
            }
            "zeus_decompile_ssa" => {
                stage("decompile_ssa");
                let args: suite_tools::DecompileSsaArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                suite_tools::run_decompile_ssa(&case.document, &case.types, addr)
            }
            "zeus_diff" => {
                stage("diff_binaries");
                suite_tools::run_diff(&case.document, inputs(arguments)?)
            }
            "zeus_firmware_extract" => {
                stage("extract_firmware_tree");
                suite_tools::run_firmware_extract(&case.document, inputs(arguments)?)
            }
            "zeus_emulate" => {
                stage("emulate_zir");
                let args: suite_tools::EmulateArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                suite_tools::run_emulate(&case.document, addr, args)
            }
            "zeus_taint" => {
                stage("analyze_taint");
                let args: suite_tools::TaintArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                suite_tools::run_taint(&case.document, addr, args)
            }
            "zeus_patch" => {
                stage("manage_patches");
                let args: suite_tools::PatchArgs = inputs(arguments)?;
                let addr = args
                    .location
                    .as_deref()
                    .map(|loc| case.resolve(loc))
                    .transpose()?;
                suite_tools::run_patch(&case.document, &mut case.patches, addr, args)
            }
            "zeus_script" => {
                stage("execute_script");
                let args: suite_tools::ScriptArgs = inputs(arguments)?;
                suite_tools::run_script(
                    &mut case.document,
                    &mut case.draft.notes,
                    &mut case.types,
                    &mut case.patches,
                    &case.original_bytes,
                    &mut case.revision,
                    &mut case.cached_code,
                    args,
                )
            }
            "zeus_metadata" => {
                stage("read_runtime_metadata");
                inputs::<Empty>(arguments)?;
                suite_tools::run_metadata(&case.document)
            }
            _ => Err("Unknown tool.".into()),
        }
    }
}

fn finish_stage(stages: &mut Vec<Stage>, current: Option<(&'static str, Instant)>) {
    if let Some((name, start)) = current {
        stages.push(Stage {
            name,
            elapsed_ms: start.elapsed().as_millis() as u64,
        });
    }
}

impl Case {
    fn open(launch: &Launch, stage: &mut dyn FnMut(&'static str)) -> Result<Self, String> {
        let selection = Selection {
            firmware: (launch.kind == InputKind::Firmware).then_some(Mapping::Image),
            ..Selection::default()
        };
        let (document, draft) = if let Some(path) = launch.project() {
            let (document, project) = Document::open_project(path, stage)?;
            let focus = if document.analysis.layout.section(project.address).is_some() {
                project.address
            } else {
                document.start_address()
            };
            (
                document,
                Draft {
                    focus,
                    notes: project.annotations,
                },
            )
        } else {
            let document = match &launch.input {
                Some(path) => Document::read(path, selection, true, stage)?,
                None => Document::builtin(selection, stage)?,
            };
            let draft = Draft {
                focus: document.start_address(),
                notes: BTreeMap::new(),
            };
            (document, draft)
        };
        let original = document.selection();
        let original_bytes = Arc::clone(&document.analysis.bytes);
        Ok(Self {
            document: Arc::new(document),
            original_bytes,
            original,
            revision: 1,
            draft,
            drafts: Vec::new(),
            cached_code: None,
            types: TypeLibrary::default(),
            patches: PatchLayer::new(),
        })
    }

    fn identity(&self) -> Value {
        json!({
            "name": self.document.title,
            "sha256": self.document.analysis.hash,
            "mapping_revision": self.revision,
            "mapping": evidence::mapping(&self.document)
        })
    }

    fn resolve(&self, location: &str) -> Result<u64, String> {
        let location = location.trim();
        if location.starts_with("0x") || location.starts_with("0X") {
            return evidence::address(location);
        }
        if location.is_empty() {
            return Err("Supply a name or a hexadecimal address.".into());
        }
        let analysis = &self.document.analysis;
        let notes = self
            .draft
            .notes
            .iter()
            .filter_map(|(&address, note)| (note.label == location).then_some(address));
        let symbols = analysis
            .layout
            .symbols
            .iter()
            .filter(|symbol| symbol.name == location)
            .filter_map(|symbol| symbol.address);
        let functions = analysis
            .functions
            .iter()
            .filter_map(|function| (function.name == location).then_some(function.start));
        let mut addresses = notes.chain(symbols).chain(functions);
        let address = addresses
            .next()
            .ok_or("Name not found in this mapping. Search the indexed lists for an address.")?;
        if addresses.any(|other| other != address) {
            return Err(
                "Several locations use that name. Choose an exact hexadecimal address.".into(),
            );
        }
        Ok(address)
    }

    fn function(&mut self, args: FunctionArgs, stage: &mut dyn FnMut(&'static str)) -> ToolResult {
        stage("select_function");
        let address = self.resolve(&args.location)?;
        let analysis = &self.document.analysis;
        let function = analysis.function(address)
            .ok_or("No recognized function at that address. Check sections and instructions in zeus_list, or compare a different mapping.")?;
        let unavailable = |reason| {
            Ok(json!({
                "available": false,
                "reason": reason,
                "next_view": "assembly"
            }))
        };
        let mut result = match args.view {
            FunctionView::Assembly => {
                stage("read_decoded_instructions");
                evidence::assembly(analysis, function, &args.page)
            }
            FunctionView::Blocks => {
                stage("build_control_flow");
                match Graph::for_pseudocode(analysis, function) {
                    Ok(graph) => evidence::blocks(analysis, &graph, &args.page),
                    Err(reason) => unavailable(reason),
                }
            }
            FunctionView::Pseudocode | FunctionView::Review => {
                if !self
                    .cached_code
                    .as_ref()
                    .is_some_and(|(address, _)| *address == function.start)
                {
                    stage("generate_pseudocode");
                    self.cached_code = Some((
                        function.start,
                        decompiler::decompile(analysis, function.start),
                    ));
                }
                stage("read_pseudocode");
                match &self.cached_code.as_ref().expect("pseudocode outcome").1 {
                    Ok(code) => evidence::pseudocode(
                        analysis,
                        code,
                        &function.name,
                        &args.page,
                        matches!(args.view, FunctionView::Review),
                    ),
                    Err(reason) => unavailable(*reason),
                }
            }
        }?;
        result["function"] = evidence::function(analysis, function);
        if result["available"].is_null() {
            result["available"] = json!(true);
        }
        Ok(result)
    }

    fn references(&self, args: ReferencesArgs) -> ToolResult {
        let address = self.resolve(&args.location)?;
        let analysis = &self.document.analysis;
        let refs = match args.direction {
            Direction::Incoming => analysis.incoming(address),
            Direction::Outgoing => analysis.outgoing(address, address.saturating_add(1)),
        };
        let mut result = args
            .page
            .read(refs, |reference| evidence::reference(analysis, reference))?;
        result["location"] = evidence::location(analysis, address);
        result["total"] = json!(refs.len());
        result["scope"] = json!("Recognized static references in this mapping");
        Ok(result)
    }

    fn call_path(&self, args: CallPathArgs) -> ToolResult {
        let analysis = &self.document.analysis;
        let from = analysis
            .function(self.resolve(&args.from)?)
            .ok_or("Start at a recognized function.")?;
        let to = analysis
            .function(self.resolve(&args.to)?)
            .ok_or("End at a recognized function.")?;
        let path = analysis.shortest_call_path(from, to);
        let mut result = args.page.read(path.iter().flatten(), |reference| {
            evidence::reference(analysis, reference)
        })?;
        result["from"] = evidence::function(analysis, from);
        result["to"] = evidence::function(analysis, to);
        result["found"] = json!(path.is_some());
        result["hops"] = json!(path.as_ref().map(Vec::len));
        result["scope"] = json!("Recognized direct calls in this mapping");
        Ok(result)
    }

    fn check_revision(&self, revision: u64) -> Result<(), String> {
        if revision == self.revision {
            Ok(())
        } else {
            Err("This mapping revision is stale. Read zeus_overview and retry with its current revision.".into())
        }
    }

    fn remap(&mut self, args: RemapArgs, stage: &mut dyn FnMut(&'static str)) -> ToolResult {
        self.check_revision(args.revision)?;
        stage("select_mapping");
        let current = self.document.selection();
        let selection = match args.mapping {
            Remap::Reset {} => self.original,
            Remap::Image {} => Selection {
                firmware: Some(Mapping::Image),
                slice: Some(0),
                raw: None,
            },
            Remap::Native { slice } => Selection {
                slice,
                ..Selection::default()
            },
            Remap::Slice { slice } => {
                if self.document.analysis.layout.slices.get(slice).is_none() {
                    return Err("That slice is unavailable. Check slices in zeus_overview.".into());
                }
                Selection {
                    slice: Some(slice),
                    ..current
                }
            }
            Remap::Region { region, slice } => {
                let firmware = self
                    .document
                    .firmware
                    .as_ref()
                    .ok_or("Switch to the image mapping to scan for regions.")?;
                let mapping = firmware
                    .report
                    .regions
                    .get(region)
                    .ok_or("That region is unavailable. Use its index from zeus_list.")?
                    .code_mapping()
                    .ok_or("This region has no detected code mapping.")?;
                if slice.is_some() && !matches!(mapping, Mapping::Native { .. }) {
                    return Err("Choose a slice only for an embedded executable.".into());
                }
                Selection {
                    slice,
                    raw: None,
                    firmware: Some(mapping),
                }
            }
            Remap::Raw {
                file_offset,
                length,
                architecture,
                base,
                code_start,
                entry,
            } => {
                if !Architecture::RAW.contains(&architecture) {
                    return Err("That processor has no supported decoder.".into());
                }
                Selection {
                    slice: Some(0),
                    raw: None,
                    firmware: Some(Mapping::Raw {
                        offset: file_offset,
                        length,
                        options: RawOptions {
                            architecture,
                            base: evidence::address(&base)?,
                        },
                        code_start,
                        entry: entry.unwrap_or(code_start),
                    }),
                }
            }
        };
        let previous = json!({
            "mapping_revision": self.revision,
            "mapping": evidence::mapping(&self.document),
            "coverage": evidence::coverage(&self.document.analysis)
        });
        if selection != current {
            let candidate = self.document.rebuild(selection, stage)?;
            let selection = candidate.selection();
            if selection != current {
                let draft = self
                    .drafts
                    .iter()
                    .position(|(item, _)| *item == selection)
                    .map(|index| self.drafts.swap_remove(index).1)
                    .unwrap_or_else(|| Draft {
                        focus: candidate.start_address(),
                        notes: BTreeMap::new(),
                    });
                let old = std::mem::replace(&mut self.draft, draft);
                if !old.notes.is_empty() || old.focus != self.document.start_address() {
                    self.drafts.push((current, old));
                }
                self.document = Arc::new(candidate);
                self.original_bytes = Arc::clone(&self.document.analysis.bytes);
                self.revision += 1;
                self.cached_code = None;
                self.patches = PatchLayer::new();
            }
        }
        stage("compare_mappings");
        Ok(json!({
            "changed": self.revision != args.revision,
            "previous": previous,
            "current": evidence::overview(&self.document, self.draft.focus)
        }))
    }

    fn note(&mut self, args: NoteArgs) -> ToolResult {
        self.check_revision(args.revision)?;
        let address = self.resolve(&args.location)?;
        let analysis = &self.document.analysis;
        if analysis.layout.section(address).is_none() {
            return Err("Choose a location in the current mapping.".into());
        }
        if args.label.is_none() && args.note.is_none() && args.bookmarked.is_none() {
            return Err("Supply a label, note, or bookmark value.".into());
        }
        if args.label.as_ref().is_some_and(|label| label.len() > 256)
            || args.note.as_ref().is_some_and(|note| note.len() > 4096)
        {
            return Err("Labels can use up to 256 bytes and notes up to 4,096 bytes.".into());
        }
        let note = self.draft.notes.entry(address).or_default();
        if let Some(label) = args.label {
            note.label = label;
        }
        if let Some(text) = args.note {
            note.note = text;
        }
        if let Some(bookmarked) = args.bookmarked {
            note.bookmarked = bookmarked;
        }
        self.draft.focus = address;
        let result = evidence::annotation(analysis, address, note);
        if note.is_empty() {
            self.draft.notes.remove(&address);
        }
        Ok(result)
    }

    fn save(&self, folder: &Path, call: u64) -> ToolResult {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let path = folder.join(format!(
            "zeus-findings-{stamp}-{}-{call}.zeus.json",
            std::process::id()
        ));
        let filename = path
            .to_str()
            .ok_or("The findings path cannot be shared as text.")?;
        let project = self
            .document
            .project(self.draft.focus, self.draft.notes.clone());
        project::save_new(&path, &project)?;
        Ok(json!({"project": filename, "notes": project.annotations.len()}))
    }
}

fn inputs<T: DeserializeOwned>(value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|error| {
        let message = error.to_string();
        let preview = &message[..message.floor_char_boundary(400.min(message.len()))];
        format!("Invalid tool inputs. {preview}")
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FunctionArgs {
    location: String,
    #[serde(default)]
    view: FunctionView,
    #[serde(default)]
    page: Page,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    #[default]
    Incoming,
    Outgoing,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferencesArgs {
    location: String,
    #[serde(default)]
    direction: Direction,
    #[serde(default)]
    page: Page,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallPathArgs {
    from: String,
    to: String,
    #[serde(default)]
    page: Page,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemapArgs {
    revision: u64,
    mapping: Remap,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Remap {
    Reset {},
    Image {},
    Native {
        slice: Option<usize>,
    },
    Slice {
        slice: usize,
    },
    Region {
        region: usize,
        slice: Option<usize>,
    },
    Raw {
        file_offset: usize,
        length: usize,
        architecture: Architecture,
        base: String,
        #[serde(default)]
        code_start: usize,
        entry: Option<usize>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteArgs {
    revision: u64,
    location: String,
    label: Option<String>,
    note: Option<String>,
    bookmarked: Option<bool>,
}
