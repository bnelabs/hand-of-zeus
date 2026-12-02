use super::{
    InputKind, Launch,
    evidence::{self, FunctionView, Page, ToolResult},
    suite_tools,
};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Read,
    path::Path,
    rc::Rc,
    sync::Arc,
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use zeus_analysis::{
    analysis::{Analysis, Graph},
    document::{Document, Selection, file_title},
    dsc_loader::DscSession,
    workspace::Workspace,
};
use zeus_core::{
    ByteSource,
    arch::{Architecture, Endian, RawOptions},
    db::ZeusDb,
    patch::PatchLayer,
    project::{self, Annotation},
    workspace::ImageOrigin,
};
use zeus_decompiler::{self as decompiler, Pseudocode, SsaDecompileResult};
use zeus_firmware::Mapping;
use zeus_types::TypeLibrary;

const HISTORY_LENGTH: usize = 24;
pub(crate) const MAX_DECOMPILE_BATCH: usize = 16;
const MAX_CACHED_DECOMPILATIONS: usize = 16;
const MAX_CACHED_EXPRESSIONS: usize = 4096;
const MAX_CACHED_SSA_JSON_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecompileBatchArgs {
    locations: Vec<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum SessionReply {
    Json(Value),
    DecompileBatch(DecompileBatch),
}

impl SessionReply {
    pub(crate) fn into_value(self) -> ToolResult {
        match self {
            Self::Json(value) => Ok(value),
            Self::DecompileBatch(batch) => {
                serde_json::to_value(batch).map_err(|error| error.to_string())
            }
        }
    }
}

#[derive(Serialize)]
pub(crate) struct DecompileBatch {
    artifact: Value,
    call: u64,
    items: Vec<DecompileBatchItem>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum DecompileBatchItem {
    Function(SerializedDecompilation),
    Error { error: String, location: String },
}

#[derive(Clone)]
struct SerializedDecompilation(Rc<RawValue>);

impl Serialize for SerializedDecompilation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

struct CachedDecompilation {
    address: u64,
    fold_arc: bool,
    result: SsaDecompileResult,
    summary: Option<SerializedDecompilation>,
}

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
    workspace: Workspace,
    dsc: Option<Arc<DscSession>>,
    original_bytes: ByteSource,
    original: Selection,
    revision: u64,
    draft: Draft,
    drafts: Vec<(Selection, Draft)>,
    cached_code: Option<(u64, Result<Pseudocode, &'static str>)>,
    cached_ssa: VecDeque<CachedDecompilation>,
    types: TypeLibrary,
    saved_types: Option<String>,
    patches: PatchLayer,
    dump_session: Option<zeus_dynamic::DumpDebugSession>,
    ttd_session: Option<zeus_dynamic::TimeTravelSession>,
    streaming_ttd: Option<zeus_dynamic::StreamingTtdSession>,
    project_path: Option<std::path::PathBuf>,
}

const CALIBRATION_PREFIX: &str = "[calibration] ";

fn calibration_note(annotation: &Annotation) -> Option<String> {
    let tagged = annotation
        .note
        .lines()
        .filter(|line| line.starts_with(CALIBRATION_PREFIX))
        .collect::<Vec<_>>()
        .join(" | ");
    (!tagged.is_empty()).then_some(tagged)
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
    ) -> Result<SessionReply, String> {
        if name == "zeus_status" {
            inputs::<Empty>(arguments)?;
            return Ok(SessionReply::Json(json!({
                "artifact": self.active.as_ref().map(Case::identity),
                "input": self.launch.input.as_deref().map(file_title),
                "loaded": self.active.is_some(),
                "can_save_findings": self.can_save(),
                "recent_calls": self.history
            })));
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
            if let SessionReply::Json(value) = &mut result {
                value["artifact"] = self.active.as_ref().map_or(Value::Null, Case::identity);
                value["call"] = json!(call);
            }
            result
        })
    }

    fn execute(
        &mut self,
        name: &str,
        arguments: Value,
        call: u64,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<SessionReply, String> {
        if name == "zeus_save_findings" && !self.can_save() {
            return Err("Choose a findings folder in AI access settings to save a project.".into());
        }
        match name {
            "zeus_ecu"
                if arguments["action"]
                    .as_str()
                    .is_some_and(crate::ecu_tools::standalone_soc_action) =>
            {
                stage("inspect_ecu_artifacts");
                return crate::ecu_tools::run_ecu_soc_tool(None, inputs(arguments)?)
                    .map(SessionReply::Json);
            }
            "zeus_ecu"
                if self.launch.input.is_none()
                    && matches!(arguments["action"].as_str(), Some("parse_bus" | "frame_re")) =>
            {
                stage("decode_bus_capture");
                return crate::ecu_tools::run_ecu_tool(None, inputs(arguments)?)
                    .map(SessionReply::Json);
            }
            "zeus_sleigh_compile" => {
                stage("compile_sleigh_spec");
                return suite_tools::run_sleigh_compile(inputs(arguments)?).map(SessionReply::Json);
            }
            "zeus_debug_info" => {
                inputs::<Empty>(arguments)?;
                stage("query_debug_backend");
                return suite_tools::run_debug_info().map(SessionReply::Json);
            }
            "zeus_debug_gdb" => {
                stage("inspect_gdb_stub");
                return suite_tools::run_debug_gdb(inputs(arguments)?).map(SessionReply::Json);
            }
            _ => {}
        }
        if self.active.is_none() {
            self.active = Some(Case::open(&self.launch, stage)?);
        }
        let case = self.active.as_mut().expect("case was opened");
        if name == "zeus_decompile_ssa_batch" {
            stage("decompile_ssa_batch");
            return case
                .decompile_ssa_batch(inputs(arguments)?, call)
                .map(SessionReply::DecompileBatch);
        }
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
                let revision = case.revision;
                let result = suite_tools::run_signatures(
                    &mut case.document,
                    &mut case.draft.notes,
                    &mut case.types,
                    &mut case.revision,
                    &mut case.cached_code,
                    args,
                );
                if revision != case.revision {
                    case.cached_ssa.clear();
                    for (&addr, note) in &case.draft.notes {
                        if !note.label.is_empty() {
                            case.workspace
                                .primary_mut()
                                .analysis
                                .rename_symbol(addr, note.label.clone());
                        }
                    }
                    case.refresh_type_views();
                }
                result
            }
            "zeus_types" => {
                stage("manage_type_library");
                let args: suite_tools::TypesArgs = inputs(arguments)?;
                if matches!(args.action.as_str(), "save_project" | "reload_project") {
                    let path = self
                        .launch
                        .project()
                        .filter(|path| project::is_zeusdb(path))
                        .ok_or("Open a .zeusdb project to use project type actions.")?;
                    return case
                        .project_types(path, &args.action)
                        .map(SessionReply::Json);
                }
                let edits = matches!(args.action.as_str(), "load" | "load_pack");
                let crdt_c_decl = (args.action == "load")
                    .then(|| {
                        let name = args.type_name.clone().unwrap_or_else(|| "header".into());
                        args.header.clone().map(|c_decl| (name, c_decl))
                    })
                    .flatten();
                let result = suite_tools::run_types(&case.document, &mut case.types, args)?;
                if edits {
                    case.refresh_type_views();
                    if let Some((name, c_decl)) = crdt_c_decl {
                        case.workspace.ensure_collab_log("local").record_local(
                            case.revision,
                            zeus_core::collab::MutationKind::DefineType { name, c_decl },
                        );
                    }
                }
                Ok(result)
            }
            "zeus_decompile_ssa" => {
                stage("decompile_ssa");
                let args: suite_tools::DecompileSsaArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                case.decompile_ssa(addr, args)
            }
            "zeus_export_c" => {
                stage("export_compilable_c");
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct ExportCArgs {
                    out_dir: String,
                    #[serde(default)]
                    verify_compile: bool,
                    #[serde(default)]
                    binary_name: Option<String>,
                }
                let args: ExportCArgs = inputs(arguments)?;
                if case.document.analysis.is_on_demand() {
                    let addrs: Vec<u64> = case
                        .document
                        .analysis
                        .functions
                        .iter()
                        .map(|f| f.start)
                        .collect();
                    let doc_mut = Arc::make_mut(&mut case.document);
                    for addr in addrs {
                        doc_mut.analysis.ensure_function_decoded(addr);
                    }
                }
                let report = zeus_decompiler::export_compilable_c_project(
                    &case.document.analysis,
                    Some(&case.types),
                    Path::new(&args.out_dir),
                    &zeus_decompiler::ExportCOptions {
                        verify_compile: args.verify_compile,
                        binary_name: args.binary_name,
                    },
                )?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            "zeus_ecu" => {
                stage("ecu_analysis");
                if arguments["action"]
                    .as_str()
                    .is_some_and(crate::ecu_tools::is_soc_action)
                {
                    let args: crate::ecu_tools::EcuSocArgs = inputs(arguments)?;
                    if args.action == "ovc_overlay" && args.enabled.is_some() {
                        case.check_revision(
                            args.revision
                                .ok_or("Supply the current mapping revision for an OVC switch.")?,
                        )?;
                    }
                    let result =
                        crate::ecu_tools::run_ecu_soc_tool(Some(&mut case.workspace), args)?;
                    if result["state_changed"] == true {
                        if result["image_id"] == case.workspace.primary_id() {
                            Arc::make_mut(&mut case.document).analysis.layout.banks =
                                case.workspace.primary().analysis.layout.banks.clone();
                        }
                        case.cached_code = None;
                        case.cached_ssa.clear();
                        case.revision += 1;
                    }
                    return Ok(SessionReply::Json(result));
                }
                let args: crate::ecu_tools::EcuArgs = inputs(arguments)?;
                if args.action == "verify_handler"
                    && let Some(loc) = &args.location
                    && let Ok(addr) = case.resolve(loc)
                {
                    case.prepare_function(addr);
                }
                if args.apply_annotations && args.action == "maps" {
                    case.check_revision(args.revision.ok_or(
                        "Supply the current mapping revision to apply calibration annotations.",
                    )?)?;
                    let document = Arc::clone(&case.document);
                    crate::ecu_tools::run_ecu_tool_with_notes(
                        Some(&document),
                        args,
                        Some(&mut |notes| case.apply_calibration_notes(notes)),
                    )
                } else {
                    crate::ecu_tools::run_ecu_tool(Some(&case.document), args)
                }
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
                case.prepare_function(addr);
                suite_tools::run_emulate_workspace(&case.workspace, &case.document, addr, args)
            }
            "zeus_taint" => {
                stage("analyze_taint");
                let args: suite_tools::TaintArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                case.prepare_function(addr);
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
                let prev_count = case.patches.patches().len();
                let res = suite_tools::run_patch(&case.document, &mut case.patches, addr, args)?;
                if case.patches.patches().len() > prev_count {
                    let new_patches: Vec<_> = case
                        .patches
                        .patches()
                        .iter()
                        .skip(prev_count)
                        .cloned()
                        .collect();
                    let rev = case.revision;
                    let log = case.workspace.ensure_collab_log("local");
                    for p in new_patches {
                        log.record_local(
                            rev,
                            zeus_core::collab::MutationKind::ApplyBytePatch {
                                file_offset: p.file_offset,
                                address: p.address,
                                original: p.original,
                                replacement: p.replacement,
                                description: p.description,
                            },
                        );
                    }
                }
                Ok(res)
            }
            "zeus_script" => {
                stage("execute_script");
                let args: suite_tools::ScriptArgs = inputs(arguments)?;
                case.cached_ssa.clear();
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
                let args: suite_tools::MetadataArgs = inputs(arguments)?;
                suite_tools::run_metadata_workspace(&case.workspace, &case.document, args)
            }
            "zeus_workspace" => {
                stage("manage_workspace");
                let args: suite_tools::WorkspaceArgs = inputs(arguments)?;
                let save_out = (args.action == "save_project")
                    .then(|| args.output.clone())
                    .flatten();
                let result = suite_tools::run_workspace(
                    &mut case.workspace,
                    &mut case.document,
                    &case.draft.notes,
                    args,
                    stage,
                )?;
                if let Some(out_path) = save_out {
                    let db = ZeusDb::open(Path::new(&out_path))?;
                    db.save_patches(&case.patches)?;
                    let encoded_types =
                        serde_json::to_string(&case.types).map_err(|e| e.to_string())?;
                    db.set_kv(project::TYPE_LIBRARY_KEY, Some(&encoded_types))?;
                    case.saved_types = Some(encoded_types);
                    let mut meta = db.read_meta()?;
                    meta.mapping_revision = case.revision;
                    db.write_meta(&meta)?;
                }
                case.cached_code = None;
                case.cached_ssa.clear();
                Ok(result)
            }
            "zeus_collab" => {
                stage("sync_collaboration");
                let args: suite_tools::CollabArgs = inputs(arguments)?;
                let mutates = matches!(
                    args.action.as_str(),
                    "record"
                        | "apply_ops"
                        | "import_jsonl"
                        | "git_merge3"
                        | "sync_pull"
                        | "sync_bidirectional"
                        | "resolve_conflict"
                        | "subscribe_sse"
                );
                let res = suite_tools::run_collab(
                    suite_tools::CollabContext {
                        ws: &mut case.workspace,
                        document: &mut case.document,
                        notes: &mut case.draft.notes,
                        types: &mut case.types,
                        patches: &mut case.patches,
                        original_bytes: &case.original_bytes,
                        revision: &mut case.revision,
                    },
                    args,
                )?;
                if mutates {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_plugin" => {
                stage("execute_plugin");
                let args: suite_tools::PluginArgs = inputs(arguments)?;
                let mutates = args.action != "list_panels";
                let res = suite_tools::run_plugin(
                    suite_tools::PluginContext {
                        ws: &mut case.workspace,
                        document: &mut case.document,
                        notes: &mut case.draft.notes,
                        types: &mut case.types,
                        patches: &mut case.patches,
                        original_bytes: &case.original_bytes,
                        revision: &mut case.revision,
                        cached_code: &mut case.cached_code,
                    },
                    args,
                )?;
                if mutates {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_verify" => {
                stage("verify_hypothesis");
                let args: crate::verify::VerifyArgs = inputs(arguments)?;
                let resolved_addr = args
                    .location
                    .as_deref()
                    .map(|loc| case.resolve(loc))
                    .transpose()?;
                if let Some(addr) = resolved_addr {
                    case.prepare_function(addr);
                }
                let res = crate::verify::run_verify(
                    crate::verify::VerifyContext {
                        ws: &mut case.workspace,
                        document: &mut case.document,
                        notes: &mut case.draft.notes,
                        types: &mut case.types,
                        revision: case.revision,
                        resolved_addr,
                    },
                    args,
                )?;
                if res["committed"].as_bool() == Some(true)
                    || res["committed_count"].as_u64().unwrap_or(0) > 0
                {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_dsc" => {
                stage("inspect_dyld_shared_cache");
                let args: suite_tools::DscArgs = inputs(arguments)?;
                if matches!(
                    args.action.as_str(),
                    "index_open"
                        | "index_stats"
                        | "query_symbol"
                        | "query_selector"
                        | "query_protocol"
                ) {
                    Ok(suite_tools::run_dsc_index_action(
                        &mut case.workspace,
                        args,
                    )?)
                } else {
                    let dsc = case
                        .dsc
                        .as_deref()
                        .ok_or("No Apple dyld_shared_cache is opened in this session.")?;
                    let result =
                        suite_tools::run_dsc(dsc, &mut case.workspace, &mut case.document, args)?;
                    case.cached_code = None;
                    case.cached_ssa.clear();
                    Ok(result)
                }
            }
            "zeus_managed" => {
                stage("analyze_managed_code");
                let args: suite_tools::ManagedArgs = inputs(arguments)?;
                let mutates = matches!(args.action.as_str(), "apply_il2cpp" | "mount");
                let result =
                    suite_tools::run_managed(&mut case.workspace, &mut case.document, args)?;
                if mutates {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(result)
            }
            "zeus_deobf" => {
                stage("adversarial_deobfuscation");
                let args: suite_tools::DeobfArgs = inputs(arguments)?;
                let resolved_addr = args
                    .location
                    .as_deref()
                    .map(|loc| case.resolve(loc))
                    .transpose()?;
                if let Some(addr) = resolved_addr {
                    case.prepare_function(addr);
                }
                let mutates_ws = args.action == "unpack" && args.mount.unwrap_or(false);
                let result = suite_tools::run_deobf(
                    &mut case.workspace,
                    &mut case.document,
                    &case.types,
                    resolved_addr,
                    args,
                )?;
                if mutates_ws {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(result)
            }
            "zeus_debug_dump" => {
                stage("inspect_crash_dump");
                let args: suite_tools::DebugDumpArgs = inputs(arguments)?;
                let mutates_ws = args.action == "mount";
                let res =
                    suite_tools::run_debug_dump(&mut case.workspace, &mut case.dump_session, args)?;
                if mutates_ws {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_probe" => {
                stage("dynamic_probe_instrumentation");
                let args: suite_tools::ProbeArgs = inputs(arguments)?;
                let mutates_fb = matches!(args.action.as_str(), "ingest_ring" | "apply_feedback");
                let res = suite_tools::run_probe(
                    &mut case.workspace,
                    &mut case.document,
                    &mut case.draft.notes,
                    case.revision,
                    args,
                )?;
                if mutates_fb {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_ttd" => {
                stage("time_travel_debug");
                let args: suite_tools::TtdArgs = inputs(arguments)?;
                let mutates_fb =
                    args.apply_feedback.unwrap_or(false) || args.persist_notes.unwrap_or(false);
                let res = suite_tools::run_ttd(
                    &mut case.workspace,
                    &case.document,
                    &mut case.ttd_session,
                    &mut case.streaming_ttd,
                    case.project_path.as_deref(),
                    &mut case.draft.notes,
                    args,
                )?;
                if mutates_fb {
                    case.cached_code = None;
                    case.cached_ssa.clear();
                }
                Ok(res)
            }
            "zeus_banks" => {
                inputs::<Empty>(arguments)?;
                stage("list_memory_banks");
                suite_tools::run_banks(&case.document)
            }
            "zeus_map_bank" => {
                stage("map_memory_bank");
                let args: suite_tools::MapBankArgs = inputs(arguments)?;
                let res = suite_tools::run_map_bank(
                    &mut case.document,
                    &mut case.revision,
                    &mut case.cached_code,
                    args,
                )?;
                case.cached_ssa.clear();
                Ok(res)
            }
            _ => Err("Unknown tool.".into()),
        }
        .map(SessionReply::Json)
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
            raw: launch.raw,
            firmware: (launch.kind == InputKind::Firmware).then_some(Mapping::Image),
            ..Selection::default()
        };
        let mut dsc: Option<Arc<DscSession>> = None;
        let mut workspace_opt: Option<Workspace> = None;
        let mut standalone_dsc_index = false;

        let (mut document, draft) = if let Some(path) = launch.project() {
            match Document::open_project(path, stage) {
                Ok((document, project)) => {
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
                }
                Err(open_err) => {
                    if project::is_zeusdb(path)
                        && let Ok(Some(idx)) = zeus_core::db::DscCrossIndex::open(path)
                    {
                        standalone_dsc_index = true;
                        let placeholder = Analysis::analyze(
                            Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
                            None,
                            Some(RawOptions {
                                architecture: Architecture::Arm64,
                                base: 0,
                                endian: Some(Endian::Little),
                            }),
                        )?;
                        let document =
                            Document::from_analysis(file_title(path), None, placeholder.clone());
                        let mut ws = Workspace::from_analysis(
                            file_title(path),
                            None,
                            ImageOrigin::Memory {
                                label: "dsc-placeholder".into(),
                            },
                            placeholder,
                        );
                        ws.dsc_index_path = Some(path.to_path_buf());
                        if !idx.meta().cache_path.is_empty() {
                            let cache_p = std::path::PathBuf::from(&idx.meta().cache_path);
                            ws.dsc_cache_path = Some(cache_p.clone());
                            dsc = DscSession::open(&cache_p).ok().map(Arc::new);
                        }
                        workspace_opt = Some(ws);
                        let draft = Draft {
                            focus: document.start_address(),
                            notes: BTreeMap::new(),
                        };
                        (document, draft)
                    } else {
                        return Err(open_err);
                    }
                }
            }
        } else if let Some(path) = launch.input.as_deref() {
            let mut head = [0u8; 16];
            let read_len = std::fs::File::open(path)
                .and_then(|mut f| f.read(&mut head))
                .unwrap_or(0);
            if read_len >= 16 && zeus_formats::dsc::is_dsc_magic(&head) {
                stage("open_dyld_shared_cache");
                let session = Arc::new(DscSession::open(path)?);
                let placeholder = Analysis::analyze(
                    Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
                    None,
                    Some(RawOptions {
                        architecture: session.header.architecture,
                        base: 0,
                        endian: Some(Endian::Little),
                    }),
                )?;
                let document = Document::from_analysis(file_title(path), None, placeholder.clone());
                let mut ws = Workspace::from_analysis(
                    file_title(path),
                    None,
                    ImageOrigin::Memory {
                        label: "dsc-placeholder".into(),
                    },
                    placeholder,
                );
                ws.dsc_cache_path = Some(session.cache_path.clone());
                dsc = Some(session);
                workspace_opt = Some(ws);
                let draft = Draft {
                    focus: document.start_address(),
                    notes: BTreeMap::new(),
                };
                (document, draft)
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
                && read_len >= 4
                && zeus_formats::apk::is_apk_or_zip(&head)
            {
                stage("open_apk_workspace");
                let ws = Workspace::open_apk(path, None)?;
                let primary_analysis = ws.primary().analysis.clone();
                let document = Document::from_analysis(
                    ws.primary().meta.name.clone(),
                    Some(path.to_path_buf()),
                    primary_analysis,
                );
                let focus = document.start_address();
                workspace_opt = Some(ws);
                (
                    document,
                    Draft {
                        focus,
                        notes: BTreeMap::new(),
                    },
                )
            } else {
                let document = Document::read(path, selection, true, stage)?;
                let draft = Draft {
                    focus: document.start_address(),
                    notes: BTreeMap::new(),
                };
                (document, draft)
            }
        } else {
            let document = Document::builtin(selection, stage)?;
            let draft = Draft {
                focus: document.start_address(),
                notes: BTreeMap::new(),
            };
            (document, draft)
        };
        let original = document.selection();
        let original_bytes = document.analysis.bytes.clone();
        let mut patches = PatchLayer::new();
        let mut types = TypeLibrary::default();
        let mut saved_types = None;
        let mut loaded_revision = 1u64;
        if !standalone_dsc_index
            && let Some(path) = launch.project().filter(|path| project::is_zeusdb(path))
        {
            let db = ZeusDb::open(path)?;
            if let Ok(meta) = db.read_meta() {
                loaded_revision = meta.mapping_revision.max(1);
            }
            patches = db.load_patches()?;
            saved_types = db.get_kv(project::TYPE_LIBRARY_KEY)?;
            if let Some(raw) = saved_types.as_deref() {
                types = serde_json::from_str(raw)
                    .map_err(|error| format!("Invalid project type library. {error}"))?;
            }
            if patches.active_count() != 0 {
                let bytes = original_bytes
                    .with_patches(&patches)
                    .map_err(|error| format!("Could not restore project patches. {error}"))?;
                document
                    .analysis
                    .redecode_patched(bytes, &patches.active_ranges());
            }
            if let Some(raw) = db.get_kv("data_overrides")? {
                let overrides: BTreeMap<u64, u8> = serde_json::from_str(&raw)
                    .map_err(|error| format!("Invalid project data overrides. {error}"))?;
                for (address, width) in overrides {
                    document.analysis.define_data(address, width);
                }
            }
            if let Some(raw) = db.get_kv("struct_overlays")? {
                let overlays: BTreeMap<u64, zeus_analysis::StructOverlay> =
                    serde_json::from_str(&raw)
                        .map_err(|error| format!("Invalid project struct overlays. {error}"))?;
                for (address, overlay) in overlays {
                    let _ = document.analysis.define_struct_overlay(
                        address,
                        &overlay.type_name,
                        overlay.count,
                        &types,
                    );
                }
            }
        }
        let mut workspace = workspace_opt.unwrap_or_else(|| Workspace::from_document(&document));
        if !standalone_dsc_index
            && let Some(path) = launch.project().filter(|path| project::is_zeusdb(path))
            && let Some(manifest) = workspace.restore_from_zeusdb_into(path)?
        {
            if let Some(primary_meta) = manifest
                .images
                .iter()
                .find(|m| m.is_primary || m.id == manifest.primary_id)
            {
                let p_meta = &mut workspace.primary_mut().meta;
                p_meta.name = primary_meta.name.clone();
                p_meta.install_name = primary_meta.install_name.clone();
                p_meta.origin = primary_meta.origin.clone();
                p_meta.mapped_base = primary_meta.mapped_base;
                p_meta.mapped_size = primary_meta.mapped_size;
                p_meta.dependencies = primary_meta.dependencies.clone();
            }
            if dsc.is_none()
                && let Some(cache_path) = workspace.dsc_cache_path.as_deref()
            {
                dsc = DscSession::open(cache_path).ok().map(Arc::new);
            }
            let primary_id = workspace.primary_id();
            if let Some(ref dsc_session) = dsc {
                dsc_session.record_stub_and_metadata_xrefs(&mut workspace, primary_id);
            }
        }
        for (&addr, note) in &draft.notes {
            if !note.label.is_empty() {
                document.analysis.rename_symbol(addr, note.label.clone());
            }
        }
        suite_tools::sync_workspace_analysis_symbols(&workspace, &mut document.analysis);
        if !workspace.primary().analysis.metadata.objc_blocks.is_empty() {
            let mut seen_blocks: std::collections::BTreeSet<(u64, Option<u64>)> = document
                .analysis
                .metadata
                .objc_blocks
                .iter()
                .map(|b| (b.literal_address, b.invoke_address))
                .collect();
            for blk in &workspace.primary().analysis.metadata.objc_blocks {
                if seen_blocks.insert((blk.literal_address, blk.invoke_address)) {
                    document.analysis.metadata.objc_blocks.push(blk.clone());
                }
            }
        }
        let persisted_loaders = workspace.m16_plugin_loaders.clone();
        for raw_loader in persisted_loaders {
            if let Ok(img) = serde_json::from_value::<zeus_script::CustomLoaderImage>(raw_loader)
                && !workspace.images().any(|im| im.meta.name == img.name)
                && let Ok(analysis) =
                    zeus_script::build_analysis_from_loader_image(&img, &document.analysis.bytes)
            {
                let (base, _) = zeus_analysis::workspace::layout_span(&analysis.layout);
                let _ = workspace.mount_analysis(
                    img.name.clone(),
                    Some(img.format.clone()),
                    zeus_core::workspace::ImageOrigin::Memory {
                        label: "plugin:persisted".into(),
                    },
                    base,
                    0,
                    analysis,
                );
            }
        }
        let _ = suite_tools::resolve_workspace_ifuncs_with_emu(
            &mut workspace,
            Some(&mut document.analysis),
        );
        let _ = suite_tools::apply_jni_recovery(&mut workspace, Some(&mut document.analysis));
        let project_path = launch
            .project()
            .filter(|path| project::is_zeusdb(path))
            .map(Path::to_path_buf);
        let streaming_ttd = project_path.as_deref().and_then(|p| {
            zeus_core::db::StreamingTtdStore::list_traces(p)
                .ok()
                .and_then(|list| {
                    list.last()
                        .and_then(|m| zeus_dynamic::StreamingTtdSession::open(p, &m.trace_id).ok())
                })
        });
        let ttd_session = workspace
            .m15_ttd_traces
            .last()
            .and_then(|v| serde_json::from_value::<zeus_dynamic::TtdTrace>(v.clone()).ok())
            .map(zeus_dynamic::TimeTravelSession::new);
        Ok(Self {
            document: Arc::new(document),
            workspace,
            dsc,
            original_bytes,
            original,
            revision: loaded_revision,
            draft,
            drafts: Vec::new(),
            cached_code: None,
            cached_ssa: VecDeque::new(),
            types,
            saved_types,
            patches,
            dump_session: None,
            ttd_session,
            streaming_ttd,
            project_path,
        })
    }

    fn refresh_type_views(&mut self) {
        self.cached_code = None;
        self.cached_ssa.clear();
        if !self.document.analysis.struct_overlays.is_empty() {
            Arc::make_mut(&mut self.document)
                .analysis
                .reapply_struct_overlays(&self.types);
        }
    }

    fn project_types(&mut self, path: &Path, action: &str) -> ToolResult {
        let db = ZeusDb::open(path)?;
        if self.document.selection() != self.original
            || db.read_meta()?.sha256 != self.document.analysis.hash
        {
            return Err(
                "Project type actions require the original indexed image and mapping.".into(),
            );
        }
        if action == "save_project" {
            let encoded = serde_json::to_string(&self.types).map_err(|error| error.to_string())?;
            if !db.compare_exchange_kv(
                project::TYPE_LIBRARY_KEY,
                self.saved_types.as_deref(),
                &encoded,
            )? {
                return Err("Project types changed after this session read them. Reload the saved types before saving.".into());
            }
            self.saved_types = Some(encoded);
        } else {
            let raw = db.get_kv(project::TYPE_LIBRARY_KEY)?;
            let types = raw
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|error| format!("Invalid project type library. {error}"))?;
            self.types = types.unwrap_or_default();
            self.saved_types = raw;
            self.refresh_type_views();
        }
        Ok(json!({
            "action": action,
            "type_count": self.types.definitions.len(),
            "prototype_count": self.types.functions.len(),
        }))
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
        if let Some(address) = addresses.next() {
            if addresses.any(|other| other != address) {
                return Err(
                    "Several locations use that name. Choose an exact hexadecimal address.".into(),
                );
            }
            return Ok(address);
        }
        if let Ok((_, addr)) = self.workspace.resolve_location(location) {
            return Ok(addr);
        }
        if let Some(ref idx_path) = self.workspace.dsc_index_path
            && let Ok(Some(idx)) = zeus_core::db::DscCrossIndex::open(idx_path)
            && let Ok(res) = idx.query_symbol(location, 2)
            && let Some(first) = res.matches.first()
            && first.address != 0
        {
            return Ok(first.address);
        }
        Err("Name not found in this mapping. Search the indexed lists for an address.".into())
    }

    fn prepare_function(&mut self, address: u64) {
        if let Some(owner) = self.workspace.image_at(address).map(|i| i.meta.id)
            && owner != self.workspace.primary_id()
            && let Some(img) = self.workspace.image_mut(owner)
        {
            img.analysis.ensure_function_decoded(address);
            if let Some(ref dsc_session) = self.dsc {
                let _ = dsc_session.resolve_function_stubs(&mut self.workspace, owner, address);
            }
            return;
        }
        let primary_id = self.workspace.primary_id();
        if self.document.analysis.is_on_demand()
            && Arc::make_mut(&mut self.document)
                .analysis
                .ensure_function_decoded(address)
        {
            let _ = self
                .workspace
                .primary_mut()
                .analysis
                .ensure_function_decoded(address);
            self.cached_code = None;
            self.cached_ssa.clear();
        }
        if let Some(ref dsc_session) = self.dsc {
            let updates =
                dsc_session.resolve_function_stubs(&mut self.workspace, primary_id, address);
            if !updates.is_empty() {
                let doc_analysis = &mut Arc::make_mut(&mut self.document).analysis;
                for (va, sym) in updates {
                    doc_analysis.set_symbol_name(va, sym);
                }
            }
        }
    }

    fn decompile_ssa(&mut self, address: u64, args: suite_tools::DecompileSsaArgs) -> ToolResult {
        if let Some(owner) = self.function_image(&args.location, address)
            && owner != self.workspace.primary_id()
        {
            self.prepare_image_function(owner, address);
            let img = self
                .workspace
                .image(owner)
                .ok_or("Mounted image disappeared.")?;
            let merged = suite_tools::effective_workspace_types(
                &self.workspace,
                &self.types,
                &img.analysis,
                owner,
            );
            let types = merged.as_ref().unwrap_or(&self.types);
            let result = suite_tools::compute_decompile_ssa_with_pipeline(
                &self.workspace,
                &img.analysis,
                types,
                address,
                args.type_pack.as_deref(),
                args.deobfuscate.unwrap_or(false),
                args.smt_solver.as_deref(),
                args.fold_arc.unwrap_or(true),
            )?;
            let mut rendered =
                suite_tools::render_decompile_ssa(&img.analysis, address, args, &result)?;
            suite_tools::apply_dynamic_feedback_to_decompile(
                &self.workspace,
                &img.analysis,
                address,
                &mut rendered,
            );
            suite_tools::apply_m16_verified_overlays_to_decompile(
                &self.workspace,
                &img.analysis,
                address,
                &mut rendered,
            );
            return Ok(rendered);
        }
        let use_pipeline = args.deobfuscate.unwrap_or(false)
            || args.smt_solver.is_some()
            || suite_tools::workspace_has_decompile_pipeline_overrides(
                &self.workspace,
                &self.document.analysis,
                address,
            );
        if use_pipeline {
            self.prepare_function(address);
            let merged = suite_tools::effective_workspace_types(
                &self.workspace,
                &self.types,
                &self.document.analysis,
                self.workspace.primary_id(),
            );
            let types = merged.as_ref().unwrap_or(&self.types);
            let result = suite_tools::compute_decompile_ssa_with_pipeline(
                &self.workspace,
                &self.document.analysis,
                types,
                address,
                args.type_pack.as_deref(),
                args.deobfuscate.unwrap_or(false),
                args.smt_solver.as_deref(),
                args.fold_arc.unwrap_or(true),
            )?;
            let mut rendered =
                suite_tools::render_decompile_ssa(&self.document.analysis, address, args, &result)?;
            suite_tools::apply_dynamic_feedback_to_decompile(
                &self.workspace,
                &self.document.analysis,
                address,
                &mut rendered,
            );
            suite_tools::apply_m16_verified_overlays_to_decompile(
                &self.workspace,
                &self.document.analysis,
                address,
                &mut rendered,
            );
            self.show_ssa_calibration_notes(address, &mut rendered);
            return Ok(rendered);
        }
        let fold_arc = args.fold_arc.unwrap_or(true);
        let cacheable = args.type_pack.is_none();
        let entry = self.take_decompilation(address, args.type_pack.as_deref(), fold_arc)?;
        let mut rendered = suite_tools::render_decompile_ssa(
            &self.document.analysis,
            address,
            args,
            &entry.result,
        )?;
        suite_tools::apply_dynamic_feedback_to_decompile(
            &self.workspace,
            &self.document.analysis,
            address,
            &mut rendered,
        );
        suite_tools::apply_m16_verified_overlays_to_decompile(
            &self.workspace,
            &self.document.analysis,
            address,
            &mut rendered,
        );
        self.show_ssa_calibration_notes(address, &mut rendered);
        if cacheable {
            self.cache_decompilation(entry);
        }
        Ok(rendered)
    }

    fn decompile_ssa_batch(
        &mut self,
        args: DecompileBatchArgs,
        call: u64,
    ) -> Result<DecompileBatch, String> {
        if !(1..=MAX_DECOMPILE_BATCH).contains(&args.locations.len()) {
            return Err(format!(
                "Supply between 1 and {MAX_DECOMPILE_BATCH} locations."
            ));
        }
        let mut cold = self.compute_eager_batch(&args.locations);
        let items =
            args.locations
                .into_iter()
                .map(|location| {
                    match self.resolve(&location).and_then(|address| {
                        self.decompile_ssa_summary(address, cold.remove(&address))
                    }) {
                        Ok(summary) => DecompileBatchItem::Function(summary),
                        Err(error) => DecompileBatchItem::Error { error, location },
                    }
                })
                .collect();
        Ok(DecompileBatch {
            artifact: self.identity(),
            call,
            items,
        })
    }

    fn compute_eager_batch(
        &self,
        locations: &[String],
    ) -> BTreeMap<u64, Result<SsaDecompileResult, String>> {
        let analysis = &self.document.analysis;
        if analysis.is_on_demand() || locations.len() < 4 {
            return BTreeMap::new();
        }
        let mut missing: BTreeSet<_> = locations
            .iter()
            .filter_map(|location| self.resolve(location).ok())
            .filter(|address| {
                !self
                    .cached_ssa
                    .iter()
                    .any(|entry| entry.address == *address && entry.fold_arc)
            })
            .collect();
        if missing.len() < 4 {
            return BTreeMap::new();
        }
        let Some(largest) = missing.iter().copied().max_by_key(|&address| {
            analysis
                .function(address)
                .map_or(0, |function| function.end - function.start)
        }) else {
            return BTreeMap::new();
        };
        missing.remove(&largest);
        let merged = suite_tools::effective_workspace_types(
            &self.workspace,
            &self.types,
            analysis,
            self.workspace.primary_id(),
        );
        let types = merged.as_ref().unwrap_or(&self.types);
        let compute =
            |address| suite_tools::compute_decompile_ssa(analysis, types, address, None, true);
        // Overlap the largest cold body with the other work without changing output or cache order.
        thread::scope(|scope| {
            let Ok(worker) = thread::Builder::new().spawn_scoped(scope, || compute(largest)) else {
                return BTreeMap::new();
            };
            let mut results: BTreeMap<_, _> = missing
                .into_iter()
                .map(|address| (address, compute(address)))
                .collect();
            results.insert(
                largest,
                worker.join().unwrap_or_else(|_| {
                    Err("Decompilation worker terminated unexpectedly.".into())
                }),
            );
            results
        })
    }

    fn decompile_ssa_summary(
        &mut self,
        address: u64,
        computed: Option<Result<SsaDecompileResult, String>>,
    ) -> Result<SerializedDecompilation, String> {
        let mut entry = if let Some(result) = computed {
            CachedDecompilation {
                address,
                fold_arc: true,
                result: result?,
                summary: None,
            }
        } else {
            self.take_decompilation(address, None, true)?
        };
        let summary = match &entry.summary {
            Some(summary) => summary.clone(),
            None => {
                let summary = suite_tools::decompile_summary(
                    &self.document.analysis,
                    address,
                    &entry.result,
                )?;
                let raw =
                    serde_json::value::to_raw_value(&summary).map_err(|error| error.to_string())?;
                let cacheable = raw.get().len() <= MAX_CACHED_SSA_JSON_BYTES;
                let serialized = SerializedDecompilation(Rc::from(raw));
                if cacheable {
                    entry.summary = Some(serialized.clone());
                }
                serialized
            }
        };
        self.cache_decompilation(entry);
        Ok(summary)
    }

    fn take_decompilation(
        &mut self,
        address: u64,
        type_pack: Option<&str>,
        fold_arc: bool,
    ) -> Result<CachedDecompilation, String> {
        self.prepare_function(address);
        if type_pack.is_none()
            && let Some(index) = self
                .cached_ssa
                .iter()
                .position(|entry| entry.address == address && entry.fold_arc == fold_arc)
            && let Some(entry) = self.cached_ssa.remove(index)
        {
            return Ok(entry);
        }
        let merged = suite_tools::effective_workspace_types(
            &self.workspace,
            &self.types,
            &self.document.analysis,
            self.workspace.primary_id(),
        );
        let types = merged.as_ref().unwrap_or(&self.types);
        Ok(CachedDecompilation {
            address,
            fold_arc,
            result: suite_tools::compute_decompile_ssa(
                &self.document.analysis,
                types,
                address,
                type_pack,
                fold_arc,
            )?,
            summary: None,
        })
    }

    fn cache_decompilation(&mut self, entry: CachedDecompilation) {
        if entry.result.zir_instructions_before > MAX_CACHED_EXPRESSIONS
            || entry.result.hir.expressions.len() > MAX_CACHED_EXPRESSIONS
        {
            return;
        }
        if self.cached_ssa.len() == MAX_CACHED_DECOMPILATIONS {
            self.cached_ssa.pop_front();
        }
        self.cached_ssa.push_back(entry);
    }

    fn function(&mut self, args: FunctionArgs, stage: &mut dyn FnMut(&'static str)) -> ToolResult {
        stage("select_function");
        let address = self.resolve(&args.location)?;
        let secondary_id = self
            .function_image(&args.location, address)
            .filter(|&id| id != self.workspace.primary_id());
        if let Some(id) = secondary_id {
            self.prepare_image_function(id, address);
        } else {
            self.prepare_function(address);
        }
        let analysis = if let Some(id) = secondary_id {
            &self
                .workspace
                .image(id)
                .ok_or("Mounted image not found.")?
                .analysis
        } else {
            &self.document.analysis
        };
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
                if let Some(store) = analysis.project_index() {
                    evidence::indexed_blocks(analysis, function, &args.page, store)
                } else {
                    match Graph::for_pseudocode(analysis, function) {
                        Ok(graph) => evidence::blocks(analysis, &graph, &args.page),
                        Err(reason) => unavailable(reason),
                    }
                }
            }
            FunctionView::Pseudocode | FunctionView::Review => {
                let uncached;
                let code = if secondary_id.is_some() && self.workspace.ecu_ipc_graph().is_some() {
                    uncached = decompiler::decompile(analysis, function.start);
                    &uncached
                } else {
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
                    &self.cached_code.as_ref().expect("pseudocode outcome").1
                };
                stage("read_pseudocode");
                match code {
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
        if secondary_id.is_none()
            && matches!(args.view, FunctionView::Assembly)
            && let Some(rows) = result.get_mut("items").and_then(Value::as_array_mut)
        {
            for row in rows {
                if let Some(address) = row["location"]["address"]
                    .as_str()
                    .and_then(|value| evidence::address(value).ok())
                    && let Some(text) = self.draft.notes.get(&address).and_then(calibration_note)
                {
                    row["comment"] = json!(text);
                }
            }
        }
        result["function"] = evidence::function(analysis, function);
        if result["available"].is_null() {
            result["available"] = json!(true);
        }
        Ok(result)
    }

    fn function_image(&self, location: &str, address: u64) -> Option<u32> {
        if self.workspace.ecu_ipc_graph().is_some()
            && let Ok((id, _)) = self.workspace.resolve_location(location)
        {
            return Some(id);
        }
        self.workspace.image_at(address).map(|image| image.meta.id)
    }

    fn prepare_image_function(&mut self, image_id: u32, address: u64) {
        if self.workspace.ecu_ipc_graph().is_some() {
            if let Some(image) = self.workspace.image_mut(image_id) {
                image.analysis.ensure_function_decoded(address);
            }
        } else {
            self.prepare_function(address);
        }
    }

    fn references(&mut self, args: ReferencesArgs) -> ToolResult {
        let address = self.resolve(&args.location)?;
        if matches!(args.direction, Direction::Outgoing)
            && self.document.analysis.project_index().is_none()
            && self.document.analysis.is_on_demand()
            && Arc::make_mut(&mut self.document)
                .analysis
                .ensure_decoded_at(address, 4_096)
        {
            self.cached_code = None;
            self.cached_ssa.clear();
        }
        let analysis = &self.document.analysis;
        let refs = analysis.query_references(
            matches!(args.direction, Direction::Incoming),
            address..=address,
        )?;
        let mut result = args.page.read(refs.iter(), |reference| {
            evidence::reference(analysis, reference)
        })?;
        result["location"] = evidence::location(analysis, address);
        result["total"] = json!(refs.len());
        let cross: Vec<Value> = self
            .workspace
            .cross_xrefs()
            .iter()
            .filter(|x| x.from_addr == address || x.to_addr == address)
            .map(|x| {
                json!({
                    "from_image": self.workspace.image(x.from_image).map(|i| i.meta.name.as_str()).unwrap_or("?"),
                    "from_addr": format!("0x{:X}", x.from_addr),
                    "to_image": self.workspace.image(x.to_image).map(|i| i.meta.name.as_str()).unwrap_or("?"),
                    "to_addr": format!("0x{:X}", x.to_addr),
                    "kind": x.kind.label(),
                    "symbol": x.symbol,
                })
            })
            .collect();
        if !cross.is_empty() {
            result["cross_image_xrefs"] = json!(cross);
        }
        if let Some(ref idx_path) = self.workspace.dsc_index_path
            && let Ok(Some(idx)) = zeus_core::db::DscCrossIndex::open(idx_path)
            && let Ok(edges) =
                idx.edges_for_va(address, matches!(args.direction, Direction::Incoming), 100)
            && !edges.is_empty()
        {
            result["dsc_index_xrefs"] = json!(edges);
        }
        result["scope"] = json!(if analysis.project_index().is_some() {
            "Static references from the project index"
        } else if analysis.is_on_demand() {
            "Static references from decoded code in this mapping"
        } else {
            "Recognized static references in this mapping"
        });
        Ok(result)
    }

    fn call_path(&self, args: CallPathArgs) -> ToolResult {
        let analysis = &self.document.analysis;
        let from_addr = self.resolve(&args.from)?;
        let to_addr = self.resolve(&args.to)?;
        if let (Some(from), Some(to)) = (analysis.function(from_addr), analysis.function(to_addr)) {
            let path = analysis.shortest_call_path(from, to);
            if path.is_some() || self.workspace.dsc_index_path.is_none() {
                let mut result = args.page.read(path.iter().flatten(), |reference| {
                    evidence::reference(analysis, reference)
                })?;
                result["from"] = evidence::function(analysis, from);
                result["to"] = evidence::function(analysis, to);
                result["found"] = json!(path.is_some());
                result["hops"] = json!(path.as_ref().map(Vec::len));
                result["scope"] = json!(if analysis.project_index().is_some() {
                    "Direct calls from the project index"
                } else if analysis.is_on_demand() {
                    "Direct calls from decoded code in this mapping"
                } else {
                    "Recognized direct calls in this mapping"
                });
                return Ok(result);
            }
        }
        if let Some(ref idx_path) = self.workspace.dsc_index_path
            && let Some(idx) = zeus_core::db::DscCrossIndex::open(idx_path)?
        {
            let cross_path = idx.shortest_cross_call_path(from_addr, to_addr, 6, 4096)?;
            let mut result = args
                .page
                .read(cross_path.iter().flatten(), |edge| json!(edge))?;
            result["from"] = json!({"address": format!("0x{from_addr:X}")});
            result["to"] = json!({"address": format!("0x{to_addr:X}")});
            result["found"] = json!(cross_path.is_some());
            result["hops"] = json!(cross_path.as_ref().map(Vec::len));
            result["scope"] = json!("Cross-image calls from the DSC index");
            return Ok(result);
        }
        Err("Start and end at recognized functions.".into())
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
                endian,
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
                            endian,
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
                self.original_bytes = self.document.analysis.bytes.clone();
                self.revision += 1;
                self.cached_code = None;
                self.cached_ssa.clear();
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

    fn apply_calibration_notes(&mut self, entries: &[zeus_analysis::ecu::MapAnnotation]) -> usize {
        let mut grouped = BTreeMap::<u64, std::collections::BTreeSet<&str>>::new();
        for entry in entries {
            if self
                .document
                .analysis
                .layout
                .section(entry.address)
                .is_some()
            {
                grouped
                    .entry(entry.address)
                    .or_default()
                    .insert(&entry.text);
            }
        }
        let mut updates = Vec::new();
        for (address, texts) in grouped {
            let note = self.draft.notes.entry(address).or_default();
            let mut text = note
                .note
                .lines()
                .filter(|line| !line.starts_with(CALIBRATION_PREFIX))
                .collect::<Vec<_>>()
                .join("\n");
            for annotation in texts {
                let clear = usize::from(!text.is_empty());
                if clear + text.len() + CALIBRATION_PREFIX.len() + annotation.len() > 4096 {
                    break;
                }
                if clear > 0 {
                    text.push('\n');
                }
                text.push_str(CALIBRATION_PREFIX);
                text.push_str(annotation);
            }
            if text != note.note {
                note.note.clone_from(&text);
                updates.push((address, text));
            }
        }
        if !updates.is_empty() {
            let log = self.workspace.ensure_collab_log("local");
            for (address, comment) in &updates {
                log.record_local(
                    self.revision,
                    zeus_core::collab::MutationKind::SetComment {
                        address: *address,
                        comment: comment.clone(),
                    },
                );
            }
        }
        updates.len()
    }

    fn show_ssa_calibration_notes(&self, address: u64, result: &mut Value) {
        let Some(function) = self.document.analysis.function(address) else {
            return;
        };
        let mut notes: BTreeMap<_, _> = self
            .draft
            .notes
            .range(function.start..function.end)
            .filter_map(|(&address, note)| Some((address, calibration_note(note)?)))
            .collect();
        if notes.is_empty() {
            return;
        }
        result["calibration_annotations"] = json!(
            notes
                .iter()
                .map(|(&address, text)| json!({
                    "address": format!("0x{address:X}"), "text": text
                }))
                .collect::<Vec<_>>()
        );
        let Some(lines) = result.get_mut("lines").and_then(Value::as_array_mut) else {
            return;
        };
        for line in &mut *lines {
            if let Some(addr) = line["address"]
                .as_str()
                .and_then(|value| evidence::address(value).ok())
                && let Some(note) = notes.remove(&addr)
                && let Some(text) = line["text"].as_str()
            {
                line["text"] = json!(format!("{text} // {note}"));
            }
        }
        if let Some(line) = lines.first_mut()
            && let Some(text) = line["text"].as_str()
            && !notes.is_empty()
        {
            let comments = notes
                .iter()
                .take(8)
                .map(|(&site, note)| format!("// 0x{site:X} {note}"))
                .collect::<Vec<_>>()
                .join("\n");
            line["text"] = json!(format!("{comments}\n{text}"));
        }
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
        let rev = self.revision;
        let label_arg = args.label.clone();
        let text_arg = args.note.clone();
        let bookmark_arg = args.bookmarked;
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
        let log = self.workspace.ensure_collab_log("local");
        if let Some(name) = label_arg {
            log.record_local(
                rev,
                zeus_core::collab::MutationKind::SetSymbolName { address, name },
            );
        }
        if let Some(comment) = text_arg {
            log.record_local(
                rev,
                zeus_core::collab::MutationKind::SetComment { address, comment },
            );
        }
        if let Some(bookmarked) = bookmark_arg {
            log.record_local(
                rev,
                zeus_core::collab::MutationKind::SetBookmark {
                    address,
                    bookmarked,
                },
            );
        }
        Ok(result)
    }

    fn save(&self, folder: &Path, call: u64) -> ToolResult {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let ecu = self.workspace.ecu_ipc_graph().is_some();
        let suffix = if ecu { "zeusdb" } else { "zeus.json" };
        let path = folder.join(format!(
            "zeus-findings-{stamp}-{}-{call}.{suffix}",
            std::process::id()
        ));
        let filename = path
            .to_str()
            .ok_or("The findings path cannot be shared as text.")?;
        let project = self
            .document
            .project(self.draft.focus, self.draft.notes.clone());
        if ecu {
            self.workspace.save_ecu_project(&path, &project)?;
        } else {
            project::save_new(&path, &project)?;
        }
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
        endian: Option<Endian>,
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
