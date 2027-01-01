use super::{
    InputKind, Launch, ToolProfileSet,
    evidence::{self, FunctionView, Page, ToolResult},
    gui_bridge::{GuiAnnotation, GuiBridgeHub},
    suite_tools,
};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeus_analysis::{
    SharedAnalysis,
    analysis::{Analysis, Graph},
    document::{Document, Selection, file_title},
    dsc_loader::DscSession,
    workspace::Workspace,
};
use zeus_core::{
    ByteSource,
    arch::{Architecture, Endian, RawOptions},
    db::{STORE_SCHEMA_VERSION, StoreHeader, StoredDecompiledFn, ZeusDb, ZeusStore},
    patch::PatchLayer,
    project::{self, Annotation},
    workspace::ImageOrigin,
};
use zeus_decompiler::{self as decompiler, Pseudocode, SsaDecompileResult};
use zeus_firmware::Mapping;
use zeus_types::TypeLibrary;

#[derive(Clone, Copy)]
enum OpenMode {
    Eager,
    Lazy,
    Export,
}

const HISTORY_LENGTH: usize = 24;
const MAX_OPEN_TARGETS: usize = 16;
const MAX_DRAFTS: usize = 16;
pub(crate) const MAX_DECOMPILE_BATCH: usize = 16;

fn compute_profile() -> &'static zeus_core::HostComputeProfile {
    static PROFILE: OnceLock<zeus_core::HostComputeProfile> = OnceLock::new();
    PROFILE.get_or_init(zeus_core::HostComputeProfile::detect)
}

fn shared_batch_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = compute_profile().default_workers.clamp(1, 16);
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|i| format!("zeus-batch-{i}"))
            .build()
            .ok()
    })
    .as_ref()
}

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
struct SerializedDecompilation(Arc<RawValue>);

impl Serialize for SerializedDecompilation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

struct CachedDecompilation {
    address: u64,
    fold_arc: bool,
    has_value_flow: bool,
    result: SsaDecompileResult,
    summary: Mutex<Option<SerializedDecompilation>>,
}

pub struct Session {
    launch: Launch,
    cases: BTreeMap<String, Case>,
    case_lru: VecDeque<String>,
    active_id: Option<String>,
    next_call: AtomicU64,
    history: VecDeque<Run>,
    gui_bridge: Option<Arc<GuiBridgeHub>>,
    gui_bridge_error: Option<String>,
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
    source_path: Option<PathBuf>,
    document: Arc<Document>,
    workspace: Workspace,
    dsc: Option<Arc<DscSession>>,
    original_bytes: ByteSource,
    original: Selection,
    revision: u64,
    draft: Draft,
    drafts: VecDeque<(Selection, Draft)>,
    cached_code: Mutex<Option<(u64, Result<Pseudocode, &'static str>)>>,
    cached_ssa: Mutex<VecDeque<Arc<CachedDecompilation>>>,
    types: TypeLibrary,
    saved_types: Option<String>,
    patches: PatchLayer,
    dump_session: Option<zeus_dynamic::DumpDebugSession>,
    ttd_session: Option<zeus_dynamic::TimeTravelSession>,
    streaming_ttd: Option<zeus_dynamic::StreamingTtdSession>,
    project_path: Option<PathBuf>,
    is_fast_lazy: bool,
    packs_dir: Option<PathBuf>,
    packs_loaded: bool,
}

fn is_lazy_capable_tool(name: &str) -> bool {
    matches!(
        name,
        "zeus_decompile_ssa"
            | "zeus_decompile_ssa_batch"
            | "zeus_triage"
            | "zeus_certify"
            | "zeus_function"
            | "zeus_bytes"
            | "zeus_overview"
            | "zeus_status"
            | "zeus_note"
            | "zeus_types"
            | "zeus_banks"
            | "zeus_map_bank"
    )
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

pub(crate) fn status_to_store_code(status: decompiler::DecompileStatus) -> u8 {
    match status {
        decompiler::DecompileStatus::Complete => 0,
        decompiler::DecompileStatus::Partial => 1,
        decompiler::DecompileStatus::BudgetExceeded => 2,
    }
}

pub(crate) fn store_code_to_status(code: u8) -> &'static str {
    match code {
        0 => "complete",
        1 => "partial",
        2 => "budget_exceeded",
        _ => "error",
    }
}

pub(crate) fn count_goto_words(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"goto" {
            let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let right_ok = i + 4 == bytes.len()
                || !(bytes[i + 4].is_ascii_alphanumeric() || bytes[i + 4] == b'_');
            if left_ok && right_ok {
                count += 1;
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    count
}

pub(crate) fn parse_va_or_resolve_store(
    store: &ZeusStore,
    loc: &str,
) -> Result<Option<u64>, String> {
    let trimmed = loc.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return evidence::address(trimmed).map(Some);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let va = trimmed
            .parse::<u64>()
            .map_err(|_| format!("Invalid address '{trimmed}'."))?;
        return Ok(Some(va));
    }
    store.resolve_function_by_name(trimmed)
}

pub(crate) fn build_store_header(analysis: &Analysis, sweep_complete: bool) -> StoreHeader {
    StoreHeader {
        schema_version: STORE_SCHEMA_VERSION,
        sha256: analysis.hash.clone(),
        arch: analysis.layout.architecture.label().to_owned(),
        format: analysis.layout.format.to_owned(),
        bits: analysis.layout.bits,
        endian: match analysis.layout.endian {
            Endian::Little => 0,
            Endian::Big => 1,
        },
        function_count: analysis.functions.len() as u64,
        string_count: analysis.strings.len() as u64,
        xref_count: analysis.outgoing(0, u64::MAX).len() as u64,
        sweep_complete,
    }
}

pub(crate) fn persist_ssa_result_to_store(
    store_dir: &Path,
    input_path: Option<&Path>,
    analysis: &Analysis,
    address: u64,
    result: &SsaDecompileResult,
    elapsed_ms: u64,
) {
    let Some(func) = analysis.function(address) else {
        return;
    };
    let Ok(store) = ZeusStore::open_or_create(store_dir, input_path, &analysis.hash) else {
        return;
    };
    if matches!(store.read_header(), Ok(None)) {
        let _ = store.write_header(&build_store_header(analysis, false));
    }
    let c_code = result.pseudocode.text(&func.name);
    let rec = StoredDecompiledFn {
        va: func.start,
        name: func.name.clone(),
        size: func.end.saturating_sub(func.start),
        status: status_to_store_code(result.status),
        elapsed_ms: u32::try_from(elapsed_ms).unwrap_or(u32::MAX),
        line_count: u32::try_from(result.pseudocode.lines.len()).unwrap_or(u32::MAX),
        goto_count: u32::try_from(count_goto_words(&c_code)).unwrap_or(u32::MAX),
        note: result.budget_reason.clone().unwrap_or_default(),
        signature: result.signature.clone(),
        c_code,
    };
    let summary = zeus_decompiler::extract_interproc_summary(analysis, result, func.start);
    let _ = store.write_single_decompiled(&rec, Some(&summary));
}

fn is_default_store_decompile_args(args: &suite_tools::DecompileSsaArgs) -> bool {
    args.memory_page.is_none()
        && args.hir_page.is_none()
        && args.expression_page.is_none()
        && args.exception_page.is_none()
        && args.range_page.is_none()
        && args.virtual_page.is_none()
        && args.provenance_page.is_none()
        && args.provenance_mode.unwrap_or_default() == suite_tools::ProvenanceMode::Compact
        && args.type_pack.is_none()
        && args.svd_path.is_none()
        && args.a2l_path.is_none()
        && !args.autosar_types
        && !args.deobfuscate.unwrap_or(false)
        && args.smt_solver.is_none()
        && args.fold_arc.unwrap_or(true)
}

fn cached_decompile_ssa_json(rec: &StoredDecompiledFn) -> Value {
    let after_sig = rec
        .c_code
        .strip_prefix(&rec.signature)
        .map(|s| s.strip_prefix('\n').unwrap_or(s))
        .unwrap_or(&rec.c_code);
    let body = after_sig
        .strip_suffix("\n}\n")
        .or_else(|| after_sig.strip_suffix("\n}"))
        .or_else(|| after_sig.strip_suffix("}\n"))
        .or_else(|| after_sig.strip_suffix('}'))
        .unwrap_or(after_sig);
    let lines: Vec<Value> = if body.is_empty() {
        Vec::new()
    } else {
        body.lines()
            .enumerate()
            .map(|(i, text)| {
                json!({
                    "line": i + 1,
                    "needs_review": false,
                    "text": text,
                })
            })
            .collect()
    };
    json!({
        "address": format!("0x{:X}", rec.va),
        "function": rec.name,
        "signature": rec.signature,
        "lines": lines,
        "status": store_code_to_status(rec.status),
        "origin": "store",
        "store_hit": true,
    })
}

struct Draft {
    focus: u64,
    notes: BTreeMap<u64, Annotation>,
}

impl Session {
    pub fn new(launch: Launch) -> Self {
        let (gui_bridge, gui_bridge_error) = match launch.effective_gui_socket() {
            Some(path) => match GuiBridgeHub::bind(&path) {
                Ok(hub) => (Some(Arc::new(hub)), None),
                Err(err) => (None, Some(err)),
            },
            None => (None, None),
        };
        Self {
            launch,
            cases: BTreeMap::new(),
            case_lru: VecDeque::new(),
            active_id: None,
            next_call: AtomicU64::new(1),
            history: VecDeque::new(),
            gui_bridge,
            gui_bridge_error,
        }
    }

    fn sync_incoming_gui_annotations(&mut self) {
        let Some(hub) = self.gui_bridge.as_ref() else {
            return;
        };
        let incoming = hub.drain_incoming_annotations();
        if incoming.is_empty() {
            return;
        }
        let Some(case) = self.active_case_mut() else {
            return;
        };
        let mut modified = false;
        for ann in incoming {
            if case.document.analysis.layout.section(ann.address).is_none() {
                continue;
            }
            let entry = case.draft.notes.entry(ann.address).or_default();
            entry.label = ann.label.clone();
            entry.note = ann.note.clone();
            entry.bookmarked = ann.bookmarked;
            if entry.is_empty() {
                case.draft.notes.remove(&ann.address);
            }
            if !ann.label.is_empty() {
                let label = ann.label.clone();
                case.with_primary_analysis_mut(|analysis| {
                    analysis.rename_symbol(ann.address, label);
                });
            }
            modified = true;
        }
        if modified {
            case.clear_caches();
        }
    }

    pub fn profiles(&self) -> ToolProfileSet {
        self.launch.tools
    }

    pub fn is_tool_enabled(&self, name: &str) -> bool {
        self.launch.tools.contains_tool(name)
    }

    pub fn can_save(&self) -> bool {
        self.launch.output_dir.is_some()
    }

    fn active_case(&self) -> Option<&Case> {
        let id = self.active_id.as_deref()?;
        self.cases.get(id)
    }

    fn active_case_mut(&mut self) -> Option<&mut Case> {
        let id = self.active_id.clone()?;
        self.cases.get_mut(&id)
    }

    fn touch_case_lru(&mut self, id: &str) {
        if let Some(pos) = self.case_lru.iter().position(|k| k == id) {
            self.case_lru.remove(pos);
        }
        self.case_lru.push_back(id.to_owned());
    }

    fn insert_case(&mut self, id: String, case: Case) {
        if !self.cases.contains_key(&id) {
            while self.cases.len() >= MAX_OPEN_TARGETS {
                let Some(evict) = self.case_lru.pop_front() else {
                    break;
                };
                if Some(evict.as_str()) == self.active_id.as_deref() {
                    self.case_lru.push_back(evict);
                    if self.case_lru.len() <= 1 {
                        break;
                    }
                    continue;
                }
                self.cases.remove(&evict);
            }
        }
        self.cases.insert(id.clone(), case);
        self.touch_case_lru(&id);
        self.active_id = Some(id);
    }

    fn ensure_primary_case(
        &mut self,
        mode: OpenMode,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<(), String> {
        if self.active_id.is_none() {
            let case = Case::open_with_mode(&self.launch, mode, stage)?;
            self.insert_case("primary".into(), case);
        }
        Ok(())
    }

    pub(crate) fn ensure_loaded_lazy(&mut self) -> Result<(), String> {
        if self.active_id.is_none() && self.launch.input.is_some() {
            self.ensure_primary_case(OpenMode::Lazy, &mut |_| {})?;
        }
        Ok(())
    }

    pub(crate) fn identity(&self) -> Option<Value> {
        self.active_case().map(Case::identity)
    }

    pub(crate) fn mapping_revision(&self) -> Option<u64> {
        self.active_case().map(|case| case.revision)
    }

    fn status_payload(&self) -> Value {
        let active = self.active_case();
        let open_targets: Vec<Value> = self
            .cases
            .iter()
            .map(|(id, c)| {
                json!({
                    "target_id": id,
                    "active": self.active_id.as_deref() == Some(id.as_str()),
                    "path": c.source_path.as_ref().map(|p| p.display().to_string()),
                    "sha256": c.document.analysis.hash,
                    "format": c.document.analysis.layout.format,
                    "architecture": c.document.analysis.layout.architecture,
                    "mapping_revision": c.revision,
                })
            })
            .collect();
        json!({
            "artifact": active.map(Case::identity),
            "active_target": self.active_id,
            "open_targets": open_targets,
            "input": active
                .and_then(|c| c.source_path.as_deref())
                .or(self.launch.input.as_deref())
                .map(file_title),
            "loaded": active.is_some(),
            "can_save_findings": self.can_save(),
            "store": self.launch.effective_store_dir().map(|p| json!({
                "path": p.display().to_string(),
                "active": true
            })),
            "recent_calls": self.history
        })
    }

    fn try_warm_store_decompile(&self, arguments: &Value) -> Option<Result<Value, String>> {
        if self.active_case().is_some() || self.launch.project().is_some() {
            return None;
        }
        let store_dir = self.launch.effective_store_dir()?;
        let input = self.launch.input.as_deref()?;
        if project::is_zeusdb(input) {
            return None;
        }
        let args: suite_tools::DecompileSsaArgs = inputs(arguments.clone()).ok()?;
        if !is_default_store_decompile_args(&args) {
            return None;
        }
        let store = ZeusStore::open_warm_for_path(&store_dir, input).ok()??;
        let va = parse_va_or_resolve_store(&store, &args.location).ok()??;
        let rec = store.read_decompiled(va).ok()??;
        Some(Ok(cached_decompile_ssa_json(&rec)))
    }

    pub(crate) fn call_read_only_with_cancel(
        &self,
        name: &str,
        arguments: Value,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Option<Result<SessionReply, String>> {
        if name == "zeus_status" {
            return Some(
                inputs::<Empty>(arguments).map(|_| SessionReply::Json(self.status_payload())),
            );
        }
        if name == "zeus_open" {
            let args: OpenArgs = match inputs(arguments) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            if args.action == "list" {
                let status = self.status_payload();
                return Some(Ok(SessionReply::Json(json!({
                    "action": "list",
                    "active_target": status["active_target"],
                    "targets": status["open_targets"],
                }))));
            }
            return None;
        }
        if name == "zeus_decompile_ssa"
            && self.active_case().is_none()
            && let Some(res) = self.try_warm_store_decompile(&arguments)
        {
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            return Some(res.map(|mut val| {
                val["artifact"] = Value::Null;
                val["call"] = json!(call);
                SessionReply::Json(val)
            }));
        }
        if name == "zeus_debug_info" {
            return Some(
                inputs::<Empty>(arguments)
                    .and_then(|_| suite_tools::run_debug_info())
                    .map(SessionReply::Json),
            );
        }
        let case = self.active_case()?;
        if name == "zeus_dsc" {
            let args: suite_tools::DscArgs = match inputs(arguments) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let res = case.dsc_read_only(args)?;
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            return Some(res.map(|mut val| {
                val["artifact"] = case.identity();
                val["call"] = json!(call);
                SessionReply::Json(val)
            }));
        }
        if case.is_fast_lazy && !is_lazy_capable_tool(name) {
            return None;
        }
        if name == "zeus_decompile_ssa_batch" {
            let args: DecompileBatchArgs = match inputs(arguments) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            return case
                .decompile_ssa_batch_read_only(args, call, cancel)
                .map(|r| r.map(SessionReply::DecompileBatch));
        }
        if name == "zeus_decompile_ssa" {
            let args: suite_tools::DecompileSsaArgs = match inputs(arguments) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let address = match case.resolve(&args.location) {
                Ok(addr) => addr,
                Err(e) => return Some(Err(e)),
            };
            let res = case.decompile_ssa_read_only(address, args, cancel)?;
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            return Some(res.map(|mut val| {
                val["artifact"] = case.identity();
                val["call"] = json!(call);
                SessionReply::Json(val)
            }));
        }
        if name == "zeus_function" {
            let args: FunctionArgs = match inputs(arguments) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let res = case.function_read_only(args)?;
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            return Some(res.map(|mut val| {
                val["artifact"] = case.identity();
                val["call"] = json!(call);
                SessionReply::Json(val)
            }));
        }
        let res = match name {
            "zeus_overview" => inputs::<Empty>(arguments)
                .map(|_| evidence::overview(&case.document, case.draft.focus)),
            "zeus_triage" => inputs::<Empty>(arguments).map(|_| {
                let label = case
                    .source_path
                    .as_deref()
                    .or(self.launch.input.as_deref())
                    .map(file_title)
                    .unwrap_or_else(|| "binary".into());
                crate::triage::triage_analysis(&case.document.analysis, &label).to_bounded_json()
            }),
            "zeus_certify" => {
                if case.is_fast_lazy {
                    return None;
                }
                inputs::<CertifyArgs>(arguments).and_then(|a| {
                    crate::certify::run_certify_mcp(
                        &case.document.analysis,
                        case.source_path.as_deref(),
                        Some(&case.types),
                        &a.location,
                        a.count.unwrap_or(20),
                        a.steps.unwrap_or(50_000),
                        a.workers.as_deref(),
                        a.unsafe_host_exec.unwrap_or(false),
                        a.oracle.as_deref(),
                        a.max_functions,
                        a.timeout_ms,
                    )
                })
            }
            "zeus_list" => {
                inputs(arguments).and_then(|a| evidence::list(&case.document, &case.draft.notes, a))
            }
            "zeus_artifact" => {
                inputs(arguments).and_then(|a| evidence::artifact(&case.document, a))
            }
            "zeus_bytes" => {
                inputs(arguments).and_then(|a| evidence::bytes(&case.document.analysis, a))
            }
            "zeus_call_path" => inputs(arguments).and_then(|a| case.call_path(a)),
            "zeus_yara" => inputs(arguments).and_then(|a| suite_tools::run_yara(&case.document, a)),
            "zeus_banks" => {
                inputs::<Empty>(arguments).and_then(|_| suite_tools::run_banks(&case.document))
            }
            "zeus_references" => match inputs::<ReferencesArgs>(arguments) {
                Ok(args) => {
                    if matches!(args.direction, Direction::Outgoing)
                        && case.document.analysis.project_index().is_none()
                        && case.document.analysis.is_on_demand()
                    {
                        return None;
                    }
                    case.references_read_only(args)
                }
                Err(e) => Err(e),
            },
            _ => return None,
        };
        Some(res.map(|mut val| {
            let call = self.next_call.fetch_add(1, Ordering::Relaxed);
            val["artifact"] = case.identity();
            val["call"] = json!(call);
            SessionReply::Json(val)
        }))
    }

    pub(crate) fn open_document(
        &mut self,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Document>, String> {
        if self.active_id.is_none() {
            let case = Case::open(&self.launch, stage)?;
            self.insert_case("primary".into(), case);
        }
        Ok(Arc::clone(
            &self.active_case().expect("case opened").document,
        ))
    }

    pub(crate) fn open_document_lazy(
        &mut self,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Document>, String> {
        self.ensure_primary_case(OpenMode::Lazy, stage)?;
        Ok(Arc::clone(
            &self.active_case().expect("case opened").document,
        ))
    }

    pub(crate) fn open_document_for_export(
        &mut self,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Document>, String> {
        self.ensure_primary_case(OpenMode::Export, stage)?;
        Ok(Arc::clone(
            &self.active_case().expect("case opened").document,
        ))
    }

    pub(crate) fn reopen_document_eager(
        &mut self,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Document>, String> {
        let case = Case::open(&self.launch, stage)?;
        self.insert_case("primary".into(), case);
        Ok(Arc::clone(
            &self.active_case().expect("case opened").document,
        ))
    }

    pub(crate) fn call(
        &mut self,
        name: &str,
        arguments: Value,
        progress: &mut dyn FnMut(&'static str),
    ) -> Result<SessionReply, String> {
        self.call_with_cancel(name, arguments, None, progress)
    }

    pub fn call_json(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        self.call(name, arguments, &mut |_| {})
            .and_then(SessionReply::into_value)
    }

    pub(crate) fn call_with_cancel(
        &mut self,
        name: &str,
        arguments: Value,
        cancel: Option<Arc<AtomicBool>>,
        progress: &mut dyn FnMut(&'static str),
    ) -> Result<SessionReply, String> {
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Request cancelled.".into());
        }
        if name == "zeus_status" {
            inputs::<Empty>(arguments)?;
            return Ok(SessionReply::Json(self.status_payload()));
        }
        let call = self.next_call.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        let mut stages = Vec::new();
        let mut current = None;
        let result = if name == "zeus_decompile_ssa"
            && self.active_case().is_none()
            && let Some(hit) = self.try_warm_store_decompile(&arguments)
        {
            hit.map(SessionReply::Json)
        } else {
            self.execute(name, arguments, call, cancel, &mut |stage| {
                finish_stage(&mut stages, current.take());
                progress(stage);
                current = Some((stage, Instant::now()));
            })
        };
        finish_stage(&mut stages, current);
        if self.history.len() == HISTORY_LENGTH {
            self.history.pop_front();
        }
        self.history.push_back(Run {
            call,
            tool: name.into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            mapping_revision: self.active_case().map(|case| case.revision),
            stages,
            error: result.as_ref().err().cloned(),
        });
        result.map(|mut result| {
            if let SessionReply::Json(value) = &mut result {
                value["artifact"] = self.active_case().map_or(Value::Null, Case::identity);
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
        cancel: Option<Arc<AtomicBool>>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<SessionReply, String> {
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Request cancelled.".into());
        }
        if name == "zeus_save_findings" && !self.can_save() {
            return Err("Choose a findings folder in AI access settings to save a project.".into());
        }
        self.sync_incoming_gui_annotations();
        if name == "zeus_open" {
            return self
                .manage_open(inputs(arguments)?, stage)
                .map(SessionReply::Json);
        }
        if name == "zeus_gui_session" {
            return self
                .manage_gui_session(inputs(arguments)?, stage)
                .map(SessionReply::Json);
        }
        if let Some(reply) = self.execute_standalone(name, &arguments, stage) {
            return reply.map(SessionReply::Json);
        }
        self.ensure_primary_case(
            if is_lazy_capable_tool(name) {
                OpenMode::Lazy
            } else {
                OpenMode::Eager
            },
            stage,
        )?;
        self.sync_incoming_gui_annotations();
        let active_id = self.active_id.clone().expect("active target set");
        self.touch_case_lru(&active_id);
        let store_dir = self.launch.effective_store_dir();
        let output_dir = self.launch.output_dir.clone();
        let case = self.cases.get_mut(&active_id).expect("case was opened");
        if case.is_fast_lazy && !is_lazy_capable_tool(name) {
            case.ensure_full_analysis(stage);
        }
        if name == "zeus_decompile_ssa_batch" {
            stage("decompile_ssa_batch");
            case.ensure_external_packs_loaded();
            return case
                .decompile_ssa_batch(inputs(arguments)?, call, cancel)
                .map(SessionReply::DecompileBatch);
        }
        let reply = match crate::dispatch::classify_tool(name) {
            crate::dispatch::ToolDomain::CoreNavigation => Self::execute_core(
                case,
                case.source_path.clone().as_deref(),
                output_dir.as_deref(),
                call,
                name,
                arguments,
                stage,
            ),
            crate::dispatch::ToolDomain::Decompilation
            | crate::dispatch::ToolDomain::SignaturesAndTypes => {
                let src = case.source_path.clone();
                let proj = case.project_path.clone();
                Self::execute_analysis_and_decompile(
                    case,
                    src.as_deref(),
                    proj.as_deref(),
                    store_dir.as_deref(),
                    name,
                    arguments,
                    cancel,
                    stage,
                )
            }
            crate::dispatch::ToolDomain::DynamicAndEmulation
            | crate::dispatch::ToolDomain::FirmwareAndEcu
            | crate::dispatch::ToolDomain::ManagedAndMobile
            | crate::dispatch::ToolDomain::CollabAndPlugins
            | crate::dispatch::ToolDomain::WorkspaceAndDsc => {
                Self::execute_domain_suites(case, name, arguments, stage)
            }
        }?;
        if name == "zeus_note"
            && let Some(hub) = self.gui_bridge.as_ref()
        {
            let focus = case.draft.focus;
            let note = case.draft.notes.get(&focus).cloned().unwrap_or_default();
            hub.send_sync_annotation(GuiAnnotation {
                address: focus,
                label: note.label,
                note: note.note,
                bookmarked: note.bookmarked,
                author: "agent".into(),
            });
        }
        Ok(SessionReply::Json(reply))
    }

    fn manage_gui_session(
        &mut self,
        args: GuiSessionArgs,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        self.sync_incoming_gui_annotations();
        let socket_path = self
            .gui_bridge
            .as_ref()
            .map(|h| h.socket_path().display().to_string());
        let connected = self.gui_bridge.as_ref().is_some_and(|h| h.is_connected());

        match args.action.as_str() {
            "session_info" => {
                let hub = self.gui_bridge.as_ref();
                let snap = hub.and_then(|h| h.latest_snapshot());
                let client = hub
                    .and_then(|h| h.client_info())
                    .map(|(name, pid)| json!({ "client": name, "pid": pid }));
                Ok(json!({
                    "action": "session_info",
                    "connected": connected,
                    "socket_path": socket_path,
                    "bind_error": self.gui_bridge_error,
                    "client": client,
                    "snapshot": snap,
                    "active_target": self.active_id,
                }))
            }
            "get_selection" => {
                let Some(hub) = self.gui_bridge.as_ref() else {
                    return Ok(json!({
                        "action": "get_selection",
                        "connected": false,
                        "reason": self.gui_bridge_error.as_deref().unwrap_or(
                            "No live zeus-ui bridge attached. Start zeus-headless with --gui-socket PATH."
                        ),
                    }));
                };
                let snap = if hub.is_connected() {
                    hub.request_snapshot_sync(Duration::from_millis(150))
                } else {
                    hub.latest_snapshot()
                };
                Ok(json!({
                    "action": "get_selection",
                    "connected": hub.is_connected(),
                    "socket_path": socket_path,
                    "snapshot": snap,
                }))
            }
            "show_in_gui" => {
                let Some(hub) = self.gui_bridge.as_ref().map(Arc::clone) else {
                    return Err(self.gui_bridge_error.clone().unwrap_or_else(|| {
                        "No live zeus-ui bridge attached. Start zeus-headless with --gui-socket PATH.".into()
                    }));
                };
                let loc = args
                    .location
                    .as_deref()
                    .ok_or("Provide `location` for action='show_in_gui'.")?;
                let addr = if self.active_case().is_some() || self.launch.input.is_some() {
                    self.ensure_primary_case(OpenMode::Lazy, stage)?;
                    self.active_case().expect("active case").resolve(loc)?
                } else {
                    evidence::address(loc)?
                };
                let delivered = hub.send_show_in_gui(addr, args.view.clone());
                let snap = if delivered > 0 {
                    hub.request_snapshot_sync(Duration::from_millis(150))
                } else {
                    hub.latest_snapshot()
                };
                Ok(json!({
                    "action": "show_in_gui",
                    "address": evidence::hex(addr),
                    "view": args.view,
                    "delivered": delivered,
                    "connected": hub.is_connected(),
                    "snapshot": snap,
                }))
            }
            "rename" | "comment" => {
                let loc = args
                    .location
                    .as_deref()
                    .ok_or("Provide `location` for rename/comment action.")?;
                if args.label.is_none() && args.note.is_none() && args.bookmarked.is_none() {
                    return Err("Supply `label`, `note`, or `bookmarked`.".into());
                }
                if self.active_case().is_some() || self.launch.input.is_some() {
                    self.ensure_primary_case(OpenMode::Lazy, stage)?;
                }
                let addr = if let Some(case) = self.active_case_mut() {
                    let resolved = case.resolve(loc)?;
                    let note_args = NoteArgs {
                        revision: case.revision,
                        location: evidence::hex(resolved),
                        label: args.label.clone(),
                        note: args.note.clone(),
                        bookmarked: args.bookmarked,
                    };
                    let _ = case.note(note_args)?;
                    resolved
                } else {
                    evidence::address(loc)?
                };
                let stored = self
                    .active_case()
                    .and_then(|c| c.draft.notes.get(&addr))
                    .cloned()
                    .unwrap_or_else(|| Annotation {
                        label: args.label.clone().unwrap_or_default(),
                        note: args.note.clone().unwrap_or_default(),
                        bookmarked: args.bookmarked.unwrap_or(false),
                    });
                let author = args.author.unwrap_or_else(|| "agent".into());
                let delivered = self.gui_bridge.as_ref().map_or(0, |hub| {
                    hub.send_sync_annotation(GuiAnnotation {
                        address: addr,
                        label: stored.label.clone(),
                        note: stored.note.clone(),
                        bookmarked: stored.bookmarked,
                        author: author.clone(),
                    })
                });
                Ok(json!({
                    "action": args.action,
                    "address": evidence::hex(addr),
                    "label": stored.label,
                    "note": stored.note,
                    "bookmarked": stored.bookmarked,
                    "author": author,
                    "delivered": delivered,
                    "connected": connected,
                }))
            }
            "sync_annotations" => {
                let author = args.author.unwrap_or_else(|| "agent".into());
                let mut pushed = 0usize;
                if let (Some(hub), Some(case)) = (self.gui_bridge.as_ref(), self.active_case()) {
                    for (&addr, ann) in &case.draft.notes {
                        pushed += hub.send_sync_annotation(GuiAnnotation {
                            address: addr,
                            label: ann.label.clone(),
                            note: ann.note.clone(),
                            bookmarked: ann.bookmarked,
                            author: author.clone(),
                        });
                    }
                }
                Ok(json!({
                    "action": "sync_annotations",
                    "connected": connected,
                    "socket_path": socket_path,
                    "pushed": pushed,
                    "annotation_count": self.active_case().map_or(0, |c| c.draft.notes.len()),
                }))
            }
            other => Err(format!(
                "Unknown zeus_gui_session action '{other}'. Use 'session_info', 'show_in_gui', 'get_selection', 'rename', 'comment', or 'sync_annotations'."
            )),
        }
    }

    fn manage_open(&mut self, args: OpenArgs, stage: &mut dyn FnMut(&'static str)) -> ToolResult {
        match args.action.as_str() {
            "list" => {
                let status = self.status_payload();
                Ok(json!({
                    "action": "list",
                    "active_target": status["active_target"],
                    "targets": status["open_targets"],
                }))
            }
            "switch" => {
                let wanted = args
                    .target_id
                    .as_deref()
                    .or(args.path.as_deref())
                    .ok_or("Provide `target_id` or `path` for action='switch'.")?;
                let matched = if self.cases.contains_key(wanted) {
                    Some(wanted.to_owned())
                } else {
                    let wanted_canon = std::fs::canonicalize(wanted).ok();
                    self.cases.iter().find_map(|(id, case)| {
                        let p = case.source_path.as_deref()?;
                        if p.to_str() == Some(wanted)
                            || (wanted_canon.is_some()
                                && std::fs::canonicalize(p).ok() == wanted_canon)
                        {
                            Some(id.clone())
                        } else {
                            None
                        }
                    })
                };
                let Some(id) = matched else {
                    return Err(format!("No open target matching '{wanted}'."));
                };
                self.active_id = Some(id.clone());
                self.touch_case_lru(&id);
                Ok(json!({
                    "action": "switch",
                    "target_id": id,
                    "active": true,
                    "open_targets_count": self.cases.len(),
                }))
            }
            "close" => {
                let id = args
                    .target_id
                    .or_else(|| self.active_id.clone())
                    .ok_or("No open target to close.")?;
                if self.cases.remove(&id).is_none() {
                    return Err(format!("Target '{id}' is not open."));
                }
                if let Some(pos) = self.case_lru.iter().position(|k| k == &id) {
                    self.case_lru.remove(pos);
                }
                if self.active_id.as_deref() == Some(id.as_str()) {
                    self.active_id = self.case_lru.back().cloned();
                }
                Ok(json!({
                    "action": "close",
                    "closed": id,
                    "active_target": self.active_id,
                    "open_targets_count": self.cases.len(),
                }))
            }
            "open" => {
                let path_str = args
                    .path
                    .as_deref()
                    .ok_or("Provide `path` for action='open'.")?;
                let path = PathBuf::from(path_str);
                let kind = match args.kind.as_deref().unwrap_or("auto") {
                    "auto" => InputKind::Auto,
                    "file" => InputKind::File,
                    "project" => InputKind::Project,
                    "firmware" => InputKind::Firmware,
                    other => return Err(format!("Unknown kind '{other}'.")),
                };
                let raw = args.raw.as_deref().map(super::parse_raw_flag).transpose()?;
                let packs_override = args
                    .packs_dir
                    .as_deref()
                    .map(PathBuf::from)
                    .or_else(|| self.launch.packs_dir.clone());
                let canon = std::fs::canonicalize(&path).ok();
                if args.target_id.is_none()
                    && let Some(existing) = self.cases.iter().find_map(|(id, c)| {
                        let cp = c.source_path.as_deref()?;
                        if cp == path.as_path()
                            || (canon.is_some() && std::fs::canonicalize(cp).ok() == canon)
                        {
                            Some(id.clone())
                        } else {
                            None
                        }
                    })
                    && raw.is_none()
                    && kind == InputKind::Auto
                {
                    self.active_id = Some(existing.clone());
                    self.touch_case_lru(&existing);
                    let overview = {
                        let case = self.cases.get(&existing).expect("existing case");
                        evidence::overview(&case.document, case.draft.focus)
                    };
                    return Ok(json!({
                        "action": "open",
                        "reused": true,
                        "target_id": existing,
                        "active": true,
                        "open_targets_count": self.cases.len(),
                        "overview": overview,
                    }));
                }

                let target_id = if let Some(tid) = args.target_id {
                    tid
                } else {
                    let base = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("target")
                        .to_owned();
                    if !self.cases.contains_key(&base) {
                        base
                    } else {
                        let mut n = 2usize;
                        loop {
                            let cand = format!("{base}#{n}");
                            if !self.cases.contains_key(&cand) {
                                break cand;
                            }
                            n += 1;
                        }
                    }
                };

                let sub_launch = Launch {
                    input: Some(path),
                    kind,
                    raw,
                    output_dir: self.launch.output_dir.clone(),
                    store: self.launch.store.clone(),
                    use_cache: self.launch.use_cache,
                    tools: self.launch.tools,
                    gui_socket: None,
                    max_message_bytes: self.launch.max_message_bytes,
                    packs_dir: packs_override,
                };
                stage("open_target");
                let case = Case::open_with_mode(&sub_launch, OpenMode::Lazy, stage)?;
                let overview = evidence::overview(&case.document, case.draft.focus);
                self.insert_case(target_id.clone(), case);
                Ok(json!({
                    "action": "open",
                    "reused": false,
                    "target_id": target_id,
                    "active": true,
                    "open_targets_count": self.cases.len(),
                    "overview": overview,
                }))
            }
            other => Err(format!(
                "Unknown zeus_open action '{other}'. Use 'open', 'switch', 'list', or 'close'."
            )),
        }
    }

    fn execute_standalone(
        &self,
        name: &str,
        arguments: &Value,
        stage: &mut dyn FnMut(&'static str),
    ) -> Option<ToolResult> {
        match name {
            "zeus_ecu"
                if arguments["action"]
                    .as_str()
                    .is_some_and(crate::ecu_tools::standalone_soc_action) =>
            {
                stage("inspect_ecu_artifacts");
                Some(
                    inputs(arguments.clone())
                        .and_then(|a| crate::ecu_tools::run_ecu_soc_tool(None, a)),
                )
            }
            "zeus_ecu"
                if self.launch.input.is_none()
                    && matches!(
                        arguments["action"].as_str(),
                        Some(
                            "parse_bus"
                                | "mdf4_channels"
                                | "frame_re"
                                | "flash_inspect"
                                | "qnx_inspect"
                                | "aaos_inspect"
                                | "adaptive_inspect"
                                | "sdv_graph"
                        )
                    ) =>
            {
                stage("decode_bus_capture");
                Some(
                    inputs(arguments.clone()).and_then(|a| crate::ecu_tools::run_ecu_tool(None, a)),
                )
            }
            "zeus_sleigh_compile" => {
                stage("compile_sleigh_spec");
                Some(inputs(arguments.clone()).and_then(suite_tools::run_sleigh_compile))
            }
            "zeus_debug_info" => {
                stage("query_debug_backend");
                Some(inputs::<Empty>(arguments.clone()).and_then(|_| suite_tools::run_debug_info()))
            }
            "zeus_debug_gdb" => {
                stage("inspect_gdb_stub");
                Some(inputs(arguments.clone()).and_then(suite_tools::run_debug_gdb))
            }
            _ => None,
        }
    }

    fn execute_core(
        case: &mut Case,
        input_path: Option<&Path>,
        output_dir: Option<&Path>,
        call: u64,
        name: &str,
        arguments: Value,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        match name {
            "zeus_overview" => {
                inputs::<Empty>(arguments)?;
                stage("summarize_coverage");
                Ok(evidence::overview(&case.document, case.draft.focus))
            }
            "zeus_triage" => {
                inputs::<Empty>(arguments)?;
                stage("triage_binary");
                let label = input_path
                    .map(file_title)
                    .unwrap_or_else(|| "binary".into());
                Ok(
                    crate::triage::triage_analysis(&case.document.analysis, &label)
                        .to_bounded_json(),
                )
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
                case.save(output_dir.expect("configured output"), call)
            }
            _ => Err("Unknown tool.".into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_analysis_and_decompile(
        case: &mut Case,
        input_path: Option<&Path>,
        project_path: Option<&Path>,
        store_dir: Option<&Path>,
        name: &str,
        arguments: Value,
        cancel: Option<Arc<AtomicBool>>,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        match name {
            "zeus_certify" => {
                stage("certify_c_execution");
                let args: CertifyArgs = inputs(arguments)?;
                if args.location.trim().eq_ignore_ascii_case("all") {
                    if case.is_fast_lazy {
                        case.ensure_full_analysis(stage);
                    }
                } else if let Ok(va) =
                    crate::certify::resolve_location_va(&case.document.analysis, &args.location)
                {
                    case.prepare_function(va);
                }
                crate::certify::run_certify_mcp(
                    &case.document.analysis,
                    input_path,
                    Some(&case.types),
                    &args.location,
                    args.count.unwrap_or(20),
                    args.steps.unwrap_or(50_000),
                    args.workers.as_deref(),
                    args.unsafe_host_exec.unwrap_or(false),
                    args.oracle.as_deref(),
                    args.max_functions,
                    args.timeout_ms,
                )
            }
            "zeus_yara" => {
                stage("scan_yara_rules");
                suite_tools::run_yara(&case.document, inputs(arguments)?)
            }
            "zeus_signatures" => {
                stage("scan_signatures");
                case.ensure_external_packs_loaded();
                let args: suite_tools::SignaturesArgs = inputs(arguments)?;
                let revision = case.revision;
                case.detach_primary_sentinel();
                let result = {
                    let mut cached_code =
                        case.cached_code.lock().unwrap_or_else(|e| e.into_inner());
                    suite_tools::run_signatures(
                        &mut case.document,
                        &mut case.draft.notes,
                        &mut case.types,
                        &mut case.revision,
                        &mut cached_code,
                        args,
                    )
                };
                case.reattach_primary_analysis();
                if revision != case.revision {
                    case.clear_ssa_cache();
                    let notes: Vec<(u64, String)> = case
                        .draft
                        .notes
                        .iter()
                        .filter(|(_, n)| !n.label.is_empty())
                        .map(|(&addr, n)| (addr, n.label.clone()))
                        .collect();
                    if !notes.is_empty() {
                        case.with_primary_analysis_mut(|analysis| {
                            for (addr, label) in notes {
                                analysis.rename_symbol(addr, label);
                            }
                        });
                    }
                    case.refresh_type_views();
                }
                result
            }
            "zeus_types" => {
                stage("manage_type_library");
                case.ensure_external_packs_loaded();
                let args: suite_tools::TypesArgs = inputs(arguments)?;
                if matches!(args.action.as_str(), "save_project" | "reload_project") {
                    let path = project_path
                        .filter(|path| project::is_zeusdb(path))
                        .ok_or("Open a .zeusdb project to use project type actions.")?;
                    return case.project_types(path, &args.action);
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
                case.ensure_external_packs_loaded();
                let args: suite_tools::DecompileSsaArgs = inputs(arguments)?;
                let addr = case.resolve(&args.location)?;
                let store_target = (store_dir.is_some()
                    && project_path.is_none()
                    && !case.document.analysis.hash.is_empty()
                    && input_path.is_some_and(|p| !project::is_zeusdb(p))
                    && is_default_store_decompile_args(&args))
                .then(|| store_dir.map(|d| (d, input_path)))
                .flatten();
                case.decompile_ssa(addr, args, store_target, cancel)
            }
            "zeus_export_c" => {
                stage("export_compilable_c");
                case.ensure_external_packs_loaded();
                let args: crate::export_c::ExportCRequest = inputs(arguments)?;
                if case.document.analysis.is_on_demand()
                    && !zeus_decompiler::supports_bare_metal_export(
                        case.document.analysis.layout.architecture,
                    )
                {
                    let addrs: Vec<u64> = case
                        .document
                        .analysis
                        .functions
                        .iter()
                        .map(|f| f.start)
                        .collect();
                    case.with_primary_analysis_mut(|analysis| {
                        for addr in addrs {
                            analysis.ensure_function_decoded(addr);
                        }
                    });
                }
                let report = args.run(&case.document.analysis, Some(&case.types))?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            "zeus_diff" => {
                stage("diff_binaries");
                suite_tools::run_diff(&case.document, inputs(arguments)?)
            }
            "zeus_metadata" => {
                stage("read_runtime_metadata");
                let args: suite_tools::MetadataArgs = inputs(arguments)?;
                suite_tools::run_metadata_workspace(&case.workspace, &case.document, args)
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
                    case.clear_caches();
                }
                Ok(result)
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
                    case.clear_caches();
                }
                Ok(res)
            }
            _ => Err("Unknown tool.".into()),
        }
    }

    fn execute_domain_suites(
        case: &mut Case,
        name: &str,
        arguments: Value,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
        match name {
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
                            let banks = case.workspace.primary().analysis.layout.banks.clone();
                            case.with_primary_analysis_mut(|analysis| {
                                analysis.layout.banks = banks;
                            });
                        }
                        case.clear_caches();
                        case.revision += 1;
                    }
                    return Ok(result);
                }
                let args: crate::ecu_tools::EcuArgs = inputs(arguments)?;
                if matches!(args.action.as_str(), "verify_handler" | "svd_mmio")
                    && let Some(loc) = &args.location
                    && let Ok(addr) = case.resolve(loc)
                {
                    case.prepare_function(addr);
                }
                if args.action == "export_harness" {
                    for vector in &args.harness_vectors {
                        case.prepare_function(vector.function_va);
                    }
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
                    crate::ecu_tools::run_ecu_tool_with_workspace(
                        Some(&case.document),
                        Some(&case.workspace),
                        args,
                        None,
                    )
                }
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
                let prev_ranges = case.patches.active_ranges();
                let mutates = matches!(
                    args.action.as_str(),
                    "assemble" | "nop" | "hex" | "toggle" | "remove"
                );
                let res = suite_tools::run_patch(
                    &case.document,
                    &case.original_bytes,
                    &mut case.patches,
                    addr,
                    args,
                )?;
                if mutates {
                    let mut changed = prev_ranges;
                    changed.extend(case.patches.active_ranges());
                    let patched_bytes = case
                        .original_bytes
                        .with_patches(&case.patches)
                        .map_err(|e| format!("Could not apply patches: {e}"))?;
                    case.with_primary_analysis_mut(|analysis| {
                        analysis.redecode_patched(patched_bytes, &changed);
                    });
                    case.clear_caches();
                }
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
                case.clear_ssa_cache();
                case.detach_primary_sentinel();
                let res = {
                    let mut cached_code =
                        case.cached_code.lock().unwrap_or_else(|e| e.into_inner());
                    suite_tools::run_script(
                        &mut case.document,
                        &mut case.draft.notes,
                        &mut case.types,
                        &mut case.patches,
                        &case.original_bytes,
                        &mut case.revision,
                        &mut cached_code,
                        args,
                    )
                };
                case.reattach_primary_analysis();
                res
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
                case.clear_caches();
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
                    case.clear_caches();
                }
                Ok(res)
            }
            "zeus_plugin" => {
                stage("execute_plugin");
                let args: suite_tools::PluginArgs = inputs(arguments)?;
                let mutates = args.action != "list_panels";
                let res = {
                    let mut cached_code =
                        case.cached_code.lock().unwrap_or_else(|e| e.into_inner());
                    suite_tools::run_plugin(
                        suite_tools::PluginContext {
                            ws: &mut case.workspace,
                            document: &mut case.document,
                            notes: &mut case.draft.notes,
                            types: &mut case.types,
                            patches: &mut case.patches,
                            original_bytes: &case.original_bytes,
                            revision: &mut case.revision,
                            cached_code: &mut cached_code,
                        },
                        args,
                    )?
                };
                if mutates {
                    case.clear_caches();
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
                    case.clear_caches();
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
                    case.clear_caches();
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
                    case.clear_caches();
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
                    case.clear_caches();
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
                    case.clear_caches();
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
                case.detach_primary_sentinel();
                let res = {
                    let mut cached_code =
                        case.cached_code.lock().unwrap_or_else(|e| e.into_inner());
                    suite_tools::run_map_bank(
                        &mut case.document,
                        &mut case.revision,
                        &mut cached_code,
                        args,
                    )
                };
                case.reattach_primary_analysis();
                let res = res?;
                case.clear_ssa_cache();
                Ok(res)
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
        Self::open_with_mode(launch, OpenMode::Eager, stage)
    }

    fn open_with_mode(
        launch: &Launch,
        open_mode: OpenMode,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        let selection = Selection {
            raw: launch.raw,
            firmware: (launch.kind == InputKind::Firmware).then_some(Mapping::Image),
            ..Selection::default()
        };
        let mut dsc: Option<Arc<DscSession>> = None;
        let mut workspace_opt: Option<Workspace> = None;
        let mut standalone_dsc_index = false;
        let mut json_project_types: Option<String> = None;
        let mut json_project_patches: Option<PatchLayer> = None;

        let (mut document, draft) = if let Some(path) = launch.project() {
            match Document::open_project(path, stage) {
                Ok((document, project)) => {
                    let focus = if document.analysis.layout.section(project.address).is_some() {
                        project.address
                    } else {
                        document.start_address()
                    };
                    json_project_types = project.type_library;
                    if !project.patches.is_empty() {
                        json_project_patches = Some(project.patches);
                    }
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
                        let placeholder = SharedAnalysis::new(Analysis::analyze(
                            Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
                            None,
                            Some(RawOptions {
                                architecture: Architecture::Arm64,
                                base: 0,
                                endian: Some(Endian::Little),
                            }),
                        )?);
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
                let placeholder = SharedAnalysis::new(Analysis::analyze(
                    Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
                    None,
                    Some(RawOptions {
                        architecture: session.header.architecture,
                        base: 0,
                        endian: Some(Endian::Little),
                    }),
                )?);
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
                let document = match open_mode {
                    OpenMode::Eager => Document::read(path, selection, true, stage)?,
                    OpenMode::Lazy => Document::read_lazy(path, selection, true, stage)?,
                    OpenMode::Export => Document::read_for_export(path, selection, true, stage)?,
                };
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
        } else if !standalone_dsc_index {
            if let Some(raw) = json_project_types.as_deref() {
                types = serde_json::from_str(raw)
                    .map_err(|error| format!("Invalid project type library. {error}"))?;
                saved_types = json_project_types;
            }
            if let Some(restored_patches) = json_project_patches {
                patches = restored_patches;
                if patches.active_count() != 0 {
                    let bytes = original_bytes
                        .with_patches(&patches)
                        .map_err(|error| format!("Could not restore project patches. {error}"))?;
                    document
                        .analysis
                        .redecode_patched(bytes, &patches.active_ranges());
                }
            }
        }
        for (&addr, note) in &draft.notes {
            if !note.label.is_empty() {
                document.analysis.rename_symbol(addr, note.label.clone());
            }
        }
        if let Some(store_dir) = launch.effective_store_dir()
            && !document.analysis.hash.is_empty()
            && let Some(input) = launch.input.as_deref().filter(|p| !project::is_zeusdb(p))
            && let Ok(Some(store)) = ZeusStore::open_warm_for_path(&store_dir, input)
            && let Ok(sums) = store.load_interproc_summaries()
            && !sums.is_empty()
        {
            for (&s_va, s) in &sums {
                if s.noreturn {
                    document.analysis.noreturn_functions.insert(s_va);
                }
            }
            document.analysis.interproc_summaries = Some(Arc::new(sums));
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
        let has_cross_xrefs = !workspace.cross_xrefs().is_empty();
        if !document.analysis.is_fast_lazy()
            && (has_cross_xrefs || !document.analysis.ptr_eq(&workspace.primary().analysis))
        {
            suite_tools::sync_workspace_analysis_symbols(&workspace, &mut document.analysis);
        }
        if !document.analysis.ptr_eq(&workspace.primary().analysis)
            && !workspace.primary().analysis.metadata.objc_blocks.is_empty()
        {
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
        if workspace
            .images()
            .any(|img| !img.analysis.layout.elf_ifuncs.is_empty())
        {
            let _ = suite_tools::resolve_workspace_ifuncs_with_emu(
                &mut workspace,
                Some(&mut document.analysis),
            );
        }
        if workspace
            .images()
            .any(|img| img.analysis.by_name("JNI_OnLoad").is_some())
        {
            let _ = suite_tools::apply_jni_recovery(&mut workspace, Some(&mut document.analysis));
        }
        workspace.primary_mut().analysis = document.analysis.clone();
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
        let is_fast_lazy = document.analysis.is_fast_lazy();
        Ok(Self {
            source_path: launch.input.clone(),
            document: Arc::new(document),
            workspace,
            dsc,
            original_bytes,
            original,
            revision: loaded_revision,
            draft,
            drafts: VecDeque::new(),
            cached_code: Mutex::new(None),
            cached_ssa: Mutex::new(VecDeque::new()),
            types,
            saved_types,
            patches,
            dump_session: None,
            ttd_session,
            streaming_ttd,
            project_path,
            is_fast_lazy,
            packs_dir: launch.packs_dir.clone(),
            packs_loaded: false,
        })
    }

    fn ensure_external_packs_loaded(&mut self) {
        if self.packs_loaded {
            return;
        }
        self.packs_loaded = true;
        let mut til_added = 0usize;
        let mut renamed = 0usize;
        if let Some(dir) = super::packs::resolve_packs_dir(self.packs_dir.as_deref()) {
            let include_sigpacks = self.packs_dir.is_some();
            let discovered = super::packs::discover_matching_packs_filtered(
                &dir,
                &self.document.analysis.layout,
                include_sigpacks,
            );
            if !discovered.ztil_paths.is_empty() || !discovered.zsigpack_paths.is_empty() {
                let (_, added) = super::packs::load_til_packs(
                    &discovered,
                    &self.document.analysis.layout,
                    &mut self.types,
                );
                til_added += added;
                // Full-binary `.zsigpack` structural matching is expensive on multi-MB packs
                // (e.g. OpenSSL libcrypto.a), so auto-run it only when `--packs DIR` / `packs_dir`
                // was explicitly supplied (or via `zeus pack apply` / `zeus siggen --match`).
                if self.packs_dir.is_some()
                    && !discovered.zsigpack_paths.is_empty()
                    && super::packs::has_unnamed_functions(&self.document.analysis)
                {
                    self.detach_primary_sentinel();
                    let (_, r, _) = super::packs::apply_sig_packs(
                        &discovered,
                        &mut Arc::make_mut(&mut self.document).analysis,
                        &mut self.types,
                        0.75,
                    );
                    renamed = r;
                    self.reattach_primary_analysis();
                }
            }
        }
        // Lazily merge import- and content-scoped embedded type shards without shadowing
        // user/external packs or curated core builtins.
        let (_, shard_added) = zeus_types::shards::merge_scoped_shards(
            &mut self.types,
            &self.document.analysis.layout,
            &self.document.analysis.bytes,
        );
        til_added += shard_added;
        if til_added > 0 || renamed > 0 {
            self.clear_ssa_cache();
            self.refresh_type_views();
        }
    }

    fn ensure_full_analysis(&mut self, stage: &mut dyn FnMut(&'static str)) {
        if !self.is_fast_lazy {
            return;
        }
        let mut upgraded = self.document.upgrade_lazy(stage);
        for (&addr, note) in &self.draft.notes {
            if !note.label.is_empty() {
                upgraded.analysis.rename_symbol(addr, note.label.clone());
            }
        }
        suite_tools::sync_workspace_analysis_symbols(&self.workspace, &mut upgraded.analysis);
        self.workspace.primary_mut().analysis = upgraded.analysis.clone();
        self.document = Arc::new(upgraded);
        self.original_bytes = self.document.analysis.bytes.clone();
        self.clear_caches();
        self.is_fast_lazy = false;
    }

    fn detach_primary_sentinel(&mut self) {
        if self
            .document
            .analysis
            .ptr_eq(&self.workspace.primary().analysis)
        {
            self.workspace.primary_mut().analysis = SharedAnalysis::empty_sentinel();
        }
    }

    fn reattach_primary_analysis(&mut self) {
        self.workspace.primary_mut().analysis = self.document.analysis.clone();
    }

    fn with_primary_analysis_mut<R>(&mut self, f: impl FnOnce(&mut Analysis) -> R) -> R {
        self.detach_primary_sentinel();
        let doc = Arc::make_mut(&mut self.document);
        let out = f(&mut doc.analysis);
        self.reattach_primary_analysis();
        out
    }

    fn clear_ssa_cache(&self) {
        self.cached_ssa
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn clear_caches(&self) {
        *self.cached_code.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_ssa_cache();
    }

    fn refresh_type_views(&mut self) {
        self.clear_caches();
        if !self.document.analysis.struct_overlays.is_empty() {
            let types = self.types.clone();
            self.with_primary_analysis_mut(|analysis| analysis.reapply_struct_overlays(&types));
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
        if let Some(address) = analysis.resolve_pdb_symbol_name(location) {
            return Ok(address);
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
            && self.with_primary_analysis_mut(|analysis| analysis.ensure_function_decoded(address))
        {
            self.clear_caches();
        }
        if let Some(ref dsc_session) = self.dsc {
            let updates =
                dsc_session.resolve_function_stubs(&mut self.workspace, primary_id, address);
            if !updates.is_empty() {
                self.with_primary_analysis_mut(|doc_analysis| {
                    for (va, sym) in updates {
                        doc_analysis.set_symbol_name(va, sym);
                    }
                });
            }
        }
    }

    fn decompile_ssa(
        &mut self,
        address: u64,
        args: suite_tools::DecompileSsaArgs,
        store_target: Option<(&Path, Option<&Path>)>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> ToolResult {
        let started = Instant::now();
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
            let ecu_types = crate::ecu_tools::ecu_object_types(
                &img.analysis,
                types,
                args.svd_path.as_deref(),
                args.a2l_path.as_deref(),
                args.autosar_types,
            )?;
            let types = ecu_types.as_ref().unwrap_or(types);
            let result = suite_tools::compute_decompile_ssa_with_pipeline(
                &self.workspace,
                &img.analysis,
                types,
                address,
                args.type_pack.as_deref(),
                args.deobfuscate.unwrap_or(false),
                args.smt_solver.as_deref(),
                args.fold_arc.unwrap_or(true),
                cancel,
            )?;
            let has_note = self.has_user_note(&img.analysis, address);
            let mut rendered = suite_tools::render_decompile_ssa(
                &img.analysis,
                &img.analysis.bytes,
                address,
                args,
                &result,
                has_note,
            )?;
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
            || args.svd_path.is_some()
            || args.a2l_path.is_some()
            || args.autosar_types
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
            let ecu_types = crate::ecu_tools::ecu_object_types(
                &self.document.analysis,
                types,
                args.svd_path.as_deref(),
                args.a2l_path.as_deref(),
                args.autosar_types,
            )?;
            let types = ecu_types.as_ref().unwrap_or(types);
            let result = suite_tools::compute_decompile_ssa_with_pipeline(
                &self.workspace,
                &self.document.analysis,
                types,
                address,
                args.type_pack.as_deref(),
                args.deobfuscate.unwrap_or(false),
                args.smt_solver.as_deref(),
                args.fold_arc.unwrap_or(true),
                cancel,
            )?;
            let has_note = self.has_user_note(&self.document.analysis, address);
            let mut rendered = suite_tools::render_decompile_ssa(
                &self.document.analysis,
                &self.original_bytes,
                address,
                args,
                &result,
                has_note,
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
            return Ok(rendered);
        }
        let fold_arc = args.fold_arc.unwrap_or(true);
        let want_value_flow = args.provenance_mode == Some(suite_tools::ProvenanceMode::Full)
            || args.range_page.is_some();
        let cacheable = args.type_pack.is_none();
        let entry = self.get_or_compute_decompilation(
            address,
            args.type_pack.as_deref(),
            fold_arc,
            want_value_flow,
            cacheable,
            cancel,
        )?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if let Some((store_dir, input_path)) = store_target {
            persist_ssa_result_to_store(
                store_dir,
                input_path,
                &self.document.analysis,
                address,
                &entry.result,
                elapsed_ms,
            );
        }
        self.finish_decompile_ssa(&self.document.analysis, address, args, &entry.result)
    }

    fn has_user_note(&self, analysis: &Analysis, address: u64) -> bool {
        let fn_start = analysis.function(address).map_or(address, |f| f.start);
        [fn_start, address].into_iter().any(|addr| {
            self.draft
                .notes
                .get(&addr)
                .is_some_and(|n| !n.label.is_empty() || !n.note.is_empty())
        })
    }

    fn finish_decompile_ssa(
        &self,
        analysis: &Analysis,
        address: u64,
        args: suite_tools::DecompileSsaArgs,
        result: &SsaDecompileResult,
    ) -> ToolResult {
        let has_note = self.has_user_note(analysis, address);
        let mut rendered = suite_tools::render_decompile_ssa(
            analysis,
            &self.original_bytes,
            address,
            args,
            result,
            has_note,
        )?;
        suite_tools::apply_dynamic_feedback_to_decompile(
            &self.workspace,
            analysis,
            address,
            &mut rendered,
        );
        suite_tools::apply_m16_verified_overlays_to_decompile(
            &self.workspace,
            analysis,
            address,
            &mut rendered,
        );
        self.show_ssa_calibration_notes(address, &mut rendered);
        Ok(rendered)
    }

    fn decompile_ssa_read_only(
        &self,
        address: u64,
        args: suite_tools::DecompileSsaArgs,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Option<ToolResult> {
        if self.dsc.is_some() {
            return None;
        }
        let owner_opt = self.function_image(&args.location, address);
        if let Some(owner) = owner_opt
            && owner != self.workspace.primary_id()
        {
            let img = self.workspace.image(owner)?;
            img.analysis.function(address)?;
            if img.analysis.is_on_demand() && !img.analysis.has_loaded_body(address) {
                return None;
            }
            return Some(self.decompile_ssa_pipeline_read_only(
                &img.analysis,
                owner,
                address,
                args,
                cancel,
            ));
        }

        let analysis = &self.document.analysis;
        analysis.function(address)?;
        let use_pipeline = args.deobfuscate.unwrap_or(false)
            || args.smt_solver.is_some()
            || args.svd_path.is_some()
            || args.a2l_path.is_some()
            || args.autosar_types
            || suite_tools::workspace_has_decompile_pipeline_overrides(
                &self.workspace,
                analysis,
                address,
            );
        if use_pipeline {
            if analysis.is_on_demand() && !analysis.has_loaded_body(address) {
                return None;
            }
            return Some(self.decompile_ssa_pipeline_read_only(
                analysis,
                self.workspace.primary_id(),
                address,
                args,
                cancel,
            ));
        }

        let fold_arc = args.fold_arc.unwrap_or(true);
        let want_value_flow = args.provenance_mode == Some(suite_tools::ProvenanceMode::Full)
            || args.range_page.is_some();
        let cacheable = args.type_pack.is_none();
        Some(
            self.get_or_compute_decompilation_no_prepare(
                address,
                args.type_pack.as_deref(),
                fold_arc,
                want_value_flow,
                cacheable,
                cancel,
            )
            .and_then(|entry| self.finish_decompile_ssa(analysis, address, args, &entry.result)),
        )
    }

    fn decompile_ssa_pipeline_read_only(
        &self,
        analysis: &Analysis,
        owner: u32,
        address: u64,
        args: suite_tools::DecompileSsaArgs,
        cancel: Option<Arc<AtomicBool>>,
    ) -> ToolResult {
        let merged =
            suite_tools::effective_workspace_types(&self.workspace, &self.types, analysis, owner);
        let types = merged.as_ref().unwrap_or(&self.types);
        let ecu_types = crate::ecu_tools::ecu_object_types(
            analysis,
            types,
            args.svd_path.as_deref(),
            args.a2l_path.as_deref(),
            args.autosar_types,
        )?;
        let types = ecu_types.as_ref().unwrap_or(types);
        let result = suite_tools::compute_decompile_ssa_with_pipeline(
            &self.workspace,
            analysis,
            types,
            address,
            args.type_pack.as_deref(),
            args.deobfuscate.unwrap_or(false),
            args.smt_solver.as_deref(),
            args.fold_arc.unwrap_or(true),
            cancel,
        )?;
        let raw_bytes = if owner == self.workspace.primary_id() {
            &*self.original_bytes
        } else {
            &*analysis.bytes
        };
        let has_note = self.has_user_note(analysis, address);
        let mut rendered = suite_tools::render_decompile_ssa(
            analysis, raw_bytes, address, args, &result, has_note,
        )?;
        suite_tools::apply_dynamic_feedback_to_decompile(
            &self.workspace,
            analysis,
            address,
            &mut rendered,
        );
        suite_tools::apply_m16_verified_overlays_to_decompile(
            &self.workspace,
            analysis,
            address,
            &mut rendered,
        );
        if owner == self.workspace.primary_id() {
            self.show_ssa_calibration_notes(address, &mut rendered);
        }
        Ok(rendered)
    }

    fn decompile_ssa_batch(
        &mut self,
        args: DecompileBatchArgs,
        call: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<DecompileBatch, String> {
        if !(1..=MAX_DECOMPILE_BATCH).contains(&args.locations.len()) {
            return Err(format!(
                "Supply between 1 and {MAX_DECOMPILE_BATCH} locations."
            ));
        }
        let mut cold = self.compute_eager_batch(&args.locations, cancel.clone());
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Request cancelled.".into());
        }
        let cache_result = self.document.analysis.instruction_count() < 100_000;
        let items = args
            .locations
            .into_iter()
            .map(|location| {
                match self.resolve(&location).and_then(|address| {
                    self.prepare_function(address);
                    self.decompile_ssa_summary(
                        address,
                        cold.remove(&address),
                        cache_result,
                        cancel.clone(),
                    )
                }) {
                    Ok(summary) => DecompileBatchItem::Function(summary),
                    Err(error) => DecompileBatchItem::Error { error, location },
                }
            })
            .collect();
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Request cancelled.".into());
        }
        Ok(DecompileBatch {
            artifact: self.identity(),
            call,
            items,
        })
    }

    fn decompile_ssa_batch_read_only(
        &self,
        args: DecompileBatchArgs,
        call: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Option<Result<DecompileBatch, String>> {
        if self.dsc.is_some() {
            return None;
        }
        if !(1..=MAX_DECOMPILE_BATCH).contains(&args.locations.len()) {
            return Some(Err(format!(
                "Supply between 1 and {MAX_DECOMPILE_BATCH} locations."
            )));
        }
        for location in &args.locations {
            if let Ok(addr) = self.resolve(location)
                && self.document.analysis.function(addr).is_none()
            {
                return None;
            }
        }
        let mut cold = self.compute_eager_batch(&args.locations, cancel.clone());
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Some(Err("Request cancelled.".into()));
        }
        let cache_result = self.document.analysis.instruction_count() < 100_000;
        let items = args
            .locations
            .into_iter()
            .map(|location| {
                match self.resolve(&location).and_then(|address| {
                    self.decompile_ssa_summary(
                        address,
                        cold.remove(&address),
                        cache_result,
                        cancel.clone(),
                    )
                }) {
                    Ok(summary) => DecompileBatchItem::Function(summary),
                    Err(error) => DecompileBatchItem::Error { error, location },
                }
            })
            .collect();
        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Some(Err("Request cancelled.".into()));
        }
        Some(Ok(DecompileBatch {
            artifact: self.identity(),
            call,
            items,
        }))
    }

    fn compute_eager_batch(
        &self,
        locations: &[String],
        cancel: Option<Arc<AtomicBool>>,
    ) -> BTreeMap<u64, Result<SsaDecompileResult, String>> {
        let analysis = &self.document.analysis;
        if locations.len() < 2 {
            return BTreeMap::new();
        }
        let mut missing: Vec<u64> = {
            let cache = self.cached_ssa.lock().unwrap_or_else(|e| e.into_inner());
            locations
                .iter()
                .filter_map(|location| self.resolve(location).ok())
                .filter(|address| analysis.function(*address).is_some())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|address| {
                    !cache
                        .iter()
                        .any(|entry| entry.address == *address && entry.fold_arc)
                })
                .collect()
        };
        if missing.len() < 2 {
            return BTreeMap::new();
        }
        // Largest-first (LPT) scheduling so long tails overlap across rayon workers.
        missing.sort_by_key(|&address| {
            std::cmp::Reverse(
                analysis
                    .function(address)
                    .map_or(0, |function| function.end.saturating_sub(function.start)),
            )
        });
        let merged = suite_tools::effective_workspace_types(
            &self.workspace,
            &self.types,
            analysis,
            self.workspace.primary_id(),
        );
        let types = merged.as_ref().unwrap_or(&self.types);
        let compute = |address| {
            suite_tools::compute_decompile_ssa(analysis, types, address, None, true, cancel.clone())
        };
        let Some(pool) = shared_batch_pool() else {
            return missing
                .into_iter()
                .map(|address| (address, compute(address)))
                .collect();
        };
        let next = AtomicUsize::new(0);
        let worker_count = compute_profile().default_workers.min(missing.len()).max(1);
        let chunks: Vec<Vec<(u64, Result<SsaDecompileResult, String>)>> = pool.install(|| {
            use rayon::prelude::*;
            (0..worker_count)
                .into_par_iter()
                .map(|_| {
                    let mut local = Vec::new();
                    loop {
                        if cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= missing.len() {
                            break;
                        }
                        let address = missing[idx];
                        local.push((address, compute(address)));
                    }
                    local
                })
                .collect()
        });
        chunks.into_iter().flatten().collect()
    }

    fn decompile_ssa_summary(
        &self,
        address: u64,
        computed: Option<Result<SsaDecompileResult, String>>,
        cache_result: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<SerializedDecompilation, String> {
        let entry = if let Some(result) = computed {
            let arc = Arc::new(CachedDecompilation {
                address,
                fold_arc: true,
                has_value_flow: true,
                result: result?,
                summary: Mutex::new(None),
            });
            if cache_result {
                self.cache_decompilation(Arc::clone(&arc));
            }
            arc
        } else {
            self.get_or_compute_decompilation_no_prepare(
                address,
                None,
                true,
                false,
                cache_result,
                cancel,
            )?
        };
        if let Some(cached) = entry
            .summary
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Ok(cached.clone());
        }
        let has_note = self.has_user_note(&self.document.analysis, address);
        let summary = suite_tools::decompile_summary(
            &self.document.analysis,
            &self.original_bytes,
            address,
            &entry.result,
            has_note,
        )?;
        let raw = serde_json::value::to_raw_value(&summary).map_err(|error| error.to_string())?;
        let cacheable =
            cache_result && raw.get().len() <= compute_profile().max_cached_ssa_json_bytes;
        let serialized = SerializedDecompilation(Arc::from(raw));
        if cacheable {
            *entry.summary.lock().unwrap_or_else(|e| e.into_inner()) = Some(serialized.clone());
        }
        Ok(serialized)
    }

    fn get_or_compute_decompilation(
        &mut self,
        address: u64,
        type_pack: Option<&str>,
        fold_arc: bool,
        want_value_flow: bool,
        cache_result: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Arc<CachedDecompilation>, String> {
        self.prepare_function(address);
        self.get_or_compute_decompilation_no_prepare(
            address,
            type_pack,
            fold_arc,
            want_value_flow,
            cache_result,
            cancel,
        )
    }

    fn get_or_compute_decompilation_no_prepare(
        &self,
        address: u64,
        type_pack: Option<&str>,
        fold_arc: bool,
        want_value_flow: bool,
        cache_result: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Arc<CachedDecompilation>, String> {
        if type_pack.is_none() {
            let mut cache = self.cached_ssa.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = cache.iter().position(|entry| {
                entry.address == address
                    && entry.fold_arc == fold_arc
                    && (!want_value_flow || entry.has_value_flow)
            }) && let Some(entry) = cache.remove(pos)
            {
                cache.push_back(Arc::clone(&entry));
                return Ok(entry);
            }
        }
        let merged = suite_tools::effective_workspace_types(
            &self.workspace,
            &self.types,
            &self.document.analysis,
            self.workspace.primary_id(),
        );
        let types = merged.as_ref().unwrap_or(&self.types);
        let entry = Arc::new(CachedDecompilation {
            address,
            fold_arc,
            has_value_flow: want_value_flow,
            result: suite_tools::compute_decompile_ssa_with_value_flow(
                &self.document.analysis,
                types,
                address,
                type_pack,
                fold_arc,
                want_value_flow,
                cancel,
            )?,
            summary: Mutex::new(None),
        });
        if cache_result && type_pack.is_none() {
            self.cache_decompilation(Arc::clone(&entry));
        }
        Ok(entry)
    }

    fn cache_decompilation(&self, entry: Arc<CachedDecompilation>) {
        let profile = compute_profile();
        if entry.result.zir_instructions_before > profile.max_cached_expressions
            || entry.result.hir.expressions.len() > profile.max_cached_expressions
        {
            return;
        }
        let max_cached = profile.max_cached_decompilations.clamp(1, 64);
        let mut cache = self.cached_ssa.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = cache.iter().position(|existing| {
            existing.address == entry.address && existing.fold_arc == entry.fold_arc
        }) {
            if cache[pos].has_value_flow && !entry.has_value_flow {
                return;
            }
            cache.remove(pos);
        }
        while cache.len() >= max_cached {
            cache.pop_front();
        }
        cache.push_back(entry);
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
        self.render_function_view(analysis, secondary_id, address, args, stage)
    }

    fn dsc_read_only(&self, args: suite_tools::DscArgs) -> Option<ToolResult> {
        suite_tools::run_dsc_read_only(self.dsc.as_deref(), &self.workspace, args)
    }

    fn function_read_only(&self, args: FunctionArgs) -> Option<ToolResult> {
        if self.dsc.is_some() {
            return None;
        }
        let address = match self.resolve(&args.location) {
            Ok(addr) => addr,
            Err(e) => return Some(Err(e)),
        };
        let secondary_id = self
            .function_image(&args.location, address)
            .filter(|&id| id != self.workspace.primary_id());
        let analysis = if let Some(id) = secondary_id {
            &self.workspace.image(id)?.analysis
        } else {
            &self.document.analysis
        };
        let function = analysis.function(address)?;
        if analysis.is_on_demand() && !analysis.has_loaded_body(function.start) {
            return None;
        }
        Some(self.render_function_view(analysis, secondary_id, address, args, &mut |_| {}))
    }

    fn render_function_view(
        &self,
        analysis: &Analysis,
        secondary_id: Option<u32>,
        address: u64,
        args: FunctionArgs,
        stage: &mut dyn FnMut(&'static str),
    ) -> ToolResult {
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
                let is_review = matches!(args.view, FunctionView::Review);
                let format_code = |code: &Result<Pseudocode, &'static str>| match code {
                    Ok(code) => {
                        evidence::pseudocode(analysis, code, &function.name, &args.page, is_review)
                    }
                    Err(reason) => unavailable(*reason),
                };
                if secondary_id.is_some() && self.workspace.ecu_ipc_graph().is_some() {
                    #[allow(deprecated)]
                    let uncached = decompiler::decompile(analysis, function.start);
                    stage("read_pseudocode");
                    format_code(&uncached)
                } else {
                    let cached_hit = {
                        let cache = self.cached_code.lock().unwrap_or_else(|e| e.into_inner());
                        cache
                            .as_ref()
                            .filter(|(addr, _)| *addr == function.start)
                            .map(|(_, outcome)| format_code(outcome))
                    };
                    if let Some(res) = cached_hit {
                        stage("read_pseudocode");
                        res
                    } else {
                        stage("generate_pseudocode");
                        #[allow(deprecated)]
                        let outcome = decompiler::decompile(analysis, function.start);
                        stage("read_pseudocode");
                        let res = format_code(&outcome);
                        *self.cached_code.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((function.start, outcome));
                        res
                    }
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
        if let Some(path) = args.svd_path.as_deref() {
            let report = crate::ecu_tools::svd_references(analysis, path, Some(function.start))?;
            if matches!(args.view, FunctionView::Assembly)
                && let Some(rows) = result.get_mut("items").and_then(Value::as_array_mut)
            {
                for row in rows {
                    let Some(address) = row["location"]["address"]
                        .as_str()
                        .and_then(|text| evidence::address(text).ok())
                    else {
                        continue;
                    };
                    let accesses: Vec<_> = report
                        .references
                        .iter()
                        .filter(|access| access.instruction == address)
                        .collect();
                    if !accesses.is_empty() {
                        row["mmio"] = json!(accesses);
                        let symbols = accesses
                            .iter()
                            .map(|access| access.symbol.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        row["comment"] = json!(
                            row["comment"]
                                .as_str()
                                .map_or(symbols.clone(), |existing| format!(
                                    "{existing} · {symbols}"
                                ))
                        );
                    }
                }
            }
            result["mmio_references"] = json!(report.references);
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
            && self.with_primary_analysis_mut(|analysis| analysis.ensure_decoded_at(address, 4_096))
        {
            self.clear_caches();
        }
        self.references_with_address(address, args)
    }

    fn references_read_only(&self, args: ReferencesArgs) -> ToolResult {
        let address = self.resolve(&args.location)?;
        self.references_with_address(address, args)
    }

    fn references_with_address(&self, address: u64, args: ReferencesArgs) -> ToolResult {
        let analysis = &self.document.analysis;
        let dir_str = match args.direction {
            Direction::Incoming => "incoming",
            Direction::Outgoing => "outgoing",
        };
        let refs = analysis.query_references(
            matches!(args.direction, Direction::Incoming),
            address..=address,
        )?;
        let limit = args.page.limit();
        let mut result = args.page.read(refs.iter(), |reference| {
            evidence::reference(analysis, reference)
        })?;
        evidence::attach_next_call(
            &mut result,
            "zeus_references",
            json!({
                "location": args.location,
                "direction": dir_str
            }),
            None,
            limit,
        );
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
                    "origin": "inferred",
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
                    "Direct and tail calls from the project index"
                } else if analysis.is_on_demand() {
                    "Direct and tail calls from decoded code in this mapping"
                } else {
                    "Recognized direct and tail calls in this mapping"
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
                    .and_then(|index| self.drafts.remove(index).map(|(_, d)| d))
                    .unwrap_or_else(|| Draft {
                        focus: candidate.start_address(),
                        notes: BTreeMap::new(),
                    });
                let old = std::mem::replace(&mut self.draft, draft);
                if !old.notes.is_empty() || old.focus != self.document.start_address() {
                    if self.drafts.len() >= MAX_DRAFTS {
                        self.drafts.pop_front();
                    }
                    self.drafts.push_back((current, old));
                }
                self.document = Arc::new(candidate);
                self.workspace.primary_mut().analysis = self.document.analysis.clone();
                self.original_bytes = self.document.analysis.bytes.clone();
                self.revision += 1;
                self.clear_caches();
                self.patches = PatchLayer::new();
                self.is_fast_lazy = self.document.analysis.is_fast_lazy();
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
        let changed = label_arg.is_some() || text_arg.is_some() || bookmark_arg.is_some();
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
        let empty_after = note.is_empty();
        let result = evidence::annotation(&self.document.analysis, address, note);
        if empty_after {
            self.draft.notes.remove(&address);
        }
        if let Some(ref label) = label_arg {
            let label_owned = label.clone();
            self.with_primary_analysis_mut(|analysis| {
                analysis.rename_symbol(address, label_owned);
            });
        }
        if changed {
            self.clear_caches();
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
        let mut project = self
            .document
            .project(self.draft.focus, self.draft.notes.clone());
        let has_types = !self.types.definitions.is_empty() || !self.types.functions.is_empty();
        let encoded_types = if has_types {
            Some(serde_json::to_string(&self.types).map_err(|e| e.to_string())?)
        } else {
            None
        };
        project.type_library = encoded_types.clone();
        project.patches = self.patches.clone();
        if ecu {
            self.workspace.save_ecu_project(&path, &project)?;
            let db = ZeusDb::open(&path)?;
            db.save_patches(&self.patches)?;
            db.set_kv(project::TYPE_LIBRARY_KEY, encoded_types.as_deref())?;
        } else {
            project::save_new(&path, &project)?;
        }
        Ok(json!({
            "project": filename,
            "notes": project.annotations.len(),
            "types": self.types.definitions.len() + self.types.functions.len(),
            "patches": self.patches.patches().len(),
        }))
    }
}

fn inputs<T: DeserializeOwned>(value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|error| {
        let message = error.to_string();
        let preview = &message[..message.floor_char_boundary(400.min(message.len()))];
        format!("Invalid tool inputs. {preview}")
    })
}

fn default_open_action() -> String {
    "open".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenArgs {
    #[serde(default = "default_open_action")]
    action: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    target_id: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    packs_dir: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuiSessionArgs {
    action: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    bookmarked: Option<bool>,
    #[serde(default)]
    author: Option<String>,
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
    svd_path: Option<String>,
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
struct CertifyArgs {
    location: String,
    #[serde(default)]
    count: Option<usize>,
    #[serde(default)]
    steps: Option<u64>,
    #[serde(default)]
    workers: Option<String>,
    #[serde(default)]
    unsafe_host_exec: Option<bool>,
    #[serde(default)]
    oracle: Option<String>,
    #[serde(default)]
    max_functions: Option<usize>,
    #[serde(default)]
    timeout_ms: Option<u64>,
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

#[cfg(test)]
pub(crate) fn validate_tool_args_schema(name: &str, sample: Value) -> Result<(), String> {
    match name {
        "zeus_open" => inputs::<OpenArgs>(sample).map(|_| ()),
        "zeus_gui_session" => inputs::<GuiSessionArgs>(sample).map(|_| ()),
        "zeus_overview" | "zeus_status" | "zeus_triage" | "zeus_save_findings" | "zeus_banks"
        | "zeus_debug_info" => inputs::<Empty>(sample).map(|_| ()),
        "zeus_list" => inputs::<evidence::ListArgs>(sample).map(|_| ()),
        "zeus_artifact" => inputs::<evidence::ArtifactArgs>(sample).map(|_| ()),
        "zeus_bytes" => inputs::<evidence::BytesArgs>(sample).map(|_| ()),
        "zeus_function" => inputs::<FunctionArgs>(sample).map(|_| ()),
        "zeus_references" => inputs::<ReferencesArgs>(sample).map(|_| ()),
        "zeus_call_path" => inputs::<CallPathArgs>(sample).map(|_| ()),
        "zeus_remap" => inputs::<RemapArgs>(sample).map(|_| ()),
        "zeus_note" => inputs::<NoteArgs>(sample).map(|_| ()),
        "zeus_certify" => inputs::<CertifyArgs>(sample).map(|_| ()),
        "zeus_decompile_ssa_batch" => inputs::<DecompileBatchArgs>(sample).map(|_| ()),
        "zeus_yara" => inputs::<suite_tools::YaraArgs>(sample).map(|_| ()),
        "zeus_signatures" => inputs::<suite_tools::SignaturesArgs>(sample).map(|_| ()),
        "zeus_types" => inputs::<suite_tools::TypesArgs>(sample).map(|_| ()),
        "zeus_decompile_ssa" => inputs::<suite_tools::DecompileSsaArgs>(sample).map(|_| ()),
        "zeus_diff" => inputs::<suite_tools::DiffArgs>(sample).map(|_| ()),
        "zeus_firmware_extract" => inputs::<suite_tools::FirmwareExtractArgs>(sample).map(|_| ()),
        "zeus_emulate" => inputs::<suite_tools::EmulateArgs>(sample).map(|_| ()),
        "zeus_taint" => inputs::<suite_tools::TaintArgs>(sample).map(|_| ()),
        "zeus_patch" => inputs::<suite_tools::PatchArgs>(sample).map(|_| ()),
        "zeus_script" => inputs::<suite_tools::ScriptArgs>(sample).map(|_| ()),
        "zeus_metadata" => inputs::<suite_tools::MetadataArgs>(sample).map(|_| ()),
        "zeus_map_bank" => inputs::<suite_tools::MapBankArgs>(sample).map(|_| ()),
        "zeus_sleigh_compile" => inputs::<suite_tools::SleighCompileArgs>(sample).map(|_| ()),
        "zeus_debug_gdb" => inputs::<suite_tools::DebugGdbArgs>(sample).map(|_| ()),
        "zeus_debug_dump" => inputs::<suite_tools::DebugDumpArgs>(sample).map(|_| ()),
        "zeus_probe" => inputs::<suite_tools::ProbeArgs>(sample).map(|_| ()),
        "zeus_ttd" => inputs::<suite_tools::TtdArgs>(sample).map(|_| ()),
        "zeus_workspace" => inputs::<suite_tools::WorkspaceArgs>(sample).map(|_| ()),
        "zeus_dsc" => inputs::<suite_tools::DscArgs>(sample).map(|_| ()),
        "zeus_managed" => inputs::<suite_tools::ManagedArgs>(sample).map(|_| ()),
        "zeus_deobf" => inputs::<suite_tools::DeobfArgs>(sample).map(|_| ()),
        "zeus_collab" => inputs::<suite_tools::CollabArgs>(sample).map(|_| ()),
        "zeus_plugin" => inputs::<suite_tools::PluginArgs>(sample).map(|_| ()),
        "zeus_verify" => inputs::<crate::verify::VerifyArgs>(sample).map(|_| ()),
        "zeus_export_c" => inputs::<crate::export_c::ExportCRequest>(sample).map(|_| ()),
        "zeus_ecu" => {
            let obj = sample
                .as_object()
                .ok_or_else(|| "zeus_ecu sample must be an object".to_string())?;
            for (k, v) in obj {
                let mut ecu_probe = serde_json::Map::new();
                ecu_probe.insert("action".into(), json!("triage"));
                ecu_probe.insert(k.clone(), v.clone());
                let mut soc_probe = serde_json::Map::new();
                soc_probe.insert("action".into(), json!("ovc_overlay"));
                soc_probe.insert(k.clone(), v.clone());
                let ok_ecu = inputs::<crate::ecu_tools::EcuArgs>(Value::Object(ecu_probe)).is_ok();
                let ok_soc =
                    inputs::<crate::ecu_tools::EcuSocArgs>(Value::Object(soc_probe)).is_ok();
                if !ok_ecu && !ok_soc {
                    return Err(format!(
                        "zeus_ecu property '{k}' rejected by both EcuArgs and EcuSocArgs"
                    ));
                }
            }
            Ok(())
        }
        other => Err(format!(
            "Unhandled tool '{other}' in schema reflection test"
        )),
    }
}

#[cfg(test)]
mod lazy_tests {
    use super::*;

    fn minimal_elf64_with_size(total_bytes: usize) -> Vec<u8> {
        // Minimal ELF64 x86-64 ET_DYN with 1 PT_LOAD covering the whole file and .text at 0x1000.
        let mut buf = vec![0x90u8; total_bytes.max(0x2000)];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        let shoff = (buf.len() - 3 * 64) as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        // PT_LOAD at offset 64
        let ph = 64usize;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&0u64.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&0u64.to_le_bytes());
        let fsz = buf.len() as u64;
        buf[ph + 32..ph + 40].copy_from_slice(&fsz.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&fsz.to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        // .shstrtab bytes at 0x800: "\0.shstrtab\0.text\0"
        let shstr = b"\0.shstrtab\0.text\0";
        buf[0x800..0x800 + shstr.len()].copy_from_slice(shstr);
        // .text at 0x1000: `lea rax, [rdi + rsi]; ret` (`48 8d 04 37 c3`)
        buf[0x1000..0x1005].copy_from_slice(&[0x48, 0x8d, 0x04, 0x37, 0xc3]);

        // 3 section headers at shoff: [null, .shstrtab, .text]
        let s1 = shoff as usize + 64;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // .shstrtab
        buf[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s1 + 24..s1 + 32].copy_from_slice(&0x800u64.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

        let s2 = shoff as usize + 128;
        buf[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes()); // .text
        buf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s2 + 8..s2 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
        buf[s2 + 16..s2 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        let text_sz = shoff - 0x1000;
        buf[s2 + 32..s2 + 40].copy_from_slice(&text_sz.to_le_bytes());
        buf
    }

    #[test]
    fn lazy_session_decompiles_and_upgrades_on_full_tool() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elf_path = dir.path().join("lazy_test.elf");
        std::fs::write(&elf_path, minimal_elf64_with_size(80 * 1024)).expect("write elf");

        let mut session = Session::new(Launch {
            input: Some(elf_path),
            ..Launch::default()
        });
        let reply = session
            .call(
                "zeus_decompile_ssa",
                json!({"location": "0x1000"}),
                &mut |_| {},
            )
            .expect("lazy decompile");
        let SessionReply::Json(val) = reply else {
            panic!("expected json reply");
        };
        assert!(!val["lines"].as_array().unwrap().is_empty());
        let case = session.active_case().expect("active case");
        assert!(case.is_fast_lazy, "expected session to remain fast-lazy");
        assert!(
            case.document
                .analysis
                .ptr_eq(&case.workspace.primary().analysis),
            "expected Document and Workspace primary to share one Analysis before prepare_function"
        );
        assert!(
            case.document.analysis.instruction_count() < 100,
            "expected minimal instructions decoded, got {}",
            case.document.analysis.instruction_count()
        );
        let case_mut = session.active_case_mut().expect("active case");
        case_mut.prepare_function(0x1000);
        assert!(
            case_mut
                .document
                .analysis
                .ptr_eq(&case_mut.workspace.primary().analysis),
            "expected Document and Workspace primary to keep sharing one Analysis after prepare_function"
        );

        let _list = session
            .call(
                "zeus_list",
                json!({"kind": "strings", "page": {"offset": 0, "limit": 10}}),
                &mut |_| {},
            )
            .expect("upgrade on full tool");
        let case = session.active_case().expect("active case");
        assert!(!case.is_fast_lazy, "expected full analysis after zeus_list");
        assert!(case.document.analysis.instruction_count() > 1000);
    }

    #[test]
    fn store_warm_mcp_session_hits_without_opening_binary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elf_path = dir.path().join("store_test.elf");
        let store_dir = dir.path().join("store");
        std::fs::write(&elf_path, minimal_elf64_with_size(80 * 1024)).expect("write elf");

        // Cold MCP call populates the persistent store.
        let mut cold = Session::new(Launch {
            input: Some(elf_path.clone()),
            store: Some(store_dir.clone()),
            ..Launch::default()
        });
        let SessionReply::Json(cold_val) = cold
            .call(
                "zeus_decompile_ssa",
                json!({"location": "0x1000"}),
                &mut |_| {},
            )
            .expect("cold decompile")
        else {
            panic!("expected json");
        };
        let cold_sig = cold_val["signature"].as_str().unwrap().to_owned();
        let cold_lines: Vec<&str> = cold_val["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["text"].as_str().unwrap())
            .collect();

        // Warm MCP session returns cached result without opening the binary (`active.is_none()`).
        let mut warm = Session::new(Launch {
            input: Some(elf_path),
            store: Some(store_dir),
            ..Launch::default()
        });
        let SessionReply::Json(warm_val) = warm
            .call(
                "zeus_decompile_ssa",
                json!({"location": "0x1000"}),
                &mut |_| {},
            )
            .expect("warm decompile")
        else {
            panic!("expected json");
        };
        assert!(
            warm.active_case().is_none(),
            "warm store hit must not open binary"
        );
        assert_eq!(warm_val["store_hit"], true);
        assert_eq!(warm_val["signature"].as_str().unwrap(), cold_sig);
        let warm_lines: Vec<&str> = warm_val["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["text"].as_str().unwrap())
            .collect();
        assert_eq!(warm_lines, cold_lines);
    }
}
