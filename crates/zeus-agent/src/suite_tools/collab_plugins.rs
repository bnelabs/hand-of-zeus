use super::prelude::*;
#[allow(unused_imports)]
use super::*;

pub(crate) fn apply_m16_verified_overlays_to_decompile(
    ws: &Workspace,
    analysis: &Analysis,
    func_addr: u64,
    result: &mut Value,
) {
    let Some(func) = analysis.function(func_addr) else {
        return;
    };
    let rules: Vec<&DeobfRule> = ws
        .m16_deobf_rules
        .iter()
        .filter(|((addr, _), _)| *addr == 0 || (*addr >= func.start && *addr < func.end))
        .map(|(_, r)| r)
        .collect();
    if rules.is_empty() {
        return;
    }
    let summaries: Vec<String> = rules
        .iter()
        .map(|r| format!("{}:{}", r.kind, r.summary))
        .collect();
    result["verified_m16_rules"] = json!(rules);
    let banner = format!("/* [verified-m16] {} */", summaries.join("; "));
    if let Some(lines) = result.get_mut("lines").and_then(Value::as_array_mut) {
        lines.insert(
            0,
            json!({
                "address": format!("0x{:X}", func.start),
                "file_offset": analysis.layout.file_offset(func.start),
                "line": 0,
                "needs_review": false,
                "text": banner,
            }),
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CollabArgs {
    pub action: String,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub mutation: Option<Value>,
    #[serde(default)]
    pub ops: Option<Vec<CrdtOp>>,
    #[serde(default)]
    pub jsonl: Option<String>,
    #[serde(default)]
    pub base_jsonl: Option<String>,
    #[serde(default)]
    pub ours_jsonl: Option<String>,
    #[serde(default)]
    pub theirs_jsonl: Option<String>,
    #[serde(default)]
    pub apply: Option<bool>,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub target_key: Option<String>,
    #[serde(default)]
    pub chosen_op_hash: Option<String>,
    #[serde(default)]
    pub address: Option<Value>,
    #[serde(default)]
    pub function_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_events: Option<usize>,
}

pub(crate) struct CollabContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, zeus_core::project::Annotation>,
    pub types: &'a mut TypeLibrary,
    pub patches: &'a mut PatchLayer,
    pub original_bytes: &'a zeus_core::ByteSource,
    pub revision: &'a mut u64,
}

pub(crate) fn run_collab(mut ctx: CollabContext<'_>, args: CollabArgs) -> ToolResult {
    let peer = args.peer_id.as_deref().unwrap_or("local").to_owned();
    let sample_sha = ctx.document.analysis.hash.clone();
    match args.action.as_str() {
        "status" => {
            let log = ctx.ws.ensure_collab_log(&peer);
            let proj = log.project();
            Ok(json!({
                "action": "status",
                "peer_id": log.peer_id,
                "sample_sha256": log.sample_sha256,
                "lamport": log.lamport,
                "seq": log.seq,
                "total_ops": log.ops.len(),
                "heads_count": log.heads.len(),
                "vector_clock": log.vector_clock,
                "conflicts_count": proj.conflicts.len(),
            }))
        }
        "record" => {
            let raw_mut = args
                .mutation
                .ok_or("Supply `mutation` object for zeus_collab action='record'.")?;
            let mutation: MutationKind = serde_json::from_value(raw_mut)
                .map_err(|e| format!("Invalid CRDT mutation: {e}"))?;
            let rev = *ctx.revision;
            let op = ctx.ws.ensure_collab_log(&peer).record_local(rev, mutation);
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "record",
                "op": op,
                "applied_to_session": applied,
                "conflicts_count": state.conflicts.len(),
            }))
        }
        "apply_ops" => {
            let ops = args
                .ops
                .ok_or("Supply `ops` array for zeus_collab action='apply_ops'.")?;
            let log = ctx.ws.ensure_collab_log(&peer);
            let mut accepted = 0usize;
            let mut duplicates = 0usize;
            for op in ops {
                if log.apply_op(op)? {
                    accepted += 1;
                } else {
                    duplicates += 1;
                }
            }
            let state = log.project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "apply_ops",
                "accepted": accepted,
                "duplicates": duplicates,
                "total_ops": ctx.ws.ensure_collab_log(&peer).ops.len(),
                "conflicts_count": state.conflicts.len(),
                "conflicts": state.conflicts,
                "applied_to_session": applied,
            }))
        }
        "export_jsonl" => {
            let jsonl = ctx.ws.ensure_collab_log(&peer).export_jsonl();
            Ok(json!({
                "action": "export_jsonl",
                "sample_sha256": sample_sha,
                "total_ops": ctx.ws.ensure_collab_log(&peer).ops.len(),
                "jsonl": jsonl,
            }))
        }
        "import_jsonl" => {
            let jsonl = args
                .jsonl
                .as_deref()
                .ok_or("Supply `jsonl` text for zeus_collab action='import_jsonl'.")?;
            let incoming = CrdtLog::import_jsonl(&sample_sha, &peer, jsonl)?;
            let summary = ctx.ws.ensure_collab_log(&peer).merge(&incoming)?;
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "import_jsonl",
                "summary": summary,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "git_merge3" => {
            let base = args.base_jsonl.as_deref().unwrap_or("");
            let ours = args
                .ours_jsonl
                .as_deref()
                .ok_or("Supply `ours_jsonl` for git_merge3.")?;
            let theirs = args
                .theirs_jsonl
                .as_deref()
                .ok_or("Supply `theirs_jsonl` for git_merge3.")?;
            let res = git_merge3(&sample_sha, base, ours, theirs)?;
            if args.apply.unwrap_or(true) {
                let incoming = CrdtLog::import_jsonl(&sample_sha, &peer, &res.merged_jsonl)?;
                let _ = ctx.ws.ensure_collab_log(&peer).merge(&incoming)?;
                let _ = project_crdt_state_into_session(&res.state, &mut ctx)?;
            }
            Ok(json!({
                "action": "git_merge3",
                "result": res,
            }))
        }
        "conflicts" => {
            let state = ctx.ws.ensure_collab_log(&peer).project();
            Ok(json!({
                "action": "conflicts",
                "count": state.conflicts.len(),
                "conflicts": state.conflicts,
            }))
        }
        "project_state" => {
            let state = ctx.ws.ensure_collab_log(&peer).project();
            Ok(json!({
                "action": "project_state",
                "state": state,
            }))
        }
        "sync_push" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_push.")?;
            let client = SyncClient::new(url, args.auth_token);
            let log = ctx.ws.ensure_collab_log(&peer);
            let push = client.push(log)?;
            Ok(json!({
                "action": "sync_push",
                "push": push,
            }))
        }
        "sync_pull" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_pull.")?;
            let client = SyncClient::new(url, args.auth_token);
            let pull = {
                let log = ctx.ws.ensure_collab_log(&peer);
                client.pull(log, None)?
            };
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "sync_pull",
                "pull": pull,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "sync_bidirectional" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_bidirectional.")?;
            let client = SyncClient::new(url, args.auth_token);
            let (push, pull) = {
                let log = ctx.ws.ensure_collab_log(&peer);
                client.sync_bidirectional(log)?
            };
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "sync_bidirectional",
                "push": push,
                "pull": pull,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "resolve_conflict" => {
            let target_key = args
                .target_key
                .as_deref()
                .ok_or("Supply `target_key` for zeus_collab action='resolve_conflict'.")?;
            let chosen_op_hash = args
                .chosen_op_hash
                .as_deref()
                .ok_or("Supply `chosen_op_hash` for zeus_collab action='resolve_conflict'.")?;
            let rev = *ctx.revision;
            let op = ctx.ws.ensure_collab_log(&peer).resolve_conflict(
                target_key,
                chosen_op_hash,
                rev,
            )?;
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "resolve_conflict",
                "op": op,
                "applied_to_session": applied,
                "conflicts_count": state.conflicts.len(),
                "conflicts": state.conflicts,
                "resolved_conflicts": state.resolved_conflicts,
            }))
        }
        "presence_update" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for presence_update.")?;
            let addr = args
                .address
                .as_ref()
                .map(parse_u64_val)
                .transpose()?
                .unwrap_or_else(|| ctx.document.start_address());
            let fn_name = args
                .function_name
                .as_deref()
                .or_else(|| {
                    ctx.document
                        .analysis
                        .function(addr)
                        .map(|f| f.name.as_str())
                })
                .unwrap_or("entry");
            let status_str = args.status.as_deref().unwrap_or("active");
            let client = SyncClient::new(url, args.auth_token);
            let peers = client.update_presence(&sample_sha, &peer, addr, fn_name, status_str)?;
            Ok(json!({
                "action": "presence_update",
                "sample_sha256": sample_sha,
                "peers": peers,
            }))
        }
        "presence_list" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for presence_list.")?;
            let client = SyncClient::new(url, args.auth_token);
            let peers = client.get_presence(&sample_sha)?;
            Ok(json!({
                "action": "presence_list",
                "sample_sha256": sample_sha,
                "count": peers.len(),
                "peers": peers,
            }))
        }
        "audit_log" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for audit_log.")?;
            let limit = args.limit.unwrap_or(100).clamp(1, 1024);
            let client = SyncClient::new(url, args.auth_token);
            let events = client.get_audit(limit)?;
            Ok(json!({
                "action": "audit_log",
                "count": events.len(),
                "events": events,
            }))
        }
        "subscribe_sse" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for subscribe_sse.")?;
            let timeout_ms = args.timeout_ms.unwrap_or(1_500).clamp(50, 30_000);
            let max_events = args.max_events.unwrap_or(8).clamp(1, 128);
            let client = SyncClient::new(url, args.auth_token);
            let events =
                client.subscribe_sse_events(&sample_sha, args.since_seq, timeout_ms, max_events)?;
            let mut applied_ops = 0usize;
            if args.apply.unwrap_or(true) {
                let log = ctx.ws.ensure_collab_log(&peer);
                for ev in &events {
                    if ev.event == "op"
                        && let Ok(op) = serde_json::from_str::<CrdtOp>(&ev.data)
                        && log.apply_op(op)?
                    {
                        applied_ops += 1;
                    }
                }
                if applied_ops > 0 {
                    let state = log.project();
                    let _ = project_crdt_state_into_session(&state, &mut ctx)?;
                }
            }
            Ok(json!({
                "action": "subscribe_sse",
                "count": events.len(),
                "applied_ops": applied_ops,
                "events": events,
            }))
        }
        other => Err(format!(
            "Unknown zeus_collab action '{other}'. Use 'status', 'record', 'apply_ops', 'export_jsonl', 'import_jsonl', 'git_merge3', 'conflicts', 'project_state', 'sync_push', 'sync_pull', 'sync_bidirectional', 'resolve_conflict', 'presence_update', 'presence_list', 'audit_log', or 'subscribe_sse'."
        )),
    }
}

fn project_crdt_state_into_session(
    state: &ProjectedState,
    ctx: &mut CollabContext<'_>,
) -> Result<usize, String> {
    let mut applied = 0usize;
    let doc = Arc::make_mut(ctx.document);
    for (&addr, name) in &state.symbols {
        ctx.notes.entry(addr).or_default().label = name.clone();
        doc.analysis.rename_symbol(addr, name.clone());
        applied += 1;
    }
    for (&addr, comment) in &state.comments {
        ctx.notes.entry(addr).or_default().note = comment.clone();
        applied += 1;
    }
    for (&addr, &bookmarked) in &state.bookmarks {
        ctx.notes.entry(addr).or_default().bookmarked = bookmarked;
        applied += 1;
    }
    for c_decl in state.types.values() {
        if ctx.types.load_c_header(c_decl).is_ok() {
            applied += 1;
        }
    }
    for (_, proto) in state.prototypes.values() {
        if ctx.types.load_c_header(proto).is_ok() {
            applied += 1;
        }
    }
    let mut sync_patches = false;
    let prev_ranges = ctx.patches.active_ranges();
    for patch in state.patches.values() {
        let already = ctx
            .patches
            .patches()
            .iter()
            .any(|p| p.file_offset == patch.file_offset && p.replacement == patch.replacement);
        if !already
            && ctx
                .patches
                .record(
                    ctx.original_bytes,
                    patch.file_offset,
                    patch.address,
                    patch.replacement.clone(),
                    patch.description.clone(),
                )
                .is_ok()
        {
            sync_patches = true;
            applied += 1;
        }
    }
    if sync_patches {
        let mut changed = prev_ranges;
        changed.extend(ctx.patches.active_ranges());
        let patched = ctx
            .original_bytes
            .with_patches(ctx.patches)
            .map_err(|e| format!("Could not update synced patches: {e}"))?;
        doc.analysis.redecode_patched(patched, &changed);
    }
    for (k, rule) in &state.deobf_rules {
        ctx.ws.m16_deobf_rules.insert(k.clone(), rule.clone());
        applied += 1;
    }
    if !doc.analysis.struct_overlays.is_empty() {
        doc.analysis.reapply_struct_overlays(ctx.types);
    }
    Ok(applied)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginArgs {
    pub action: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub abi_version: Option<u32>,
    #[serde(default)]
    pub role: Option<PluginRole>,
    #[serde(default)]
    pub capabilities: Vec<PluginCapability>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub func: Option<String>,
    #[serde(default)]
    pub payload_hex: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub plugin_args: Option<Value>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub registry_dir: Option<String>,
    #[serde(default)]
    pub trusted_keys_path: Option<String>,
    #[serde(default)]
    pub sdk_dir: Option<String>,
    #[serde(default)]
    pub signer_id: Option<String>,
    #[serde(default)]
    pub signer_passphrase: Option<String>,
    #[serde(default)]
    pub signer_secret_hex: Option<String>,
    #[serde(default)]
    pub enable: Option<bool>,
}

fn discover_python_sdk_dir(explicit: Option<&str>) -> Option<PathBuf> {
    zeus_script::discover_python_sdk_dir(explicit)
}

fn resolve_registry_dir(ws: &mut Workspace, explicit: Option<&str>) -> PathBuf {
    if let Some(dir) = explicit {
        ws.n7_plugin_registry_dir = Some(dir.to_owned());
        return PathBuf::from(dir);
    }
    if let Some(saved) = ws.n7_plugin_registry_dir.as_deref() {
        return PathBuf::from(saved);
    }
    let cwd_plugins = std::env::current_dir()
        .map(|d| d.join("plugins"))
        .ok()
        .filter(|d| d.exists());
    cwd_plugins.unwrap_or_else(|| PathBuf::from(".zeus/plugins"))
}

fn load_trusted_ring(path: Option<&str>) -> Result<Option<TrustedKeyRing>, String> {
    match path {
        Some(p) => TrustedKeyRing::load_toml(Path::new(p)).map(Some),
        None => Ok(None),
    }
}

pub(crate) fn signer_from_args(
    signer_id: Option<&str>,
    secret_hex: Option<&str>,
    passphrase: Option<&str>,
) -> Result<zeus_core::evidence_chain::EvidenceSigner, String> {
    let id = signer_id.unwrap_or("hoz-official-v1");
    if let Some(sk) = secret_hex {
        return zeus_core::evidence_chain::EvidenceSigner::from_secret_hex(id, sk);
    }
    if let Some(pass) = passphrase {
        return zeus_core::evidence_chain::EvidenceSigner::from_passphrase(id, pass);
    }
    default_official_signer()
}

pub(crate) struct PluginContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, zeus_core::project::Annotation>,
    pub types: &'a mut TypeLibrary,
    pub patches: &'a mut PatchLayer,
    pub original_bytes: &'a zeus_core::ByteSource,
    pub revision: &'a mut u64,
    pub cached_code: &'a mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
}

pub(crate) fn run_plugin(ctx: PluginContext<'_>, args: PluginArgs) -> ToolResult {
    match args.action.as_str() {
        "list_panels" => Ok(json!({
            "action": "list_panels",
            "count": ctx.ws.m16_plugin_panels.len(),
            "panels": ctx.ws.m16_plugin_panels,
        })),
        "run_wasm" => {
            let manifest = build_manifest(&args, "wasm-plugin")?;
            let bytes = if let Some(src) = args.source.as_deref() {
                src.as_bytes().to_vec()
            } else if let Some(path) = args.path.as_deref() {
                std::fs::read(path)
                    .map_err(|e| format!("Could not read Wasm plugin {path}: {e}"))?
            } else {
                return Err("Supply `source` or `path` for zeus_plugin action='run_wasm'.".into());
            };
            let payload = match args.payload_hex.as_deref() {
                Some(h) => decode_hex_bytes(h)?,
                None => Vec::new(),
            };
            let entry = args.func.as_deref().unwrap_or("run");
            let result = WasmPluginHost::run(
                &bytes,
                &manifest,
                Arc::clone(ctx.document),
                Arc::new(ctx.types.clone()),
                entry,
                &payload,
            )?;
            finalize_plugin_run("run_wasm", &args, ctx, result)
        }
        "run_ipc" => {
            if args.command.is_empty() {
                return Err("Supply `command` array for zeus_plugin action='run_ipc'.".into());
            }
            let manifest = build_manifest(&args, "ipc-plugin")?;
            let p_args = args.plugin_args.clone().unwrap_or_else(|| json!({}));
            let sdk = discover_python_sdk_dir(args.sdk_dir.as_deref());
            let mut extra_env: Vec<(String, String)> = Vec::new();
            if let Some(ref sdk_path) = sdk {
                let mut py_path = sdk_path.display().to_string();
                if let Ok(prev) = std::env::var("PYTHONPATH")
                    && !prev.is_empty()
                {
                    py_path.push(':');
                    py_path.push_str(&prev);
                }
                extra_env.push(("PYTHONPATH".to_owned(), py_path));
                extra_env.push((
                    "ZEUS_PLUGIN_SDK_DIR".to_owned(),
                    sdk_path.display().to_string(),
                ));
            }
            let env_refs: Vec<(&str, &str)> = extra_env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let result = run_ipc_plugin_with_context(
                &args.command,
                &manifest,
                ctx.document,
                ctx.types,
                ctx.notes,
                &p_args,
                &env_refs,
            )?;
            finalize_plugin_run("run_ipc", &args, ctx, result)
        }
        "registry_sign" => {
            let dir = args
                .path
                .as_deref()
                .ok_or("Supply `path` (plugin directory) for action='registry_sign'.")?;
            let signer = signer_from_args(
                args.signer_id.as_deref(),
                args.signer_secret_hex.as_deref(),
                args.signer_passphrase.as_deref(),
            )?;
            let signed = sign_plugin_dir(Path::new(dir), &signer)?;
            let report = verify_plugin_dir(Path::new(dir), None)?;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_sign");
            val["signature_hex"] = json!(signed.signature_hex);
            Ok(val)
        }
        "registry_verify" => {
            let dir = args
                .path
                .as_deref()
                .ok_or("Supply `path` (plugin directory) for action='registry_verify'.")?;
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let report = verify_plugin_dir(Path::new(dir), trusted.as_ref())?;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_verify");
            Ok(val)
        }
        "registry_install" => {
            let src = args
                .path
                .as_deref()
                .ok_or("Supply `path` (source plugin directory) for action='registry_install'.")?;
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let mut reg = PluginRegistry::open(&reg_dir)?;
            let enable = args.enable.unwrap_or(true);
            let report = reg.install(Path::new(src), trusted.as_ref(), enable)?;
            ctx.ws
                .n7_plugin_states
                .insert(report.manifest.name.clone(), enable);
            *ctx.revision += 1;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_install");
            val["installed"] = json!(true);
            val["enabled"] = json!(enable);
            val["registry_dir"] = json!(reg_dir.display().to_string());
            val["mapping_revision"] = json!(*ctx.revision);
            Ok(val)
        }
        "registry_list" => {
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let reg = PluginRegistry::open(&reg_dir)?;
            let plugins = reg.list(Some(&ctx.ws.n7_plugin_states), trusted.as_ref())?;
            Ok(json!({
                "action": "registry_list",
                "registry_dir": reg_dir.display().to_string(),
                "count": plugins.len(),
                "plugins": plugins,
                "workspace_states": ctx.ws.n7_plugin_states,
            }))
        }
        "registry_enable" | "registry_disable" => {
            let name = args
                .name
                .as_deref()
                .ok_or("Supply `name` for registry_enable/registry_disable.")?;
            let enable = args.action == "registry_enable";
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let mut reg = PluginRegistry::open(&reg_dir)?;
            reg.set_enabled(name, enable)?;
            ctx.ws.n7_plugin_states.insert(name.to_owned(), enable);
            *ctx.revision += 1;
            Ok(json!({
                "action": args.action,
                "name": name,
                "enabled": enable,
                "registry_dir": reg_dir.display().to_string(),
                "mapping_revision": *ctx.revision,
            }))
        }
        "registry_run" => {
            let name = args
                .name
                .as_deref()
                .ok_or("Supply `name` for action='registry_run'.")?;
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let reg = PluginRegistry::open(&reg_dir)?;
            let p_args = args.plugin_args.clone().unwrap_or_else(|| json!({}));
            let sdk = discover_python_sdk_dir(args.sdk_dir.as_deref());
            let (result, rep) = reg.run_registered_with_notes(
                name,
                Arc::clone(ctx.document),
                Arc::new(ctx.types.clone()),
                ctx.notes,
                &p_args,
                trusted.as_ref(),
                Some(&ctx.ws.n7_plugin_states),
                sdk.as_deref(),
            )?;
            let mut val = finalize_plugin_run("registry_run", &args, ctx, result)?;
            val["verified"] = json!(rep.verified);
            val["trusted_signer"] = json!(rep.trusted_signer);
            val["signer_id"] = json!(rep.manifest.signer_id);
            val["sha256"] = json!(rep.entry_sha256);
            val["package_sha256"] = json!(rep.package_sha256);
            val["package_file_count"] = json!(rep.package_file_count);
            Ok(val)
        }
        other => Err(format!(
            "Unknown zeus_plugin action '{other}'. Use 'run_wasm', 'run_ipc', 'list_panels', or 'registry_*'."
        )),
    }
}

fn build_manifest(args: &PluginArgs, default_name: &str) -> Result<PluginManifest, String> {
    let mut limits = PluginResourceLimits::default();
    if let Some(f) = args.max_fuel {
        limits.max_fuel = f;
    }
    if let Some(m) = args.max_memory_bytes {
        limits.max_memory_bytes = m;
    }
    if let Some(o) = args.max_output_bytes {
        limits.max_output_bytes = o;
    }
    if let Some(t) = args.timeout_ms {
        limits.timeout_ms = t;
    }
    let manifest = PluginManifest {
        abi_version: args.abi_version.unwrap_or(ZEUS_PLUGIN_ABI_VERSION),
        name: args.name.clone().unwrap_or_else(|| default_name.into()),
        version: "1.0.0".into(),
        role: args.role.unwrap_or(PluginRole::Composite),
        capabilities: args.capabilities.iter().copied().collect(),
        limits,
    };
    manifest.validate()?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_script_mutations_shared(
    mutations: &[ScriptMutation],
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    types: &mut TypeLibrary,
    patches: &mut PatchLayer,
    original_bytes: &zeus_core::ByteSource,
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
) -> Result<usize, String> {
    let mut applied = 0_usize;
    let mut sync_patches = false;
    let prev_ranges = patches.active_ranges();
    let arch = document.analysis.layout.architecture;
    for mutation in mutations {
        match mutation.clone() {
            ScriptMutation::Rename { address, name } => {
                let entry = notes.entry(address).or_default();
                entry.label = name.clone();
                if entry.is_empty() {
                    notes.remove(&address);
                }
                Arc::make_mut(document)
                    .analysis
                    .rename_symbol(address, name);
                applied += 1;
            }
            ScriptMutation::SetComment { address, note } => {
                let entry = notes.entry(address).or_default();
                entry.note = note;
                if entry.is_empty() {
                    notes.remove(&address);
                }
                applied += 1;
            }
            ScriptMutation::SetBookmark {
                address,
                bookmarked,
            } => {
                let entry = notes.entry(address).or_default();
                entry.bookmarked = bookmarked;
                if entry.is_empty() {
                    notes.remove(&address);
                }
                applied += 1;
            }
            ScriptMutation::PatchBytes {
                file_offset,
                address,
                bytes,
                description,
            } => {
                if patches
                    .record(original_bytes, file_offset, address, bytes, description)
                    .is_ok()
                {
                    sync_patches = true;
                    applied += 1;
                }
            }
            ScriptMutation::PatchAsm { address, asm } => {
                if let Ok(bytes) = assemble_line(arch, address, &asm)
                    && let Some(off) = document.analysis.layout.file_offset(address)
                    && patches
                        .record(
                            original_bytes,
                            off,
                            Some(address),
                            bytes,
                            format!("script asm: {asm}"),
                        )
                        .is_ok()
                {
                    sync_patches = true;
                    applied += 1;
                }
            }
            ScriptMutation::DefineTypes { c_header } => {
                if types.load_c_header(&c_header).is_ok() {
                    applied += 1;
                }
            }
            ScriptMutation::CreateFunction { address, name } => {
                if Arc::make_mut(document)
                    .analysis
                    .define_code(address, 512, name)
                {
                    applied += 1;
                }
            }
        }
    }
    if sync_patches {
        let mut changed = prev_ranges;
        changed.extend(patches.active_ranges());
        let patched = original_bytes
            .with_patches(patches)
            .map_err(|error| format!("Could not update patch preview. {error}"))?;
        Arc::make_mut(document)
            .analysis
            .redecode_patched(patched, &changed);
    }
    if applied > 0 {
        *revision += 1;
        *cached_code = None;
    }
    Ok(applied)
}

fn finalize_plugin_run(
    action: &str,
    args: &PluginArgs,
    ctx: PluginContext<'_>,
    result: PluginRunResult,
) -> ToolResult {
    let applied = apply_script_mutations_shared(
        &result.mutations,
        ctx.document,
        ctx.notes,
        ctx.types,
        ctx.patches,
        ctx.original_bytes,
        ctx.revision,
        ctx.cached_code,
    )?;

    let peer_id = args
        .peer_id
        .as_deref()
        .unwrap_or(&result.plugin_name)
        .to_owned();
    let rev = *ctx.revision;
    for mutation in &result.mutations {
        let crdt_mut = match mutation.clone() {
            ScriptMutation::Rename { address, name } => {
                Some(MutationKind::SetSymbolName { address, name })
            }
            ScriptMutation::SetComment { address, note } => Some(MutationKind::SetComment {
                address,
                comment: note,
            }),
            ScriptMutation::SetBookmark {
                address,
                bookmarked,
            } => Some(MutationKind::SetBookmark {
                address,
                bookmarked,
            }),
            ScriptMutation::PatchBytes {
                file_offset,
                address,
                bytes,
                description,
            } => Some(MutationKind::ApplyBytePatch {
                file_offset,
                address,
                original: Vec::new(),
                replacement: bytes,
                description,
            }),
            ScriptMutation::DefineTypes { c_header } => Some(MutationKind::DefineType {
                name: result.plugin_name.clone(),
                c_decl: c_header,
            }),
            _ => None,
        };
        if let Some(m) = crdt_mut {
            ctx.ws.ensure_collab_log(&peer_id).record_local(rev, m);
        }
    }

    for (addr, rule) in &result.deobf_rules {
        ctx.ws
            .m16_deobf_rules
            .insert((*addr, rule.kind.clone()), rule.clone());
        ctx.ws.ensure_collab_log(&peer_id).record_local(
            rev,
            MutationKind::SetDeobfRule {
                address: *addr,
                rule: rule.clone(),
            },
        );
    }

    for xform in &result.ir_transforms {
        if let Ok(val) = serde_json::to_value(xform)
            && !ctx.ws.m16_ir_transforms.iter().any(|v| v == &val)
        {
            ctx.ws.m16_ir_transforms.push(val);
        }
    }

    let mut mounted_loader_ids = Vec::new();
    for img in &result.loader_images {
        let analysis = build_analysis_from_loader_image(img, &ctx.document.analysis.bytes)?;
        let (base, _) = zeus_analysis::workspace::layout_span(&analysis.layout);
        let id = ctx.ws.mount_analysis(
            img.name.clone(),
            Some(img.format.clone()),
            ImageOrigin::Memory {
                label: format!("plugin:{}", result.plugin_name),
            },
            base,
            0,
            analysis,
        )?;
        mounted_loader_ids.push(id);
        if let Ok(val) = serde_json::to_value(img) {
            ctx.ws
                .m16_plugin_loaders
                .retain(|existing| existing.get("name").and_then(Value::as_str) != Some(&img.name));
            ctx.ws.m16_plugin_loaders.push(val);
        }
    }

    for panel in &result.ui_panels {
        if let Ok(val) = serde_json::to_value(panel) {
            ctx.ws.m16_plugin_panels.push(val);
        }
    }

    let evidence_recorded = if !result.evidence_items.is_empty() {
        let sample_sha = ctx.document.analysis.hash.clone();
        let chain = ctx
            .ws
            .m16_evidence_chain
            .get_or_insert_with(|| EvidenceChain::new(&sample_sha));
        let count = result.evidence_items.len();
        for item in &result.evidence_items {
            chain.append(NewEvidenceRecord {
                mapping_revision: *ctx.revision,
                hypothesis_kind: item.category.clone(),
                location: Some(format!("0x{:X}", item.address)),
                claim: item.title.clone(),
                engine: format!("plugin:{}", result.plugin_name),
                status: VerificationStatus::Verified,
                bounds: ExperimentBounds {
                    max_steps: 1,
                    timeout_ms: 0,
                    steps_used: 1,
                    elapsed_ms: 0,
                },
                inputs: json!({"action": action, "plugin": result.plugin_name}),
                outputs: json!({"details": item.details}),
                witness: if item.details.is_empty() {
                    None
                } else {
                    Some(item.details.clone())
                },
                committed: false,
                committed_op_ids: Vec::new(),
            });
        }
        count
    } else {
        0
    };

    Ok(json!({
        "action": action,
        "plugin": result.plugin_name,
        "abi_version": result.abi_version,
        "role": result.role,
        "return_value": result.return_value,
        "applied_mutations": applied,
        "mutations": result.mutations,
        "deobf_rules_count": result.deobf_rules.len(),
        "ir_transforms_count": result.ir_transforms.len(),
        "evidence_recorded": evidence_recorded,
        "mounted_loader_ids": mounted_loader_ids,
        "ui_panels": result.ui_panels,
        "logs": result.logs,
        "denied_capabilities": result.denied_capabilities,
        "fuel_consumed": result.fuel_consumed,
        "memory_bytes_used": result.memory_bytes_used,
        "output_bytes_used": result.output_bytes_used,
        "mapping_revision": *ctx.revision,
    }))
}
