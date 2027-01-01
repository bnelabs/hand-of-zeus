use super::prelude::*;
#[allow(unused_imports)]
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmulateArgs {
    pub location: String,
    #[serde(default)]
    pub registers: BTreeMap<String, Value>,
    #[serde(default)]
    pub memory: Vec<MemorySeed>,
    #[serde(default)]
    pub modules: Vec<PathBuf>,
    #[serde(default)]
    pub load_dependencies: bool,
    #[serde(default)]
    pub dependency_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub sve_vl_bytes: Option<u16>,
    #[serde(default)]
    pub vlen_bytes: Option<u16>,
    pub write_page: Option<evidence::Page>,
    pub exception_page: Option<evidence::Page>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemorySeed {
    pub address: String,
    pub hex: String,
}

pub(crate) fn parse_u64_val(v: &Value) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex integer '{s}'."));
        }
        return trimmed
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer '{s}'."));
    }
    Err("Register values must be unsigned integers or hex strings.".into())
}

pub(crate) fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.is_ascii() {
        return Err("Hex byte string must contain only ASCII hexadecimal digits.".into());
    }
    if !clean.len().is_multiple_of(2) {
        return Err("Hex byte string must have an even number of hex digits.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).map_err(|_| "Non-ASCII hex.")?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'."))?;
        out.push(b);
    }
    Ok(out)
}

pub(crate) fn run_emulate(document: &Document, address: u64, args: EmulateArgs) -> ToolResult {
    let mut regs = BTreeMap::new();
    for (k, v) in &args.registers {
        regs.insert(k.clone(), parse_u64_val(v)?);
    }
    let mut mem = Vec::new();
    for seed in &args.memory {
        let addr = evidence::address(&seed.address)?;
        let bytes = decode_hex_bytes(&seed.hex)?;
        mem.push((addr, bytes));
    }
    let max_steps = args.max_steps.unwrap_or(50_000).clamp(1, 2_000_000);
    let modules = if args.load_dependencies {
        let image = document
            .path
            .as_deref()
            .ok_or("Open a Win64 PE file before discovering dependencies.")?;
        load_windows_dependencies_with_search(
            &document.analysis,
            image,
            &args.modules,
            &args.dependency_dirs,
        )?
    } else {
        if !args.dependency_dirs.is_empty() {
            return Err("Win64 dependency directories require load_dependencies.".into());
        }
        load_windows_modules(&document.analysis, &args.modules)?
    };
    let res = if let Some(vl) = args.sve_vl_bytes.or(args.vlen_bytes) {
        zeus_dynamic::emu::emulate_analysis_function_with_options(
            &document.analysis,
            &modules,
            address,
            &regs,
            &mem,
            max_steps,
            args.load_dependencies,
            Some(vl),
        )?
    } else {
        let emulate = if args.load_dependencies {
            emulate_analysis_function_with_loader
        } else {
            emulate_analysis_function_with_modules
        };
        emulate(
            &document.analysis,
            &modules,
            address,
            &regs,
            &mem,
            max_steps,
        )?
    };
    let mut result = json!({
        "stop_reason": res.stop_reason,
        "return_value": format!("0x{:X}", res.return_value),
        "return_value_dec": res.return_value,
        "steps_executed": res.steps_executed,
        "unlifted_steps": res.unlifted_steps,
        "final_pc": format!("0x{:X}", res.final_state.pc),
        "registers": res.final_state.registers,
        "recovered_strings": res.recovered_strings.iter().map(|(a, s)| json!({
            "address": format!("0x{a:X}"),
            "text": s
        })).collect::<Vec<_>>(),
        "written_ranges_count": res.written_ranges.len(),
        "stack_written_ranges_count": res.stack_written_ranges.len()
    });
    if let Some(stdout) = &res.wasi_stdout {
        result["wasi_stdout"] = json!(stdout);
    }
    if let Some(code) = res.wasi_exit_code {
        result["wasi_exit_code"] = json!(code);
    }
    if !res.multi_value_returns.is_empty() {
        result["multi_value_returns"] = json!(res.multi_value_returns);
    }
    if !res.runtime_crypto_tables.is_empty() {
        result["runtime_crypto_tables"] = json!(
            res.runtime_crypto_tables
                .iter()
                .map(|t| json!({
                    "kind": t.kind,
                    "address": format!("0x{:X}", t.address),
                    "size": t.size,
                }))
                .collect::<Vec<_>>()
        );
    }
    if !modules.is_empty() {
        result["modules"] = json!(
            modules
                .iter()
                .map(|module| {
                    let range = module.mapped_range();
                    json!({
                        "name": module.name(),
                        "sha256": module.sha256(),
                        "preferred_base": format!("0x{:X}", module.preferred_base()),
                        "loaded_base": format!("0x{:X}", range.start),
                        "end_exclusive": format!("0x{:X}", range.end),
                    })
                })
                .collect::<Vec<_>>()
        );
    }
    if let Some(page) = args.write_page {
        result["written_ranges"] = page.read(res.written_ranges.iter(), |(address, bytes)| {
            let preview = &bytes[..bytes.len().min(256)];
            json!({
                "address": format!("0x{address:X}"),
                "length": bytes.len(),
                "hex": evidence::hex_bytes(preview),
                "truncated": preview.len() < bytes.len(),
            })
        })?;
    }
    if let Some(page) = args.exception_page {
        let analysis = &document.analysis;
        let location = |address| {
            if let Some(module) = modules
                .iter()
                .find(|module| module.mapped_range().contains(&address))
            {
                let mut location = evidence::location(module.analysis(), address);
                location["module"] = json!(module.name());
                location["rva"] = json!(format!("0x{:X}", address - module.mapped_range().start));
                location
            } else {
                evidence::location(analysis, address)
            }
        };
        result["exception_events"] = page.read(res.exception_events.iter(), |event| {
            let mut row = json!({
                "phase": event.phase,
                "code": format!("0x{:08X}", event.code),
                "location": location(event.address),
                "depth": event.depth,
                "target": event.target.map(location),
                "disposition": event.disposition,
            });
            if let Some(ty) = &event.thrown_type {
                row["thrown_type"] = json!(ty);
            }
            row
        })?;
        result["exception_events_truncated"] = json!(res.exception_events_truncated);
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaintArgs {
    pub location: String,
    pub sources: Vec<TaintSourceArg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaintSourceArg {
    pub location: String,
    pub label: String,
}

pub(crate) fn run_taint(document: &Document, address: u64, args: TaintArgs) -> ToolResult {
    let sources: Vec<TaintSource> = args
        .sources
        .into_iter()
        .map(|s| TaintSource {
            location: s.location,
            label: s.label,
        })
        .collect();
    let taint_report = analyze_taint_on_analysis(&document.analysis, address, &sources)?;
    let func = lift_analysis_function(&document.analysis, address)?;
    let intervals = analyze_intervals(&func, &BTreeMap::<String, Interval>::new());
    Ok(json!({
        "taint": taint_report,
        "opaque_predicates": intervals.opaque_predicates
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebugGdbArgs {
    pub host_port: String,
    #[serde(default)]
    pub endian: Option<String>,
    #[serde(default)]
    pub step: Option<bool>,
    #[serde(default)]
    pub regs: Option<bool>,
    #[serde(default)]
    pub memory_address: Option<String>,
    #[serde(default)]
    pub memory_length: Option<usize>,
}

pub(crate) fn run_debug_info() -> ToolResult {
    serde_json::to_value(native_platform_info()).map_err(|e| e.to_string())
}

pub(crate) fn run_debug_gdb(args: DebugGdbArgs) -> ToolResult {
    let target = args.host_port.trim();
    if target.is_empty() {
        return Err("Provide `host_port` such as `127.0.0.1:1234`.".into());
    }
    let endian = match args
        .endian
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("big") => zeus_core::arch::Endian::Big,
        _ => zeus_core::arch::Endian::Little,
    };
    let read_regs = args.regs.unwrap_or(true);
    let mut client = GdbRspClient::connect(target, std::time::Duration::from_secs(3))?;
    let supported = client.query_supported().unwrap_or_default();
    let target_regs = if read_regs {
        client
            .read_target_xml()
            .and_then(|xml| parse_target_xml_registers(&xml))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let step_reply = if args.step.unwrap_or(false) {
        Some(client.single_step()?)
    } else {
        None
    };
    let cpu = if read_regs {
        let raw_regs = client.read_registers()?;
        if !target_regs.is_empty() {
            Some(decode_g_packet(&raw_regs, &target_regs, endian))
        } else {
            let mut registers = BTreeMap::new();
            for (idx, chunk) in raw_regs.as_chunks::<8>().0.iter().enumerate() {
                let val = if endian == zeus_core::arch::Endian::Big {
                    u64::from_be_bytes(*chunk)
                } else {
                    u64::from_le_bytes(*chunk)
                };
                registers.insert(format!("r{idx}"), val);
            }
            Some(zeus_dynamic::CpuState { pc: 0, registers })
        }
    } else {
        None
    };
    let memory = if let Some(addr_str) = args.memory_address.as_deref() {
        let addr = evidence::address(addr_str)?;
        let len = args.memory_length.unwrap_or(64).clamp(1, 4096);
        let bytes = client.read_memory(addr, len)?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = bytes
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        Some(json!({
            "address": format!("0x{addr:X}"),
            "length": bytes.len(),
            "hex": hex,
            "ascii": ascii
        }))
    } else {
        None
    };
    let _ = client.detach();
    Ok(json!({
        "host_port": target,
        "supported": supported,
        "target_xml_registers": target_regs.len(),
        "step_reply": step_reply,
        "pc": cpu.as_ref().map(|c| format!("0x{:X}", c.pc)),
        "registers": cpu.as_ref().map(|c| &c.registers),
        "memory": memory
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebugDumpArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub thread_id: Option<u32>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub cr3: Option<String>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub ki_wait_never: Option<String>,
    #[serde(default)]
    pub ki_wait_always: Option<String>,
}

pub(crate) fn run_debug_dump(
    ws: &mut Workspace,
    dump_session: &mut Option<zeus_dynamic::DumpDebugSession>,
    args: DebugDumpArgs,
) -> ToolResult {
    if let Some(path_str) = args.path.as_deref() {
        let path = Path::new(path_str);
        let bytes = zeus_core::read_bounded_file(path)?;
        let session = zeus_dynamic::DumpDebugSession::open(bytes)?;
        let meta = json!({
            "path": path_str,
            "kind": session.dump().kind,
            "architecture": session.dump().architecture.label(),
            "modules_count": session.modules().len(),
            "threads_count": session.threads().len(),
            "has_exception": session.dump().exception.is_some(),
            "has_kernel": session.dump().kernel.is_some(),
        });
        ws.m15_dumps.push(meta);
        *dump_session = Some(session);
    }
    let session = dump_session
        .as_mut()
        .ok_or("Provide `path` to a Windows Minidump (.dmp) or Kernel Crash Dump (PAGEDU64).")?;
    if args.action == "kdbg_deobfuscate" {
        let never = args
            .ki_wait_never
            .as_deref()
            .map(evidence::address)
            .transpose()?
            .unwrap_or(0);
        let always = args
            .ki_wait_always
            .as_deref()
            .map(evidence::address)
            .transpose()?
            .unwrap_or(0);
        let info = session.deobfuscate_kdbg(never, always)?;
        return Ok(json!({
            "action": "kdbg_deobfuscate",
            "kdbg": info,
            "kernel": session.dump().kernel,
        }));
    }
    let dump = session.dump();
    match args.action.as_str() {
        "inspect" => Ok(json!({
            "action": "inspect",
            "kind": dump.kind,
            "architecture": dump.architecture.label(),
            "system_info": dump.system_info,
            "modules": dump.modules,
            "threads_count": dump.threads.len(),
            "exception": dump.exception,
            "kernel": dump.kernel,
            "bitmap": dump.bitmap,
            "kdbg": dump.kdbg,
            "memory_ranges_count": dump.memory_ranges.len(),
            "physical_runs_count": dump.physical_runs.len(),
            "peb_teb_count": dump.peb_teb.len(),
        })),
        "threads" => Ok(json!({
            "action": "threads",
            "threads": session.threads(),
        })),
        "peb_teb" => Ok(json!({
            "action": "peb_teb",
            "peb_teb": session.peb_teb(),
        })),
        "read_memory" => {
            let addr_s = args
                .address
                .as_deref()
                .ok_or("Provide `address` for zeus_debug_dump action='read_memory'.")?;
            let va = evidence::address(addr_s)?;
            let len = args.length.unwrap_or(64).clamp(1, 65536);
            let cr3_val = args.cr3.as_deref().map(evidence::address).transpose()?;
            let bytes = if let Some(cr3) = cr3_val {
                session.read_memory_with_cr3(cr3, va, len)?
            } else {
                session.read_memory(va, len)?
            };
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = bytes
                .iter()
                .map(|&b| {
                    if (0x20..=0x7E).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            Ok(json!({
                "action": "read_memory",
                "address": format!("0x{va:X}"),
                "cr3": cr3_val.map(|c| format!("0x{c:X}")),
                "length": bytes.len(),
                "hex": hex,
                "ascii": ascii,
            }))
        }
        "kernel_objects" => {
            let explicit_offsets = if let Some(pdb_p) = args.pdb_path.as_deref() {
                let pdb_bytes = std::fs::read(pdb_p)
                    .map_err(|e| format!("Failed to read kernel PDB {pdb_p}: {e}"))?;
                Some(zeus_formats::minidump::KernelProcessOffsets::from_pdb_bytes(&pdb_bytes)?)
            } else {
                None
            };
            let mods = session.kernel_modules();
            let procs = session.kernel_processes_with_offsets(explicit_offsets);
            if let (Err(e), Err(_)) = (&mods, &procs) {
                return Err(e.clone());
            }
            let offsets_used =
                explicit_offsets.unwrap_or_else(|| session.effective_kernel_offsets());
            let procs_vec = procs.unwrap_or_default();
            let mut threads_by_pid = serde_json::Map::new();
            for p in &procs_vec {
                if let Ok(thrs) = session.kernel_threads(p.eprocess_va, Some(offsets_used))
                    && !thrs.is_empty()
                {
                    threads_by_pid.insert(
                        p.pid.to_string(),
                        serde_json::to_value(&thrs).unwrap_or(Value::Null),
                    );
                }
            }
            Ok(json!({
                "action": "kernel_objects",
                "offsets_used": offsets_used,
                "modules": mods.unwrap_or_default(),
                "processes": procs_vec,
                "threads_by_pid": threads_by_pid,
            }))
        }
        "backtrace" => {
            let frames = session.backtrace(args.thread_id, None)?;
            Ok(json!({
                "action": "backtrace",
                "frames": frames,
            }))
        }
        "mount" => {
            let dump_analysis = session.build_analysis()?;
            let entry = dump_analysis.layout.entry;
            let base = dump_analysis.layout.image_base.unwrap_or(0);
            let fn_count = dump_analysis.functions.len();
            let id = ws.mount_analysis(
                "crash_dump".into(),
                None,
                zeus_core::workspace::ImageOrigin::Memory {
                    label: "crash_dump".into(),
                },
                base,
                0,
                dump_analysis,
            )?;
            Ok(json!({
                "action": "mount",
                "mounted_image_id": id,
                "image_base": format!("0x{base:X}"),
                "entry": entry.map(|e| format!("0x{e:X}")),
                "functions_count": fn_count,
            }))
        }
        other => Err(format!(
            "Unknown zeus_debug_dump action '{other}'. Use 'inspect', 'mount', 'read_memory', 'threads', 'backtrace', 'peb_teb', 'kdbg_deobfuscate', or 'kernel_objects'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeArgs {
    pub action: String,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub specs: Option<Vec<zeus_dynamic::HookSpec>>,
    #[serde(default)]
    pub templates: Option<Vec<zeus_dynamic::ProbeTemplate>>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub trampoline_base: Option<String>,
    #[serde(default)]
    pub wasm_filter_wat: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub events: Option<Vec<zeus_dynamic::ProbeEventRecord>>,
    #[serde(default)]
    pub apply: Option<bool>,
    #[serde(default)]
    pub persist_notes: Option<bool>,
    #[serde(default)]
    pub record_evidence: Option<bool>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub explicit_user_consent: Option<bool>,
    #[serde(default)]
    pub host_port: Option<String>,
    #[serde(default)]
    pub install_hook: Option<zeus_dynamic::StubProbeInstall>,
    #[serde(default)]
    pub drain: Option<bool>,
    #[serde(default)]
    pub query_modules: Option<bool>,
    #[serde(default)]
    pub ingest_shm_path: Option<String>,
    #[serde(default)]
    pub record_ttd_steps: Option<usize>,
    #[serde(default)]
    pub read_registers: Option<bool>,
}

fn merge_dynamic_feedback(
    ws: &mut Workspace,
    incoming: zeus_dynamic::DynamicFeedbackBundle,
) -> zeus_dynamic::DynamicFeedbackBundle {
    let mut current: zeus_dynamic::DynamicFeedbackBundle = if ws.m15_dynamic_feedback.is_null() {
        zeus_dynamic::DynamicFeedbackBundle::default()
    } else {
        serde_json::from_value(ws.m15_dynamic_feedback.clone()).unwrap_or_default()
    };
    current.hook_events_total += incoming.hook_events_total;
    for ic in incoming.indirect_calls {
        if let Some(existing) = current
            .indirect_calls
            .iter_mut()
            .find(|e| e.call_site == ic.call_site && e.target == ic.target)
        {
            existing.hit_count += ic.hit_count;
            if existing.target_symbol.is_none() {
                existing.target_symbol = ic.target_symbol;
            }
        } else {
            current.indirect_calls.push(ic);
        }
    }
    for fo in incoming.function_observations {
        if let Some(existing) = current
            .function_observations
            .iter_mut()
            .find(|e| e.address == fo.address)
        {
            existing.call_count += fo.call_count;
            if fo.last_return.is_some() {
                existing.last_return = fo.last_return;
            }
        } else {
            current.function_observations.push(fo);
        }
    }
    for s in incoming.recovered_strings {
        if !current
            .recovered_strings
            .iter()
            .any(|e| e.utf8_preview == s.utf8_preview && e.address == s.address)
        {
            current.recovered_strings.push(s);
        }
    }
    current.heap_allocations.extend(incoming.heap_allocations);
    ws.m15_dynamic_feedback = serde_json::to_value(&current).unwrap_or(Value::Null);
    current
}

pub(crate) fn run_probe(
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    revision: u64,
    args: ProbeArgs,
) -> ToolResult {
    match args.action.as_str() {
        "compile_template" => {
            let templates = args
                .templates
                .ok_or("Provide `templates` array for zeus_probe action='compile_template'.")?;
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let tramp_base = args
                .trampoline_base
                .as_deref()
                .map(evidence::address)
                .transpose()?
                .unwrap_or(0x1000_0000);
            let compiled = zeus_dynamic::compile_probe_template(
                &templates,
                arch,
                Some(&document.analysis),
                tramp_base,
            )?;
            Ok(serde_json::to_value(compiled).map_err(|e| e.to_string())?)
        }
        "compile_plan" => {
            let mut specs = if let Some(script) = args.script.as_deref() {
                zeus_dynamic::compile_rhai_hook_script(script)?
            } else if let Some(s) = args.specs {
                s
            } else {
                return Err(
                    "Provide `script` (Rhai) or `specs` for zeus_probe action='compile_plan'."
                        .into(),
                );
            };
            if let Some(wat_src) = args.wasm_filter_wat.as_deref()
                && let Some(first) = specs.first_mut()
            {
                first.wasm_filter_wat = Some(wat_src.to_owned());
            }
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let tramp_base = args
                .trampoline_base
                .as_deref()
                .map(evidence::address)
                .transpose()?
                .unwrap_or(0x1000_0000);
            let plan = zeus_dynamic::compile_probe_plan(
                &specs,
                arch,
                Some(&document.analysis),
                tramp_base,
            )?;
            Ok(serde_json::to_value(plan).map_err(|e| e.to_string())?)
        }
        "ingest_ring" => {
            let events = if let Some(path) = args.path.as_deref() {
                let bytes = std::fs::read(path)
                    .map_err(|e| format!("Failed to read probe ring {path}: {e}"))?;
                zeus_dynamic::decode_probe_ring(&bytes)?.events
            } else if let Some(hex) = args.hex.as_deref() {
                let bytes = zeus_dynamic::gdb_rsp::hex_decode(hex)?;
                zeus_dynamic::decode_probe_ring(&bytes)?.events
            } else if let Some(evs) = args.events {
                evs
            } else {
                return Err(
                    "Provide `path`, `hex`, or `events` for zeus_probe action='ingest_ring'."
                        .into(),
                );
            };
            let bundle = zeus_dynamic::aggregate_probe_feedback(&events, Some(&document.analysis));
            let applied = args.apply.unwrap_or(true);
            let merged = if applied {
                let m = merge_dynamic_feedback(ws, bundle.clone());
                let doc_an = &mut Arc::make_mut(document).analysis;
                for ic in &m.indirect_calls {
                    if let Some(sym) = &ic.target_symbol {
                        doc_an.set_symbol_name(ic.target, sym.clone());
                    }
                }
                m
            } else {
                bundle
            };
            let mut notes_added = 0usize;
            if args.persist_notes.unwrap_or(false) {
                for ev in &events {
                    if ev.pc == 0 {
                        continue;
                    }
                    let txt = if !ev.payload.is_empty() {
                        String::from_utf8_lossy(&ev.payload).into_owned()
                    } else {
                        format!(
                            "{:?} hook_id={} ret=0x{:X}",
                            ev.event_kind, ev.hook_id, ev.ret_val
                        )
                    };
                    let entry = notes.entry(ev.pc).or_default();
                    if entry.note.is_empty() {
                        entry.note = txt;
                        notes_added += 1;
                    } else if !entry.note.contains(&txt) && entry.note.len() < 1024 {
                        entry.note.push_str("; ");
                        entry.note.push_str(&txt);
                        notes_added += 1;
                    }
                }
            }
            let evidence_seq = if args.record_evidence.unwrap_or(false) {
                let chain = ws.ensure_evidence_chain();
                let entry = chain.append(zeus_core::evidence_chain::NewEvidenceRecord {
                    mapping_revision: revision,
                    hypothesis_kind: "live_probe_capture".into(),
                    location: events.first().map(|e| format!("0x{:X}", e.pc)),
                    claim: format!("Captured {} live probe events", events.len()),
                    engine: "zeus_probe".into(),
                    status: zeus_core::evidence_chain::VerificationStatus::Verified,
                    bounds: zeus_core::evidence_chain::ExperimentBounds {
                        max_steps: events.len(),
                        timeout_ms: 0,
                        steps_used: events.len(),
                        elapsed_ms: 0,
                    },
                    inputs: json!({ "events_count": events.len() }),
                    outputs: serde_json::to_value(&merged).unwrap_or(Value::Null),
                    witness: merged
                        .recovered_strings
                        .first()
                        .map(|s| s.utf8_preview.clone()),
                    committed: true,
                    committed_op_ids: Vec::new(),
                });
                Some(entry.seq)
            } else {
                None
            };
            Ok(json!({
                "action": "ingest_ring",
                "applied": applied,
                "events_ingested": events.len(),
                "notes_added": notes_added,
                "evidence_seq": evidence_seq,
                "feedback": merged,
            }))
        }
        "apply_feedback" => {
            let events = args.events.unwrap_or_default();
            let bundle = zeus_dynamic::aggregate_probe_feedback(&events, Some(&document.analysis));
            let merged = merge_dynamic_feedback(ws, bundle);
            Ok(json!({
                "action": "apply_feedback",
                "feedback": merged,
            }))
        }
        "feedback_status" => Ok(json!({
            "action": "feedback_status",
            "has_feedback": !ws.m15_dynamic_feedback.is_null(),
            "feedback": ws.m15_dynamic_feedback,
        })),
        "live_attach_check" => {
            let pid = args.pid.unwrap_or(0);
            let consent = args.explicit_user_consent.unwrap_or(false);
            let gate = zeus_dynamic::validate_live_attach_consent(pid, consent);
            Ok(json!({
                "action": "live_attach_check",
                "allowed": gate.is_ok(),
                "error": gate.err(),
                "platform": zeus_dynamic::native_platform_info(),
            }))
        }
        "stub_query" => {
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_probe action='stub_query'.")?;
            let mut client =
                zeus_dynamic::GdbRspClient::connect(ep.trim(), std::time::Duration::from_secs(3))?;
            let supported = client.query_supported().unwrap_or_default();
            let info_raw = client.command("qZeus.Info")?;
            let info: Value = serde_json::from_str(&info_raw).unwrap_or(Value::String(info_raw));
            let modules = if args.query_modules.unwrap_or(false) {
                let raw = client.command("qZeus.Modules")?;
                serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw))
            } else {
                Value::Null
            };
            let ingest_reply = if let Some(shm) = args.ingest_shm_path.as_deref() {
                Some(client.command(&format!("qZeus.ProbeIngest:{}", shm.trim()))?)
            } else {
                None
            };
            let install_reply = if let Some(inst) = args.install_hook {
                let payload = format!(
                    "qZeus.ProbeInstall:{}",
                    serde_json::to_string(&inst).map_err(|e| e.to_string())?
                );
                Some(client.command(&payload)?)
            } else {
                None
            };
            let drained = if args.drain.unwrap_or(false) {
                let raw = client.command("qZeus.ProbeDrain")?;
                serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw))
            } else {
                Value::Null
            };
            let registers = if args.read_registers.unwrap_or(false) {
                let xml = client.read_target_xml()?;
                let layout = zeus_dynamic::parse_target_xml_registers(&xml)?;
                let g_hex = client.read_registers()?;
                Some(zeus_dynamic::decode_g_packet(
                    &g_hex,
                    &layout,
                    zeus_core::arch::Endian::Little,
                ))
            } else {
                None
            };
            let ttd_trace = if let Some(steps) = args.record_ttd_steps {
                let raw = client.command(&format!("qZeus.RecordTtd:{steps}"))?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid RecordTtd JSON: {e}"))?;
                ws.m15_ttd_traces.push(val.clone());
                val
            } else {
                Value::Null
            };
            let _ = client.detach();
            Ok(json!({
                "action": "stub_query",
                "host_port": ep,
                "supported": supported,
                "info": info,
                "modules": modules,
                "ingest_reply": ingest_reply,
                "install_reply": install_reply,
                "drained_events": drained,
                "registers": registers,
                "ttd_trace": ttd_trace,
            }))
        }
        "export_runtime_c" => {
            let src = zeus_dynamic::probe_runtime_c_source();
            if let Some(out_path) = args.output.as_deref() {
                std::fs::write(out_path, src)
                    .map_err(|e| format!("Failed to write probe C runtime to {out_path}: {e}"))?;
            }
            Ok(json!({
                "action": "export_runtime_c",
                "bytes": src.len(),
                "output": args.output,
                "source": src,
            }))
        }
        other => Err(format!(
            "Unknown zeus_probe action '{other}'. Use 'compile_plan', 'compile_template', 'ingest_ring', 'apply_feedback', 'feedback_status', 'live_attach_check', 'stub_query', or 'export_runtime_c'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TtdArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub aux_format: Option<String>,
    #[serde(default)]
    pub cpu: Option<u32>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
    #[serde(default)]
    pub initial_regs: Option<std::collections::BTreeMap<String, u64>>,
    #[serde(default)]
    pub trap_data_writes: Option<bool>,
    #[serde(default)]
    pub single_step: Option<bool>,
    #[serde(default)]
    pub max_steps: Option<usize>,
    #[serde(default)]
    pub test_snapshot_rollback: Option<bool>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub trace: Option<zeus_dynamic::TtdTrace>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub seq: Option<usize>,
    #[serde(default)]
    pub steps: Option<u64>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub target_reg: Option<String>,
    #[serde(default)]
    pub register: Option<String>,
    #[serde(default)]
    pub max_hops: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub breakpoints: Option<Vec<String>>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub apply_feedback: Option<bool>,
    #[serde(default)]
    pub persist_notes: Option<bool>,
    #[serde(default)]
    pub dsym_paths: Option<Vec<String>>,
    #[serde(default)]
    pub dwarf_paths: Option<Vec<String>>,
    #[serde(default)]
    pub pdb_paths: Option<Vec<String>>,
    #[serde(default)]
    pub debuginfod_dirs: Option<Vec<String>>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub image_base: Option<String>,
    #[serde(default)]
    pub host_port: Option<String>,
    #[serde(default)]
    pub gdb_host_port: Option<String>,
    #[serde(default)]
    pub qmp_command: Option<String>,
    #[serde(default)]
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub hmp_command: Option<String>,
    #[serde(default)]
    pub kdnet_key: Option<String>,
    #[serde(default)]
    pub kdnet_op: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
}

fn read_bytes_from_path_or_hex(path: Option<&str>, hex: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(p) = path {
        std::fs::read(p).map_err(|e| format!("Failed to read {p}: {e}"))
    } else if let Some(h) = hex {
        zeus_dynamic::gdb_rsp::hex_decode(h)
    } else {
        Err("Provide `path` or `hex` byte payload.".into())
    }
}

pub(crate) fn run_ttd(
    ws: &mut Workspace,
    document: &Document,
    ttd_session: &mut Option<zeus_dynamic::TimeTravelSession>,
    streaming_ttd: &mut Option<zeus_dynamic::StreamingTtdSession>,
    project_path: Option<&Path>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    args: TtdArgs,
) -> ToolResult {
    match args.action.as_str() {
        "decode_pt" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let pkts = zeus_dynamic::decode_intel_pt(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("intel_pt_1");
            let exec_trace =
                zeus_dynamic::reconstruct_pt_trace(&pkts, Some(&document.analysis), tid);
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_pt",
                "packets_count": pkts.len(),
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "decode_coresight" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let pkts = zeus_dynamic::decode_coresight_etmv4(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("coresight_etmv4_1");
            let exec_trace = zeus_dynamic::reconstruct_etmv4_trace_with_analysis(
                &pkts,
                Some(&document.analysis),
                tid,
            );
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_coresight",
                "packets_count": pkts.len(),
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "decode_perf_data" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let perf = zeus_dynamic::parse_perf_data_aux(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("perf_aux_1");
            let aux_fmt = args.aux_format.as_deref().unwrap_or("pt");
            let aux_slice: &[u8] = if let Some(cpu) = args.cpu {
                perf.aux_by_cpu
                    .get(&cpu)
                    .map(Vec::as_slice)
                    .ok_or_else(|| {
                        format!("No AUX trace bytes recorded for CPU {cpu} in perf.data")
                    })?
            } else {
                &perf.aux_bytes
            };
            let (pkts_count, exec_trace) = match aux_fmt {
                "etmv4" | "coresight" => {
                    let pkts = zeus_dynamic::decode_coresight_etmv4(aux_slice)?;
                    let tr = zeus_dynamic::reconstruct_etmv4_trace_with_analysis(
                        &pkts,
                        Some(&document.analysis),
                        tid,
                    );
                    (pkts.len(), tr)
                }
                _ => {
                    let pkts = zeus_dynamic::decode_intel_pt(aux_slice)?;
                    let tr =
                        zeus_dynamic::reconstruct_pt_trace(&pkts, Some(&document.analysis), tid);
                    (pkts.len(), tr)
                }
            };
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_perf_data",
                "aux_format": aux_fmt,
                "cpu": args.cpu,
                "aux_cpus": perf.aux_by_cpu.keys().copied().collect::<Vec<_>>(),
                "mmaps": perf.mmaps,
                "aux_chunks": perf.aux_chunks,
                "sideband_events": perf.sideband_events,
                "packets_count": pkts_count,
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "from_probe_ring" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let snap = zeus_dynamic::decode_probe_ring(&bytes)?;
            let arch = match args.arch.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("x86_64" | "x64") => zeus_core::arch::Architecture::X86_64,
                Some("x86") => zeus_core::arch::Architecture::X86,
                Some("arm") => zeus_core::arch::Architecture::Arm,
                Some("arm64" | "aarch64") => zeus_core::arch::Architecture::Arm64,
                _ => document.analysis.layout.architecture,
            };
            let tid = args.trace_id.as_deref().unwrap_or("probe_ring_ttd");
            let ttd = zeus_dynamic::TtdTrace::from_probe_events(&snap.events, arch, tid);
            let count = ttd.events.len();
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            let sess = zeus_dynamic::TimeTravelSession::new(ttd);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let fb = sess.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            *ttd_session = Some(sess);
            *streaming_ttd = None;
            Ok(json!({
                "action": "from_probe_ring",
                "trace_id": tid,
                "events_count": count,
                "ring_events_raw": snap.events.len(),
                "feedback": feedback,
            }))
        }
        "load" => {
            let ttd = if let Some(t) = args.trace {
                t
            } else {
                let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
                if bytes.starts_with(&zeus_dynamic::HZTT_MAGIC) {
                    zeus_dynamic::TtdTrace::decode_hztt(&bytes)?
                } else {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("Invalid TtdTrace JSON: {e}"))?
                }
            };
            let count = ttd.events.len();
            let id = ttd.trace_id.clone();
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            let sess = zeus_dynamic::TimeTravelSession::new(ttd);
            if args.apply_feedback.unwrap_or(false) {
                let fb = sess.to_dynamic_feedback(Some(&document.analysis));
                merge_dynamic_feedback(ws, fb);
            }
            *ttd_session = Some(sess);
            *streaming_ttd = None;
            Ok(json!({
                "action": "load",
                "trace_id": id,
                "events_count": count,
            }))
        }
        "stream_ingest" => {
            let db_p = args
                .db_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| project_path.map(Path::to_path_buf))
                .ok_or(
                    "Provide `db_path` (or open a .zeusdb project) for action='stream_ingest'.",
                )?;
            let tid = args
                .trace_id
                .clone()
                .unwrap_or_else(|| "streaming_ttd_1".to_owned());
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let meta = if let Some(n_steps) = args.steps {
                zeus_dynamic::stream_generate_synthetic_workload(&db_p, &tid, arch, n_steps)?
            } else if let Some(t) = args.trace {
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, &t)?
            } else if args.path.is_some() || args.hex.is_some() {
                let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
                let trace = if bytes.starts_with(&zeus_dynamic::PROBE_RING_MAGIC.to_le_bytes()) {
                    let snap = zeus_dynamic::decode_probe_ring(&bytes)?;
                    zeus_dynamic::TtdTrace::from_probe_events(&snap.events, arch, &tid)
                } else if bytes.starts_with(&zeus_dynamic::HZTT_MAGIC) {
                    zeus_dynamic::TtdTrace::decode_hztt(&bytes)?
                } else {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("Invalid TtdTrace JSON: {e}"))?
                };
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, &trace)?
            } else if let Some(sess) = ttd_session.as_ref() {
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, sess.trace())?
            } else {
                return Err(
                    "Provide `steps`, `trace`, `path`, `hex`, or load a TTD trace first for stream_ingest."
                        .into(),
                );
            };
            let opened = zeus_dynamic::StreamingTtdSession::open(&db_p, &meta.trace_id)?;
            *streaming_ttd = Some(opened);
            *ttd_session = None;
            Ok(json!({
                "action": "stream_ingest",
                "db_path": db_p,
                "meta": meta,
            }))
        }
        "stream_open" => {
            let db_p = args
                .db_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| args.path.as_deref().map(PathBuf::from))
                .or_else(|| project_path.map(Path::to_path_buf))
                .ok_or("Provide `db_path` (or open a .zeusdb project) for action='stream_open'.")?;
            let tid = if let Some(id) = args.trace_id.clone() {
                id
            } else {
                zeus_core::db::StreamingTtdStore::list_traces(&db_p)?
                    .last()
                    .map(|m| m.trace_id.clone())
                    .ok_or_else(|| format!("No streaming TTD traces found in {}", db_p.display()))?
            };
            let sess = zeus_dynamic::StreamingTtdSession::open(&db_p, &tid)?;
            let meta = sess.meta().clone();
            *streaming_ttd = Some(sess);
            *ttd_session = None;
            Ok(json!({
                "action": "stream_open",
                "db_path": db_p,
                "meta": meta,
            }))
        }
        "reverse_watchpoint" => {
            let addr_s = args
                .address
                .as_deref()
                .ok_or("Provide `address` for action='reverse_watchpoint'.")?;
            let va = evidence::address(addr_s)?;
            let size = args.size.unwrap_or(4).clamp(1, 4096);
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_mut()
            {
                let hit = ss.reverse_watchpoint(va, size)?;
                let mem_after = ss.read_memory(va, size as usize);
                return Ok(json!({
                    "action": "reverse_watchpoint",
                    "streaming": true,
                    "seq": ss.current_seq(),
                    "pc": format!("0x{:X}", ss.current_pc()),
                    "hit": hit,
                    "memory_hex": zeus_dynamic::gdb_rsp::hex_encode(&mem_after),
                }));
            }
            let sess = ttd_session
                .as_mut()
                .ok_or("No active TTD trace loaded; call `load` or `stream_open` first.")?;
            let hit = sess.reverse_watchpoint(va, size)?;
            let mem_after = sess.read_memory(va, size as usize);
            Ok(json!({
                "action": "reverse_watchpoint",
                "streaming": false,
                "seq": sess.current_seq(),
                "pc": format!("0x{:X}", sess.current_pc()),
                "hit": hit,
                "memory_hex": zeus_dynamic::gdb_rsp::hex_encode(&mem_after),
            }))
        }
        "taint_backslice" => {
            let target_addr = if let Some(addr_s) = args.address.as_deref() {
                let va = evidence::address(addr_s)?;
                Some((va, args.size.unwrap_or(4).clamp(1, 4096)))
            } else {
                None
            };
            let max_hops = args.max_hops.unwrap_or(32).clamp(1, 512);
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_ref()
            {
                let target_seq = args
                    .seq
                    .map(|s| s as u64)
                    .unwrap_or_else(|| ss.total_steps().saturating_sub(1));
                let res = ss.taint_backslice(
                    target_seq,
                    args.target_reg.as_deref(),
                    target_addr,
                    max_hops,
                )?;
                return Ok(json!({
                    "action": "taint_backslice",
                    "streaming": true,
                    "slice": res,
                }));
            }
            let sess = ttd_session
                .as_ref()
                .ok_or("No active TTD trace loaded; call `load` or `stream_open` first.")?;
            let target_seq = args
                .seq
                .map(|s| s as u64)
                .unwrap_or_else(|| (sess.total_events() as u64).saturating_sub(1));
            let res = sess.taint_backslice(
                target_seq,
                args.target_reg.as_deref(),
                target_addr,
                max_hops,
            )?;
            Ok(json!({
                "action": "taint_backslice",
                "streaming": false,
                "slice": res,
            }))
        }
        "symbolicate" => {
            let mut addrs = Vec::new();
            if let Some(list) = args.addresses {
                for s in list {
                    addrs.push(evidence::address(&s)?);
                }
            } else if let Some(addr_s) = args.address.as_deref() {
                addrs.push(evidence::address(addr_s)?);
            } else if let Some(sess) = ttd_session.as_ref() {
                let mut seen = std::collections::BTreeSet::new();
                for ev in &sess.trace().events {
                    if ev.pc != 0 && seen.insert(ev.pc) {
                        addrs.push(ev.pc);
                        if addrs.len() >= 128 {
                            break;
                        }
                    }
                }
            } else if let Some(ss) = streaming_ttd.as_mut() {
                let pc = ss.current_pc();
                if pc != 0 {
                    addrs.push(pc);
                }
            }
            if addrs.is_empty() {
                return Err("Provide `addresses`, `address`, or load a TTD trace first.".into());
            }
            let image_base = args
                .image_base
                .as_deref()
                .map(evidence::address)
                .transpose()?;
            let cfg = zeus_dynamic::SymbolicationConfig {
                dsym_paths: args
                    .dsym_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                dwarf_paths: args
                    .dwarf_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                pdb_paths: args
                    .pdb_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                debuginfod_dirs: args
                    .debuginfod_dirs
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                build_id: args.build_id,
                image_base,
            };
            let frames =
                zeus_dynamic::symbolicate_addresses(&addrs, Some(&document.analysis), &cfg)?;
            let mut notes_added = 0usize;
            if args.persist_notes.unwrap_or(false) {
                for f in &frames {
                    if let Some(name) = f.demangled.as_ref().or(f.symbol.as_ref()) {
                        let loc = match (&f.source_file, f.line) {
                            (Some(sf), Some(ln)) => format!("{name} ({sf}:{ln})"),
                            _ => name.clone(),
                        };
                        let entry = notes.entry(f.address).or_default();
                        if entry.note.is_empty() {
                            entry.note = loc;
                            notes_added += 1;
                        }
                    }
                }
            }
            Ok(json!({
                "action": "symbolicate",
                "frames_count": frames.len(),
                "notes_added": notes_added,
                "frames": frames,
            }))
        }
        "step" | "reverse_step" | "continue" | "reverse_continue" | "seek" | "query_state"
        | "watch_history" | "register_history" => {
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_mut()
            {
                match args.action.as_str() {
                    "step" => {
                        ss.step_forward()?;
                    }
                    "reverse_step" => {
                        ss.reverse_step()?;
                    }
                    "seek" => {
                        let target = args.seq.ok_or("Provide `seq` for action='seek'.")? as u64;
                        ss.seek(target)?;
                    }
                    "watch_history" => {
                        let addr_s = args
                            .address
                            .as_deref()
                            .ok_or("Provide `address` for action='watch_history'.")?;
                        let va = evidence::address(addr_s)?;
                        let size = args.size.unwrap_or(4).clamp(1, 4096);
                        let limit = args.limit.unwrap_or(64).clamp(1, 256);
                        let hits = ss.watch_history(va, size, limit)?;
                        return Ok(json!({
                            "action": "watch_history",
                            "streaming": true,
                            "address": format!("0x{va:X}"),
                            "hits_count": hits.len(),
                            "hits": hits,
                        }));
                    }
                    "register_history" => {
                        let reg = args
                            .register
                            .as_deref()
                            .or(args.target_reg.as_deref())
                            .ok_or("Provide `register` for action='register_history'.")?;
                        let limit = args.limit.unwrap_or(64).clamp(1, 512);
                        let entries = ss.register_history(reg, limit)?;
                        return Ok(json!({
                            "action": "register_history",
                            "streaming": true,
                            "register": reg,
                            "entries_count": entries.len(),
                            "entries": entries,
                        }));
                    }
                    "query_state" => {}
                    other => {
                        return Err(format!(
                            "Action '{other}' is only supported for in-memory bounded TTD sessions; use 'seek', 'step', 'reverse_step', 'watch_history', 'register_history', 'reverse_watchpoint', or 'taint_backslice' for streaming TTD."
                        ));
                    }
                }
                let mem_preview = if let Some(addr_s) = args.address.as_deref() {
                    let va = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(16).clamp(1, 4096);
                    let bytes = ss.read_memory(va, len);
                    Some(json!({
                        "address": format!("0x{va:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                        "ascii": bytes.iter().map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' }).collect::<String>(),
                    }))
                } else {
                    None
                };
                let trace_id = ss.meta().trace_id.clone();
                let seq = ss.current_seq();
                let total_events = ss.total_steps();
                let pc = ss.current_pc();
                let regs = ss.registers().clone();
                return Ok(json!({
                    "action": args.action,
                    "streaming": true,
                    "trace_id": trace_id,
                    "seq": seq,
                    "total_events": total_events,
                    "pc": format!("0x{pc:X}"),
                    "registers": regs,
                    "memory": mem_preview,
                }));
            }
            let sess = ttd_session.as_mut().ok_or(
                "No active TTD trace loaded in session; call `zeus_ttd` action='load' or 'stream_open' first.",
            )?;
            let bps: Vec<u64> = args
                .breakpoints
                .unwrap_or_default()
                .iter()
                .filter_map(|s| evidence::address(s).ok())
                .collect();
            match args.action.as_str() {
                "step" => {
                    sess.step_forward()?;
                }
                "reverse_step" => {
                    sess.reverse_step()?;
                }
                "continue" => {
                    sess.continue_forward(&bps);
                }
                "reverse_continue" => {
                    sess.reverse_continue(&bps);
                }
                "seek" => {
                    let target = args.seq.ok_or("Provide `seq` for action='seek'.")?;
                    sess.seek(target)?;
                }
                "watch_history" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for action='watch_history'.")?;
                    let va = evidence::address(addr_s)?;
                    let size = args.size.unwrap_or(4).clamp(1, 4096);
                    let hits = sess.watch_history(va, size);
                    return Ok(json!({
                        "action": "watch_history",
                        "address": format!("0x{va:X}"),
                        "hits_count": hits.len(),
                        "hits": hits,
                    }));
                }
                "register_history" => {
                    let reg = args
                        .register
                        .as_deref()
                        .or(args.target_reg.as_deref())
                        .ok_or("Provide `register` for action='register_history'.")?;
                    let limit = args.limit.unwrap_or(64).clamp(1, 512);
                    let entries = sess.register_history(reg, limit);
                    return Ok(json!({
                        "action": "register_history",
                        "streaming": false,
                        "register": reg,
                        "entries_count": entries.len(),
                        "entries": entries,
                    }));
                }
                _ => {}
            }
            let mem_preview = if let Some(addr_s) = args.address.as_deref() {
                let va = evidence::address(addr_s)?;
                let len = args.length.unwrap_or(16).clamp(1, 4096);
                let bytes = sess.read_memory(va, len);
                Some(json!({
                    "address": format!("0x{va:X}"),
                    "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    "ascii": bytes.iter().map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' }).collect::<String>(),
                }))
            } else {
                None
            };
            Ok(json!({
                "action": args.action,
                "trace_id": sess.trace().trace_id,
                "seq": sess.current_seq(),
                "total_events": sess.total_events(),
                "pc": format!("0x{:X}", sess.current_pc()),
                "registers": sess.registers(),
                "memory": mem_preview,
            }))
        }
        "hypervisor_qmp" => {
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_ttd action='hypervisor_qmp'.")?;
            let mut hv = zeus_dynamic::HypervisorDebugSession::connect_endpoint(
                ep.trim(),
                args.gdb_host_port.as_deref(),
                std::time::Duration::from_secs(3),
            )?;
            let cmd = args.qmp_command.as_deref().unwrap_or("query-status");
            let qmp_result = match cmd {
                "query-status" => {
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "stop" => {
                    hv.qmp.stop()?;
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "cont" => {
                    hv.qmp.cont()?;
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "snapshot_save" => {
                    let tag = args.snapshot_name.as_deref().unwrap_or("zeus_snap");
                    json!({ "output": hv.qmp.save_snapshot(tag)? })
                }
                "snapshot_load" => {
                    let tag = args.snapshot_name.as_deref().unwrap_or("zeus_snap");
                    json!({ "output": hv.qmp.load_snapshot(tag)? })
                }
                "pmemsave" => {
                    let phys = args
                        .address
                        .as_deref()
                        .map(evidence::address)
                        .transpose()?
                        .unwrap_or(0);
                    let size = args.size.unwrap_or(4096);
                    let out =
                        args.output_path.as_deref().or(args.path.as_deref()).ok_or(
                            "Provide `output_path` or `path` when qmp_command='pmemsave'.",
                        )?;
                    hv.qmp.pmemsave(phys, size, out)?
                }
                "dump_guest_memory" => {
                    let out = args.output_path.as_deref().or(args.path.as_deref()).ok_or(
                        "Provide `output_path` or `path` when qmp_command='dump_guest_memory'.",
                    )?;
                    hv.qmp
                        .dump_guest_memory(false, &format!("file:{out}"), None, None)?
                }
                "hmp" => {
                    let hmp = args
                        .hmp_command
                        .as_deref()
                        .ok_or("Provide `hmp_command` when qmp_command='hmp'.")?;
                    json!({ "output": hv.qmp.human_monitor_command(hmp)? })
                }
                other => hv.qmp.execute(other, None)?,
            };
            let gdb_regs = if let Some(ref mut gdb) = hv.gdb {
                let raw = gdb.read_registers().ok();
                let _ = gdb.detach();
                raw.map(|b| zeus_dynamic::gdb_rsp::hex_encode(&b))
            } else {
                None
            };
            Ok(json!({
                "action": "hypervisor_qmp",
                "qmp_command": cmd,
                "result": qmp_result,
                "async_events_count": hv.qmp.events.len(),
                "gdb_registers_hex": gdb_regs,
            }))
        }
        "kdnet_probe" => {
            use std::net::ToSocketAddrs;
            use zeus_dynamic::ExdiTarget;
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_ttd action='kdnet_probe'.")?;
            let remote = ep
                .trim()
                .to_socket_addrs()
                .map_err(|e| format!("Invalid KDNet address '{ep}': {e}"))?
                .next()
                .ok_or("KDNet host resolved to zero addresses")?;
            let key_str = args
                .kdnet_key
                .as_deref()
                .ok_or("Provide `kdnet_key` (w.x.y.z) for kdnet_probe.")?;
            let client = match args.protocol.as_deref() {
                Some("ms_cbc") => {
                    let key = zeus_dynamic::KdNetKey::from_microsoft_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect_ms_cbc(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
                Some("ms_v2" | "v2") => {
                    let key = zeus_dynamic::KdNetKey::from_microsoft_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect_v2(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
                _ => {
                    let key = zeus_dynamic::KdNetKey::from_dotted_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
            };
            let mut exdi = zeus_dynamic::ExdiKdNetAdapter { client };
            let op = args.kdnet_op.as_deref().unwrap_or("get_version");
            let data = match op {
                "get_version" => {
                    let (maj, min) = exdi.get_version()?;
                    json!({ "major": maj, "minor": min })
                }
                "read_virtual" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for kdnet_op='read_virtual'.")?;
                    let va = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(64).clamp(1, 4096) as u32;
                    let bytes = exdi.read_virtual(va, len)?;
                    json!({
                        "address": format!("0x{va:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    })
                }
                "read_physical" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for kdnet_op='read_physical'.")?;
                    let phys = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(64).clamp(1, 4096) as u32;
                    let bytes = exdi.read_physical(phys, len)?;
                    json!({
                        "address": format!("0x{phys:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    })
                }
                "read_context" => {
                    let regs = exdi.read_context(0)?;
                    json!({ "registers": regs })
                }
                other => return Err(format!("Unknown kdnet_op '{other}'.")),
            };
            Ok(json!({
                "action": "kdnet_probe",
                "op": op,
                "result": data,
            }))
        }
        "hv_run" => {
            let code = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let data = match args.data_hex.as_deref() {
                Some(h) => zeus_dynamic::gdb_rsp::hex_decode(h)?,
                None => Vec::new(),
            };
            let trap_writes = args.trap_data_writes.unwrap_or(true);
            let mut vm = zeus_dynamic::AppleHvfVm::new(trap_writes)?;
            let cfg = zeus_dynamic::HvfRunConfig {
                code,
                data,
                initial_regs: args.initial_regs.unwrap_or_default(),
                trap_data_writes: trap_writes,
                single_step: args.single_step.unwrap_or(false),
                max_steps: args.max_steps.unwrap_or(256),
                trace_id: args.trace_id.unwrap_or_else(|| "hvf_el2_ttd".to_owned()),
            };
            let snap = if args.test_snapshot_rollback.unwrap_or(false) {
                Some(vm.save_snapshot())
            } else {
                None
            };
            let summary = vm.run_with_ttd(&cfg)?;
            let rollback_ok = if let Some(s) = snap {
                vm.restore_snapshot(&s, trap_writes);
                let replay = vm.run_with_ttd(&cfg)?;
                replay.final_regs == summary.final_regs
                    && replay.mem_writes_count == summary.mem_writes_count
            } else {
                false
            };
            let events_count = summary.trace.events.len();
            if let Ok(v) = serde_json::to_value(&summary.trace) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(summary.trace.clone()));
            *streaming_ttd = None;
            Ok(json!({
                "action": "hv_run",
                "stop_reason": summary.stop_reason,
                "exits": summary.exits,
                "events_count": events_count,
                "mem_writes_count": summary.mem_writes_count,
                "final_regs": summary.final_regs,
                "final_data_preview_hex": summary.final_data_preview_hex,
                "snapshot_rollback_verified": rollback_ok,
            }))
        }
        other => Err(format!(
            "Unknown zeus_ttd action '{other}'. Use 'decode_pt', 'decode_coresight', 'decode_perf_data', 'from_probe_ring', 'hv_run', 'load', 'stream_ingest', 'stream_open', 'step', 'reverse_step', 'continue', 'reverse_continue', 'seek', 'watch_history', 'reverse_watchpoint', 'register_history', 'taint_backslice', 'symbolicate', 'query_state', 'hypervisor_qmp', or 'kdnet_probe'."
        )),
    }
}
