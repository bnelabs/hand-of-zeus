#![forbid(unsafe_code)]
//! Parallel whole-binary SSA decompilation sweep (`zeus sweep` / `zeus-headless sweep`).

use crate::{
    CliOutput, InputKind, Launch,
    session::{build_store_header, count_goto_words, status_to_store_code, store_code_to_status},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    ffi::OsString,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};
use zeus_analysis::{
    analysis::{Analysis, ReferenceKind},
    document::{Document, Selection, is_project},
};
use zeus_core::{
    HostComputeProfile,
    arch::Architecture,
    db::{
        StoreHeader, StoredDecompiledFn, StoredFunction, StoredInterprocSummary, StoredString,
        ZeusStore,
    },
};
use zeus_decompiler::{
    DecompileOptions, InterprocBudget, decompile_ssa_with_options, extract_interproc_summary,
};
use zeus_firmware::Mapping;

const DEFAULT_DEADLINE_MS: u64 = 5_000;
const HUGE_FN_BYTES: u64 = 32_768;
const SWEEP_USAGE: &str = "Usage: zeus sweep [--workers auto|N] [--deadline-ms MS] [--output OUT.tsv] [--emit-code] [--lazy] [--store DIR] [--cache] [--force] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT";

struct SweepConfig {
    workers: usize,
    explicit_workers: bool,
    deadline_ms: u64,
    output: Option<PathBuf>,
    emit_code: bool,
    lazy: bool,
    force: bool,
    help: bool,
    launch: Launch,
}

struct SweepRow {
    va: u64,
    name: String,
    raw_name: Option<String>,
    size: u64,
    status: &'static str,
    elapsed_ms: u64,
    lines: usize,
    gotos: usize,
    note: String,
}

fn resolve_display_name(analysis: &Analysis, va: u64, raw: &str) -> (String, Option<String>) {
    let demangle_with_suffix = |s: &str| -> Option<String> {
        if let Some(base) = s.strip_suffix("@plt") {
            zeus_formats::demangle::demangle(base).map(|d| format!("{d}@plt"))
        } else {
            zeus_formats::demangle::demangle(s)
        }
    };
    let disp = analysis
        .display_name(va)
        .filter(|d| *d != raw)
        .map(ToOwned::to_owned)
        .or_else(|| demangle_with_suffix(raw));
    match disp {
        Some(d) if d != raw => (d, Some(raw.to_owned())),
        _ => (raw.to_owned(), None),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn parse_sweep_args(args: impl Iterator<Item = OsString>) -> Result<SweepConfig, String> {
    let profile = HostComputeProfile::detect();
    let mut workers_spec: Option<String> = None;
    let mut deadline_ms = DEFAULT_DEADLINE_MS;
    let mut output: Option<PathBuf> = None;
    let mut emit_code = false;
    let mut lazy = false;
    let mut force = false;
    let mut help = false;
    let mut launch_args: Vec<OsString> = Vec::new();
    let mut options = true;
    let mut iter = args;
    while let Some(arg) = iter.next() {
        if options && arg == "--" {
            options = false;
            launch_args.push(arg);
        } else if options && (arg == "--help" || arg == "-h") {
            help = true;
        } else if options && arg == "--emit-code" {
            emit_code = true;
        } else if options && arg == "--lazy" {
            lazy = true;
        } else if options && arg == "--force" {
            force = true;
        } else if options && arg == "--workers" && workers_spec.is_none() {
            let val = iter
                .next()
                .ok_or("Supply 'auto' or 1..=256 after --workers.")?
                .into_string()
                .map_err(|_| "Expected UTF-8 text after --workers.")?;
            workers_spec = Some(val);
        } else if options && arg == "--deadline-ms" {
            let val = iter
                .next()
                .ok_or("Supply milliseconds after --deadline-ms.")?
                .into_string()
                .map_err(|_| "Expected UTF-8 integer after --deadline-ms.")?;
            deadline_ms = val
                .parse::<u64>()
                .map_err(|_| format!("Invalid --deadline-ms value '{val}'."))?;
        } else if options && arg == "--output" && output.is_none() {
            let val = iter.next().ok_or("Supply a path after --output.")?;
            output = Some(PathBuf::from(val));
        } else {
            launch_args.push(arg);
        }
    }
    if help {
        return Ok(SweepConfig {
            workers: 1,
            explicit_workers: false,
            deadline_ms,
            output,
            emit_code,
            lazy,
            force,
            help: true,
            launch: Launch::default(),
        });
    }
    let explicit_workers = workers_spec
        .as_deref()
        .is_some_and(|spec| !spec.eq_ignore_ascii_case("auto"));
    let workers = profile.resolve_workers(workers_spec.as_deref())?;
    let launch = Launch::parse(launch_args.into_iter())?;
    if launch.input.is_none() {
        return Err(SWEEP_USAGE.into());
    }
    Ok(SweepConfig {
        workers,
        explicit_workers,
        deadline_ms,
        output,
        emit_code,
        lazy,
        force,
        help: false,
        launch,
    })
}

fn open_sweep_tsv(path: &Path, emit_code: bool) -> Result<BufWriter<std::fs::File>, String> {
    let file = std::fs::File::create(path)
        .map_err(|e| format!("Could not create sweep TSV '{}': {e}", path.display()))?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    if emit_code {
        writeln!(
            writer,
            "va\tname\tsize\tstatus\telapsed_ms\tlines\tgotos\tnote\tcode_b64"
        )
    } else {
        writeln!(
            writer,
            "va\tname\tsize\tstatus\telapsed_ms\tlines\tgotos\tnote"
        )
    }
    .map_err(|e| format!("Failed writing TSV header: {e}"))?;
    Ok(writer)
}

fn write_tsv_row(
    writer: &mut BufWriter<std::fs::File>,
    row: &SweepRow,
    emit_code: bool,
    code: Option<&str>,
) -> Result<(), String> {
    let clean_name = row.name.replace(['\t', '\n', '\r'], " ");
    let clean_note = row.note.replace(['\t', '\n', '\r'], " ");
    if emit_code {
        let code_b64 = code
            .map(|c| base64_encode(c.as_bytes()))
            .unwrap_or_default();
        writeln!(
            writer,
            "0x{:X}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.va,
            clean_name,
            row.size,
            row.status,
            row.elapsed_ms,
            row.lines,
            row.gotos,
            clean_note,
            code_b64
        )
    } else {
        writeln!(
            writer,
            "0x{:X}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.va,
            clean_name,
            row.size,
            row.status,
            row.elapsed_ms,
            row.lines,
            row.gotos,
            clean_note
        )
    }
    .map_err(|e| format!("Failed writing TSV row: {e}"))
}

fn open_sweep_document(launch: &Launch, lazy: bool) -> Result<Document, String> {
    if let Some(project_path) = launch.project() {
        let (doc, _) = Document::open_project(project_path, &mut |_| {})?;
        return Ok(doc);
    }
    let path = launch.input.as_deref().ok_or(SWEEP_USAGE)?;
    let selection = Selection {
        raw: launch.raw,
        firmware: (launch.kind == InputKind::Firmware).then_some(Mapping::Image),
        ..Selection::default()
    };
    if lazy {
        Document::read_lazy(path, selection, true, &mut |_| {})
    } else {
        Document::read_for_sweep(path, selection, true, &mut |_| {})
    }
}

struct HugeGate {
    in_flight: Mutex<usize>,
    cv: Condvar,
    max_in_flight: usize,
    total_huge: usize,
    next_huge: AtomicUsize,
}

struct HugeSlotGuard<'a>(&'a HugeGate);

impl Drop for HugeSlotGuard<'_> {
    fn drop(&mut self) {
        let mut count = self.0.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        self.0.cv.notify_all();
    }
}

impl HugeGate {
    fn try_claim(&self) -> Option<(usize, HugeSlotGuard<'_>)> {
        let mut count = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if *count >= self.max_in_flight {
            return None;
        }
        let idx = self.next_huge.fetch_add(1, Ordering::Relaxed);
        if idx >= self.total_huge {
            self.cv.notify_all();
            return None;
        }
        *count += 1;
        let guard = HugeSlotGuard(self);
        if idx + 1 >= self.total_huge {
            self.cv.notify_all();
        }
        Some((idx, guard))
    }

    fn wait_and_claim(&self) -> Option<(usize, HugeSlotGuard<'_>)> {
        let mut count = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.next_huge.load(Ordering::Acquire) >= self.total_huge {
                return None;
            }
            if *count < self.max_in_flight {
                let idx = self.next_huge.fetch_add(1, Ordering::Relaxed);
                if idx >= self.total_huge {
                    self.cv.notify_all();
                    return None;
                }
                *count += 1;
                let guard = HugeSlotGuard(self);
                if idx + 1 >= self.total_huge {
                    self.cv.notify_all();
                }
                return Some((idx, guard));
            }
            count = self.cv.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn write_sweep_metadata(
    store: &ZeusStore,
    analysis: &Analysis,
    header: &StoreHeader,
) -> Result<(), String> {
    let stored_fns: Vec<StoredFunction> = analysis
        .functions
        .iter()
        .map(|f| StoredFunction {
            start: f.start,
            end: f.end,
            name: f.name.clone(),
            source: f.source.to_owned(),
        })
        .collect();
    let stored_xrefs: Vec<(u64, u64, u8)> = analysis
        .outgoing(0, u64::MAX)
        .iter()
        .map(|r| {
            let kind = match r.kind {
                ReferenceKind::Call => 0,
                ReferenceKind::Branch => 1,
                ReferenceKind::Data => 2,
            };
            (r.from, r.to, kind)
        })
        .collect();
    let stored_strings: Vec<StoredString> = analysis
        .strings
        .iter()
        .map(|s| StoredString {
            address: s.address,
            length: u32::try_from(s.length).unwrap_or(u32::MAX),
            wide: !matches!(s.encoding, "ascii" | "utf-8"),
            text: s.text.clone(),
        })
        .collect();
    store.write_metadata_batch(header, &stored_fns, &stored_xrefs, &stored_strings)
}

pub(crate) fn run_sweep_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    const STORE_BATCH_SIZE: usize = 512;

    let cfg = parse_sweep_args(args)?;
    if cfg.help {
        return Ok(CliOutput::Text(SWEEP_USAGE.into()));
    }
    let shutdown = zeus_core::signal::register_shutdown_flag();
    let store_dir = cfg.launch.effective_store_dir();
    let binary_label = cfg
        .launch
        .input
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let total_start = Instant::now();
    let is_project_input = cfg.launch.project().is_some();
    let mut document = open_sweep_document(&cfg.launch, cfg.lazy)?;
    let open_ms = total_start.elapsed().as_millis() as u64;
    let discovery_mode = if is_project_input {
        "project"
    } else if cfg.lazy {
        "lazy"
    } else if document.analysis.is_fast_lazy() {
        "fast_embedded"
    } else {
        "full"
    };

    let mut store_state: Option<(ZeusStore, StoreHeader)> = None;
    let mut completed_vas = HashSet::new();
    let mut needs_metadata = false;
    if let Some(ref dir) = store_dir
        && !document.analysis.hash.is_empty()
    {
        let bin_for_index = cfg.launch.input.as_deref().filter(|p| !is_project(p));
        let store = ZeusStore::open_or_create(dir, bin_for_index, &document.analysis.hash)?;
        needs_metadata = cfg.force || store.read_header()?.is_none();
        if !cfg.force && !needs_metadata {
            let existing_sums = store.load_interproc_summaries()?;
            if !existing_sums.is_empty() {
                for (&s_va, s) in &existing_sums {
                    if s.noreturn {
                        document.analysis.noreturn_functions.insert(s_va);
                    }
                }
                document.analysis.interproc_summaries = Some(Arc::new(existing_sums));
            }
            completed_vas = store.completed_decompiled_vas()?;
        }
        let header = build_store_header(&document.analysis, false);
        store_state = Some((store, header));
    }
    let total_exec_bytes: usize = document
        .analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| {
            s.bytes(&document.analysis.bytes[document.analysis.layout.slice.clone()])
                .len()
        })
        .sum();
    let is_x86 = matches!(
        document.analysis.layout.architecture,
        Architecture::X86_64 | Architecture::X86
    );
    let is_embedded_arch = matches!(
        document.analysis.layout.architecture,
        Architecture::Arm
            | Architecture::Thumb
            | Architecture::Mips32
            | Architecture::Mips64
            | Architecture::RiscV32
            | Architecture::RiscV64
            | Architecture::Xtensa
    );
    let is_fast_lazy_embedded = document.analysis.is_fast_lazy() && is_embedded_arch;
    let rss_cap_workers = if is_fast_lazy_embedded && !cfg.explicit_workers {
        2
    } else if is_x86 && total_exec_bytes >= 1_500_000 {
        4
    } else if is_x86 {
        6
    } else if document.analysis.functions.len() >= 15_000 {
        8
    } else {
        12
    };
    let auto_workers = if is_fast_lazy_embedded {
        cfg.workers.clamp(1, rss_cap_workers)
    } else {
        (total_exec_bytes / (48 * 1024))
            .max(6)
            .min(cfg.workers.clamp(1, rss_cap_workers))
    };
    let _ = total_exec_bytes;
    let needs_scc = !is_fast_lazy_embedded
        && document
            .analysis
            .interproc_summaries
            .as_ref()
            .is_none_or(|m| m.len() * 2 < document.analysis.functions.len())
        && (store_state.is_none() || completed_vas.len() < document.analysis.functions.len());
    if needs_scc && !document.analysis.functions.is_empty() {
        let scc_workers = if cfg.explicit_workers {
            cfg.workers.clamp(1, 16)
        } else if is_fast_lazy_embedded {
            auto_workers.min(2)
        } else {
            auto_workers.min(12)
        };
        let sums = zeus_decompiler::interproc::compute_whole_binary_summaries(
            &document.analysis,
            scc_workers,
        );
        if !sums.is_empty() {
            for (&s_va, s) in &sums {
                if s.noreturn {
                    document.analysis.noreturn_functions.insert(s_va);
                }
            }
            if let Some((ref store, _)) = store_state {
                let all_sums: Vec<StoredInterprocSummary> = sums.values().cloned().collect();
                store.write_decompiled_batch(&[], &all_sums)?;
            }
            document.analysis.interproc_summaries = Some(Arc::new(sums));
        }
    }
    let pending_metadata = AtomicBool::new(needs_metadata);

    let analysis = &document.analysis;

    let tsv_writer = cfg
        .output
        .as_deref()
        .map(|path| open_sweep_tsv(path, cfg.emit_code).map(Mutex::new))
        .transpose()?;

    // LPT scheduling partitioned into huge and normal lanes so parallel threads never spike
    // arenas by decompiling too many huge functions concurrently.
    let mut resumed_rows = Vec::with_capacity(completed_vas.len());
    let mut resumed_count = 0usize;
    let mut huge_work = Vec::new();
    let mut normal_work = Vec::new();
    for f in &analysis.functions {
        if completed_vas.contains(&f.start)
            && let Some((ref store, _)) = store_state
            && let Some(rec) = store.read_decompiled(f.start)?
        {
            let (disp_name, raw_name) = resolve_display_name(analysis, rec.va, &rec.name);
            let row = SweepRow {
                va: rec.va,
                name: disp_name,
                raw_name,
                size: rec.size,
                status: store_code_to_status(rec.status),
                elapsed_ms: u64::from(rec.elapsed_ms),
                lines: rec.line_count as usize,
                gotos: rec.goto_count as usize,
                note: rec.note,
            };
            if let Some(ref writer_mutex) = tsv_writer {
                let mut guard = writer_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let code = cfg.emit_code.then_some(rec.c_code.as_str());
                write_tsv_row(&mut guard, &row, cfg.emit_code, code)?;
            }
            resumed_rows.push(row);
            resumed_count += 1;
            continue;
        }
        let item = (f.start, f.name.clone(), f.end.saturating_sub(f.start));
        if item.2 >= HUGE_FN_BYTES {
            huge_work.push(item);
        } else {
            normal_work.push(item);
        }
    }
    huge_work.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    normal_work.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let total_work = huge_work.len() + normal_work.len();

    let num_threads = if cfg.explicit_workers {
        cfg.workers.min(total_work.max(1)).max(1)
    } else {
        auto_workers.min(total_work.max(1)).max(1)
    };
    let max_huge = if num_threads <= 6 { 1 } else { 2 };

    let opts = DecompileOptions {
        deadline_ms: Some(cfg.deadline_ms),
        interproc: InterprocBudget::Sweep,
        emit_tokens: false,
        ..DecompileOptions::default()
    };
    let scoped_types = zeus_types::shards::build_scoped_library(&analysis.layout, &analysis.bytes);

    let store_ref = store_state.as_ref().map(|(s, _)| s);
    let store_batch: Mutex<(Vec<StoredDecompiledFn>, Vec<StoredInterprocSummary>)> = Mutex::new((
        Vec::with_capacity(if store_ref.is_some() {
            STORE_BATCH_SIZE
        } else {
            0
        }),
        Vec::with_capacity(if store_ref.is_some() {
            STORE_BATCH_SIZE
        } else {
            0
        }),
    ));

    let run_one = |&(va, ref name, size): &(u64, String, u64)| -> Result<SweepRow, String> {
        let fn_start = Instant::now();
        let (row, c_code, sig_opt, sum_opt) = match decompile_ssa_with_options(
            analysis,
            va,
            Some(&scoped_types),
            None,
            None,
            None,
            opts.clone(),
        ) {
            Ok(res) => {
                let c_code =
                    (cfg.emit_code || store_ref.is_some()).then(|| res.pseudocode.text(name));
                let gotos = if let Some(ref text) = c_code {
                    count_goto_words(text)
                } else {
                    res.pseudocode
                        .lines
                        .iter()
                        .map(|line| count_goto_words(&line.text))
                        .sum()
                };
                let status_code = status_to_store_code(res.status);
                let sig = store_ref.is_some().then(|| res.signature.clone());
                let summary = store_ref
                    .is_some()
                    .then(|| extract_interproc_summary(analysis, &res, va));
                let (disp_name, raw_name) = resolve_display_name(analysis, va, name);
                let row = SweepRow {
                    va,
                    name: disp_name,
                    raw_name,
                    size,
                    status: store_code_to_status(status_code),
                    elapsed_ms: fn_start.elapsed().as_millis() as u64,
                    lines: res.pseudocode.lines.len(),
                    gotos,
                    note: res.budget_reason.unwrap_or_default(),
                };
                (row, c_code, sig, summary)
            }
            Err(err) => {
                let (disp_name, raw_name) = resolve_display_name(analysis, va, name);
                (
                    SweepRow {
                        va,
                        name: disp_name,
                        raw_name,
                        size,
                        status: "error",
                        elapsed_ms: fn_start.elapsed().as_millis() as u64,
                        lines: 0,
                        gotos: 0,
                        note: err,
                    },
                    None,
                    None,
                    None,
                )
            }
        };
        if let Some(ref writer_mutex) = tsv_writer {
            let mut guard = writer_mutex.lock().unwrap_or_else(|e| e.into_inner());
            write_tsv_row(&mut guard, &row, cfg.emit_code, c_code.as_deref())?;
        }
        if let Some(store) = store_ref
            && row.status != "error"
        {
            let text = c_code.unwrap_or_default();
            let sig = sig_opt.unwrap_or_default();
            let rec = StoredDecompiledFn {
                va: row.va,
                name: row.name.clone(),
                size: row.size,
                status: match row.status {
                    "complete" => 0,
                    "partial" => 1,
                    "budget_exceeded" => 2,
                    _ => 3,
                },
                elapsed_ms: u32::try_from(row.elapsed_ms).unwrap_or(u32::MAX),
                line_count: u32::try_from(row.lines).unwrap_or(u32::MAX),
                goto_count: u32::try_from(row.gotos).unwrap_or(u32::MAX),
                note: row.note.clone(),
                signature: sig,
                c_code: text,
            };
            let flush = {
                let mut guard = store_batch.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.push(rec);
                if let Some(s) = sum_opt {
                    guard.1.push(s);
                }
                if guard.0.len() >= STORE_BATCH_SIZE {
                    Some((std::mem::take(&mut guard.0), std::mem::take(&mut guard.1)))
                } else {
                    None
                }
            };
            if let Some((fns, sums)) = flush {
                store.write_decompiled_batch(&fns, &sums)?;
            }
        }
        Ok(row)
    };

    let decompile_start = Instant::now();
    let mut rows: Vec<SweepRow> = if total_work == 0 {
        Vec::new()
    } else if num_threads == 1 {
        let mut out = Vec::with_capacity(total_work);
        for item in huge_work.iter().chain(normal_work.iter()) {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            out.push(run_one(item)?);
        }
        out
    } else {
        let gate = HugeGate {
            in_flight: Mutex::new(0),
            cv: Condvar::new(),
            max_in_flight: max_huge,
            total_huge: huge_work.len(),
            next_huge: AtomicUsize::new(0),
        };
        let normal_idx = AtomicUsize::new(0);
        let worker_fn = || -> Result<Vec<SweepRow>, String> {
            let mut local = Vec::new();
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if gate.next_huge.load(Ordering::Relaxed) < gate.total_huge
                    && let Some((idx, _guard)) = gate.try_claim()
                {
                    local.push(run_one(&huge_work[idx])?);
                    continue;
                }
                if pending_metadata.swap(false, Ordering::AcqRel)
                    && let Some((ref store, ref hdr)) = store_state
                {
                    write_sweep_metadata(store, analysis, hdr)?;
                }
                let nidx = normal_idx.fetch_add(1, Ordering::Relaxed);
                if nidx < normal_work.len() {
                    local.push(run_one(&normal_work[nidx])?);
                    continue;
                }
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if let Some((idx, _guard)) = gate.wait_and_claim() {
                    local.push(run_one(&huge_work[idx])?);
                    continue;
                }
                if let Some(store) = store_ref
                    && *gate.in_flight.lock().unwrap_or_else(|e| e.into_inner()) > 0
                {
                    let early = {
                        let mut guard = store_batch.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.0.is_empty() {
                            None
                        } else {
                            Some((std::mem::take(&mut guard.0), std::mem::take(&mut guard.1)))
                        }
                    };
                    if let Some((fns, sums)) = early {
                        store.write_decompiled_batch(&fns, &sums)?;
                    }
                }
                break;
            }
            Ok(local)
        };
        let chunks: Vec<Result<Vec<SweepRow>, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..num_threads).map(|_| scope.spawn(worker_fn)).collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("Sweep worker thread panicked.".into()))
                })
                .collect()
        });
        let mut out = Vec::with_capacity(total_work);
        for chunk in chunks {
            out.extend(chunk?);
        }
        out
    };
    rows.extend(resumed_rows);
    let decompile_ms = decompile_start.elapsed().as_millis() as u64;

    if pending_metadata.swap(false, Ordering::AcqRel)
        && let Some((ref store, ref hdr)) = store_state
    {
        write_sweep_metadata(store, analysis, hdr)?;
    }
    let interrupted = shutdown.load(Ordering::Relaxed);
    if let Some((ref store, mut hdr)) = store_state {
        let (rem_fns, rem_sums) = {
            let mut guard = store_batch.lock().unwrap_or_else(|e| e.into_inner());
            (std::mem::take(&mut guard.0), std::mem::take(&mut guard.1))
        };
        if !interrupted {
            hdr.sweep_complete = true;
        }
        store.finish_decompiled_batch(&rem_fns, &rem_sums, (!interrupted).then_some(&hdr))?;
    }

    if let Some(writer_mutex) = tsv_writer {
        let mut guard = writer_mutex.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .flush()
            .map_err(|e| format!("Failed flushing sweep TSV: {e}"))?;
    }

    let mut complete = 0usize;
    let mut partial = 0usize;
    let mut budget_exceeded = 0usize;
    let mut errors = 0usize;
    let mut total_gotos = 0usize;
    let mut total_lines = 0usize;
    let mut slowest: Vec<usize> = Vec::with_capacity(11);
    for (i, row) in rows.iter().enumerate() {
        match row.status {
            "complete" => complete += 1,
            "partial" => partial += 1,
            "budget_exceeded" => budget_exceeded += 1,
            _ => errors += 1,
        }
        total_gotos += row.gotos;
        total_lines += row.lines;
        let cmp_key = (std::cmp::Reverse(row.elapsed_ms), row.va);
        let pos = slowest.partition_point(|&j| {
            let other = &rows[j];
            (std::cmp::Reverse(other.elapsed_ms), other.va) <= cmp_key
        });
        if pos < 10 {
            slowest.insert(pos, i);
            if slowest.len() > 10 {
                slowest.pop();
            }
        }
    }

    let slowest_json: Vec<Value> = slowest
        .into_iter()
        .map(|idx| {
            let row = &rows[idx];
            let mut obj = json!({
                "va": format!("0x{:X}", row.va),
                "name": row.name,
                "size": row.size,
                "status": row.status,
                "elapsed_ms": row.elapsed_ms,
                "lines": row.lines,
                "gotos": row.gotos,
                "note": row.note,
            });
            if let Some(ref raw) = row.raw_name
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("raw_name".to_owned(), json!(raw));
            }
            obj
        })
        .collect();

    Ok(CliOutput::Json(json!({
        "binary": binary_label,
        "architecture": analysis.layout.architecture.label(),
        "workers": num_threads,
        "deadline_ms": cfg.deadline_ms,
        "total_functions": rows.len(),
        "complete": complete,
        "partial": partial,
        "budget_exceeded": budget_exceeded,
        "errors": errors,
        "total_gotos": total_gotos,
        "total_lines": total_lines,
        "open_ms": open_ms,
        "decompile_ms": decompile_ms,
        "elapsed_ms": total_start.elapsed().as_millis() as u64,
        "output_tsv": cfg.output.as_ref().map(|p| p.display().to_string()),
        "emit_code": cfg.emit_code,
        "lazy": cfg.lazy,
        "discovery_mode": discovery_mode,
        "store": store_dir.as_ref().map(|p| p.display().to_string()),
        "resumed": resumed_count,
        "interrupted": interrupted,
        "slowest": slowest_json,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_goto_words_respects_word_boundaries() {
        assert_eq!(count_goto_words("goto label_1;"), 1);
        assert_eq!(count_goto_words("if (x) goto bb_2; else goto bb_3;"), 2);
        assert_eq!(count_goto_words("my_goto_fn(); goto_label:"), 0);
        assert_eq!(count_goto_words("goto"), 1);
    }

    #[test]
    fn base64_encode_matches_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn parse_sweep_args_parses_flags_and_input() {
        let args = vec![
            OsString::from("--workers"),
            OsString::from("4"),
            OsString::from("--deadline-ms"),
            OsString::from("2500"),
            OsString::from("--output"),
            OsString::from("/tmp/out.tsv"),
            OsString::from("--emit-code"),
            OsString::from("--force"),
            OsString::from("--"),
            OsString::from("/tmp/bin"),
        ];
        let cfg = parse_sweep_args(args.into_iter()).unwrap();
        assert_eq!(cfg.workers, 4);
        assert!(cfg.explicit_workers);
        assert_eq!(cfg.deadline_ms, 2500);
        assert_eq!(cfg.output.as_deref(), Some(Path::new("/tmp/out.tsv")));
        assert!(cfg.emit_code);
        assert!(!cfg.lazy);
        assert!(cfg.force);
        assert!(!cfg.help);
        assert_eq!(cfg.launch.input.as_deref(), Some(Path::new("/tmp/bin")));

        let lazy_cfg = parse_sweep_args(
            vec![
                OsString::from("--lazy"),
                OsString::from("--"),
                OsString::from("/tmp/bin"),
            ]
            .into_iter(),
        )
        .unwrap();
        assert!(lazy_cfg.lazy);

        let help_cfg = parse_sweep_args(vec![OsString::from("--help")].into_iter()).unwrap();
        assert!(help_cfg.help);
    }

    fn build_synthetic_pie_elf64_x86_64() -> Vec<u8> {
        let mut buf = vec![0u8; 0x10200];
        // ELF64 header (ET_DYN, EM_X86_64, entry = 0x1000)
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        let shoff: u64 = 0x10100;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

        // Program header: PT_LOAD PF_R|PF_X, offset=0x1000, vaddr=0x1000, filesz=memsz=0xf000
        let ph = 64usize;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        buf[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        buf[ph + 24..ph + 32].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        buf[ph + 32..ph + 40].copy_from_slice(&0xf000u64.to_le_bytes()); // p_filesz
        buf[ph + 40..ph + 48].copy_from_slice(&0xf000u64.to_le_bytes()); // p_memsz
        buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

        // .text at 0x1000:
        //   0x1000: call 0x1010 (e8 0b 00 00 00); ret (c3)
        //   0x1010: mov eax, 42 (b8 2a 00 00 00); ret (c3)
        buf[0x1000..0x1006].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]);
        buf[0x1010..0x1016].copy_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);

        // .shstrtab at 0x10000: "\0.text\0.shstrtab\0"
        let shstrtab = b"\0.text\0.shstrtab\0";
        buf[0x10000..0x10000 + shstrtab.len()].copy_from_slice(shstrtab);

        // Section headers at 0x10100: [NULL, .text, .shstrtab]
        let s1 = shoff as usize + 64;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name = ".text"
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
        buf[s1 + 16..s1 + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // sh_addr
        buf[s1 + 24..s1 + 32].copy_from_slice(&0x1000u64.to_le_bytes()); // sh_offset
        buf[s1 + 32..s1 + 40].copy_from_slice(&0xf000u64.to_le_bytes()); // sh_size
        buf[s1 + 56..s1 + 64].copy_from_slice(&16u64.to_le_bytes()); // sh_addralign

        let s2 = shoff as usize + 128;
        buf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // sh_name = ".shstrtab"
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s2 + 24..s2 + 32].copy_from_slice(&0x10000u64.to_le_bytes()); // sh_offset
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes()); // sh_size
        buf[s2 + 56..s2 + 64].copy_from_slice(&1u64.to_le_bytes()); // sh_addralign

        buf
    }

    #[test]
    fn sweep_pie_elf_discovers_all_functions_by_default_and_respects_lazy() {
        let dir = tempfile::tempdir().unwrap();
        let elf_path = dir.path().join("synthetic_pie.elf");
        std::fs::write(&elf_path, build_synthetic_pie_elf64_x86_64()).unwrap();

        let full_args = vec![
            OsString::from("--workers"),
            OsString::from("2"),
            OsString::from("--"),
            elf_path.as_os_str().to_owned(),
        ];
        let CliOutput::Json(full) = run_sweep_cli(full_args.into_iter()).unwrap() else {
            panic!("expected json summary");
        };
        assert_eq!(full["errors"], 0);
        assert_eq!(full["lazy"], false);
        assert_eq!(full["discovery_mode"], "full");
        assert!(
            full["total_functions"].as_u64().unwrap_or(0) >= 2,
            "expected full discovery to find entry and callee, got: {full}"
        );

        let lazy_args = vec![
            OsString::from("--lazy"),
            OsString::from("--workers"),
            OsString::from("2"),
            OsString::from("--"),
            elf_path.as_os_str().to_owned(),
        ];
        let CliOutput::Json(lazy) = run_sweep_cli(lazy_args.into_iter()).unwrap() else {
            panic!("expected json summary");
        };
        assert_eq!(lazy["errors"], 0);
        assert_eq!(lazy["lazy"], true);
        assert_eq!(lazy["discovery_mode"], "lazy");
        assert_eq!(
            lazy["total_functions"], 1,
            "unexpected lazy summary: {lazy}"
        );
    }

    #[test]
    fn run_sweep_cli_succeeds_on_raw_arm64_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("tiny.bin");
        let tsv_path = dir.path().join("out.tsv");
        // ARM64: mov w0, #42; ret
        std::fs::write(&bin_path, [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]).unwrap();
        let args = vec![
            OsString::from("--workers"),
            OsString::from("2"),
            OsString::from("--emit-code"),
            OsString::from("--output"),
            tsv_path.as_os_str().to_owned(),
            OsString::from("--raw"),
            OsString::from("arm64:0x1000:little"),
            OsString::from("--"),
            bin_path.as_os_str().to_owned(),
        ];
        let CliOutput::Json(summary) = run_sweep_cli(args.into_iter()).unwrap() else {
            panic!("expected json summary");
        };
        assert_eq!(summary["total_functions"], 1);
        assert_eq!(summary["complete"], 1);
        assert_eq!(summary["errors"], 0);
        assert!(tsv_path.exists());
        let tsv = std::fs::read_to_string(&tsv_path).unwrap();
        assert!(tsv.contains("code_b64"));
        assert!(tsv.contains("0x1000"));
        assert!(tsv.contains("complete"));
    }

    #[test]
    fn sweep_store_resumes_and_warm_decompile_triage_hit() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("tiny_arm64.bin");
        let store_dir = dir.path().join("store");
        let tsv1 = dir.path().join("run1.tsv");
        let tsv2 = dir.path().join("run2.tsv");
        std::fs::write(&bin_path, [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]).unwrap();

        let make_sweep_args = |tsv: &Path, force: bool| {
            let mut v = vec![
                OsString::from("--workers"),
                OsString::from("2"),
                OsString::from("--emit-code"),
                OsString::from("--output"),
                tsv.as_os_str().to_owned(),
                OsString::from("--store"),
                store_dir.as_os_str().to_owned(),
                OsString::from("--raw"),
                OsString::from("arm64:0x1000:little"),
            ];
            if force {
                v.push(OsString::from("--force"));
            }
            v.push(OsString::from("--"));
            v.push(bin_path.as_os_str().to_owned());
            v
        };

        // 1. Cold sweep populates store
        let CliOutput::Json(s1) = run_sweep_cli(make_sweep_args(&tsv1, false).into_iter()).unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(s1["total_functions"], 1);
        assert_eq!(s1["complete"], 1);
        assert_eq!(s1["resumed"], 0);
        assert_eq!(s1["interrupted"], false);

        // 2. Resumed sweep skips already-completed function and emits TSV code_b64
        let CliOutput::Json(s2) = run_sweep_cli(make_sweep_args(&tsv2, false).into_iter()).unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(s2["total_functions"], 1);
        assert_eq!(s2["complete"], 1);
        assert_eq!(s2["resumed"], 1);
        let tsv2_text = std::fs::read_to_string(&tsv2).unwrap();
        assert!(tsv2_text.contains("0x1000"));
        assert!(tsv2_text.contains("code_b64"));

        // 3. --force recomputes from scratch
        let CliOutput::Json(s3) = run_sweep_cli(make_sweep_args(&tsv2, true).into_iter()).unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(s3["resumed"], 0);
        assert_eq!(s3["complete"], 1);

        // 4. Warm CLI `decompile --store` returns store_hit=true without opening binary
        let CliOutput::Json(dec_json) = crate::cli_result(
            "decompile",
            [
                OsString::from("--json"),
                OsString::from("--store"),
                store_dir.as_os_str().to_owned(),
                bin_path.as_os_str().to_owned(),
                OsString::from("0x1000"),
            ]
            .into_iter(),
        )
        .unwrap() else {
            panic!("expected decompile json");
        };
        assert_eq!(dec_json["store_hit"], true);
        assert_eq!(dec_json["va"], "0x1000");
        let code = dec_json["code"].as_str().unwrap();
        assert!(
            code.contains("42") || code.to_ascii_lowercase().contains("0x2a"),
            "unexpected code: {code}"
        );

        // 5. Cold + warm `triage --store` round-trip
        let triage_args = || {
            [
                OsString::from("--store"),
                store_dir.as_os_str().to_owned(),
                OsString::from("--raw"),
                OsString::from("arm64:0x1000:little"),
                bin_path.as_os_str().to_owned(),
            ]
            .into_iter()
        };
        let CliOutput::Text(t1) = crate::cli_result("triage", triage_args()).unwrap() else {
            panic!("expected text triage");
        };
        let CliOutput::Text(t2) = crate::cli_result("triage", triage_args()).unwrap() else {
            panic!("expected warm text triage");
        };
        assert_eq!(t1, t2);
        assert!(!t1.is_empty());
    }

    #[test]
    fn resolve_display_name_demangles_itanium_and_plt_suffix() {
        let layout = zeus_core::arch::Layout::file_bytes("test", 16);
        let analysis = Analysis::with_layout(
            std::sync::Arc::from(vec![0u8; 16].as_slice()),
            layout,
            &mut |_| {},
        );
        let (disp, raw) =
            resolve_display_name(&analysis, 0x1000, "_ZN4pugi8xml_node12remove_childERKS0_");
        assert_eq!(disp, "pugi::xml_node::remove_child(pugi::xml_node const&)");
        assert_eq!(
            raw.as_deref(),
            Some("_ZN4pugi8xml_node12remove_childERKS0_")
        );

        let (disp_plt, raw_plt) =
            resolve_display_name(&analysis, 0x1020, "_ZNK4pugi14xpath_node_set4sizeEv@plt");
        assert_eq!(disp_plt, "pugi::xpath_node_set::size() const@plt");
        assert_eq!(
            raw_plt.as_deref(),
            Some("_ZNK4pugi14xpath_node_set4sizeEv@plt")
        );

        let (plain, plain_raw) = resolve_display_name(&analysis, 0x1040, "sub_1040");
        assert_eq!(plain, "sub_1040");
        assert!(plain_raw.is_none());
    }
}
