#![forbid(unsafe_code)]
//! Whole-binary compilable C11 project exporter (`zeus export-c` / `zeus_export_c`).

use crate::native_abi::{VarargKind, format_arg_index_for_import};
use crate::ssa_decompile::{PreparedSsaFunction, prepare_ssa_function};
use crate::switches::Switch;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian, Section, WasmModuleInfo, WasmValType};
use zeus_formats::metadata::{MachoFixupTarget, macho_chained_fixup_entries};
use zeus_ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use zeus_types::TypeLibrary;

const MAX_ARENA_GAP: u64 = 4 * 1024 * 1024;
const MAX_ARENA_SPAN: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ExportCOptions {
    pub verify_compile: bool,
    pub binary_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportedFunctionInfo {
    pub address: u64,
    pub hex_address: String,
    pub original_name: String,
    pub c_name: String,
    pub gp_arity: usize,
    pub fp_arity: usize,
    pub status: String,
    pub runtime_helpers_used: Vec<String>,
    pub unsupported_constructs: Vec<String>,
    pub instruction_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportCReport {
    pub output_dir: String,
    pub architecture: String,
    pub format: String,
    pub endian: String,
    pub files: Vec<String>,
    pub functions: Vec<ExportedFunctionInfo>,
    pub idiomatic_clean_count: usize,
    pub runtime_assisted_count: usize,
    pub strings_recovered: usize,
    pub globals_bytes: usize,
    pub relocations_applied: usize,
    pub unresolved_imports: Vec<String>,
    pub entry_function: Option<String>,
    pub compile_checked: bool,
    pub compile_ok: Option<bool>,
    pub compile_stderr: Option<String>,
}

#[derive(Clone, Debug)]
struct DataArena {
    id: usize,
    base_va: u64,
    span_bytes: usize,
    sections: Vec<ArenaSection>,
}

#[derive(Clone, Debug)]
struct ArenaSection {
    va: u64,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
enum RelocTarget {
    Func(u64),
    Data { va: u64, addend: i64 },
    ImportFunc(String),
    ImportData(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct LocalKey {
    space: Space,
    offset: u64,
    version: u32,
    is_vec128: bool,
}

#[derive(Clone, Debug)]
struct ExportedFuncMeta {
    address: u64,
    original_name: String,
    c_name: String,
    gp_arity: usize,
    fp_arity: usize,
    has_sret_x8: bool,
}

/// Export a self-contained, buildable C11 project from `analysis` into `out_dir`.
pub fn export_compilable_c_project(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    out_dir: &Path,
    options: &ExportCOptions,
) -> Result<ExportCReport, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "Failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;

    let is_wasm =
        analysis.layout.architecture == Architecture::Wasm && analysis.layout.wasm.is_some();
    let ptr_bytes = u64::from(analysis.layout.architecture.bits() / 8).max(4);
    let little_endian = analysis.layout.endian == Endian::Little;

    // 1. Collect & prepare all non-stub user functions
    let mut prepared_list: Vec<PreparedSsaFunction> = Vec::new();
    let mut seen_addrs = BTreeSet::new();
    for f in &analysis.functions {
        if !seen_addrs.insert(f.start) {
            continue;
        }
        if is_stub_or_import_func(analysis, f.start, &f.name) {
            continue;
        }
        if let Ok(prep) = prepare_ssa_function(analysis, f.start, types) {
            prepared_list.push(prep);
        }
    }

    // 2. Build canonical function metadata + interprocedural arity fixed point
    let mut func_metas: BTreeMap<u64, ExportedFuncMeta> = BTreeMap::new();
    for prep in &prepared_list {
        let (gp_arity, fp_arity) = initial_function_arity(analysis, prep, is_wasm);
        func_metas.insert(
            prep.address,
            ExportedFuncMeta {
                address: prep.address,
                original_name: prep.name.clone(),
                c_name: format!("hoz_fn_{:X}", prep.address),
                gp_arity,
                fp_arity,
                has_sret_x8: prep.has_sret_x8 && !is_wasm,
            },
        );
    }
    reconcile_interprocedural_arities(&prepared_list, &mut func_metas, is_wasm);

    // 3. Build data arenas & relocations (or Wasm memory/globals/tables)
    let arenas = if is_wasm {
        Vec::new()
    } else {
        build_data_arenas(analysis)
    };
    let globals_bytes: usize = if is_wasm {
        analysis.layout.wasm.as_deref().map_or(0, |w| {
            w.memories
                .iter()
                .map(|m| m.min_pages.max(1) as usize * 65536)
                .sum()
        })
    } else {
        arenas.iter().map(|a| a.span_bytes).sum()
    };

    let mut used_imports: BTreeSet<String> = BTreeSet::new();
    let mut used_got_data: BTreeSet<String> = BTreeSet::new();
    let mut unresolved_imports: BTreeSet<String> = BTreeSet::new();

    let relocs = if is_wasm {
        BTreeMap::new()
    } else {
        collect_relocations(
            analysis,
            &arenas,
            &func_metas,
            &mut used_imports,
            &mut used_got_data,
            &mut unresolved_imports,
        )
    };

    // 4. Emit funcs.c first so we know every import actually referenced by user functions
    let mut func_infos = Vec::with_capacity(prepared_list.len());
    let mut funcs_body = String::new();
    writeln!(
        funcs_body,
        "/* Auto-generated by Hand of Zeus (HoZ) C11 Recompilation Engine */"
    )
    .ok();
    writeln!(funcs_body, "#include \"hoz_runtime.h\"").ok();
    writeln!(funcs_body, "#include \"hoz_globals.h\"").ok();
    writeln!(funcs_body, "#include \"hoz_imports.h\"\n").ok();

    for prep in &prepared_list {
        let meta = &func_metas[&prep.address];
        writeln!(
            funcs_body,
            "{}; /* {} @ 0x{:X} */",
            format_c_prototype(meta),
            sanitize_comment(&meta.original_name),
            meta.address
        )
        .ok();
    }
    funcs_body.push('\n');

    for prep in &prepared_list {
        let meta = &func_metas[&prep.address];
        let mut helpers_used = BTreeSet::new();
        let mut unsupported = BTreeSet::new();
        let body = emit_function_c(
            analysis,
            prep,
            meta,
            &func_metas,
            &arenas,
            is_wasm,
            ptr_bytes,
            &mut used_imports,
            &mut unresolved_imports,
            &mut helpers_used,
            &mut unsupported,
        );
        funcs_body.push_str(&body);
        funcs_body.push('\n');

        let status = if !unsupported.is_empty() || !helpers_used.is_empty() {
            "runtime_assisted".to_owned()
        } else {
            "idiomatic_clean".to_owned()
        };
        func_infos.push(ExportedFunctionInfo {
            address: prep.address,
            hex_address: format!("0x{:X}", prep.address),
            original_name: prep.name.clone(),
            c_name: meta.c_name.clone(),
            gp_arity: meta.gp_arity,
            fp_arity: meta.fp_arity,
            status,
            runtime_helpers_used: helpers_used.into_iter().collect(),
            unsupported_constructs: unsupported.into_iter().collect(),
            instruction_count: prep.zir.instruction_count(),
        });
    }

    // 5. Generate hoz_runtime.h, hoz_imports.h, hoz_globals.h, hoz_globals.c, main.c, Makefile
    let runtime_h = generate_runtime_h(little_endian);
    let imports_h = generate_imports_h(&used_imports, &used_got_data, &mut unresolved_imports);
    let (globals_h, globals_c) = if is_wasm {
        let default_wasm = WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        generate_wasm_globals(analysis, wasm, &func_metas)
    } else {
        generate_native_globals(&arenas, &relocs, &func_metas)
    };
    let (entry_fn, main_c) = generate_main_c(analysis, &func_metas, is_wasm);
    let target_name = options
        .binary_name
        .as_deref()
        .map(sanitize_c_ident)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rebuilt".to_owned());
    let makefile = generate_makefile(&target_name);

    let file_map = [
        ("hoz_runtime.h", runtime_h),
        ("hoz_globals.h", globals_h),
        ("hoz_globals.c", globals_c),
        ("hoz_imports.h", imports_h),
        ("funcs.c", funcs_body),
        ("main.c", main_c),
        ("Makefile", makefile),
    ];
    let mut emitted_files = Vec::new();
    for (fname, content) in &file_map {
        std::fs::write(out_dir.join(fname), content)
            .map_err(|e| format!("Failed to write {fname}: {e}"))?;
        emitted_files.push((*fname).to_owned());
    }

    let idiomatic_clean_count = func_infos
        .iter()
        .filter(|f| f.status == "idiomatic_clean")
        .count();
    let runtime_assisted_count = func_infos.len() - idiomatic_clean_count;

    let (compile_checked, compile_ok, compile_stderr) = if options.verify_compile {
        let out = std::process::Command::new("cc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wno-unused-variable",
                "-Wno-unused-label",
                "-Wno-unused-function",
                "-Wno-unused-but-set-variable",
                "-Wno-format-security",
                "main.c",
                "funcs.c",
                "hoz_globals.c",
                "-o",
                &target_name,
                "-lm",
            ])
            .current_dir(out_dir)
            .output();
        match out {
            Ok(res) => {
                let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
                (
                    true,
                    Some(res.status.success()),
                    (!stderr.is_empty()).then_some(stderr),
                )
            }
            Err(e) => (true, Some(false), Some(format!("Failed to invoke cc: {e}"))),
        }
    } else {
        (false, None, None)
    };

    emitted_files.push("manifest.json".to_owned());
    let report = ExportCReport {
        output_dir: out_dir.display().to_string(),
        architecture: analysis.layout.architecture.label().to_owned(),
        format: analysis.layout.format.to_owned(),
        endian: match analysis.layout.endian {
            Endian::Little => "little".to_owned(),
            Endian::Big => "big".to_owned(),
        },
        files: emitted_files,
        functions: func_infos,
        idiomatic_clean_count,
        runtime_assisted_count,
        strings_recovered: analysis.strings.len(),
        globals_bytes,
        relocations_applied: relocs.len(),
        unresolved_imports: unresolved_imports.into_iter().collect(),
        entry_function: entry_fn,
        compile_checked,
        compile_ok,
        compile_stderr,
    };

    let manifest_json = format_report_json(&report);
    std::fs::write(out_dir.join("manifest.json"), manifest_json)
        .map_err(|e| format!("Failed to write manifest.json: {e}"))?;

    Ok(report)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn format_report_json(r: &ExportCReport) -> String {
    let mut s = String::new();
    writeln!(s, "{{").ok();
    writeln!(s, "  \"output_dir\": {},", json_escape(&r.output_dir)).ok();
    writeln!(s, "  \"architecture\": {},", json_escape(&r.architecture)).ok();
    writeln!(s, "  \"format\": {},", json_escape(&r.format)).ok();
    writeln!(s, "  \"endian\": {},", json_escape(&r.endian)).ok();
    writeln!(s, "  \"files\": {},", format_json_str_array(&r.files)).ok();
    writeln!(
        s,
        "  \"idiomatic_clean_count\": {},",
        r.idiomatic_clean_count
    )
    .ok();
    writeln!(
        s,
        "  \"runtime_assisted_count\": {},",
        r.runtime_assisted_count
    )
    .ok();
    writeln!(s, "  \"strings_recovered\": {},", r.strings_recovered).ok();
    writeln!(s, "  \"globals_bytes\": {},", r.globals_bytes).ok();
    writeln!(s, "  \"relocations_applied\": {},", r.relocations_applied).ok();
    writeln!(
        s,
        "  \"unresolved_imports\": {},",
        format_json_str_array(&r.unresolved_imports)
    )
    .ok();
    writeln!(
        s,
        "  \"entry_function\": {},",
        r.entry_function
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_escape)
    )
    .ok();
    writeln!(s, "  \"compile_checked\": {},", r.compile_checked).ok();
    writeln!(
        s,
        "  \"compile_ok\": {},",
        r.compile_ok
            .map_or_else(|| "null".to_owned(), |b| b.to_string())
    )
    .ok();
    writeln!(
        s,
        "  \"compile_stderr\": {},",
        r.compile_stderr
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_escape)
    )
    .ok();
    writeln!(s, "  \"functions\": [").ok();
    for (idx, f) in r.functions.iter().enumerate() {
        let comma = if idx + 1 < r.functions.len() { "," } else { "" };
        writeln!(s, "    {{").ok();
        writeln!(s, "      \"address\": {},", f.address).ok();
        writeln!(s, "      \"hex_address\": {},", json_escape(&f.hex_address)).ok();
        writeln!(
            s,
            "      \"original_name\": {},",
            json_escape(&f.original_name)
        )
        .ok();
        writeln!(s, "      \"c_name\": {},", json_escape(&f.c_name)).ok();
        writeln!(s, "      \"gp_arity\": {},", f.gp_arity).ok();
        writeln!(s, "      \"fp_arity\": {},", f.fp_arity).ok();
        writeln!(s, "      \"status\": {},", json_escape(&f.status)).ok();
        writeln!(
            s,
            "      \"runtime_helpers_used\": {},",
            format_json_str_array(&f.runtime_helpers_used)
        )
        .ok();
        writeln!(
            s,
            "      \"unsupported_constructs\": {},",
            format_json_str_array(&f.unsupported_constructs)
        )
        .ok();
        writeln!(s, "      \"instruction_count\": {}", f.instruction_count).ok();
        writeln!(s, "    }}{comma}").ok();
    }
    writeln!(s, "  ]").ok();
    writeln!(s, "}}").ok();
    s
}

fn is_stub_or_import_func(analysis: &Analysis, address: u64, name: &str) -> bool {
    if matches!(
        name,
        "__stubs" | "__stub_helper" | "__objc_stubs" | "_dyld_stub_binder"
    ) {
        return true;
    }
    if analysis.layout.section(address).is_some_and(|sec| {
        sec.name.contains("stubs")
            || sec.name.contains("stub_helper")
            || sec.name.starts_with(".plt")
            || sec.name == ".wasm_imports"
    }) {
        return true;
    }
    if let Some(wasm) = analysis.layout.wasm.as_deref()
        && wasm.import_by_va(address).is_some()
    {
        return true;
    }
    false
}

fn canonical_reg(arch: Architecture, name: &str) -> String {
    match arch {
        Architecture::Arm64 => zeus_ir::arm64::canonical_register(name),
        Architecture::X86_64 => match name {
            "eax" | "ax" | "al" | "ah" => "rax".into(),
            "ebx" | "bx" | "bl" | "bh" => "rbx".into(),
            "ecx" | "cx" | "cl" | "ch" => "rcx".into(),
            "edx" | "dx" | "dl" | "dh" => "rdx".into(),
            "esi" | "si" | "sil" => "rsi".into(),
            "edi" | "di" | "dil" => "rdi".into(),
            "ebp" | "bp" | "bpl" => "rbp".into(),
            "esp" | "sp" | "spl" => "rsp".into(),
            "r8d" | "r8w" | "r8b" => "r8".into(),
            "r9d" | "r9w" | "r9b" => "r9".into(),
            "r10d" | "r10w" | "r10b" => "r10".into(),
            "r11d" | "r11w" | "r11b" => "r11".into(),
            "r12d" | "r12w" | "r12b" => "r12".into(),
            "r13d" | "r13w" | "r13b" => "r13".into(),
            "r14d" | "r14w" | "r14b" => "r14".into(),
            "r15d" | "r15w" | "r15b" => "r15".into(),
            other => other.to_owned(),
        },
        _ => name.to_owned(),
    }
}

fn initial_function_arity(
    analysis: &Analysis,
    prep: &PreparedSsaFunction,
    is_wasm: bool,
) -> (usize, usize) {
    if is_wasm && let Some(wasm) = analysis.layout.wasm.as_deref() {
        let gp = wasm
            .func_by_va(prep.address)
            .and_then(|wf| wasm.func_type(wf.type_idx))
            .map_or(0, |ft| ft.params.len());
        return (gp, 0);
    }
    let arch = prep.zir.architecture;
    let gp_regs: Vec<String> = prep
        .param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();
    let fp_regs: Vec<String> = prep
        .float_param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();

    let mut max_gp = 0usize;
    let mut max_fp = 0usize;
    for block in &prep.zir.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.space == Space::Register
                    && inp.version == 0
                    && let Some(name) = inp.name.as_deref()
                {
                    let c = canonical_reg(arch, name);
                    if let Some(pos) = gp_regs.iter().position(|r| r == &c) {
                        max_gp = max_gp.max(pos + 1);
                    } else if let Some(pos) = fp_regs.iter().position(|r| r == &c) {
                        max_fp = max_fp.max(pos + 1);
                    }
                }
            }
        }
    }
    (max_gp, max_fp)
}

fn reconcile_interprocedural_arities(
    prepared: &[PreparedSsaFunction],
    metas: &mut BTreeMap<u64, ExportedFuncMeta>,
    is_wasm: bool,
) {
    if is_wasm {
        return;
    }
    for _ in 0..4 {
        let mut changed = false;
        for prep in prepared {
            let arch = prep.zir.architecture;
            let gp_regs: Vec<String> = prep
                .param_regs
                .iter()
                .map(|r| canonical_reg(arch, r))
                .collect();
            let fp_regs: Vec<String> = prep
                .float_param_regs
                .iter()
                .map(|r| canonical_reg(arch, r))
                .collect();
            for block in &prep.zir.blocks {
                for insn in &block.insns {
                    if insn.op == Op::Call
                        && let Some(target) =
                            insn.inputs.first().filter(|v| v.space == Space::Constant)
                        && let Some(callee) = metas.get(&target.offset).cloned()
                    {
                        let mut callee_gp = callee.gp_arity;
                        let mut callee_fp = callee.fp_arity;
                        let mut seen_gp = 0usize;
                        let mut seen_fp = 0usize;
                        for arg in insn.inputs.iter().skip(1) {
                            let is_fp = arg
                                .name
                                .as_deref()
                                .is_some_and(|n| fp_regs.contains(&canonical_reg(arch, n)));
                            if is_fp {
                                seen_fp += 1;
                            } else {
                                seen_gp += 1;
                            }
                            if arg.space == Space::Register
                                && arg.version == 0
                                && let Some(name) = arg.name.as_deref()
                            {
                                let c = canonical_reg(arch, name);
                                if let Some(pos) = gp_regs.iter().position(|r| r == &c)
                                    && let Some(caller) = metas.get_mut(&prep.address)
                                    && pos + 1 > caller.gp_arity
                                {
                                    caller.gp_arity = pos + 1;
                                    changed = true;
                                }
                                if let Some(pos) = fp_regs.iter().position(|r| r == &c)
                                    && let Some(caller) = metas.get_mut(&prep.address)
                                    && pos + 1 > caller.fp_arity
                                {
                                    caller.fp_arity = pos + 1;
                                    changed = true;
                                }
                            }
                        }
                        if callee_gp < seen_gp {
                            callee_gp = seen_gp;
                        }
                        if callee_fp < seen_fp {
                            callee_fp = seen_fp;
                        }
                        if let Some(target_meta) = metas.get_mut(&target.offset)
                            && (callee_gp > target_meta.gp_arity
                                || callee_fp > target_meta.fp_arity)
                        {
                            target_meta.gp_arity = target_meta.gp_arity.max(callee_gp);
                            target_meta.fp_arity = target_meta.fp_arity.max(callee_fp);
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn format_c_prototype(meta: &ExportedFuncMeta) -> String {
    let total = meta.gp_arity + meta.fp_arity + usize::from(meta.has_sret_x8);
    if total == 0 {
        format!("uint64_t {}(void)", meta.c_name)
    } else {
        let params: Vec<String> = (0..total).map(|i| format!("uint64_t a{i}")).collect();
        format!("uint64_t {}({})", meta.c_name, params.join(", "))
    }
}

fn build_data_arenas(analysis: &Analysis) -> Vec<DataArena> {
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or_else(|| &analysis.bytes[..]);
    let mut secs: Vec<&Section> = analysis
        .layout
        .sections
        .iter()
        .filter(|s| {
            s.group != "__PAGEZERO"
                && s.size > 0
                && !matches!(
                    s.name.as_str(),
                    "__eh_frame" | ".eh_frame" | "__unwind_info" | ".eh_frame_hdr"
                )
        })
        .collect();
    secs.sort_by_key(|s| s.address);

    let mut arenas: Vec<DataArena> = Vec::new();
    for sec in secs {
        let sec_end = sec.address.saturating_add(sec.size);
        let raw = sec.bytes(payload);
        let mut owned = Vec::new();
        if !raw.is_empty() && raw.iter().any(|&b| b != 0) {
            owned = raw.to_vec();
        }
        let sec_entry = ArenaSection {
            va: sec.address,
            bytes: owned,
        };
        let aligned_start = sec.address & !0xFFF;
        if let Some(last) = arenas.last_mut() {
            let last_end = last.base_va.saturating_add(last.span_bytes as u64);
            let gap = sec.address.saturating_sub(last_end);
            let new_span = sec_end.saturating_sub(last.base_va).saturating_add(64);
            if gap <= MAX_ARENA_GAP && new_span <= MAX_ARENA_SPAN {
                last.span_bytes = usize::try_from(new_span).unwrap_or(last.span_bytes);
                last.sections.push(sec_entry);
                continue;
            }
        }
        let span = sec_end.saturating_sub(aligned_start).saturating_add(64);
        let span_bytes = usize::try_from(span)
            .unwrap_or(65536)
            .min(MAX_ARENA_SPAN as usize);
        arenas.push(DataArena {
            id: arenas.len(),
            base_va: aligned_start,
            span_bytes,
            sections: vec![sec_entry],
        });
    }
    arenas
}

fn find_arena(arenas: &[DataArena], va: u64) -> Option<(usize, u64)> {
    for arena in arenas {
        let end = arena.base_va.saturating_add(arena.span_bytes as u64);
        if va >= arena.base_va && va <= end {
            return Some((arena.id, va - arena.base_va));
        }
    }
    None
}

fn normalize_import_name(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    if let Some(stripped) = s.strip_prefix('_') {
        s = stripped;
    }
    s = s.split('$').next().unwrap_or(s);
    s.to_owned()
}

fn is_known_data_import(norm: &str) -> bool {
    matches!(
        norm,
        "__stdinp"
            | "__stdoutp"
            | "__stderrp"
            | "stdin"
            | "stdout"
            | "stderr"
            | "__stack_chk_guard"
            | "_DefaultRuneLocale"
            | "optarg"
            | "optind"
            | "opterr"
            | "optopt"
    )
}

fn collect_relocations(
    analysis: &Analysis,
    arenas: &[DataArena],
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    used_imports: &mut BTreeSet<String>,
    used_got_data: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
) -> BTreeMap<u64, RelocTarget> {
    let mut relocs = BTreeMap::new();
    let bytes = &analysis.bytes[..];
    let layout = &analysis.layout;

    // 1. Mach-O chained fixups
    if layout.format == "Mach-O" {
        for entry in macho_chained_fixup_entries(bytes, layout) {
            match entry.target {
                MachoFixupTarget::Rebase(target_va) => {
                    if func_metas.contains_key(&target_va) {
                        relocs.insert(entry.slot_va, RelocTarget::Func(target_va));
                    } else if find_arena(arenas, target_va).is_some() {
                        relocs.insert(
                            entry.slot_va,
                            RelocTarget::Data {
                                va: target_va,
                                addend: 0,
                            },
                        );
                    }
                }
                MachoFixupTarget::Bind { symbol, addend } => {
                    let norm = normalize_import_name(&symbol);
                    if is_known_data_import(&norm) {
                        used_got_data.insert(norm.clone());
                        relocs.insert(entry.slot_va, RelocTarget::ImportData(norm));
                    } else {
                        let _ = addend;
                        used_imports.insert(norm.clone());
                        relocs.insert(entry.slot_va, RelocTarget::ImportFunc(norm));
                    }
                }
            }
        }
        for (&slot_va, sym) in &layout.macho_got_imports {
            if relocs.contains_key(&slot_va) {
                continue;
            }
            let norm = normalize_import_name(sym);
            if is_known_data_import(&norm) {
                used_got_data.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportData(norm));
            } else {
                used_imports.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportFunc(norm));
            }
        }
        // Fallback for non-chained Mach-O binaries: scan pointer-aligned data slots
        if layout.macho_chained_fixups.is_none() && layout.bits == 64 {
            let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
            for sec in &layout.sections {
                if sec.executable || sec.group == "__PAGEZERO" || sec.name.contains("got") {
                    continue;
                }
                let raw = sec.bytes(payload);
                for (i, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
                    let slot_va = sec.address + (i as u64) * 8;
                    if relocs.contains_key(&slot_va) {
                        continue;
                    }
                    let word = match layout.endian {
                        Endian::Little => u64::from_le_bytes(*chunk),
                        Endian::Big => u64::from_be_bytes(*chunk),
                    };
                    if func_metas.contains_key(&word) {
                        relocs.insert(slot_va, RelocTarget::Func(word));
                    } else if word >= 0x1_0000_0000 && find_arena(arenas, word).is_some() {
                        relocs.insert(
                            slot_va,
                            RelocTarget::Data {
                                va: word,
                                addend: 0,
                            },
                        );
                    }
                }
            }
        }
    }

    // 2. ELF GOT imports & relative relocations
    if layout.format == "ELF" {
        for (&slot_va, sym) in &layout.elf_got_imports {
            let norm = normalize_import_name(sym);
            if is_known_data_import(&norm) {
                used_got_data.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportData(norm));
            } else {
                used_imports.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportFunc(norm));
            }
        }
        let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
        let wide = layout.bits == 64;
        for rel_sec in layout
            .sections
            .iter()
            .filter(|s| matches!(s.name.as_str(), ".rela.dyn" | ".rel.dyn"))
        {
            let is_rela = rel_sec.name == ".rela.dyn";
            let stride = if wide {
                if is_rela { 24 } else { 16 }
            } else if is_rela {
                12
            } else {
                8
            };
            for chunk in rel_sec.bytes(payload).chunks_exact(stride).take(100_000) {
                let r_offset = read_word_endian(chunk, 0, layout.bits, layout.endian).unwrap_or(0);
                let r_info =
                    read_word_endian(chunk, if wide { 8 } else { 4 }, layout.bits, layout.endian)
                        .unwrap_or(0);
                let r_type = if wide {
                    r_info & 0xFFFF_FFFF
                } else {
                    r_info & 0xFF
                };
                let is_rel = match layout.architecture {
                    Architecture::X86_64 => matches!(r_type, 8 | 37),
                    Architecture::Arm64 => matches!(r_type, 1027 | 1032),
                    Architecture::Arm => r_type == 23,
                    Architecture::X86 => matches!(r_type, 8 | 42),
                    _ => matches!(r_type, 8 | 1027),
                };
                if !is_rel {
                    continue;
                }
                let target_va = if is_rela {
                    let addend = read_word_endian(
                        chunk,
                        if wide { 16 } else { 8 },
                        layout.bits,
                        layout.endian,
                    )
                    .unwrap_or(0);
                    layout.image_base.unwrap_or(0).wrapping_add(addend)
                } else {
                    0
                };
                if func_metas.contains_key(&target_va) {
                    relocs.insert(r_offset, RelocTarget::Func(target_va));
                } else if target_va != 0 && find_arena(arenas, target_va).is_some() {
                    relocs.insert(
                        r_offset,
                        RelocTarget::Data {
                            va: target_va,
                            addend: 0,
                        },
                    );
                }
            }
        }
    }

    let _ = unresolved_imports;
    relocs
}

fn read_word_endian(buf: &[u8], off: usize, bits: u8, endian: Endian) -> Option<u64> {
    if bits == 64 {
        let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
        Some(match endian {
            Endian::Big => u64::from_be_bytes(bytes),
            Endian::Little => u64::from_le_bytes(bytes),
        })
    } else {
        let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
        Some(u64::from(match endian {
            Endian::Big => u32::from_be_bytes(bytes),
            Endian::Little => u32::from_le_bytes(bytes),
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_function_c(
    analysis: &Analysis,
    prep: &PreparedSsaFunction,
    meta: &ExportedFuncMeta,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    arenas: &[DataArena],
    is_wasm: bool,
    ptr_bytes: u64,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "{} {{ /* {} @ 0x{:X} */",
        format_c_prototype(meta),
        sanitize_comment(&meta.original_name),
        meta.address
    )
    .ok();

    let zir = &prep.zir;
    let arch = zir.architecture;

    // Compute stack frame bounds
    let mut min_stack_off = 0i64;
    let mut max_stack_off = 0i64;
    let mut has_stack = false;
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    has_stack = true;
                    let off = node.offset as i64;
                    min_stack_off = min_stack_off.min(off);
                    max_stack_off = max_stack_off.max(off.saturating_add(i64::from(node.size)));
                }
            }
        }
    }
    if prep.frame_alloc_bytes > 0 {
        let alloc = i64::try_from(prep.frame_alloc_bytes).unwrap_or(4096);
        min_stack_off = min_stack_off.min(-alloc);
    }
    let uses_raw_sp = zir.blocks.iter().flat_map(|b| &b.insns).any(|insn| {
        insn.inputs.iter().any(|v| {
            v.space == Space::Register
                && v.version == 0
                && v.name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "sp" | "rsp" | "esp" | "$sp"))
        })
    });
    has_stack |= uses_raw_sp;

    let frame_base = min_stack_off;
    if has_stack {
        let raw_span = max_stack_off.saturating_sub(frame_base).max(64) + 256;
        let aligned_span = ((raw_span + 15) & !15) as usize;
        writeln!(
            out,
            "    _Alignas(16) uint8_t hoz_stack[{aligned_span}] = {{0}};"
        )
        .ok();
    }

    // Collect all local variables keyed by (space, offset, version, is_vec128)
    let mut locals: BTreeMap<LocalKey, String> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if matches!(node.space, Space::Register | Space::Temp) {
                    let key = LocalKey {
                        space: node.space,
                        offset: node.offset,
                        version: node.version,
                        is_vec128: node.size == 16,
                    };
                    locals.entry(key).or_insert_with(|| {
                        let base = node
                            .name
                            .as_deref()
                            .map(sanitize_c_ident)
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("t{:x}", node.offset));
                        let prefix = if key.is_vec128 { "q" } else { "r" };
                        format!("hoz_{prefix}_{base}_{}", node.version)
                    });
                }
            }
        }
    }

    // Declare locals & initialize parameters / SP
    let param_init_map = build_param_init_map(prep, meta, is_wasm);
    for (key, cname) in &locals {
        if key.is_vec128 {
            writeln!(out, "    hoz_u128 {cname} = hoz_u128_zero();").ok();
        } else if key.space == Space::Register && key.version == 0 {
            if let Some(arg_idx) = param_init_map.get(&(key.space, key.offset)) {
                writeln!(out, "    uint64_t {cname} = a{arg_idx};").ok();
            } else if has_stack && is_sp_reg_offset(arch, key.offset) {
                let sp_delta = (-frame_base) as u64;
                writeln!(
                    out,
                    "    uint64_t {cname} = (uint64_t)(uintptr_t)(hoz_stack + {sp_delta}ULL);"
                )
                .ok();
            } else {
                writeln!(out, "    uint64_t {cname} = 0ULL;").ok();
            }
        } else {
            writeln!(out, "    uint64_t {cname} = 0ULL;").ok();
        }
    }

    let mut block_addr_to_id = BTreeMap::new();
    for b in &zir.blocks {
        block_addr_to_id.insert(b.start_address, b.id);
    }

    if zir.blocks.is_empty() {
        writeln!(out, "    return 0ULL;\n}}").ok();
        return out;
    }

    // Jump to entry block if not 0
    if zir.entry != 0 {
        writeln!(out, "    goto bb_{};", zir.entry).ok();
    }

    let ctx = FuncEmitCtx {
        analysis,
        prep,
        func_metas,
        arenas,
        is_wasm,
        ptr_bytes,
        frame_base,
        has_stack,
        locals: &locals,
        block_addr_to_id: &block_addr_to_id,
    };

    for (bid, block) in zir.blocks.iter().enumerate() {
        writeln!(out, "bb_{bid}: ;").ok();
        let mut terminated = false;
        for insn in &block.insns {
            if let Some(stmt) = emit_zir_insn_c(
                &ctx,
                zir,
                block,
                insn,
                used_imports,
                unresolved_imports,
                helpers_used,
                unsupported,
            ) {
                writeln!(out, "    {stmt}").ok();
                if matches!(
                    insn.op,
                    Op::Return | Op::Branch | Op::CBranch | Op::BranchInd | Op::X86InvalidOpcode
                ) || (insn.op == Op::CallOther
                    && insn.note.as_deref() == Some("pcodeop:wasm_unreachable"))
                {
                    terminated = true;
                }
            }
        }
        if !terminated {
            if let Some(&next_bid) = block.successors.first() {
                if next_bid != bid + 1 {
                    writeln!(out, "    goto bb_{next_bid};").ok();
                }
            } else {
                writeln!(out, "    return 0ULL;").ok();
            }
        }
    }
    writeln!(out, "}}").ok();
    out
}

fn is_sp_reg_offset(arch: Architecture, offset: u64) -> bool {
    let sp_name = match arch {
        Architecture::Arm64 => "sp",
        Architecture::X86_64 => "rsp",
        Architecture::X86 => "esp",
        _ => "sp",
    };
    VarNode::reg(sp_name, 8).offset == offset
}

fn build_param_init_map(
    prep: &PreparedSsaFunction,
    meta: &ExportedFuncMeta,
    is_wasm: bool,
) -> BTreeMap<(Space, u64), usize> {
    let mut map = BTreeMap::new();
    let arch = prep.zir.architecture;
    if is_wasm {
        for i in 0..meta.gp_arity {
            let vr = VarNode::reg(format!("r{i}"), 8);
            map.insert((Space::Register, vr.offset), i);
            let vl = VarNode::reg(format!("l{i}"), 8);
            map.insert((Space::Register, vl.offset), i);
        }
        return map;
    }
    for (i, reg) in prep.param_regs.iter().take(meta.gp_arity).enumerate() {
        let canon = canonical_reg(arch, reg);
        let v = VarNode::reg(canon, 8);
        map.insert((Space::Register, v.offset), i);
    }
    for (i, reg) in prep.float_param_regs.iter().take(meta.fp_arity).enumerate() {
        let canon = canonical_reg(arch, reg);
        let v = VarNode::reg(canon, 8);
        map.insert((Space::Register, v.offset), meta.gp_arity + i);
    }
    if meta.has_sret_x8 {
        let v = VarNode::reg("x8", 8);
        map.insert((Space::Register, v.offset), meta.gp_arity + meta.fp_arity);
    }
    map
}

struct FuncEmitCtx<'a> {
    analysis: &'a Analysis,
    prep: &'a PreparedSsaFunction,
    func_metas: &'a BTreeMap<u64, ExportedFuncMeta>,
    arenas: &'a [DataArena],
    is_wasm: bool,
    ptr_bytes: u64,
    frame_base: i64,
    has_stack: bool,
    locals: &'a BTreeMap<LocalKey, String>,
    block_addr_to_id: &'a BTreeMap<u64, usize>,
}

impl<'a> FuncEmitCtx<'a> {
    fn var_name(&self, v: &VarNode) -> String {
        let key = LocalKey {
            space: v.space,
            offset: v.offset,
            version: v.version,
            is_vec128: v.size == 16,
        };
        if let Some(name) = self.locals.get(&key) {
            return name.clone();
        }
        let alt_key = LocalKey {
            space: v.space,
            offset: v.offset,
            version: v.version,
            is_vec128: !key.is_vec128,
        };
        if let Some(name) = self.locals.get(&alt_key) {
            if key.is_vec128 {
                return format!("hoz_u128_from_u64({name})");
            }
            return format!("hoz_u128_to_u64({name})");
        }
        "0ULL".to_owned()
    }

    fn stack_addr_expr(&self, v: &VarNode) -> String {
        let off = (v.offset as i64).saturating_sub(self.frame_base);
        if off >= 0 {
            format!("(uint64_t)(uintptr_t)(hoz_stack + {off}ULL)")
        } else {
            "(uint64_t)(uintptr_t)(hoz_stack)".to_owned()
        }
    }

    fn read_scalar(&self, v: &VarNode, allow_ptr_resolve: bool) -> String {
        match v.space {
            Space::Constant => {
                if allow_ptr_resolve
                    && !self.is_wasm
                    && v.size == self.ptr_bytes as u16
                    && v.offset >= 0x1000
                {
                    if let Some(meta) = self.func_metas.get(&v.offset) {
                        return format!("(uint64_t)(uintptr_t)(&{})", meta.c_name);
                    }
                    if let Some((aid, off)) = find_arena(self.arenas, v.offset) {
                        return format!("(uint64_t)(uintptr_t)(hoz_arena_{aid} + 0x{off:X}ULL)");
                    }
                }
                let masked = mask_to_size(v.offset, v.size);
                format!("0x{masked:X}ULL")
            }
            Space::Stack => self.stack_addr_expr(v),
            Space::Register | Space::Temp => {
                let key = LocalKey {
                    space: v.space,
                    offset: v.offset,
                    version: v.version,
                    is_vec128: false,
                };
                let expr = if let Some(name) = self.locals.get(&key) {
                    name.clone()
                } else {
                    let vkey = LocalKey {
                        is_vec128: true,
                        ..key
                    };
                    if let Some(name) = self.locals.get(&vkey) {
                        format!("hoz_u128_to_u64({name})")
                    } else {
                        "0ULL".to_owned()
                    }
                };
                mask_expr(v.size, &expr)
            }
            Space::Ram => format!("0x{:X}ULL", v.offset),
        }
    }

    fn read_vec128(&self, v: &VarNode) -> String {
        match v.space {
            Space::Constant => format!("hoz_u128_from_u64(0x{:X}ULL)", v.offset),
            Space::Stack => format!("hoz_u128_from_u64({})", self.stack_addr_expr(v)),
            Space::Register | Space::Temp => {
                let vkey = LocalKey {
                    space: v.space,
                    offset: v.offset,
                    version: v.version,
                    is_vec128: true,
                };
                if let Some(name) = self.locals.get(&vkey) {
                    name.clone()
                } else {
                    format!("hoz_u128_from_u64({})", self.read_scalar(v, false))
                }
            }
            Space::Ram => "hoz_u128_zero()".to_owned(),
        }
    }

    fn read_signed(&self, v: &VarNode) -> String {
        let raw = self.read_scalar(v, false);
        match v.size {
            1 => format!("(int64_t)(int8_t)(uint8_t)({raw})"),
            2 => format!("(int64_t)(int16_t)(uint16_t)({raw})"),
            4 => format!("(int64_t)(int32_t)(uint32_t)({raw})"),
            _ => format!("(int64_t)({raw})"),
        }
    }

    fn write_scalar(&self, dst: &VarNode, expr: &str) -> String {
        let lhs = self.var_name(dst);
        if dst.size == 16 {
            format!("{lhs} = hoz_u128_from_u64({expr});")
        } else {
            format!("{lhs} = {};", mask_expr(dst.size, expr))
        }
    }
}

fn mask_to_size(val: u64, size: u16) -> u64 {
    match size {
        1 => val & 0xff,
        2 => val & 0xffff,
        4 => val & 0xffff_ffff,
        _ => val,
    }
}

fn mask_expr(size: u16, expr: &str) -> String {
    match size {
        1 => format!("(uint64_t)(uint8_t)({expr})"),
        2 => format!("(uint64_t)(uint16_t)({expr})"),
        4 => format!("(uint64_t)(uint32_t)({expr})"),
        _ => expr.to_owned(),
    }
}

fn bit_width(size: u16) -> u16 {
    match size {
        1 => 8,
        2 => 16,
        4 => 32,
        _ => 64,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_zir_insn_c(
    ctx: &FuncEmitCtx<'_>,
    zir: &ZirFunction,
    block: &ZirBlock,
    insn: &ZirInsn,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let out = insn.output.as_ref();
    let rs = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, true))
            .unwrap_or_else(|| "0ULL".to_owned())
    };
    let rs_noptr = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, false))
            .unwrap_or_else(|| "0ULL".to_owned())
    };

    match insn.op {
        Op::Nop | Op::Phi => None,
        Op::Clobber => {
            let dst = out?;
            if dst.size == 16 {
                Some(format!("{} = hoz_u128_zero();", ctx.var_name(dst)))
            } else {
                Some(ctx.write_scalar(dst, "0ULL"))
            }
        }
        Op::Copy => {
            let dst = out?;
            let src = insn.inputs.first()?;
            if dst.size == 16 {
                Some(format!("{} = {};", ctx.var_name(dst), ctx.read_vec128(src)))
            } else {
                let expr = if insn.note.as_deref() == Some("addr_of") && src.space == Space::Stack {
                    ctx.stack_addr_expr(src)
                } else {
                    ctx.read_scalar(src, true)
                };
                Some(ctx.write_scalar(dst, &expr))
            }
        }
        Op::ZExt => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &ctx.read_scalar(src, true)))
        }
        Op::SExt => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &format!("(uint64_t)({})", ctx.read_signed(src))))
        }
        Op::Trunc => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &ctx.read_scalar(src, false)))
        }
        Op::Load => {
            let dst = out?;
            let ptr = insn.inputs.first()?;
            let addr_expr = if ctx.is_wasm {
                format!(
                    "(uintptr_t)(hoz_wasm_mem0 + (uint32_t)({}))",
                    ctx.read_scalar(ptr, false)
                )
            } else {
                format!("(uintptr_t)({})", ctx.read_scalar(ptr, true))
            };
            if dst.size == 16 {
                helpers_used.insert("hoz_load_u128".into());
                Some(format!(
                    "{} = hoz_load_u128({addr_expr});",
                    ctx.var_name(dst)
                ))
            } else {
                let bits = bit_width(dst.size);
                helpers_used.insert(format!("hoz_load_u{bits}"));
                Some(ctx.write_scalar(dst, &format!("hoz_load_u{bits}({addr_expr})")))
            }
        }
        Op::Store => {
            let ptr = insn.inputs.first()?;
            let val = insn.inputs.get(1)?;
            let addr_expr = if ctx.is_wasm {
                format!(
                    "(uintptr_t)(hoz_wasm_mem0 + (uint32_t)({}))",
                    ctx.read_scalar(ptr, false)
                )
            } else {
                format!("(uintptr_t)({})", ctx.read_scalar(ptr, true))
            };
            if val.size == 16 {
                helpers_used.insert("hoz_store_u128".into());
                Some(format!(
                    "hoz_store_u128({addr_expr}, {});",
                    ctx.read_vec128(val)
                ))
            } else {
                let bits = bit_width(val.size);
                helpers_used.insert(format!("hoz_store_u{bits}"));
                Some(format!(
                    "hoz_store_u{bits}({addr_expr}, {});",
                    ctx.read_scalar(val, true)
                ))
            }
        }
        Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => {
            let dst = out?;
            let sym = match insn.op {
                Op::Add => "+",
                Op::Sub => "-",
                Op::Mul => "*",
                Op::And => "&",
                Op::Or => "|",
                Op::Xor => "^",
                _ => unreachable!(),
            };
            let (l, r) = if matches!(insn.op, Op::Add | Op::Sub) {
                (rs(0), rs(1))
            } else {
                (rs_noptr(0), rs_noptr(1))
            };
            Some(ctx.write_scalar(dst, &format!("({l}) {sym} ({r})")))
        }
        Op::UDiv | Op::SDiv | Op::URem | Op::SRem | Op::Shl | Op::LShr | Op::AShr => {
            let dst = out?;
            let w = bit_width(dst.size.max(insn.inputs.first().map_or(8, |v| v.size)));
            let helper = match insn.op {
                Op::UDiv => format!("hoz_udiv{w}"),
                Op::SDiv => format!("hoz_sdiv{w}"),
                Op::URem => format!("hoz_urem{w}"),
                Op::SRem => format!("hoz_srem{w}"),
                Op::Shl => format!("hoz_shl{w}"),
                Op::LShr => format!("hoz_lshr{w}"),
                Op::AShr => format!("hoz_ashr{w}"),
                _ => unreachable!(),
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::UMulH | Op::SMulH => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = if insn.op == Op::UMulH {
                format!("hoz_umulh_u{w}")
            } else {
                format!("hoz_smulh_i{w}")
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::UAddCarry => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_carry_out_u{w}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::InsertBits => {
            let dst = out?;
            let width_bits = insn.inputs.get(1).map_or(32, |v| u32::from(v.size) * 8);
            helpers_used.insert("hoz_insert_bits".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_insert_bits({}, {}, {}, {width_bits}u)",
                    rs_noptr(0),
                    rs_noptr(1),
                    rs_noptr(2)
                ),
            ))
        }
        Op::Neg => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("(uint64_t)(-(int64_t)({}))", rs_noptr(0))))
        }
        Op::Not => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("~({})", rs_noptr(0))))
        }
        Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
            let dst = out?;
            let lhs = insn.inputs.first()?;
            let rhs = insn.inputs.get(1)?;
            let w = lhs.size.max(rhs.size);
            let expr = match insn.op {
                Op::Eq => format!("(uint64_t)({} == {})", rs(0), rs(1)),
                Op::Ne => format!("(uint64_t)({} != {})", rs(0), rs(1)),
                Op::ULt => format!(
                    "(uint64_t)({} < {})",
                    mask_expr(w, &rs_noptr(0)),
                    mask_expr(w, &rs_noptr(1))
                ),
                Op::ULe => format!(
                    "(uint64_t)({} <= {})",
                    mask_expr(w, &rs_noptr(0)),
                    mask_expr(w, &rs_noptr(1))
                ),
                Op::SLt => {
                    let mut l = lhs.clone();
                    let mut r = rhs.clone();
                    l.size = w;
                    r.size = w;
                    format!(
                        "(uint64_t)({} < {})",
                        ctx.read_signed(&l),
                        ctx.read_signed(&r)
                    )
                }
                Op::SLe => {
                    let mut l = lhs.clone();
                    let mut r = rhs.clone();
                    l.size = w;
                    r.size = w;
                    format!(
                        "(uint64_t)({} <= {})",
                        ctx.read_signed(&l),
                        ctx.read_signed(&r)
                    )
                }
                _ => unreachable!(),
            };
            Some(ctx.write_scalar(dst, &expr))
        }
        Op::Select => {
            let dst = out?;
            if dst.size == 16 {
                let a = insn
                    .inputs
                    .get(1)
                    .map(|v| ctx.read_vec128(v))
                    .unwrap_or_else(|| "hoz_u128_zero()".into());
                let b = insn
                    .inputs
                    .get(2)
                    .map(|v| ctx.read_vec128(v))
                    .unwrap_or_else(|| "hoz_u128_zero()".into());
                Some(format!(
                    "{} = (({}) != 0ULL) ? ({a}) : ({b});",
                    ctx.var_name(dst),
                    rs_noptr(0)
                ))
            } else {
                Some(ctx.write_scalar(
                    dst,
                    &format!("(({}) != 0ULL) ? ({}) : ({})", rs_noptr(0), rs(1), rs(2)),
                ))
            }
        }
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
            let dst = out?;
            let bits = if dst.size <= 4 { 32 } else { 64 };
            let op_name = match insn.op {
                Op::FAdd => "fadd",
                Op::FSub => "fsub",
                Op::FMul => "fmul",
                Op::FDiv => "fdiv",
                _ => unreachable!(),
            };
            let helper = format!("hoz_{op_name}{bits}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::FCmp => {
            let dst = out?;
            let bits = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                32
            } else {
                64
            };
            let code = match insn.note.as_deref().unwrap_or("==") {
                "==" => 0,
                "!=" => 1,
                "<" => 2,
                "<=" => 3,
                ">" => 4,
                ">=" => 5,
                "unordered" => 6,
                "ordered" => 7,
                _ => 0,
            };
            let helper = format!("hoz_fcmp{bits}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(
                dst,
                &format!("{helper}({}, {}, {code})", rs_noptr(0), rs_noptr(1)),
            ))
        }
        Op::IntToFloat => {
            let dst = out?;
            let fbits = if dst.size <= 4 { 32 } else { 64 };
            let src = insn.inputs.first()?;
            let sbits = bit_width(src.size);
            let helper = if insn.note.as_deref() == Some("unsigned") {
                format!("hoz_u2f{fbits}")
            } else {
                format!("hoz_i2f{fbits}")
            };
            helpers_used.insert(helper.clone());
            let arg = if insn.note.as_deref() == Some("unsigned") {
                mask_expr(src.size, &rs_noptr(0))
            } else {
                let mut s = src.clone();
                s.size = sbits / 8;
                format!("(uint64_t)({})", ctx.read_signed(&s))
            };
            Some(ctx.write_scalar(dst, &format!("{helper}({arg})")))
        }
        Op::FloatToInt => {
            let dst = out?;
            let sbits = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                32
            } else {
                64
            };
            let helper = if insn.note.as_deref() == Some("unsigned") {
                format!("hoz_f2u{sbits}")
            } else {
                format!("hoz_f2i{sbits}")
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::Arm64Flags(kind) => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_{}", kind.name());
            helpers_used.insert(helper.clone());
            let expr = if insn.inputs.len() >= 2 {
                format!("{helper}({}, {}, {w})", rs_noptr(0), rs_noptr(1))
            } else {
                format!("{helper}(0ULL, 0ULL, {w})")
            };
            Some(ctx.write_scalar(dst, &expr))
        }
        Op::Arm64Condition(cond) => {
            let dst = out?;
            let helper = format!("hoz_arm64_{}", cond.suffix());
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::X86Flags(kind) => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_{}", kind.name());
            helpers_used.insert(helper.clone());
            let a = rs_noptr(0);
            let b = rs_noptr(1);
            let extra = rs_noptr(2);
            Some(ctx.write_scalar(dst, &format!("{helper}({a}, {b}, {w}, {extra})")))
        }
        Op::X86Condition(cond) => {
            let dst = out?;
            let helper = format!("hoz_x86_{}", cond.suffix());
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::X86Divide { signed } => {
            let dst = out?;
            let div_bytes = insn.inputs.get(2).map_or(8, |v| v.size);
            let bits = bit_width(div_bytes);
            let prefix = if signed { "idiv" } else { "div" };
            let helper = format!("hoz_x86_{prefix}{bits}");
            helpers_used.insert(helper.clone());
            let call = format!(
                "{helper}({}, {}, {})",
                rs_noptr(0),
                rs_noptr(1),
                rs_noptr(2)
            );
            if dst.size == 16 {
                Some(format!("{} = {call};", ctx.var_name(dst)))
            } else {
                Some(ctx.write_scalar(dst, &call))
            }
        }
        Op::X86InvalidOpcode | Op::X86Breakpoint => Some("__builtin_trap();".to_owned()),
        Op::X86Direction(_) | Op::X86String { .. } => {
            unsupported.insert(format!("{:?}", insn.op));
            Some("/* x86 string/direction op */".to_owned())
        }
        Op::Vector(vop) => {
            let dst = out?;
            let vname = vop.name();
            let helper = format!("hoz_{vname}");
            helpers_used.insert(helper.clone());
            let args: Vec<String> = insn
                .inputs
                .iter()
                .enumerate()
                .map(|(slot_idx, v)| {
                    let expects_vec = if vname.starts_with("vector_splat_") {
                        false
                    } else if vname.starts_with("vector_set_") {
                        slot_idx == 0
                    } else {
                        true
                    };
                    if expects_vec || v.size == 16 {
                        ctx.read_vec128(v)
                    } else {
                        ctx.read_scalar(v, false)
                    }
                })
                .collect();
            let call = format!("{helper}({})", args.join(", "));
            if dst.size == 16 {
                Some(format!("{} = {call};", ctx.var_name(dst)))
            } else if vname.starts_with("vector_get_") {
                Some(ctx.write_scalar(dst, &call))
            } else {
                Some(ctx.write_scalar(dst, &format!("hoz_u128_to_u64({call})")))
            }
        }
        Op::Call => emit_call_c(
            ctx,
            insn,
            used_imports,
            unresolved_imports,
            helpers_used,
            unsupported,
        ),
        Op::CallInd => {
            let raw_args: Vec<String> = (1..insn.inputs.len()).map(&rs).collect();
            let target_expr = rs(0);
            let call_expr = if ctx.is_wasm
                && let Some(rest) = insn.note.as_deref().and_then(|n| {
                    n.strip_prefix("wasm_call_indirect:")
                        .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                }) {
                let parts: Vec<usize> = rest.split(':').filter_map(|p| p.parse().ok()).collect();
                let tbl = parts.first().copied().unwrap_or(0);
                let arity = parts.get(2).copied().unwrap_or(raw_args.len());
                let mut padded = raw_args;
                padded.resize(arity, "0ULL".to_owned());
                let ptr_ty = if arity == 0 {
                    "uint64_t (*)(void)".to_owned()
                } else {
                    let ps = vec!["uint64_t"; arity].join(", ");
                    format!("uint64_t (*)({ps})")
                };
                format!(
                    "(({ptr_ty})(uintptr_t)(hoz_wasm_table_{tbl}[(uint32_t)({target_expr})]))({})",
                    padded.join(", ")
                )
            } else {
                let arity = raw_args.len();
                let ptr_ty = if arity == 0 {
                    "uint64_t (*)(void)".to_owned()
                } else {
                    let ps = vec!["uint64_t"; arity].join(", ");
                    format!("uint64_t (*)({ps})")
                };
                format!(
                    "(({ptr_ty})(uintptr_t)({target_expr}))({})",
                    raw_args.join(", ")
                )
            };
            if let Some(dst) = out {
                Some(ctx.write_scalar(dst, &call_expr))
            } else {
                Some(format!("{call_expr};"))
            }
        }
        Op::Branch => {
            let target = insn.inputs.first().map(|v| v.offset)?;
            if let Some(&bid) = ctx.block_addr_to_id.get(&target) {
                Some(format!("goto bb_{bid};"))
            } else if let Some(meta) = ctx.func_metas.get(&target) {
                let args: Vec<String> = (0..meta.gp_arity + meta.fp_arity)
                    .map(|i| format!("0ULL /* tail arg{i} */"))
                    .collect();
                Some(format!("return {}({});", meta.c_name, args.join(", ")))
            } else {
                unsupported.insert(format!("branch_external_0x{target:X}"));
                Some("return 0ULL;".to_owned())
            }
        }
        Op::CBranch => {
            let cond = rs_noptr(0);
            let target = insn.inputs.get(1).map(|v| v.offset)?;
            let taken = ctx
                .block_addr_to_id
                .get(&target)
                .copied()
                .or_else(|| {
                    block
                        .successors
                        .iter()
                        .copied()
                        .find(|&s| zir.blocks.get(s).is_some_and(|b| b.start_address == target))
                })
                .or_else(|| block.successors.get(1).copied())
                .unwrap_or(block.id);
            let fallthrough = block
                .successors
                .iter()
                .copied()
                .find(|&s| s != taken)
                .unwrap_or(taken);
            Some(format!(
                "if (({cond}) != 0ULL) goto bb_{taken}; else goto bb_{fallthrough};"
            ))
        }
        Op::BranchInd => {
            if let Some(sw) = ctx.prep.switches.get(&insn.address) {
                emit_switch_c(ctx, sw, zir)
            } else {
                unsupported.insert(format!("unresolved_jump_indirect_0x{:X}", insn.address));
                Some("return 0ULL;".to_owned())
            }
        }
        Op::Return => {
            if let Some(val) = insn.inputs.first() {
                if val.size == 16 {
                    Some(format!("return hoz_u128_to_u64({});", ctx.read_vec128(val)))
                } else {
                    Some(format!("return {};", ctx.read_scalar(val, true)))
                }
            } else {
                Some("return 0ULL;".to_owned())
            }
        }
        Op::CallOther => emit_call_other_c(ctx, insn, helpers_used, unsupported),
        Op::Unimplemented => {
            let note = insn.note.clone().unwrap_or_else(|| "unimplemented".into());
            unsupported.insert(note.clone());
            Some(format!("/* unimplemented: {} */", sanitize_comment(&note)))
        }
    }
}

fn emit_switch_c(ctx: &FuncEmitCtx<'_>, sw: &Switch, zir: &ZirFunction) -> Option<String> {
    let sel = ctx.read_signed(&sw.selector);
    let mut s = format!("switch ({sel}) {{\n");
    let mut default_bid: Option<usize> = None;
    for (&target_va, cases) in &sw.targets {
        let Some(&bid) = ctx.block_addr_to_id.get(&target_va).or_else(|| {
            zir.blocks
                .iter()
                .find(|b| b.start_address == target_va)
                .map(|b| &b.id)
        }) else {
            continue;
        };
        if target_va == sw.bounds.out_of_range_target && sw.has_default {
            default_bid = Some(bid);
        }
        for c in cases {
            let _ = writeln!(s, "        case {c}: goto bb_{bid};");
        }
    }
    if let Some(dbid) = default_bid.or_else(|| {
        ctx.block_addr_to_id
            .get(&sw.bounds.out_of_range_target)
            .copied()
    }) {
        let _ = writeln!(s, "        default: goto bb_{dbid};");
    } else {
        let _ = writeln!(s, "        default: return 0ULL;");
    }
    s.push_str("    }");
    Some(s)
}

fn emit_call_c(
    ctx: &FuncEmitCtx<'_>,
    insn: &ZirInsn,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let target = insn
        .inputs
        .first()
        .filter(|v| v.space == Space::Constant)?
        .offset;
    let out = insn.output.as_ref();
    let args: Vec<String> = insn
        .inputs
        .iter()
        .skip(1)
        .map(|v| ctx.read_scalar(v, true))
        .collect();

    // 1. Direct internal function call
    if let Some(meta) = ctx.func_metas.get(&target) {
        let sret_arg = meta
            .has_sret_x8
            .then(|| args.last().cloned().unwrap_or_else(|| "0ULL".to_owned()));
        let base_expected = meta.gp_arity + meta.fp_arity;
        let mut call_args = if meta.has_sret_x8 && !args.is_empty() {
            args[..args.len() - 1].to_vec()
        } else {
            args
        };
        call_args.resize(base_expected, "0ULL".to_owned());
        call_args.truncate(base_expected);
        if let Some(sret) = sret_arg {
            call_args.push(sret);
        }
        let call_expr = format!("{}({})", meta.c_name, call_args.join(", "));
        return Some(match out {
            Some(dst) => ctx.write_scalar(dst, &call_expr),
            None => format!("{call_expr};"),
        });
    }

    // 2. Import call
    let raw_name = ctx
        .analysis
        .display_name(target)
        .or_else(|| {
            ctx.analysis
                .layout
                .wasm
                .as_deref()
                .and_then(|w| w.import_by_va(target))
                .map(|i| i.name.as_str())
        })
        .map(normalize_import_name)
        .unwrap_or_else(|| format!("sub_{target:X}"));

    if let Some((fmt_idx, is_scanf)) = format_arg_index_for_import(&raw_name) {
        let vararg_specs = ctx.prep.vararg_hints.get(&insn.address);
        let call_expr = emit_variadic_libc_call(
            ctx,
            &raw_name,
            fmt_idx,
            is_scanf,
            &args,
            vararg_specs,
            helpers_used,
        );
        if let Some(expr) = call_expr {
            return Some(match out {
                Some(dst) => ctx.write_scalar(dst, &expr),
                None => format!("{expr};"),
            });
        }
    }

    if raw_name.starts_with("sub_") {
        unsupported.insert(format!("missing_callee_{raw_name}"));
        unresolved_imports.insert(raw_name.clone());
    }
    used_imports.insert(raw_name.clone());
    let imp_ident = format!("hoz_imp_{}", sanitize_c_ident(&raw_name));
    let expected_arity = standard_import_arity(&raw_name).unwrap_or(8);
    let mut imp_args = args;
    imp_args.resize(expected_arity, "0ULL".to_owned());
    imp_args.truncate(expected_arity);
    let call_expr = format!("{imp_ident}({})", imp_args.join(", "));
    Some(match out {
        Some(dst) => ctx.write_scalar(dst, &call_expr),
        None => format!("{call_expr};"),
    })
}

fn emit_variadic_libc_call(
    ctx: &FuncEmitCtx<'_>,
    norm: &str,
    fmt_idx: usize,
    is_scanf: bool,
    args: &[String],
    specs: Option<&Vec<VarargKind>>,
    helpers_used: &mut BTreeSet<String>,
) -> Option<String> {
    let get_arg =
        |i: usize| -> String { args.get(i).cloned().unwrap_or_else(|| "0ULL".to_owned()) };
    let fmt_expr = format!("(const char *)(uintptr_t)({})", get_arg(fmt_idx));
    let vararg_start = fmt_idx + 1;
    let vararg_count = specs
        .map(Vec::len)
        .unwrap_or_else(|| args.len().saturating_sub(vararg_start));

    if specs.is_none()
        && vararg_count == 0
        && !is_scanf
        && ctx.has_stack
        && ctx.analysis.layout.format == "Mach-O"
        && ctx.prep.zir.architecture == Architecture::Arm64
    {
        let sp_va = -(i64::try_from(ctx.prep.frame_alloc_bytes).unwrap_or(0));
        let sp0_off = sp_va.saturating_sub(ctx.frame_base).max(0);
        let sp0_expr = format!("(uintptr_t)(hoz_stack + {sp0_off}ULL)");
        match norm {
            "printf" | "__printf_chk" => {
                helpers_used.insert("hoz_darwin_printf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_printf({fmt_expr}, {sp0_expr})"
                ));
            }
            "fprintf" | "__fprintf_chk" => {
                helpers_used.insert("hoz_darwin_fprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_fprintf((FILE *)(uintptr_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0)
                ));
            }
            "sprintf" | "__sprintf_chk" => {
                helpers_used.insert("hoz_darwin_sprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_sprintf((char *)(uintptr_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0)
                ));
            }
            "snprintf" | "__snprintf_chk" => {
                helpers_used.insert("hoz_darwin_snprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_snprintf((char *)(uintptr_t)({}), (size_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0),
                    get_arg(1)
                ));
            }
            _ => {}
        }
    }

    let mut c_args: Vec<String> = match norm {
        "printf" | "vprintf" => vec![fmt_expr],
        "__printf_chk" => vec![fmt_expr],
        "fprintf" | "fscanf" => {
            vec![format!("(FILE *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "__fprintf_chk" => {
            vec![format!("(FILE *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "sprintf" | "sscanf" => {
            vec![format!("(char *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "__sprintf_chk" => {
            vec![format!("(char *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "snprintf" | "__snprintf_chk" => vec![
            format!("(char *)(uintptr_t)({})", get_arg(0)),
            format!("(size_t)({})", get_arg(1)),
            fmt_expr,
        ],
        "scanf" => vec![fmt_expr],
        _ => return None,
    };

    for idx in 0..vararg_count {
        let raw = get_arg(vararg_start + idx);
        let cast_arg = if is_scanf {
            format!("(void *)(uintptr_t)({raw})")
        } else {
            match specs.and_then(|s| s.get(idx)) {
                Some(VarargKind::Int32) => format!("(int)(int32_t)(uint32_t)({raw})"),
                Some(VarargKind::UInt32) => format!("(unsigned int)(uint32_t)({raw})"),
                Some(VarargKind::Int64) => format!("(long long)(int64_t)({raw})"),
                Some(VarargKind::UInt64) => format!("(unsigned long long)(uint64_t)({raw})"),
                Some(VarargKind::Double) => {
                    helpers_used.insert("hoz_f64_from_bits".into());
                    format!("hoz_f64_from_bits({raw})")
                }
                Some(VarargKind::CStr) => format!("(const char *)(uintptr_t)({raw})"),
                Some(VarargKind::Ptr) => format!("(void *)(uintptr_t)({raw})"),
                None => format!("(long long)(int64_t)({raw})"),
            }
        };
        c_args.push(cast_arg);
    }

    let c_fn = match norm {
        "__printf_chk" => "printf",
        "__fprintf_chk" => "fprintf",
        "__sprintf_chk" => "sprintf",
        "__snprintf_chk" => "snprintf",
        other => other,
    };
    Some(format!("(uint64_t)(int64_t){c_fn}({})", c_args.join(", ")))
}

fn emit_call_other_c(
    ctx: &FuncEmitCtx<'_>,
    insn: &ZirInsn,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let raw_name = insn
        .note
        .as_deref()
        .and_then(|n| n.strip_prefix("pcodeop:"))
        .or(insn.note.as_deref())
        .unwrap_or("pcodeop");
    let out = insn.output.as_ref();
    let rs = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, false))
            .unwrap_or_else(|| "0ULL".to_owned())
    };
    match raw_name {
        "wasm_unreachable" => Some("__builtin_trap();".to_owned()),
        "wasm_global_get" => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("hoz_wasm_globals[(uint32_t)({})]", rs(0))))
        }
        "wasm_global_set" => Some(format!(
            "hoz_wasm_globals[(uint32_t)({})] = {};",
            rs(0),
            rs(1)
        )),
        "wasm_mem_load" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_mem_load".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_wasm_mem_load((uint32_t)({}), (uint32_t)({}), (uint32_t)({}))",
                    rs(0),
                    rs(1),
                    rs(2)
                ),
            ))
        }
        "wasm_mem_store" => {
            helpers_used.insert("hoz_wasm_mem_store".into());
            Some(format!(
                "hoz_wasm_mem_store((uint32_t)({}), {}, (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3)
            ))
        }
        "wasm_memory_size" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_memory_size".into());
            Some(ctx.write_scalar(dst, &format!("hoz_wasm_memory_size((uint32_t)({}))", rs(0))))
        }
        "wasm_memory_grow" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_memory_grow".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_wasm_memory_grow((uint32_t)({}), (uint32_t)({}))",
                    rs(0),
                    rs(1)
                ),
            ))
        }
        "wasm_memory_copy" => {
            helpers_used.insert("hoz_wasm_memory_copy".into());
            Some(format!(
                "hoz_wasm_memory_copy((uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3),
                rs(4)
            ))
        }
        "wasm_memory_fill" => {
            helpers_used.insert("hoz_wasm_memory_fill".into());
            Some(format!(
                "hoz_wasm_memory_fill((uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3)
            ))
        }
        "wasm_i32_clz" | "lzcount" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_clz{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        "wasm_i64_clz" => {
            let dst = out?;
            helpers_used.insert("hoz_clz64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_clz64({})", rs(0))))
        }
        "wasm_i32_ctz" => {
            let dst = out?;
            helpers_used.insert("hoz_ctz32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_ctz32({})", rs(0))))
        }
        "wasm_i64_ctz" => {
            let dst = out?;
            helpers_used.insert("hoz_ctz64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_ctz64({})", rs(0))))
        }
        "wasm_i32_popcnt" => {
            let dst = out?;
            helpers_used.insert("hoz_popcnt32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_popcnt32({})", rs(0))))
        }
        "wasm_i64_popcnt" => {
            let dst = out?;
            helpers_used.insert("hoz_popcnt64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_popcnt64({})", rs(0))))
        }
        "wasm_i32_rotl" => {
            let dst = out?;
            helpers_used.insert("hoz_rotl32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotl32({}, {})", rs(0), rs(1))))
        }
        "wasm_i32_rotr" => {
            let dst = out?;
            helpers_used.insert("hoz_rotr32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotr32({}, {})", rs(0), rs(1))))
        }
        "wasm_i64_rotl" => {
            let dst = out?;
            helpers_used.insert("hoz_rotl64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotl64({}, {})", rs(0), rs(1))))
        }
        "wasm_i64_rotr" => {
            let dst = out?;
            helpers_used.insert("hoz_rotr64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotr64({}, {})", rs(0), rs(1))))
        }
        "arm_rbit" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_rbit{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        "arm_rev" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_bswap{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        other => {
            unsupported.insert(other.to_owned());
            if let Some(dst) = out {
                Some(ctx.write_scalar(dst, &format!("0ULL /* {other} */")))
            } else {
                Some(format!(
                    "/* unsupported pcodeop: {} */",
                    sanitize_comment(other)
                ))
            }
        }
    }
}

fn generate_native_globals(
    arenas: &[DataArena],
    relocs: &BTreeMap<u64, RelocTarget>,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
) -> (String, String) {
    let mut h = String::new();
    writeln!(h, "#ifndef HOZ_GLOBALS_H").ok();
    writeln!(h, "#define HOZ_GLOBALS_H").ok();
    writeln!(h, "#include \"hoz_runtime.h\"\n").ok();
    for a in arenas {
        writeln!(h, "extern uint8_t hoz_arena_{}[{}];", a.id, a.span_bytes).ok();
    }
    writeln!(h, "void hoz_init_globals(void);").ok();
    writeln!(h, "#endif /* HOZ_GLOBALS_H */").ok();

    let mut c = String::new();
    writeln!(c, "#include \"hoz_globals.h\"").ok();
    writeln!(c, "#include \"hoz_imports.h\"\n").ok();
    for meta in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(meta)).ok();
    }
    c.push('\n');
    for a in arenas {
        writeln!(
            c,
            "_Alignas(16) uint8_t hoz_arena_{}[{}];",
            a.id, a.span_bytes
        )
        .ok();
    }

    // Emit compact non-zero byte arrays per section
    let mut init_stmts = Vec::new();
    for a in arenas {
        for (sidx, sec) in a.sections.iter().enumerate() {
            if sec.bytes.is_empty() {
                continue;
            }
            let base_off = sec.va - a.base_va;
            // Split into non-zero runs separated by >= 64 zero bytes
            let mut pos = 0usize;
            let mut chunk_idx = 0usize;
            while pos < sec.bytes.len() {
                while pos < sec.bytes.len() && sec.bytes[pos] == 0 {
                    pos += 1;
                }
                if pos >= sec.bytes.len() {
                    break;
                }
                let start = pos;
                while pos < sec.bytes.len() {
                    if sec.bytes[pos] == 0 {
                        let zstart = pos;
                        while pos < sec.bytes.len() && sec.bytes[pos] == 0 && pos - zstart < 64 {
                            pos += 1;
                        }
                        if pos - zstart >= 64 {
                            pos = zstart;
                            break;
                        }
                    } else {
                        pos += 1;
                    }
                }
                let end = pos;
                let arr_name = format!("hoz_init_a{}_s{}_{}", a.id, sidx, chunk_idx);
                chunk_idx += 1;
                write!(c, "static const uint8_t {arr_name}[{}] = {{", end - start).ok();
                for (i, b) in sec.bytes[start..end].iter().enumerate() {
                    if i % 16 == 0 {
                        c.push_str("\n    ");
                    }
                    let _ = write!(c, "0x{b:02X},");
                }
                c.push_str("\n};\n");
                let dst_off = base_off + start as u64;
                init_stmts.push(format!(
                    "    memcpy(hoz_arena_{} + 0x{dst_off:X}ULL, {arr_name}, sizeof({arr_name}));",
                    a.id
                ));
            }
        }
    }

    writeln!(c, "\nvoid hoz_init_globals(void) {{").ok();
    writeln!(c, "    hoz_init_got_data();").ok();
    for stmt in init_stmts {
        writeln!(c, "{stmt}").ok();
    }
    for (&slot_va, target) in relocs {
        let Some((slot_aid, slot_off)) = find_arena(arenas, slot_va) else {
            continue;
        };
        let dst_expr = format!("(uintptr_t)(hoz_arena_{slot_aid} + 0x{slot_off:X}ULL)");
        let val_expr = match target {
            RelocTarget::Func(fva) => {
                if let Some(meta) = func_metas.get(fva) {
                    format!("(uint64_t)(uintptr_t)(&{})", meta.c_name)
                } else {
                    continue;
                }
            }
            RelocTarget::Data { va, addend } => {
                let eff = va.wrapping_add_signed(*addend);
                if let Some((taid, toff)) = find_arena(arenas, eff) {
                    format!("(uint64_t)(uintptr_t)(hoz_arena_{taid} + 0x{toff:X}ULL)")
                } else {
                    continue;
                }
            }
            RelocTarget::ImportData(norm) => {
                format!("(uint64_t)(uintptr_t)(&hoz_got_{})", sanitize_c_ident(norm))
            }
            RelocTarget::ImportFunc(norm) => {
                format!("(uint64_t)(uintptr_t)(&hoz_imp_{})", sanitize_c_ident(norm))
            }
        };
        writeln!(c, "    hoz_store_u64({dst_expr}, {val_expr});").ok();
    }
    writeln!(c, "}}").ok();
    (h, c)
}

fn generate_wasm_globals(
    analysis: &Analysis,
    wasm: &WasmModuleInfo,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
) -> (String, String) {
    let mem_count = wasm.memories.len().max(1);
    let global_count = wasm.globals.len().max(1);

    let mut h = String::new();
    writeln!(h, "#ifndef HOZ_GLOBALS_H").ok();
    writeln!(h, "#define HOZ_GLOBALS_H").ok();
    writeln!(h, "#include \"hoz_runtime.h\"\n").ok();
    for m in 0..mem_count {
        let pages = wasm.memories.get(m).map_or(1, |mem| mem.min_pages.max(1)) as usize;
        let bytes = pages * 65536;
        writeln!(h, "extern uint8_t hoz_wasm_mem{m}[{bytes}];").ok();
        writeln!(h, "extern uint32_t hoz_wasm_mem{m}_pages;").ok();
    }
    writeln!(h, "extern uint64_t hoz_wasm_globals[{global_count}];").ok();
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        let len = tbl.entries.len().max(1);
        writeln!(h, "extern uint64_t hoz_wasm_table_{tidx}[{len}];").ok();
    }
    writeln!(
        h,
        "uint64_t hoz_wasm_mem_load(uint32_t ea, uint32_t bytes, uint32_t mem_idx);"
    )
    .ok();
    writeln!(
        h,
        "void hoz_wasm_mem_store(uint32_t ea, uint64_t val, uint32_t bytes, uint32_t mem_idx);"
    )
    .ok();
    writeln!(h, "uint64_t hoz_wasm_memory_size(uint32_t mem_idx);").ok();
    writeln!(
        h,
        "uint64_t hoz_wasm_memory_grow(uint32_t delta, uint32_t mem_idx);"
    )
    .ok();
    writeln!(h, "void hoz_wasm_memory_copy(uint32_t dst, uint32_t src, uint32_t len, uint32_t dm, uint32_t sm);").ok();
    writeln!(
        h,
        "void hoz_wasm_memory_fill(uint32_t dst, uint32_t val, uint32_t len, uint32_t m);"
    )
    .ok();
    writeln!(h, "void hoz_init_globals(void);").ok();
    writeln!(h, "#endif /* HOZ_GLOBALS_H */").ok();

    let mut c = String::new();
    writeln!(c, "#include \"hoz_globals.h\"\n").ok();
    for meta in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(meta)).ok();
    }
    c.push('\n');
    for m in 0..mem_count {
        let pages = wasm.memories.get(m).map_or(1, |mem| mem.min_pages.max(1)) as usize;
        writeln!(
            c,
            "_Alignas(16) uint8_t hoz_wasm_mem{m}[{}];",
            pages * 65536
        )
        .ok();
        writeln!(c, "uint32_t hoz_wasm_mem{m}_pages = {pages}u;").ok();
    }
    writeln!(c, "uint64_t hoz_wasm_globals[{global_count}];").ok();
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        let len = tbl.entries.len().max(1);
        writeln!(c, "uint64_t hoz_wasm_table_{tidx}[{len}];").ok();
    }

    writeln!(
        c,
        "\nstatic uint8_t *hoz_wasm_mem_ptr(uint32_t mem_idx) {{\n    switch (mem_idx) {{"
    )
    .ok();
    for m in 0..mem_count {
        writeln!(c, "        case {m}u: return hoz_wasm_mem{m};").ok();
    }
    writeln!(c, "        default: return hoz_wasm_mem0;\n    }}\n}}").ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_mem_load(uint32_t ea, uint32_t bytes, uint32_t mem_idx) {{\n    uint8_t *base = hoz_wasm_mem_ptr(mem_idx);\n    switch (bytes) {{\n        case 1u: return hoz_load_u8((uintptr_t)(base + ea));\n        case 2u: return hoz_load_u16((uintptr_t)(base + ea));\n        case 4u: return hoz_load_u32((uintptr_t)(base + ea));\n        default: return hoz_load_u64((uintptr_t)(base + ea));\n    }}\n}}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_mem_store(uint32_t ea, uint64_t val, uint32_t bytes, uint32_t mem_idx) {{\n    uint8_t *base = hoz_wasm_mem_ptr(mem_idx);\n    switch (bytes) {{\n        case 1u: hoz_store_u8((uintptr_t)(base + ea), val); break;\n        case 2u: hoz_store_u16((uintptr_t)(base + ea), val); break;\n        case 4u: hoz_store_u32((uintptr_t)(base + ea), val); break;\n        default: hoz_store_u64((uintptr_t)(base + ea), val); break;\n    }}\n}}"
    )
    .ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_memory_size(uint32_t mem_idx) {{ return (mem_idx == 0u) ? (uint64_t)hoz_wasm_mem0_pages : 1ULL; }}"
    )
    .ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_memory_grow(uint32_t delta, uint32_t mem_idx) {{ (void)delta; (void)mem_idx; return (uint64_t)(int64_t)-1; }}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_memory_copy(uint32_t dst, uint32_t src, uint32_t len, uint32_t dm, uint32_t sm) {{ memmove(hoz_wasm_mem_ptr(dm) + dst, hoz_wasm_mem_ptr(sm) + src, len); }}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_memory_fill(uint32_t dst, uint32_t val, uint32_t len, uint32_t m) {{ memset(hoz_wasm_mem_ptr(m) + dst, (int)(val & 0xFFu), len); }}"
    )
    .ok();

    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or_else(|| &analysis.bytes[..]);
    let mut data_inits = Vec::new();
    for (sidx, sec) in analysis.layout.sections.iter().enumerate() {
        if !sec.name.starts_with(".data") || sec.executable {
            continue;
        }
        let raw = sec.bytes(payload);
        if raw.is_empty() {
            continue;
        }
        let arr = format!("hoz_wasm_data_{sidx}");
        write!(c, "static const uint8_t {arr}[{}] = {{", raw.len()).ok();
        for (i, b) in raw.iter().enumerate() {
            if i % 16 == 0 {
                c.push_str("\n    ");
            }
            let _ = write!(c, "0x{b:02X},");
        }
        c.push_str("\n};\n");
        data_inits.push(format!(
            "    memcpy(hoz_wasm_mem0 + 0x{:X}ULL, {arr}, sizeof({arr}));",
            sec.address
        ));
    }

    writeln!(c, "\nvoid hoz_init_globals(void) {{").ok();
    for stmt in data_inits {
        writeln!(c, "{stmt}").ok();
    }
    for (gidx, g) in wasm.globals.iter().enumerate() {
        writeln!(c, "    hoz_wasm_globals[{gidx}] = 0x{:X}ULL;", g.init_value).ok();
    }
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        for (slot, entry) in tbl.entries.iter().enumerate() {
            if let Some(fidx) = *entry
                && let Some(va) = wasm.func_va(fidx)
                && let Some(meta) = func_metas.get(&va)
            {
                writeln!(
                    c,
                    "    hoz_wasm_table_{tidx}[{slot}] = (uint64_t)(uintptr_t)(&{});",
                    meta.c_name
                )
                .ok();
            }
        }
    }
    writeln!(c, "}}").ok();
    (h, c)
}

fn generate_imports_h(
    used_imports: &BTreeSet<String>,
    used_got_data: &BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
) -> String {
    let mut s = String::new();
    writeln!(s, "#ifndef HOZ_IMPORTS_H").ok();
    writeln!(s, "#define HOZ_IMPORTS_H").ok();
    writeln!(s, "#include \"hoz_runtime.h\"").ok();
    writeln!(s, "#include <stdio.h>").ok();
    writeln!(s, "#include <ctype.h>").ok();
    writeln!(s, "#include <errno.h>\n").ok();

    let all_got_data = [
        "__stdinp",
        "__stdoutp",
        "__stderrp",
        "stdin",
        "stdout",
        "stderr",
        "__stack_chk_guard",
    ];
    for name in used_got_data {
        let ident = sanitize_c_ident(name);
        writeln!(s, "static uint64_t hoz_got_{ident} = 0ULL;").ok();
        if !all_got_data.contains(&name.as_str()) {
            unresolved_imports.insert(name.clone());
        }
    }
    writeln!(s, "static inline void hoz_init_got_data(void) {{").ok();
    for name in used_got_data {
        let ident = sanitize_c_ident(name);
        match name.as_str() {
            "__stdinp" | "stdin" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stdin;").ok();
            }
            "__stdoutp" | "stdout" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stdout;").ok();
            }
            "__stderrp" | "stderr" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stderr;").ok();
            }
            "__stack_chk_guard" => {
                writeln!(s, "    hoz_got_{ident} = 0x5A5A5A5A5A5A5A5AULL;").ok();
            }
            _ => {}
        }
    }
    writeln!(s, "}}\n").ok();
    s.push_str(
        r#"static inline int hoz_darwin_vfmt(char *dst, size_t cap, FILE *fp, const char *fmt, uintptr_t sp0) {
    if (!fmt) return 0;
    size_t slot = 0;
    size_t pos = 0;
    size_t total = 0;
    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            char ch = *p++;
            if (fp) { fputc((unsigned char)ch, fp); }
            else if (dst && pos + 1 < cap) { dst[pos++] = ch; }
            total++;
            continue;
        }
        const char *start = p++;
        if (*p == '%') {
            p++;
            if (fp) { fputc('%', fp); }
            else if (dst && pos + 1 < cap) { dst[pos++] = '%'; }
            total++;
            continue;
        }
        int has_star_w = 0, w_val = 0, has_star_p = 0, p_val = 0;
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') p++;
        if (*p == '*') {
            p++;
            has_star_w = 1;
            w_val = (int)(int32_t)(uint32_t)hoz_load_u64(sp0 + slot * 8);
            slot++;
        } else {
            while (*p >= '0' && *p <= '9') p++;
        }
        if (*p == '.') {
            p++;
            if (*p == '*') {
                p++;
                has_star_p = 1;
                p_val = (int)(int32_t)(uint32_t)hoz_load_u64(sp0 + slot * 8);
                slot++;
            } else {
                while (*p >= '0' && *p <= '9') p++;
            }
        }
        int len_kind = 0; /* 1=ll/l/z/j/t */
        if (*p == 'l') {
            p++; len_kind = 1;
            if (*p == 'l') p++;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        } else if (*p == 'z' || *p == 'j' || *p == 't') {
            p++; len_kind = 1;
        }
        char conv = *p;
        if (!conv) break;
        p++;
        char spec[64];
        size_t slen = (size_t)(p - start);
        if (slen >= sizeof(spec)) slen = sizeof(spec) - 1;
        memcpy(spec, start, slen);
        spec[slen] = '\0';
        uint64_t val = hoz_load_u64(sp0 + slot * 8);
        slot++;
        if (conv == 's' && !has_star_w && !has_star_p && slen == 2) {
            const char *sv = (const char *)(uintptr_t)val;
            if (!sv) sv = "(null)";
            size_t n = strlen(sv);
            if (fp) { fputs(sv, fp); }
            else if (dst && pos + 1 < cap) {
                size_t copy_n = n < (cap - 1 - pos) ? n : (cap - 1 - pos);
                memcpy(dst + pos, sv, copy_n);
                pos += copy_n;
            }
            total += n;
            continue;
        }
        char buf[1024];
        int written = 0;
        if (conv == 's') {
            const char *sv = (const char *)(uintptr_t)val;
            if (!sv) sv = "(null)";
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, sv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, sv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, sv);
            else written = snprintf(buf, sizeof(buf), spec, sv);
        } else if (conv == 'p') {
            void *pv = (void *)(uintptr_t)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, pv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, pv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, pv);
            else written = snprintf(buf, sizeof(buf), spec, pv);
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            double dv = hoz_f64_from_bits(val);
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, dv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, dv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, dv);
            else written = snprintf(buf, sizeof(buf), spec, dv);
        } else if (conv == 'd' || conv == 'i') {
            if (len_kind) {
                long long iv = (long long)(int64_t)val;
                if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, iv);
                else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, iv);
                else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, iv);
                else written = snprintf(buf, sizeof(buf), spec, iv);
            } else {
                int iv = (int)(int32_t)(uint32_t)val;
                if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, iv);
                else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, iv);
                else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, iv);
                else written = snprintf(buf, sizeof(buf), spec, iv);
            }
        } else if (len_kind) {
            unsigned long long uv = (unsigned long long)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, uv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, uv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, uv);
            else written = snprintf(buf, sizeof(buf), spec, uv);
        } else {
            unsigned int uv = (unsigned int)(uint32_t)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, uv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, uv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, uv);
            else written = snprintf(buf, sizeof(buf), spec, uv);
        }
        if (written > 0) {
            size_t n = (size_t)written < sizeof(buf) ? (size_t)written : sizeof(buf) - 1;
            if (fp) { fwrite(buf, 1, n, fp); }
            else if (dst && pos + 1 < cap) {
                size_t copy_n = n < (cap - 1 - pos) ? n : (cap - 1 - pos);
                memcpy(dst + pos, buf, copy_n);
                pos += copy_n;
            }
            total += n;
        }
    }
    if (dst && cap > 0) dst[pos] = '\0';
    return (int)total;
}
static inline int hoz_darwin_printf(const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(NULL, 0, stdout, fmt, sp0); }
static inline int hoz_darwin_fprintf(FILE *fp, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(NULL, 0, fp, fmt, sp0); }
static inline int hoz_darwin_sprintf(char *dst, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(dst, (size_t)1048576, NULL, fmt, sp0); }
static inline int hoz_darwin_snprintf(char *dst, size_t cap, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(dst, cap, NULL, fmt, sp0); }

"#,
    );

    for name in used_imports {
        let ident = sanitize_c_ident(name);
        if let Some(body) = standard_import_wrapper(&ident, name) {
            writeln!(s, "{body}").ok();
        } else {
            unresolved_imports.insert(name.clone());
            writeln!(
                s,
                "static inline uint64_t hoz_imp_{ident}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {{\n    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;\n    return 0ULL;\n}}"
            )
            .ok();
        }
    }
    writeln!(s, "#endif /* HOZ_IMPORTS_H */").ok();
    s
}

fn standard_import_arity(norm: &str) -> Option<usize> {
    Some(match norm {
        "getchar"
        | "abort"
        | "__stack_chk_fail"
        | "__stack_chk_fail_local"
        | "__chk_fail"
        | "__error"
        | "__errno_location" => 0,
        "puts" | "putchar" | "fgetc" | "getc" | "fclose" | "fflush" | "feof" | "ferror"
        | "strlen" | "atoi" | "atol" | "atoll" | "malloc" | "free" | "exit" | "_exit" | "_Exit"
        | "tolower" | "__tolower" | "toupper" | "__toupper" | "isalpha" | "isdigit" | "isspace"
        | "sin" | "cos" | "sqrt" | "floor" | "ceil" | "fabs" => 1,
        "fputs" | "fputc" | "putc" | "ungetc" | "fopen" | "strnlen" | "strcmp" | "strcpy"
        | "strcat" | "strchr" | "strrchr" | "strstr" | "strtod" | "bzero" | "__bzero"
        | "calloc" | "realloc" | "__maskrune" | "pow" => 2,
        "fgets" | "strncmp" | "strncpy" | "strlcpy" | "strlcat" | "strncat" | "strtol"
        | "strtoul" | "strtoll" | "strtoull" | "memcpy" | "memmove" | "memset" | "memcmp"
        | "memchr" | "__strcpy_chk" => 3,
        "fread" | "fwrite" | "__memcpy_chk" | "__memmove_chk" | "__memset_chk"
        | "__strncpy_chk" | "__strlcpy_chk" | "__strlcat_chk" | "qsort" => 4,
        "printf" | "__printf_chk" | "scanf" => 1,
        "fprintf" | "__fprintf_chk" | "sprintf" | "__sprintf_chk" | "sscanf" => 2,
        "snprintf" | "__snprintf_chk" => 3,
        _ => return None,
    })
}

fn standard_import_wrapper(ident: &str, norm: &str) -> Option<String> {
    let fn_name = format!("hoz_imp_{ident}");
    let code = match norm {
        "printf" | "__printf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)printf(\"%s\", (const char *)(uintptr_t)a0); }}"
        ),
        "fprintf" | "__fprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fprintf((FILE *)(uintptr_t)a0, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "sprintf" | "__sprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)sprintf((char *)(uintptr_t)a0, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "snprintf" | "__snprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)snprintf((char *)(uintptr_t)a0, (size_t)a1, \"%s\", (const char *)(uintptr_t)a2); }}"
        ),
        "scanf" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)scanf((const char *)(uintptr_t)a0); }}"
        ),
        "sscanf" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)sscanf((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "puts" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)puts((const char *)(uintptr_t)a0); }}"
        ),
        "fputs" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fputs((const char *)(uintptr_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "fgets" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)fgets((char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (FILE *)(uintptr_t)a2); }}"
        ),
        "putchar" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)putchar((int)(int32_t)(uint32_t)a0); }}"
        ),
        "fputc" | "putc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fputc((int)(int32_t)(uint32_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "getchar" => format!(
            "static inline uint64_t {fn_name}(void) {{ return (uint64_t)(int64_t)getchar(); }}"
        ),
        "fgetc" | "getc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fgetc((FILE *)(uintptr_t)a0); }}"
        ),
        "ungetc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)ungetc((int)(int32_t)(uint32_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "fread" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ return (uint64_t)fread((void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (FILE *)(uintptr_t)a3); }}"
        ),
        "fwrite" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ return (uint64_t)fwrite((const void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (FILE *)(uintptr_t)a3); }}"
        ),
        "fopen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)fopen((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "fclose" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fclose((FILE *)(uintptr_t)a0); }}"
        ),
        "fflush" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fflush((FILE *)(uintptr_t)a0); }}"
        ),
        "feof" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)feof((FILE *)(uintptr_t)a0); }}"
        ),
        "ferror" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)ferror((FILE *)(uintptr_t)a0); }}"
        ),
        "strlen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)strlen((const char *)(uintptr_t)a0); }}"
        ),
        "strnlen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)strnlen((const char *)(uintptr_t)a0, (size_t)a1); }}"
        ),
        "strcmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)strcmp((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strncmp((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strcpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)strncpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strlcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)snprintf((char *)(uintptr_t)a0, (size_t)a2, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "strlcat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ char *d = (char *)(uintptr_t)a0; const char *s = (const char *)(uintptr_t)a1; size_t cap = (size_t)a2; size_t dl = strlen(d); if (dl >= cap) return dl + strlen(s); return dl + (size_t)snprintf(d + dl, cap - dl, \"%s\", s); }}"
        ),
        "strcat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strcat((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)strncat((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strchr((const char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1); }}"
        ),
        "strrchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strrchr((const char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1); }}"
        ),
        "strstr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strstr((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strtol" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strtol((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoul" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)strtoul((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoll" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strtoll((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoull" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)strtoull((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtod" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return hoz_f64_to_bits(strtod((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1)); }}"
        ),
        "atoi" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atoi((const char *)(uintptr_t)a0); }}"
        ),
        "atol" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atol((const char *)(uintptr_t)a0); }}"
        ),
        "atoll" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atoll((const char *)(uintptr_t)a0); }}"
        ),
        "memcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memcpy((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memmove" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memmove((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memset" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memset((void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "memcmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)memcmp((const void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memchr((const void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "bzero" | "__bzero" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ memset((void *)(uintptr_t)a0, 0, (size_t)a1); return 0ULL; }}"
        ),
        "__memcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memcpy((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__memmove_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memmove((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__memset_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memset((void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "__strcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ (void)a2; return (uint64_t)(uintptr_t)strcpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "__strncpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)strncpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__strlcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)snprintf((char *)(uintptr_t)a0, (size_t)a2, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "__strlcat_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; char *d = (char *)(uintptr_t)a0; const char *s = (const char *)(uintptr_t)a1; size_t cap = (size_t)a2; size_t dl = strlen(d); if (dl >= cap) return dl + strlen(s); return dl + (size_t)snprintf(d + dl, cap - dl, \"%s\", s); }}"
        ),
        "malloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(uintptr_t)malloc((size_t)a0); }}"
        ),
        "calloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)calloc((size_t)a0, (size_t)a1); }}"
        ),
        "realloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)a0, (size_t)a1); }}"
        ),
        "free" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ free((void *)(uintptr_t)a0); return 0ULL; }}"
        ),
        "abort" => format!("static inline uint64_t {fn_name}(void) {{ abort(); return 0ULL; }}"),
        "exit" | "_exit" | "_Exit" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ exit((int)(int32_t)(uint32_t)a0); return 0ULL; }}"
        ),
        "__stack_chk_fail" | "__stack_chk_fail_local" | "__chk_fail" => {
            format!("static inline uint64_t {fn_name}(void) {{ abort(); return 0ULL; }}")
        }
        "__error" | "__errno_location" => format!(
            "static inline uint64_t {fn_name}(void) {{ return (uint64_t)(uintptr_t)&errno; }}"
        ),
        "tolower" | "__tolower" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)tolower((int)(int32_t)(uint32_t)a0); }}"
        ),
        "toupper" | "__toupper" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)toupper((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isalpha" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isalpha((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isdigit" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isdigit((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isspace" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isspace((int)(int32_t)(uint32_t)a0); }}"
        ),
        "__maskrune" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{\n#ifdef __APPLE__\n    return (uint64_t)(int64_t)__maskrune((int)(int32_t)(uint32_t)a0, (unsigned long)a1);\n#else\n    (void)a1; return (uint64_t)(int64_t)isprint((int)(int32_t)(uint32_t)a0);\n#endif\n}}"
        ),
        "qsort" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{\n    qsort((void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (int (*)(const void *, const void *))(uintptr_t)a3);\n    return 0ULL;\n}}"
        ),
        "sin" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(sin(hoz_f64_from_bits(a0))); }}"
        ),
        "cos" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(cos(hoz_f64_from_bits(a0))); }}"
        ),
        "sqrt" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(sqrt(hoz_f64_from_bits(a0))); }}"
        ),
        "floor" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(floor(hoz_f64_from_bits(a0))); }}"
        ),
        "ceil" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(ceil(hoz_f64_from_bits(a0))); }}"
        ),
        "fabs" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(fabs(hoz_f64_from_bits(a0))); }}"
        ),
        "pow" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return hoz_f64_to_bits(pow(hoz_f64_from_bits(a0), hoz_f64_from_bits(a1))); }}"
        ),
        _ => return None,
    };
    Some(code)
}

fn generate_main_c(
    analysis: &Analysis,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    is_wasm: bool,
) -> (Option<String>, String) {
    let mut c = String::new();
    writeln!(c, "#include \"hoz_runtime.h\"").ok();
    writeln!(c, "#include \"hoz_globals.h\"").ok();
    writeln!(c, "#include <stdio.h>").ok();
    writeln!(c, "#include <stdlib.h>").ok();
    writeln!(c, "#include <string.h>\n").ok();

    for meta in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(meta)).ok();
    }
    c.push('\n');

    if is_wasm && let Some(wasm) = analysis.layout.wasm.as_deref() {
        // Exported C wrappers for every Wasm function export
        let mut exported_entries = Vec::new();
        for exp in &wasm.exports {
            if exp.kind == 0
                && let Some(va) = wasm.func_va(exp.index)
                && let Some(meta) = func_metas.get(&va)
            {
                let arity = meta.gp_arity + meta.fp_arity;
                let ft = wasm
                    .func_by_va(va)
                    .and_then(|wf| wasm.func_type(wf.type_idx));
                let is_void = ft.is_some_and(|t| t.results.is_empty());
                let is_i32_ret = ft.is_some_and(|t| t.results.first() == Some(&WasmValType::I32));
                exported_entries.push((exp.name.clone(), meta.clone(), arity, is_void, is_i32_ret));
            }
        }
        if let Some(start_idx) = wasm.start_func
            && let Some(va) = wasm.func_va(start_idx)
            && let Some(meta) = func_metas.get(&va)
        {
            writeln!(
                c,
                "int main(void) {{\n    hoz_init_globals();\n    return (int)(int32_t)(uint32_t){}();\n}}",
                meta.c_name
            )
            .ok();
            return (Some(meta.c_name.clone()), c);
        }

        for (ename, meta, arity, _, _) in &exported_entries {
            let wrap = format!("wasm_export_{}", sanitize_c_ident(ename));
            if *arity == 0 {
                writeln!(c, "uint64_t {wrap}(void) {{ return {}(); }}", meta.c_name).ok();
            } else {
                let ps: Vec<String> = (0..*arity).map(|i| format!("uint64_t a{i}")).collect();
                let args: Vec<String> = (0..*arity).map(|i| format!("a{i}")).collect();
                writeln!(
                    c,
                    "uint64_t {wrap}({}) {{ return {}({}); }}",
                    ps.join(", "),
                    meta.c_name,
                    args.join(", ")
                )
                .ok();
            }
        }
        writeln!(c, "\nint main(int argc, char **argv) {{").ok();
        writeln!(c, "    hoz_init_globals();").ok();
        writeln!(
            c,
            "    if (argc >= 3 && strcmp(argv[1], \"--call\") == 0) {{"
        )
        .ok();
        writeln!(c, "        const char *fn = argv[2];").ok();
        for (ename, meta, arity, is_void, is_i32_ret) in &exported_entries {
            writeln!(c, "        if (strcmp(fn, \"{ename}\") == 0) {{").ok();
            let mut call_args = Vec::new();
            for i in 0..*arity {
                call_args.push(format!(
                    "(argc > {} ? (uint64_t)(int64_t)strtoll(argv[{}], NULL, 0) : 0ULL)",
                    3 + i,
                    3 + i
                ));
            }
            if *is_void {
                writeln!(c, "            {}({});", meta.c_name, call_args.join(", ")).ok();
                writeln!(c, "            printf(\"void\\n\");").ok();
            } else if *is_i32_ret {
                writeln!(
                    c,
                    "            uint64_t res = {}({});",
                    meta.c_name,
                    call_args.join(", ")
                )
                .ok();
                writeln!(
                    c,
                    "            printf(\"%d\\n\", (int)(int32_t)(uint32_t)res);"
                )
                .ok();
            } else {
                writeln!(
                    c,
                    "            uint64_t res = {}({});",
                    meta.c_name,
                    call_args.join(", ")
                )
                .ok();
                writeln!(
                    c,
                    "            printf(\"%lld\\n\", (long long)(int64_t)res);"
                )
                .ok();
            }
            writeln!(c, "            return 0;\n        }}").ok();
        }
        writeln!(c, "        return 2;\n    }}\n    return 0;\n}}").ok();
        return (exported_entries.first().map(|e| e.1.c_name.clone()), c);
    }

    // Native executable entry resolution
    let entry_meta = analysis
        .layout
        .entry
        .and_then(|e| func_metas.get(&e))
        .or_else(|| {
            func_metas
                .values()
                .find(|m| matches!(m.original_name.as_str(), "main" | "_main"))
        })
        .or_else(|| func_metas.values().next());

    if let Some(meta) = entry_meta {
        let total = meta.gp_arity + meta.fp_arity;
        let mut call_args = Vec::with_capacity(total);
        for i in 0..total {
            match i {
                0 => call_args.push("(uint64_t)(int64_t)argc".to_owned()),
                1 => call_args.push("(uint64_t)(uintptr_t)argv".to_owned()),
                _ => call_args.push("0ULL".to_owned()),
            }
        }
        writeln!(c, "int main(int argc, char **argv) {{").ok();
        if total == 0 {
            writeln!(c, "    (void)argc; (void)argv;").ok();
        } else if total == 1 {
            writeln!(c, "    (void)argv;").ok();
        }
        writeln!(c, "    hoz_init_globals();").ok();
        writeln!(
            c,
            "    return (int)(int32_t)(uint32_t){}({});",
            meta.c_name,
            call_args.join(", ")
        )
        .ok();
        writeln!(c, "}}").ok();
        (Some(meta.c_name.clone()), c)
    } else {
        writeln!(
            c,
            "int main(void) {{\n    hoz_init_globals();\n    return 0;\n}}"
        )
        .ok();
        (None, c)
    }
}

fn generate_makefile(target_name: &str) -> String {
    format!(
        "CC ?= cc\nCFLAGS ?= -std=c11 -O2 -Wall -Wno-unused-variable -Wno-unused-label -Wno-unused-function -Wno-unused-but-set-variable -Wno-format-security\nLDFLAGS ?= -lm\nTARGET = {target_name}\nSRCS = main.c funcs.c hoz_globals.c\n\nall: $(TARGET)\n\n$(TARGET): $(SRCS) hoz_runtime.h hoz_globals.h hoz_imports.h\n\t$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)\n\nclean:\n\trm -f $(TARGET)\n"
    )
}

fn generate_runtime_h(little_endian: bool) -> String {
    let bswap_branch = if little_endian { "0" } else { "1" };
    format!(
        r#"#ifndef HOZ_RUNTIME_H
#define HOZ_RUNTIME_H

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(_POSIX_C_SOURCE) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

#define HOZ_BIG_ENDIAN {bswap_branch}

typedef struct {{
    uint64_t lo;
    uint64_t hi;
}} hoz_u128;

static inline hoz_u128 hoz_u128_zero(void) {{ hoz_u128 r = {{0ULL, 0ULL}}; return r; }}
static inline hoz_u128 hoz_u128_from_u64(uint64_t v) {{ hoz_u128 r = {{v, 0ULL}}; return r; }}
static inline uint64_t hoz_u128_to_u64(hoz_u128 v) {{ return v.lo; }}

static inline uint16_t hoz_bswap16_raw(uint16_t v) {{ return (uint16_t)((v >> 8) | (v << 8)); }}
static inline uint32_t hoz_bswap32_raw(uint32_t v) {{
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}}
static inline uint64_t hoz_bswap64_raw(uint64_t v) {{
    return ((uint64_t)hoz_bswap32_raw((uint32_t)v) << 32) |
           (uint64_t)hoz_bswap32_raw((uint32_t)(v >> 32));
}}

static inline uint64_t hoz_load_u8(uintptr_t addr) {{
    uint8_t v = 0; memcpy(&v, (const void *)addr, 1); return (uint64_t)v;
}}
static inline uint64_t hoz_load_u16(uintptr_t addr) {{
    uint16_t v = 0; memcpy(&v, (const void *)addr, 2);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap16_raw(v);
    return (uint64_t)v;
}}
static inline uint64_t hoz_load_u32(uintptr_t addr) {{
    uint32_t v = 0; memcpy(&v, (const void *)addr, 4);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap32_raw(v);
    return (uint64_t)v;
}}
static inline uint64_t hoz_load_u64(uintptr_t addr) {{
    uint64_t v = 0; memcpy(&v, (const void *)addr, 8);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap64_raw(v);
    return v;
}}
static inline hoz_u128 hoz_load_u128(uintptr_t addr) {{
    hoz_u128 v;
    v.lo = hoz_load_u64(addr);
    v.hi = hoz_load_u64(addr + 8u);
    if (HOZ_BIG_ENDIAN) {{ uint64_t t = v.lo; v.lo = v.hi; v.hi = t; }}
    return v;
}}

static inline void hoz_store_u8(uintptr_t addr, uint64_t val) {{
    uint8_t v = (uint8_t)val; memcpy((void *)addr, &v, 1);
}}
static inline void hoz_store_u16(uintptr_t addr, uint64_t val) {{
    uint16_t v = (uint16_t)val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap16_raw(v);
    memcpy((void *)addr, &v, 2);
}}
static inline void hoz_store_u32(uintptr_t addr, uint64_t val) {{
    uint32_t v = (uint32_t)val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap32_raw(v);
    memcpy((void *)addr, &v, 4);
}}
static inline void hoz_store_u64(uintptr_t addr, uint64_t val) {{
    uint64_t v = val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap64_raw(v);
    memcpy((void *)addr, &v, 8);
}}
static inline void hoz_store_u128(uintptr_t addr, hoz_u128 val) {{
    if (HOZ_BIG_ENDIAN) {{
        hoz_store_u64(addr, val.hi);
        hoz_store_u64(addr + 8u, val.lo);
    }} else {{
        hoz_store_u64(addr, val.lo);
        hoz_store_u64(addr + 8u, val.hi);
    }}
}}

static inline uint64_t hoz_shl32(uint64_t a, uint64_t b) {{ return (uint64_t)((uint32_t)a << ((uint32_t)b & 31u)); }}
static inline uint64_t hoz_shl64(uint64_t a, uint64_t b) {{ return a << ((uint32_t)b & 63u); }}
static inline uint64_t hoz_shl16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)((uint16_t)a << ((uint32_t)b & 15u)); }}
static inline uint64_t hoz_shl8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)((uint8_t)a << ((uint32_t)b & 7u)); }}

static inline uint64_t hoz_lshr32(uint64_t a, uint64_t b) {{ return (uint64_t)((uint32_t)a >> ((uint32_t)b & 31u)); }}
static inline uint64_t hoz_lshr64(uint64_t a, uint64_t b) {{ return a >> ((uint32_t)b & 63u); }}
static inline uint64_t hoz_lshr16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)((uint16_t)a >> ((uint32_t)b & 15u)); }}
static inline uint64_t hoz_lshr8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)((uint8_t)a >> ((uint32_t)b & 7u)); }}

static inline uint64_t hoz_ashr64(uint64_t a, uint64_t b) {{
    uint32_t s = (uint32_t)b & 63u;
    if (s == 0u) return a;
    if ((a >> 63) == 0ULL) return a >> s;
    return (a >> s) | (~0ULL << (64u - s));
}}
static inline uint64_t hoz_ashr32(uint64_t a, uint64_t b) {{
    uint32_t s = (uint32_t)b & 31u;
    uint32_t u = (uint32_t)a;
    if (s == 0u) return (uint64_t)u;
    if ((u >> 31) == 0u) return (uint64_t)(u >> s);
    return (uint64_t)((u >> s) | (~0u << (32u - s)));
}}
static inline uint64_t hoz_ashr16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)hoz_ashr32((uint64_t)(int32_t)(int16_t)(uint16_t)a, (uint32_t)b & 15u); }}
static inline uint64_t hoz_ashr8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)hoz_ashr32((uint64_t)(int32_t)(int8_t)(uint8_t)a, (uint32_t)b & 7u); }}

static inline uint64_t hoz_udiv32(uint64_t a, uint64_t b) {{ uint32_t d = (uint32_t)b; return d ? (uint64_t)((uint32_t)a / d) : 0ULL; }}
static inline uint64_t hoz_udiv64(uint64_t a, uint64_t b) {{ return b ? (a / b) : 0ULL; }}
static inline uint64_t hoz_udiv16(uint64_t a, uint64_t b) {{ return hoz_udiv32((uint16_t)a, (uint16_t)b); }}
static inline uint64_t hoz_udiv8(uint64_t a, uint64_t b) {{ return hoz_udiv32((uint8_t)a, (uint8_t)b); }}

static inline uint64_t hoz_urem32(uint64_t a, uint64_t b) {{ uint32_t d = (uint32_t)b; return d ? (uint64_t)((uint32_t)a % d) : 0ULL; }}
static inline uint64_t hoz_urem64(uint64_t a, uint64_t b) {{ return b ? (a % b) : 0ULL; }}
static inline uint64_t hoz_urem16(uint64_t a, uint64_t b) {{ return hoz_urem32((uint16_t)a, (uint16_t)b); }}
static inline uint64_t hoz_urem8(uint64_t a, uint64_t b) {{ return hoz_urem32((uint8_t)a, (uint8_t)b); }}

static inline uint64_t hoz_sdiv32(uint64_t a, uint64_t b) {{
    int32_t sa = (int32_t)(uint32_t)a, sb = (int32_t)(uint32_t)b;
    if (sb == 0) return 0ULL;
    if (sa == INT32_MIN && sb == -1) return (uint64_t)(uint32_t)sa;
    return (uint64_t)(uint32_t)(sa / sb);
}}
static inline uint64_t hoz_sdiv64(uint64_t a, uint64_t b) {{
    int64_t sa = (int64_t)a, sb = (int64_t)b;
    if (sb == 0) return 0ULL;
    if (sa == INT64_MIN && sb == -1) return (uint64_t)sa;
    return (uint64_t)(sa / sb);
}}
static inline uint64_t hoz_sdiv16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)(int16_t)hoz_sdiv32((uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)a, (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)b); }}
static inline uint64_t hoz_sdiv8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)(int8_t)hoz_sdiv32((uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)a, (uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)b); }}

static inline uint64_t hoz_srem32(uint64_t a, uint64_t b) {{
    int32_t sa = (int32_t)(uint32_t)a, sb = (int32_t)(uint32_t)b;
    if (sb == 0 || (sa == INT32_MIN && sb == -1)) return 0ULL;
    return (uint64_t)(uint32_t)(sa % sb);
}}
static inline uint64_t hoz_srem64(uint64_t a, uint64_t b) {{
    int64_t sa = (int64_t)a, sb = (int64_t)b;
    if (sb == 0 || (sa == INT64_MIN && sb == -1)) return 0ULL;
    return (uint64_t)(sa % sb);
}}
static inline uint64_t hoz_srem16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)(int16_t)hoz_srem32((uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)a, (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)b); }}
static inline uint64_t hoz_srem8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)(int8_t)hoz_srem32((uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)a, (uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)b); }}

static inline uint64_t hoz_umulh_u32(uint64_t a, uint64_t b) {{
    return ((uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b) >> 32;
}}
static inline uint64_t hoz_smulh_i32(uint64_t a, uint64_t b) {{
    int64_t p = (int64_t)(int32_t)(uint32_t)a * (int64_t)(int32_t)(uint32_t)b;
    return (uint64_t)(uint32_t)(p >> 32);
}}
static inline uint64_t hoz_umulh_u64(uint64_t a, uint64_t b) {{
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}}
static inline uint64_t hoz_smulh_i64(uint64_t a, uint64_t b) {{
    uint64_t hi = hoz_umulh_u64(a, b);
    if ((int64_t)a < 0) hi -= b;
    if ((int64_t)b < 0) hi -= a;
    return hi;
}}

static inline uint64_t hoz_carry_out_u8(uint64_t a, uint64_t b) {{ return (((uint16_t)(uint8_t)a + (uint16_t)(uint8_t)b) > 0xFFu) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u16(uint64_t a, uint64_t b) {{ return (((uint32_t)(uint16_t)a + (uint32_t)(uint16_t)b) > 0xFFFFu) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u32(uint64_t a, uint64_t b) {{ return (((uint64_t)(uint32_t)a + (uint64_t)(uint32_t)b) > 0xFFFFFFFFULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u64(uint64_t a, uint64_t b) {{ return (a + b < a) ? 1ULL : 0ULL; }}

static inline uint64_t hoz_insert_bits(uint64_t dst, uint64_t val, uint64_t off, uint32_t width) {{
    uint32_t sh = (uint32_t)(off & 63ULL);
    uint64_t mask = (width >= 64u) ? ~0ULL : ((1ULL << width) - 1ULL);
    return (dst & ~(mask << sh)) | ((val & mask) << sh);
}}

static inline uint64_t hoz_clz32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; if (!u) return 32ULL; while ((u & 0x80000000u) == 0u) {{ c++; u <<= 1; }} return c; }}
static inline uint64_t hoz_clz64(uint64_t x) {{ uint64_t c = 0; if (!x) return 64ULL; while ((x & (1ULL << 63)) == 0ULL) {{ c++; x <<= 1; }} return c; }}
static inline uint64_t hoz_ctz32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; if (!u) return 32ULL; while ((u & 1u) == 0u) {{ c++; u >>= 1; }} return c; }}
static inline uint64_t hoz_ctz64(uint64_t x) {{ uint64_t c = 0; if (!x) return 64ULL; while ((x & 1ULL) == 0ULL) {{ c++; x >>= 1; }} return c; }}
static inline uint64_t hoz_popcnt32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; while (u) {{ c += u & 1u; u >>= 1; }} return c; }}
static inline uint64_t hoz_popcnt64(uint64_t x) {{ uint64_t c = 0; while (x) {{ c += x & 1ULL; x >>= 1; }} return c; }}
static inline uint64_t hoz_rotl32(uint64_t x, uint64_t r) {{ uint32_t u = (uint32_t)x, s = (uint32_t)r & 31u; return s ? (uint64_t)((u << s) | (u >> (32u - s))) : (uint64_t)u; }}
static inline uint64_t hoz_rotr32(uint64_t x, uint64_t r) {{ uint32_t u = (uint32_t)x, s = (uint32_t)r & 31u; return s ? (uint64_t)((u >> s) | (u << (32u - s))) : (uint64_t)u; }}
static inline uint64_t hoz_rotl64(uint64_t x, uint64_t r) {{ uint32_t s = (uint32_t)r & 63u; return s ? ((x << s) | (x >> (64u - s))) : x; }}
static inline uint64_t hoz_rotr64(uint64_t x, uint64_t r) {{ uint32_t s = (uint32_t)r & 63u; return s ? ((x >> s) | (x << (64u - s))) : x; }}
static inline uint64_t hoz_rbit32(uint64_t x) {{ uint32_t u = (uint32_t)x, r = 0; for (int i = 0; i < 32; i++) {{ r = (r << 1) | (u & 1u); u >>= 1; }} return (uint64_t)r; }}
static inline uint64_t hoz_rbit64(uint64_t x) {{ uint64_t r = 0; for (int i = 0; i < 64; i++) {{ r = (r << 1) | (x & 1ULL); x >>= 1; }} return r; }}
static inline uint64_t hoz_bswap16(uint64_t x) {{ return (uint64_t)hoz_bswap16_raw((uint16_t)x); }}
static inline uint64_t hoz_bswap32(uint64_t x) {{ return (uint64_t)hoz_bswap32_raw((uint32_t)x); }}
static inline uint64_t hoz_bswap64(uint64_t x) {{ return hoz_bswap64_raw(x); }}

static inline float hoz_f32_from_bits(uint64_t v) {{ uint32_t u = (uint32_t)v; float f = 0.0f; memcpy(&f, &u, 4); return f; }}
static inline uint64_t hoz_f32_to_bits(float f) {{ uint32_t u = 0; memcpy(&u, &f, 4); return (uint64_t)u; }}
static inline double hoz_f64_from_bits(uint64_t v) {{ double d = 0.0; memcpy(&d, &v, 8); return d; }}
static inline uint64_t hoz_f64_to_bits(double d) {{ uint64_t u = 0; memcpy(&u, &d, 8); return u; }}
static inline uint64_t hoz_fadd32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) + hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fsub32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) - hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fmul32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) * hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fdiv32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) / hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fadd64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) + hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fsub64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) - hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fmul64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) * hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fdiv64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) / hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fcmp32(uint64_t a, uint64_t b, int code) {{
    float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
    switch (code) {{
        case 0: return (uint64_t)(fa == fb);
        case 1: return (uint64_t)(fa != fb);
        case 2: return (uint64_t)(fa < fb);
        case 3: return (uint64_t)(fa <= fb);
        case 4: return (uint64_t)(fa > fb);
        case 5: return (uint64_t)(fa >= fb);
        case 6: return (uint64_t)isunordered(fa, fb);
        case 7: return (uint64_t)(!isunordered(fa, fb));
        default: return 0ULL;
    }}
}}
static inline uint64_t hoz_fcmp64(uint64_t a, uint64_t b, int code) {{
    double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
    switch (code) {{
        case 0: return (uint64_t)(da == db);
        case 1: return (uint64_t)(da != db);
        case 2: return (uint64_t)(da < db);
        case 3: return (uint64_t)(da <= db);
        case 4: return (uint64_t)(da > db);
        case 5: return (uint64_t)(da >= db);
        case 6: return (uint64_t)isunordered(da, db);
        case 7: return (uint64_t)(!isunordered(da, db));
        default: return 0ULL;
    }}
}}
static inline uint64_t hoz_i2f32(uint64_t a) {{ return hoz_f32_to_bits((float)(int64_t)a); }}
static inline uint64_t hoz_u2f32(uint64_t a) {{ return hoz_f32_to_bits((float)a); }}
static inline uint64_t hoz_i2f64(uint64_t a) {{ return hoz_f64_to_bits((double)(int64_t)a); }}
static inline uint64_t hoz_u2f64(uint64_t a) {{ return hoz_f64_to_bits((double)a); }}
static inline uint64_t hoz_f2i32(uint64_t a) {{ return (uint64_t)(int64_t)hoz_f32_from_bits(a); }}
static inline uint64_t hoz_f2u32(uint64_t a) {{ return (uint64_t)hoz_f32_from_bits(a); }}
static inline uint64_t hoz_f2i64(uint64_t a) {{ return (uint64_t)(int64_t)hoz_f64_from_bits(a); }}
static inline uint64_t hoz_f2u64(uint64_t a) {{ return (uint64_t)hoz_f64_from_bits(a); }}

static inline uint64_t hoz_x86_div8(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint16_t d = (uint8_t)div; if (!d) return 0ULL;
    uint16_t num = (uint16_t)(((uint8_t)hi << 8) | (uint8_t)lo);
    return (uint64_t)((uint8_t)(num / d)) | ((uint64_t)((uint8_t)(num % d)) << 8);
}}
static inline uint64_t hoz_x86_idiv8(uint64_t lo, uint64_t hi, uint64_t div) {{
    int16_t d = (int8_t)(uint8_t)div; if (!d) return 0ULL;
    int16_t num = (int16_t)(((uint16_t)(uint8_t)hi << 8) | (uint8_t)lo);
    return (uint64_t)((uint8_t)(num / d)) | ((uint64_t)((uint8_t)(num % d)) << 8);
}}
static inline uint64_t hoz_x86_div16(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint32_t d = (uint16_t)div; if (!d) return 0ULL;
    uint32_t num = ((uint32_t)(uint16_t)hi << 16) | (uint16_t)lo;
    return (uint64_t)((uint16_t)(num / d)) | ((uint64_t)((uint16_t)(num % d)) << 16);
}}
static inline uint64_t hoz_x86_idiv16(uint64_t lo, uint64_t hi, uint64_t div) {{
    int32_t d = (int16_t)(uint16_t)div; if (!d) return 0ULL;
    int32_t num = (int32_t)(((uint32_t)(uint16_t)hi << 16) | (uint16_t)lo);
    return (uint64_t)((uint16_t)(num / d)) | ((uint64_t)((uint16_t)(num % d)) << 16);
}}
static inline uint64_t hoz_x86_div32(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint64_t d = (uint32_t)div; if (!d) return 0ULL;
    uint64_t num = ((uint64_t)(uint32_t)hi << 32) | (uint32_t)lo;
    return (uint64_t)((uint32_t)(num / d)) | ((uint64_t)((uint32_t)(num % d)) << 32);
}}
static inline uint64_t hoz_x86_idiv32(uint64_t lo, uint64_t hi, uint64_t div) {{
    int64_t d = (int32_t)(uint32_t)div; if (!d) return 0ULL;
    int64_t num = (int64_t)(((uint64_t)(uint32_t)hi << 32) | (uint32_t)lo);
    return (uint64_t)((uint32_t)(num / d)) | ((uint64_t)((uint32_t)(num % d)) << 32);
}}
static inline hoz_u128 hoz_x86_div64(uint64_t lo, uint64_t hi, uint64_t div) {{
    hoz_u128 r = {{0ULL, 0ULL}};
    if (div == 0ULL) return r;
    if (hi == 0ULL) {{ r.lo = lo / div; r.hi = lo % div; return r; }}
    uint64_t rem = hi, quot = 0ULL;
    for (int i = 63; i >= 0; i--) {{
        uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (carry || rem >= div) {{ rem -= div; quot |= (1ULL << i); }}
    }}
    r.lo = quot; r.hi = rem; return r;
}}
static inline hoz_u128 hoz_x86_idiv64(uint64_t lo, uint64_t hi, uint64_t div) {{
    hoz_u128 r = {{0ULL, 0ULL}};
    int64_t sd = (int64_t)div;
    if (sd == 0) return r;
    bool neg_num = ((hi >> 63) != 0ULL);
    bool neg_div = (sd < 0);
    uint64_t u_lo = lo, u_hi = hi;
    if (neg_num) {{ u_lo = ~u_lo + 1ULL; u_hi = ~u_hi + (u_lo == 0ULL ? 1ULL : 0ULL); }}
    uint64_t u_div = neg_div ? (uint64_t)(-(sd + 1)) + 1ULL : (uint64_t)sd;
    hoz_u128 ur = hoz_x86_div64(u_lo, u_hi, u_div);
    r.lo = (neg_num != neg_div) ? (uint64_t)(-(int64_t)ur.lo) : ur.lo;
    r.hi = neg_num ? (uint64_t)(-(int64_t)ur.hi) : ur.hi;
    return r;
}}

/* ARM64 NZCV helpers */
static inline uint64_t hoz_arm64_add_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask;
    uint64_t res = (a + b) & mask;
    uint64_t n = (res & sign) ? 8ULL : 0ULL;
    uint64_t z = (res == 0ULL) ? 4ULL : 0ULL;
    uint64_t c = (res < a) ? 2ULL : 0ULL;
    uint64_t v = (((a ^ res) & (b ^ res) & sign) != 0ULL) ? 1ULL : 0ULL;
    return n | z | c | v;
}}
static inline uint64_t hoz_arm64_sub_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask;
    uint64_t res = (a - b) & mask;
    uint64_t n = (res & sign) ? 8ULL : 0ULL;
    uint64_t z = (res == 0ULL) ? 4ULL : 0ULL;
    uint64_t c = (a >= b) ? 2ULL : 0ULL;
    uint64_t v = (((a ^ b) & (a ^ res) & sign) != 0ULL) ? 1ULL : 0ULL;
    return n | z | c | v;
}}
static inline uint64_t hoz_arm64_and_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    uint64_t res = (a & b) & mask;
    return ((res & sign) ? 8ULL : 0ULL) | ((res == 0ULL) ? 4ULL : 0ULL);
}}
static inline uint64_t hoz_arm64_bics_flags(uint64_t a, uint64_t b, int bits) {{
    return hoz_arm64_and_flags(a, ~b, bits);
}}
static inline uint64_t hoz_arm64_fcmp_flags(uint64_t a, uint64_t b, int bits) {{
    if (bits == 32) {{
        float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
        if (isnan(fa) || isnan(fb)) return 3ULL;
        if (fa < fb) return 8ULL;
        if (fa == fb) return 6ULL;
        return 2ULL;
    }} else {{
        double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
        if (isnan(da) || isnan(db)) return 3ULL;
        if (da < db) return 8ULL;
        if (da == db) return 6ULL;
        return 2ULL;
    }}
}}
static inline uint64_t hoz_arm64_unknown_flags(uint64_t a, uint64_t b, int bits) {{ (void)a; (void)b; (void)bits; return 0ULL; }}
static inline uint64_t hoz_arm64_eq(uint64_t f) {{ return (f & 4ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ne(uint64_t f) {{ return (f & 4ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_hs(uint64_t f) {{ return (f & 2ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_lo(uint64_t f) {{ return (f & 2ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_mi(uint64_t f) {{ return (f & 8ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_pl(uint64_t f) {{ return (f & 8ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_vs(uint64_t f) {{ return (f & 1ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_vc(uint64_t f) {{ return (f & 1ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_hi(uint64_t f) {{ return ((f & 2ULL) && !(f & 4ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ls(uint64_t f) {{ return (!(f & 2ULL) || (f & 4ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ge(uint64_t f) {{ return (((f >> 3) & 1ULL) == (f & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_lt(uint64_t f) {{ return (((f >> 3) & 1ULL) != (f & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_gt(uint64_t f) {{ return (!(f & 4ULL) && (((f >> 3) & 1ULL) == (f & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_le(uint64_t f) {{ return ((f & 4ULL) || (((f >> 3) & 1ULL) != (f & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_al(uint64_t f) {{ (void)f; return 1ULL; }}

/* x86 EFLAGS helpers matching zeus-ir/src/x86.rs bit layout (C=0, P=1, A=2, Z=3, S=4, O=5) */
static inline uint64_t hoz_x86_szp(uint64_t v, int bits) {{
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    v &= mask;
    uint64_t z = (v == 0ULL) ? 8ULL : 0ULL;
    uint64_t s = (v & sign) ? 16ULL : 0ULL;
    uint8_t b = (uint8_t)v;
    b ^= b >> 4; b ^= b >> 2; b ^= b >> 1;
    uint64_t p = ((b & 1u) == 0u) ? 2ULL : 0ULL;
    return z | s | p;
}}
static inline uint64_t hoz_x86_add_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t res = (a + b) & mask;
    uint64_t cf = (res < a) ? 1ULL : 0ULL;
    uint64_t of = ((~(a ^ b) & (a ^ res) & sign) != 0ULL) ? 32ULL : 0ULL;
    return hoz_x86_szp(res, bits) | cf | of;
}}
static inline uint64_t hoz_x86_sub_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t res = (a - b) & mask;
    uint64_t cf = (a < b) ? 1ULL : 0ULL;
    uint64_t of = (((a ^ b) & (a ^ res) & sign) != 0ULL) ? 32ULL : 0ULL;
    return hoz_x86_szp(res, bits) | cf | of;
}}
static inline uint64_t hoz_x86_adc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return hoz_x86_add_flags(a, b + (extra & 1ULL), bits, extra);
}}
static inline uint64_t hoz_x86_sbb_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return hoz_x86_sub_flags(a, b + (extra & 1ULL), bits, extra);
}}
static inline uint64_t hoz_x86_inc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return (hoz_x86_add_flags(a, b, bits, extra) & ~1ULL) | (extra & 1ULL);
}}
static inline uint64_t hoz_x86_dec_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return (hoz_x86_sub_flags(a, b, bits, extra) & ~1ULL) | (extra & 1ULL);
}}
static inline uint64_t hoz_x86_and_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a & b, bits); }}
static inline uint64_t hoz_x86_or_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a | b, bits); }}
static inline uint64_t hoz_x86_xor_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a ^ b, bits); }}
static inline uint64_t hoz_x86_shl_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t res = ((a & mask) << c) & mask;
    uint64_t cf = (c <= (uint32_t)bits) ? (((a >> (bits - (int)c)) & 1ULL)) : 0ULL;
    return hoz_x86_szp(res, bits) | cf;
}}
static inline uint64_t hoz_x86_shr_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t res = (a & mask) >> c;
    uint64_t cf = (c <= (uint32_t)bits) ? ((a >> (c - 1u)) & 1ULL) : 0ULL;
    return hoz_x86_szp(res, bits) | cf;
}}
static inline uint64_t hoz_x86_sar_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t res = (bits == 32) ? hoz_ashr32(a, c) : hoz_ashr64(a, c);
    return hoz_x86_szp(res, bits);
}}
static inline uint64_t hoz_x86_fp_compare_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    if (bits == 32) {{
        float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
        if (isnan(fa) || isnan(fb)) return 11ULL;
        if (fa < fb) return 1ULL;
        if (fa == fb) return 8ULL;
        return 0ULL;
    }} else {{
        double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
        if (isnan(da) || isnan(db)) return 11ULL;
        if (da < db) return 1ULL;
        if (da == db) return 8ULL;
        return 0ULL;
    }}
}}
static inline uint64_t hoz_x86_clc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a & ~1ULL; }}
static inline uint64_t hoz_x86_stc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a | 1ULL; }}
static inline uint64_t hoz_x86_cmc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a ^ 1ULL; }}
static inline uint64_t hoz_x86_bt_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t bit = (uint32_t)(b & (uint64_t)(bits - 1));
    return ((a >> bit) & 1ULL) | (extra & 8ULL);
}}
static inline uint64_t hoz_unknown_x86_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)a; (void)b; (void)bits; (void)extra; return 0ULL; }}
static inline uint64_t hoz_x86_o(uint64_t f) {{ return (f & 32ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_no(uint64_t f) {{ return (f & 32ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_b(uint64_t f) {{ return (f & 1ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ae(uint64_t f) {{ return (f & 1ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_e(uint64_t f) {{ return (f & 8ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ne(uint64_t f) {{ return (f & 8ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_be(uint64_t f) {{ return ((f & 1ULL) || (f & 8ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_a(uint64_t f) {{ return (!(f & 1ULL) && !(f & 8ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_s(uint64_t f) {{ return (f & 16ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ns(uint64_t f) {{ return (f & 16ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_p(uint64_t f) {{ return (f & 2ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_np(uint64_t f) {{ return (f & 2ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_l(uint64_t f) {{ return (((f >> 4) & 1ULL) != ((f >> 5) & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ge(uint64_t f) {{ return (((f >> 4) & 1ULL) == ((f >> 5) & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_le(uint64_t f) {{ return ((f & 8ULL) || (((f >> 4) & 1ULL) != ((f >> 5) & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_g(uint64_t f) {{ return (!(f & 8ULL) && (((f >> 4) & 1ULL) == ((f >> 5) & 1ULL))) ? 1ULL : 0ULL; }}

/* Portable 128-bit SIMD helpers */
static inline hoz_u128 hoz_vector_and(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo & b.lo, a.hi & b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_andnot(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{~a.lo & b.lo, ~a.hi & b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_or(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo | b.lo, a.hi | b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_xor(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo ^ b.lo, a.hi ^ b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_splat_u64(uint64_t v) {{ hoz_u128 r = {{v, v}}; return r; }}
static inline hoz_u128 hoz_vector_splat_u32(uint64_t v) {{ uint64_t w = (uint32_t)v | ((uint64_t)(uint32_t)v << 32); return hoz_vector_splat_u64(w); }}
static inline hoz_u128 hoz_vector_splat_u16(uint64_t v) {{ uint32_t h = (uint16_t)v | ((uint32_t)(uint16_t)v << 16); return hoz_vector_splat_u32(h); }}
static inline hoz_u128 hoz_vector_splat_u8(uint64_t v) {{ uint16_t b = (uint8_t)v | ((uint16_t)(uint8_t)v << 8); return hoz_vector_splat_u16(b); }}
static inline uint64_t hoz_vector_get_u64_lane0(hoz_u128 v) {{ return v.lo; }}
static inline uint64_t hoz_vector_get_u64_lane1(hoz_u128 v) {{ return v.hi; }}
static inline uint64_t hoz_vector_get_u32_lane0(hoz_u128 v) {{ return (uint32_t)v.lo; }}
static inline uint64_t hoz_vector_get_u32_lane1(hoz_u128 v) {{ return (uint32_t)(v.lo >> 32); }}
static inline uint64_t hoz_vector_get_u32_lane2(hoz_u128 v) {{ return (uint32_t)v.hi; }}
static inline uint64_t hoz_vector_get_u32_lane3(hoz_u128 v) {{ return (uint32_t)(v.hi >> 32); }}
static inline hoz_u128 hoz_vector_set_u64_lane0(hoz_u128 v, uint64_t x) {{ v.lo = x; return v; }}
static inline hoz_u128 hoz_vector_set_u64_lane1(hoz_u128 v, uint64_t x) {{ v.hi = x; return v; }}
static inline hoz_u128 hoz_vector_add_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 + b0) | ((uint64_t)(a1 + b1) << 32), (uint64_t)(a2 + b2) | ((uint64_t)(a3 + b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_sub_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 - b0) | ((uint64_t)(a1 - b1) << 32), (uint64_t)(a2 - b2) | ((uint64_t)(a3 - b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_mul_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 * b0) | ((uint64_t)(a1 * b1) << 32), (uint64_t)(a2 * b2) | ((uint64_t)(a3 * b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_add_u64(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo + b.lo, a.hi + b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_sub_u64(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo - b.lo, a.hi - b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_lane_lshr(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? 0ULL : (lane >> (unsigned)sh);
            out[w] |= (val & mask) << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_shl(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? 0ULL : ((lane << (unsigned)sh) & mask);
            out[w] |= (val & mask) << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_ashr(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    int sext = 64 - bits;
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            int64_t sv = (int64_t)(lane << sext) >> sext;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? (sv < 0 ? mask : 0ULL) : ((uint64_t)(sv >> (unsigned)sh) & mask);
            out[w] |= val << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_cmpeq(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            if (((av[w] >> off) & mask) == ((bv[w] >> off) & mask)) out[w] |= mask << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_cmpgt(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    int sext = 64 - bits;
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            int64_t sa = (int64_t)(((av[w] >> off) & mask) << sext) >> sext;
            int64_t sb = (int64_t)(((bv[w] >> off) & mask) << sext) >> sext;
            if (sa > sb) out[w] |= mask << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lshr_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 8); }}
static inline hoz_u128 hoz_vector_lshr_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 16); }}
static inline hoz_u128 hoz_vector_lshr_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 32); }}
static inline hoz_u128 hoz_vector_lshr_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 64); }}
static inline hoz_u128 hoz_vector_shl_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 8); }}
static inline hoz_u128 hoz_vector_shl_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 16); }}
static inline hoz_u128 hoz_vector_shl_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 32); }}
static inline hoz_u128 hoz_vector_shl_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 64); }}
static inline hoz_u128 hoz_vector_ashr_i8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 8); }}
static inline hoz_u128 hoz_vector_ashr_i16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 16); }}
static inline hoz_u128 hoz_vector_ashr_i32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 32); }}
static inline hoz_u128 hoz_vector_ashr_i64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 64); }}
static inline hoz_u128 hoz_vector_cmpeq_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 8); }}
static inline hoz_u128 hoz_vector_cmpeq_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 16); }}
static inline hoz_u128 hoz_vector_cmpeq_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 32); }}
static inline hoz_u128 hoz_vector_cmpeq_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 64); }}
static inline hoz_u128 hoz_vector_cmpgt_i8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 8); }}
static inline hoz_u128 hoz_vector_cmpgt_i16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 16); }}
static inline hoz_u128 hoz_vector_cmpgt_i32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 32); }}
static inline hoz_u128 hoz_vector_cmpgt_i64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 64); }}

#endif /* HOZ_RUNTIME_H */
"#
    )
}

fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "fn".to_owned() } else { out }
}

fn sanitize_comment(raw: &str) -> String {
    raw.replace("*/", "* /").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn exports_compilable_c_project_from_raw_arm64_and_writes_manifest() {
        // ARM64: add x0, x0, x1; ret
        let code: &[u8] = &[0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let tmp_dir =
            std::env::temp_dir().join(format!("hoz_export_c_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let report = export_compilable_c_project(
            &analysis,
            None,
            &tmp_dir,
            &ExportCOptions {
                verify_compile: true,
                binary_name: Some("raw_add".into()),
            },
        )
        .unwrap();

        assert!(report.compile_checked);
        assert_eq!(report.compile_ok, Some(true), "{:?}", report.compile_stderr);
        assert!(!report.functions.is_empty());
        assert_eq!(report.idiomatic_clean_count, report.functions.len());
        assert!(tmp_dir.join("manifest.json").exists());
        assert!(tmp_dir.join("Makefile").exists());
        assert!(tmp_dir.join("hoz_runtime.h").exists());
        let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
        assert!(
            funcs_c.contains("uint64_t hoz_fn_1000(uint64_t a0, uint64_t a1)"),
            "{funcs_c}"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
