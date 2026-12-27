#![forbid(unsafe_code)]
//! Fast (<50ms), compact (<= 3 KiB) one-call binary triage (`zeus triage` / `zeus_triage`).

use crate::{CliOutput, Launch, session};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    time::Instant,
};
use zeus_analysis::analysis::Analysis;
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Endian, Section, SymbolKind};

pub const MAX_TRIAGE_BYTES: usize = 3072;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CapabilitySummary {
    pub category: String,
    pub count: usize,
    pub examples: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct TriageFunctionHit {
    pub va: String,
    pub name: String,
    pub size: u64,
    pub score: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct HighEntropySection {
    pub name: String,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct UefiGuidTriage {
    pub name: String,
    pub guid: String,
    pub va: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct UefiGlobalsTriage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_services: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_services: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub con_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub con_in: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct UefiTriageMetadata {
    pub subsystem: u16,
    pub subsystem_name: String,
    pub entry_signature: String,
    pub guids: Vec<UefiGuidTriage>,
    pub globals: UefiGlobalsTriage,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct TriageReport {
    pub binary: String,
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_slice: Option<String>,
    pub file_bytes: usize,
    pub entry: Option<String>,
    pub sections: usize,
    pub imports: usize,
    pub exports: usize,
    pub functions: usize,
    pub stripped: bool,
    pub compiler: String,
    pub protections: Vec<String>,
    pub capabilities: Vec<CapabilitySummary>,
    pub high_entropy_sections: Vec<HighEntropySection>,
    pub blind_spots: Vec<String>,
    pub read_first: Vec<TriageFunctionHit>,
    pub next: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uefi: Option<UefiTriageMetadata>,
    pub elapsed_ms: u64,
}

struct TriageCliArgs {
    json: bool,
    launch: Launch,
}

fn parse_triage_args(args: impl Iterator<Item = OsString>) -> Result<TriageCliArgs, String> {
    let mut json = false;
    let mut launch_args = Vec::new();
    let mut options = true;
    for arg in args {
        if options && arg == "--" {
            options = false;
            launch_args.push(arg);
        } else if options && arg == "--json" {
            json = true;
        } else {
            launch_args.push(arg);
        }
    }
    let launch = Launch::parse(launch_args.into_iter())?;
    if launch.input.is_none() {
        return Err(
            "Usage: zeus triage [--store DIR] [--cache] [--json] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT"
                .into(),
        );
    }
    Ok(TriageCliArgs { json, launch })
}

pub(crate) fn run_triage_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let cfg = parse_triage_args(args)?;
    let store_dir = cfg.launch.effective_store_dir();
    let input_path = cfg.launch.input.clone();
    let is_proj = input_path
        .as_deref()
        .is_some_and(zeus_analysis::document::is_project);
    if let Some(ref dir) = store_dir
        && !is_proj
        && let Some(path) = input_path.as_deref()
        && let Ok(Some(store)) = zeus_core::db::ZeusStore::open_warm_for_path(dir, path)
        && let Ok(Some((text, json_str))) = store.read_triage()
    {
        if cfg.json {
            let val: Value = serde_json::from_str(&json_str).map_err(|e| e.to_string())?;
            return Ok(CliOutput::Json(val));
        }
        return Ok(CliOutput::Text(text));
    }

    let input_label = cfg
        .launch
        .input
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary".into());
    let explicit_packs = cfg.launch.packs_dir.clone();
    let mut sess = session::Session::new(cfg.launch);
    let started = Instant::now();
    let doc = sess.open_document_lazy(&mut |_| {})?;
    let mut analysis_owned;
    let analysis_ref = if let Some(ref pdir) = explicit_packs
        && let Some(dir) = crate::packs::resolve_packs_dir(Some(pdir))
    {
        let discovered = crate::packs::discover_matching_packs(&dir, &doc.analysis.layout);
        if !discovered.zsigpack_paths.is_empty()
            && crate::packs::has_unnamed_functions(&doc.analysis)
        {
            analysis_owned = doc.analysis.clone();
            let mut types = zeus_types::TypeLibrary::default();
            let _ = crate::packs::load_til_packs(&discovered, &analysis_owned.layout, &mut types);
            let _ =
                crate::packs::apply_sig_packs(&discovered, &mut analysis_owned, &mut types, 0.75);
            &analysis_owned
        } else {
            &doc.analysis
        }
    } else {
        &doc.analysis
    };
    let mut report = triage_analysis(analysis_ref, &input_label);
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    let bounded_json = report.to_bounded_json();
    let compact_text = report.format_compact();
    if let Some(ref dir) = store_dir
        && !is_proj
        && !doc.analysis.hash.is_empty()
        && let Ok(store) =
            zeus_core::db::ZeusStore::open_or_create(dir, input_path.as_deref(), &doc.analysis.hash)
    {
        if matches!(store.read_header(), Ok(None)) {
            let _ = store.write_header(&session::build_store_header(&doc.analysis, false));
        }
        if let Ok(json_str) = serde_json::to_string(&bounded_json) {
            let _ = store.write_triage(&compact_text, &json_str);
        }
    }
    if cfg.json {
        Ok(CliOutput::Json(bounded_json))
    } else {
        Ok(CliOutput::Text(compact_text))
    }
}

fn canonical_import_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_ver = trimmed.split('@').next().unwrap_or(trimmed);
    no_ver.strip_prefix("__imp_").unwrap_or(no_ver).trim()
}

pub(crate) fn triage_analysis(analysis: &Analysis, input_label: &str) -> TriageReport {
    let started = Instant::now();
    let layout = &analysis.layout;
    let raw: &[u8] = analysis
        .bytes
        .get(layout.slice.clone())
        .unwrap_or(&analysis.bytes);

    let mut import_names: Vec<String> = Vec::new();
    let mut seen_imports = BTreeSet::new();
    let mut export_count = 0usize;
    let mut has_local_func_sym = false;
    let is_pe = layout.format == "PE";
    let is_wasm = layout.wasm.is_some();
    let pe_export_addrs: BTreeSet<u64> = if is_pe {
        layout
            .pe_exports
            .iter()
            .filter_map(|e| match e.target {
                zeus_core::arch::PeExportTarget::Address(a) => Some(a),
                _ => None,
            })
            .collect()
    } else {
        BTreeSet::new()
    };

    for sym in &layout.symbols {
        match sym.kind {
            SymbolKind::Import => {
                if layout.format == "ESP32 Firmware"
                    && sym
                        .address
                        .is_some_and(zeus_formats::esp_rom::is_esp_rom_address)
                {
                    continue;
                }
                let canon = canonical_import_name(&sym.name);
                if !canon.is_empty() && seen_imports.insert(canon.to_owned()) {
                    import_names.push(canon.to_owned());
                }
            }
            SymbolKind::Function => {
                if let Some(addr) = sym.address {
                    if is_pe {
                        if !sym.name.starts_with("tls_callback_")
                            && !pe_export_addrs.contains(&addr)
                        {
                            has_local_func_sym = true;
                        }
                    } else {
                        if !is_wasm {
                            export_count += 1;
                        }
                        has_local_func_sym = true;
                    }
                }
            }
            SymbolKind::Data => {}
        }
    }
    for name in layout.elf_got_imports.values() {
        let canon = canonical_import_name(name);
        if !canon.is_empty() && seen_imports.insert(canon.to_owned()) {
            import_names.push(canon.to_owned());
        }
    }
    for name in layout.macho_got_imports.values() {
        let canon = canonical_import_name(name);
        if !canon.is_empty() && seen_imports.insert(canon.to_owned()) {
            import_names.push(canon.to_owned());
        }
    }
    let stripped = if let Some(wasm) = layout.wasm.as_deref() {
        export_count = wasm.exports.len();
        !has_local_func_sym
    } else if is_pe {
        export_count = layout.pe_exports.len();
        !(pe_has_coff_symbols(raw)
            || layout.has_dwarf_section(".debug_info")
            || layout.has_dwarf_section(".debug_line")
            || layout
                .sections
                .iter()
                .any(|s| matches!(s.name.as_str(), ".debug_info" | ".debug_line"))
            || analysis.lazy_pdb_path().is_some()
            || has_local_func_sym)
    } else {
        export_count = export_count.max(layout.pe_exports.len());
        !has_local_func_sym || raw_elf_lacks_symtab(raw, layout.endian)
    };

    let compiler = detect_compiler(layout, raw);
    let protections = detect_protections(layout, raw, &import_names, stripped);
    let (capabilities, cap_lookup) = classify_capabilities(&import_names);
    let high_entropy_sections = scan_high_entropy_sections(&layout.sections, raw);
    let blind_spots = collect_blind_spots(analysis, stripped, &high_entropy_sections);
    let read_first = rank_high_signal_functions(analysis, &cap_lookup);

    let top_va = read_first
        .first()
        .map(|h| h.va.clone())
        .or_else(|| layout.entry.map(|e| format!("0x{e:X}")))
        .unwrap_or_else(|| "0x0".into());

    let next = vec![
        format!(
            "zeus-headless tool zeus_decompile_ssa --args '{{\"location\":\"{top_va}\"}}' -- {input_label}"
        ),
        format!("zeus-headless certify {input_label} {top_va}"),
        format!("zeus-headless sweep --workers auto -- {input_label}"),
    ];

    let (slices, selected_slice) = if layout.slices.len() > 1 {
        let labels: Vec<String> = layout.slices.iter().map(format_slice_label).collect();
        let selected = labels.get(layout.slice_index).cloned();
        (labels, selected)
    } else {
        (Vec::new(), None)
    };

    let uefi = if layout.is_uefi() {
        let uefi_ctx = zeus_decompiler::uefi::discover_uefi_context(analysis);
        let guids = uefi_ctx
            .known_guids
            .iter()
            .map(|(&va, &(name, bytes))| UefiGuidTriage {
                name: name.to_owned(),
                guid: zeus_types::uefi::format_guid_rfc(&bytes),
                va: format!("0x{va:X}"),
            })
            .collect();
        let mut globals = UefiGlobalsTriage::default();
        for (&va, (kind, _)) in &uefi_ctx.globals {
            let va_s = Some(format!("0x{va:X}"));
            match kind {
                zeus_types::uefi::UefiGlobalKind::ImageHandle => {
                    if globals.image_handle.is_none() {
                        globals.image_handle = va_s;
                    }
                }
                zeus_types::uefi::UefiGlobalKind::SystemTable => {
                    if globals.system_table.is_none() {
                        globals.system_table = va_s;
                    }
                }
                zeus_types::uefi::UefiGlobalKind::BootServices => {
                    if globals.boot_services.is_none() {
                        globals.boot_services = va_s;
                    }
                }
                zeus_types::uefi::UefiGlobalKind::RuntimeServices => {
                    if globals.runtime_services.is_none() {
                        globals.runtime_services = va_s;
                    }
                }
                zeus_types::uefi::UefiGlobalKind::ConOut => {
                    if globals.con_out.is_none() {
                        globals.con_out = va_s;
                    }
                }
                zeus_types::uefi::UefiGlobalKind::ConIn => {
                    if globals.con_in.is_none() {
                        globals.con_in = va_s;
                    }
                }
            }
        }
        Some(UefiTriageMetadata {
            subsystem: layout.pe_subsystem.unwrap_or(0),
            subsystem_name: layout.uefi_subsystem_name().unwrap_or("EFI").to_owned(),
            entry_signature:
                "EFI_STATUS _ModuleEntryPoint(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)"
                    .to_owned(),
            guids,
            globals,
        })
    } else {
        None
    };

    TriageReport {
        binary: input_label.to_owned(),
        format: if layout.is_uefi() {
            "PE/UEFI".into()
        } else {
            layout.format.to_owned()
        },
        arch: format!("{:?}", layout.architecture),
        bits: layout.bits,
        endian: match layout.endian {
            Endian::Little => "le".into(),
            Endian::Big => "be".into(),
        },
        slices,
        selected_slice,
        file_bytes: analysis.bytes.len(),
        entry: layout.entry.map(|a| format!("0x{a:X}")),
        sections: layout.sections.len(),
        imports: import_names.len(),
        exports: export_count,
        functions: analysis.functions.len(),
        stripped,
        compiler,
        protections,
        capabilities,
        high_entropy_sections,
        blind_spots,
        read_first,
        next,
        uefi,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

impl TriageReport {
    pub(crate) fn format_compact(&self) -> String {
        let mut out = String::with_capacity(2048);
        let entry_s = self.entry.as_deref().unwrap_or("none");
        let _ = writeln!(
            out,
            "# triage: {} ({} {} {}-bit {}, {} bytes, entry {}, {}ms)",
            self.binary,
            self.format,
            self.arch,
            self.bits,
            self.endian,
            self.file_bytes,
            entry_s,
            self.elapsed_ms
        );
        if !self.slices.is_empty() {
            let sel = self.selected_slice.as_deref().unwrap_or("none");
            let _ = writeln!(
                out,
                "# slices: {} (selected: {sel})",
                self.slices.join(", ")
            );
        }
        let _ = writeln!(
            out,
            "# layout: {} sections, {} imports, {} exports, {} functions, {}",
            self.sections,
            self.imports,
            self.exports,
            self.functions,
            if self.stripped { "stripped" } else { "symbols" }
        );
        let _ = writeln!(out, "# compiler: {}", self.compiler);
        if let Some(uefi) = &self.uefi {
            let mut g_parts = Vec::new();
            if let Some(v) = &uefi.globals.image_handle {
                g_parts.push(format!("gImageHandle={v}"));
            }
            if let Some(v) = &uefi.globals.system_table {
                g_parts.push(format!("gST={v}"));
            }
            if let Some(v) = &uefi.globals.boot_services {
                g_parts.push(format!("gBS={v}"));
            }
            if let Some(v) = &uefi.globals.runtime_services {
                g_parts.push(format!("gRT={v}"));
            }
            let g_summary = if g_parts.is_empty() {
                "none".to_owned()
            } else {
                g_parts.join(", ")
            };
            let _ = writeln!(
                out,
                "# uefi: subsystem {} ({}), {} known GUIDs, globals: {g_summary}",
                uefi.subsystem,
                uefi.subsystem_name,
                uefi.guids.len()
            );
        }
        let _ = writeln!(
            out,
            "# protections: {}",
            if self.protections.is_empty() {
                "none".into()
            } else {
                self.protections.join(", ")
            }
        );
        if self.capabilities.is_empty() {
            let _ = writeln!(out, "# capabilities: none detected from imports");
        } else {
            let _ = writeln!(
                out,
                "# capabilities ({} categories):",
                self.capabilities.len()
            );
            for cap in self.capabilities.iter().take(6) {
                let extra = cap.count.saturating_sub(cap.examples.len());
                if extra > 0 {
                    let _ = writeln!(
                        out,
                        "  {:14} {} (+{})",
                        cap.category,
                        cap.examples.join(", "),
                        extra
                    );
                } else {
                    let _ = writeln!(out, "  {:14} {}", cap.category, cap.examples.join(", "));
                }
            }
        }
        for bs in self.blind_spots.iter().take(4) {
            let _ = writeln!(out, "# blind_spot: {bs}");
        }
        if !self.read_first.is_empty() {
            let _ = writeln!(out, "# read_first:");
            for hit in self.read_first.iter().take(8) {
                let _ = writeln!(
                    out,
                    "  {:12} {:24} {:5}B  {}",
                    hit.va,
                    truncate_str(&hit.name, 24),
                    hit.size,
                    hit.reason
                );
            }
        }
        if !self.next.is_empty() {
            let _ = writeln!(out, "# next:");
            for cmd in self.next.iter().take(2) {
                let _ = writeln!(out, "  {cmd}");
            }
        }
        if out.len() > MAX_TRIAGE_BYTES {
            trim_lines_to_budget(&out, MAX_TRIAGE_BYTES)
        } else {
            out
        }
    }

    pub(crate) fn to_bounded_json(&self) -> Value {
        let mut trimmed = self.clone();
        trimmed.read_first.truncate(8);
        trimmed.capabilities.truncate(6);
        trimmed.blind_spots.truncate(4);
        trimmed.high_entropy_sections.truncate(3);
        trimmed.next.truncate(2);
        for cap in &mut trimmed.capabilities {
            cap.examples.truncate(4);
        }

        let mut v = json!(trimmed);
        let mut s = serde_json::to_string(&v).unwrap_or_default();
        while s.len() > MAX_TRIAGE_BYTES && trimmed.read_first.len() > 3 {
            trimmed.read_first.pop();
            v = json!(trimmed);
            s = serde_json::to_string(&v).unwrap_or_default();
        }
        while s.len() > MAX_TRIAGE_BYTES && !trimmed.blind_spots.is_empty() {
            trimmed.blind_spots.pop();
            v = json!(trimmed);
            s = serde_json::to_string(&v).unwrap_or_default();
        }
        while s.len() > MAX_TRIAGE_BYTES && trimmed.capabilities.len() > 2 {
            trimmed.capabilities.pop();
            v = json!(trimmed);
            s = serde_json::to_string(&v).unwrap_or_default();
        }
        if s.len() > MAX_TRIAGE_BYTES {
            trimmed.next.clear();
            trimmed.high_entropy_sections.clear();
            for cap in &mut trimmed.capabilities {
                cap.examples.truncate(2);
            }
            v = json!(trimmed);
        }
        v
    }
}

fn trim_lines_to_budget(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(max_bytes);
    for line in text.lines() {
        let needed = line.len() + 1;
        if out.len() + needed > max_bytes {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let keep = max_chars.saturating_sub(2);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}..")
}

fn raw_elf_lacks_symtab(raw: &[u8], _endian: Endian) -> bool {
    if raw.len() < 52 || &raw[..4] != b"\x7fELF" {
        return false;
    }
    let is_64 = raw[4] == 2;
    let is_32 = raw[4] == 1;
    if !is_64 && !is_32 {
        return false;
    }
    let end = if raw[5] == 2 {
        Endian::Big
    } else {
        Endian::Little
    };
    let (shoff, shentsize, mut shnum) = if is_64 {
        if raw.len() < 64 {
            return false;
        }
        let Some(off) = read_u64_end(raw, 40, end).and_then(|v| usize::try_from(v).ok()) else {
            return true;
        };
        let ent = usize::from(read_u16_end(raw, 58, end).unwrap_or(0));
        let num = usize::from(read_u16_end(raw, 60, end).unwrap_or(0));
        if off == 0 || ent < 64 {
            return true;
        }
        (off, ent, num)
    } else {
        let Some(off) = read_u32_end(raw, 32, end).map(|v| v as usize) else {
            return true;
        };
        let ent = usize::from(read_u16_end(raw, 46, end).unwrap_or(0));
        let num = usize::from(read_u16_end(raw, 48, end).unwrap_or(0));
        if off == 0 || ent < 40 {
            return true;
        }
        (off, ent, num)
    };
    if shnum == 0 {
        shnum = if is_64 {
            read_u64_end(raw, shoff.saturating_add(32), end)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0)
        } else {
            read_u32_end(raw, shoff.saturating_add(20), end).unwrap_or(0) as usize
        };
    }
    for i in 0..shnum.min(65_536) {
        let Some(off) = i.checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else {
            break;
        };
        if off.saturating_add(8) > raw.len() {
            break;
        }
        if read_u32_end(raw, off + 4, end) == Some(2) {
            return false;
        }
    }
    true
}

fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn find_marker_in_slice(slice: &[u8], is_macho_or_swift: bool) -> Option<String> {
    let mut markers: Vec<&'static str> = Vec::new();
    if contains_ascii(slice, b"GCC:") {
        markers.push("GCC");
    }
    if contains_ascii(slice, b"clang version") || contains_ascii(slice, b"LLVM") {
        markers.push("Clang/LLVM");
    }
    if contains_ascii(slice, b"core::panicking")
        || contains_ascii(slice, b"rust_begin_unwind")
        || contains_ascii(slice, b"rustc/")
        || contains_ascii(slice, b"/rustc/")
    {
        markers.push("Rust");
    }
    if contains_ascii(slice, b"Go buildid")
        || contains_ascii(slice, b"Go buildinf:")
        || contains_ascii(slice, b"runtime.gopanic")
    {
        markers.push("Go");
    }
    if contains_ascii(slice, b"swift_retain")
        || contains_ascii(slice, b"swift_release")
        || (is_macho_or_swift && contains_ascii(slice, b"$s"))
    {
        markers.push("Swift");
    }
    (!markers.is_empty()).then(|| markers.join("+"))
}

fn raw_elf_section_bytes<'a>(raw: &'a [u8], target_name: &str) -> Option<&'a [u8]> {
    if raw.len() < 52 || &raw[..4] != b"\x7fELF" {
        return None;
    }
    let is_64 = raw[4] == 2;
    let is_32 = raw[4] == 1;
    if !is_64 && !is_32 {
        return None;
    }
    let end = if raw[5] == 2 {
        Endian::Big
    } else {
        Endian::Little
    };
    let (shoff, shentsize, mut shnum, mut shstrndx) = if is_64 {
        if raw.len() < 64 {
            return None;
        }
        let off = read_u64_end(raw, 40, end).and_then(|v| usize::try_from(v).ok())?;
        let ent = usize::from(read_u16_end(raw, 58, end)?);
        let num = usize::from(read_u16_end(raw, 60, end)?);
        let strndx = usize::from(read_u16_end(raw, 62, end)?);
        if off == 0 || ent < 64 {
            return None;
        }
        (off, ent, num, strndx)
    } else {
        let off = read_u32_end(raw, 32, end)? as usize;
        let ent = usize::from(read_u16_end(raw, 46, end)?);
        let num = usize::from(read_u16_end(raw, 48, end)?);
        let strndx = usize::from(read_u16_end(raw, 50, end)?);
        if off == 0 || ent < 40 {
            return None;
        }
        (off, ent, num, strndx)
    };
    if shnum == 0 {
        shnum = if is_64 {
            read_u64_end(raw, shoff.saturating_add(32), end)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0)
        } else {
            read_u32_end(raw, shoff.saturating_add(20), end).unwrap_or(0) as usize
        };
    }
    if shstrndx == 0xFFFF {
        shstrndx = if is_64 {
            read_u32_end(raw, shoff.saturating_add(44), end).unwrap_or(0) as usize
        } else {
            read_u32_end(raw, shoff.saturating_add(24), end).unwrap_or(0) as usize
        };
    }
    let sh_slice = |idx: usize| -> Option<&'a [u8]> {
        let off = idx
            .checked_mul(shentsize)
            .and_then(|d| shoff.checked_add(d))?;
        let sh_type = read_u32_end(raw, off.checked_add(4)?, end)?;
        if sh_type == 8 {
            return None;
        }
        let (sec_off, sec_sz) = if is_64 {
            (
                read_u64_end(raw, off + 24, end).and_then(|v| usize::try_from(v).ok())?,
                read_u64_end(raw, off + 32, end).and_then(|v| usize::try_from(v).ok())?,
            )
        } else {
            (
                read_u32_end(raw, off + 16, end)? as usize,
                read_u32_end(raw, off + 20, end)? as usize,
            )
        };
        raw.get(sec_off..sec_off.checked_add(sec_sz)?)
    };
    let shstrtab = sh_slice(shstrndx)?;
    for idx in 0..shnum.min(4096) {
        let off = idx
            .checked_mul(shentsize)
            .and_then(|d| shoff.checked_add(d))?;
        let name_off = read_u32_end(raw, off, end)? as usize;
        let rest = shstrtab.get(name_off..)?;
        let nul = rest.iter().take(256).position(|&b| b == 0)?;
        if rest.get(..nul) == Some(target_name.as_bytes()) {
            return sh_slice(idx);
        }
    }
    None
}

fn extract_cstr_prefix_ascii(slice: &[u8], needle: &[u8], max_len: usize) -> Option<String> {
    let pos = slice.windows(needle.len()).position(|w| w == needle)?;
    let tail = &slice[pos..];
    let end = tail
        .iter()
        .take(max_len)
        .position(|&b| b == 0 || b == b'\n' || b == b'\r')
        .unwrap_or(tail.len().min(max_len));
    std::str::from_utf8(&tail[..end])
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn extract_go_version_from_slice(slice: &[u8]) -> Option<String> {
    let pos = slice.windows(14).position(|w| w == b"\xff Go buildinf:")?;
    let hdr = &slice[pos..];
    if hdr.len() > 34 && (hdr[15] & 2) != 0 {
        let len = usize::from(hdr[32] & 0x7F);
        if len > 2
            && 33 + len <= hdr.len()
            && let Ok(ver) = std::str::from_utf8(&hdr[33..33 + len])
            && ver.starts_with("go1.")
        {
            return Some(ver.to_owned());
        }
    }
    None
}

fn detect_compiler(layout: &zeus_core::arch::Layout, raw: &[u8]) -> String {
    let has_swift_sec =
        layout.format == "Mach-O" || layout.sections.iter().any(|s| s.name.contains("swift5"));

    // 1. Go (ELF / PE / Mach-O)
    let is_go = zeus_formats::metadata::has_go_hint(raw, layout)
        || (layout.format == "ELF"
            && (raw_elf_section_bytes(raw, ".gopclntab").is_some()
                || raw_elf_section_bytes(raw, ".note.go.buildid").is_some()
                || raw_elf_section_bytes(raw, ".go.buildinfo").is_some()));
    if is_go {
        let ver = zeus_formats::metadata::detect_go_version(raw, layout).or_else(|| {
            raw_elf_section_bytes(raw, ".go.buildinfo").and_then(extract_go_version_from_slice)
        });
        return match ver {
            Some(v) => format!("Go ({v})"),
            None => "Go".into(),
        };
    }

    // 2. `.comment` section (mapped or non-allocated ELF section)
    if let Some(slice) = layout
        .sections
        .iter()
        .find(|s| s.name == ".comment")
        .map(|s| s.bytes(raw))
        .or_else(|| {
            (layout.format == "ELF")
                .then(|| raw_elf_section_bytes(raw, ".comment"))
                .flatten()
        })
    {
        let cap = &slice[..slice.len().min(8192)];
        let clean: String = cap
            .split(|&b| b == 0)
            .filter(|part| !part.is_empty())
            .filter_map(|part| std::str::from_utf8(part).ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join("; ");
        if !clean.is_empty() {
            return truncate_str(&clean, 80);
        }
    }

    // 3. Rust (precise symbols & runtime markers; avoids false positives like `git` mentioning `"rustc"`)
    let has_rust_sym = layout.symbols.iter().any(|s| {
        s.name.starts_with("_RNv")
            || s.name.contains("rust_begin_unwind")
            || s.name.contains("rust_panic")
            || s.name.contains("__rust_alloc")
            || s.name.contains("core9panicking")
    });
    let mut rust_ro_ver: Option<String> = None;
    let mut has_rust_ro = false;
    for sec_name in [".rodata", ".rdata", "__rodata"] {
        if let Some(sec) = layout.sections.iter().find(|s| s.name == sec_name) {
            let slice = sec.bytes(raw);
            let head = &slice[..slice.len().min(262_144)];
            if contains_ascii(head, b"core::panicking")
                || contains_ascii(head, b"rust_begin_unwind")
                || contains_ascii(head, b"rustc/")
                || contains_ascii(head, b"/rustc/")
                || contains_ascii(head, b"library/core/src/")
            {
                has_rust_ro = true;
                rust_ro_ver = extract_cstr_prefix_ascii(head, b"rustc ", 32)
                    .map(|s| s.split_whitespace().take(2).collect::<Vec<_>>().join(" "));
                break;
            }
        }
    }
    if has_rust_sym || has_rust_ro {
        return match rust_ro_ver {
            Some(v) => format!("Rust ({v})"),
            None => "Rust".into(),
        };
    }

    // 4. MSVC Rich Header
    if !layout.pe_rich_entries.is_empty() {
        let max_build = layout
            .pe_rich_entries
            .iter()
            .filter(|e| e.prod_id > 1)
            .map(|e| e.build_id)
            .max()
            .or_else(|| layout.pe_rich_entries.iter().map(|e| e.build_id).max())
            .unwrap_or(0);
        return match max_build {
            36000.. => format!("MSVC (VS 2026, build {max_build})"),
            30000..36000 => format!("MSVC (VS 2022, build {max_build})"),
            27000..30000 => format!("MSVC (VS 2019, build {max_build})"),
            25000..27000 => format!("MSVC (VS 2017, build {max_build})"),
            23000..25000 => format!("MSVC (VS 2015, build {max_build})"),
            1..23000 => format!("MSVC (build {max_build})"),
            0 => "MSVC".into(),
        };
    }

    // 5. PE without Rich header (MinGW-GCC / Clang / stripped MSVC)
    if layout.format == "PE" {
        let debug_str: Option<&[u8]> = layout
            .dwarf_decompressed
            .get(".debug_str")
            .map(|b| b.as_ref())
            .or_else(|| {
                layout
                    .dwarf_sections
                    .get(".debug_str")
                    .and_then(|r| raw.get(r.clone()))
            })
            .or_else(|| {
                layout
                    .sections
                    .iter()
                    .find(|s| s.name == ".debug_str")
                    .map(|s| s.bytes(raw))
            });
        if let Some(debug_str) = debug_str {
            let head = &debug_str[..debug_str.len().min(524_288)];
            if let Some(prod) = extract_cstr_prefix_ascii(head, b"GNU C", 96) {
                let short: String = prod
                    .split_whitespace()
                    .take_while(|t| !t.starts_with('-'))
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" ");
                return if short.is_empty() {
                    "MinGW-GCC".into()
                } else {
                    format!("MinGW-GCC ({short})")
                };
            }
            if let Some(prod) = extract_cstr_prefix_ascii(head, b"clang version", 96) {
                let short: String = prod
                    .split_whitespace()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" ");
                return format!("Clang/LLVM ({short})");
            }
        }
        let has_mingw = layout.sections.iter().any(|s| {
            matches!(s.name.as_str(), ".eh_frame" | ".CRT") || s.name.starts_with(".debug_")
        }) || layout.symbols.iter().any(|s| {
            s.name.contains("__mingw_")
                || s.name.contains("__gcc_register_frame")
                || s.name.contains("___chkstk_ms")
        }) || layout
            .libraries
            .iter()
            .any(|l| l.contains("libgcc_s") || l.contains("libstdc++"));
        if has_mingw {
            return "MinGW-GCC".into();
        }
        if let Some(sec) = layout.sections.iter().find(|s| s.name == ".rdata") {
            let slice = sec.bytes(raw);
            if let Some(m) = find_marker_in_slice(&slice[..slice.len().min(32768)], has_swift_sec) {
                return m;
            }
        }
        if let Some(subsys_name) = layout.uefi_subsystem_name() {
            return format!("MSVC/EDK2 ({subsys_name}, stripped)");
        }
        return "MSVC/PE (stripped)".into();
    }

    // 6. Explicit compiler strings in `.rodata` / `.rdata` / `.cstring`
    for sec_name in [".rodata", ".rdata", ".cstring"] {
        if let Some(sec) = layout.sections.iter().find(|s| s.name == sec_name) {
            let slice = sec.bytes(raw);
            if let Some(m) = find_marker_in_slice(&slice[..slice.len().min(32768)], has_swift_sec) {
                return m;
            }
        }
    }

    // 7. Stripped ELF toolchain fingerprinting
    if layout.format == "ELF" {
        let has_libcxx = layout.libraries.iter().any(|l| l.contains("libc++"));
        if has_libcxx {
            return "Clang/LLVM (C++ / libc++, stripped)".into();
        }
        let has_libstdcxx = layout.libraries.iter().any(|l| l.contains("libstdc++"))
            || layout.symbols.iter().any(|s| {
                s.name.contains("GLIBCXX_")
                    || s.name.contains("CXXABI_")
                    || s.name.starts_with("_ZTV")
                    || s.name.starts_with("_ZTI")
            });
        let pkg_note = raw_elf_section_bytes(raw, ".note.package").and_then(|b| {
            std::str::from_utf8(b).ok().or_else(|| {
                // FDO package note has a 16-byte ELF note header before JSON
                b.get(16..).and_then(|j| std::str::from_utf8(j).ok())
            })
        });
        if has_libstdcxx {
            if let Some(note) = pkg_note
                && let Some(pos) = note.find("\"name\":\"gcc-")
            {
                let ver_tail = &note[pos + 12..];
                let ver_end = ver_tail.find('"').unwrap_or_else(|| ver_tail.len().min(8));
                let ver = &ver_tail[..ver_end];
                if !ver.is_empty() {
                    return format!("GCC {ver} (C++ / libstdc++, stripped)");
                }
            }
            return "GCC (C++ / libstdc++, stripped)".into();
        }
        if layout.libraries.iter().any(|l| l.contains("musl")) {
            if raw_elf_section_bytes(raw, ".ARM.attributes").is_some() {
                return "GCC (ARM EABI / musl, stripped)".into();
            }
            return "GCC/Clang (ELF / musl, stripped)".into();
        }
        if raw_elf_section_bytes(raw, ".ARM.attributes").is_some()
            || raw_elf_section_bytes(raw, ".riscv.attributes").is_some()
            || raw_elf_section_bytes(raw, ".gnu.version").is_some()
            || raw_elf_section_bytes(raw, ".note.gnu.build-id").is_some()
            || layout.sections.iter().any(|s| s.name == ".eh_frame")
            || layout.libraries.iter().any(|l| l.contains("libc.so"))
        {
            return "GCC/Clang (GNU/ELF, stripped)".into();
        }
    }

    // 8. Mach-O LC_BUILD_VERSION / LC_VERSION_MIN_* toolchain fingerprinting
    if layout.format == "Mach-O"
        && let Some(mc) = detect_macho_build_compiler(layout, raw)
    {
        return mc;
    }

    if let Some(ep) = &layout.subtype {
        return ep.clone();
    }
    if layout.format == "Firmware image" && raw.starts_with(b"sysupgrade-") {
        return "OpenWrt sysupgrade (firmware)".into();
    }
    "unknown".into()
}

fn format_slice_label(slice: &zeus_core::arch::Slice) -> String {
    if let Some(sub) = slice.subtype.as_deref()
        && sub.contains("arm64e")
    {
        return "arm64e".into();
    }
    match slice.architecture {
        zeus_core::arch::Architecture::X86_64 => "x86_64".into(),
        zeus_core::arch::Architecture::X86 => "x86".into(),
        zeus_core::arch::Architecture::Arm64 => "arm64".into(),
        zeus_core::arch::Architecture::Arm => "arm".into(),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

fn detect_macho_build_compiler(layout: &zeus_core::arch::Layout, raw: &[u8]) -> Option<String> {
    if raw.len() < 28 {
        return None;
    }
    let magic_bytes: [u8; 4] = raw[..4].try_into().ok()?;
    let (end, hdr_size) = match (
        u32::from_le_bytes(magic_bytes),
        u32::from_be_bytes(magic_bytes),
    ) {
        (0xFEED_FACF, _) => (Endian::Little, 32usize),
        (_, 0xFEED_FACF) => (Endian::Big, 32usize),
        (0xFEED_FACE, _) => (Endian::Little, 28usize),
        (_, 0xFEED_FACE) => (Endian::Big, 28usize),
        _ => return None,
    };
    let ncmds = read_u32_end(raw, 16, end)? as usize;
    let sizeofcmds = read_u32_end(raw, 20, end)? as usize;
    let cmd_end = hdr_size.checked_add(sizeofcmds)?.min(raw.len());
    let mut pos = hdr_size;
    let mut build_info: Option<String> = None;
    let has_swift = layout.libraries.iter().any(|l| l.contains("libswift"));

    for _ in 0..ncmds.min(1024) {
        if pos.saturating_add(8) > cmd_end {
            break;
        }
        let cmd = read_u32_end(raw, pos, end)?;
        let cmdsize = read_u32_end(raw, pos + 4, end)? as usize;
        if cmdsize < 8 || pos.saturating_add(cmdsize) > cmd_end {
            break;
        }
        if cmd == 0x32 && cmdsize >= 24 {
            // LC_BUILD_VERSION
            let platform = read_u32_end(raw, pos + 8, end).unwrap_or(0);
            let sdk = read_u32_end(raw, pos + 16, end).unwrap_or(0);
            let ntools = read_u32_end(raw, pos + 20, end).unwrap_or(0) as usize;
            let plat_name = match platform {
                1 => "macOS",
                2 => "iOS",
                3 => "tvOS",
                4 => "watchOS",
                6 => "Mac Catalyst",
                7 => "iOS Simulator",
                11 => "visionOS",
                _ => "Darwin",
            };
            let mut tool_desc: Option<String> = None;
            let mut is_swift = has_swift;
            for t in 0..ntools.min(16) {
                let toff = pos + 24 + t * 8;
                if toff.saturating_add(8) > pos + cmdsize {
                    break;
                }
                let tool = read_u32_end(raw, toff, end).unwrap_or(0);
                let ver = read_u32_end(raw, toff + 4, end).unwrap_or(0);
                let vstr = format!("{}.{}.{}", ver >> 16, (ver >> 8) & 0xFF, ver & 0xFF);
                match tool {
                    1 => tool_desc = Some(format!("clang {vstr}")),
                    2 => {
                        is_swift = true;
                        tool_desc = Some(format!("swiftc {vstr}"));
                    }
                    3 if tool_desc.is_none() => tool_desc = Some(format!("ld {vstr}")),
                    4 if tool_desc.is_none() => tool_desc = Some(format!("lld {vstr}")),
                    _ => {}
                }
            }
            let prefix = if is_swift {
                "Swift/Clang"
            } else {
                "Clang/LLVM"
            };
            let sdk_major = sdk >> 16;
            let sdk_minor = (sdk >> 8) & 0xFF;
            let sdk_s = if sdk != 0 {
                format!("{plat_name} SDK {sdk_major}.{sdk_minor}")
            } else {
                plat_name.to_owned()
            };
            build_info = Some(match tool_desc {
                Some(td) => format!("{prefix} (Apple {td}, {sdk_s})"),
                None => format!("{prefix} ({sdk_s})"),
            });
            break;
        } else if matches!(cmd, 0x24 | 0x25 | 0x2F | 0x30) && cmdsize >= 16 {
            let plat_name = match cmd {
                0x24 => "macOS",
                0x25 => "iOS",
                0x2F => "tvOS",
                _ => "watchOS",
            };
            let sdk = read_u32_end(raw, pos + 12, end).unwrap_or(0);
            let prefix = if has_swift {
                "Swift/Clang"
            } else {
                "Clang/LLVM"
            };
            build_info = Some(if sdk != 0 {
                format!(
                    "{prefix} ({plat_name} SDK {}.{})",
                    sdk >> 16,
                    (sdk >> 8) & 0xFF
                )
            } else {
                format!("{prefix} ({plat_name})")
            });
        }
        pos += cmdsize;
    }

    build_info.or_else(|| {
        layout
            .libraries
            .iter()
            .any(|l| l.contains("libSystem.B.dylib"))
            .then(|| {
                if has_swift {
                    "Swift/Clang (Mach-O)".into()
                } else {
                    "Clang/LLVM (Mach-O)".into()
                }
            })
    })
}

fn read_u16_end(bytes: &[u8], off: usize, end: Endian) -> Option<u16> {
    let b: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(match end {
        Endian::Little => u16::from_le_bytes(b),
        Endian::Big => u16::from_be_bytes(b),
    })
}

fn read_u32_end(bytes: &[u8], off: usize, end: Endian) -> Option<u32> {
    let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match end {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    })
}

fn read_u64_end(bytes: &[u8], off: usize, end: Endian) -> Option<u64> {
    let b: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(match end {
        Endian::Little => u64::from_le_bytes(b),
        Endian::Big => u64::from_be_bytes(b),
    })
}

fn pe_has_coff_symbols(raw: &[u8]) -> bool {
    if raw.len() < 0x40 || &raw[..2] != b"MZ" {
        return false;
    }
    let Some(pe_off) = read_u32_end(raw, 0x3C, Endian::Little).map(|v| v as usize) else {
        return false;
    };
    if raw.get(pe_off..pe_off.saturating_add(4)) != Some(b"PE\0\0") {
        return false;
    }
    let ptr_sym = read_u32_end(raw, pe_off + 12, Endian::Little);
    let num_sym = read_u32_end(raw, pe_off + 16, Endian::Little);
    ptr_sym.is_some_and(|p| p != 0) && num_sym.is_some_and(|n| n > 0)
}

fn parse_pe_dll_characteristics(raw: &[u8]) -> Option<u16> {
    if raw.len() < 0x40 || &raw[..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32_end(raw, 0x3C, Endian::Little)? as usize;
    if raw.get(pe_off..pe_off.saturating_add(4))? != b"PE\0\0" {
        return None;
    }
    let opt_size = usize::from(read_u16_end(raw, pe_off + 20, Endian::Little)?);
    if opt_size < 72 {
        return None;
    }
    let opt_off = pe_off + 24;
    let magic = read_u16_end(raw, opt_off, Endian::Little)?;
    if !matches!(magic, 0x10B | 0x20B) {
        return None;
    }
    read_u16_end(raw, opt_off + 70, Endian::Little)
}

fn parse_macho_flags(raw: &[u8]) -> Option<u32> {
    if raw.len() < 28 {
        return None;
    }
    let b: [u8; 4] = raw[..4].try_into().ok()?;
    let le = u32::from_le_bytes(b);
    let be = u32::from_be_bytes(b);
    let end = if matches!(le, 0xFEED_FACE | 0xFEED_FACF) {
        Endian::Little
    } else if matches!(be, 0xFEED_FACE | 0xFEED_FACF) {
        Endian::Big
    } else {
        return None;
    };
    read_u32_end(raw, 24, end)
}

fn detect_protections(
    layout: &zeus_core::arch::Layout,
    raw: &[u8],
    imports: &[String],
    stripped: bool,
) -> Vec<String> {
    let mut out = Vec::new();

    if layout.format == "ELF" && raw.len() >= 52 && &raw[..4] == b"\x7fELF" {
        let is_64 = raw[4] == 2;
        let is_32 = raw[4] == 1;
        let end = if raw[5] == 2 {
            Endian::Big
        } else {
            Endian::Little
        };
        let mut pie = read_u16_end(raw, 16, end).unwrap_or(0) == 3;
        let mut nx = false;
        let mut relro = false;
        let mut bind_now = false;
        let mut dyn_slice: Option<&[u8]> = None;

        if is_64 && raw.len() >= 64 {
            let phoff = read_u64_end(raw, 32, end)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let phentsize = usize::from(read_u16_end(raw, 54, end).unwrap_or(56));
            let phnum = usize::from(read_u16_end(raw, 56, end).unwrap_or(0));
            if phoff > 0 && phentsize >= 56 {
                for i in 0..phnum.min(256) {
                    let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d))
                    else {
                        break;
                    };
                    if off.saturating_add(phentsize) > raw.len() {
                        break;
                    }
                    let p_type = read_u32_end(raw, off, end).unwrap_or(0);
                    let p_flags = read_u32_end(raw, off + 4, end).unwrap_or(0);
                    match p_type {
                        0x6474_E551 => nx = (p_flags & 1) == 0,
                        0x6474_E552 => relro = true,
                        2 => {
                            if let (Some(poff), Some(psz)) = (
                                read_u64_end(raw, off + 8, end)
                                    .and_then(|v| usize::try_from(v).ok()),
                                read_u64_end(raw, off + 32, end)
                                    .and_then(|v| usize::try_from(v).ok()),
                            ) {
                                dyn_slice = raw.get(poff..poff.saturating_add(psz).min(raw.len()));
                            }
                        }
                        _ => {}
                    }
                }
            }
            let dbytes = layout
                .sections
                .iter()
                .find(|s| s.name == ".dynamic")
                .map(|s| s.bytes(raw))
                .or(dyn_slice)
                .unwrap_or(&[]);
            for pos in (0..dbytes.len().min(16_384)).step_by(16) {
                let Some(tag) = read_u64_end(dbytes, pos, end) else {
                    break;
                };
                let Some(val) = read_u64_end(dbytes, pos + 8, end) else {
                    break;
                };
                if tag == 0 {
                    break;
                }
                if tag == 24
                    || (tag == 30 && (val & 0x8) != 0)
                    || (tag == 0x6fff_fffb && (val & 0x1) != 0)
                {
                    bind_now = true;
                }
                if tag == 0x6fff_fffb && (val & 0x0800_0000) != 0 {
                    pie = true;
                }
            }
        } else if is_32 {
            let phoff = read_u32_end(raw, 28, end).unwrap_or(0) as usize;
            let phentsize = usize::from(read_u16_end(raw, 42, end).unwrap_or(32));
            let phnum = usize::from(read_u16_end(raw, 44, end).unwrap_or(0));
            if phoff > 0 && phentsize >= 32 {
                for i in 0..phnum.min(256) {
                    let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d))
                    else {
                        break;
                    };
                    if off.saturating_add(phentsize) > raw.len() {
                        break;
                    }
                    let p_type = read_u32_end(raw, off, end).unwrap_or(0);
                    let p_flags = read_u32_end(raw, off + 24, end).unwrap_or(0);
                    match p_type {
                        0x6474_E551 => nx = (p_flags & 1) == 0,
                        0x6474_E552 => relro = true,
                        2 => {
                            let poff = read_u32_end(raw, off + 4, end).unwrap_or(0) as usize;
                            let psz = read_u32_end(raw, off + 16, end).unwrap_or(0) as usize;
                            dyn_slice = raw.get(poff..poff.saturating_add(psz).min(raw.len()));
                        }
                        _ => {}
                    }
                }
            }
            let dbytes = layout
                .sections
                .iter()
                .find(|s| s.name == ".dynamic")
                .map(|s| s.bytes(raw))
                .or(dyn_slice)
                .unwrap_or(&[]);
            for pos in (0..dbytes.len().min(16_384)).step_by(8) {
                let Some(tag) = read_u32_end(dbytes, pos, end) else {
                    break;
                };
                let Some(val) = read_u32_end(dbytes, pos + 4, end) else {
                    break;
                };
                if tag == 0 {
                    break;
                }
                if tag == 24
                    || (tag == 30 && (val & 0x8) != 0)
                    || (tag == 0x6fff_fffb && (val & 0x1) != 0)
                {
                    bind_now = true;
                }
                if tag == 0x6fff_fffb && (val & 0x0800_0000) != 0 {
                    pie = true;
                }
            }
        }

        out.push(if pie { "PIE".into() } else { "no-PIE".into() });
        out.push(if nx { "NX".into() } else { "exec-stack".into() });
        out.push(match (relro, bind_now) {
            (true, true) => "Full-RELRO".into(),
            (true, false) => "Partial-RELRO".into(),
            _ => "no-RELRO".into(),
        });
    } else if layout.format == "PE" {
        if let Some(chars) = layout
            .pe_dll_characteristics
            .or_else(|| parse_pe_dll_characteristics(raw))
        {
            out.push(if chars & 0x0040 != 0 {
                "ASLR".into()
            } else {
                "no-ASLR".into()
            });
            out.push(if chars & 0x0100 != 0 {
                "NX".into()
            } else {
                "no-NX".into()
            });
            if chars & 0x0020 != 0 {
                out.push("HighEntropyVA".into());
            }
            out.push(
                if chars & 0x4000 != 0 || layout.pe_guard_flags.is_some_and(|f| f & 0x100 != 0) {
                    "CFG".into()
                } else {
                    "no-CFG".into()
                },
            );
            if chars & 0x0400 != 0 {
                out.push("NO_SEH".into());
            }
        }
    } else if layout.format == "Mach-O" {
        if let Some(flags) = parse_macho_flags(raw) {
            out.push(if flags & 0x0020_0000 != 0 {
                "PIE".into()
            } else {
                "no-PIE".into()
            });
            out.push(if flags & 0x0002_0000 != 0 {
                "exec-stack".into()
            } else {
                "NX".into()
            });
            if flags & 0x0100_0000 != 0 {
                out.push("no-exec-heap".into());
            }
        }
        if layout.macho_code_signature.is_some() {
            out.push("codesigned".into());
        }
    } else {
        out.push("no-PIE".into());
        out.push("exec-stack".into());
    }

    let has_canary = imports.iter().any(|s| {
        s.contains("__stack_chk_fail")
            || s.contains("__stack_chk_guard")
            || s.contains("__security_cookie")
    });
    let has_fortify = imports
        .iter()
        .any(|s| s.ends_with("_chk") || s.contains("_chk@"));

    if has_canary {
        out.push("canary".into());
    }
    if has_fortify {
        out.push("fortify".into());
    }
    out.push(if stripped {
        "stripped".into()
    } else {
        "unstripped".into()
    });
    out
}

fn import_capability(name: &str) -> Option<&'static str> {
    let lower = name.trim_start_matches('_').to_ascii_lowercase();
    if lower.contains("socket")
        || lower.contains("connect")
        || lower.contains("recv")
        || lower.contains("send")
        || lower.contains("listen")
        || lower.contains("accept")
        || lower.contains("getaddrinfo")
        || lower.starts_with("curl_")
        || lower.starts_with("ssl_")
        || lower.starts_with("tls_")
        || lower.contains("http")
    {
        return Some("networking");
    }
    if lower.starts_with("evp_")
        || lower.starts_with("aes")
        || lower.starts_with("sha")
        || lower.starts_with("md5")
        || lower.starts_with("rsa_")
        || lower.starts_with("ecdsa")
        || lower.starts_with("hmac")
        || lower.starts_with("rand_")
        || lower.starts_with("bn_")
        || lower.contains("cipher")
        || lower.contains("digest")
    {
        return Some("crypto");
    }
    if lower == "open"
        || lower == "open64"
        || lower == "openat"
        || lower == "fopen"
        || lower == "fopen64"
        || lower == "read"
        || lower == "write"
        || lower == "mkdir"
        || lower == "unlink"
        || lower == "rename"
        || lower == "opendir"
        || lower.contains("fwrite")
        || lower.contains("fread")
    {
        return Some("filesystem");
    }
    if lower.starts_with("exec")
        || lower == "system"
        || lower == "popen"
        || lower == "fork"
        || lower == "posix_spawn"
        || lower.contains("createprocess")
    {
        return Some("process_exec");
    }
    if lower.starts_with("dlopen")
        || lower.starts_with("dlsym")
        || lower.contains("loadlibrary")
        || lower.contains("getprocaddress")
    {
        return Some("dynamic_load");
    }
    if lower.contains("ptrace") || lower.contains("isdebuggerpresent") {
        return Some("anti_debug");
    }
    if lower.starts_with("sqlite3_") {
        return Some("database");
    }
    if lower.starts_with("deflate")
        || lower.starts_with("inflate")
        || lower.starts_with("gz")
        || lower.starts_with("zstd")
        || lower.starts_with("lz4")
    {
        return Some("compression");
    }
    None
}

fn classify_capabilities(
    imports: &[String],
) -> (Vec<CapabilitySummary>, BTreeMap<String, &'static str>) {
    let mut by_cat: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut seen_by_cat: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let mut lookup = BTreeMap::new();
    for sym in imports {
        let base = canonical_import_name(sym);
        if base.is_empty() {
            continue;
        }
        if let Some(cat) = import_capability(base) {
            lookup.insert(base.to_owned(), cat);
            lookup.insert(sym.clone(), cat);
            if seen_by_cat.entry(cat).or_default().insert(base.to_owned()) {
                let list = by_cat.entry(cat).or_default();
                if list.len() < 16 {
                    list.push(base.to_owned());
                } else {
                    list.push(String::new());
                }
            }
        }
    }
    let mut caps: Vec<CapabilitySummary> = by_cat
        .into_iter()
        .map(|(cat, list)| {
            let count = list.len();
            let examples: Vec<String> =
                list.into_iter().filter(|s| !s.is_empty()).take(5).collect();
            CapabilitySummary {
                category: cat.to_owned(),
                count,
                examples,
            }
        })
        .collect();
    caps.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.category.cmp(&b.category))
    });
    (caps, lookup)
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            h -= p * p.log2();
        }
    }
    h
}

fn scan_high_entropy_sections(sections: &[Section], raw: &[u8]) -> Vec<HighEntropySection> {
    let mut hits = Vec::new();
    for sec in sections {
        let data = sec.bytes(raw);
        if data.len() < 256 {
            continue;
        }
        let sample = &data[..data.len().min(65_536)];
        let ent = shannon_entropy(sample);
        if ent >= 7.2 {
            hits.push(HighEntropySection {
                name: sec.name.clone(),
                size: sec.size,
                entropy: (ent * 100.0).round() / 100.0,
            });
        }
    }
    hits.sort_by(|a, b| {
        b.entropy
            .partial_cmp(&a.entropy)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits
}

fn collect_blind_spots(
    analysis: &Analysis,
    stripped: bool,
    high_entropy: &[HighEntropySection],
) -> Vec<String> {
    let mut out = Vec::new();
    if stripped {
        out.push("Stripped symbol table: local function names inferred only".into());
    }
    for sec in high_entropy.iter().take(2) {
        out.push(format!(
            "High-entropy section {} ({:.2} bpb, {} bytes): possibly compressed/encrypted",
            sec.name, sec.entropy, sec.size
        ));
    }
    let uncovered_exec: Vec<&str> = analysis
        .layout
        .sections
        .iter()
        .filter(|s| {
            s.executable
                && s.size >= 32
                && !matches!(
                    s.name.as_str(),
                    ".plt" | ".plt.sec" | ".plt.got" | ".init" | ".fini" | "__stubs"
                )
                && !analysis
                    .functions
                    .iter()
                    .any(|f| f.start >= s.address && f.start < s.address.saturating_add(s.size))
        })
        .map(|s| s.name.as_str())
        .collect();
    if !uncovered_exec.is_empty() {
        out.push(format!(
            "Executable sections with 0 functions mapped: {}",
            uncovered_exec.join(", ")
        ));
    }
    if analysis
        .layout
        .macho_encryption
        .is_some_and(|enc| enc.cryptid != 0)
    {
        out.push("Mach-O FairPlay/LC_ENCRYPTION_INFO encrypted payload".into());
    }
    if analysis.layout.elf_mips16 {
        out.push(
            "MIPS16/MIPS16e ASE (EF_MIPS_ARCH_ASE_M16): compressed 16-bit code has partial lifting coverage"
                .into(),
        );
    }
    if analysis.layout.elf_micromips {
        out.push("microMIPS ASE (EF_MIPS_ARCH_ASE_MICROMIPS): unsupported compressed ISA".into());
    }
    if analysis.is_fast_lazy() {
        out.push("Fast-lazy mode: full cross-references/strings deferred for <50ms triage".into());
    }
    out
}

fn read_ro_string_at(analysis: &Analysis, va: u64) -> bool {
    let Some(sec) = analysis.layout.section(va) else {
        return false;
    };
    if sec.executable && !analysis.layout.elf_sectionless {
        return false;
    }
    let bytes = sec.bytes(&analysis.bytes);
    let rel = (va - sec.address) as usize;
    let Some(slice) = bytes.get(rel..bytes.len().min(rel + 32)) else {
        return false;
    };
    let mut printable = 0usize;
    for &b in slice {
        if b == 0 {
            break;
        }
        if b.is_ascii_graphic() || b == b' ' {
            printable += 1;
        } else {
            return false;
        }
    }
    printable >= 4
}

fn rank_high_signal_functions(
    analysis: &Analysis,
    cap_lookup: &BTreeMap<String, &'static str>,
) -> Vec<TriageFunctionHit> {
    let Ok(mut decoder) = Decoder::for_layout(&analysis.layout, analysis.layout.architecture)
    else {
        return Vec::new();
    };
    let mut pre: Vec<(bool, u64, usize)> = analysis
        .functions
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| {
            let size = f.end.saturating_sub(f.start);
            if size < 16
                || f.name.starts_with("stub_")
                || f.name.ends_with("@plt")
                || f.name.starts_with('.')
                || analysis.layout.section(f.start).is_some_and(|s| {
                    s.name.starts_with(".plt")
                        || s.name.contains("stubs")
                        || s.name == ".init"
                        || s.name == ".fini"
                })
            {
                return None;
            }
            let is_entry = analysis.layout.entry == Some(f.start);
            let is_named = !f.name.starts_with("sub_");
            Some((is_entry || is_named, size, idx))
        })
        .collect();
    pre.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let unit = usize::from(analysis.layout.address_unit_bytes().max(1));
    let mut scored: Vec<TriageFunctionHit> = Vec::new();

    for (_, size, idx) in pre.into_iter().take(40) {
        let f = &analysis.functions[idx];
        let Some(sec) = analysis.layout.section(f.start) else {
            continue;
        };
        let sec_bytes = sec.bytes(&analysis.bytes);
        let rel = (f.start - sec.address) as usize * unit;
        let max_bytes = (size as usize).min(2048);
        let Some(slice) = sec_bytes.get(rel..sec_bytes.len().min(rel + max_bytes)) else {
            continue;
        };

        let mut offset = 0usize;
        let mut insns = 0usize;
        let mut calls = 0usize;
        let mut str_refs = 0usize;
        let mut cap_cats = BTreeSet::new();
        let mut cap_calls = 0usize;

        while offset < slice.len() && insns < 256 {
            let addr = f.start.saturating_add((offset / unit) as u64);
            let Some(insn) = decoder.decode_one(&slice[offset..], addr) else {
                offset += decoder.invalid_stride().max(1);
                insns += 1;
                continue;
            };
            let step = (usize::from(insn.size) * unit).max(1);
            offset += step;
            insns += 1;

            if matches!(insn.flow, Flow::Call) {
                calls += 1;
                if let Some(target) = insn.target
                    && let Some(name) = analysis.display_name(target)
                {
                    let base = name.split('@').next().unwrap_or(name);
                    if let Some(&cat) = cap_lookup.get(base).or_else(|| cap_lookup.get(name)) {
                        cap_calls += 1;
                        cap_cats.insert(cat);
                    }
                }
            }
            if let Some(dt) = insn.data_target {
                let target_va = if analysis.layout.architecture
                    == zeus_core::arch::Architecture::Xtensa
                    && insn.mnemonic == "l32r"
                {
                    let pool = analysis.bytes_at(dt, 4);
                    if pool.len() == 4 {
                        Some(u64::from(u32::from_le_bytes([
                            pool[0], pool[1], pool[2], pool[3],
                        ])))
                    } else {
                        None
                    }
                } else {
                    Some(dt)
                };
                if let Some(va) = target_va
                    && read_ro_string_at(analysis, va)
                {
                    str_refs += 1;
                }
            }
        }

        let is_entry = analysis.layout.entry == Some(f.start);
        let score = (cap_calls as u64) * 50
            + (str_refs as u64) * 8
            + (calls as u64) * 4
            + (size / 128).min(20)
            + if is_entry { 40 } else { 0 };

        let mut parts = Vec::new();
        if !cap_cats.is_empty() {
            let cats: Vec<&str> = cap_cats.into_iter().collect();
            parts.push(format!("{cap_calls} cap({})", cats.join(",")));
        }
        if str_refs > 0 {
            parts.push(format!("{str_refs} str"));
        }
        if calls > 0 {
            parts.push(format!("{calls} calls"));
        }
        if is_entry {
            parts.push("entry".into());
        }
        if parts.is_empty() {
            parts.push(format!("{size}B body"));
        }

        scored.push(TriageFunctionHit {
            va: format!("0x{:X}", f.start),
            name: f.name.clone(),
            size,
            score,
            reason: parts.join(", "),
        });
    }

    scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.size.cmp(&a.size)));
    scored.truncate(8);
    scored
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    #[test]
    fn triage_analysis_stays_under_3kib_and_fast() {
        let mut layout = Layout::new("Raw", Architecture::Arm64, Endian::Little, 64);
        layout.entry = Some(0x1000);
        // ret (0xd65f03c0) repeated 16x
        let mut code = Vec::new();
        for _ in 0..16 {
            code.extend_from_slice(&0xd65f_03c0_u32.to_le_bytes());
        }
        layout.sections.push(Section {
            group: "text".into(),
            name: ".text".into(),
            address: 0x1000,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(std::sync::Arc::from(code), layout, &mut |_| {});
        let report = triage_analysis(&analysis, "sample.bin");
        let text = report.format_compact();
        let json_str = serde_json::to_string(&report.to_bounded_json()).expect("serialize triage");
        assert!(
            text.len() <= MAX_TRIAGE_BYTES,
            "text too long: {}",
            text.len()
        );
        assert!(
            json_str.len() <= MAX_TRIAGE_BYTES,
            "json too long: {}",
            json_str.len()
        );
        assert!(text.contains("# triage: sample.bin"));
        assert!(text.contains("# blind_spot:"));
    }

    #[test]
    fn triage_reads_real_elf32_pe_macho_protections_and_large_symtab() {
        // 1. Large (>32 KiB) ELF64 with SHT_SYMTAB in the middle must not be marked stripped.
        let mut big_elf = vec![0u8; 40_000];
        big_elf[0..4].copy_from_slice(b"\x7fELF");
        big_elf[4] = 2; // ELF64
        big_elf[5] = 1; // LE
        big_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        let shoff = 20_000usize;
        big_elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        big_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        big_elf[60..62].copy_from_slice(&2u16.to_le_bytes());
        // Section 1: SHT_SYMTAB (sh_type == 2)
        big_elf[shoff + 64 + 4..shoff + 64 + 8].copy_from_slice(&2u32.to_le_bytes());
        assert!(!raw_elf_lacks_symtab(&big_elf, Endian::Little));

        // Stripped ELF64 without SHT_SYMTAB
        big_elf[shoff + 64 + 4..shoff + 64 + 8].copy_from_slice(&1u32.to_le_bytes());
        assert!(raw_elf_lacks_symtab(&big_elf, Endian::Little));

        // 2. ELF32 with ET_EXEC, PT_GNU_STACK (NX), PT_GNU_RELRO, DT_BIND_NOW in .dynamic.
        let mut elf32 = vec![0u8; 4096];
        elf32[0..4].copy_from_slice(b"\x7fELF");
        elf32[4] = 1; // ELF32
        elf32[5] = 1; // LE
        elf32[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC (no-PIE)
        elf32[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        elf32[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf32[44..46].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
        // Phdr 0: PT_GNU_STACK, p_flags (offset +24) = 6 (RW, no X => NX)
        elf32[52..56].copy_from_slice(&0x6474_E551u32.to_le_bytes());
        elf32[52 + 24..52 + 28].copy_from_slice(&6u32.to_le_bytes());
        // Phdr 1: PT_GNU_RELRO
        elf32[52 + 32..52 + 36].copy_from_slice(&0x6474_E552u32.to_le_bytes());
        // Phdr 2: PT_DYNAMIC at offset 0x200, filesz 16
        elf32[52 + 64..52 + 68].copy_from_slice(&2u32.to_le_bytes());
        elf32[52 + 64 + 4..52 + 64 + 8].copy_from_slice(&0x200u32.to_le_bytes());
        elf32[52 + 64 + 16..52 + 64 + 20].copy_from_slice(&16u32.to_le_bytes());
        // .dynamic: DT_BIND_NOW (24), DT_NULL (0)
        elf32[0x200..0x204].copy_from_slice(&24u32.to_le_bytes());
        let elf32_layout = Layout::new("ELF", Architecture::X86, Endian::Little, 32);
        let elf32_prots = detect_protections(&elf32_layout, &elf32, &[], true);
        assert!(
            elf32_prots.contains(&"no-PIE".to_owned()),
            "{elf32_prots:?}"
        );
        assert!(elf32_prots.contains(&"NX".to_owned()), "{elf32_prots:?}");
        assert!(
            elf32_prots.contains(&"Full-RELRO".to_owned()),
            "{elf32_prots:?}"
        );

        // 3. PE without and with DllCharacteristics
        let mut pe_no_mit = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_no_mit.pe_dll_characteristics = Some(0);
        let p0 = detect_protections(&pe_no_mit, &[], &[], true);
        assert!(p0.contains(&"no-ASLR".to_owned()), "{p0:?}");
        assert!(p0.contains(&"no-NX".to_owned()), "{p0:?}");
        assert!(p0.contains(&"no-CFG".to_owned()), "{p0:?}");
        assert!(!p0.contains(&"CFG".to_owned()), "{p0:?}");

        let mut pe_full = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_full.pe_dll_characteristics = Some(0x0040 | 0x0100 | 0x0020 | 0x4000 | 0x0400);
        let p1 = detect_protections(&pe_full, &[], &[], false);
        for expected in ["ASLR", "NX", "HighEntropyVA", "CFG", "NO_SEH", "unstripped"] {
            assert!(p1.contains(&expected.to_owned()), "{p1:?}");
        }

        // 4. Mach-O 64-bit flags (MH_PIE + MH_NO_HEAP_EXECUTION vs MH_ALLOW_STACK_EXECUTION)
        let macho_layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        let mut macho_pie = vec![0u8; 32];
        macho_pie[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho_pie[24..28].copy_from_slice(&(0x0020_0000u32 | 0x0100_0000u32).to_le_bytes());
        let m0 = detect_protections(&macho_layout, &macho_pie, &[], true);
        assert!(m0.contains(&"PIE".to_owned()), "{m0:?}");
        assert!(m0.contains(&"NX".to_owned()), "{m0:?}");
        assert!(m0.contains(&"no-exec-heap".to_owned()), "{m0:?}");

        let mut macho_nopie = vec![0u8; 32];
        macho_nopie[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho_nopie[24..28].copy_from_slice(&0x0002_0000u32.to_le_bytes()); // MH_ALLOW_STACK_EXECUTION
        let m1 = detect_protections(&macho_layout, &macho_nopie, &[], true);
        assert!(m1.contains(&"no-PIE".to_owned()), "{m1:?}");
        assert!(m1.contains(&"exec-stack".to_owned()), "{m1:?}");
    }

    #[test]
    fn detect_compiler_classifies_go_rust_mingw_msvc_and_stripped_elf() {
        use zeus_core::arch::{Architecture, PeRichEntry, Section, Symbol};

        // 1. Non-allocated ELF `.comment` section (SHF_ALLOC == 0)
        let mut elf_comment = vec![0u8; 0x300];
        elf_comment[0..4].copy_from_slice(b"\x7fELF");
        elf_comment[4] = 2; // ELF64
        elf_comment[5] = 1; // LE
        let shoff = 0x80usize;
        elf_comment[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf_comment[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf_comment[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf_comment[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx = 1
        // Sec 1: .shstrtab at 0x200
        elf_comment[shoff + 64 + 4..shoff + 64 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        elf_comment[shoff + 64 + 24..shoff + 64 + 32].copy_from_slice(&0x200u64.to_le_bytes());
        elf_comment[shoff + 64 + 32..shoff + 64 + 40].copy_from_slice(&0x20u64.to_le_bytes());
        elf_comment[0x200..0x214].copy_from_slice(b"\0.shstrtab\0.comment\0");
        // Sec 2: .comment at 0x240
        elf_comment[shoff + 128..shoff + 132].copy_from_slice(&11u32.to_le_bytes());
        elf_comment[shoff + 128 + 4..shoff + 128 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf_comment[shoff + 128 + 24..shoff + 128 + 32].copy_from_slice(&0x240u64.to_le_bytes());
        elf_comment[shoff + 128 + 32..shoff + 128 + 40].copy_from_slice(&0x18u64.to_le_bytes());
        elf_comment[0x240..0x252].copy_from_slice(b"GCC: (GNU) 13.3.0\0");
        let elf_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::RiscV64, Endian::Little, 64);
        assert_eq!(
            detect_compiler(&elf_layout, &elf_comment),
            "GCC: (GNU) 13.3.0"
        );

        // 2. Go PE with `.data` buildinfo
        let mut go_pe_bytes = vec![0u8; 0x100];
        go_pe_bytes[0..14].copy_from_slice(b"\xff Go buildinf:");
        go_pe_bytes[15] = 2;
        go_pe_bytes[32] = 8;
        go_pe_bytes[33..41].copy_from_slice(b"go1.27.5");
        let mut go_pe_layout =
            zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        go_pe_layout.slice = 0..go_pe_bytes.len();
        go_pe_layout.sections.push(Section {
            group: "Image".into(),
            name: ".data".into(),
            address: 0x140020000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: false,
            writable: true,
            data: None,
        });
        assert_eq!(
            detect_compiler(&go_pe_layout, &go_pe_bytes),
            "Go (go1.27.5)"
        );

        // 3. `git`-like ELF with bare `"rustc"` in `.rodata` must NOT be misclassified as Rust
        let mut git_ro = vec![0u8; 0x80];
        git_ro[0..16].copy_from_slice(b"diff.driver.rust");
        git_ro[16..21].copy_from_slice(b"rustc");
        let mut git_layout =
            zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        git_layout.slice = 0..git_ro.len();
        git_layout.libraries.push("libc.so.6".into());
        git_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 0x80,
            offset: 0,
            file_size: 0x80,
            executable: false,
            writable: false,
            data: None,
        });
        assert_eq!(
            detect_compiler(&git_layout, &git_ro),
            "GCC/Clang (GNU/ELF, stripped)"
        );

        // 4. MSVC VS 2022 & VS 2026 Rich headers
        let mut msvc22 =
            zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        msvc22.pe_rich_entries.push(PeRichEntry {
            prod_id: 261,
            build_id: 35721,
            count: 1,
        });
        assert_eq!(detect_compiler(&msvc22, &[]), "MSVC (VS 2022, build 35721)");

        let mut msvc26 =
            zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        msvc26.pe_rich_entries.push(PeRichEntry {
            prod_id: 261,
            build_id: 37029,
            count: 1,
        });
        assert_eq!(detect_compiler(&msvc26, &[]), "MSVC (VS 2026, build 37029)");

        // 5. MinGW PE with `__gcc_register_frame` and `.CRT`
        let mut mingw =
            zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        mingw.symbols.push(Symbol {
            name: "__gcc_register_frame".into(),
            address: Some(0x140001000),
            size: 0,
            kind: SymbolKind::Function,
        });
        assert_eq!(detect_compiler(&mingw, &[]), "MinGW-GCC");

        // 6. Stripped libstdc++ ELF and musl ARM ELF
        let mut cpp_elf =
            zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        cpp_elf.libraries.push("libstdc++.so.6".into());
        assert_eq!(
            detect_compiler(&cpp_elf, &[]),
            "GCC (C++ / libstdc++, stripped)"
        );

        let mut musl_elf =
            zeus_core::arch::Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        musl_elf.libraries.push("libc.musl-armv7.so.1".into());
        assert_eq!(
            detect_compiler(&musl_elf, &[]),
            "GCC/Clang (ELF / musl, stripped)"
        );
    }

    #[test]
    fn triage_reports_mips16_and_micromips_blind_spots() {
        let mut m16 = zeus_core::arch::Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        m16.elf_mips16 = true;
        m16.slice = 0..16;
        let m16_analysis =
            Analysis::with_layout(std::sync::Arc::from(vec![0u8; 16]), m16, &mut |_| {});
        let m16_spots = collect_blind_spots(&m16_analysis, true, &[]);
        assert!(
            m16_spots.iter().any(|s| s.contains("EF_MIPS_ARCH_ASE_M16")),
            "{m16_spots:?}"
        );

        let mut umips =
            zeus_core::arch::Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        umips.elf_micromips = true;
        umips.slice = 0..16;
        let umips_analysis =
            Analysis::with_layout(std::sync::Arc::from(vec![0u8; 16]), umips, &mut |_| {});
        let umips_spots = collect_blind_spots(&umips_analysis, true, &[]);
        assert!(
            umips_spots
                .iter()
                .any(|s| s.contains("EF_MIPS_ARCH_ASE_MICROMIPS")),
            "{umips_spots:?}"
        );
    }

    #[test]
    fn pe_triage_stripped_tls_and_unstripped_coff_accuracy() {
        let build_pe = |dll_chars: u16, with_coff: bool, with_export: bool| -> Vec<u8> {
            let mut pe = vec![0u8; 0x900];
            pe[0..2].copy_from_slice(b"MZ");
            pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
            pe[0x80..0x84].copy_from_slice(b"PE\0\0");
            pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes()); // x86-64
            pe[0x86..0x88].copy_from_slice(&3_u16.to_le_bytes()); // 3 sections
            if with_coff {
                pe[0x8c..0x90].copy_from_slice(&0x700_u32.to_le_bytes()); // PointerToSymbolTable
                pe[0x90..0x94].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfSymbols
            }
            pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes()); // opt header size
            pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes()); // PE32+
            pe[0xa8..0xac].copy_from_slice(&0x1000_u32.to_le_bytes()); // entry RVA
            pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes()); // image base
            pe[0xdc..0xde].copy_from_slice(&3_u16.to_le_bytes()); // Subsystem
            pe[0xde..0xe0].copy_from_slice(&dll_chars.to_le_bytes()); // DllCharacteristics
            pe[0x104..0x108].copy_from_slice(&10_u32.to_le_bytes()); // directory count
            if with_export {
                // Export directory (idx 0) at RVA 0x2100, size 0x60
                pe[0x108..0x10c].copy_from_slice(&0x2100_u32.to_le_bytes());
                pe[0x10c..0x110].copy_from_slice(&0x60_u32.to_le_bytes());
            }
            // Exception directory (idx 3) at RVA 0x3000, size 12
            pe[0x120..0x124].copy_from_slice(&0x3000_u32.to_le_bytes());
            pe[0x124..0x128].copy_from_slice(&12_u32.to_le_bytes());
            // TLS directory (idx 9) at RVA 0x2000, size 40
            pe[0x150..0x154].copy_from_slice(&0x2000_u32.to_le_bytes());
            pe[0x154..0x158].copy_from_slice(&40_u32.to_le_bytes());

            // Sec 0: .text RVA 0x1000, raw 0x200
            let s0 = 0x188;
            pe[s0..s0 + 5].copy_from_slice(b".text");
            pe[s0 + 8..s0 + 12].copy_from_slice(&0x40_u32.to_le_bytes());
            pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
            pe[s0 + 16..s0 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
            pe[s0 + 20..s0 + 24].copy_from_slice(&0x200_u32.to_le_bytes());
            pe[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
            // Sec 1: .rdata RVA 0x2000, raw 0x400
            let s1 = s0 + 40;
            pe[s1..s1 + 6].copy_from_slice(b".rdata");
            pe[s1 + 8..s1 + 12].copy_from_slice(&0x200_u32.to_le_bytes());
            pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
            pe[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
            pe[s1 + 20..s1 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
            pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
            // Sec 2: .pdata RVA 0x3000, raw 0x600
            let s2 = s1 + 40;
            pe[s2..s2 + 6].copy_from_slice(b".pdata");
            pe[s2 + 8..s2 + 12].copy_from_slice(&12_u32.to_le_bytes());
            pe[s2 + 12..s2 + 16].copy_from_slice(&0x3000_u32.to_le_bytes());
            pe[s2 + 16..s2 + 20].copy_from_slice(&0x100_u32.to_le_bytes());
            pe[s2 + 20..s2 + 24].copy_from_slice(&0x600_u32.to_le_bytes());
            pe[s2 + 36..s2 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());

            // .text: ret at 0x1000, ret at 0x1010 (tls cb), ret at 0x1020 (export)
            pe[0x200] = 0xc3;
            pe[0x210] = 0xc3;
            pe[0x220] = 0xc3;

            // TLS directory at raw 0x400 (RVA 0x2000): AddressOfCallBacks at +24 -> VA 0x140002040
            pe[0x400 + 24..0x400 + 32].copy_from_slice(&0x140002040_u64.to_le_bytes());
            pe[0x440..0x448].copy_from_slice(&0x140001010_u64.to_le_bytes());

            // .pdata[0]: [0x1000..0x1001]
            pe[0x600..0x604].copy_from_slice(&0x1000_u32.to_le_bytes());
            pe[0x604..0x608].copy_from_slice(&0x1001_u32.to_le_bytes());

            if with_export {
                // Export dir at raw 0x500 (RVA 0x2100)
                pe[0x500 + 16..0x500 + 20].copy_from_slice(&1_u32.to_le_bytes()); // Base
                pe[0x500 + 20..0x500 + 24].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfFunctions
                pe[0x500 + 24..0x500 + 28].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfNames
                pe[0x500 + 28..0x500 + 32].copy_from_slice(&0x2130_u32.to_le_bytes()); // AddressOfFunctions
                pe[0x500 + 32..0x500 + 36].copy_from_slice(&0x2134_u32.to_le_bytes()); // AddressOfNames
                pe[0x500 + 36..0x500 + 40].copy_from_slice(&0x2138_u32.to_le_bytes()); // AddressOfNameOrdinals
                pe[0x530..0x534].copy_from_slice(&0x1020_u32.to_le_bytes()); // func RVA
                pe[0x534..0x538].copy_from_slice(&0x2140_u32.to_le_bytes()); // name RVA
                pe[0x538..0x53a].copy_from_slice(&0_u16.to_le_bytes()); // ordinal index
                pe[0x540..0x54c].copy_from_slice(b"real_export\0");
            }
            if with_coff {
                // 1 COFF symbol entry at 0x700 (empty/dummy is fine for header test)
                pe[0x700..0x708].copy_from_slice(b"my_func\0");
                pe[0x708..0x70c].copy_from_slice(&0_u32.to_le_bytes());
                pe[0x70c..0x70e].copy_from_slice(&1_i16.to_le_bytes()); // section 1 (.text)
                pe[0x70e..0x710].copy_from_slice(&0x20_u16.to_le_bytes()); // function
                pe[0x710] = 2; // IMAGE_SYM_CLASS_EXTERNAL
                pe[0x712..0x716].copy_from_slice(&4_u32.to_le_bytes()); // strtab size
            }
            pe
        };

        let stripped_bytes = build_pe(0x0160, false, false);
        let stripped_layout =
            zeus_formats::binary::parse(&stripped_bytes, None, None).expect("parse stripped pe");
        let stripped_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(stripped_bytes).into(),
            stripped_layout,
            String::new(),
            &mut |_| {},
        );
        let rep = triage_analysis(&stripped_analysis, "stripped.exe");
        assert!(rep.stripped, "{rep:?}");
        assert_eq!(rep.exports, 0, "{rep:?}");
        assert!(rep.protections.contains(&"stripped".to_owned()), "{rep:?}");
        assert!(rep.protections.contains(&"no-CFG".to_owned()), "{rep:?}");
        assert!(
            !rep.protections.contains(&"unstripped".to_owned()),
            "{rep:?}"
        );
        assert!(!rep.protections.contains(&"CFG".to_owned()), "{rep:?}");

        let unstripped_bytes = build_pe(0x4160, true, true);
        let unstripped_layout =
            zeus_formats::binary::parse(&unstripped_bytes, None, None).expect("parse unstripped");
        let unstripped_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(unstripped_bytes).into(),
            unstripped_layout,
            String::new(),
            &mut |_| {},
        );
        let rep2 = triage_analysis(&unstripped_analysis, "unstripped.dll");
        assert!(!rep2.stripped, "{rep2:?}");
        assert_eq!(rep2.exports, 1, "{rep2:?}");
        assert!(
            rep2.protections.contains(&"unstripped".to_owned()),
            "{rep2:?}"
        );
        assert!(rep2.protections.contains(&"CFG".to_owned()), "{rep2:?}");
        assert!(!rep2.protections.contains(&"no-CFG".to_owned()), "{rep2:?}");
        assert!(
            !rep2.protections.contains(&"stripped".to_owned()),
            "{rep2:?}"
        );
    }

    #[test]
    fn triage_reports_fat_macho_slices_and_lc_build_version_compiler() {
        use zeus_core::arch::{Architecture, Slice};

        let mut macho = vec![0u8; 64];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
        macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        macho[20..24].copy_from_slice(&32u32.to_le_bytes()); // sizeofcmds = 32
        // LC_BUILD_VERSION (0x32), cmdsize = 32, platform = macOS (1), minos = 15.0, sdk = 15.0, ntools = 1
        macho[32..36].copy_from_slice(&0x32u32.to_le_bytes());
        macho[36..40].copy_from_slice(&32u32.to_le_bytes());
        macho[40..44].copy_from_slice(&1u32.to_le_bytes());
        macho[44..48].copy_from_slice(&0x000F_0000u32.to_le_bytes());
        macho[48..52].copy_from_slice(&0x000F_0000u32.to_le_bytes());
        macho[52..56].copy_from_slice(&1u32.to_le_bytes());
        macho[56..60].copy_from_slice(&3u32.to_le_bytes()); // ld
        macho[60..64].copy_from_slice(&((1115u32 << 16) | (7u32 << 8) | 3u32).to_le_bytes());

        let mut layout =
            zeus_core::arch::Layout::new("Mach-O", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..macho.len();
        layout.slices = vec![
            Slice {
                architecture: Architecture::X86_64,
                subtype: None,
                range: 0..64,
            },
            Slice {
                architecture: Architecture::Arm64,
                subtype: None,
                range: 0..64,
            },
        ];
        layout.slice_index = 0;

        let analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(macho).into(),
            layout,
            String::new(),
            &mut |_| {},
        );
        let rep = triage_analysis(&analysis, "universal");
        assert_eq!(rep.slices, vec!["x86_64", "arm64"]);
        assert_eq!(rep.selected_slice.as_deref(), Some("x86_64"));
        assert!(
            rep.compiler.contains("Clang/LLVM") && rep.compiler.contains("1115.7.3"),
            "unexpected compiler: {}",
            rep.compiler
        );
    }

    #[test]
    fn elf_import_dedup_and_wasm_export_count() {
        use zeus_core::arch::{Architecture, Symbol, WasmExport, WasmModuleInfo};

        // 1. ELF import dedup across @plt, @GLIBC_*, __imp_*, and elf_got_imports.
        let mut elf_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        elf_layout.slice = 0..16;
        elf_layout.symbols.push(Symbol {
            name: "execv@plt".into(),
            kind: SymbolKind::Import,
            size: 16,
            address: Some(0x1000),
        });
        elf_layout.symbols.push(Symbol {
            name: "fork@plt".into(),
            kind: SymbolKind::Import,
            size: 16,
            address: Some(0x1010),
        });
        elf_layout.symbols.push(Symbol {
            name: "execv@@GLIBC_2.2.5".into(),
            kind: SymbolKind::Import,
            size: 0,
            address: None,
        });
        elf_layout.symbols.push(Symbol {
            name: "__imp_fork".into(),
            kind: SymbolKind::Import,
            size: 0,
            address: None,
        });
        elf_layout.elf_got_imports.insert(0x4000, "execv".into());
        elf_layout.elf_got_imports.insert(0x4008, "fork".into());
        let elf_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(vec![0u8; 16]).into(),
            elf_layout,
            String::new(),
            &mut |_| {},
        );
        let elf_rep = triage_analysis(&elf_analysis, "dedup.elf");
        assert_eq!(
            elf_rep.imports, 2,
            "expected 2 canonical imports: {elf_rep:?}"
        );
        let proc_cap = elf_rep
            .capabilities
            .iter()
            .find(|c| c.category == "process_exec")
            .expect("process_exec capability");
        assert_eq!(proc_cap.count, 2, "{proc_cap:?}");
        assert_eq!(proc_cap.examples, vec!["execv", "fork"], "{proc_cap:?}");

        // 2. Wasm exports must equal wasm.exports.len(), not defined SymbolKind::Function count.
        let mut wasm_layout = Layout::new("WebAssembly", Architecture::Wasm, Endian::Little, 32);
        wasm_layout.slice = 0..16;
        for i in 0..5 {
            wasm_layout.symbols.push(Symbol {
                name: format!("wasm_func_{i}"),
                kind: SymbolKind::Function,
                size: 8,
                address: Some(0x1000 + i * 8),
            });
        }
        wasm_layout.wasm = Some(Box::new(WasmModuleInfo {
            exports: vec![
                WasmExport {
                    name: "memory".into(),
                    kind: 2,
                    index: 0,
                },
                WasmExport {
                    name: "run".into(),
                    kind: 0,
                    index: 0,
                },
            ],
            ..WasmModuleInfo::default()
        }));
        let wasm_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(vec![0u8; 16]).into(),
            wasm_layout,
            String::new(),
            &mut |_| {},
        );
        let wasm_rep = triage_analysis(&wasm_analysis, "mod.wasm");
        assert_eq!(wasm_rep.exports, 2, "{wasm_rep:?}");
    }

    #[test]
    fn triage_emits_uefi_metadata_and_omits_for_non_uefi_pe() {
        let mut pe_uefi = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_uefi.pe_subsystem = Some(11);
        pe_uefi.slice = 0..0x200;
        let mut data = vec![0u8; 0x200];
        let pci_io = zeus_types::uefi::guid_le(
            0x4CF5B200,
            0x68B8,
            0x4CA5,
            [0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A],
        );
        data[0x100..0x110].copy_from_slice(&pci_io);
        pe_uefi.sections.push(Section {
            group: "Data".into(),
            name: ".data".into(),
            address: 0x1000,
            size: 0x100,
            offset: 0x100,
            file_size: 0x100,
            executable: false,
            writable: true,
            data: None,
        });
        let uefi_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(data).into(),
            pe_uefi,
            String::new(),
            &mut |_| {},
        );
        let uefi_rep = triage_analysis(&uefi_analysis, "drv.efi");
        assert_eq!(uefi_rep.format, "PE/UEFI");
        assert!(
            uefi_rep.compiler.contains("EFI Boot Service Driver"),
            "{}",
            uefi_rep.compiler
        );
        let meta = uefi_rep.uefi.as_ref().expect("uefi block");
        assert_eq!(meta.subsystem, 11);
        assert_eq!(meta.subsystem_name, "EFI Boot Service Driver");
        assert!(
            meta.guids.iter().any(|g| g.name == "gEfiPciIoProtocolGuid"),
            "{:?}",
            meta.guids
        );
        assert!(uefi_rep.format_compact().contains("# uefi: subsystem 11"));

        let mut pe_gui = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_gui.pe_subsystem = Some(2);
        pe_gui.slice = 0..16;
        let gui_analysis = Analysis::with_source_lazy(
            std::sync::Arc::<[u8]>::from(vec![0u8; 16]).into(),
            pe_gui,
            String::new(),
            &mut |_| {},
        );
        let gui_rep = triage_analysis(&gui_analysis, "app.exe");
        assert_eq!(gui_rep.format, "PE");
        assert!(gui_rep.uefi.is_none());
    }
}
