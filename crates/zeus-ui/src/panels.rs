//! Desktop workstation windows surfacing Emulator/Taint, Rhai/Wasm Script Console,
//! Structural BinDiff Viewer, and Recursive Firmware Extraction + DTB/SVD Forensics.

use super::*;
use eframe::egui::{Align2, RichText, ScrollArea, TextEdit, vec2};
use zeus_analysis::{MatchStatus, diff_analyses};
use zeus_core::memory::AddressSpace;
use zeus_dynamic::{
    EmulatedDebugSession, TaintSource, TraceOverlay, ZirEmulator, analyze_intervals,
    analyze_taint_on_analysis, emulate_analysis_function, lift_analysis_function,
};
use zeus_firmware::{ExtractionNode, decompile_dtb_to_dts, extract_recursive, parse_cmsis_svd};
use zeus_script::{DEFAULT_FUEL, ScriptMutation, WasmPlugin, ZeusScript};

impl Zeus {
    pub(super) fn emulation_taint_window(&mut self, ctx: &Context) {
        if !self.workstation.show_emulation_panel {
            return;
        }
        let mut open = self.workstation.show_emulation_panel;
        let analysis = &self.document.analysis;
        let current_fn = analysis
            .function(self.address)
            .map(|f| (f.start, f.name.clone()));

        egui::Window::new("ZIR Emulator, Interactive Debug & Taint")
            .open(&mut open)
            .default_width(620.0)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Function:").strong());
                    match &current_fn {
                        Some((start, name)) => {
                            mono(
                                ui,
                                format!("{name} ({})", address_text(*start)),
                                palette().accent,
                            );
                        }
                        None => {
                            small(
                                ui,
                                "Select a recognized function to emulate or analyze taint.",
                            );
                        }
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Regs:");
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.emu_regs_input)
                            .hint_text("x0=0x1000, x1=4")
                            .desired_width(210.0),
                    );
                    ui.label("Steps:");
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.emu_max_steps_input)
                            .desired_width(70.0),
                    );
                    ui.checkbox(
                        &mut self.workstation.overlay_trace_on_cfg,
                        "CFG Trace Overlay",
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Mem seed (addr:hex):");
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.emu_mem_input)
                            .hint_text("0x500000:1234abcd")
                            .desired_width(340.0),
                    );
                });
                ui.horizontal(|ui| {
                    let has_fn = current_fn.is_some();
                    if ui
                        .add_enabled_ui(has_fn, |ui| primary(ui, "Run Emulator"))
                        .inner
                        .clicked()
                        && let Some((fn_start, _)) = current_fn
                    {
                        match parse_regs(&self.workstation.emu_regs_input).and_then(|r| {
                            Ok((r, parse_mem_seeds(&self.workstation.emu_mem_input)?))
                        }) {
                            Ok((regs, mem)) => {
                                let max_steps = self
                                    .workstation
                                    .emu_max_steps_input
                                    .trim()
                                    .parse::<u64>()
                                    .unwrap_or(20_000)
                                    .clamp(1, 2_000_000);
                                let res = emulate_analysis_function(
                                    analysis, fn_start, &regs, &mem, max_steps,
                                );
                                if let Ok(ref ok) = res {
                                    let overlay =
                                        TraceOverlay::from_trace(analysis, &ok.trace, &[]);
                                    self.workstation.trace_overlay = Some(overlay);
                                }
                                self.workstation.emu_result = Some(res);
                            }
                            Err(e) => self.workstation.emu_result = Some(Err(e)),
                        }
                    }

                    if ui
                        .add_enabled(has_fn, egui::Button::new("Start Step Session"))
                        .clicked()
                        && let Some((fn_start, _)) = current_fn
                    {
                        match lift_analysis_function(analysis, fn_start) {
                            Ok(func) => {
                                let space = AddressSpace::from_source(
                                    analysis.bytes.clone(),
                                    &analysis.layout,
                                );
                                let mut emu = ZirEmulator::new(
                                    analysis.layout.architecture,
                                    analysis.layout.endian,
                                )
                                .with_address_space(space);
                                if let Ok(regs) = parse_regs(&self.workstation.emu_regs_input) {
                                    for (k, v) in regs {
                                        emu.set_reg(&k, v);
                                    }
                                }
                                if let Ok(seeds) = parse_mem_seeds(&self.workstation.emu_mem_input)
                                {
                                    for (a, b) in seeds {
                                        emu.seed_memory(a, &b);
                                    }
                                }
                                let mut dbg = EmulatedDebugSession::new(func, emu);
                                dbg.checkpoint();
                                self.workstation.emu_status =
                                    Some("Debug session initialized (checkpoint #0 saved).".into());
                                self.workstation.trace_overlay = Some(dbg.trace_overlay(analysis));
                                self.workstation.emu_session = Some(dbg);
                            }
                            Err(e) => self.workstation.emu_status = Some(e),
                        }
                    }

                    if let Some(dbg) = &mut self.workstation.emu_session {
                        if ui.button("Step").clicked() {
                            let stop = dbg.step();
                            self.workstation.emu_status = Some(match stop {
                                Some(reason) => format!("Stopped: {reason:?}"),
                                None => format!(
                                    "Step {} @ {}",
                                    dbg.emulator().step_count(),
                                    address_text(dbg.cpu_state().pc)
                                ),
                            });
                            self.workstation.trace_overlay = Some(dbg.trace_overlay(analysis));
                        }
                        if ui.button("Rewind").clicked() {
                            self.workstation.emu_status = Some(match dbg.rewind(0) {
                                Ok(()) => "Rewound to checkpoint #0.".into(),
                                Err(e) => e,
                            });
                            self.workstation.trace_overlay = Some(dbg.trace_overlay(analysis));
                        }
                    }
                });

                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Taint sources:");
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.taint_sources_input)
                            .hint_text("x0=input, rdi=net_pkt")
                            .desired_width(250.0),
                    );
                    if ui
                        .add_enabled(
                            current_fn.is_some(),
                            egui::Button::new("Run Taint & Intervals"),
                        )
                        .clicked()
                        && let Some((fn_start, _)) = current_fn
                    {
                        let sources = parse_taint_sources(&self.workstation.taint_sources_input);
                        let report = analyze_taint_on_analysis(analysis, fn_start, &sources);
                        self.workstation.taint_report = Some(report);
                        self.workstation.interval_report =
                            lift_analysis_function(analysis, fn_start)
                                .ok()
                                .map(|f| analyze_intervals(&f, &BTreeMap::new()));
                    }
                });

                if let Some(status) = &self.workstation.emu_status {
                    small(ui, status);
                }
                ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                    if let Some(res) = &self.workstation.emu_result {
                        match res {
                            Ok(r) => {
                                ui.label(
                                    RichText::new(format!(
                                        "Emulation {:?} · {} steps · ret = 0x{:X} ({})",
                                        r.stop_reason,
                                        r.steps_executed,
                                        r.return_value,
                                        r.return_value
                                    ))
                                    .strong(),
                                );
                                if !r.recovered_strings.is_empty() {
                                    ui.label(RichText::new("Recovered strings:").strong());
                                    for (addr, s) in &r.recovered_strings {
                                        mono(
                                            ui,
                                            format!("{} -> {:?}", address_text(*addr), s),
                                            palette().teal,
                                        );
                                    }
                                }
                                for (reg, val) in &r.final_state.registers {
                                    mono(ui, format!("  {reg} = 0x{val:X}"), palette().soft);
                                }
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(palette().warm));
                            }
                        }
                    }

                    if let Some(taint) = &self.workstation.taint_report {
                        ui.separator();
                        match taint {
                            Ok(rep) => {
                                ui.label(
                                    RichText::new(format!(
                                        "Taint sinks ({}) · Tainted vars ({})",
                                        rep.sink_hits.len(),
                                        rep.tainted_locations.len()
                                    ))
                                    .strong(),
                                );
                                for hit in &rep.sink_hits {
                                    mono(
                                        ui,
                                        format!(
                                            "{} [{:?}] {} ({})",
                                            address_text(hit.address),
                                            hit.kind,
                                            hit.detail,
                                            hit.labels.join(", ")
                                        ),
                                        palette().warm,
                                    );
                                }
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(palette().warm));
                            }
                        }
                    }

                    if let Some(iv) = &self.workstation.interval_report
                        && !iv.opaque_predicates.is_empty()
                    {
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "Opaque Predicates ({})",
                                iv.opaque_predicates.len()
                            ))
                            .strong(),
                        );
                        for opq in &iv.opaque_predicates {
                            mono(
                                ui,
                                format!("{} — {}", address_text(opq.address), opq.detail),
                                palette().blue,
                            );
                        }
                    }
                });
            });
        self.workstation.show_emulation_panel = open;
    }

    pub(super) fn script_console_window(&mut self, ctx: &Context) {
        if !self.workstation.show_script_panel {
            return;
        }
        let mut open = self.workstation.show_script_panel;

        egui::Window::new("Embedded Script Console (Rhai / Wasm)")
            .open(&mut open)
            .default_width(600.0)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    small(ui, "Presets:");
                    if ui.small_button("Functions").clicked() {
                        self.workstation.script_source =
                            "for f in functions().extract(0, 15) {\n  print(`${hex(f.start)} ${f.name}`);\n}"
                                .into();
                    }
                    if ui.small_button("YARA + Triage").clicked() {
                        self.workstation.script_source =
                            "let y = yara_scan();\nlet t = triage();\n`yara=${y.len()} triage=${t.len()}`"
                                .into();
                    }
                    if ui.small_button("Decompile Main").clicked() {
                        self.workstation.script_source =
                            "let addr = find(\"_main\");\nif addr != () { decompile_ssa(addr) } else { \"no _main\" }"
                                .into();
                    }
                });
                ui.add(
                    TextEdit::multiline(&mut self.workstation.script_source)
                        .code_editor()
                        .desired_rows(8)
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal(|ui| {
                    if primary(ui, "Run Rhai Script").clicked() {
                        let types = Arc::new(self.workstation.type_library.clone());
                        let mut engine = ZeusScript::with_types(Arc::clone(&self.document), types);
                        let res = engine.run(&self.workstation.script_source);
                        self.workstation.script_output = Some(match res {
                            Ok(r) => {
                                let applied = self.apply_script_mutations(r.mutations);
                                let mut out = r.stdout;
                                if applied > 0 {
                                    if !out.is_empty() && !out.ends_with('\n') {
                                        out.push('\n');
                                    }
                                    out.push_str(&format!(
                                        "Applied {applied} workspace mutation(s)."
                                    ));
                                }
                                if let Some(ret) = r.return_value {
                                    if !out.is_empty() && !out.ends_with('\n') {
                                        out.push('\n');
                                    }
                                    out.push_str(&format!("=> {ret}"));
                                }
                                Ok(out)
                            }
                            Err(err) => Err(err),
                        });
                    }
                    if ui.button("Load & Run .wat/.wasm Plugin…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title("Open Wasm/WAT Plugin")
                            .add_filter("WebAssembly Plugin", &["wasm", "wat"])
                            .pick_file()
                    {
                        let res = std::fs::read(&path)
                            .map_err(|e| e.to_string())
                            .and_then(|bytes| {
                                let mut plugin = WasmPlugin::load(&bytes, DEFAULT_FUEL)?;
                                let val =
                                    plugin.analyze_bytes("analyze", &self.document.analysis.bytes)?;
                                Ok(format!(
                                    "analyze() => {val} (fuel={}) logs={:?}",
                                    plugin.fuel_consumed(),
                                    plugin.logs()
                                ))
                            });
                        self.workstation.wasm_output = Some(res);
                    }
                });
                ui.separator();
                ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                    if let Some(out) = &self.workstation.script_output {
                        match out {
                            Ok(text) => {
                                mono(ui, text, palette().fg);
                            }
                            Err(err) => {
                                ui.label(RichText::new(err).color(palette().warm));
                            }
                        }
                    }
                    if let Some(wout) = &self.workstation.wasm_output {
                        ui.separator();
                        match wout {
                            Ok(text) => {
                                mono(ui, text, palette().teal);
                            }
                            Err(err) => {
                                ui.label(RichText::new(err).color(palette().warm));
                            }
                        }
                    }
                });
            });
        self.workstation.show_script_panel = open;
    }

    pub(super) fn bindiff_window(&mut self, ctx: &Context) {
        if let Some(rx) = &self.workstation.bindiff_job {
            match rx.try_recv() {
                Ok(res) => {
                    self.workstation.bindiff_result = Some(res);
                    self.workstation.bindiff_job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.workstation.bindiff_job = None;
                }
            }
        }
        if !self.workstation.show_bindiff_panel {
            return;
        }
        let mut open = self.workstation.show_bindiff_panel;

        egui::Window::new("Structural Binary Diffing (BinDiff)")
            .open(&mut open)
            .default_width(680.0)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let idle = self.workstation.bindiff_job.is_none();
                    if ui
                        .add_enabled_ui(idle, |ui| primary(ui, "Compare with Second Binary…"))
                        .inner
                        .clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title("Choose binary revision to diff against")
                            .pick_file()
                    {
                        self.workstation.bindiff_other_title = Some(file_title(&path));
                        self.workstation.bindiff_selected = None;
                        self.workstation.bindiff_result = None;
                        let base = self.document.analysis.clone();
                        let ctx_clone = ctx.clone();
                        let (tx, rx) = mpsc::channel();
                        self.workstation.bindiff_job = Some(rx);
                        std::thread::spawn(move || {
                            let res =
                                Document::read(&path, Selection::default(), true, &mut |_| {})
                                    .map(|other| diff_analyses(&base, &other.analysis));
                            let _ = tx.send(res);
                            ctx_clone.request_repaint();
                        });
                    }
                    if let Some(name) = &self.workstation.bindiff_other_title {
                        small(ui, format!("{} vs {name}", self.document.title));
                    }
                    if self.workstation.bindiff_job.is_some() {
                        ui.spinner();
                        small(ui, "Comparing binaries in background…");
                    }
                });

                if let Some(Ok(diff)) = &self.workstation.bindiff_result {
                    ui.add_space(4.0);
                    if diff.partial {
                        small(ui, "Results cover only the loaded function bodies.");
                    }
                    ui.horizontal(|ui| {
                        mono(ui, format!("Identical: {}", diff.identical), palette().teal);
                        ui.separator();
                        mono(ui, format!("Modified: {}", diff.modified), palette().warm);
                        ui.separator();
                        mono(ui, format!("Added: {}", diff.added), palette().blue);
                        ui.separator();
                        mono(ui, format!("Removed: {}", diff.removed), palette().muted);
                        ui.separator();
                        ui.add(
                            TextEdit::singleline(&mut self.workstation.bindiff_filter)
                                .hint_text("Filter function…")
                                .desired_width(160.0),
                        );
                    });
                    ui.separator();
                    let query = self.workstation.bindiff_filter.trim().to_ascii_lowercase();
                    ScrollArea::vertical().max_height(190.0).show(ui, |ui| {
                        for (i, f) in diff.functions.iter().enumerate() {
                            let name = f
                                .before_name
                                .as_deref()
                                .or(f.after_name.as_deref())
                                .unwrap_or("?");
                            if !query.is_empty() && !name.to_ascii_lowercase().contains(&query) {
                                continue;
                            }
                            let badge = match f.status {
                                MatchStatus::Identical => "==",
                                MatchStatus::Modified => "~",
                                MatchStatus::Added => "+",
                                MatchStatus::Removed => "-",
                            };
                            let selected = self.workstation.bindiff_selected == Some(i);
                            if ui
                                .selectable_label(
                                    selected,
                                    format!("[{badge}] {name}  ({:.0}% sim)", f.similarity * 100.0),
                                )
                                .clicked()
                            {
                                self.workstation.bindiff_selected = Some(i);
                            }
                        }
                    });
                    if let Some(idx) = self.workstation.bindiff_selected
                        && let Some(func) = diff.functions.get(idx)
                        && !func.instruction_diff.is_empty()
                    {
                        ui.separator();
                        ui.label(RichText::new("Instruction Diff").strong());
                        ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                            for d in &func.instruction_diff {
                                let color = match d.op.as_str() {
                                    "+" => palette().teal,
                                    "-" => palette().warm,
                                    _ => palette().muted,
                                };
                                mono(
                                    ui,
                                    format!("{} {}  {}", d.op, address_text(d.address), d.text),
                                    color,
                                );
                            }
                        });
                    }
                } else if let Some(Err(e)) = &self.workstation.bindiff_result {
                    ui.label(RichText::new(e).color(palette().warm));
                }
            });
        self.workstation.show_bindiff_panel = open;
    }

    pub(super) fn firmware_forensics_window(&mut self, ctx: &Context) {
        if let Some(rx) = &self.workstation.extraction_job {
            match rx.try_recv() {
                Ok(tree) => {
                    self.workstation.extraction_tree = Some(tree);
                    self.workstation.extraction_job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.workstation.extraction_job = None;
                }
            }
        }
        if !self.workstation.show_firmware_forensics_panel {
            return;
        }
        let mut open = self.workstation.show_firmware_forensics_panel;
        let source = self.document.analysis.bytes.clone();
        let bytes = source.as_ref();
        let doc_title = self.document.title.clone();

        egui::Window::new("Firmware Extraction Tree, DTB & CMSIS-SVD")
            .open(&mut open)
            .default_width(640.0)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let idle = self.workstation.extraction_job.is_none();
                    if ui
                        .add_enabled_ui(idle, |ui| primary(ui, "Extract Recursive Tree"))
                        .inner
                        .clicked()
                    {
                        self.workstation.extraction_tree = None;
                        let bg_bytes = source.clone();
                        let bg_title = doc_title.clone();
                        let ctx_clone = ctx.clone();
                        let (tx, rx) = mpsc::channel();
                        self.workstation.extraction_job = Some(rx);
                        std::thread::spawn(move || {
                            let tree = extract_recursive(bg_title, &bg_bytes, 4, 16 * 1024 * 1024);
                            let _ = tx.send(tree);
                            ctx_clone.request_repaint();
                        });
                    }
                    if self.workstation.extraction_job.is_some() {
                        ui.spinner();
                        small(ui, "Extracting payloads…");
                    }
                    ui.label("DTB offset:");
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.dtb_offset_input)
                            .desired_width(80.0),
                    );
                    if ui.button("DTB -> DTS").clicked() {
                        let parsed = parse_hex_or_dec(&self.workstation.dtb_offset_input);
                        self.workstation.dts_output = Some(match parsed {
                            Ok(off) if off < bytes.len() => decompile_dtb_to_dts(&bytes[off..]),
                            Ok(_) => Err("Offset exceeds file length.".into()),
                            Err(e) => Err(e),
                        });
                    }
                    if ui.button("Load CMSIS-SVD XML…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title("Open ARM CMSIS-SVD file")
                            .add_filter("CMSIS-SVD XML", &["svd", "xml"])
                            .pick_file()
                    {
                        let res = std::fs::read_to_string(&path)
                            .map_err(|e| e.to_string())
                            .and_then(|xml| parse_cmsis_svd(&xml));
                        self.workstation.svd_map = Some(res);
                    }
                });
                ui.separator();
                ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    if let Some(tree) = &self.workstation.extraction_tree {
                        ui.label(
                            RichText::new(format!(
                                "Nodes: {} · Extracted: {} bytes (budget capped: {})",
                                tree.total_nodes, tree.total_extracted_bytes, tree.budget_reached
                            ))
                            .strong(),
                        );
                        draw_extraction_node(ui, &tree.root);
                    }
                    if let Some(dts) = &self.workstation.dts_output {
                        ui.separator();
                        match dts {
                            Ok(text) => {
                                ui.label(RichText::new("Decompiled DTS").strong());
                                mono(ui, text, palette().teal);
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(palette().warm));
                            }
                        }
                    }
                    if let Some(svd) = &self.workstation.svd_map {
                        ui.separator();
                        match svd {
                            Ok(map) => {
                                ui.label(
                                    RichText::new(format!(
                                        "SVD Device: {} ({} registers)",
                                        map.device_name,
                                        map.registers.len()
                                    ))
                                    .strong(),
                                );
                                for (addr, r) in map.registers.iter().take(60) {
                                    mono(
                                        ui,
                                        format!(
                                            "0x{addr:08X}  {}::{}  {}",
                                            r.peripheral, r.name, r.description
                                        ),
                                        palette().soft,
                                    );
                                }
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(palette().warm));
                            }
                        }
                    }
                });
            });
        self.workstation.show_firmware_forensics_panel = open;
    }

    pub(super) fn apply_script_mutations(&mut self, mutations: Vec<ScriptMutation>) -> usize {
        if mutations.is_empty() {
            return 0;
        }
        let mut applied = 0_usize;
        let mut sync_patches = false;
        let mut clear_decompile = false;
        let arch = self.document.analysis.layout.architecture;
        for mutation in mutations {
            match mutation {
                ScriptMutation::Rename { address, name } => {
                    let before = self
                        .annotations
                        .get(&address)
                        .filter(|e| !e.is_empty())
                        .cloned();
                    let entry = self.annotations.entry(address).or_default();
                    entry.label = name;
                    if entry.is_empty() {
                        self.annotations.remove(&address);
                    }
                    let after = self.annotations.get(&address).cloned();
                    self.undo_stack.push(UndoAction::SetAnnotation {
                        address,
                        before,
                        after,
                    });
                    applied += 1;
                }
                ScriptMutation::SetComment { address, note } => {
                    let before = self
                        .annotations
                        .get(&address)
                        .filter(|e| !e.is_empty())
                        .cloned();
                    let entry = self.annotations.entry(address).or_default();
                    entry.note = note;
                    if entry.is_empty() {
                        self.annotations.remove(&address);
                    }
                    let after = self.annotations.get(&address).cloned();
                    self.undo_stack.push(UndoAction::SetAnnotation {
                        address,
                        before,
                        after,
                    });
                    applied += 1;
                }
                ScriptMutation::SetBookmark {
                    address,
                    bookmarked,
                } => {
                    let before = self
                        .annotations
                        .get(&address)
                        .filter(|e| !e.is_empty())
                        .cloned();
                    let entry = self.annotations.entry(address).or_default();
                    entry.bookmarked = bookmarked;
                    if entry.is_empty() {
                        self.annotations.remove(&address);
                    }
                    let after = self.annotations.get(&address).cloned();
                    self.undo_stack.push(UndoAction::SetAnnotation {
                        address,
                        before,
                        after,
                    });
                    applied += 1;
                }
                ScriptMutation::PatchBytes {
                    file_offset,
                    address,
                    bytes,
                    description,
                } => {
                    if self
                        .patches
                        .record(
                            &self.original_bytes,
                            file_offset,
                            address,
                            bytes,
                            description,
                        )
                        .is_ok()
                    {
                        if let Some(patch) = self.patches.patches().last().cloned() {
                            self.undo_stack.push(UndoAction::AddPatch { patch });
                        }
                        sync_patches = true;
                        applied += 1;
                    }
                }
                ScriptMutation::PatchAsm { address, asm } => {
                    if let Ok(bytes) = zeus_arch::assemble_line(arch, address, &asm)
                        && let Some(off) = self.document.analysis.layout.file_offset(address)
                        && self
                            .patches
                            .record(
                                &self.original_bytes,
                                off,
                                Some(address),
                                bytes,
                                format!("script asm: {asm}"),
                            )
                            .is_ok()
                    {
                        if let Some(patch) = self.patches.patches().last().cloned() {
                            self.undo_stack.push(UndoAction::AddPatch { patch });
                        }
                        sync_patches = true;
                        applied += 1;
                    }
                }
                ScriptMutation::DefineTypes { c_header } => {
                    if self
                        .workstation
                        .type_library
                        .load_c_header(&c_header)
                        .is_ok()
                    {
                        clear_decompile = true;
                        applied += 1;
                    }
                }
                ScriptMutation::CreateFunction { address, name } => {
                    if Arc::make_mut(&mut self.document)
                        .analysis
                        .define_code(address, 512, name)
                    {
                        self.graph = None;
                        clear_decompile = true;
                        applied += 1;
                    }
                }
            }
        }
        if sync_patches {
            self.sync_live_patches();
        } else if clear_decompile {
            self.decompile_result.clear();
            self.decompile_job = None;
        }
        if applied > 0 {
            self.dirty = true;
        }
        applied
    }
}

fn draw_extraction_node(ui: &mut Ui, node: &ExtractionNode) {
    let label = format!(
        "{} [{}] ({} B @ 0x{:X}, sha={}…)",
        node.path,
        node.kind,
        node.size,
        node.source_offset,
        &node.sha256[..node.sha256.len().min(10)]
    );
    if node.children.is_empty() {
        mono(ui, label, palette().soft);
    } else {
        ui.collapsing(label, |ui| {
            for child in &node.children {
                draw_extraction_node(ui, child);
            }
        });
    }
}

fn parse_hex_or_dec(text: &str) -> Result<usize, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex value '{trimmed}'"))
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|_| format!("Invalid integer '{trimmed}'"))
    }
}

fn parse_u64_expr(text: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex '{trimmed}'"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer '{trimmed}'"))
    }
}

fn parse_regs(input: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut regs = BTreeMap::new();
    for pair in input.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("Expected reg=value in '{pair}'"))?;
        regs.insert(k.trim().to_owned(), parse_u64_expr(v)?);
    }
    Ok(regs)
}

fn parse_mem_seeds(input: &str) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut seeds = Vec::new();
    for item in input.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (addr_s, hex_s) = item
            .split_once(':')
            .ok_or_else(|| format!("Expected addr:hex in '{item}'"))?;
        let addr = parse_u64_expr(addr_s)?;
        let clean: String = hex_s.chars().filter(|c| !c.is_whitespace()).collect();
        if !clean.len().is_multiple_of(2) {
            return Err("Memory seed hex must have even digit count.".into());
        }
        let (pairs, _) = clean.as_bytes().as_chunks::<2>();
        let mut buf = Vec::with_capacity(pairs.len());
        for p in pairs {
            let s = std::str::from_utf8(p).map_err(|_| "Non-ASCII hex")?;
            let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'"))?;
            buf.push(b);
        }
        seeds.push((addr, buf));
    }
    Ok(seeds)
}

fn parse_taint_sources(input: &str) -> Vec<TaintSource> {
    input
        .split(',')
        .filter_map(|item| {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (loc, label) = trimmed.split_once('=').unwrap_or((trimmed, "taint"));
            Some(TaintSource {
                location: loc.trim().to_owned(),
                label: label.trim().to_owned(),
            })
        })
        .collect()
}
