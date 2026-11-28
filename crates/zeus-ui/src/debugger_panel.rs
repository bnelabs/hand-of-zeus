//! Pure-Rust Live Debugger Workstation Panel (Async GDB RSP Worker + Consent-Gated Native OS Attach).

use super::*;
use eframe::egui::{RichText, ScrollArea, TextEdit};
use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpStream;
use std::sync::mpsc;
use std::time::Duration;
use zeus_core::arch::{Architecture, Endian};
use zeus_dynamic::{
    BreakpointKind, CpuState, DumpDebugSession, GdbRspClient, NativeProcessHandle, QmpClient,
    RegisterDesc, StackFrame, TimeTravelSession, WatchHistoryHit, decode_g_packet, eval_watch_expr,
    native_platform_info, parse_target_xml_registers, unwind_backtrace,
};

enum GdbCmd {
    Disconnect,
    Step {
        arch: Architecture,
        endian: Endian,
        watches: Vec<String>,
    },
    Continue {
        arch: Architecture,
        endian: Endian,
        watches: Vec<String>,
    },
    RefreshAll {
        arch: Architecture,
        endian: Endian,
        watches: Vec<String>,
    },
    SelectThread {
        tid: u64,
        arch: Architecture,
        endian: Endian,
        watches: Vec<String>,
    },
    SetBreakpoint(u64),
    RemoveBreakpoint(u64),
    ReadMemory {
        addr: u64,
        len: usize,
    },
    WriteMemory {
        addr: u64,
        bytes: Vec<u8>,
    },
    EvalWatches {
        endian: Endian,
        watches: Vec<String>,
    },
}

enum GdbEvent {
    Connected {
        layout: Vec<RegisterDesc>,
        interrupt_stream: Option<TcpStream>,
        status: String,
    },
    ConnectFailed(String),
    Disconnected(String),
    StateUpdated {
        status: Option<String>,
        pc: Option<u64>,
        regs: BTreeMap<String, u64>,
        threads: Vec<u64>,
        frames: Vec<StackFrame>,
        watches: Vec<(String, Result<u64, String>)>,
    },
    WatchesUpdated(Vec<(String, Result<u64, String>)>),
    BreakpointSet(u64),
    BreakpointRemoved(u64),
    MemoryRead(u64, Vec<u8>),
    MemoryWritten(u64, usize),
    Error(String),
}

pub(super) struct LiveDebuggerState {
    pub open: bool,
    pub gdb_addr: String,
    pub gdb_endian_big: bool,
    pub gdb_connected: bool,
    pub gdb_running: bool,
    gdb_cmd_tx: Option<mpsc::Sender<GdbCmd>>,
    gdb_evt_rx: Option<mpsc::Receiver<GdbEvent>>,
    gdb_interrupt_stream: Option<TcpStream>,
    pub gdb_layout: Vec<RegisterDesc>,
    pub gdb_registers: BTreeMap<String, u64>,
    pub prev_gdb_registers: BTreeMap<String, u64>,
    pub gdb_pc: Option<u64>,
    pub gdb_threads: Vec<u64>,
    pub gdb_selected_thread: Option<u64>,
    pub gdb_frames: Vec<StackFrame>,
    pub gdb_watches: Vec<String>,
    pub gdb_watch_values: BTreeMap<String, Result<u64, String>>,
    pub gdb_watch_input: String,
    pub gdb_mem_addr: String,
    pub gdb_mem_len: String,
    pub gdb_mem_write_hex: String,
    pub gdb_mem_dump: Option<(u64, Vec<u8>)>,
    pub gdb_bp_input: String,
    pub gdb_breakpoints: BTreeSet<u64>,
    pub gdb_status: Option<String>,
    // Native OS attach & spawn
    pub native_pid_input: String,
    pub native_launch_path: String,
    pub native_launch_args: String,
    pub native_consent: bool,
    pub native_handle: Option<NativeProcessHandle>,
    pub native_threads: Vec<u32>,
    pub native_selected_thread: Option<u32>,
    pub native_regs: Option<CpuState>,
    pub native_frames: Vec<StackFrame>,
    pub native_bp_input: String,
    pub native_breakpoints: BTreeSet<u64>,
    pub native_mem_addr: String,
    pub native_mem_write_hex: String,
    pub native_mem_dump: Option<(u64, Vec<u8>)>,
    pub native_status: Option<String>,
    // M15: Offline Crash Dump, TTD & Hypervisor QMP
    pub dump_path: String,
    pub dump_session: Option<DumpDebugSession>,
    pub dump_mem_addr: String,
    pub dump_mem_preview: Option<(u64, Vec<u8>)>,
    pub dump_status: Option<String>,
    pub ttd_path: String,
    pub ttd_session: Option<TimeTravelSession>,
    pub ttd_watch_addr: String,
    pub ttd_watch_hits: Vec<WatchHistoryHit>,
    pub ttd_status: Option<String>,
    pub qmp_addr: String,
    pub qmp_status: Option<String>,
}

impl Default for LiveDebuggerState {
    fn default() -> Self {
        Self {
            open: false,
            gdb_addr: "127.0.0.1:1234".into(),
            gdb_endian_big: false,
            gdb_connected: false,
            gdb_running: false,
            gdb_cmd_tx: None,
            gdb_evt_rx: None,
            gdb_interrupt_stream: None,
            gdb_layout: Vec::new(),
            gdb_registers: BTreeMap::new(),
            prev_gdb_registers: BTreeMap::new(),
            gdb_pc: None,
            gdb_threads: Vec::new(),
            gdb_selected_thread: None,
            gdb_frames: Vec::new(),
            gdb_watches: Vec::new(),
            gdb_watch_values: BTreeMap::new(),
            gdb_watch_input: String::new(),
            gdb_mem_addr: "0x1000".into(),
            gdb_mem_len: "128".into(),
            gdb_mem_write_hex: String::new(),
            gdb_mem_dump: None,
            gdb_bp_input: String::new(),
            gdb_breakpoints: BTreeSet::new(),
            gdb_status: None,
            native_pid_input: String::new(),
            native_launch_path: String::new(),
            native_launch_args: String::new(),
            native_consent: false,
            native_handle: None,
            native_threads: Vec::new(),
            native_selected_thread: None,
            native_regs: None,
            native_frames: Vec::new(),
            native_bp_input: String::new(),
            native_breakpoints: BTreeSet::new(),
            native_mem_addr: "0x1000".into(),
            native_mem_write_hex: String::new(),
            native_mem_dump: None,
            native_status: None,
            dump_path: String::new(),
            dump_session: None,
            dump_mem_addr: "0x1000".into(),
            dump_mem_preview: None,
            dump_status: None,
            ttd_path: String::new(),
            ttd_session: None,
            ttd_watch_addr: "0x500000".into(),
            ttd_watch_hits: Vec::new(),
            ttd_status: None,
            qmp_addr: "127.0.0.1:4444".into(),
            qmp_status: None,
        }
    }
}

impl LiveDebuggerState {
    pub(super) fn active_pc(&self) -> Option<u64> {
        self.gdb_pc
            .or_else(|| self.native_regs.as_ref().map(|r| r.pc))
            .or_else(|| self.ttd_session.as_ref().map(TimeTravelSession::current_pc))
    }

    pub(super) fn has_breakpoint_at(&self, addr: u64) -> bool {
        self.gdb_breakpoints.contains(&addr) || self.native_breakpoints.contains(&addr)
    }

    fn send_cmd(&mut self, cmd: GdbCmd) {
        if let Some(tx) = &self.gdb_cmd_tx {
            let _ = tx.send(cmd);
        }
    }

    fn start_gdb_connect(
        &mut self,
        ctx: &Context,
        target: String,
        arch: Architecture,
        endian: Endian,
    ) {
        let (cmd_tx, cmd_rx) = mpsc::channel::<GdbCmd>();
        let (evt_tx, evt_rx) = mpsc::channel::<GdbEvent>();
        let watches = self.gdb_watches.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let mut client = match GdbRspClient::connect(target.trim(), Duration::from_secs(3)) {
                Ok(c) => c,
                Err(e) => {
                    let _ = evt_tx.send(GdbEvent::ConnectFailed(e));
                    ctx_clone.request_repaint();
                    return;
                }
            };
            let _ = client.query_supported();
            let layout = client
                .read_target_xml()
                .and_then(|xml| parse_target_xml_registers(&xml))
                .unwrap_or_default();
            let interrupt_stream = client.clone_interrupt_stream().ok();
            let _ = evt_tx.send(GdbEvent::Connected {
                layout: layout.clone(),
                interrupt_stream,
                status: format!("Connected to {target}."),
            });
            ctx_clone.request_repaint();

            let snap = collect_gdb_state(&mut client, &layout, arch, endian, &watches, None);
            let _ = evt_tx.send(snap);
            ctx_clone.request_repaint();

            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    GdbCmd::Disconnect => {
                        let _ = client.detach();
                        let _ = evt_tx.send(GdbEvent::Disconnected("Disconnected.".into()));
                        ctx_clone.request_repaint();
                        break;
                    }
                    GdbCmd::Step {
                        arch,
                        endian,
                        watches,
                    } => match client.single_step() {
                        Ok(stop) => {
                            let ev = collect_gdb_state(
                                &mut client,
                                &layout,
                                arch,
                                endian,
                                &watches,
                                Some(format!("Step stop: {stop:?}")),
                            );
                            let _ = evt_tx.send(ev);
                        }
                        Err(e) => {
                            let _ = evt_tx.send(GdbEvent::Error(e));
                        }
                    },
                    GdbCmd::Continue {
                        arch,
                        endian,
                        watches,
                    } => {
                        client.set_read_timeout(Some(Duration::from_secs(300)));
                        let res = client.continue_exec();
                        client.set_read_timeout(Some(Duration::from_secs(3)));
                        match res {
                            Ok(stop) => {
                                let ev = collect_gdb_state(
                                    &mut client,
                                    &layout,
                                    arch,
                                    endian,
                                    &watches,
                                    Some(format!("Continue stop: {stop:?}")),
                                );
                                let _ = evt_tx.send(ev);
                            }
                            Err(e) => {
                                let _ = evt_tx.send(GdbEvent::Error(e));
                            }
                        }
                    }
                    GdbCmd::RefreshAll {
                        arch,
                        endian,
                        watches,
                    } => {
                        let ev = collect_gdb_state(
                            &mut client,
                            &layout,
                            arch,
                            endian,
                            &watches,
                            Some("Refreshed state.".into()),
                        );
                        let _ = evt_tx.send(ev);
                    }
                    GdbCmd::SelectThread {
                        tid,
                        arch,
                        endian,
                        watches,
                    } => match client.select_thread(tid) {
                        Ok(()) => {
                            let ev = collect_gdb_state(
                                &mut client,
                                &layout,
                                arch,
                                endian,
                                &watches,
                                Some(format!("Switched to thread 0x{tid:x}.")),
                            );
                            let _ = evt_tx.send(ev);
                        }
                        Err(e) => {
                            let _ = evt_tx.send(GdbEvent::Error(e));
                        }
                    },
                    GdbCmd::SetBreakpoint(addr) => {
                        match client.insert_breakpoint(BreakpointKind::Software, addr, 4) {
                            Ok(()) => {
                                let _ = evt_tx.send(GdbEvent::BreakpointSet(addr));
                            }
                            Err(e) => {
                                let _ = evt_tx.send(GdbEvent::Error(e));
                            }
                        }
                    }
                    GdbCmd::RemoveBreakpoint(addr) => {
                        match client.remove_breakpoint(BreakpointKind::Software, addr, 4) {
                            Ok(()) => {
                                let _ = evt_tx.send(GdbEvent::BreakpointRemoved(addr));
                            }
                            Err(e) => {
                                let _ = evt_tx.send(e_to_err(e));
                            }
                        }
                    }
                    GdbCmd::ReadMemory { addr, len } => match client.read_memory(addr, len) {
                        Ok(bytes) => {
                            let _ = evt_tx.send(GdbEvent::MemoryRead(addr, bytes));
                        }
                        Err(e) => {
                            let _ = evt_tx.send(GdbEvent::Error(e));
                        }
                    },
                    GdbCmd::WriteMemory { addr, bytes } => {
                        match client.write_memory(addr, &bytes) {
                            Ok(()) => {
                                let len = bytes.len();
                                let _ = evt_tx.send(GdbEvent::MemoryWritten(addr, len));
                                if let Ok(fresh) = client.read_memory(addr, len.max(64)) {
                                    let _ = evt_tx.send(GdbEvent::MemoryRead(addr, fresh));
                                }
                            }
                            Err(e) => {
                                let _ = evt_tx.send(GdbEvent::Error(e));
                            }
                        }
                    }
                    GdbCmd::EvalWatches { endian, watches } => {
                        let (regs, pc) = read_regs_map(&mut client, &layout, endian)
                            .unwrap_or_else(|_| (BTreeMap::new(), 0));
                        let evaluated = watches
                            .into_iter()
                            .map(|expr| {
                                let res = eval_watch_expr(
                                    &expr,
                                    &regs,
                                    pc,
                                    |a, l| client.read_memory(a, l),
                                    endian,
                                );
                                (expr, res)
                            })
                            .collect();
                        let _ = evt_tx.send(GdbEvent::WatchesUpdated(evaluated));
                    }
                }
                ctx_clone.request_repaint();
            }
        });

        self.gdb_cmd_tx = Some(cmd_tx);
        self.gdb_evt_rx = Some(evt_rx);
        self.gdb_status = Some("Connecting to GDB RSP stub…".into());
    }

    fn poll_gdb_events(&mut self, analysis: &Analysis) {
        let Some(rx) = self.gdb_evt_rx.take() else {
            return;
        };
        let mut keep_rx = true;
        loop {
            match rx.try_recv() {
                Ok(evt) => match evt {
                    GdbEvent::Connected {
                        layout,
                        interrupt_stream,
                        status,
                    } => {
                        self.gdb_connected = true;
                        self.gdb_running = false;
                        self.gdb_layout = layout;
                        self.gdb_interrupt_stream = interrupt_stream;
                        self.gdb_status = Some(status);
                    }
                    GdbEvent::ConnectFailed(err) | GdbEvent::Disconnected(err) => {
                        self.gdb_connected = false;
                        self.gdb_running = false;
                        self.gdb_cmd_tx = None;
                        self.gdb_interrupt_stream = None;
                        self.gdb_status = Some(err);
                        keep_rx = false;
                        break;
                    }
                    GdbEvent::StateUpdated {
                        status,
                        pc,
                        regs,
                        threads,
                        mut frames,
                        watches,
                    } => {
                        self.gdb_running = false;
                        if let Some(msg) = status {
                            self.gdb_status = Some(msg);
                        }
                        self.prev_gdb_registers = self.gdb_registers.clone();
                        self.gdb_pc = pc;
                        self.gdb_registers = regs;
                        self.gdb_threads = threads;
                        if self.gdb_selected_thread.is_none() {
                            self.gdb_selected_thread = self.gdb_threads.first().copied();
                        }
                        for f in &mut frames {
                            if f.symbol.is_none()
                                && let Some(sym) = analysis.display_name(f.pc)
                            {
                                f.symbol = Some(sym.to_owned());
                            }
                        }
                        self.gdb_frames = frames;
                        for (w, r) in watches {
                            self.gdb_watch_values.insert(w, r);
                        }
                    }
                    GdbEvent::WatchesUpdated(watches) => {
                        for (w, r) in watches {
                            self.gdb_watch_values.insert(w, r);
                        }
                    }
                    GdbEvent::BreakpointSet(addr) => {
                        self.gdb_breakpoints.insert(addr);
                        self.gdb_status = Some(format!("Inserted SW breakpoint at 0x{addr:X}"));
                    }
                    GdbEvent::BreakpointRemoved(addr) => {
                        self.gdb_breakpoints.remove(&addr);
                        self.gdb_status = Some(format!("Removed SW breakpoint at 0x{addr:X}"));
                    }
                    GdbEvent::MemoryRead(addr, bytes) => {
                        self.gdb_mem_dump = Some((addr, bytes));
                    }
                    GdbEvent::MemoryWritten(addr, len) => {
                        self.gdb_status = Some(format!("Wrote {len} byte(s) at 0x{addr:X}"));
                    }
                    GdbEvent::Error(e) => {
                        self.gdb_running = false;
                        self.gdb_status = Some(e);
                    }
                },
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.gdb_connected = false;
                    self.gdb_running = false;
                    self.gdb_cmd_tx = None;
                    self.gdb_interrupt_stream = None;
                    keep_rx = false;
                    break;
                }
            }
        }
        if keep_rx {
            self.gdb_evt_rx = Some(rx);
        }
    }
}

fn e_to_err(e: String) -> GdbEvent {
    GdbEvent::Error(e)
}

fn read_regs_map(
    client: &mut GdbRspClient,
    layout: &[RegisterDesc],
    endian: Endian,
) -> Result<(BTreeMap<String, u64>, u64), String> {
    let raw = client.read_registers()?;
    if !layout.is_empty() {
        let state = decode_g_packet(&raw, layout, endian);
        Ok((state.registers, state.pc))
    } else {
        let mut map = BTreeMap::new();
        for (idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
            let val = if endian == Endian::Big {
                u64::from_be_bytes(*chunk)
            } else {
                u64::from_le_bytes(*chunk)
            };
            map.insert(format!("r{idx}"), val);
        }
        Ok((map, 0))
    }
}

fn collect_gdb_state(
    client: &mut GdbRspClient,
    layout: &[RegisterDesc],
    arch: Architecture,
    endian: Endian,
    watches: &[String],
    status: Option<String>,
) -> GdbEvent {
    match read_regs_map(client, layout, endian) {
        Ok((regs, pc_raw)) => {
            let pc = (pc_raw != 0).then_some(pc_raw);
            let threads = client.list_threads().unwrap_or_default();
            let frames = unwind_backtrace(
                |a, l| client.read_memory(a, l),
                &regs,
                pc_raw,
                arch,
                endian,
                None,
                16,
            );
            let evals = watches
                .iter()
                .map(|expr| {
                    let res = eval_watch_expr(
                        expr,
                        &regs,
                        pc_raw,
                        |a, l| client.read_memory(a, l),
                        endian,
                    );
                    (expr.clone(), res)
                })
                .collect();
            GdbEvent::StateUpdated {
                status,
                pc,
                regs,
                threads,
                frames,
                watches: evals,
            }
        }
        Err(e) => GdbEvent::Error(status.map_or(e.clone(), |s| format!("{s} ({e})"))),
    }
}

impl Zeus {
    pub(super) fn live_debugger_window(&mut self, ctx: &Context) {
        if !self.workstation.live_debugger.open {
            return;
        }
        let mut open = self.workstation.live_debugger.open;
        let selected_addr = self.address;
        let arch = self.document.analysis.layout.architecture;
        let default_endian = if self.document.analysis.layout.endian == Endian::Big {
            Endian::Big
        } else {
            Endian::Little
        };
        let mut jump_to: Option<u64> = None;

        self.workstation
            .live_debugger
            .poll_gdb_events(&self.document.analysis);

        egui::Window::new("Live Debugger (GDB RSP & Native OS)")
            .open(&mut open)
            .default_width(680.0)
            .default_height(560.0)
            .show(ctx, |ui| {
                let info = native_platform_info();
                small(
                    ui,
                    format!(
                        "Host: {} · Native backend: {} (zero external gdb/lldb binaries)",
                        info.os, info.backend
                    ),
                );
                ui.separator();

                let dbg = &mut self.workstation.live_debugger;
                let endian = if dbg.gdb_endian_big {
                    Endian::Big
                } else {
                    default_endian
                };

                egui::CollapsingHeader::new(
                    RichText::new("GDB Remote Serial Protocol (Async TCP Worker)").strong(),
                )
                .default_open(true)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Stub:");
                        ui.add(
                            TextEdit::singleline(&mut dbg.gdb_addr)
                                .desired_width(170.0)
                                .hint_text("127.0.0.1:1234"),
                        );
                        ui.checkbox(&mut dbg.gdb_endian_big, "Big-endian");
                        if !dbg.gdb_connected && dbg.gdb_cmd_tx.is_none() {
                            if primary(ui, "Connect").clicked() {
                                let target = dbg.gdb_addr.clone();
                                dbg.start_gdb_connect(ctx, target, arch, endian);
                            }
                        } else if ui.button("Disconnect").clicked() {
                            if dbg.gdb_running
                                && let Some(stream) = dbg.gdb_interrupt_stream.as_mut()
                            {
                                let _ = GdbRspClient::send_interrupt_on(stream);
                            }
                            dbg.send_cmd(GdbCmd::Disconnect);
                        }
                    });

                    if dbg.gdb_connected {
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(!dbg.gdb_running, egui::Button::new("Step (s)"))
                                .clicked()
                            {
                                let watches = dbg.gdb_watches.clone();
                                dbg.send_cmd(GdbCmd::Step {
                                    arch,
                                    endian,
                                    watches,
                                });
                            }
                            if ui
                                .add_enabled(!dbg.gdb_running, egui::Button::new("Continue (c)"))
                                .clicked()
                            {
                                dbg.gdb_running = true;
                                dbg.gdb_status = Some("Target running (Continue)…".into());
                                let watches = dbg.gdb_watches.clone();
                                dbg.send_cmd(GdbCmd::Continue {
                                    arch,
                                    endian,
                                    watches,
                                });
                            }
                            if ui.button("Interrupt").clicked()
                                && let Some(stream) = dbg.gdb_interrupt_stream.as_mut()
                            {
                                if let Err(e) = GdbRspClient::send_interrupt_on(stream) {
                                    dbg.gdb_status = Some(e);
                                } else {
                                    dbg.gdb_status = Some("Sent async break (0x03)…".into());
                                }
                            }
                            if ui
                                .add_enabled(!dbg.gdb_running, egui::Button::new("Refresh"))
                                .clicked()
                            {
                                let watches = dbg.gdb_watches.clone();
                                dbg.send_cmd(GdbCmd::RefreshAll {
                                    arch,
                                    endian,
                                    watches,
                                });
                            }
                            if let Some(pc) = dbg.gdb_pc
                                && ui.button("Jump to PC").clicked()
                            {
                                jump_to = Some(pc);
                            }
                            if !dbg.gdb_threads.is_empty() {
                                ui.label("Thread:");
                                let sel_label = dbg
                                    .gdb_selected_thread
                                    .map_or_else(|| "auto".into(), |t| format!("0x{t:x}"));
                                let mut picked_tid: Option<u64> = None;
                                egui::ComboBox::from_id_salt("gdb-thread-select")
                                    .selected_text(sel_label)
                                    .width(84.0)
                                    .show_ui(ui, |ui| {
                                        for &tid in &dbg.gdb_threads {
                                            if ui
                                                .selectable_label(
                                                    dbg.gdb_selected_thread == Some(tid),
                                                    format!("0x{tid:x}"),
                                                )
                                                .clicked()
                                            {
                                                picked_tid = Some(tid);
                                            }
                                        }
                                    });
                                if let Some(tid) = picked_tid {
                                    dbg.gdb_selected_thread = Some(tid);
                                    let watches = dbg.gdb_watches.clone();
                                    dbg.send_cmd(GdbCmd::SelectThread {
                                        tid,
                                        arch,
                                        endian,
                                        watches,
                                    });
                                }
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.label("BP:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_bp_input)
                                    .desired_width(120.0)
                                    .hint_text(format!("0x{selected_addr:X}")),
                            );
                            if ui.button("Set BP").clicked() {
                                let target =
                                    parse_hex_opt(&dbg.gdb_bp_input).unwrap_or(selected_addr);
                                dbg.send_cmd(GdbCmd::SetBreakpoint(target));
                            }
                            if ui.button("Clear BP").clicked() {
                                let target =
                                    parse_hex_opt(&dbg.gdb_bp_input).unwrap_or(selected_addr);
                                dbg.send_cmd(GdbCmd::RemoveBreakpoint(target));
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.label("Mem:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_mem_addr).desired_width(110.0),
                            );
                            ui.add(TextEdit::singleline(&mut dbg.gdb_mem_len).desired_width(48.0));
                            if ui.button("Read").clicked()
                                && let Some(addr) = parse_hex_opt(&dbg.gdb_mem_addr)
                            {
                                let len = dbg
                                    .gdb_mem_len
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(64)
                                    .clamp(1, 1024);
                                dbg.send_cmd(GdbCmd::ReadMemory { addr, len });
                            }
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_mem_write_hex)
                                    .desired_width(130.0)
                                    .hint_text("hex bytes e.g. 90 90"),
                            );
                            if ui.button("Write").clicked()
                                && let Some(addr) = parse_hex_opt(&dbg.gdb_mem_addr)
                            {
                                match parse_hex_bytes(&dbg.gdb_mem_write_hex) {
                                    Ok(bytes) if !bytes.is_empty() => {
                                        dbg.send_cmd(GdbCmd::WriteMemory { addr, bytes });
                                    }
                                    Ok(_) => {
                                        dbg.gdb_status = Some("Enter hex bytes to write.".into())
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                        });
                    }

                    if let Some(msg) = &dbg.gdb_status {
                        ui.horizontal(|ui| {
                            if dbg.gdb_running {
                                ui.spinner();
                            }
                            small(ui, msg);
                        });
                    }

                    if !dbg.gdb_frames.is_empty() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Callstack (click frame to jump):")
                                .small()
                                .strong(),
                        );
                        ScrollArea::vertical()
                            .id_salt("gdb-callstack")
                            .max_height(88.0)
                            .show(ui, |ui| {
                                for f in &dbg.gdb_frames {
                                    let label = match &f.symbol {
                                        Some(s) => format!("#{}  0x{:X}  {s}", f.index, f.pc),
                                        None => {
                                            format!("#{}  0x{:X}  (fp 0x{:X})", f.index, f.pc, f.fp)
                                        }
                                    };
                                    if ui
                                        .link(RichText::new(label).monospace().size(11.0))
                                        .clicked()
                                    {
                                        jump_to = Some(f.pc);
                                    }
                                }
                            });
                    }

                    if dbg.gdb_connected {
                        ui.horizontal(|ui| {
                            ui.label("Watch:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_watch_input)
                                    .desired_width(180.0)
                                    .hint_text("x0, fp-0x10, *(uint32_t*)(x0)"),
                            );
                            if ui.button("+ Watch").clicked() {
                                let expr = dbg.gdb_watch_input.trim().to_owned();
                                if !expr.is_empty() {
                                    if !dbg.gdb_watches.contains(&expr) {
                                        dbg.gdb_watches.push(expr);
                                    }
                                    dbg.gdb_watch_input.clear();
                                    let watches = dbg.gdb_watches.clone();
                                    dbg.send_cmd(GdbCmd::EvalWatches { endian, watches });
                                }
                            }
                        });
                        let mut remove_watch: Option<usize> = None;
                        for (idx, expr) in dbg.gdb_watches.iter().enumerate() {
                            ui.horizontal(|ui| {
                                let res_text = match dbg.gdb_watch_values.get(expr) {
                                    Some(Ok(v)) => format!("0x{v:X} ({v})"),
                                    Some(Err(e)) => e.clone(),
                                    None => "pending…".into(),
                                };
                                mono(ui, format!("{expr} = {res_text}"), palette().soft);
                                if ui.small_button("×").clicked() {
                                    remove_watch = Some(idx);
                                }
                            });
                        }
                        if let Some(i) = remove_watch {
                            let removed = dbg.gdb_watches.remove(i);
                            dbg.gdb_watch_values.remove(&removed);
                        }
                    }

                    if !dbg.gdb_registers.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("gdb-regs")
                            .max_height(130.0)
                            .show(ui, |ui| {
                                egui::Grid::new("gdb-reg-grid")
                                    .num_columns(3)
                                    .show(ui, |ui| {
                                        for (col, (name, val)) in
                                            dbg.gdb_registers.iter().enumerate()
                                        {
                                            let changed =
                                                dbg.prev_gdb_registers.get(name) != Some(val);
                                            let color = if changed {
                                                palette().accent
                                            } else {
                                                palette().fg
                                            };
                                            ui.colored_label(
                                                color,
                                                RichText::new(format!("{name:6} = 0x{val:016X}"))
                                                    .monospace(),
                                            );
                                            if col % 3 == 2 {
                                                ui.end_row();
                                            }
                                        }
                                    });
                            });
                    }
                    if let Some((base, bytes)) = &dbg.gdb_mem_dump {
                        render_hex_preview(ui, *base, bytes);
                    }
                });

                ui.separator();

                egui::CollapsingHeader::new(
                    RichText::new("Native OS Process Debugger (Consent-Gated)").strong(),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.checkbox(
                        &mut dbg.native_consent,
                        "I explicitly confirm attaching to / launching this live OS process",
                    );
                    if dbg.native_handle.is_none() {
                        ui.horizontal(|ui| {
                            ui.label("PID:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_pid_input)
                                    .desired_width(90.0)
                                    .hint_text("12345"),
                            );
                            if ui
                                .add_enabled(dbg.native_consent, egui::Button::new("Attach PID"))
                                .clicked()
                            {
                                match dbg.native_pid_input.trim().parse::<u32>() {
                                    Ok(pid) => {
                                        match NativeProcessHandle::attach(pid, dbg.native_consent) {
                                            Ok(h) => {
                                                dbg.native_threads =
                                                    h.threads().unwrap_or_default();
                                                dbg.native_selected_thread =
                                                    dbg.native_threads.first().copied();
                                                dbg.native_regs = h.read_registers().ok();
                                                dbg.native_frames = h
                                                    .backtrace(Some(&self.document.analysis))
                                                    .unwrap_or_default();
                                                dbg.native_status = Some(format!(
                                                    "Attached to PID {pid} ({} threads).",
                                                    dbg.native_threads.len()
                                                ));
                                                dbg.native_handle = Some(h);
                                            }
                                            Err(e) => dbg.native_status = Some(e),
                                        }
                                    }
                                    Err(_) => dbg.native_status = Some("Invalid PID.".into()),
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Launch:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_launch_path)
                                    .desired_width(180.0)
                                    .hint_text("/path/to/target"),
                            );
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_launch_args)
                                    .desired_width(130.0)
                                    .hint_text("arg1 arg2"),
                            );
                            if ui
                                .add_enabled(dbg.native_consent, egui::Button::new("Spawn & Trace"))
                                .clicked()
                            {
                                let launch_args: Vec<String> = dbg
                                    .native_launch_args
                                    .split_whitespace()
                                    .map(str::to_owned)
                                    .collect();
                                match NativeProcessHandle::spawn_traced(
                                    &dbg.native_launch_path,
                                    &launch_args,
                                    dbg.native_consent,
                                ) {
                                    Ok(h) => {
                                        let pid = h.pid();
                                        dbg.native_threads = h.threads().unwrap_or_default();
                                        dbg.native_selected_thread =
                                            dbg.native_threads.first().copied();
                                        dbg.native_regs = h.read_registers().ok();
                                        dbg.native_frames = h
                                            .backtrace(Some(&self.document.analysis))
                                            .unwrap_or_default();
                                        dbg.native_status = Some(format!(
                                            "Spawned & attached PID {pid} ({} threads).",
                                            dbg.native_threads.len()
                                        ));
                                        dbg.native_handle = Some(h);
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                        });
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Suspend").clicked()
                                && let Some(h) = &dbg.native_handle
                            {
                                dbg.native_status = Some(match h.suspend() {
                                    Ok(()) => "Suspended.".into(),
                                    Err(e) => e,
                                });
                            }
                            if ui.button("Resume").clicked()
                                && let Some(h) = &dbg.native_handle
                            {
                                dbg.native_status = Some(match h.resume() {
                                    Ok(()) => "Resumed.".into(),
                                    Err(e) => e,
                                });
                            }
                            if ui.button("Step").clicked()
                                && let Some(h) = &mut dbg.native_handle
                            {
                                match h.single_step() {
                                    Ok(regs) => {
                                        dbg.native_frames = h
                                            .backtrace(Some(&self.document.analysis))
                                            .unwrap_or_default();
                                        dbg.native_regs = Some(regs);
                                        dbg.native_status = Some("Single-step completed.".into());
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            if ui.button("Refresh Regs").clicked()
                                && let Some(h) = &dbg.native_handle
                            {
                                dbg.native_threads = h.threads().unwrap_or_default();
                                match h.read_registers_for_thread(dbg.native_selected_thread) {
                                    Ok(regs) => {
                                        dbg.native_regs = Some(regs);
                                        dbg.native_frames = h
                                            .backtrace(Some(&self.document.analysis))
                                            .unwrap_or_default();
                                        dbg.native_status = Some("Read live OS registers.".into());
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            if !dbg.native_threads.is_empty() {
                                let label = dbg
                                    .native_selected_thread
                                    .map_or_else(|| "thr".into(), |t| format!("T:{t:x}"));
                                let mut picked = None;
                                egui::ComboBox::from_id_salt("native-thread-select")
                                    .selected_text(label)
                                    .width(84.0)
                                    .show_ui(ui, |ui| {
                                        for &tid in &dbg.native_threads {
                                            if ui
                                                .selectable_label(
                                                    dbg.native_selected_thread == Some(tid),
                                                    format!("0x{tid:x}"),
                                                )
                                                .clicked()
                                            {
                                                picked = Some(tid);
                                            }
                                        }
                                    });
                                if let Some(tid) = picked {
                                    dbg.native_selected_thread = Some(tid);
                                    if let Some(h) = &dbg.native_handle
                                        && let Ok(regs) = h.read_registers_for_thread(Some(tid))
                                    {
                                        dbg.native_regs = Some(regs);
                                    }
                                }
                            }
                            if ui.button("Detach").clicked()
                                && let Some(h) = dbg.native_handle.take()
                            {
                                let _ = h.detach();
                                dbg.native_breakpoints.clear();
                                dbg.native_frames.clear();
                                dbg.native_status = Some("Detached.".into());
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("SW BP:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_bp_input)
                                    .desired_width(120.0)
                                    .hint_text(format!("0x{selected_addr:X}")),
                            );
                            if ui.button("Set BP").clicked()
                                && let Some(h) = &mut dbg.native_handle
                            {
                                let target =
                                    parse_hex_opt(&dbg.native_bp_input).unwrap_or(selected_addr);
                                match h.set_software_breakpoint(target) {
                                    Ok(()) => {
                                        dbg.native_breakpoints.insert(target);
                                        dbg.native_status =
                                            Some(format!("Set native BP at 0x{target:X}"));
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            if ui.button("Clear BP").clicked()
                                && let Some(h) = &mut dbg.native_handle
                            {
                                let target =
                                    parse_hex_opt(&dbg.native_bp_input).unwrap_or(selected_addr);
                                match h.remove_software_breakpoint(target) {
                                    Ok(()) => {
                                        dbg.native_breakpoints.remove(&target);
                                        dbg.native_status =
                                            Some(format!("Cleared native BP at 0x{target:X}"));
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            if ui.button("HW Exec").clicked()
                                && let Some(h) = &mut dbg.native_handle
                            {
                                let target =
                                    parse_hex_opt(&dbg.native_bp_input).unwrap_or(selected_addr);
                                dbg.native_status = Some(
                                    match h.set_hardware_breakpoint(
                                        0,
                                        target,
                                        BreakpointKind::HardwareExec,
                                        4,
                                    ) {
                                        Ok(()) => format!("Armed HW Exec BP0 at 0x{target:X}"),
                                        Err(e) => e,
                                    },
                                );
                            }
                            if ui.button("Watch W").clicked()
                                && let Some(h) = &mut dbg.native_handle
                            {
                                let target =
                                    parse_hex_opt(&dbg.native_bp_input).unwrap_or(selected_addr);
                                dbg.native_status = Some(
                                    match h.set_hardware_breakpoint(
                                        1,
                                        target,
                                        BreakpointKind::WatchWrite,
                                        4,
                                    ) {
                                        Ok(()) => {
                                            format!("Armed HW WatchWrite BP1 at 0x{target:X}")
                                        }
                                        Err(e) => e,
                                    },
                                );
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Mem:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_mem_addr).desired_width(120.0),
                            );
                            if ui.button("Read 64B").clicked()
                                && let Some(h) = &dbg.native_handle
                                && let Some(addr) = parse_hex_opt(&dbg.native_mem_addr)
                            {
                                match h.read_memory(addr, 64) {
                                    Ok(bytes) => dbg.native_mem_dump = Some((addr, bytes)),
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_mem_write_hex)
                                    .desired_width(130.0)
                                    .hint_text("hex bytes"),
                            );
                            if ui.button("Write").clicked()
                                && let Some(h) = &dbg.native_handle
                                && let Some(addr) = parse_hex_opt(&dbg.native_mem_addr)
                            {
                                match parse_hex_bytes(&dbg.native_mem_write_hex) {
                                    Ok(bytes) if !bytes.is_empty() => {
                                        match h.write_memory(addr, &bytes) {
                                            Ok(()) => {
                                                dbg.native_status = Some(format!(
                                                    "Wrote {} byte(s) at 0x{addr:X}",
                                                    bytes.len()
                                                ));
                                            }
                                            Err(e) => dbg.native_status = Some(e),
                                        }
                                    }
                                    Ok(_) => dbg.native_status = Some("Enter hex bytes.".into()),
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                        });
                    }
                    if let Some(msg) = &dbg.native_status {
                        small(ui, msg);
                    }
                    if !dbg.native_frames.is_empty() {
                        ui.label(RichText::new("Native Callstack:").small().strong());
                        for f in &dbg.native_frames {
                            let label = match &f.symbol {
                                Some(s) => format!("#{}  0x{:X}  {s}", f.index, f.pc),
                                None => format!("#{}  0x{:X}", f.index, f.pc),
                            };
                            if ui
                                .link(RichText::new(label).monospace().size(11.0))
                                .clicked()
                            {
                                jump_to = Some(f.pc);
                            }
                        }
                    }
                    if let Some(regs) = &dbg.native_regs {
                        small(
                            ui,
                            format!("PC = 0x{:X} ({} registers)", regs.pc, regs.registers.len()),
                        );
                    }
                    if let Some((base, bytes)) = &dbg.native_mem_dump {
                        render_hex_preview(ui, *base, bytes);
                    }
                });

                ui.separator();

                egui::CollapsingHeader::new(
                    RichText::new("Offline Crash Dump (.dmp / PAGEDU64)").strong(),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Dump:");
                        ui.add(
                            TextEdit::singleline(&mut dbg.dump_path)
                                .desired_width(240.0)
                                .hint_text("/path/to/crash.dmp"),
                        );
                        if ui.button("Open .dmp").clicked() {
                            match zeus_core::read_bounded_file(std::path::Path::new(
                                dbg.dump_path.trim(),
                            ))
                            .and_then(DumpDebugSession::open)
                            {
                                Ok(sess) => {
                                    let d = sess.dump();
                                    dbg.dump_status = Some(format!(
                                        "{:?} ({}, {} modules, {} threads)",
                                        d.kind,
                                        d.architecture.label(),
                                        d.modules.len(),
                                        d.threads.len()
                                    ));
                                    dbg.dump_session = Some(sess);
                                }
                                Err(e) => dbg.dump_status = Some(e),
                            }
                        }
                    });
                    if let Some(msg) = &dbg.dump_status {
                        small(ui, msg);
                    }
                    if let Some(sess) = &dbg.dump_session {
                        let d = sess.dump();
                        if let Some(exc) = &d.exception {
                            mono(
                                ui,
                                format!(
                                    "Exception 0x{:08X} @ 0x{:X} (TID {})",
                                    exc.code, exc.address, exc.thread_id
                                ),
                                palette().accent,
                            );
                        }
                        if let Some(kern) = &d.kernel {
                            mono(
                                ui,
                                format!(
                                    "BugCheck 0x{:08X} CR3=0x{:X}",
                                    kern.code, kern.directory_table_base
                                ),
                                palette().accent,
                            );
                        }
                        ui.horizontal(|ui| {
                            ui.label("VA:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.dump_mem_addr).desired_width(130.0),
                            );
                            if ui.button("Read 64B").clicked()
                                && let Some(va) = parse_hex_opt(&dbg.dump_mem_addr)
                            {
                                match sess.read_memory(va, 64) {
                                    Ok(bytes) => dbg.dump_mem_preview = Some((va, bytes)),
                                    Err(e) => dbg.dump_status = Some(e),
                                }
                            }
                        });
                        if let Some((base, bytes)) = &dbg.dump_mem_preview {
                            render_hex_preview(ui, *base, bytes);
                        }
                    }
                });

                ui.separator();

                egui::CollapsingHeader::new(
                    RichText::new("Time-Travel Debugging (TTD / Intel PT / CoreSight)").strong(),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Trace:");
                        ui.add(
                            TextEdit::singleline(&mut dbg.ttd_path)
                                .desired_width(220.0)
                                .hint_text("/path/to/trace.hztt|.json"),
                        );
                        if ui.button("Load TTD").clicked() {
                            match std::fs::read(dbg.ttd_path.trim())
                                .map_err(|e| e.to_string())
                                .and_then(|bytes| {
                                    if bytes.starts_with(&zeus_dynamic::HZTT_MAGIC) {
                                        zeus_dynamic::TtdTrace::decode_hztt(&bytes)
                                    } else {
                                        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
                                    }
                                }) {
                                Ok(trace) => {
                                    dbg.ttd_status = Some(format!(
                                        "Loaded TTD '{}' ({} events)",
                                        trace.trace_id,
                                        trace.events.len()
                                    ));
                                    dbg.ttd_session = Some(TimeTravelSession::new(trace));
                                }
                                Err(e) => dbg.ttd_status = Some(e),
                            }
                        }
                    });
                    if let Some(sess) = &mut dbg.ttd_session {
                        let max_seq = sess.total_events();
                        let mut seq = sess.current_seq();
                        if max_seq > 0
                            && ui
                                .add(egui::Slider::new(&mut seq, 0..=max_seq).text("Seq"))
                                .changed()
                        {
                            let _ = sess.seek(seq);
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("◀◀ Rev-Cont").clicked() {
                                let bps: Vec<u64> = dbg.gdb_breakpoints.iter().copied().collect();
                                sess.reverse_continue(&bps);
                            }
                            if ui.button("◀ Rev-Step").clicked() {
                                let _ = sess.reverse_step();
                            }
                            if ui.button("▶ Step").clicked() {
                                let _ = sess.step_forward();
                            }
                            if ui.button("▶▶ Cont").clicked() {
                                let bps: Vec<u64> = dbg.gdb_breakpoints.iter().copied().collect();
                                sess.continue_forward(&bps);
                            }
                            if ui.button("Jump PC").clicked() {
                                jump_to = Some(sess.current_pc());
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Watch VA:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.ttd_watch_addr).desired_width(120.0),
                            );
                            if ui.button("Rev-Watch").clicked()
                                && let Some(va) = parse_hex_opt(&dbg.ttd_watch_addr)
                            {
                                dbg.ttd_watch_hits = sess.watch_history(va, 4);
                                match sess.reverse_watchpoint(va, 4) {
                                    Ok(Some(hit)) => {
                                        dbg.ttd_status = Some(format!(
                                            "Rewound to write @ seq {} (PC 0x{:X})",
                                            hit.seq, hit.pc
                                        ));
                                    }
                                    Ok(None) => {
                                        dbg.ttd_status = Some("No prior write to address.".into());
                                    }
                                    Err(e) => dbg.ttd_status = Some(e),
                                }
                            }
                        });
                        mono(
                            ui,
                            format!(
                                "Seq {}/{}  PC=0x{:X}  ({} regs)",
                                sess.current_seq(),
                                sess.total_events(),
                                sess.current_pc(),
                                sess.registers().len()
                            ),
                            palette().soft,
                        );
                    }
                    if let Some(msg) = &dbg.ttd_status {
                        small(ui, msg);
                    }
                });

                ui.separator();

                egui::CollapsingHeader::new(
                    RichText::new("Hypervisor QMP & Kernel Status").strong(),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("QMP:");
                        ui.add(TextEdit::singleline(&mut dbg.qmp_addr).desired_width(150.0));
                        if ui.button("Status").clicked() {
                            dbg.qmp_status = Some(
                                match QmpClient::connect(
                                    dbg.qmp_addr.trim(),
                                    Duration::from_secs(2),
                                )
                                .and_then(|mut c| c.query_status())
                                {
                                    Ok(st) => {
                                        format!("VM status={} running={}", st.status, st.running)
                                    }
                                    Err(e) => e,
                                },
                            );
                        }
                    });
                    if let Some(msg) = &dbg.qmp_status {
                        small(ui, msg);
                    }
                });
            });

        self.workstation.live_debugger.open = open;
        if let Some(pc) = jump_to {
            self.jump(pc, Some(View::Disassembly));
        }
    }
}

fn parse_hex_opt(text: &str) -> Option<u64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let clean = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    u64::from_str_radix(clean, 16).ok()
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Hex bytes must have an even number of digits.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid UTF-8")?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte `{s}`"))?;
        out.push(b);
    }
    Ok(out)
}

fn render_hex_preview(ui: &mut Ui, base: u64, bytes: &[u8]) {
    ScrollArea::vertical()
        .id_salt(("dbg-hex", base))
        .max_height(100.0)
        .show(ui, |ui| {
            for (idx, row) in bytes.chunks(16).enumerate() {
                let addr = base.wrapping_add((idx * 16) as u64);
                let hex: String = row.iter().map(|b| format!("{b:02X} ")).collect();
                let ascii: String = row
                    .iter()
                    .map(|&b| {
                        if (0x20..=0x7E).contains(&b) {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                ui.label(
                    RichText::new(format!("0x{addr:08X}  {hex:48} |{ascii}|"))
                        .monospace()
                        .size(11.0)
                        .color(palette().soft),
                );
            }
        });
}
