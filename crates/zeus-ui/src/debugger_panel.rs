//! Pure-Rust Live Debugger Workstation Panel (GDB Remote Serial Protocol + Consent-Gated Native OS Attach).

use super::*;
use eframe::egui::{RichText, ScrollArea, TextEdit};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use zeus_core::arch::Endian;
use zeus_dynamic::{
    BreakpointKind, CpuState, GdbRspClient, NativeProcessHandle, RegisterDesc, decode_g_packet,
    native_platform_info, parse_target_xml_registers,
};

pub(super) struct LiveDebuggerState {
    pub open: bool,
    pub gdb_addr: String,
    pub gdb_endian_big: bool,
    pub gdb_client: Option<GdbRspClient>,
    pub gdb_layout: Vec<RegisterDesc>,
    pub gdb_registers: BTreeMap<String, u64>,
    pub prev_gdb_registers: BTreeMap<String, u64>,
    pub gdb_pc: Option<u64>,
    pub gdb_mem_addr: String,
    pub gdb_mem_len: String,
    pub gdb_mem_dump: Option<(u64, Vec<u8>)>,
    pub gdb_bp_input: String,
    pub gdb_breakpoints: BTreeSet<u64>,
    pub gdb_status: Option<String>,
    // Native OS attach
    pub native_pid_input: String,
    pub native_consent: bool,
    pub native_handle: Option<NativeProcessHandle>,
    pub native_threads: Vec<u32>,
    pub native_regs: Option<CpuState>,
    pub native_mem_addr: String,
    pub native_mem_dump: Option<(u64, Vec<u8>)>,
    pub native_status: Option<String>,
}

impl Default for LiveDebuggerState {
    fn default() -> Self {
        Self {
            open: false,
            gdb_addr: "127.0.0.1:1234".into(),
            gdb_endian_big: false,
            gdb_client: None,
            gdb_layout: Vec::new(),
            gdb_registers: BTreeMap::new(),
            prev_gdb_registers: BTreeMap::new(),
            gdb_pc: None,
            gdb_mem_addr: "0x1000".into(),
            gdb_mem_len: "128".into(),
            gdb_mem_dump: None,
            gdb_bp_input: String::new(),
            gdb_breakpoints: BTreeSet::new(),
            gdb_status: None,
            native_pid_input: String::new(),
            native_consent: false,
            native_handle: None,
            native_threads: Vec::new(),
            native_regs: None,
            native_mem_addr: "0x1000".into(),
            native_mem_dump: None,
            native_status: None,
        }
    }
}

impl LiveDebuggerState {
    pub(super) fn active_pc(&self) -> Option<u64> {
        self.gdb_pc
            .or_else(|| self.native_regs.as_ref().map(|r| r.pc))
    }

    pub(super) fn refresh_gdb_registers(&mut self, endian: Endian) -> Result<(), String> {
        let Some(client) = self.gdb_client.as_mut() else {
            return Err("Not connected to a GDB RSP stub.".into());
        };
        let raw = client.read_registers()?;
        if !self.gdb_layout.is_empty() {
            let state = decode_g_packet(&raw, &self.gdb_layout, endian);
            self.prev_gdb_registers = self.gdb_registers.clone();
            self.gdb_pc = (state.pc != 0).then_some(state.pc);
            self.gdb_registers = state.registers;
        } else {
            self.prev_gdb_registers = self.gdb_registers.clone();
            let mut map = BTreeMap::new();
            for (idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
                let val = if endian == Endian::Big {
                    u64::from_be_bytes(*chunk)
                } else {
                    u64::from_le_bytes(*chunk)
                };
                map.insert(format!("r{idx}"), val);
            }
            self.gdb_registers = map;
        }
        Ok(())
    }
}

impl Zeus {
    pub(super) fn live_debugger_window(&mut self, ctx: &Context) {
        if !self.workstation.live_debugger.open {
            return;
        }
        let mut open = self.workstation.live_debugger.open;
        let selected_addr = self.address;
        let default_endian = if self.document.analysis.layout.endian == Endian::Big {
            Endian::Big
        } else {
            Endian::Little
        };
        let mut jump_to: Option<u64> = None;

        egui::Window::new("Live Debugger (GDB RSP & Native OS)")
            .open(&mut open)
            .default_width(640.0)
            .default_height(520.0)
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
                    RichText::new("GDB Remote Serial Protocol (TCP)").strong(),
                )
                .default_open(true)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Stub:");
                        ui.add(
                            TextEdit::singleline(&mut dbg.gdb_addr)
                                .desired_width(180.0)
                                .hint_text("127.0.0.1:1234"),
                        );
                        ui.checkbox(&mut dbg.gdb_endian_big, "Big-endian");
                        if dbg.gdb_client.is_none() {
                            if primary(ui, "Connect").clicked() {
                                match GdbRspClient::connect(
                                    dbg.gdb_addr.trim(),
                                    Duration::from_secs(3),
                                ) {
                                    Ok(mut client) => {
                                        let _ = client.query_supported();
                                        let xml_res = client
                                            .read_target_xml()
                                            .and_then(|xml| parse_target_xml_registers(&xml));
                                        match xml_res {
                                            Ok(layout) => dbg.gdb_layout = layout,
                                            Err(_) => dbg.gdb_layout.clear(),
                                        }
                                        dbg.gdb_client = Some(client);
                                        let msg = match dbg.refresh_gdb_registers(endian) {
                                            Ok(()) => format!(
                                                "Connected ({} regs parsed).",
                                                dbg.gdb_registers.len()
                                            ),
                                            Err(e) => format!("Connected, g-packet warning: {e}"),
                                        };
                                        dbg.gdb_status = Some(msg);
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                        } else if ui.button("Disconnect").clicked() {
                            if let Some(mut client) = dbg.gdb_client.take() {
                                let _ = client.detach();
                            }
                            dbg.gdb_status = Some("Disconnected.".into());
                        }
                    });

                    if dbg.gdb_client.is_some() {
                        ui.horizontal(|ui| {
                            if ui.button("Step (s)").clicked() {
                                let res = dbg.gdb_client.as_mut().expect("connected").single_step();
                                match res {
                                    Ok(stop) => {
                                        let _ = dbg.refresh_gdb_registers(endian);
                                        dbg.gdb_status = Some(format!("Step stop: {stop:?}"));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                            if ui.button("Continue (c)").clicked() {
                                let res =
                                    dbg.gdb_client.as_mut().expect("connected").continue_exec();
                                match res {
                                    Ok(stop) => {
                                        let _ = dbg.refresh_gdb_registers(endian);
                                        dbg.gdb_status = Some(format!("Continue stop: {stop:?}"));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                            if ui.button("Interrupt").clicked() {
                                let res = dbg.gdb_client.as_mut().expect("connected").interrupt();
                                match res {
                                    Ok(stop) => {
                                        let _ = dbg.refresh_gdb_registers(endian);
                                        dbg.gdb_status = Some(format!("Interrupted: {stop:?}"));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                            if ui.button("Refresh Regs").clicked() {
                                dbg.gdb_status = match dbg.refresh_gdb_registers(endian) {
                                    Ok(()) => Some("Registers refreshed.".into()),
                                    Err(e) => Some(e),
                                };
                            }
                            if let Some(pc) = dbg.gdb_pc
                                && ui.button("Jump to PC").clicked()
                            {
                                jump_to = Some(pc);
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.label("BP:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_bp_input)
                                    .desired_width(130.0)
                                    .hint_text(format!("0x{selected_addr:X}")),
                            );
                            if ui.button("Set BP").clicked() {
                                let target =
                                    parse_hex_opt(&dbg.gdb_bp_input).unwrap_or(selected_addr);
                                let res = dbg
                                    .gdb_client
                                    .as_mut()
                                    .expect("connected")
                                    .insert_breakpoint(BreakpointKind::Software, target, 4);
                                match res {
                                    Ok(()) => {
                                        dbg.gdb_breakpoints.insert(target);
                                        dbg.gdb_status =
                                            Some(format!("Inserted SW breakpoint at 0x{target:X}"));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                            if ui.button("Clear BP").clicked() {
                                let target =
                                    parse_hex_opt(&dbg.gdb_bp_input).unwrap_or(selected_addr);
                                let res = dbg
                                    .gdb_client
                                    .as_mut()
                                    .expect("connected")
                                    .remove_breakpoint(BreakpointKind::Software, target, 4);
                                match res {
                                    Ok(()) => {
                                        dbg.gdb_breakpoints.remove(&target);
                                        dbg.gdb_status =
                                            Some(format!("Removed SW breakpoint at 0x{target:X}"));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.label("Mem:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.gdb_mem_addr).desired_width(120.0),
                            );
                            ui.add(TextEdit::singleline(&mut dbg.gdb_mem_len).desired_width(55.0));
                            if ui.button("Read Mem").clicked()
                                && let Some(addr) = parse_hex_opt(&dbg.gdb_mem_addr)
                            {
                                let len = dbg
                                    .gdb_mem_len
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(64)
                                    .clamp(1, 1024);
                                match dbg
                                    .gdb_client
                                    .as_mut()
                                    .expect("connected")
                                    .read_memory(addr, len)
                                {
                                    Ok(bytes) => {
                                        dbg.gdb_mem_dump = Some((addr, bytes));
                                    }
                                    Err(e) => dbg.gdb_status = Some(e),
                                }
                            }
                        });
                    }

                    if let Some(msg) = &dbg.gdb_status {
                        small(ui, msg);
                    }
                    if !dbg.gdb_registers.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("gdb-regs")
                            .max_height(150.0)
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
                    RichText::new("Native OS Process Attach (Consent-Gated)").strong(),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.checkbox(
                        &mut dbg.native_consent,
                        "I explicitly confirm attaching to this live OS process",
                    );
                    ui.horizontal(|ui| {
                        ui.label("PID:");
                        ui.add(
                            TextEdit::singleline(&mut dbg.native_pid_input)
                                .desired_width(90.0)
                                .hint_text("12345"),
                        );
                        if dbg.native_handle.is_none() {
                            if ui
                                .add_enabled(dbg.native_consent, egui::Button::new("Attach"))
                                .clicked()
                            {
                                match dbg.native_pid_input.trim().parse::<u32>() {
                                    Ok(pid) => {
                                        match NativeProcessHandle::attach(pid, dbg.native_consent) {
                                            Ok(h) => {
                                                dbg.native_threads =
                                                    h.threads().unwrap_or_default();
                                                dbg.native_regs = h.read_registers().ok();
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
                        } else {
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
                            if ui.button("Refresh Regs").clicked()
                                && let Some(h) = &dbg.native_handle
                            {
                                dbg.native_threads = h.threads().unwrap_or_default();
                                match h.read_registers() {
                                    Ok(regs) => {
                                        dbg.native_regs = Some(regs);
                                        dbg.native_status = Some("Read live OS registers.".into());
                                    }
                                    Err(e) => dbg.native_status = Some(e),
                                }
                            }
                            if ui.button("Detach").clicked()
                                && let Some(h) = dbg.native_handle.take()
                            {
                                let _ = h.detach();
                                dbg.native_status = Some("Detached.".into());
                            }
                        }
                    });
                    if dbg.native_handle.is_some() {
                        ui.horizontal(|ui| {
                            ui.label("Mem:");
                            ui.add(
                                TextEdit::singleline(&mut dbg.native_mem_addr).desired_width(130.0),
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
                        });
                    }
                    if let Some(msg) = &dbg.native_status {
                        small(ui, msg);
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
