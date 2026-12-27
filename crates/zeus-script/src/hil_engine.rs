#![forbid(unsafe_code)]
//! Live Hardware-in-the-Loop (HIL) simulation helpers:
//! - `VirtualEcuTwin`: stripped ECU binary execution via `ZirEmulator` with persistent RAM
//! - Live XCP calibration slave & real `UdpSocket` client (`CONNECT`, `SET_MTA`, `UPLOAD`, `DOWNLOAD`)
//! - `HilCoverageTester`: coverage-guided ISO 26262 robustness & boundary tester
//! - `run_hil_rhai_script`: sandboxed Rhai HIL automation engine (CAPL replacement)

use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, INT, Map};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeus_analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_dynamic::emu::{EmuStopReason, emulate_analysis_with_hooks};
use zeus_firmware::automotive::hil::{
    E2eTxSigner, HilBusKind, HilFrame, LivePcapngRecorder, SafetyAuditEvent, SafetyInterlock,
    decode_zeus_probe_packet, encode_dbc_signals, encode_zeus_probe_packet,
};
use zeus_firmware::automotive::{A2lDatabase, BusDatabase, E2eProfileKind};

pub const RX_SCRATCH_VA: u64 = 0x2000_1000;
pub const TX_SCRATCH_VA: u64 = 0x2000_2000;
pub const SCRATCH_CAP: u64 = 0x0100;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VirtualEcuResponse {
    pub handler_va: u64,
    pub return_value: u64,
    pub stop_reason: String,
    pub steps_executed: u64,
    pub unlifted_steps: u64,
    pub new_pcs_discovered: usize,
    pub total_pcs_covered: usize,
    pub total_edges_covered: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VirtualEcuServeReport {
    pub frames_processed: usize,
    pub xcp_requests: usize,
    pub responses_sent: usize,
    pub total_pcs_covered: usize,
    pub total_edges_covered: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_pcapng: Option<String>,
}

/// Digital-twin ECU running actual stripped target firmware inside `ZirEmulator` with persistent RAM.
pub struct VirtualEcuTwin {
    pub analysis: Arc<Analysis>,
    pub can_rx_va: u64,
    pub uds_rx_va: Option<u64>,
    pub max_steps: u64,
    /// Persistent sparse byte map across writable ELF sections and SRAM.
    ram_overlay: BTreeMap<u64, u8>,
    pub xcp_mta: u64,
    pub xcp_connected: bool,
    pub coverage_pcs: BTreeSet<u64>,
    pub coverage_edges: BTreeSet<(u64, u64)>,
    pub frames_processed: usize,
    pub xcp_requests: usize,
    pub last_status: Option<u64>,
}

impl VirtualEcuTwin {
    pub fn new(
        analysis: Arc<Analysis>,
        can_rx_va: u64,
        uds_rx_va: Option<u64>,
        max_steps: u64,
    ) -> Self {
        let mut twin = Self {
            analysis,
            can_rx_va,
            uds_rx_va,
            max_steps: max_steps.max(256),
            ram_overlay: BTreeMap::new(),
            xcp_mta: 0,
            xcp_connected: false,
            coverage_pcs: BTreeSet::new(),
            coverage_edges: BTreeSet::new(),
            frames_processed: 0,
            xcp_requests: 0,
            last_status: None,
        };
        twin.seed_ram_from_analysis();
        twin
    }

    fn seed_ram_from_analysis(&mut self) {
        for sec in &self.analysis.layout.sections {
            if !sec.writable || sec.size == 0 || sec.size > 2 * 1024 * 1024 {
                continue;
            }
            let sz = sec.size as usize;
            let mut buf = vec![0u8; sz];
            if let Some(ref data) = sec.data {
                let copy_len = data.len().min(sz);
                buf[..copy_len].copy_from_slice(&data[..copy_len]);
            } else if sec.file_size > 0 {
                let end = sec
                    .offset
                    .saturating_add(sec.file_size.min(sz))
                    .min(self.analysis.bytes.len());
                if end > sec.offset
                    && let Some(slice) = self.analysis.bytes.get(sec.offset..end)
                {
                    buf[..slice.len()].copy_from_slice(slice);
                }
            }
            for (idx, b) in buf.into_iter().enumerate() {
                if b != 0 {
                    self.ram_overlay.insert(sec.address + idx as u64, b);
                }
            }
        }
    }

    pub fn write_ram(&mut self, addr: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            self.ram_overlay.insert(addr.wrapping_add(i as u64), b);
        }
    }

    pub fn read_ram(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let va = addr.wrapping_add(i as u64);
            if let Some(&b) = self.ram_overlay.get(&va) {
                out.push(b);
            } else if let Some(b) = self.read_backing_byte(va) {
                out.push(b);
            } else {
                out.push(0);
            }
        }
        out
    }

    fn read_backing_byte(&self, va: u64) -> Option<u8> {
        for sec in &self.analysis.layout.sections {
            let end = sec.address.saturating_add(sec.size);
            if va >= sec.address && va < end {
                let off = (va - sec.address) as usize;
                if let Some(ref data) = sec.data {
                    return data.get(off).copied();
                }
                if off < sec.file_size {
                    return self.analysis.bytes.get(sec.offset + off).copied();
                }
                return Some(0);
            }
        }
        None
    }

    fn build_initial_mem(&self, rx_payload: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut pages: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let alloc_page = |pages: &mut BTreeMap<u64, Vec<u8>>, page_va: u64| {
            pages.entry(page_va).or_insert_with(|| vec![0u8; 4096]);
        };
        for sec in &self.analysis.layout.sections {
            if sec.writable && sec.size > 0 && sec.size <= 2 * 1024 * 1024 {
                let first_page = sec.address & !0xFFF;
                let last_page = (sec.address + sec.size - 1) & !0xFFF;
                let mut p = first_page;
                while p <= last_page {
                    let page_buf = pages.entry(p).or_insert_with(|| vec![0u8; 4096]);
                    for off in 0..4096u64 {
                        let va = p + off;
                        if va >= sec.address
                            && va < sec.address + sec.size
                            && let Some(b) = self.read_backing_byte(va)
                        {
                            page_buf[off as usize] = b;
                        }
                    }
                    p = p.saturating_add(4096);
                }
            }
        }
        alloc_page(&mut pages, RX_SCRATCH_VA & !0xFFF);
        alloc_page(&mut pages, TX_SCRATCH_VA & !0xFFF);
        for (&va, &b) in &self.ram_overlay {
            let page = va & !0xFFF;
            let page_buf = pages.entry(page).or_insert_with(|| vec![0u8; 4096]);
            page_buf[(va & 0xFFF) as usize] = b;
        }
        let rx_page = pages
            .entry(RX_SCRATCH_VA & !0xFFF)
            .or_insert_with(|| vec![0u8; 4096]);
        let rx_off = (RX_SCRATCH_VA & 0xFFF) as usize;
        let n = rx_payload.len().min(2048);
        rx_page[rx_off..rx_off + n].copy_from_slice(&rx_payload[..n]);

        pages.into_iter().collect()
    }

    fn persist_written_ranges(&mut self, written: &[(u64, Vec<u8>)]) {
        for (addr, data) in written {
            let end = addr.saturating_add(data.len() as u64);
            let in_sram_scratch = *addr >= 0x2000_0000 && end <= 0x2002_0000;
            let in_section = self.analysis.layout.sections.iter().any(|s| {
                s.writable && *addr >= s.address && end <= s.address.saturating_add(s.size)
            });
            if (in_sram_scratch || in_section)
                && (*addr < RX_SCRATCH_VA || *addr >= TX_SCRATCH_VA + SCRATCH_CAP)
            {
                self.write_ram(*addr, data);
            }
        }
    }

    fn is_uds_frame(frame: &HilFrame) -> bool {
        matches!(frame.bus, HilBusKind::EthernetDoIp) || matches!(frame.id, 0x700..=0x7FF)
    }

    pub fn dispatch_frame(&mut self, frame: &HilFrame) -> Result<VirtualEcuResponse, String> {
        let handler_va = if Self::is_uds_frame(frame) {
            self.uds_rx_va.unwrap_or(self.can_rx_va)
        } else {
            self.can_rx_va
        };

        let mut regs = BTreeMap::new();
        match self.analysis.layout.architecture {
            Architecture::Arm | Architecture::Thumb => {
                regs.insert("r0".into(), RX_SCRATCH_VA);
                regs.insert("r1".into(), frame.payload.len() as u64);
                regs.insert("r2".into(), TX_SCRATCH_VA);
                regs.insert("r3".into(), SCRATCH_CAP);
            }
            Architecture::Arm64 => {
                regs.insert("x0".into(), RX_SCRATCH_VA);
                regs.insert("x1".into(), frame.payload.len() as u64);
                regs.insert("x2".into(), TX_SCRATCH_VA);
                regs.insert("x3".into(), SCRATCH_CAP);
            }
            Architecture::X86_64 => {
                regs.insert("rdi".into(), RX_SCRATCH_VA);
                regs.insert("rsi".into(), frame.payload.len() as u64);
                regs.insert("rdx".into(), TX_SCRATCH_VA);
                regs.insert("rcx".into(), SCRATCH_CAP);
            }
            Architecture::TriCore => {
                regs.insert("a4".into(), RX_SCRATCH_VA);
                regs.insert("d4".into(), frame.payload.len() as u64);
                regs.insert("a5".into(), TX_SCRATCH_VA);
                regs.insert("d5".into(), SCRATCH_CAP);
            }
            _ => {
                regs.insert("r3".into(), RX_SCRATCH_VA);
                regs.insert("r4".into(), frame.payload.len() as u64);
                regs.insert("r5".into(), TX_SCRATCH_VA);
                regs.insert("r6".into(), SCRATCH_CAP);
            }
        }

        let initial_mem = self.build_initial_mem(&frame.payload);
        let (res, tx_buf) = emulate_analysis_with_hooks(
            &self.analysis,
            handler_va,
            &regs,
            &initial_mem,
            self.max_steps,
            false,
            |_| {},
            |emu| emu.read_memory(TX_SCRATCH_VA, 64),
        )?;

        self.persist_written_ranges(&res.written_ranges);
        self.frames_processed += 1;
        self.last_status = Some(res.return_value);

        let before_pcs = self.coverage_pcs.len();
        let mut prev_pc: Option<u64> = None;
        for step in &res.trace {
            self.coverage_pcs.insert(step.address);
            if let Some(p) = prev_pc {
                self.coverage_edges.insert((p, step.address));
            }
            prev_pc = Some(step.address);
        }

        let stop_str = match &res.stop_reason {
            EmuStopReason::Returned(_) => "returned".into(),
            EmuStopReason::StepLimitReached => "step_limit".into(),
            EmuStopReason::UnresolvedBranch(addr) => format!("unresolved_branch_{addr:x}"),
            EmuStopReason::X86AccessViolation {
                address,
                fault_address,
                ..
            } => format!("access_violation_{address:x}_{fault_address:x}"),
            other => format!("{other:?}"),
        };

        // Keep non-zero prefix if response buffer was populated, else empty
        let non_zero_len = tx_buf.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        Ok(VirtualEcuResponse {
            handler_va,
            return_value: res.return_value,
            stop_reason: stop_str,
            steps_executed: res.steps_executed,
            unlifted_steps: res.unlifted_steps,
            new_pcs_discovered: self.coverage_pcs.len().saturating_sub(before_pcs),
            total_pcs_covered: self.coverage_pcs.len(),
            total_edges_covered: self.coverage_edges.len(),
            response_payload: tx_buf[..non_zero_len].to_vec(),
        })
    }

    /// Execute one XCP-on-CAN / XCP-on-UDP CTO command against this Twin's live persistent RAM.
    pub fn handle_xcp_packet(
        &mut self,
        pkt: &[u8],
        a2l: Option<&A2lDatabase>,
        interlock: Option<&mut SafetyInterlock>,
    ) -> Vec<u8> {
        self.xcp_requests += 1;
        let Some(&cmd) = pkt.first() else {
            return vec![0xFE, 0x20]; // ERR_CMD_SYNTAX
        };
        match cmd {
            0xFF => {
                // CONNECT
                self.xcp_connected = true;
                vec![0xFF, 0x05, 0x80, 8, 8, 0, 1, 0]
            }
            0xFE => {
                // DISCONNECT
                self.xcp_connected = false;
                vec![0xFF]
            }
            0xFD => {
                // GET_STATUS
                vec![0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]
            }
            0xF6 => {
                // SET_MTA: [0xF6, rsv, rsv, ext, addr_u32_le]
                if pkt.len() < 8 {
                    return vec![0xFE, 0x20];
                }
                let addr = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                self.xcp_mta = u64::from(addr);
                vec![0xFF]
            }
            0xF5 => {
                // UPLOAD: [0xF5, count]
                let cnt = usize::from(*pkt.get(1).unwrap_or(&0)).min(250);
                let data = self.read_ram(self.xcp_mta, cnt);
                self.xcp_mta = self.xcp_mta.wrapping_add(cnt as u64);
                let mut resp = Vec::with_capacity(1 + cnt);
                resp.push(0xFF);
                resp.extend_from_slice(&data);
                resp
            }
            0xF4 => {
                // SHORT_UPLOAD: [0xF4, count, rsv, ext, addr_u32_le]
                if pkt.len() < 8 {
                    return vec![0xFE, 0x20];
                }
                let cnt = usize::from(pkt[1]).min(250);
                let addr = u64::from(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]));
                let data = self.read_ram(addr, cnt);
                self.xcp_mta = addr.wrapping_add(cnt as u64);
                let mut resp = Vec::with_capacity(1 + cnt);
                resp.push(0xFF);
                resp.extend_from_slice(&data);
                resp
            }
            0xF0 => {
                // DOWNLOAD: [0xF0, count, data...]
                let cnt = usize::from(*pkt.get(1).unwrap_or(&0)).min(250);
                if pkt.len() < 2 + cnt {
                    return vec![0xFE, 0x20];
                }
                let mut write_bytes = pkt[2..2 + cnt].to_vec();
                if let (Some(db), Some(il)) = (a2l, interlock)
                    && let Some(ch) = db
                        .characteristics
                        .iter()
                        .find(|c| c.address == self.xcp_mta)
                    && let Some((lo, hi)) = il.policy.signal_clamps.get(&ch.name).copied()
                    && write_bytes.len() >= 4
                {
                    let raw = i32::from_le_bytes(write_bytes[0..4].try_into().unwrap());
                    let phys = raw as f64;
                    let clamped = il.clamp_signal(0, &ch.name, phys);
                    if (clamped - phys).abs() > 1e-9 || phys < lo || phys > hi {
                        write_bytes[0..4].copy_from_slice(&(clamped.round() as i32).to_le_bytes());
                    }
                }
                self.write_ram(self.xcp_mta, &write_bytes);
                self.xcp_mta = self.xcp_mta.wrapping_add(cnt as u64);
                vec![0xFF]
            }
            _ => vec![0xFE, 0x22], // ERR_CMD_UNKNOWN
        }
    }
}

/// Real UDP loopback/LAN XCP calibration client (`CONNECT`, `SHORT_UPLOAD`, `DOWNLOAD`).
pub struct XcpUdpClient {
    socket: UdpSocket,
    ctr: u16,
}

impl XcpUdpClient {
    pub fn connect(peer_addr: &str) -> Result<Self, String> {
        let socket =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("XCP UDP bind failed: {e}"))?;
        socket
            .connect(peer_addr)
            .map_err(|e| format!("XCP UDP connect {peer_addr}: {e}"))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|e| format!("XCP timeout err: {e}"))?;
        let mut client = Self { socket, ctr: 0 };
        let resp = client.transact(&[0xFF, 0x00])?;
        if resp.first().copied() != Some(0xFF) {
            return Err(format!("XCP CONNECT rejected: {resp:02X?}"));
        }
        Ok(client)
    }

    fn transact(&mut self, cto: &[u8]) -> Result<Vec<u8>, String> {
        let len = (cto.len() as u16).to_le_bytes();
        let ctr = self.ctr.to_le_bytes();
        self.ctr = self.ctr.wrapping_add(1);
        let mut pkt = Vec::with_capacity(4 + cto.len());
        pkt.extend_from_slice(&len);
        pkt.extend_from_slice(&ctr);
        pkt.extend_from_slice(cto);
        self.socket
            .send(&pkt)
            .map_err(|e| format!("XCP UDP send error: {e}"))?;
        let mut buf = [0u8; 512];
        let n = self
            .socket
            .recv(&mut buf)
            .map_err(|e| format!("XCP UDP recv error: {e}"))?;
        if n < 5 {
            return Err("Short XCP UDP response.".into());
        }
        Ok(buf[4..n].to_vec())
    }

    pub fn short_upload(&mut self, addr: u32, len: u8) -> Result<Vec<u8>, String> {
        let mut cto = Vec::with_capacity(8);
        cto.extend_from_slice(&[0xF4, len, 0x00, 0x00]);
        cto.extend_from_slice(&addr.to_le_bytes());
        let resp = self.transact(&cto)?;
        if resp.first().copied() != Some(0xFF) {
            return Err(format!("XCP SHORT_UPLOAD error: {resp:02X?}"));
        }
        Ok(resp[1..].to_vec())
    }

    pub fn download(&mut self, addr: u32, data: &[u8]) -> Result<(), String> {
        let mut set_mta = Vec::with_capacity(8);
        set_mta.extend_from_slice(&[0xF6, 0, 0, 0]);
        set_mta.extend_from_slice(&addr.to_le_bytes());
        let r1 = self.transact(&set_mta)?;
        if r1.first().copied() != Some(0xFF) {
            return Err(format!("XCP SET_MTA error: {r1:02X?}"));
        }
        let mut dl = Vec::with_capacity(2 + data.len());
        dl.push(0xF0);
        dl.push(data.len().min(240) as u8);
        dl.extend_from_slice(&data[..data.len().min(240)]);
        let r2 = self.transact(&dl)?;
        if r2.first().copied() != Some(0xFF) {
            return Err(format!("XCP DOWNLOAD error: {r2:02X?}"));
        }
        Ok(())
    }
}

/// Listen on UDP for `ZeusProbe` bus frames and optional XCP-on-UDP calibration packets until stopped.
pub fn serve_udp_twin_and_xcp(
    twin: &mut VirtualEcuTwin,
    bus_sock: &UdpSocket,
    xcp_sock: Option<&UdpSocket>,
    a2l: Option<&A2lDatabase>,
    mut interlock: Option<&mut SafetyInterlock>,
    stop: &AtomicBool,
    mut recorder: Option<&mut LivePcapngRecorder>,
) -> Result<VirtualEcuServeReport, String> {
    bus_sock
        .set_read_timeout(Some(Duration::from_millis(10)))
        .map_err(|e| format!("bus_sock timeout: {e}"))?;
    if let Some(xs) = xcp_sock {
        xs.set_read_timeout(Some(Duration::from_millis(10)))
            .map_err(|e| format!("xcp_sock timeout: {e}"))?;
    }

    let mut rep = VirtualEcuServeReport::default();
    let mut buf = [0u8; 4096];
    let allow_tx = interlock.as_ref().is_none_or(|i| i.policy.allow_live_tx);

    while !stop.load(Ordering::SeqCst) {
        if let Ok((n, src)) = bus_sock.recv_from(&mut buf)
            && let Ok(frame) = decode_zeus_probe_packet(&buf[..n])
        {
            if let Some(rec) = recorder.as_deref_mut() {
                rec.record(&frame)?;
            }
            let r = twin.dispatch_frame(&frame)?;
            rep.frames_processed += 1;
            rep.last_status = Some(r.return_value);
            if !r.response_payload.is_empty() && allow_tx {
                let resp_frame = HilFrame::can(
                    frame.timestamp_us.saturating_add(50),
                    frame.id.saturating_add(8),
                    r.response_payload,
                    frame.fd,
                );
                let _ = bus_sock.send_to(&encode_zeus_probe_packet(&resp_frame), src);
                rep.responses_sent += 1;
            }
        }
        if let Some(xs) = xcp_sock
            && let Ok((n, src)) = xs.recv_from(&mut buf)
            && n >= 5
        {
            let cto_resp = twin.handle_xcp_packet(&buf[4..n], a2l, interlock.as_deref_mut());
            rep.xcp_requests += 1;
            if allow_tx {
                let mut pkt = Vec::with_capacity(4 + cto_resp.len());
                pkt.extend_from_slice(&(cto_resp.len() as u16).to_le_bytes());
                pkt.extend_from_slice(&buf[2..4]);
                pkt.extend_from_slice(&cto_resp);
                let _ = xs.send_to(&pkt, src);
            }
        }
    }

    if let Some(rec) = recorder {
        rec.flush()?;
    }
    rep.total_pcs_covered = twin.coverage_pcs.len();
    rep.total_edges_covered = twin.coverage_edges.len();
    Ok(rep)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HilCoveragePoint {
    pub iteration: usize,
    pub pcs: usize,
    pub edges: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HilCoverageAnomaly {
    pub iteration: usize,
    pub kind: String,
    pub return_value: u64,
    pub stop_reason: String,
    pub payload_hex: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HilCoverageReport {
    pub handler_va: u64,
    pub iterations: usize,
    pub total_pcs_covered: usize,
    pub total_edges_covered: usize,
    pub corpus_size: usize,
    pub coverage_curve: Vec<HilCoveragePoint>,
    pub anomalies: Vec<HilCoverageAnomaly>,
    pub elapsed_ms: u64,
}

/// Defensive coverage-guided QA & protocol robustness tester driving `VirtualEcuTwin` (`ZirEmulator`).
pub struct HilCoverageTester {
    analysis: Arc<Analysis>,
    handler_va: u64,
    max_steps: u64,
    e2e_config: Option<(E2eProfileKind, u32)>,
}

impl HilCoverageTester {
    pub fn new(
        analysis: Arc<Analysis>,
        handler_va: u64,
        max_steps: u64,
        e2e_config: Option<(E2eProfileKind, u32)>,
    ) -> Self {
        Self {
            analysis,
            handler_va,
            max_steps: max_steps.max(512),
            e2e_config,
        }
    }

    pub fn run(&self, max_iterations: usize, seed: u64) -> Result<HilCoverageReport, String> {
        let t0 = Instant::now();
        let mut twin = VirtualEcuTwin::new(
            Arc::clone(&self.analysis),
            self.handler_va,
            Some(self.handler_va),
            self.max_steps,
        );
        let mut e2e_signer = self
            .e2e_config
            .as_ref()
            .map(|(p, did)| E2eTxSigner::new(p.clone(), *did));

        let mut corpus: Vec<Vec<u8>> = vec![
            vec![0x00; 8],
            vec![0xFF; 8],
            vec![0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x22, 0xF1, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x3E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x31, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00],
            vec![0x2E, 0xF1, 0x90, 0xAA, 0xBB, 0x00, 0x00, 0x00],
        ];
        if let Some(ref mut signer) = e2e_signer {
            for val in [0u8, 1, 2, 0x10, 0x55, 0xFF] {
                let mut valid_pay = vec![0, 0, val, 0x12, 0x34, 0, 0, 0];
                signer.sign_in_place(&mut valid_pay);
                corpus.push(valid_pay);
            }
        }

        let mut rng = seed ^ 0x9E37_79B9_7F4A_7C15;
        let next_rng = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        let mut curve = Vec::new();
        let mut anomalies = Vec::new();
        let mut seen_anomaly_keys = BTreeSet::new();
        let total_iters = max_iterations.max(corpus.len());

        for iter in 0..total_iters {
            let mut payload = if iter < corpus.len() {
                corpus[iter].clone()
            } else {
                let base_idx = (next_rng(&mut rng) as usize) % corpus.len();
                let mut cand = corpus[base_idx].clone();
                if cand.is_empty() {
                    cand.resize(8, 0);
                }
                let strategy = next_rng(&mut rng) % 4;
                match strategy {
                    0 => {
                        let pos = (next_rng(&mut rng) as usize) % cand.len();
                        let bit = (next_rng(&mut rng) as u8) & 7;
                        cand[pos] ^= 1 << bit;
                    }
                    1 => {
                        let pos = (next_rng(&mut rng) as usize) % cand.len();
                        let interesting = [0x00u8, 0x01, 0x03, 0x10, 0x22, 0x31, 0x7F, 0x80, 0xFF];
                        cand[pos] = interesting[(next_rng(&mut rng) as usize) % interesting.len()];
                    }
                    2 if e2e_signer.is_some() => {
                        let pos = ((next_rng(&mut rng) as usize)
                            % cand.len().saturating_sub(2).max(1))
                            + 2;
                        if pos < cand.len() {
                            cand[pos] = (next_rng(&mut rng) & 0xFF) as u8;
                        }
                        if let Some(ref mut signer) = e2e_signer {
                            signer.sign_in_place(&mut cand);
                        }
                    }
                    _ => {
                        let target_len =
                            [0usize, 1, 4, 8, 12, 16][(next_rng(&mut rng) as usize) % 6];
                        cand.resize(target_len, (next_rng(&mut rng) & 0xFF) as u8);
                    }
                }
                cand
            };

            let before_edges = twin.coverage_edges.len();
            let frame = HilFrame::can(
                (iter as u64) * 1000,
                0x7DF,
                payload.clone(),
                payload.len() > 8,
            );
            let resp = twin.dispatch_frame(&frame)?;
            if resp.new_pcs_discovered > 0 || resp.total_edges_covered > before_edges {
                if corpus.len() < 128 && iter >= corpus.len() {
                    corpus.push(std::mem::take(&mut payload));
                }
                curve.push(HilCoveragePoint {
                    iteration: iter,
                    pcs: resp.total_pcs_covered,
                    edges: resp.total_edges_covered,
                });
            }

            let is_mem_fault = resp.stop_reason.starts_with("access_violation_")
                || resp.stop_reason.starts_with("unresolved_branch_");
            let is_special_ret = resp.return_value == 0xDEAD || resp.return_value == 0xBAD0;
            if (is_mem_fault || is_special_ret)
                && seen_anomaly_keys.insert((resp.stop_reason.clone(), resp.return_value))
            {
                let hex: String = frame.payload.iter().map(|b| format!("{b:02x}")).collect();
                anomalies.push(HilCoverageAnomaly {
                    iteration: iter,
                    kind: if is_mem_fault {
                        "memory_boundary_fault".into()
                    } else {
                        "boundary_status_trigger".into()
                    },
                    return_value: resp.return_value,
                    stop_reason: resp.stop_reason,
                    payload_hex: hex,
                });
            }
        }

        Ok(HilCoverageReport {
            handler_va: self.handler_va,
            iterations: total_iters,
            total_pcs_covered: twin.coverage_pcs.len(),
            total_edges_covered: twin.coverage_edges.len(),
            corpus_size: corpus.len(),
            coverage_curve: curve,
            anomalies,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HilScriptReport {
    pub stdout: String,
    pub frames_sent: usize,
    pub frames_blocked: usize,
    pub safety_events: Vec<SafetyAuditEvent>,
    pub kill_switch_tripped: bool,
    pub twin_frames_processed: usize,
    pub xcp_requests: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_pcapng: Option<String>,
}

struct HilScriptState {
    interlock: SafetyInterlock,
    dbc: Option<BusDatabase>,
    e2e_signer: Option<E2eTxSigner>,
    twin: Option<VirtualEcuTwin>,
    recorder: Option<LivePcapngRecorder>,
    timestamp_us: u64,
    frames_sent: usize,
    frames_blocked: usize,
}

fn rhai_err(msg: impl Into<String>) -> Box<EvalAltResult> {
    msg.into().into()
}

fn dyn_array_to_bytes(arr: Array) -> Result<Vec<u8>, Box<EvalAltResult>> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let n = v
            .as_int()
            .map_err(|_| rhai_err("Expected byte integer inside Rhai byte array"))?;
        if !(0..=255).contains(&n) {
            return Err(rhai_err(format!("Byte value {n} out of 0..=255 range")));
        }
        out.push(n as u8);
    }
    Ok(out)
}

/// Run a sandboxed Rhai HIL automation script against an optional `VirtualEcuTwin`, DBC, and PCAPNG recorder.
pub fn run_hil_rhai_script(
    source: &str,
    interlock: SafetyInterlock,
    dbc: Option<BusDatabase>,
    e2e_config: Option<(E2eProfileKind, u32)>,
    twin: Option<VirtualEcuTwin>,
    recorder: Option<LivePcapngRecorder>,
    pcap_out_label: Option<String>,
) -> Result<HilScriptReport, String> {
    let state = Arc::new(Mutex::new(HilScriptState {
        interlock,
        dbc,
        e2e_signer: e2e_config.map(|(p, did)| E2eTxSigner::new(p, did)),
        twin,
        recorder,
        timestamp_us: 0,
        frames_sent: 0,
        frames_blocked: 0,
    }));

    let stdout_buf = Arc::new(Mutex::new(String::new()));
    let mut engine = Engine::new();
    engine.set_max_operations(500_000);
    engine.set_max_call_levels(32);
    engine.set_max_string_size(256 * 1024);

    {
        let out = Arc::clone(&stdout_buf);
        engine.on_print(move |s| {
            if let Ok(mut guard) = out.lock() {
                guard.push_str(s);
                guard.push('\n');
            }
        });
    }

    // hil_send_can(id, bytes_array) -> bool (true if transmitted, false if blocked by SafetyInterlock)
    {
        let st = Arc::clone(&state);
        engine.register_fn(
            "hil_send_can",
            move |id: INT, data: Array| -> Result<bool, Box<EvalAltResult>> {
                let bytes = dyn_array_to_bytes(data)?;
                let mut g = st.lock().map_err(|_| rhai_err("lock poisoned"))?;
                let frame = HilFrame::can(g.timestamp_us, id as u32, bytes, false);
                let ts = g.timestamp_us;
                if g.interlock.authorize_tx(&frame, false, ts).is_err() {
                    g.frames_blocked += 1;
                    return Ok(false);
                }
                if let Some(ref mut rec) = g.recorder {
                    rec.record(&frame).map_err(rhai_err)?;
                }
                if let Some(ref mut tw) = g.twin {
                    tw.dispatch_frame(&frame).map_err(rhai_err)?;
                }
                g.frames_sent += 1;
                Ok(true)
            },
        );
    }

    // hil_send_signal(id, signal_name, value) -> bool
    {
        let st = Arc::clone(&state);
        engine.register_fn(
            "hil_send_signal",
            move |id: INT, sig_name: &str, value: f64| -> Result<bool, Box<EvalAltResult>> {
                let mut g = st.lock().map_err(|_| rhai_err("lock poisoned"))?;
                let can_id = id as u32;
                let msg = g
                    .dbc
                    .as_ref()
                    .and_then(|d| d.messages.iter().find(|m| m.id == can_id).cloned())
                    .ok_or_else(|| rhai_err(format!("DBC message 0x{can_id:X} not found")))?;
                let mut vals = BTreeMap::new();
                vals.insert(sig_name.to_owned(), value);
                let ts = g.timestamp_us;
                let (mut pay, _) = encode_dbc_signals(&msg, &vals, ts, Some(&mut g.interlock))
                    .map_err(rhai_err)?;
                if let Some(ref mut e2e) = g.e2e_signer {
                    e2e.sign_in_place(&mut pay);
                }
                let frame = HilFrame::can(ts, can_id, pay, msg.dlc > 8);
                if g.interlock.authorize_tx(&frame, false, ts).is_err() {
                    g.frames_blocked += 1;
                    return Ok(false);
                }
                if let Some(ref mut rec) = g.recorder {
                    rec.record(&frame).map_err(rhai_err)?;
                }
                if let Some(ref mut tw) = g.twin {
                    tw.dispatch_frame(&frame).map_err(rhai_err)?;
                }
                g.frames_sent += 1;
                Ok(true)
            },
        );
    }

    // hil_send_uds(sa, ta, uds_array) -> INT (ECU status code or -1 if blocked)
    {
        let st = Arc::clone(&state);
        engine.register_fn(
            "hil_send_uds",
            move |sa: INT, ta: INT, uds: Array| -> Result<INT, Box<EvalAltResult>> {
                let uds_bytes = dyn_array_to_bytes(uds)?;
                let mut g = st.lock().map_err(|_| rhai_err("lock poisoned"))?;
                let ts = g.timestamp_us;
                let frame = HilFrame {
                    timestamp_us: ts,
                    bus: HilBusKind::EthernetDoIp,
                    channel: 0,
                    id: ta as u32,
                    extended: false,
                    fd: false,
                    brs: false,
                    vcid: 0,
                    sdt: 0,
                    cycle: 0,
                    src_ip: Some([10, 0, 1, 20]),
                    dst_ip: Some([10, 0, 1, 10]),
                    src_port: sa as u16,
                    dst_port: 13400,
                    payload: uds_bytes,
                    tags: vec!["uds".into()],
                };
                if g.interlock.authorize_tx(&frame, false, ts).is_err() {
                    g.frames_blocked += 1;
                    return Ok(-1);
                }
                if let Some(ref mut rec) = g.recorder {
                    rec.record(&frame).map_err(rhai_err)?;
                }
                let status = if let Some(ref mut tw) = g.twin {
                    tw.dispatch_frame(&frame).map_err(rhai_err)?.return_value as INT
                } else {
                    0
                };
                g.frames_sent += 1;
                Ok(status)
            },
        );
    }

    // hil_step_ms(ms)
    {
        let st = Arc::clone(&state);
        engine.register_fn("hil_step_ms", move |ms: INT| {
            if let Ok(mut g) = st.lock() {
                g.timestamp_us = g.timestamp_us.saturating_add((ms.max(0) as u64) * 1000);
            }
        });
    }

    // hil_xcp_read(addr, len) -> Array
    {
        let st = Arc::clone(&state);
        engine.register_fn(
            "hil_xcp_read",
            move |addr: INT, len: INT| -> Result<Array, Box<EvalAltResult>> {
                let mut g = st.lock().map_err(|_| rhai_err("lock poisoned"))?;
                let tw = g
                    .twin
                    .as_mut()
                    .ok_or_else(|| rhai_err("No VirtualEcuTwin attached for hil_xcp_read"))?;
                let mut pkt = vec![0xF4, len.clamp(1, 64) as u8, 0, 0];
                pkt.extend_from_slice(&(addr as u32).to_le_bytes());
                let resp = tw.handle_xcp_packet(&pkt, None, None);
                if resp.first().copied() != Some(0xFF) {
                    return Err(rhai_err("XCP SHORT_UPLOAD failed"));
                }
                Ok(resp[1..].iter().map(|&b| Dynamic::from(b as INT)).collect())
            },
        );
    }

    // hil_xcp_write(addr, array) -> bool
    {
        let st = Arc::clone(&state);
        engine.register_fn(
            "hil_xcp_write",
            move |addr: INT, data: Array| -> Result<bool, Box<EvalAltResult>> {
                let bytes = dyn_array_to_bytes(data)?;
                let mut g = st.lock().map_err(|_| rhai_err("lock poisoned"))?;
                let tw = g
                    .twin
                    .as_mut()
                    .ok_or_else(|| rhai_err("No VirtualEcuTwin attached for hil_xcp_write"))?;
                let mut mta = vec![0xF6, 0, 0, 0];
                mta.extend_from_slice(&(addr as u32).to_le_bytes());
                let r1 = tw.handle_xcp_packet(&mta, None, None);
                let mut dl = vec![0xF0, bytes.len().min(64) as u8];
                dl.extend_from_slice(&bytes[..bytes.len().min(64)]);
                let r2 = tw.handle_xcp_packet(&dl, None, None);
                Ok(r1.first().copied() == Some(0xFF) && r2.first().copied() == Some(0xFF))
            },
        );
    }

    let _ = std::marker::PhantomData::<Blob>;

    // hil_trip_kill_switch(reason)
    {
        let st = Arc::clone(&state);
        engine.register_fn("hil_trip_kill_switch", move |reason: &str| {
            if let Ok(mut g) = st.lock() {
                let ts = g.timestamp_us;
                g.interlock.trip_kill_switch(ts, reason);
            }
        });
    }

    // hil_stats() -> Map
    {
        let st = Arc::clone(&state);
        engine.register_fn("hil_stats", move || -> Dynamic {
            let mut m = Map::new();
            if let Ok(g) = st.lock() {
                m.insert("frames_sent".into(), Dynamic::from(g.frames_sent as INT));
                m.insert(
                    "frames_blocked".into(),
                    Dynamic::from(g.frames_blocked as INT),
                );
                m.insert("killed".into(), Dynamic::from(g.interlock.is_killed()));
                m.insert("timestamp_us".into(), Dynamic::from(g.timestamp_us as INT));
            }
            Dynamic::from_map(m)
        });
    }

    // Keep unused imports silent if Array not needed
    let _ = std::marker::PhantomData::<Array>;

    engine
        .run(source)
        .map_err(|e| format!("HIL Rhai script error: {e}"))?;

    let mut g = state
        .lock()
        .map_err(|_| "HIL state lock poisoned".to_string())?;
    if let Some(ref mut rec) = g.recorder {
        rec.flush()?;
    }
    let stdout = stdout_buf.lock().map(|s| s.clone()).unwrap_or_default();
    Ok(HilScriptReport {
        stdout,
        frames_sent: g.frames_sent,
        frames_blocked: g.frames_blocked,
        safety_events: g.interlock.events.clone(),
        kill_switch_tripped: g.interlock.is_killed(),
        twin_frames_processed: g.twin.as_ref().map_or(0, |t| t.frames_processed),
        xcp_requests: g.twin.as_ref().map_or(0, |t| t.xcp_requests),
        recorded_pcapng: pcap_out_label,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::RawOptions;
    use zeus_firmware::automotive::hil::SafetyPolicy;
    use zeus_firmware::automotive::{decode_frame_signals, parse_capture_p6, parse_dbc};

    fn make_arm64_multi_branch_analysis() -> Arc<Analysis> {
        // Little-endian ARM64 machine code at base 0x400000:
        // int handler(const uint8_t *rx, uint32_t len, uint8_t *tx, uint32_t cap):
        //   0x00: ldrb w4, [x0]          ; byte0 = rx[0]
        //   0x04: cmp  w4, #0x10
        //   0x08: b.eq +0x10 (-> 0x18)
        //   0x0c: mov  w0, #1
        //   0x10: ret
        //   0x14: nop
        //   0x18: ldrb w5, [x0, #1]      ; byte1 = rx[1]
        //   0x1c: cmp  w5, #0x03
        //   0x20: b.eq +0x0c (-> 0x2c)
        //   0x24: mov  w0, #2
        //   0x28: ret
        //   0x2c: mov  w0, #0x42
        //   0x30: strb w0, [x2]          ; tx[0] = 0x42
        //   0x34: ret
        let words: [u32; 14] = [
            0x3940_0004, // ldrb w4, [x0]
            0x7100_409F, // cmp w4, #0x10
            0x5400_0080, // b.eq +0x10 -> 0x18
            0x5280_0020, // mov w0, #1
            0xD65F_03C0, // ret
            0xD503_201F, // nop
            0x3940_0405, // ldrb w5, [x0, #1]
            0x7100_0CBF, // cmp w5, #3
            0x5400_0060, // b.eq +0x0c -> 0x2c
            0x5280_0040, // mov w0, #2
            0xD65F_03C0, // ret
            0x5280_0840, // mov w0, #0x42
            0x3900_0040, // strb w0, [x2]
            0xD65F_03C0, // ret
        ];
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        Arc::new(
            Analysis::analyze(
                Arc::from(code),
                None,
                Some(RawOptions {
                    architecture: Architecture::Arm64,
                    base: 0x40_0000,
                    endian: None,
                }),
            )
            .expect("arm64 analysis"),
        )
    }

    #[test]
    fn virtual_ecu_twin_executes_handlers_and_persists_xcp_ram() {
        let analysis = make_arm64_multi_branch_analysis();
        let mut twin = VirtualEcuTwin::new(analysis, 0x40_0000, Some(0x40_0000), 1000);

        let r1 = twin
            .dispatch_frame(&HilFrame::can(
                0,
                0x100,
                vec![0x99, 0x00, 0, 0, 0, 0, 0, 0],
                false,
            ))
            .expect("branch 1");
        assert_eq!(r1.return_value, 1);

        let r2 = twin
            .dispatch_frame(&HilFrame::can(
                100,
                0x100,
                vec![0x10, 0x03, 0, 0, 0, 0, 0, 0],
                false,
            ))
            .expect("deep branch");
        assert_eq!(r2.return_value, 0x42);
        assert_eq!(r2.response_payload, vec![0x42]);

        // Live XCP write/read over Twin RAM (via direct XCP CTO + UDP loopback listener)
        let cal_va = 0x2000_0500u32;
        twin.write_ram(u64::from(cal_va), &[0x11, 0x22, 0x33, 0x44]);

        let bus_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let xcp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let xcp_addr = xcp_sock.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let policy = SafetyPolicy {
            allow_live_tx: true,
            ..Default::default()
        };
        let srv_handle = std::thread::spawn(move || {
            let mut il = SafetyInterlock::new(policy);
            serve_udp_twin_and_xcp(
                &mut twin,
                &bus_sock,
                Some(&xcp_sock),
                None,
                Some(&mut il),
                &stop_srv,
                None,
            )
        });

        let mut client = XcpUdpClient::connect(&xcp_addr).expect("xcp connect");
        let got = client.short_upload(cal_va, 4).expect("short_upload");
        assert_eq!(got, vec![0x11, 0x22, 0x33, 0x44]);
        client
            .download(cal_va, &[0xDE, 0xAD, 0xBE, 0xEF])
            .expect("download");
        let got2 = client.short_upload(cal_va, 4).expect("short_upload 2");
        assert_eq!(got2, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        stop.store(true, Ordering::SeqCst);
        let rep = srv_handle.join().unwrap().unwrap();
        assert!(rep.xcp_requests >= 4);
    }

    #[test]
    fn hil_coverage_tester_tracks_branch_growth() {
        let analysis = make_arm64_multi_branch_analysis();
        let tester = HilCoverageTester::new(analysis, 0x40_0000, 1000, None);
        let rep = tester.run(40, 0x1234_5678).expect("coverage run");
        assert_eq!(rep.iterations, 40);
        assert!(
            rep.total_pcs_covered >= 10,
            "PCs: {}",
            rep.total_pcs_covered
        );
        assert!(rep.total_edges_covered >= 9);
        assert!(rep.coverage_curve.len() >= 2);
    }

    #[test]
    fn rhai_hil_script_executes_with_safety_clamp_and_pcapng() {
        let pcap = std::env::temp_dir().join(format!("hoz_rhai_hil_{}.pcapng", std::process::id()));
        let dbc = parse_dbc(
            r#"
BO_ 256 SteerCmd: 8 GW
 SG_ TargetAngle : 0|16@1- (0.1,0) [-90|90] "deg" ECU
"#,
        )
        .unwrap();
        let mut policy = SafetyPolicy::default();
        policy.allowed_ids.insert(256);
        policy
            .signal_clamps
            .insert("TargetAngle".into(), (-30.0, 30.0));
        let analysis = make_arm64_multi_branch_analysis();
        let mut twin = VirtualEcuTwin::new(analysis, 0x40_0000, Some(0x40_0000), 1000);
        twin.write_ram(0x2000_0500, &[1, 2, 3, 4]);

        let script = r#"
let ok1 = hil_send_signal(256, "TargetAngle", 75.0);
hil_step_ms(20);
let ok2 = hil_send_can(999, [0x10, 0x03, 0, 0, 0, 0, 0, 0]); // blocked by allowlist
let uds_rc = hil_send_uds(0x0E80, 256, [0x10, 0x03]);
let xcp_ok = hil_xcp_write(0x20000500, [0xAA, 0xBB, 0xCC, 0xDD]);
let rd = hil_xcp_read(0x20000500, 4);
print("ok1=" + ok1 + " ok2=" + ok2 + " uds=" + uds_rc + " xcp=" + xcp_ok + " rd0=" + rd[0]);
hil_trip_kill_switch("qa_done");
let ok3 = hil_send_signal(256, "TargetAngle", 5.0);
print("after_kill=" + ok3);
"#;
        let rec = LivePcapngRecorder::create(&pcap).unwrap();
        let rep = run_hil_rhai_script(
            script,
            SafetyInterlock::new(policy),
            Some(dbc.clone()),
            None,
            Some(twin),
            Some(rec),
            Some(pcap.display().to_string()),
        )
        .expect("rhai hil");

        assert_eq!(rep.frames_sent, 2); // 1 CAN signal + 1 UDS
        assert_eq!(rep.frames_blocked, 2); // ID 999 + post-kill TX
        assert!(rep.kill_switch_tripped);
        assert!(rep.stdout.contains("uds=66")); // 0x42 = 66
        assert!(rep.stdout.contains("rd0=170")); // 0xAA = 170
        assert!(rep.stdout.contains("after_kill=false"));

        // Verify clamped TargetAngle (30.0 deg) recorded in PCAPNG
        let cap = parse_capture_p6(
            &std::fs::read(&pcap).unwrap(),
            Some("pcapng"),
            &Default::default(),
        )
        .unwrap();
        let _ = std::fs::remove_file(&pcap);
        let vals = decode_frame_signals(&dbc.messages[0], &cap.frames[0].data);
        assert!((vals["TargetAngle"] - 30.0).abs() < 1e-5);
    }
}
