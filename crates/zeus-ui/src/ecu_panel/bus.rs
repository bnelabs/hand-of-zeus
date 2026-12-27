#![forbid(unsafe_code)]

use super::*;
use zeus_analysis::ecu::BusFirmwareCorrelationReport;
use zeus_firmware::automotive::{
    CanopenEvent, FrameReReport, J1939Event, Mdf4ChannelSummary, Mdf4File, Mdf4SampleWindow,
    SecOcVerdict, analyze_unknown_frames_with_databases, decode_canopen,
    decode_flexray_frame_signals, decode_frame_signals, decode_j1939,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EcuBusView {
    #[default]
    Can,
    Uds,
    #[serde(alias = "flexray")]
    FlexRay,
    #[serde(alias = "canxl")]
    CanXl,
    #[serde(alias = "someip_sd")]
    SomeIpSd,
    TlsSessions,
    #[serde(alias = "secoc")]
    SecOc,
    E2e,
    #[serde(alias = "hil")]
    Hil,
    Lin,
    J1939,
    Canopen,
    XcpCcp,
    Ethernet,
    FrameRe,
    Correlations,
    Mdf4,
}

impl EcuBusView {
    const ALL: [Self; 17] = [
        Self::Can,
        Self::Uds,
        Self::FlexRay,
        Self::CanXl,
        Self::SomeIpSd,
        Self::TlsSessions,
        Self::SecOc,
        Self::E2e,
        Self::Hil,
        Self::Lin,
        Self::J1939,
        Self::Canopen,
        Self::XcpCcp,
        Self::Ethernet,
        Self::FrameRe,
        Self::Correlations,
        Self::Mdf4,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Can => "CAN",
            Self::Uds => "UDS / DoIP",
            Self::FlexRay => "FlexRay / FIBEX",
            Self::CanXl => "CAN XL",
            Self::SomeIpSd => "SOME/IP-SD",
            Self::TlsSessions => "TLS Decrypted",
            Self::SecOc => "SecOC CMAC",
            Self::E2e => "AUTOSAR E2E",
            Self::Hil => "HIL / Simulation",
            Self::Lin => "LIN / LIN-TP",
            Self::J1939 => "SAE J1939",
            Self::Canopen => "CANopen",
            Self::XcpCcp => "XCP / CCP",
            Self::Ethernet => "Automotive Ethernet",
            Self::FrameRe => "Frame-RE",
            Self::Correlations => "Firmware links",
            Self::Mdf4 => "MDF4 channels",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct BusCorrelationRow {
    label: String,
    pub targets: Vec<EcuJumpTarget>,
}

#[derive(Clone, Debug, Serialize)]
struct Mdf4ChannelRow {
    group: usize,
    channel: usize,
    depth: usize,
    name: String,
    unit: String,
    summary: Mdf4ChannelSummary,
}

#[derive(Serialize)]
struct ProtocolRow {
    label: String,
    detail: Value,
}

#[derive(Serialize)]
struct BusPage {
    offset: usize,
    total: usize,
    next_offset: Option<usize>,
    items: Vec<ProtocolRow>,
}

impl BusPage {
    fn new(offset: usize) -> Self {
        Self {
            offset,
            total: 0,
            next_offset: None,
            items: Vec::new(),
        }
    }

    fn push<T>(&mut self, entries: &[T], row: impl Fn(&T) -> ProtocolRow) {
        if self.items.len() < PAGE {
            self.items.extend(
                entries
                    .iter()
                    .skip(self.offset.saturating_sub(self.total))
                    .take(PAGE - self.items.len())
                    .map(row),
            );
        }
        self.total += entries.len();
        let end = self.offset.saturating_add(self.items.len());
        self.next_offset = (end < self.total).then_some(end);
    }

    fn events<T: Serialize>(&mut self, label: &str, entries: &[T]) {
        self.push(entries, |entry| {
            let detail = serde_json::to_value(entry).unwrap_or(Value::Null);
            let summary = [
                "pgn",
                "cob_id",
                "frame_id",
                "sequence_id",
                "sequence_number",
                "index",
                "address",
                "kind",
                "event",
            ]
            .into_iter()
            .filter_map(|key| detail.get(key).map(|value| format!("{key} {value}")))
            .collect::<Vec<_>>()
            .join(" · ");
            let label = if summary.is_empty() {
                label.into()
            } else {
                format!("{label} · {summary}")
            };
            ProtocolRow { label, detail }
        });
    }
}

#[derive(Default)]
pub(super) struct BusState {
    pub view: EcuBusView,
    pub offset: usize,
    pub frame_re: Option<FrameReReport>,
    pub correlations: Option<BusFirmwareCorrelationReport>,
    pub hil_report: Option<Value>,
    j1939: Option<Vec<J1939Event>>,
    canopen: Option<Vec<CanopenEvent>>,
    mdf4: Vec<Mdf4ChannelRow>,
    samples: Option<Mdf4SampleWindow>,
}

impl BusState {
    pub fn load(sources: &EcuForensicsSources) -> Result<Self, String> {
        let mut state = Self::default();
        let mdf_opt = if let Some(p) = sources.mdf4_path.as_deref() {
            Some(Mdf4File::open_file(Path::new(p))?)
        } else if let Some(bytes) = &sources.mdf4 {
            Some(Mdf4File::open(bytes)?)
        } else {
            None
        };
        if let Some(mdf) = mdf_opt {
            state.view = EcuBusView::Mdf4;
            let mut depths = BTreeMap::new();
            for channel in mdf.channels() {
                let depth = channel
                    .parent
                    .and_then(|parent| depths.get(&(channel.group, parent)))
                    .map_or(0, |parent| parent + 1);
                depths.insert((channel.group, channel.channel), depth);
                state.mdf4.push(Mdf4ChannelRow {
                    group: channel.group,
                    channel: channel.channel,
                    depth,
                    name: channel.name.clone(),
                    unit: channel.unit.clone(),
                    summary: channel.clone(),
                });
            }
        }
        Ok(state)
    }

    pub fn select(
        &mut self,
        sources: Option<&EcuForensicsSources>,
        view: EcuBusView,
        offset: usize,
    ) {
        self.view = view;
        self.offset = offset;
        if let Some(sources) = sources
            && let Some(capture) = &sources.capture
        {
            match view {
                EcuBusView::J1939 => {
                    self.j1939
                        .get_or_insert_with(|| decode_j1939(&capture.frames, sources.bus.as_ref()));
                }
                EcuBusView::Canopen => {
                    self.canopen.get_or_insert_with(|| {
                        decode_canopen(&capture.frames, sources.canopen.as_ref())
                    });
                }
                EcuBusView::FrameRe => {
                    self.frame_re.get_or_insert_with(|| {
                        analyze_unknown_frames_with_databases(
                            capture,
                            sources.bus.as_ref(),
                            sources.lin.as_ref(),
                            sources.canopen.as_ref(),
                        )
                    });
                }
                _ => {}
            }
        }
    }

    pub fn sample(
        &mut self,
        sources: Option<&EcuForensicsSources>,
        group: usize,
        channel: usize,
        offset: usize,
    ) -> Result<(), String> {
        let srcs = sources.ok_or("Load an MDF4 recording first.")?;
        let window = if let Some(p) = srcs.mdf4_path.as_deref() {
            Mdf4File::open_file(Path::new(p))?.samples(group, channel, offset, PAGE)?
        } else if let Some(bytes) = &srcs.mdf4 {
            Mdf4File::open(bytes)?.samples(group, channel, offset, PAGE)?
        } else {
            return Err("Load an MDF4 recording first.".into());
        };
        self.samples = Some(window);
        self.view = EcuBusView::Mdf4;
        Ok(())
    }

    pub fn correlation_rows(&self) -> Vec<BusCorrelationRow> {
        let mut rows = Vec::new();
        let Some(correlations) = &self.correlations else {
            return rows;
        };
        for t in &correlations.tls_doip_correlations {
            let mut targets = Vec::new();
            if let Some(va) = t.gateway_handler_va {
                targets.push(EcuJumpTarget::at("Gateway DoIP/SOMEIP", va, true));
            }
            if let Some(va) = t.ecu_dcm_handler_va {
                targets.push(EcuJumpTarget::at("ECU Dcm", va, true));
            }
            if !targets.is_empty() {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "TLS decrypted {} · {}:{} · UDS 0x{:02X}",
                        t.tls_version,
                        t.dst_ip,
                        t.dst_port,
                        t.uds_sid.unwrap_or(0)
                    ),
                    targets,
                });
            }
        }
        for sd in &correlations.someip_sd_correlations {
            if let Some(va) = sd.gateway_handler_va {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "{}SOME/IP-SD {} · 0x{:04X}:0x{:04X} ({})",
                        if sd.rogue { "ROGUE OFFER · " } else { "" },
                        sd.action,
                        sd.service_id,
                        sd.instance_id,
                        sd.src_ip
                    ),
                    targets: vec![EcuJumpTarget::at("ara::com Handler", va, true)],
                });
            }
        }
        for sc in &correlations.secoc_correlations {
            let mut targets = Vec::new();
            if let Some(va) = sc.recovered_key_va {
                targets.push(EcuJumpTarget::at("SecOC Key", va, false));
            }
            if let Some(va) = sc.ecu_canif_or_secoc_va {
                targets.push(EcuJumpTarget::at("CanIf/SecOC", va, true));
            }
            if !targets.is_empty() {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "SecOC {} 0x{:X} · {} valid · {} forged · {} replay",
                        sc.bus, sc.id, sc.valid_frames, sc.mac_mismatches, sc.freshness_replays
                    ),
                    targets,
                });
            }
        }
        for fr in &correlations.flexray_correlations {
            if let Some(va) = fr.firmware_handler_va {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "FlexRay Slot {} · {} · {} frames ({} CRC err)",
                        fr.slot_id,
                        fr.fibex_frame_name.as_deref().unwrap_or("Slot"),
                        fr.frame_count,
                        fr.header_crc_errors
                    ),
                    targets: vec![EcuJumpTarget::at("FlexRay Handler", va, true)],
                });
            }
        }
        for xl in &correlations.canxl_correlations {
            if let Some(va) = xl.firmware_handler_va {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "CAN XL 0x{:03X} SDT 0x{:02X} VCID {} · {} frames",
                        xl.priority_id, xl.sdt, xl.vcid, xl.frame_count
                    ),
                    targets: vec![EcuJumpTarget::at("CAN XL Handler", va, true)],
                });
            }
        }
        for c in &correlations.can_correlations {
            if let Some(va) = c.firmware_canif_handler {
                rows.push(BusCorrelationRow {
                    label: format!(
                        "CAN 0x{:X} · {} · {} frames",
                        c.can_id,
                        c.dbc_name.as_deref().unwrap_or("CAN frame"),
                        c.frame_count
                    ),
                    targets: vec![EcuJumpTarget::at("CanIf", va, true)],
                });
            }
        }
        for c in &correlations.uds_correlations {
            if let Some(va) = c.firmware_handler_va {
                rows.push(BusCorrelationRow {
                    label: format!("UDS 0x{:02X} · {}", c.sid, c.service_name),
                    targets: vec![EcuJumpTarget::at("Dcm", va, true)],
                });
            }
        }
        for c in &correlations.dtc_correlations {
            if let Some(va) = c.linked_sid_19_handler {
                rows.push(BusCorrelationRow {
                    label: format!("{} · status 0x{:02X}", c.dtc_text, c.status),
                    targets: vec![EcuJumpTarget::at("Dem", va, true)],
                });
            }
        }
        for c in correlations
            .calibration_correlations
            .iter()
            .filter(|c| !c.firmware_xrefs.is_empty() || !c.map_cells.is_empty())
        {
            let mut targets: Vec<_> = c
                .firmware_xrefs
                .iter()
                .map(|xref| {
                    EcuJumpTarget::at("Calibration reference", xref.instruction_address, true)
                })
                .collect();
            if let Some(va) = c.normalized_va {
                targets.push(EcuJumpTarget::at("Calibration data", va, false));
            }
            rows.push(BusCorrelationRow {
                label: format!("{} · 0x{:X}", c.observation, c.address),
                targets,
            });
        }
        rows
    }

    fn page(&self, sources: Option<&EcuForensicsSources>) -> BusPage {
        let mut page = BusPage::new(self.offset);
        let Some(sources) = sources else { return page };
        let Some(capture) = &sources.capture else {
            return page;
        };
        match self.view {
            EcuBusView::Can => {
                page.push(&capture.frames, |f| {
                    let definition = sources.bus.as_ref().and_then(|db| {
                        db.messages
                            .iter()
                            .find(|m| m.id == f.id && m.extended == f.extended)
                    });
                    let signals = definition.map(|m| decode_frame_signals(m, &f.data));
                    ProtocolRow {
                        label: format!(
                            "CAN 0x{:X} · {} · {} bytes",
                            f.id,
                            definition.map_or("Ch.", |m| &m.name),
                            f.data.len()
                        ),
                        detail: json!({"frame": f, "signals": signals}),
                    }
                });
            }
            EcuBusView::Uds => {
                page.push(&capture.uds_transactions, |tx| ProtocolRow {
                    label: format!("0x{:02X} · {}", tx.sid, tx.service_name),
                    detail: json!(tx),
                });
                page.events("DoIP", &capture.doip_packets);
            }
            EcuBusView::FlexRay => {
                page.push(&capture.flexray_frames, |fr| {
                    let sigs = sources
                        .fibex
                        .as_ref()
                        .map(|fdb| decode_flexray_frame_signals(fdb, fr))
                        .unwrap_or_default();
                    let badge = if !fr.header_crc_valid {
                        " · HEADER CRC ERR"
                    } else if fr.frame_crc_valid == Some(false) {
                        " · FRAME CRC ERR"
                    } else {
                        ""
                    };
                    ProtocolRow {
                        label: format!(
                            "FlexRay Slot {} Cyc {} Ch {:?} · {}B{}",
                            fr.slot_id, fr.cycle, fr.channel, fr.payload_length, badge
                        ),
                        detail: json!({"frame": fr, "fibex_signals": sigs}),
                    }
                });
            }
            EcuBusView::CanXl => {
                page.push(&capture.canxl_frames, |xl| {
                    let eth = if matches!(xl.sdt, 0x04 | 0x05) {
                        " · ETH-TUNNELED"
                    } else {
                        ""
                    };
                    ProtocolRow {
                        label: format!(
                            "CAN XL 0x{:03X} · SDT 0x{:02X} · VCID {} · {}B{}",
                            xl.priority_id, xl.sdt, xl.vcid, xl.dlc, eth
                        ),
                        detail: json!(xl),
                    }
                });
            }
            EcuBusView::SomeIpSd => {
                if let Some(sd) = &capture.someip_sd_report {
                    page.push(&sd.anomalies, |a| {
                        let tag = match a.kind.as_str() {
                            "rogue_offer_service" => "ROGUE OFFER",
                            "spoofed_endpoint_offer" => "SPOOFED ENDPOINT",
                            "rpc_interface_version_mismatch" | "version_mismatch_offer" => {
                                "VERSION MISMATCH"
                            }
                            _ => "SD ANOMALY",
                        };
                        ProtocolRow {
                            label: format!(
                                "{tag} · 0x{:04X}:0x{:04X} from {}",
                                a.service_id, a.instance_id, a.src_ip
                            ),
                            detail: json!(a),
                        }
                    });
                    page.push(&sd.active_offers, |o| ProtocolRow {
                        label: format!(
                            "OfferService · 0x{:04X}:0x{:04X} TTL={} ({})",
                            o.service_id, o.instance_id, o.ttl, o.src_ip
                        ),
                        detail: json!(o),
                    });
                }
                page.events("SOME/IP-SD", &capture.someip_sd_entries);
            }
            EcuBusView::TlsSessions => {
                page.push(&capture.tls_sessions, |s| ProtocolRow {
                    label: format!(
                        "TLS decrypted · #{} {} {} · {}:{} -> {}:{}",
                        s.session_id,
                        s.tls_version,
                        s.cipher_suite_name,
                        s.src_ip,
                        s.src_port,
                        s.dst_ip,
                        s.dst_port
                    ),
                    detail: json!(s),
                });
                let dec_doips: Vec<_> = capture
                    .doip_meta
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.tls_decrypted)
                    .filter_map(|(i, m)| capture.doip_packets.get(i).map(|p| (m, p)))
                    .collect();
                page.push(&dec_doips, |(m, p)| ProtocolRow {
                    label: format!(
                        "TLS decrypted DoIP #{} · type 0x{:04X}",
                        m.tls_session_id.unwrap_or(0),
                        p.payload_type
                    ),
                    detail: json!({"meta": m, "packet": p}),
                });
            }
            EcuBusView::SecOc => {
                if let Some(sec) = &capture.secoc_audit {
                    page.push(&sec.alerts, |a| {
                        let badge = match a.verdict {
                            SecOcVerdict::Valid => "SecOC VALID",
                            SecOcVerdict::MacMismatch => "SecOC FORGED",
                            SecOcVerdict::FreshnessReplay => "SecOC REPLAY",
                            SecOcVerdict::FreshnessJump => "SecOC JUMP",
                            SecOcVerdict::MissingKey => "SecOC MISSING KEY",
                        };
                        ProtocolRow {
                            label: format!("{badge} · {} 0x{:X} · {}", a.bus, a.id, a.detail),
                            detail: json!(a),
                        }
                    });
                    page.push(&sec.streams, |st| ProtocolRow {
                        label: format!(
                            "SecOC {} 0x{:X} · {} valid / {} forged / {} replay ({})",
                            st.bus,
                            st.id,
                            st.valid_frames,
                            st.mac_mismatches,
                            st.freshness_replays,
                            st.key_source
                        ),
                        detail: json!(st),
                    });
                }
            }
            EcuBusView::E2e => {
                if let Some(e2e) = &capture.e2e_audit {
                    page.push(&e2e.streams, |st| {
                        let badge = if st.crc_errors > 0 {
                            " · E2E CRC ERR"
                        } else if st.counter_jumps > 0 || st.counter_repeats > 0 {
                            " · E2E COUNTER ERR"
                        } else {
                            ""
                        };
                        ProtocolRow {
                            label: format!(
                                "{} {} 0x{:X} · {} frames{}",
                                st.profile, st.bus, st.id, st.total_frames, badge
                            ),
                            detail: json!(st),
                        }
                    });
                }
            }
            EcuBusView::Lin => {
                page.events("LIN", &capture.lin_frames);
                page.events("LIN-TP", &capture.lin_uds_transactions);
            }
            EcuBusView::J1939 => {
                page.events("PGN / transport", self.j1939.as_deref().unwrap_or_default())
            }
            EcuBusView::Canopen => {
                page.events("SDO / PDO", self.canopen.as_deref().unwrap_or_default())
            }
            EcuBusView::XcpCcp => {
                page.events("XCP transaction", &capture.xcp_events);
                page.events("XCP DAQ", &capture.xcp_daq_samples);
                page.events("CCP transaction", &capture.ccp_events);
                page.events("CCP DAQ", &capture.ccp_daq_samples);
            }
            EcuBusView::Ethernet => {
                page.events("gPTP", &capture.gptp_packets);
                page.events("AVTP", &capture.avtp_packets);
                page.events("SOME/IP", &capture.someip_packets);
            }
            EcuBusView::FrameRe => {
                if let Some(report) = &self.frame_re {
                    page.push(&report.entries, |row| ProtocolRow {
                        label: format!(
                            "CAN 0x{:X} · {} counter candidates · {} checksum candidates · {:?}",
                            row.can_id,
                            row.rolling_counters.len(),
                            row.checksums.len(),
                            row.auth_classification
                        ),
                        detail: json!(row),
                    });
                    page.events("LIN integrity", &report.lin);
                    page.events("J1939 stream", &report.j1939);
                    page.events("CANopen SDO", &report.canopen_sdos);
                    page.events("CANopen PDO", &report.canopen_pdos);
                }
            }
            EcuBusView::Correlations => page.push(&self.correlation_rows(), |row| ProtocolRow {
                label: row.label.clone(),
                detail: json!(row.targets),
            }),
            EcuBusView::Mdf4 => page.push(&self.mdf4, |row| ProtocolRow {
                label: row.name.clone(),
                detail: json!(row),
            }),
            EcuBusView::Hil => {
                if let Some(hil) = &self.hil_report {
                    let action = hil["action"].as_str().unwrap_or("hil");
                    let rows = vec![ProtocolRow {
                        label: format!("HIL · {action}"),
                        detail: hil.clone(),
                    }];
                    page.push(&rows, |r| ProtocolRow {
                        label: r.label.clone(),
                        detail: r.detail.clone(),
                    });
                }
            }
        }
        page
    }

    pub fn snapshot(&self, sources: Option<&EcuForensicsSources>) -> Value {
        json!({
            "view": self.view, "page": self.page(sources),
            "capture_format": sources.and_then(|s| s.capture.as_ref()).map(|c| &c.format),
            "mdf_samples": self.samples,
            "hil_report": self.hil_report,
        })
    }

    pub fn draw(
        &mut self,
        ui: &mut Ui,
        sources: Option<&EcuForensicsSources>,
        action: &mut Option<PanelAction>,
    ) {
        egui::ComboBox::from_id_salt("ecu_bus_view")
            .selected_text(self.view.label())
            .show_ui(ui, |ui| {
                for view in EcuBusView::ALL {
                    if ui
                        .selectable_label(self.view == view, view.label())
                        .clicked()
                    {
                        *action = Some(PanelAction::Bus(view));
                    }
                }
            });
        if self.view == EcuBusView::Hil {
            if let Some(hil) = &self.hil_report {
                ui.strong(format!(
                    "HIL / Live Simulation · {}",
                    hil["action"].as_str().unwrap_or("report")
                ));
                if let Some(va_str) = hil["handler_va"].as_str()
                    && let Ok(va) = u64::from_str_radix(va_str.trim_start_matches("0x"), 16)
                    && ui.button(format!("Jump to ECU handler {va_str}")).clicked()
                {
                    *action = Some(PanelAction::Jump(EcuJumpTarget::at(
                        format!("HIL handler {va_str}"),
                        va,
                        true,
                    )));
                }
                ui.monospace(serde_json::to_string_pretty(hil).unwrap_or_default());
            } else {
                ui.label("Run hil_restbus, hil_mitm, hil_virtual_ecu, hil_coverage, or hil_script, or load a HIL report.");
            }
            return;
        }
        let Some(capture) = sources.and_then(|s| s.capture.as_ref()) else {
            ui.label("Load a recorded bus capture or MDF4 file.");
            return;
        };
        let page = self.page(sources);
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{} · {} records", capture.format, page.total));
            if ui
                .add_enabled(self.offset > 0, egui::Button::new("Previous"))
                .clicked()
            {
                self.offset = self.offset.saturating_sub(PAGE);
            }
            if let Some(offset) = page.next_offset
                && ui.button("Next").clicked()
            {
                self.offset = offset;
            }
        });
        match self.view {
            EcuBusView::Correlations => {
                for row in self.correlation_rows().iter().skip(page.offset).take(PAGE) {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(&row.label);
                        draw_links(ui, &row.targets, action);
                    });
                }
            }
            EcuBusView::Mdf4 => {
                if let Some(report) = &capture.mdf4 {
                    ui.label(format!(
                        "MDF version {} · {} channel groups",
                        report.version,
                        report.groups.len()
                    ));
                    let mut previous = None;
                    for row in self.mdf4.iter().skip(page.offset).take(PAGE) {
                        if previous != Some(row.group) {
                            let group = report.groups.iter().find(|g| g.group == row.group);
                            ui.strong(format!(
                                "Group {} · {}",
                                row.group,
                                group.map_or("", |g| &g.acquisition_name)
                            ));
                            previous = Some(row.group);
                        }
                        ui.horizontal(|ui| {
                            ui.add_space(12.0 * (row.depth + 1) as f32);
                            if ui.link(format!("{} {}", row.name, row.unit)).clicked() {
                                *action = Some(PanelAction::Mdf(row.group, row.channel, 0));
                            }
                            ui.weak(format!("{} bits", row.summary.bit_count));
                        });
                    }
                }
                if let Some(samples) = &self.samples {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!(
                            "Group {} · channel {} · {} samples",
                            samples.group, samples.channel, samples.total
                        ));
                        if ui
                            .add_enabled(samples.offset > 0, egui::Button::new("Previous samples"))
                            .clicked()
                        {
                            *action = Some(PanelAction::Mdf(
                                samples.group,
                                samples.channel,
                                samples.offset.saturating_sub(PAGE),
                            ));
                        }
                        if let Some(offset) = samples.next_offset
                            && ui.button("Next samples").clicked()
                        {
                            *action =
                                Some(PanelAction::Mdf(samples.group, samples.channel, offset));
                        }
                    });
                    for item in &samples.items {
                        ui.monospace(format!(
                            "#{} · t={} · {} · {:?}",
                            item.index,
                            item.timestamp_s
                                .map_or_else(|| "—".into(), |v| v.to_string()),
                            if item.valid { "valid" } else { "invalid" },
                            item.value
                        ));
                    }
                }
            }
            _ => {
                for (index, row) in page.items.iter().enumerate() {
                    egui::CollapsingHeader::new(&row.label)
                        .id_salt((self.view.label(), page.offset + index))
                        .show(ui, |ui| {
                            ui.monospace(
                                serde_json::to_string_pretty(&row.detail).unwrap_or_default(),
                            );
                        });
                }
            }
        }
    }
}
