#![forbid(unsafe_code)]

use crate::ecu_tools::{EcuArgs, page_items};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use zeus_analysis::{
    Analysis, Document,
    ecu::{RecoveredSecOcKey, extract_secoc_key_candidates},
};
use zeus_firmware::automotive::hil::{
    BusTransport, E2eTxSigner, FaultRule, HilBusKind, HilFrame, LivePcapngRecorder, MitmBridge,
    MitmRunReport, RestbusEngine, SafetyInterlock, SafetyPolicy, SecOcTxSigner, UdpEthBusTransport,
    UdpWireMode, VirtualBusHub,
};
use zeus_firmware::automotive::{
    A2lDatabase, AdaptiveManifest, BusCapture, BusDatabase, E2eProfileKind, FibexDatabase,
    LinDatabase, SecOcStreamSpec, decode_hex_16, parse_a2l, parse_adaptive_manifest_json,
    parse_capture_with_options, parse_dbc, parse_fibex, parse_ldf,
};
use zeus_script::hil_engine::{
    HilCoverageTester, VirtualEcuResponse, VirtualEcuTwin, XcpUdpClient, run_hil_rhai_script,
    serve_udp_twin_and_xcp,
};

#[derive(Debug, Default, Deserialize)]
struct HilConfigJson {
    #[serde(default)]
    e2e_configs: Vec<HilE2eConfigEntry>,
    #[serde(default)]
    secoc_freshness_hint: Option<u64>,
    #[serde(default)]
    secoc_data_id: Option<u16>,
    #[serde(default)]
    secoc_can_id: Option<u32>,
    #[serde(default)]
    e2e_profile: Option<String>,
    #[serde(default)]
    e2e_data_id: Option<u32>,
    #[serde(default)]
    period_ms: Option<u32>,
    #[serde(default)]
    ram_init: Vec<HilRamSeed>,
}

#[derive(Debug, Deserialize)]
struct HilE2eConfigEntry {
    id: u32,
    profile: String,
    data_id: u32,
}

#[derive(Debug, Deserialize)]
struct HilRamSeed {
    addr: u64,
    hex: String,
}

fn parse_u64_val(v: &Value) -> Result<u64, String> {
    if let Some(u) = v.as_u64() {
        return Ok(u);
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).map_err(|_| format!("Invalid hex address '{s}'."));
        }
        return t
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer address '{s}'."));
    }
    Err("Expected integer or hex string address.".into())
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Hex payload length must be even.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(
            u8::from_str_radix(&clean[i..i + 2], 16)
                .map_err(|_| "Invalid hex character.".to_string())?,
        );
    }
    Ok(out)
}

fn read_text_or_inline(spec: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let p = Path::new(s);
    if p.exists() && p.is_file() {
        let txt = std::fs::read_to_string(p)
            .map_err(|e| format!("Failed to read '{}': {e}", p.display()))?;
        return Ok(Some(txt));
    }
    Ok(Some(s.to_owned()))
}

fn parse_e2e_profile_str(s: &str) -> Result<E2eProfileKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "profile1" | "p1" | "1" => Ok(E2eProfileKind::Profile1),
        "profile2" | "p2" | "2" => Ok(E2eProfileKind::Profile2),
        "profile4" | "p4" | "4" => Ok(E2eProfileKind::Profile4),
        "profile5" | "p5" | "5" => Ok(E2eProfileKind::Profile5),
        "profile6" | "p6" | "6" => Ok(E2eProfileKind::Profile6),
        "profile7" | "p7" | "7" => Ok(E2eProfileKind::Profile7),
        other => Err(format!("Unsupported E2E profile '{other}'.")),
    }
}

fn load_safety_policy(args: &EcuArgs) -> Result<SafetyPolicy, String> {
    let mut policy = if let Some(txt) = read_text_or_inline(args.safety_policy_json.as_deref())? {
        serde_json::from_str::<SafetyPolicy>(&txt)
            .map_err(|e| format!("Invalid safety_policy_json: {e}"))?
    } else {
        SafetyPolicy::default()
    };
    if args.allow_live_tx {
        policy.allow_live_tx = true;
    }
    Ok(policy)
}

fn load_hil_config(args: &EcuArgs) -> Result<HilConfigJson, String> {
    if let Some(txt) = read_text_or_inline(args.hil_config_path.as_deref())? {
        serde_json::from_str::<HilConfigJson>(&txt)
            .map_err(|e| format!("Invalid hil_config_path JSON: {e}"))
    } else {
        Ok(HilConfigJson::default())
    }
}

fn load_dbc_opt(path: Option<&str>) -> Result<Option<BusDatabase>, String> {
    path.map(|p| {
        let s = std::fs::read_to_string(p).map_err(|e| format!("Read DBC '{p}': {e}"))?;
        parse_dbc(&s)
    })
    .transpose()
}

fn load_fibex_opt(path: Option<&str>) -> Result<Option<FibexDatabase>, String> {
    path.map(|p| {
        let s = std::fs::read_to_string(p).map_err(|e| format!("Read FIBEX '{p}': {e}"))?;
        parse_fibex(&s)
    })
    .transpose()
}

fn load_ldf_opt(path: Option<&str>) -> Result<Option<LinDatabase>, String> {
    path.map(|p| {
        let s = std::fs::read_to_string(p).map_err(|e| format!("Read LDF '{p}': {e}"))?;
        parse_ldf(&s)
    })
    .transpose()
}

fn load_a2l_opt(path: Option<&str>) -> Result<Option<A2lDatabase>, String> {
    path.map(|p| {
        let s = std::fs::read_to_string(p).map_err(|e| format!("Read A2L '{p}': {e}"))?;
        parse_a2l(&s)
    })
    .transpose()
}

fn load_manifest_opt(path: Option<&str>) -> Result<Option<AdaptiveManifest>, String> {
    let Some(spec) = path else {
        return Ok(None);
    };
    let mut merged = AdaptiveManifest::default();
    for p in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let s = std::fs::read_to_string(p).map_err(|e| format!("Read manifest '{p}': {e}"))?;
        merged.merge(parse_adaptive_manifest_json(&s)?);
    }
    Ok(Some(merged))
}

fn load_ecu_analysis_opt(
    args: &EcuArgs,
    open_doc: Option<&Document>,
) -> Result<Option<Arc<Analysis>>, String> {
    if let Some(p) = args.ecu_binary_path.as_deref() {
        let doc = Document::open(Path::new(p).to_path_buf(), None, None, None)?;
        return Ok(Some(Arc::clone(doc.analysis.as_arc())));
    }
    Ok(open_doc.map(|d| Arc::clone(d.analysis.as_arc())))
}

fn resolve_hil_secoc_specs(
    args: &EcuArgs,
    cfg: &HilConfigJson,
    ecu_analysis: Option<&Analysis>,
) -> Result<(Vec<SecOcStreamSpec>, Vec<RecoveredSecOcKey>), String> {
    let mut specs = Vec::new();
    let mut recovered = Vec::new();
    if let Some(ref raw) = args.secoc_keys {
        let trimmed = raw.trim();
        let text = if Path::new(trimmed).exists() {
            std::fs::read_to_string(trimmed).map_err(|e| format!("Read secoc_keys: {e}"))?
        } else {
            trimmed.to_owned()
        };
        if text.trim_start().starts_with('[') {
            specs = serde_json::from_str(&text)
                .map_err(|e| format!("Invalid SecOcStreamSpec JSON array: {e}"))?;
        } else {
            for (idx, part) in text
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .enumerate()
            {
                let k = decode_hex_16(part)?;
                let id = cfg.secoc_can_id.unwrap_or(0x210 + idx as u32);
                let did = cfg.secoc_data_id.unwrap_or(id as u16);
                let mut sp = SecOcStreamSpec::new("can", id, did, k);
                sp.initial_freshness_hint = cfg.secoc_freshness_hint;
                specs.push(sp);
            }
        }
    }
    if let Some(analysis) = ecu_analysis {
        recovered = extract_secoc_key_candidates(analysis, None);
        if specs.is_empty() && !recovered.is_empty() {
            let k = decode_hex_16(&recovered[0].key_hex)?;
            let id = cfg.secoc_can_id.unwrap_or(0x210);
            let did = cfg.secoc_data_id.unwrap_or(id as u16);
            let mut sp = SecOcStreamSpec::new("can", id, did, k);
            sp.key_source = format!("firmware:0x{:x}", recovered[0].va);
            sp.initial_freshness_hint = cfg.secoc_freshness_hint;
            specs.push(sp);
        }
    }
    Ok((specs, recovered))
}

fn parse_signal_overrides(spec: Option<&str>) -> Result<Vec<(u32, String, f64)>, String> {
    let Some(txt) = read_text_or_inline(spec)? else {
        return Ok(Vec::new());
    };
    let val: Value =
        serde_json::from_str(&txt).map_err(|e| format!("Invalid signal_overrides_json: {e}"))?;
    let mut out = Vec::new();
    match val {
        Value::Array(arr) => {
            for entry in arr {
                let id = entry["id"]
                    .as_u64()
                    .ok_or("signal_overrides entry missing integer 'id'")?
                    as u32;
                let sig = entry["signal"]
                    .as_str()
                    .ok_or("signal_overrides entry missing string 'signal'")?
                    .to_owned();
                let v = entry["value"]
                    .as_f64()
                    .ok_or("signal_overrides entry missing numeric 'value'")?;
                out.push((id, sig, v));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let Some((id_s, sig)) = k.split_once(':') else {
                    return Err(format!(
                        "Object key '{k}' in signal_overrides must be '<ID>:<Signal>'."
                    ));
                };
                let id = parse_u64_val(&Value::String(id_s.to_owned()))? as u32;
                let num = v
                    .as_f64()
                    .ok_or("Signal override value must be a number.")?;
                out.push((id, sig.to_owned(), num));
            }
        }
        _ => return Err("signal_overrides_json must be a JSON array or object.".into()),
    }
    Ok(out)
}

fn capture_to_hil_frames(cap: &BusCapture) -> Vec<HilFrame> {
    let mut out =
        Vec::with_capacity(cap.frames.len() + cap.flexray_frames.len() + cap.canxl_frames.len());
    for f in &cap.frames {
        out.push(HilFrame {
            timestamp_us: (f.timestamp_s * 1_000_000.0).max(0.0) as u64,
            bus: if f.fd {
                HilBusKind::CanFd
            } else {
                HilBusKind::Can
            },
            channel: f.channel,
            id: f.id,
            extended: f.extended,
            fd: f.fd,
            brs: f.fd,
            vcid: 0,
            sdt: 0,
            cycle: 0,
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            payload: f.data.clone(),
            tags: Vec::new(),
        });
    }
    for fr in &cap.flexray_frames {
        out.push(HilFrame::flexray(
            (fr.timestamp_s * 1_000_000.0).max(0.0) as u64,
            fr.slot_id,
            fr.cycle,
            1,
            fr.payload.clone(),
        ));
    }
    for xl in &cap.canxl_frames {
        out.push(HilFrame::canxl(
            (xl.timestamp_s * 1_000_000.0).max(0.0) as u64,
            u32::from(xl.priority_id),
            xl.sdt,
            xl.vcid,
            xl.data.clone(),
        ));
    }
    out
}

pub(crate) fn run_hil_action(document: Option<&Document>, args: EcuArgs) -> Result<Value, String> {
    let (off, lim) = page_items_bounds(&args)?;
    let policy = load_safety_policy(&args)?;
    let cfg = load_hil_config(&args)?;

    match args.action.as_str() {
        "hil_restbus" => run_hil_restbus(document, &args, policy, &cfg, off, lim),
        "hil_mitm" => run_hil_mitm(document, &args, policy, &cfg, off, lim),
        "hil_virtual_ecu" => run_hil_virtual_ecu(document, &args, policy, &cfg, off, lim),
        "hil_coverage" => run_hil_coverage(document, &args, &cfg, off, lim),
        "hil_xcp" => run_hil_xcp(document, &args, policy, &cfg, off, lim),
        "hil_script" => run_hil_script(document, &args, policy, &cfg, off, lim),
        other => Err(format!("Unsupported HIL action '{other}'.")),
    }
}

fn page_items_bounds(args: &EcuArgs) -> Result<(usize, usize), String> {
    let off = args.offset.unwrap_or(0);
    let lim = args.limit.unwrap_or(32);
    if !(1..=64).contains(&lim) {
        return Err("Pagination limit must satisfy 1 <= limit <= 64.".into());
    }
    Ok((off, lim))
}

fn run_hil_restbus(
    document: Option<&Document>,
    args: &EcuArgs,
    policy: SafetyPolicy,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let ecu_analysis = load_ecu_analysis_opt(args, document)?;
    let dbc = load_dbc_opt(args.dbc_path.as_deref())?;
    let fibex = load_fibex_opt(args.fibex_path.as_deref())?;
    let ldf = load_ldf_opt(args.ldf_path.as_deref())?;
    let manifest = load_manifest_opt(args.manifest_path.as_deref())?;
    let (secoc_specs, recovered_keys) =
        resolve_hil_secoc_specs(args, cfg, ecu_analysis.as_deref())?;

    let mut e2e_configs = Vec::new();
    for entry in &cfg.e2e_configs {
        e2e_configs.push((
            entry.id,
            parse_e2e_profile_str(&entry.profile)?,
            entry.data_id,
        ));
    }
    if let (Some(p), Some(did)) = (cfg.e2e_profile.as_deref(), cfg.e2e_data_id)
        && let Some(ref db) = dbc
        && let Some(m) = db.messages.first()
    {
        e2e_configs.push((m.id, parse_e2e_profile_str(p)?, did));
    }

    let mut engine = RestbusEngine::from_databases(
        dbc.as_ref(),
        fibex.as_ref(),
        ldf.as_ref(),
        manifest.as_ref(),
        &secoc_specs,
        &e2e_configs,
        SafetyInterlock::new(policy),
    );
    if let Some(p_ms) = cfg.period_ms {
        for item in &mut engine.items {
            item.period_ms = p_ms.max(1);
        }
    }
    for (id, sig, val) in parse_signal_overrides(args.signal_overrides_json.as_deref())? {
        engine.override_signal(id, sig, val);
    }

    let duration_ms = args.hil_duration_ms.unwrap_or(100).min(10_000);
    let mut rec = args
        .pcapng_out_path
        .as_deref()
        .map(LivePcapngRecorder::create)
        .transpose()?;

    let mut rep = if let Some(endpoint) = args.hil_endpoint.as_deref() {
        let mut udp = UdpEthBusTransport::bind(
            "hil_restbus_udp",
            "127.0.0.1:0",
            Some(endpoint.to_owned()),
            UdpWireMode::ZeusProbe,
        )?;
        engine.run_realtime(duration_ms, &mut udp, rec.as_mut())?
    } else {
        let hub = VirtualBusHub::new();
        let mut port = hub.attach("hil_restbus_virtual");
        engine.run_deterministic(duration_ms, 10, &mut port, rec.as_mut())?
    };
    rep.recorded_pcapng = args.pcapng_out_path.clone();

    Ok(json!({
        "action": "hil_restbus",
        "schedule_items": engine.items.len(),
        "frames_sent": rep.frames_sent,
        "frames_blocked": rep.frames_blocked,
        "e2e_signed_frames": rep.e2e_signed_frames,
        "secoc_signed_frames": rep.secoc_signed_frames,
        "per_id_counts": rep.per_id_counts,
        "jitter_us": rep.jitter_us,
        "recovered_firmware_keys": recovered_keys,
        "recorded_pcapng": rep.recorded_pcapng,
        "safety_events_page": page_items(&rep.safety_events, off, lim),
    }))
}

fn run_hil_mitm(
    document: Option<&Document>,
    args: &EcuArgs,
    policy: SafetyPolicy,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let ecu_analysis = load_ecu_analysis_opt(args, document)?;
    let dbc = load_dbc_opt(args.dbc_path.as_deref())?;
    let fibex = load_fibex_opt(args.fibex_path.as_deref())?;
    let (secoc_specs, _) = resolve_hil_secoc_specs(args, cfg, ecu_analysis.as_deref())?;

    let rules: Vec<FaultRule> =
        if let Some(txt) = read_text_or_inline(args.fault_rules_json.as_deref())? {
            serde_json::from_str(&txt).map_err(|e| format!("Invalid fault_rules_json: {e}"))?
        } else {
            Vec::new()
        };

    let mut e2e_signers = BTreeMap::new();
    for entry in &cfg.e2e_configs {
        e2e_signers.insert(
            entry.id,
            E2eTxSigner::new(parse_e2e_profile_str(&entry.profile)?, entry.data_id),
        );
    }
    if let (Some(p), Some(did)) = (cfg.e2e_profile.as_deref(), cfg.e2e_data_id)
        && let Some(ref db) = dbc
        && let Some(m) = db.messages.first()
    {
        e2e_signers.insert(m.id, E2eTxSigner::new(parse_e2e_profile_str(p)?, did));
    }

    let mut secoc_signers = BTreeMap::new();
    for sp in &secoc_specs {
        secoc_signers.insert(sp.id, SecOcTxSigner::new(sp.clone()));
    }

    let mut mitm = MitmBridge::new(
        rules,
        dbc.clone(),
        e2e_signers.clone(),
        secoc_signers,
        SafetyInterlock::new(policy),
    );
    let mut rec = args
        .pcapng_out_path
        .as_deref()
        .map(LivePcapngRecorder::create)
        .transpose()?;

    let mut rep = if let Some(endpoint) = args.hil_endpoint.as_deref() {
        let Some((listen_a, target_b)) = endpoint.split_once("->") else {
            return Err("For live hil_mitm, specify --hil-endpoint LISTEN_A->TARGET_B.".into());
        };
        let mut port_a =
            UdpEthBusTransport::bind("mitm_a", listen_a.trim(), None, UdpWireMode::ZeusProbe)?;
        let listen_actual = port_a.local_addr()?;
        if let Some(out_p) = args.output_path.as_deref() {
            std::fs::write(
                out_p,
                serde_json::to_string_pretty(&json!({
                    "mitm_listen_addr": listen_actual,
                    "target_b": target_b.trim(),
                }))
                .map_err(|e| format!("Serialize mitm endpoint info: {e}"))?,
            )
            .map_err(|e| format!("Write mitm endpoint info '{out_p}': {e}"))?;
        }
        let mut port_b = UdpEthBusTransport::bind(
            "mitm_b",
            "127.0.0.1:0",
            Some(target_b.trim().to_owned()),
            UdpWireMode::ZeusProbe,
        )?;
        let dur = Duration::from_millis(args.hil_duration_ms.unwrap_or(500).min(15_000));
        mitm.run_for(&mut port_a, &mut port_b, dur, rec.as_mut())?
    } else {
        // Offline/Virtual MitM bridge over input capture OR RestbusEngine frames
        let in_frames = if let Some(cap_p) = args.capture_path.as_deref() {
            let bytes = std::fs::read(cap_p).map_err(|e| format!("Read capture '{cap_p}': {e}"))?;
            let cap = parse_capture_with_options(&bytes, Some(cap_p), Default::default())?;
            capture_to_hil_frames(&cap)
        } else {
            let hub_gen = VirtualBusHub::new();
            let mut gen_tx = hub_gen.attach("gen_tx");
            let mut gen_rx = hub_gen.attach("gen_rx");
            let e2e_list: Vec<_> = e2e_signers
                .iter()
                .map(|(id, s)| (*id, s.profile.clone(), s.data_id))
                .collect();
            let mut eng = RestbusEngine::from_databases(
                dbc.as_ref(),
                fibex.as_ref(),
                None,
                None,
                &secoc_specs,
                &e2e_list,
                SafetyInterlock::new(SafetyPolicy::default()),
            );
            eng.run_deterministic(args.hil_duration_ms.unwrap_or(100), 10, &mut gen_tx, None)?;
            let mut collected = Vec::new();
            while let Some(f) = gen_rx.recv_timeout(Duration::from_millis(1))? {
                collected.push(f);
            }
            collected
        };
        let hub_out = VirtualBusHub::new();
        let mut port_b = hub_out.attach("mitm_out");
        let mut out_rep = MitmRunReport::default();
        for f in in_frames {
            mitm.process_frame(f, &mut port_b, rec.as_mut(), &mut out_rep)?;
        }
        if let Some(ref mut r) = rec {
            r.flush()?;
        }
        out_rep.safety_events = mitm.interlock.events.clone();
        out_rep
    };
    rep.recorded_pcapng = args.pcapng_out_path.clone();

    Ok(json!({
        "action": "hil_mitm",
        "forwarded_a_to_b": rep.forwarded_a_to_b,
        "forwarded_b_to_a": rep.forwarded_b_to_a,
        "dropped": rep.dropped,
        "blocked_by_safety": rep.blocked_by_safety,
        "modified": rep.modified,
        "re_signed_e2e": rep.re_signed_e2e,
        "re_signed_secoc": rep.re_signed_secoc,
        "replayed": rep.replayed,
        "fault_hits": rep.fault_hits,
        "recorded_pcapng": rep.recorded_pcapng,
        "safety_events_page": page_items(&rep.safety_events, off, lim),
    }))
}

fn resolve_handler_va(args: &EcuArgs, analysis: &Analysis) -> Result<u64, String> {
    if let Some(ref v) = args.handler_va {
        return parse_u64_val(v);
    }
    if let Some(ref loc) = args.location {
        return parse_u64_val(&Value::String(loc.clone()));
    }
    analysis
        .functions
        .first()
        .map(|f| f.start)
        .ok_or_else(|| "ECU binary has no recognized functions; supply --handler-va.".into())
}

fn seed_twin_ram_from_cfg(twin: &mut VirtualEcuTwin, cfg: &HilConfigJson) -> Result<(), String> {
    for seed in &cfg.ram_init {
        let bytes = decode_hex_bytes(&seed.hex)?;
        twin.write_ram(seed.addr, &bytes);
    }
    Ok(())
}

fn run_hil_virtual_ecu(
    document: Option<&Document>,
    args: &EcuArgs,
    policy: SafetyPolicy,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let analysis = load_ecu_analysis_opt(args, document)?
        .ok_or("Supply --ecu-binary PATH or an open binary for hil_virtual_ecu.")?;
    let can_va = resolve_handler_va(args, &analysis)?;
    let uds_va = args
        .uds_handler_va
        .as_ref()
        .map(parse_u64_val)
        .transpose()?;
    let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
    let mut twin = VirtualEcuTwin::new(analysis, can_va, uds_va, args.max_steps.unwrap_or(50_000));
    seed_twin_ram_from_cfg(&mut twin, cfg)?;

    let mut rec = args
        .pcapng_out_path
        .as_deref()
        .map(LivePcapngRecorder::create)
        .transpose()?;

    if let Some(endpoint) = args.hil_endpoint.as_deref() {
        let (bus_bind, xcp_bind_opt) = match endpoint.split_once(',') {
            Some((b, x)) => (b.trim(), Some(x.trim())),
            None => (endpoint.trim(), None),
        };
        let bus_sock = UdpSocket::bind(bus_bind)
            .map_err(|e| format!("Virtual ECU UDP bind '{bus_bind}': {e}"))?;
        let xcp_sock = xcp_bind_opt
            .map(|x| UdpSocket::bind(x).map_err(|e| format!("XCP UDP bind '{x}': {e}")))
            .transpose()?;
        if let Some(out_p) = args.output_path.as_deref() {
            let info = json!({
                "bus_addr": bus_sock.local_addr().map(|a| a.to_string()).unwrap_or_default(),
                "xcp_addr": xcp_sock.as_ref().and_then(|s| s.local_addr().ok()).map(|a| a.to_string()),
                "handler_va": format!("0x{can_va:x}"),
            });
            std::fs::write(
                out_p,
                serde_json::to_string_pretty(&info)
                    .map_err(|e| format!("Serialize virtual ECU endpoints: {e}"))?,
            )
            .map_err(|e| format!("Write virtual ECU endpoints '{out_p}': {e}"))?;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_timer = Arc::clone(&stop);
        let dur = Duration::from_millis(args.hil_duration_ms.unwrap_or(1500).min(30_000));
        std::thread::spawn(move || {
            std::thread::sleep(dur);
            stop_timer.store(true, Ordering::SeqCst);
        });
        let mut il = SafetyInterlock::new(policy);
        let srv = serve_udp_twin_and_xcp(
            &mut twin,
            &bus_sock,
            xcp_sock.as_ref(),
            a2l.as_ref(),
            Some(&mut il),
            &stop,
            rec.as_mut(),
        )?;
        return Ok(json!({
            "action": "hil_virtual_ecu",
            "mode": "udp_server",
            "handler_va": format!("0x{can_va:x}"),
            "frames_processed": srv.frames_processed,
            "xcp_requests": srv.xcp_requests,
            "responses_sent": srv.responses_sent,
            "total_pcs_covered": srv.total_pcs_covered,
            "total_edges_covered": srv.total_edges_covered,
            "last_status": srv.last_status,
            "recorded_pcapng": args.pcapng_out_path,
        }));
    }

    let frames = if let Some(cap_p) = args.capture_path.as_deref() {
        let bytes = std::fs::read(cap_p).map_err(|e| format!("Read capture '{cap_p}': {e}"))?;
        let cap = parse_capture_with_options(&bytes, Some(cap_p), Default::default())?;
        capture_to_hil_frames(&cap)
    } else {
        vec![HilFrame::can(
            0,
            0x100,
            vec![0x10, 0x03, 0, 0, 0, 0, 0, 0],
            false,
        )]
    };

    let mut responses: Vec<VirtualEcuResponse> = Vec::with_capacity(frames.len());
    for f in &frames {
        if let Some(ref mut r) = rec {
            r.record(f)?;
        }
        responses.push(twin.dispatch_frame(f)?);
    }
    if let Some(ref mut r) = rec {
        r.flush()?;
    }

    Ok(json!({
        "action": "hil_virtual_ecu",
        "mode": "capture_replay",
        "handler_va": format!("0x{can_va:x}"),
        "frames_processed": twin.frames_processed,
        "total_pcs_covered": twin.coverage_pcs.len(),
        "total_edges_covered": twin.coverage_edges.len(),
        "last_status": twin.last_status,
        "responses_page": page_items(&responses, off, lim),
    }))
}

fn run_hil_coverage(
    document: Option<&Document>,
    args: &EcuArgs,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let analysis = load_ecu_analysis_opt(args, document)?
        .ok_or("Supply --ecu-binary PATH or an open binary for hil_coverage.")?;
    let handler_va = resolve_handler_va(args, &analysis)?;
    let e2e = match (cfg.e2e_profile.as_deref(), cfg.e2e_data_id) {
        (Some(p), Some(did)) => Some((parse_e2e_profile_str(p)?, did)),
        _ => cfg
            .e2e_configs
            .first()
            .map(|e| Ok::<_, String>((parse_e2e_profile_str(&e.profile)?, e.data_id)))
            .transpose()?,
    };
    let tester =
        HilCoverageTester::new(analysis, handler_va, args.max_steps.unwrap_or(50_000), e2e);
    let rep = tester.run(
        args.hil_iterations.unwrap_or(80).clamp(1, 5000),
        0x2026_1205,
    )?;
    Ok(json!({
        "action": "hil_coverage",
        "handler_va": format!("0x{:x}", rep.handler_va),
        "iterations": rep.iterations,
        "total_pcs_covered": rep.total_pcs_covered,
        "total_edges_covered": rep.total_edges_covered,
        "corpus_size": rep.corpus_size,
        "anomaly_count": rep.anomalies.len(),
        "elapsed_ms": rep.elapsed_ms,
        "coverage_curve_page": page_items(&rep.coverage_curve, off, lim),
        "anomalies_page": page_items(&rep.anomalies, off, lim),
    }))
}

fn run_hil_xcp(
    document: Option<&Document>,
    args: &EcuArgs,
    policy: SafetyPolicy,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let addr = args
        .xcp_addr
        .as_ref()
        .map(parse_u64_val)
        .transpose()?
        .unwrap_or(0x2000_0500);
    let len = args.xcp_len.unwrap_or(4).clamp(1, 128);

    if let Some(endpoint) = args.hil_endpoint.as_deref() {
        if !policy.allow_live_tx {
            return Err("Live XCP-on-UDP requires --allow-live-tx.".into());
        }
        let mut client = XcpUdpClient::connect(endpoint)?;
        if let Some(ref wh) = args.xcp_write_hex {
            let bytes = decode_hex_bytes(wh)?;
            client.download(addr as u32, &bytes)?;
        }
        let read_bytes = client.short_upload(addr as u32, len as u8)?;
        let read_hex: String = read_bytes.iter().map(|b| format!("{b:02x}")).collect();
        return Ok(json!({
            "action": "hil_xcp",
            "mode": "udp",
            "endpoint": endpoint,
            "address": format!("0x{addr:x}"),
            "read_len": read_bytes.len(),
            "read_hex": read_hex,
            "read_bytes": read_bytes,
        }));
    }

    let analysis = load_ecu_analysis_opt(args, document)?
        .ok_or("Supply --ecu-binary PATH or --hil-endpoint for hil_xcp.")?;
    let can_va = resolve_handler_va(args, &analysis).unwrap_or(0);
    let a2l = load_a2l_opt(args.a2l_path.as_deref())?;
    let mut twin = VirtualEcuTwin::new(analysis, can_va, None, args.max_steps.unwrap_or(50_000));
    seed_twin_ram_from_cfg(&mut twin, cfg)?;
    let mut il = SafetyInterlock::new(policy);

    let _ = twin.handle_xcp_packet(&[0xFF, 0x00], a2l.as_ref(), Some(&mut il));
    if let Some(ref wh) = args.xcp_write_hex {
        let bytes = decode_hex_bytes(wh)?;
        let mut set_mta = vec![0xF6, 0, 0, 0];
        set_mta.extend_from_slice(&(addr as u32).to_le_bytes());
        let _ = twin.handle_xcp_packet(&set_mta, a2l.as_ref(), Some(&mut il));
        let mut dl = vec![0xF0, bytes.len().min(128) as u8];
        dl.extend_from_slice(&bytes[..bytes.len().min(128)]);
        let _ = twin.handle_xcp_packet(&dl, a2l.as_ref(), Some(&mut il));
    }
    let mut upload = vec![0xF4, len as u8, 0, 0];
    upload.extend_from_slice(&(addr as u32).to_le_bytes());
    let resp = twin.handle_xcp_packet(&upload, a2l.as_ref(), Some(&mut il));
    let read_bytes = if resp.len() > 1 { &resp[1..] } else { &[] };
    let read_hex: String = read_bytes.iter().map(|b| format!("{b:02x}")).collect();

    Ok(json!({
        "action": "hil_xcp",
        "mode": "virtual_ecu",
        "address": format!("0x{addr:x}"),
        "read_len": read_bytes.len(),
        "read_hex": read_hex,
        "read_bytes": read_bytes,
        "safety_events_page": page_items(&il.events, off, lim),
    }))
}

fn run_hil_script(
    document: Option<&Document>,
    args: &EcuArgs,
    policy: SafetyPolicy,
    cfg: &HilConfigJson,
    off: usize,
    lim: usize,
) -> Result<Value, String> {
    let source = read_text_or_inline(args.hil_script_path.as_deref())?
        .ok_or("Supply --hil-script PATH_OR_SOURCE for hil_script.")?;
    let dbc = load_dbc_opt(args.dbc_path.as_deref())?;
    let ecu_analysis = load_ecu_analysis_opt(args, document)?;
    let twin = if let Some(analysis) = ecu_analysis {
        let va = resolve_handler_va(args, &analysis)?;
        let uds = args
            .uds_handler_va
            .as_ref()
            .map(parse_u64_val)
            .transpose()?;
        let mut tw = VirtualEcuTwin::new(analysis, va, uds, args.max_steps.unwrap_or(50_000));
        seed_twin_ram_from_cfg(&mut tw, cfg)?;
        Some(tw)
    } else {
        None
    };
    let e2e = match (cfg.e2e_profile.as_deref(), cfg.e2e_data_id) {
        (Some(p), Some(did)) => Some((parse_e2e_profile_str(p)?, did)),
        _ => None,
    };
    let rec = args
        .pcapng_out_path
        .as_deref()
        .map(LivePcapngRecorder::create)
        .transpose()?;
    let rep = run_hil_rhai_script(
        &source,
        SafetyInterlock::new(policy),
        dbc,
        e2e,
        twin,
        rec,
        args.pcapng_out_path.clone(),
    )?;
    Ok(json!({
        "action": "hil_script",
        "stdout": rep.stdout,
        "frames_sent": rep.frames_sent,
        "frames_blocked": rep.frames_blocked,
        "kill_switch_tripped": rep.kill_switch_tripped,
        "twin_frames_processed": rep.twin_frames_processed,
        "xcp_requests": rep.xcp_requests,
        "recorded_pcapng": rep.recorded_pcapng,
        "safety_events_page": page_items(&rep.safety_events, off, lim),
    }))
}
