#![forbid(unsafe_code)]
//! CLI & MCP handlers for Whole-Vehicle Cross-Domain Graph,
//! Closed-Loop Digital-Twin Replay, and P-256 Signed Forensic Bundles.

use crate::ecu_tools::{
    EcuArgs, load_adaptive_manifest_opt, load_svd, named_page, page_bounds, page_items,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use zeus_analysis::{
    Document,
    aaos::{AaosReport, inspect_aaos_image},
    ecu::{
        RecoveredSecOcKey, analyze_adaptive_autosar, audit_hsm_analysis, audit_hsm_workspace,
        bind_arxml_to_autosar, correlate_com_with_dbc, correlate_p6_bus_security,
        extract_secoc_key_candidates, migrate_a2l, recover_cortex_r_mpu_regions,
        run_ecu_triage_with_helpers,
    },
    qnx::{QnxReport, analyze_qnx_binary, analyze_qnx_image},
    vehicle_graph::{
        BusCaptureSummary, DynamicProofRecord, VehicleArtifactRef, VehicleEcuInput, VehicleGraph,
        VehicleGraphInput, blast_radius_from, build_vehicle_graph, load_vehicle_graph_from_project,
        recompute_attack_paths, save_vehicle_graph_to_project,
    },
    workspace::Workspace,
};
use zeus_core::arch::Architecture;
use zeus_dynamic::{
    FuzzConfig, FuzzInputDelivery, FuzzProtocol, RehostConfig,
    ecu_fuzz::{fault_monitor_for_analysis, fuzz_ecu_firmware, rehost_firmware},
    vehicle_twin::{
        EcuTwinTarget, TwinReplayFrame, VehicleForensicBundle, VehicleTwinReplayConfig,
        VehicleTwinReplayReport, build_signed_vehicle_bundle, frames_from_bus_capture,
        run_vehicle_twin_replay, sha256_file_hex, verify_signed_vehicle_bundle,
    },
};
use zeus_firmware::automotive::{
    BusCapture, BusSecurityOptions, CalibrationCaptureOptions, SecOcStreamSpec, SslKeyLog,
    audit_capture_file, decode_hex_16, parse_a2l, parse_arxml_bsw, parse_capture_p6, parse_dbc,
    parse_fibex,
};
use zeus_formats::ecu_flash::inspect_flash_container;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct VehicleEcuManifestEntry {
    pub name: String,
    pub isa: String,
    pub role: Option<String>,
    pub binary_path: String,
    pub flash_container_path: Option<String>,
    pub hsm_binary_path: Option<String>,
    pub a2l_path: Option<String>,
    pub v2_binary_path: Option<String>,
    pub a2l_v1_path: Option<String>,
    pub arxml_path: Option<String>,
    pub dbc_path: Option<String>,
    pub svd_path: Option<String>,
    pub proof_json_paths: Vec<String>,
    pub auto_rehost: bool,
    pub auto_fuzz: bool,
    pub fuzz_iterations: Option<usize>,
    pub fuzz_handler_va: Option<String>,
    pub compiled_c11_bin: Option<String>,
    pub trigger_sids: Vec<u8>,
    pub trigger_can_ids: Vec<u32>,
    pub actuator_mmio_ranges: Vec<[u64; 2]>,
    pub calibration_ram_ranges: Vec<[u64; 2]>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct VehicleManifest {
    pub vehicle_name: Option<String>,
    pub aaos_image: Option<String>,
    pub aaos_partition: Option<String>,
    pub aaos_cow: Option<String>,
    pub qnx_image: Option<String>,
    pub adaptive_binary: Option<String>,
    pub adaptive_manifests: Vec<String>,
    pub pcapng_path: Option<String>,
    pub keylog_path: Option<String>,
    pub dbc_path: Option<String>,
    pub fibex_path: Option<String>,
    pub arxml_path: Option<String>,
    pub mdf4_path: Option<String>,
    pub mdf4_fibex_path: Option<String>,
    pub ecus: Vec<VehicleEcuManifestEntry>,
}

fn load_manifest_or_args(args: &EcuArgs) -> Result<VehicleManifest, String> {
    let mut m = if let Some(path) = args.vehicle_manifest_path.as_deref() {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("Failed to read vehicle manifest '{path}': {e}"))?;
        serde_json::from_slice::<VehicleManifest>(&bytes)
            .map_err(|e| format!("Invalid vehicle manifest '{path}': {e}"))?
    } else {
        VehicleManifest::default()
    };

    if m.aaos_image.is_none() {
        m.aaos_image = args.aaos_image_path.clone();
    }
    if m.aaos_cow.is_none() {
        m.aaos_cow = args.cow_path.clone();
    }
    if m.aaos_partition.is_none() {
        m.aaos_partition = args.partition.clone();
    }
    if m.qnx_image.is_none() {
        m.qnx_image = args.qnx_image_path.clone();
    }
    if m.adaptive_binary.is_none() {
        m.adaptive_binary = args.adaptive_binary_path.clone();
    }
    if m.adaptive_manifests.is_empty()
        && let Some(mp) = args.manifest_path.as_deref()
    {
        m.adaptive_manifests = mp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if m.pcapng_path.is_none() {
        m.pcapng_path = args.capture_path.clone();
    }
    if m.mdf4_path.is_none() {
        m.mdf4_path = args.mdf4_path.clone();
    }
    if m.keylog_path.is_none() {
        m.keylog_path = args.keylog_path.clone();
    }
    if m.dbc_path.is_none() {
        m.dbc_path = args.dbc_path.clone();
    }
    if m.fibex_path.is_none() {
        m.fibex_path = args.fibex_path.clone();
    }
    if m.arxml_path.is_none() {
        m.arxml_path = args.arxml_path.clone();
    }
    if m.ecus.is_empty()
        && let Some(ecu_bin) = args.ecu_binary_path.as_deref()
    {
        m.ecus.push(VehicleEcuManifestEntry {
            name: Path::new(ecu_bin)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("ecu")
                .to_owned(),
            isa: "auto".into(),
            binary_path: ecu_bin.to_owned(),
            a2l_path: args.a2l_path.clone(),
            arxml_path: args.arxml_path.clone(),
            dbc_path: args.dbc_path.clone(),
            svd_path: args.svd_path.clone(),
            ..Default::default()
        });
    }
    Ok(m)
}

fn parse_proof_json(ecu_name: &str, path: &Path) -> Result<DynamicProofRecord, String> {
    let raw = std::fs::read(path)
        .map_err(|e| format!("Failed to read proof JSON '{}': {e}", path.display()))?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("Invalid proof JSON '{}': {e}", path.display()))?;
    if let Some(c11) = v.get("differential_parity") {
        let closure_fns = v["subsystem_closure_count"]
            .as_u64()
            .or_else(|| v["closure_functions"].as_u64())
            .unwrap_or(0) as usize;
        let verified_vecs = c11["verified"]
            .as_u64()
            .or_else(|| c11["verified_vectors"].as_u64())
            .unwrap_or(0) as usize;
        let total_vecs = c11["total_vectors"]
            .as_u64()
            .or_else(|| c11["verified"].as_u64())
            .unwrap_or(verified_vecs as u64);
        let eps = v["native_execs_per_sec"]
            .as_f64()
            .or_else(|| c11["native_execs_per_sec"].as_f64())
            .unwrap_or(0.0);
        return Ok(DynamicProofRecord {
            ecu_name: ecu_name.to_owned(),
            kind: "c11_subsystem".into(),
            entry_va: v["roots"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_u64),
            c11_closure_functions: closure_fns,
            c11_compile_ok: v["compile_ok"].as_bool().unwrap_or(false),
            c11_bit_exact: c11["bit_exact"].as_bool().unwrap_or(false),
            c11_verified_vectors: verified_vecs,
            c11_execs_per_sec: eps,
            summary: format!(
                "Strict C11 subsystem ({closure_fns} fns, {verified_vecs}/{total_vecs} bit-exact)"
            ),
            ..Default::default()
        });
    }
    if v.get("iterations_executed").is_some() {
        let mut fault_kinds = BTreeSet::new();
        let mut ttd_offsets = Vec::new();
        let mut min_hex = None;
        if let Some(arr) = v["findings"].as_array() {
            for item in arr {
                if let Some(k) = item["fault"]["kind"].as_str() {
                    fault_kinds.insert(k.to_owned());
                }
                if min_hex.is_none() {
                    min_hex = item["minimized_input_hex"].as_str().map(str::to_owned);
                }
                if let Some(offs) = item["ttd_analysis"]["offending_input_offsets"].as_array() {
                    for o in offs {
                        if let Some(u) = o.as_u64() {
                            ttd_offsets.push(u as usize);
                        }
                    }
                }
            }
        }
        let crashes = v["unique_crashes"].as_u64().unwrap_or(0) as usize;
        return Ok(DynamicProofRecord {
            ecu_name: ecu_name.to_owned(),
            kind: format!("fuzz_{}", v["protocol"].as_str().unwrap_or("uds")),
            entry_va: v["harness_va"].as_u64(),
            fuzz_iterations: v["iterations_executed"].as_u64().unwrap_or(0) as usize,
            unique_crashes: crashes,
            fault_kinds: fault_kinds.into_iter().collect(),
            ttd_backslice_offsets: ttd_offsets,
            minimized_input_hex: min_hex,
            mmio_models: v["mmio_models"]["entries"].as_array().map_or(0, Vec::len),
            summary: format!(
                "CoW fuzz ({} iters, {} unique crashes)",
                v["iterations_executed"].as_u64().unwrap_or(0),
                crashes
            ),
            ..Default::default()
        });
    }
    if v.get("mmio_models").is_some() {
        let m_count = v["mmio_models"]["entries"]
            .as_array()
            .or_else(|| v["mmio_models"].as_array())
            .map_or(0, Vec::len);
        return Ok(DynamicProofRecord {
            ecu_name: ecu_name.to_owned(),
            kind: "rehost".into(),
            entry_va: v["entry_va"].as_u64(),
            steps_executed: v["steps_executed"].as_u64().unwrap_or(0),
            mmio_models: m_count,
            summary: format!(
                "Autonomous rehost ({} steps, {} MMIO models)",
                v["steps_executed"].as_u64().unwrap_or(0),
                m_count
            ),
            ..Default::default()
        });
    }
    Ok(DynamicProofRecord {
        ecu_name: ecu_name.to_owned(),
        kind: "external_proof".into(),
        summary: format!("Ingested proof {}", path.display()),
        ..Default::default()
    })
}

fn parse_va_text(text: &str) -> Result<u64, String> {
    let t = text.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(|_| format!("Invalid hex VA '{text}'."))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("Invalid VA '{text}'."))
    }
}

fn default_abi_regs(arch: Architecture) -> (&'static str, &'static str) {
    match arch {
        Architecture::TriCore => ("a4", "d4"),
        Architecture::PowerPc32 | Architecture::PowerPcVle => ("r3", "r4"),
        Architecture::Rh850 => ("r6", "r7"),
        Architecture::Arm64 => ("x0", "x1"),
        Architecture::TiC28x => ("acc", "r0h"),
        _ => ("r0", "r1"),
    }
}

fn build_graph_from_manifest(manifest: &VehicleManifest) -> Result<VehicleGraph, String> {
    let mut artifacts = Vec::new();
    let mut ecus = Vec::new();
    let mut all_recovered_keys: Vec<RecoveredSecOcKey> = Vec::new();

    // 1. Sequentially analyze each ECU in its own drop scope (< 200 MiB RSS!)
    for entry in &manifest.ecus {
        let bin_path = Path::new(&entry.binary_path);
        let (sha256, size_bytes) = sha256_file_hex(bin_path)?;
        artifacts.push(VehicleArtifactRef {
            name: entry.name.clone(),
            domain: "classic_ecu".into(),
            role: entry.role.clone().unwrap_or_else(|| "ecu".into()),
            path: entry.binary_path.clone(),
            sha256: sha256.clone(),
            size_bytes,
        });

        let flash_report = if let Some(fc) = entry.flash_container_path.as_deref() {
            let fc_path = Path::new(fc);
            let (fsha, fsz) = sha256_file_hex(fc_path)?;
            artifacts.push(VehicleArtifactRef {
                name: format!("{}_flash", entry.name),
                domain: "flash_security".into(),
                role: "flash_container".into(),
                path: fc.to_owned(),
                sha256: fsha,
                size_bytes: fsz,
            });
            let bytes =
                std::fs::read(fc_path).map_err(|e| format!("Read flash container '{fc}': {e}"))?;
            Some(inspect_flash_container(&bytes, None)?)
        } else {
            None
        };

        let a2l = if let Some(ap) = entry.a2l_path.as_deref() {
            let txt = std::fs::read_to_string(ap).map_err(|e| format!("Read A2L '{ap}': {e}"))?;
            Some(parse_a2l(&txt)?)
        } else {
            None
        };

        let (triage, hsm, recovered_keys, mpu_regions, a2l_mig, mut dynamic_proofs) = {
            let doc = Document::open(bin_path.to_path_buf(), None, None, None)?;
            let mut triage = run_ecu_triage_with_helpers(&doc.analysis, a2l.as_ref(), &[]);
            if let Some(arxml_p) = entry
                .arxml_path
                .as_deref()
                .or(manifest.arxml_path.as_deref())
                && let Ok(txt) = std::fs::read_to_string(arxml_p)
                && let Ok(ext) = parse_arxml_bsw(&txt)
            {
                bind_arxml_to_autosar(&mut triage.autosar, &ext);
            }
            if let Some(dbc_p) = entry.dbc_path.as_deref().or(manifest.dbc_path.as_deref())
                && let Ok(txt) = std::fs::read_to_string(dbc_p)
                && let Ok(db) = parse_dbc(&txt)
            {
                correlate_com_with_dbc(&mut triage.autosar, &db);
            }
            let keys = extract_secoc_key_candidates(&doc.analysis, Some(&triage.autosar));

            let hsm = if let Some(hsm_p) = entry.hsm_binary_path.as_deref() {
                let mut ws = Workspace::from_document(&doc);
                if ws.mount_file(Path::new(hsm_p), None).is_ok() {
                    audit_hsm_workspace(&ws)
                } else {
                    audit_hsm_analysis(&doc.analysis, &entry.name)
                }
            } else {
                audit_hsm_analysis(&doc.analysis, &entry.name)
            };

            let mpu = if matches!(
                doc.analysis.layout.architecture,
                Architecture::Arm | Architecture::Thumb
            ) {
                recover_cortex_r_mpu_regions(&doc.analysis)
            } else {
                Vec::new()
            };

            let mig = if let (Some(v2_p), Some(a2l1_p)) = (
                entry.v2_binary_path.as_deref(),
                entry.a2l_v1_path.as_deref(),
            ) {
                let a2l1_txt = std::fs::read_to_string(a2l1_p)
                    .map_err(|e| format!("Read A2L v1 '{a2l1_p}': {e}"))?;
                let db1 = parse_a2l(&a2l1_txt)?;
                let doc2 = Document::open(Path::new(v2_p).to_path_buf(), None, None, None)?;
                Some(migrate_a2l(&doc.analysis, &db1, &doc2.analysis))
            } else {
                None
            };

            let mut dyn_proofs = Vec::new();
            let svd = load_svd(entry.svd_path.as_deref())?;
            if entry.auto_rehost
                && let Ok(rh) = rehost_firmware(
                    &doc.analysis,
                    &RehostConfig {
                        max_steps: 25_000,
                        svd: svd.clone(),
                        ..Default::default()
                    },
                )
            {
                dyn_proofs.push(DynamicProofRecord {
                    ecu_name: entry.name.clone(),
                    kind: "rehost".into(),
                    entry_va: Some(rh.entry_va),
                    steps_executed: rh.steps_executed,
                    mmio_models: rh.mmio_models.entries.len(),
                    summary: format!(
                        "Autonomous rehost ({} steps, {} MMIO models)",
                        rh.steps_executed,
                        rh.mmio_models.entries.len()
                    ),
                    ..Default::default()
                });
            }
            if entry.auto_fuzz {
                let hva = entry
                    .fuzz_handler_va
                    .as_deref()
                    .map(parse_va_text)
                    .transpose()?;
                let (ptr_r, len_r) = default_abi_regs(doc.analysis.layout.architecture);
                let delivery = if hva.is_some() {
                    FuzzInputDelivery::Hybrid {
                        buf_addr: 0x2000_8000,
                        max_len: 512,
                        ptr_reg: Some(ptr_r.into()),
                        len_reg: Some(len_r.into()),
                    }
                } else {
                    FuzzInputDelivery::MmioStream
                };
                if let Ok(fz) = fuzz_ecu_firmware(
                    &doc.analysis,
                    &FuzzConfig {
                        harness_va: hva,
                        protocol: FuzzProtocol::Uds,
                        delivery,
                        iterations: entry.fuzz_iterations.unwrap_or(200),
                        svd,
                        fault_monitor: fault_monitor_for_analysis(&doc.analysis),
                        ..Default::default()
                    },
                ) {
                    let mut fkinds = BTreeSet::new();
                    let mut offs = Vec::new();
                    let mut min_hex = None;
                    for f in &fz.findings {
                        fkinds.insert(f.fault.kind.as_str().to_owned());
                        if min_hex.is_none() {
                            min_hex = Some(f.minimized_input_hex.clone());
                        }
                        if let Some(ref ttd) = f.ttd_analysis {
                            offs.extend(ttd.offending_input_offsets.iter().copied());
                        }
                    }
                    dyn_proofs.push(DynamicProofRecord {
                        ecu_name: entry.name.clone(),
                        kind: "fuzz_uds".into(),
                        entry_va: Some(fz.harness_va),
                        mmio_models: fz.mmio_models.entries.len(),
                        fuzz_iterations: fz.iterations_executed,
                        unique_crashes: fz.unique_crashes,
                        fault_kinds: fkinds.into_iter().collect(),
                        ttd_backslice_offsets: offs,
                        minimized_input_hex: min_hex,
                        summary: format!(
                            "CoW fuzz ({} iters, {} unique crashes)",
                            fz.iterations_executed, fz.unique_crashes
                        ),
                        ..Default::default()
                    });
                }
            }

            (triage, hsm, keys, mpu, mig, dyn_proofs)
        };

        for pp in &entry.proof_json_paths {
            dynamic_proofs.push(parse_proof_json(&entry.name, Path::new(pp))?);
        }
        all_recovered_keys.extend(recovered_keys.iter().cloned());

        ecus.push(VehicleEcuInput {
            name: entry.name.clone(),
            isa: if entry.isa.is_empty() || entry.isa == "auto" {
                triage.architecture.clone()
            } else {
                entry.isa.clone()
            },
            role_hint: entry.role.clone(),
            binary_path: entry.binary_path.clone(),
            sha256,
            size_bytes,
            triage: Some(triage),
            flash: flash_report,
            hsm: Some(hsm),
            recovered_keys,
            a2l_migration: a2l_mig,
            ipc_graph: None,
            mpu_regions,
            dynamic_proofs,
        });
    }

    // 2. AAOS super.img / EROFS + VAB COW delta (scoped drop)
    let aaos: Option<AaosReport> = if let Some(img) = manifest.aaos_image.as_deref() {
        let p = Path::new(img);
        let (sha, sz) = sha256_file_hex(p)?;
        artifacts.push(VehicleArtifactRef {
            name: "aaos_image".into(),
            domain: "aaos".into(),
            role: "cockpit_ivi".into(),
            path: img.to_owned(),
            sha256: sha,
            size_bytes: sz,
        });
        let cow_p = manifest.aaos_cow.as_deref().map(Path::new);
        Some(inspect_aaos_image(
            p,
            manifest.aaos_partition.as_deref(),
            cow_p,
        )?)
    } else {
        None
    };

    // 3. QNX IFS / QNX6FS (scoped drop)
    let qnx: Option<QnxReport> = if let Some(img) = manifest.qnx_image.as_deref() {
        let p = Path::new(img);
        let (sha, sz) = sha256_file_hex(p)?;
        artifacts.push(VehicleArtifactRef {
            name: "qnx_image".into(),
            domain: "qnx".into(),
            role: "zonal_gateway".into(),
            path: img.to_owned(),
            sha256: sha,
            size_bytes: sz,
        });
        let bytes = std::fs::read(p).map_err(|e| format!("Read QNX image '{img}': {e}"))?;
        if let Ok(r) = analyze_qnx_image(&bytes) {
            Some(r)
        } else {
            let doc = Document::open(p.to_path_buf(), None, None, None)?;
            Some(analyze_qnx_binary(&doc.analysis, img))
        }
    } else {
        None
    };

    // 4. PCAPNG / Bus Capture using BLINDLY recovered SecOC keys from ECU flash!
    let mut candidate_keys: Vec<([u8; 16], String)> = Vec::new();
    for k in &all_recovered_keys {
        if let Ok(arr) = decode_hex_16(&k.key_hex) {
            candidate_keys.push((arr, format!("firmware:0x{:x}", k.va)));
        }
    }
    let keylog = manifest
        .keylog_path
        .as_deref()
        .map(|kp| -> Result<SslKeyLog, String> {
            let txt = std::fs::read_to_string(kp)
                .map_err(|e| format!("Read SSLKEYLOGFILE '{kp}': {e}"))?;
            SslKeyLog::parse(&txt)
        })
        .transpose()?;
    let fibex = manifest
        .fibex_path
        .as_deref()
        .map(|fp| -> Result<_, String> {
            let txt = std::fs::read_to_string(fp).map_err(|e| format!("Read FIBEX '{fp}': {e}"))?;
            parse_fibex(&txt)
        })
        .transpose()?;
    let arxml_secoc = manifest
        .arxml_path
        .as_deref()
        .map(|ap| -> Result<_, String> {
            let txt = std::fs::read_to_string(ap).map_err(|e| format!("Read ARXML '{ap}': {e}"))?;
            parse_arxml_bsw(&txt).map(|b| b.secoc_pdus)
        })
        .transpose()?
        .unwrap_or_default();

    let bus_opts = BusSecurityOptions {
        calibration: CalibrationCaptureOptions::default(),
        keylog: keylog.clone(),
        fibex: fibex.clone(),
        secoc_specs: Vec::new(),
        candidate_secoc_keys: candidate_keys.clone(),
        arxml_secoc_pdus: arxml_secoc,
    };

    let (bus_capture_full, bus_summary) = if let Some(cap_p) = manifest.pcapng_path.as_deref() {
        let p = Path::new(cap_p);
        let (sha, sz) = sha256_file_hex(p)?;
        artifacts.push(VehicleArtifactRef {
            name: "pcapng_capture".into(),
            domain: "bus_security".into(),
            role: "network_capture".into(),
            path: cap_p.to_owned(),
            sha256: sha,
            size_bytes: sz,
        });
        let bytes = std::fs::read(p).map_err(|e| format!("Read capture '{cap_p}': {e}"))?;
        let cap = parse_capture_p6(&bytes, Some(cap_p), &bus_opts)?;
        let sum = BusCaptureSummary::from_capture(&cap);
        (Some(cap), Some(sum))
    } else {
        (None, None)
    };

    // 5. Adaptive AUTOSAR (correlated with PCAPNG if present, then dropped)
    let adaptive = if let Some(abin) = manifest.adaptive_binary.as_deref() {
        let p = Path::new(abin);
        let (sha, sz) = sha256_file_hex(p)?;
        artifacts.push(VehicleArtifactRef {
            name: "adaptive_autosar".into(),
            domain: "adaptive_autosar".into(),
            role: "zonal_ara".into(),
            path: abin.to_owned(),
            sha256: sha,
            size_bytes: sz,
        });
        let man_spec = (!manifest.adaptive_manifests.is_empty())
            .then(|| manifest.adaptive_manifests.join(","));
        let man = load_adaptive_manifest_opt(man_spec.as_deref())?;
        let doc = Document::open(p.to_path_buf(), None, None, None)?;
        Some(analyze_adaptive_autosar(
            &doc.analysis,
            abin,
            bus_capture_full.as_ref(),
            man.as_ref(),
        ))
    } else {
        None
    };

    // Correlate bus capture against first ECU (if present) and drop raw capture!
    let bus_corr = bus_capture_full.as_ref().map(|cap| {
        correlate_p6_bus_security(
            None,
            adaptive.as_ref(),
            None,
            ecus.first().and_then(|e| e.triage.as_ref()),
            cap,
            fibex.as_ref(),
        )
    });
    drop(bus_capture_full);

    // 6. Streaming MDF4 audit (>= 32 MiB without loading full file into RAM!)
    let mdf4_summary = if let Some(mp) = manifest.mdf4_path.as_deref() {
        let p = Path::new(mp);
        let (sha, sz) = sha256_file_hex(p)?;
        artifacts.push(VehicleArtifactRef {
            name: "mdf4_telemetry".into(),
            domain: "bus_security".into(),
            role: "mdf4_capture".into(),
            path: mp.to_owned(),
            sha256: sha,
            size_bytes: sz,
        });
        let mdf_fibex = manifest
            .mdf4_fibex_path
            .as_deref()
            .map(|fp| -> Result<_, String> {
                let txt = std::fs::read_to_string(fp)
                    .map_err(|e| format!("Read MDF4 FIBEX '{fp}': {e}"))?;
                parse_fibex(&txt)
            })
            .transpose()?
            .or(fibex);
        let mdf_opts = BusSecurityOptions {
            fibex: mdf_fibex,
            candidate_secoc_keys: candidate_keys,
            ..Default::default()
        };
        let rep = audit_capture_file(p, &mdf_opts)?;
        Some(BusCaptureSummary::from_streaming(&rep))
    } else {
        None
    };

    Ok(build_vehicle_graph(VehicleGraphInput {
        vehicle_name: manifest
            .vehicle_name
            .clone()
            .unwrap_or_else(|| "Operation Blackbox EV".into()),
        artifacts,
        aaos,
        qnx,
        adaptive,
        bus_capture: bus_summary,
        mdf4_capture: mdf4_summary,
        bus_correlations: bus_corr,
        ecus,
    }))
}

pub(crate) fn run_vehicle_action(
    _document: Option<&Document>,
    args: EcuArgs,
) -> Result<Value, String> {
    let (off, lim) = page_bounds(args.offset, args.limit)?;
    match args.action.as_str() {
        "vehicle_build" => {
            let manifest = load_manifest_or_args(&args)?;
            let graph = build_graph_from_manifest(&manifest)?;
            let save_path = args
                .save_project_path
                .as_deref()
                .or(args.project_path.as_deref());
            if let Some(sp) = save_path {
                save_vehicle_graph_to_project(Path::new(sp), &graph)?;
            }
            if let Some(out) = args.output_path.as_deref() {
                let txt = serde_json::to_string_pretty(&graph).map_err(|e| e.to_string())?;
                std::fs::write(out, txt).map_err(|e| e.to_string())?;
            }
            Ok(json!({
                "vehicle_name": graph.vehicle_name,
                "project_saved": save_path,
                "summary": graph.summary,
                "recovered_keys_page": page_items(&graph.recovered_keys, off, lim),
                "attack_paths_page": page_items(&graph.attack_paths, off, lim),
                "nodes_page": page_items(&graph.nodes, off, lim),
                "findings_page": page_items(&graph.findings, off, lim),
                "dynamic_proofs_page": page_items(&graph.dynamic_proofs, off, lim),
            }))
        }
        "vehicle_paths" => {
            let proj = args
                .project_path
                .as_deref()
                .ok_or("Supply project_path (--project) for vehicle_paths.")?;
            let graph = load_vehicle_graph_from_project(Path::new(proj))?;
            match args.view.as_deref().unwrap_or("attack_paths") {
                "attack_paths" => Ok(json!({
                    "vehicle_name": graph.vehicle_name,
                    "summary": graph.summary,
                    "attack_paths": page_items(&graph.attack_paths, off, lim),
                })),
                "nodes" => Ok(named_page("nodes", &graph.nodes, off, lim)),
                "edges" => Ok(named_page("edges", &graph.edges, off, lim)),
                "findings" => Ok(named_page("findings", &graph.findings, off, lim)),
                "recovered_keys" => Ok(named_page(
                    "recovered_keys",
                    &graph.recovered_keys,
                    off,
                    lim,
                )),
                "dynamic_proofs" => Ok(named_page(
                    "dynamic_proofs",
                    &graph.dynamic_proofs,
                    off,
                    lim,
                )),
                "blast_radius" => {
                    let start_id = args
                        .node_id
                        .as_deref()
                        .or_else(|| graph.nodes.first().map(|n| n.id.as_str()))
                        .ok_or("Vehicle graph has no nodes for blast_radius.")?;
                    let br = blast_radius_from(&graph, start_id, 10);
                    Ok(json!({
                        "start_node_id": br.start_node_id,
                        "reachable_domains": br.reachable_domains,
                        "reachable_sinks": page_items(&br.reachable_sinks, off, lim),
                        "blocked_hardened_nodes": page_items(&br.blocked_hardened_nodes, off, lim),
                        "dynamically_proven_sinks": br.dynamically_proven_sinks,
                        "reachable_nodes_page": page_items(&br.reachable_node_ids, off, lim),
                    }))
                }
                other => Err(format!(
                    "Unknown vehicle_paths view '{other}'. Expected attack_paths, nodes, edges, findings, recovered_keys, dynamic_proofs, or blast_radius."
                )),
            }
        }
        "vehicle_replay" => {
            let manifest = load_manifest_or_args(&args)?;
            let mut graph = if let Some(proj) = args.project_path.as_deref() {
                Some(load_vehicle_graph_from_project(Path::new(proj))?)
            } else {
                None
            };

            // Build candidate SecOC specs from blindly recovered keys on graph (or manifest ECUs)
            let mut candidate_keys: Vec<([u8; 16], String)> = Vec::new();
            let mut secoc_specs = Vec::new();
            if let Some(ref g) = graph {
                for k in &g.recovered_keys {
                    if let Ok(arr) = decode_hex_16(&k.key_hex) {
                        candidate_keys.push((arr, format!("firmware:0x{:x}", k.va)));
                    }
                }
            } else {
                for e in &manifest.ecus {
                    let doc =
                        Document::open(Path::new(&e.binary_path).to_path_buf(), None, None, None)?;
                    for k in extract_secoc_key_candidates(&doc.analysis, None) {
                        if let Ok(arr) = decode_hex_16(&k.key_hex) {
                            candidate_keys.push((arr, format!("firmware:0x{:x}", k.va)));
                        }
                    }
                }
            }

            let keylog = manifest
                .keylog_path
                .as_deref()
                .map(|kp| -> Result<SslKeyLog, String> {
                    let txt = std::fs::read_to_string(kp)
                        .map_err(|e| format!("Read keylog '{kp}': {e}"))?;
                    SslKeyLog::parse(&txt)
                })
                .transpose()?;
            let opts = BusSecurityOptions {
                keylog,
                candidate_secoc_keys: candidate_keys.clone(),
                ..Default::default()
            };

            let frames: Vec<TwinReplayFrame> = if let Some(cap_p) = manifest.pcapng_path.as_deref()
            {
                let bytes =
                    std::fs::read(cap_p).map_err(|e| format!("Read capture '{cap_p}': {e}"))?;
                let cap: BusCapture = parse_capture_p6(&bytes, Some(cap_p), &opts)?;
                if let Some(ref secoc) = cap.secoc_audit {
                    for st in &secoc.streams {
                        let chosen = candidate_keys
                            .iter()
                            .find(|(_, src)| src == &st.key_source)
                            .or_else(|| candidate_keys.first());
                        if let Some((kbytes, ksrc)) = chosen {
                            let mut sp = SecOcStreamSpec::new(
                                &st.bus,
                                st.id,
                                st.data_id.unwrap_or(st.id as u16),
                                *kbytes,
                            );
                            sp.key_source = ksrc.clone();
                            sp.initial_freshness_hint = st.min_freshness;
                            secoc_specs.push(sp);
                        }
                    }
                }
                frames_from_bus_capture(&cap)
            } else {
                Vec::new()
            };

            let ecus: Vec<EcuTwinTarget> = manifest
                .ecus
                .iter()
                .map(|e| {
                    let hva = e
                        .fuzz_handler_va
                        .as_deref()
                        .and_then(|s| parse_va_text(s).ok())
                        .or_else(|| {
                            args.handler_va.as_ref().and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| parse_va_text(s).ok()))
                            })
                        });
                    EcuTwinTarget {
                        name: e.name.clone(),
                        isa: e.isa.clone(),
                        binary_path: Some(e.binary_path.clone()),
                        handler_va: hva,
                        compiled_c11_bin: e.compiled_c11_bin.clone(),
                        trigger_sids: e.trigger_sids.clone(),
                        trigger_can_ids: e.trigger_can_ids.clone(),
                        actuator_mmio_ranges: e
                            .actuator_mmio_ranges
                            .iter()
                            .map(|r| (r[0], r[1]))
                            .collect(),
                        calibration_ram_ranges: e
                            .calibration_ram_ranges
                            .iter()
                            .map(|r| (r[0], r[1]))
                            .collect(),
                        max_steps: args.max_steps.unwrap_or(25_000),
                        ..Default::default()
                    }
                })
                .collect();

            let rep: VehicleTwinReplayReport = run_vehicle_twin_replay(&VehicleTwinReplayConfig {
                frames,
                secoc_specs,
                ecus,
                allow_rogue_someip_forward: true,
            })?;

            if let Some(out) = args.output_path.as_deref() {
                let txt = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                std::fs::write(out, txt).map_err(|e| e.to_string())?;
            }

            if let (Some(g), Some(sp)) = (
                graph.as_mut(),
                args.save_project_path
                    .as_deref()
                    .or(args.project_path.as_deref()),
            ) {
                for eo in &rep.ecu_outcomes {
                    if !eo.actuator_mmio_deltas.is_empty()
                        || !eo.calibration_ram_mutations.is_empty()
                        || !eo.crashes.is_empty()
                        || eo.c11_parity_frames > 0
                    {
                        g.dynamic_proofs.push(DynamicProofRecord {
                            ecu_name: eo.ecu_name.clone(),
                            kind: "closed_loop_twin_replay".into(),
                            unique_crashes: eo.crashes.len(),
                            fault_kinds: eo.crashes.iter().map(|c| c.fault_kind.clone()).collect(),
                            actuator_mmio_deltas: eo.actuator_mmio_deltas.len(),
                            calibration_ram_mutations: eo.calibration_ram_mutations.len(),
                            c11_bit_exact: eo.c11_parity_frames > 0,
                            summary: format!(
                                "Twin replay: {} mmio deltas, {} cal mutations, {} crashes, {} C11 parity",
                                eo.actuator_mmio_deltas.len(),
                                eo.calibration_ram_mutations.len(),
                                eo.crashes.len(),
                                eo.c11_parity_frames
                            ),
                            ..Default::default()
                        });
                    }
                }
                recompute_attack_paths(g);
                save_vehicle_graph_to_project(Path::new(sp), g)?;
            }

            Ok(json!({
                "frames_replayed": rep.frames_replayed,
                "gateway_forwarded": rep.gateway_forwarded,
                "gateway_rejected": rep.gateway_rejected,
                "secoc_verified": rep.secoc_verified,
                "secoc_forged_rejected": rep.secoc_forged_rejected,
                "secoc_replay_rejected": rep.secoc_replay_rejected,
                "secoc_rollovers_handled": rep.secoc_rollovers_handled,
                "rogue_someip_detected": rep.rogue_someip_detected,
                "ecu_outcomes_page": page_items(&rep.ecu_outcomes, off, lim),
                "proven_impacts_page": page_items(&rep.proven_impacts, off, lim),
            }))
        }
        "vehicle_report" => {
            let proj = args
                .project_path
                .as_deref()
                .ok_or("Supply project_path (--project) for vehicle_report.")?;
            let graph = load_vehicle_graph_from_project(Path::new(proj))?;
            let replay = if let Some(rp) = args.replay_report_path.as_deref() {
                let bytes =
                    std::fs::read(rp).map_err(|e| format!("Read replay report '{rp}': {e}"))?;
                Some(
                    serde_json::from_slice::<VehicleTwinReplayReport>(&bytes)
                        .map_err(|e| format!("Invalid replay report '{rp}': {e}"))?,
                )
            } else {
                None
            };
            let signer_id = args.signer_id.as_deref().unwrap_or("hoz-p8-auditor");
            let pass = args
                .signing_passphrase
                .as_deref()
                .unwrap_or("hoz-whole-vehicle-attestation-key");
            let bundle = build_signed_vehicle_bundle(&graph, replay, signer_id, pass)?;
            if let Some(out) = args.output_path.as_deref() {
                let txt = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                std::fs::write(out, txt).map_err(|e| e.to_string())?;
            }
            Ok(json!({
                "vehicle_name": bundle.vehicle_name,
                "root_sha256": bundle.root_sha256,
                "graph_sha256": bundle.graph_sha256,
                "bundle_hash": bundle.bundle_hash,
                "signer_id": bundle.signer_id,
                "signer_pubkey_hex": bundle.signer_pubkey_hex,
                "bundle_signature_hex": bundle.bundle_signature_hex,
                "evidence_entries": bundle.evidence_chain.entries.len(),
                "attack_paths_page": page_items(&bundle.attack_paths, off, lim),
                "artifacts_page": page_items(&bundle.artifacts, off, lim),
                "output_path": args.output_path,
            }))
        }
        "vehicle_verify_bundle" => {
            let bpath = args
                .bundle_path
                .as_deref()
                .or(args.output_path.as_deref())
                .ok_or("Supply bundle_path (--bundle) for vehicle_verify_bundle.")?;
            let bytes = std::fs::read(bpath).map_err(|e| format!("Read bundle '{bpath}': {e}"))?;
            let bundle: VehicleForensicBundle = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid VehicleForensicBundle JSON: {e}"))?;
            let ver = verify_signed_vehicle_bundle(&bundle, args.expected_pubkey_hex.as_deref());
            Ok(json!({
                "valid": ver.valid,
                "bundle_hash_matches": ver.bundle_hash_matches,
                "bundle_signature_valid": ver.bundle_signature_valid,
                "evidence_chain_valid": ver.evidence_chain_valid,
                "verified_entries": ver.verified_entries,
                "errors_page": page_items(&ver.errors, off, lim),
            }))
        }
        other => Err(format!("Unsupported vehicle action '{other}'.")),
    }
}
