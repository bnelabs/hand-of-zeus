#![forbid(unsafe_code)]

use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use zeus_android::{
    AndroidBundle,
    dalvik::{DalvikRefKind, disassemble_code},
};
use zeus_core::ByteSource;
use zeus_firmware::android_images::{IviManifest, IviReport};

#[derive(Serialize)]
pub(crate) struct IviClientCall {
    domain: String,
    artifact: PathBuf,
    sha256: String,
    dex: String,
    caller_class: String,
    caller_method: String,
    caller_descriptor: String,
    dex_pc: u32,
    interface: String,
    target_method: String,
    target_descriptor: String,
    instance: String,
}

pub(crate) fn find(
    manifest: &IviManifest,
    services: &IviReport,
    directory: &Path,
) -> Result<Vec<IviClientCall>, String> {
    let mut calls = Vec::new();
    for domain in &manifest.domains {
        if domain.clients.len() > 128 {
            return Err("Infotainment domain exceeds the client artifact budget.".into());
        }
        let mut interfaces = BTreeMap::<String, BTreeSet<(&str, &str)>>::new();
        for service in services
            .services
            .iter()
            .filter(|service| service.domain == domain.name && service.format == "aidl")
        {
            let descriptor = format!("L{};", service.interface.replace('.', "/"));
            interfaces
                .entry(descriptor)
                .or_default()
                .insert((&service.interface, &service.instance));
        }
        if interfaces.is_empty() {
            continue;
        }
        for path in &domain.clients {
            let input = directory.join(path);
            let bytes = ByteSource::open(&input).map_err(|e| e.to_string())?;
            if bytes.len() > 32 * 1024 * 1024 {
                return Err("Select an APK or DEX client up to 32 MiB.".into());
            }
            let bundle = AndroidBundle::from_bytes(&bytes, path.to_string_lossy())
                .map_err(|e| format!("{} {e}", path.display()))?;
            let hash = bytes.sha256().map_err(|e| e.to_string())?;
            for dex in &bundle.dex_files {
                for class in &dex.classes {
                    for method in &class.methods {
                        let Some(code) = &method.code else {
                            continue;
                        };
                        let (instructions, _) = disassemble_code(dex, code, None);
                        for insn in instructions.into_iter().filter(|insn| {
                            insn.ref_kind == Some(DalvikRefKind::Method)
                                && matches!(insn.opcode, 0x6e | 0x72 | 0x74 | 0x78)
                        }) {
                            let Some(target) = insn
                                .ref_idx
                                .and_then(|index| dex.methods.get(index as usize))
                            else {
                                continue;
                            };
                            let Some(instances) = interfaces.get(&target.class_desc) else {
                                continue;
                            };
                            let Some(proto) = dex.protos.get(target.proto_idx) else {
                                continue;
                            };
                            for &(interface, instance) in instances {
                                if calls.len() >= 65_536 {
                                    return Err("Infotainment client call budget exceeded.".into());
                                }
                                calls.push(IviClientCall {
                                    domain: domain.name.clone(),
                                    artifact: path.clone(),
                                    sha256: hash.clone(),
                                    dex: dex.name.clone(),
                                    caller_class: class.descriptor.clone(),
                                    caller_method: method.name.clone(),
                                    caller_descriptor: method.proto.descriptor(),
                                    dex_pc: insn.pc,
                                    interface: interface.to_owned(),
                                    target_method: target.name.clone(),
                                    target_descriptor: proto.descriptor(),
                                    instance: instance.to_owned(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(calls)
}
