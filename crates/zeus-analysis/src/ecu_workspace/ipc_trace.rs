#![forbid(unsafe_code)]

use super::ipc::{IpcEndpoint, IpcGraph};
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};
use zeus_core::sha256_hex;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    /// All timestamps must already be on this common clock.
    clock: String,
    /// Names and SHA-256 of the mounted core images used for the capture.
    images: BTreeMap<String, String>,
    /// The capture producer asserts all writes to these regions were recorded.
    complete_regions: BTreeSet<String>,
    events: Vec<Event>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    timestamp: u64,
    core: String,
    instruction: u64,
    address: u64,
    kind: Kind,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Read,
    Write,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IpcTraceReport {
    pub sha256: String,
    pub clock: String,
    pub event_count: usize,
    pub unresolved_events: usize,
    pub observations: Vec<ObservedIpc>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ObservedIpc {
    pub region: String,
    pub offset: u64,
    pub writer: IpcEndpoint,
    pub reader: IpcEndpoint,
    pub write_event: usize,
    pub read_event: usize,
    pub write_timestamp: u64,
    pub read_timestamp: u64,
    pub bytes: Vec<u8>,
}

pub(super) fn correlate(
    workspace: &Workspace,
    graph: &IpcGraph,
    path: &Path,
) -> Result<IpcTraceReport, String> {
    const MAX_CAPTURE: u64 = 8 * 1024 * 1024;
    if !path.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Select a regular IPC capture.".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(MAX_CAPTURE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_CAPTURE {
        return Err("Normalized IPC capture exceeds 8 MiB.".into());
    }
    let capture: Capture =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid IPC capture. {e}"))?;
    if capture.clock.trim().is_empty()
        || capture.events.len() > 65_536
        || capture.complete_regions.is_empty()
    {
        return Err(
            "Supply a common clock, complete regions and at most 65,536 IPC events.".into(),
        );
    }
    if capture
        .events
        .windows(2)
        .any(|pair| pair[0].timestamp > pair[1].timestamp)
    {
        return Err("IPC capture timestamps must be nondecreasing on the common clock.".into());
    }
    let mut images = BTreeMap::new();
    for (name, hash) in &capture.images {
        let image = workspace.ecu_core(Some(name))?;
        if image.meta.sha256 != *hash {
            return Err(format!("IPC capture image hash mismatch for {name}."));
        }
        images.insert(name.as_str(), image);
    }
    let identified: BTreeSet<_> = images.values().map(|image| image.meta.id).collect();
    for name in &capture.complete_regions {
        let region = graph
            .regions
            .iter()
            .find(|r| !r.inferred && r.name == *name)
            .ok_or_else(|| format!("IPC capture references unknown declared region {name}."))?;
        if !region.views.keys().all(|id| identified.contains(id)) {
            return Err(format!(
                "IPC capture lacks an image hash for a view of {name}."
            ));
        }
    }

    let mut report = IpcTraceReport {
        sha256: sha256_hex(&bytes),
        clock: capture.clock,
        event_count: capture.events.len(),
        unresolved_events: 0,
        observations: Vec::new(),
    };
    let mut last_write = BTreeMap::new();
    let mut endpoints = vec![None::<IpcEndpoint>; capture.events.len()];
    for (idx, event) in capture.events.iter().enumerate() {
        let image = images
            .get(event.core.as_str())
            .ok_or("IPC event lacks a validated image hash.")?;
        let width = u8::try_from(event.bytes.len())
            .ok()
            .filter(|width| (1..=8).contains(width))
            .ok_or("IPC observation width must be 1–8 bytes.")?;
        let event_end = event
            .address
            .checked_add(u64::from(width))
            .ok_or("IPC trace address overflow.")?;
        let mut membership = None;
        for (r, region) in graph.regions.iter().enumerate() {
            if region.inferred || !capture.complete_regions.contains(&region.name) {
                continue;
            }
            if let Some(&base) = region.views.get(&image.meta.id)
                && event.address < base + region.size
                && base < event_end
            {
                // Partial writes still supersede older bytes. A normalized
                // event may describe them only if it belongs to this region.
                if event.address < base || event_end > base + region.size || membership.is_some() {
                    return Err("IPC event crosses declared region bounds.".into());
                }
                membership = Some((r, region, event.address - base));
            }
        }
        let Some((region_index, region, offset)) = membership else {
            report.unresolved_events += 1;
            continue;
        };
        endpoints[idx] = image
            .analysis
            .function(event.instruction)
            .filter(|_| {
                image
                    .analysis
                    .instruction_index(event.instruction)
                    .is_some()
            })
            .map(|function| IpcEndpoint {
                image_id: image.meta.id,
                core: image.meta.name.clone(),
                function_address: function.start,
                function: function.name.clone(),
                instruction: event.instruction,
                address: event.address,
                width,
            });
        if endpoints[idx].is_none() {
            report.unresolved_events += 1;
        }
        if event.kind == Kind::Write {
            for byte in offset..offset + u64::from(width) {
                last_write.insert((region_index, byte), idx);
            }
            continue;
        }
        let Some(&prior) = last_write.get(&(region_index, offset)) else {
            continue;
        };
        let Some((writer, reader)) = endpoints[prior].as_ref().zip(endpoints[idx].as_ref()) else {
            continue;
        };
        let write = &capture.events[prior];
        let writer_base = region.views[&writer.image_id];
        if writer.image_id == reader.image_id
            || write.timestamp >= event.timestamp
            || writer.address - writer_base != offset
            || write.bytes != event.bytes
            || !(offset..offset + u64::from(width))
                .all(|byte| last_write.get(&(region_index, byte)) == Some(&prior))
        {
            continue;
        }
        report.observations.push(ObservedIpc {
            region: region.name.clone(),
            offset,
            writer: writer.clone(),
            reader: reader.clone(),
            write_event: prior,
            read_event: idx,
            write_timestamp: write.timestamp,
            read_timestamp: event.timestamp,
            bytes: event.bytes.clone(),
        });
    }
    Ok(report)
}
