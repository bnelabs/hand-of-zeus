#![forbid(unsafe_code)]

use super::ipc_values;
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::Architecture;

pub(super) const IPC_ANALYSIS_REVISION: u32 = 3;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedRegionKind {
    Mailbox,
    SharedRam,
    SharedDflash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RegionSpec {
    name: String,
    kind: SharedRegionKind,
    size: u64,
    views: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SharedRegion {
    pub name: String,
    pub kind: SharedRegionKind,
    pub size: u64,
    /// Core image ID to local virtual address.
    pub views: BTreeMap<u32, u64>,
    pub inferred: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct IpcEndpoint {
    pub image_id: u32,
    pub core: String,
    pub function_address: u64,
    pub function: String,
    pub instruction: u64,
    pub address: u64,
    pub width: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcEdge {
    pub region: String,
    pub offset: u64,
    pub writer: IpcEndpoint,
    pub reader: IpcEndpoint,
    #[serde(default)]
    pub evidence: IpcEdgeEvidence,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcEdgeEvidence {
    #[default]
    Legacy,
    DeclaredRegionStaticAccess,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcAccess {
    pub region: String,
    pub offset: u64,
    pub write: bool,
    pub endpoint: IpcEndpoint,
    /// Highest possible start address when the access is a bounded candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_possible_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_instruction: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcGraph {
    #[serde(default)]
    pub analysis_revision: u32,
    pub regions: Vec<SharedRegion>,
    pub accesses: Vec<IpcAccess>,
    pub edges: Vec<IpcEdge>,
    pub functions_scanned: usize,
    pub functions_skipped: usize,
    pub unsupported_cores: Vec<String>,
    #[serde(default)]
    pub call_contexts_scanned: usize,
    #[serde(default)]
    pub omitted_call_contexts: usize,
}

fn ranges_overlap(a: u64, a_size: u64, b: u64, b_size: u64) -> bool {
    a < b.saturating_add(b_size) && b < a.saturating_add(a_size)
}

fn model_regions(workspace: &Workspace, specs: &[RegionSpec]) -> Result<Vec<SharedRegion>, String> {
    let mut regions = Vec::<SharedRegion>::new();
    let mut names = BTreeSet::new();
    for spec in specs {
        if spec.name.trim().is_empty() || !names.insert(spec.name.clone()) || spec.size == 0 {
            return Err(format!(
                "Invalid or duplicate shared region '{}'.",
                spec.name
            ));
        }
        let mut views = BTreeMap::new();
        for (name, &base) in &spec.views {
            let image = workspace.ecu_core(Some(name))?;
            let id = image.meta.id;
            let last = base
                .checked_add(spec.size)
                .filter(|&end| image.meta.bits > 32 || end <= 1 << 32)
                .ok_or_else(|| {
                    format!("Region {} exceeds the address space of {name}.", spec.name)
                })?;
            if regions.iter().any(|r| {
                r.views
                    .get(&id)
                    .is_some_and(|&p| ranges_overlap(base, spec.size, p, r.size))
            }) || views.insert(id, base).is_some()
            {
                return Err(format!(
                    "Conflicting shared views on {name} at 0x{base:X}..0x{last:X}."
                ));
            }
        }
        if views.len() < 2 {
            return Err(format!(
                "Shared region {} needs views on at least two cores.",
                spec.name
            ));
        }
        regions.push(SharedRegion {
            name: spec.name.clone(),
            kind: spec.kind,
            size: spec.size,
            views,
            inferred: false,
        });
    }

    // Equal non-executable writable extents are a candidate identity when no
    // explicit SoC mapping is supplied for that address.
    let mut ram_views = BTreeMap::<(u64, u64), BTreeMap<u32, u64>>::new();
    for image in workspace.images() {
        let id = image.meta.id;
        for sec in image
            .analysis
            .layout
            .sections
            .iter()
            .filter(|s| !s.executable && s.writable && s.group != "TriCore Mirror")
        {
            if !regions.iter().any(|r| {
                r.views
                    .get(&id)
                    .is_some_and(|&a| ranges_overlap(a, r.size, sec.address, sec.size))
            }) {
                ram_views
                    .entry((sec.address, sec.size))
                    .or_default()
                    .insert(id, sec.address);
            }
        }
    }
    for ((address, size), views) in ram_views.into_iter().filter(|(_, v)| v.len() >= 2) {
        let name = format!("shared_ram_{address:X}");
        if names.insert(name.clone()) {
            regions.push(SharedRegion {
                name,
                kind: SharedRegionKind::SharedRam,
                size,
                views,
                inferred: true,
            });
        }
    }
    Ok(regions)
}

pub(super) fn build_graph(workspace: &Workspace, specs: &[RegionSpec]) -> Result<IpcGraph, String> {
    Ok(analyze_regions(workspace, model_regions(workspace, specs)?))
}

pub(super) fn analyze_regions(workspace: &Workspace, regions: Vec<SharedRegion>) -> IpcGraph {
    let mut graph = IpcGraph {
        analysis_revision: IPC_ANALYSIS_REVISION,
        regions,
        accesses: Vec::new(),
        edges: Vec::new(),
        functions_scanned: 0,
        functions_skipped: 0,
        unsupported_cores: Vec::new(),
        call_contexts_scanned: 0,
        omitted_call_contexts: 0,
    };
    for image in workspace.images() {
        let id = image.meta.id;
        let views: Vec<_> = graph
            .regions
            .iter()
            .filter(|region| !region.inferred)
            .filter_map(|region| Some((region, *region.views.get(&id)?)))
            .collect();
        if views.is_empty() {
            continue;
        }
        let analysis = &image.analysis;
        match analysis.layout.architecture {
            Architecture::TriCore
            | Architecture::Thumb
            | Architecture::Arm
            | Architecture::Arm64
            | Architecture::GtmMcs
            | Architecture::PowerPc32
            | Architecture::PowerPcVle
            | Architecture::Rh850 => {}
            _ => {
                graph.unsupported_cores.push(image.meta.name.clone());
                continue;
            }
        }
        let stats = ipc_values::scan(analysis, |access| {
            for &(region, base) in &views {
                let Some(offset) = access.range.min.checked_sub(base) else {
                    continue;
                };
                if access
                    .range
                    .max
                    .checked_sub(base)
                    .and_then(|last| last.checked_add(u64::from(access.width)))
                    .is_none_or(|end| end > region.size)
                {
                    continue;
                }
                graph.accesses.push(IpcAccess {
                    region: region.name.clone(),
                    offset,
                    write: access.write,
                    endpoint: IpcEndpoint {
                        image_id: id,
                        core: image.meta.name.clone(),
                        function_address: access.function.start,
                        function: access.function.name.clone(),
                        instruction: access.instruction,
                        address: access.range.min,
                        width: access.width,
                    },
                    last_possible_address: (access.range.min != access.range.max)
                        .then_some(access.range.max),
                    caller_instruction: access.caller_instruction,
                });
            }
        });
        graph.functions_scanned += stats.functions;
        graph.functions_skipped += stats.skipped;
        graph.call_contexts_scanned += stats.contexts;
        graph.omitted_call_contexts += stats.omitted_contexts;
    }
    graph.accesses.sort_by(|a, b| {
        (
            &a.region,
            a.offset,
            a.write,
            &a.endpoint,
            a.last_possible_address,
            a.caller_instruction,
        )
            .cmp(&(
                &b.region,
                b.offset,
                b.write,
                &b.endpoint,
                b.last_possible_address,
                b.caller_instruction,
            ))
    });
    graph.accesses.dedup_by(|a, b| {
        a.region == b.region
            && a.offset == b.offset
            && a.write == b.write
            && a.endpoint == b.endpoint
            && a.last_possible_address == b.last_possible_address
    });
    let mut keys = BTreeSet::new();
    for w in graph
        .accesses
        .iter()
        .filter(|a| a.write && a.last_possible_address.is_none())
    {
        let lo = w.offset.saturating_sub(7);
        let end = w.offset + u64::from(w.endpoint.width);
        let start = graph
            .accesses
            .partition_point(|a| (&a.region, a.offset) < (&w.region, lo));
        for r in graph.accesses[start..]
            .iter()
            .take_while(|a| a.region == w.region && a.offset < end)
        {
            if !r.write
                && r.last_possible_address.is_none()
                && r.endpoint.image_id != w.endpoint.image_id
                && r.offset + u64::from(r.endpoint.width) > w.offset
            {
                let offset = w.offset.max(r.offset);
                if keys.insert((
                    &w.region,
                    offset,
                    w.endpoint.image_id,
                    w.endpoint.function_address,
                    r.endpoint.image_id,
                    r.endpoint.function_address,
                )) {
                    graph.edges.push(IpcEdge {
                        region: w.region.clone(),
                        offset,
                        writer: w.endpoint.clone(),
                        reader: r.endpoint.clone(),
                        evidence: IpcEdgeEvidence::DeclaredRegionStaticAccess,
                    });
                }
            }
        }
    }
    graph
}
